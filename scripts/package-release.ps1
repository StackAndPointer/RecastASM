# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+[-+a-zA-Z0-9.]*$')][string]$Version,
    [switch]$SourceOnly
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
$release = Join-Path $root 'target/release'
$dist = [IO.Directory]::CreateDirectory("$root/target/dist").FullName

function Write-ReleaseZip([string]$Name, [System.Collections.IDictionary]$Files) {
    $path = Join-Path $dist "RecastASM-$Version-$Name.zip"
    $temp = Join-Path $dist ([IO.Path]::GetRandomFileName())
    try {
        $zip = [IO.Compression.ZipFile]::Open($temp, 'Create')
        try {
            foreach ($entry in $Files.GetEnumerator()) {
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $entry.Value, $entry.Key)
            }
        } finally { $zip.Dispose() }
        [IO.File]::Move($temp, $path, $true)
    } finally { [IO.File]::Delete($temp) }
    Write-Host "Created $path"
}

function Write-RustNotices([string]$Path) {
    $metadata = & cargo metadata --locked --offline --format-version 1 --filter-platform x86_64-pc-windows-msvc `
        --manifest-path "$root/Cargo.toml" | ConvertFrom-Json
    $packages = $metadata.packages | Where-Object source | Sort-Object name, version
    # Deduplicate only byte-identical files; variants may contain different notices.
    $textIds = [Collections.Generic.Dictionary[string, int]]::new()
    $texts = [Collections.Generic.List[string]]::new()
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $writer = [IO.StreamWriter]::new($Path, $false, $utf8)
    try {
        $writer.NewLine = "`n"
        $writer.WriteLine('Rust dependency license declarations and bundled notices')
        $writer.WriteLine('Each [number] refers to a full text in the second half of this file.')
        $writer.WriteLine()
        foreach ($package in $packages) {
            $directory = Split-Path -Parent $package.manifest_path
            $licenses = @(Get-ChildItem -LiteralPath $directory -File |
                Where-Object Name -Match '^(LICENSE|NOTICE|COPYING|UNLICENSE)([._-]|$)')
            if ($package.license_file) {
                $licenseFile = Join-Path $directory $package.license_file
                if ([IO.Path]::IsPathRooted($package.license_file)) { $licenseFile = $package.license_file }
                if ([IO.File]::Exists($licenseFile)) {
                    $file = Get-Item -LiteralPath $licenseFile
                    if ($file.FullName -notin @($licenses.FullName)) { $licenses += $file }
                }
            }
            if (!$package.license -and !$licenses.Count) {
                throw "Rust dependency has no license declaration or text: $($package.name) $($package.version)"
            }
            $declaration = if ($package.license) { $package.license } else { 'see bundled license text' }
            $writer.WriteLine("$($package.name) $($package.version): $declaration")
            if ($package.name -eq 'iced-x86' -and !$licenses.Count) {
                $writer.WriteLine('  See THIRD-PARTY-NOTICES.txt for the license text.')
            }
            foreach ($license in $licenses | Sort-Object Name, FullName) {
                $hash = (Get-FileHash -LiteralPath $license.FullName -Algorithm SHA256).Hash
                $id = 0
                if (!$textIds.TryGetValue($hash, [ref]$id)) {
                    $texts.Add($license.FullName)
                    $id = $texts.Count
                    $textIds.Add($hash, $id)
                }
                $writer.WriteLine("  [$id] $($license.Name)")
            }
        }
        $writer.WriteLine()
        $writer.WriteLine('Full license and notice texts')
        for ($i = 0; $i -lt $texts.Count; $i++) {
            $writer.WriteLine()
            $writer.WriteLine("===== [$($i + 1)] =====")
            $writer.WriteLine([IO.File]::ReadAllText($texts[$i], $utf8))
        }
    } finally { $writer.Dispose() }
}

# Archive the tracked backend's working copies, not the local SDK or build outputs.
if ($SourceOnly) {
    if (!(Test-Path -LiteralPath "$root/.git")) {
        throw 'A Git checkout is required to enumerate the DDisasm source files.'
    }
    $backend = & git -C $root ls-files -- third_party/ddisasm
    if ($LASTEXITCODE -or 'third_party/ddisasm/CMakeLists.txt' -notin $backend) {
        throw 'Cannot enumerate DDisasm sources.'
    }
    $source = [ordered]@{ 'README.md' = "$root/docs/BUILD.md" }
    foreach ($file in ($backend + @('third_party/ddisasm/cmake/MsvcSouffleAggregates.cmake',
            'LICENSE','scripts/ddisasm/build.ps1',
            'scripts/ddisasm/compiler-cache.ps1','scripts/ddisasm/enter-msvc.ps1') | Sort-Object -Unique)) {
        $source[$file] = "$root/$file"
    }
    Write-ReleaseZip 'ddisasm-source' $source
    return
}

# Do not glob the build directory: it also contains developer tools, caches and symbols.
# The DIA SDK DLL is Microsoft distributable object code, not RecastASM source.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$dia = if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
    & $vswhere -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -find 'DIA SDK\bin\amd64\msdia140.dll' | Select-Object -First 1
}
if (!$dia -or !(Test-Path -LiteralPath $dia -PathType Leaf)) {
    throw 'Install the DIA SDK from a release (not preview) Visual Studio or Build Tools installation.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $dia
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)' -or
    (Get-Item -LiteralPath $dia).VersionInfo.IsPreRelease) {
    throw "Expected the unmodified, Microsoft-signed DIA SDK runtime: $dia"
}
Copy-Item -LiteralPath $dia -Destination "$release/msdia140.dll"
$runtime = [ordered]@{
    'recastasm.exe' = "$release/recastasm.exe"
    'recastasm-gui.exe' = "$release/recastasm-gui.exe"
    'msdia140.dll' = "$release/msdia140.dll"
    'README.md' = "$PSScriptRoot/release/README.md"
    'docs/USAGE.md' = "$root/docs/USAGE.md"
    'docs/OPTIONS.md' = "$root/docs/OPTIONS.md"
    'LICENSE' = "$root/LICENSE"
    'licenses/DDisasm.txt' = "$root/third_party/ddisasm/LICENSE.txt"
    'licenses/Microsoft-DIA.txt' = "$PSScriptRoot/release/Microsoft-DIA.txt"
    'licenses/THIRD-PARTY-NOTICES.txt' = "$PSScriptRoot/release/THIRD-PARTY-NOTICES.txt"
}
foreach ($name in 'ddisasm.exe','gtirb-pprinter.exe','capstone.dll','gtirb.dll','gtirb_layout.dll','gtirb_pprinter.dll') {
    $runtime["ddisasm/$name"] = "$release/ddisasm/$name"
}
foreach ($path in $runtime.Values) {
    if (![IO.File]::Exists($path)) { throw "Missing release file: $path" }
}

$rustNotices = Join-Path $dist ([IO.Path]::GetRandomFileName())
$runtime['licenses/RUST-NOTICES.txt'] = $rustNotices
try {
    Write-RustNotices $rustNotices
    Write-ReleaseZip 'win-x64' $runtime
} finally {
    [IO.File]::Delete($rustNotices)
}
