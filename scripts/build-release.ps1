# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$CliOnly,
    [ValidateRange(1, 64)][int]$Jobs = 1
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
$release = Join-Path $root 'target/release'
$buildArgs = @('build','--locked','--release','--manifest-path',"$root/Cargo.toml",'--target-dir',"$root/target")
if ($CliOnly) { $buildArgs += @('--no-default-features','--bin','recastasm') }
& cargo @buildArgs
if ($LASTEXITCODE) { throw 'RecastASM Release build failed.' }
Copy-Item -LiteralPath "$root/LICENSE" -Destination "$release/LICENSE-RecastASM.txt"
if ($CliOnly) {
    Write-Host "RecastASM CLI: $release/recastasm.exe"
    return
}

$cli = & "$release/recastasm.exe" --version
if ($LASTEXITCODE) { throw 'RecastASM check failed.' }
if (!(Test-Path -LiteralPath "$release/recastasm-gui.exe" -PathType Leaf)) {
    throw 'RecastASM GUI build is missing.'
}
function Get-PeSubsystem([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        $stream.Position = 0x3c
        $pe = $reader.ReadInt32()
        if ($pe -lt 0 -or $pe + 0x5c -gt $stream.Length) {
            throw "Invalid PE header: $Path"
        }
        $stream.Position = $pe + 24 + 68
        $reader.ReadUInt16()
    } finally {
        if ($reader) { $reader.Dispose() }
        $stream.Dispose()
    }
}
if ((Get-PeSubsystem "$release/recastasm-gui.exe") -ne 2) {
    throw 'RecastASM GUI must use the Windows GUI subsystem.'
}
if ((Get-PeSubsystem "$release/recastasm.exe") -ne 3) {
    throw 'RecastASM CLI must use the console subsystem.'
}
& "$PSScriptRoot/ddisasm/build.ps1" -Jobs $Jobs
$bin = Join-Path $release 'ddisasm'
# DDisasm parses options before handling --version. Stock builds reject this option.
$version = & "$bin/ddisasm.exe" --version --msvc-structures NUL
if ($LASTEXITCODE -or $version -notmatch 'IA32\+X64') {
    throw 'Expected the RecastASM DDisasm fork with IA32 and X64 support.'
}
$printer = & "$bin/gtirb-pprinter.exe" --version
if ($LASTEXITCODE) { throw 'GTIRB-PPrinter check failed.' }
$cliHelp = & "$release/recastasm.exe" rebuild --help | Out-String
$backendHelp = & {
    # DDisasm exits with status 1 after printing help.
    $PSNativeCommandUseErrorActionPreference = $false
    & "$bin/ddisasm.exe" --help | Out-String
}
if ($LASTEXITCODE -notin 0,1 -or $cliHelp -notmatch '--incremental-ddisasm' -or $backendHelp -notmatch '--feedback-stdin') {
    throw 'The CLI and packaged DDisasm must both support incremental feedback.'
}
Write-Host "RecastASM ${cli}: $release/recastasm.exe and $release/recastasm-gui.exe"
Write-Host "DDisasm $version and GTIRB-PPrinter ${printer}: $bin"
& "$PSScriptRoot/package-release.ps1" -Version $cli
