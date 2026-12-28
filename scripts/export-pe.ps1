# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$InputExe,

    [string]$OutputDirectory,

    [ValidateRange(1, 64)]
    [int]$Threads = [Math]::Min(8, [Environment]::ProcessorCount),

    [switch]$SkipFunctionAnalysis,

    [switch]$MsvcEvidence,

    [switch]$NativeMsvc,

    [switch]$MappedIndex,

    [ValidateRange(0, 1048576)]
    [int]$IndexWorkingMiB,

    [string]$CodeHints,

    [string]$ToolDirectory,

    [switch]$DebugListing,

    [switch]$CacheOnly,

    [switch]$NoCache
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
$packaged = !(Test-Path -LiteralPath "$root/Cargo.toml" -PathType Leaf)
if ($packaged -and !$ToolDirectory -and !$MsvcEvidence) { $NativeMsvc = $true }
if ($CacheOnly -and $NoCache) { throw "Choose -CacheOnly or -NoCache, not both." }
if ($PSBoundParameters.ContainsKey('IndexWorkingMiB')) { $MappedIndex = $true }
if ($MappedIndex -and !$NativeMsvc) { throw "Use -MappedIndex with the rebuilt -NativeMsvc engine." }
if ($NativeMsvc -and $MsvcEvidence) { throw "Choose native analysis or compatibility hints, not both." }
if ($CodeHints -and $MsvcEvidence) { throw "Code hints cannot be combined with compatibility hints." }
$total = [Diagnostics.Stopwatch]::StartNew()
$artifacts = Join-Path $root "artifacts"
$tools = if ($ToolDirectory) {
    [IO.Path]::GetFullPath($ToolDirectory, $PWD.ProviderPath)
} elseif ($packaged) {
    if ($MsvcEvidence) { throw 'The legacy compatibility helper is not included in the Release package.' }
    Join-Path $root 'ddisasm'
} elseif ($NativeMsvc) {
    Join-Path $root 'target/release/ddisasm'
} else {
    Join-Path $root ".tools\gtirb\ddisasm\bin"
}
$ddisasm = Join-Path $tools "ddisasm.exe"
$pprinter = Join-Path $tools "gtirb-pprinter.exe"
foreach ($tool in @($ddisasm, $pprinter)) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
        if ($packaged) { throw "Missing export tool: $tool. Extract the complete RecastASM Release package." }
        $setup = if ($NativeMsvc) { 'scripts\ddisasm\build.ps1' } else { 'scripts\install-ddisasm.ps1' }
        throw "Missing export tool: $tool. Run $setup first."
    }
}

$inputFile = Get-Item -LiteralPath $InputExe
if ($inputFile -isnot [IO.FileInfo] -or $inputFile.Extension -ine ".exe") {
    throw "Expected an .exe file: $InputExe"
}
$inputPath = $inputFile.FullName
$inputHash = (Get-FileHash -LiteralPath $inputPath).Hash
$inputName = $inputFile.BaseName
$irName = "$inputName.gtirb"
$asmName = "$inputName.asm"

if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $artifacts "export-$inputName-$([guid]::NewGuid().ToString('N').Substring(0,12))"
}
$outputPath = [IO.Path]::GetFullPath($OutputDirectory, (Get-Location).ProviderPath)
if ((Test-Path -LiteralPath $outputPath -PathType Leaf) -or
    ((Test-Path -LiteralPath $outputPath -PathType Container) -and
        (Get-ChildItem -LiteralPath $outputPath -Force | Select-Object -First 1))) {
    throw "Use a new or empty output directory: $outputPath"
}

$toolHashes = [ordered]@{}
foreach ($file in (Get-ChildItem -LiteralPath $tools -File | Sort-Object Name)) {
    if ($file.Extension -ieq ".dll" -or $file.FullName -in @($ddisasm, $pprinter)) {
        $toolHashes[$file.Name] = (Get-FileHash -LiteralPath $file.FullName).Hash
    }
}
$lib = Get-Command lib.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$settings = [ordered]@{
    Schema = 1
    InputName = $inputFile.Name
    InputSha256 = $inputHash
    Threads = $Threads
    SkipFunctionAnalysis = [bool]$SkipFunctionAnalysis
    ToolHashes = $toolHashes
    LibrarianSha256 = if ($lib) { (Get-FileHash -LiteralPath $lib.Source).Hash } else { $null }
}
if ($NativeMsvc) {
    $settings.NativeMsvc = 1
} elseif ($MsvcEvidence) {
    # Keep the evidence with the run, independently of whether analysis is cached.
    $helper = Join-Path $root ".tools\ddisasm-msvc\msvc-hints.exe"
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) {
        throw "Run scripts\ddisasm\build.ps1 -Compatibility first."
    }
    [IO.Directory]::CreateDirectory($outputPath) | Out-Null
    $hints = Join-Path $outputPath "msvc-evidence.tsv"
    $structures = Join-Path $outputPath "msvc-structures.tsv"
    & $helper $inputPath $hints $structures
    if ($LASTEXITCODE -ne 0) { throw "MSVC evidence collection failed ($LASTEXITCODE)." }
    $settings.MsvcEvidenceSha256 = (Get-FileHash -LiteralPath $hints).Hash
    $settings.MsvcStructuresSha256 = (Get-FileHash -LiteralPath $structures).Hash
}
if ($CodeHints) {
    $hints = (Get-Item -LiteralPath $CodeHints).FullName
    $rows = [IO.File]::ReadAllLines($hints)
    if (!$rows.Length -or ($rows -cnotmatch '^disassembly\.known_code\t0x[0-9a-fA-F]{1,16}$')) {
        throw "Expected nonempty disassembly.known_code hints from RecastASM."
    }
    $settings.CodeHintsSha256 = (Get-FileHash -LiteralPath $hints).Hash
}
$keyStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes(($settings | ConvertTo-Json -Compress -Depth 5)))
try {
    $key = (Get-FileHash -InputStream $keyStream).Hash.ToLowerInvariant()
} finally {
    $keyStream.Dispose()
}
$cacheRoot = Join-Path $artifacts "cache\ddisasm"
$cache = Join-Path $cacheRoot $key

function Read-CacheManifest {
    try {
        $saved = Get-Content -LiteralPath (Join-Path $cache "cache-manifest.json") -Raw | ConvertFrom-Json -AsHashtable
        if ($saved.Key -cne $key -or $irName -cnotin $saved.Files.Keys -or $asmName -cnotin $saved.Files.Keys) {
            return
        }
        if ($NativeMsvc -and ('msvc-structures.tsv' -cnotin $saved.Files.Keys -or
            (Get-FileHash -LiteralPath (Join-Path $cache 'msvc-structures.tsv')).Hash -cne $saved.StructuresHash)) {
            return
        }
        foreach ($name in $saved.Files.Keys) {
            if ($name -cne [IO.Path]::GetFileName($name) -or
                ($name -cnotin @($irName, $asmName, "ddisasm.log", "pprinter.log") -and
                    -not ($NativeMsvc -and $name -ceq 'msvc-structures.tsv') -and
                    [IO.Path]::GetExtension($name) -notin @(".lib", ".res"))) {
                return
            }
            $file = Get-Item -LiteralPath (Join-Path $cache $name)
            if ($file -isnot [IO.FileInfo] -or $file.Length -ne $saved.Files[$name]) { return }
        }
        return $saved
    } catch {
        return
    }
}

$saved = $null
if (-not $NoCache -and (Test-Path -LiteralPath $cache -PathType Container)) {
    $saved = Read-CacheManifest
    if (-not $saved) { Write-Warning "Incomplete export cache; this run will bypass it: $cache" }
}
$cacheHit = $null -ne $saved
$source = $cache
if ($cacheHit) {
    Write-Host "Export cache hit: $cache"
} else {
    if ($CacheOnly) {
        throw "No valid cached export for $key. Check the executable, tools (including lib.exe), threads and hints. DDisasm was not started."
    }
    if (-not $lib) { throw "Run the exporter in a Visual Studio Developer PowerShell with lib.exe on PATH." }
    $inputStream = [IO.File]::OpenRead($inputPath)
    try {
        $reader = [Reflection.PortableExecutable.PEReader]::new($inputStream)
        try {
            $header = $reader.PEHeaders.PEHeader
            if (-not $header) { throw "Expected a Windows PE image: $inputPath" }
            $hasResources = $header.ResourceTableDirectory.Size -gt 0
        } finally {
            $reader.Dispose()
        }
    } finally {
        $inputStream.Dispose()
    }
    $publish = -not $NoCache -and -not (Test-Path -LiteralPath $cache)
    $source = if ($publish) { Join-Path $cacheRoot "pending-$([guid]::NewGuid().ToString('N'))" } else { $outputPath }
    [IO.Directory]::CreateDirectory($source) | Out-Null
    $arguments = @("--ir", (Join-Path $source $irName), "--threads", $Threads, "--generate-import-libs", "--generate-resources")
    if ($MsvcEvidence -or $CodeHints) { $arguments += @("--hints", $hints) }
    if ($NativeMsvc) { $arguments += @("--msvc-structures", "msvc-structures.tsv") }
    if ($SkipFunctionAnalysis) { $arguments += "--skip-function-analysis" }
    $arguments += $inputPath

    Write-Host "Running DDisasm with $Threads thread(s). Log: $(Join-Path $source 'ddisasm.log')"
    Push-Location -LiteralPath $source
    $previousIndexMode = $env:DDISASM_MAPPED_INDEX
    $previousIndexTarget = $env:DDISASM_INDEX_WORKING_MIB
    try {
        $stage = [Diagnostics.Stopwatch]::StartNew()
        if ($MappedIndex) { $env:DDISASM_MAPPED_INDEX = '1' }
        if ($PSBoundParameters.ContainsKey('IndexWorkingMiB')) {
            $env:DDISASM_INDEX_WORKING_MIB = "$IndexWorkingMiB"
        }
        & $ddisasm @arguments *> "ddisasm.log"
        if ($LASTEXITCODE -ne 0) { throw "DDisasm failed (exit $LASTEXITCODE). See $source\ddisasm.log." }
        if ($MappedIndex -and (Select-String -LiteralPath "ddisasm.log" -Pattern 'index cache: writeback disabled' -Quiet)) {
            Write-Warning "Index writeback failed; DDisasm continued with ordinary file mappings. See $source\ddisasm.log."
        }
        if (($MsvcEvidence -or $CodeHints) -and (Select-String -LiteralPath "ddisasm.log" -Pattern 'ignoring hint|could not find hints' -Quiet)) {
            throw "DDisasm rejected analysis evidence. See $source\ddisasm.log."
        }
        if ($CodeHints -and (Get-FileHash -LiteralPath $hints).Hash -cne $settings.CodeHintsSha256) {
            throw "Code hints changed during analysis."
        }
        $analysisSeconds = [math]::Round($stage.Elapsed.TotalSeconds, 2)

        Write-Host "Printing MASM from GTIRB..."
        $stage.Restart()
        & $pprinter --ir $irName --asm $asmName --format pe --syntax masm *> "pprinter.log"
        if ($LASTEXITCODE -ne 0) { throw "GTIRB-PPrinter failed (exit $LASTEXITCODE). See $source\pprinter.log." }
        $printSeconds = [math]::Round($stage.Elapsed.TotalSeconds, 2)
    } finally {
        $env:DDISASM_MAPPED_INDEX = $previousIndexMode
        $env:DDISASM_INDEX_WORKING_MIB = $previousIndexTarget
        Pop-Location
    }

    $files = [ordered]@{}
    foreach ($file in (Get-ChildItem -LiteralPath $source -File)) {
        if ($file.Name -cin @($irName, $asmName, "ddisasm.log", "pprinter.log") -or $file.Extension -in @(".lib", ".res")) {
            $files[$file.Name] = $file.Length
        }
    }
    if ($files[$irName] -le 0 -or $files[$asmName] -le 0) {
        throw "Export incomplete: missing or empty GTIRB/MASM output in $source."
    }
    if ($hasResources -and $files["$inputName.res"] -le 0) {
        throw "Missing resource file $inputName.res in $source. See ddisasm.log."
    }
    $asmText = [IO.File]::ReadAllText((Join-Path $source $asmName))
    foreach ($directive in [regex]::Matches($asmText, '(?im)^[ \t]*INCLUDELIB[ \t]+(?:"([^"\r\n]+)"|([^\s;]+))')) {
        $name = [IO.Path]::GetFileName($directive.Groups[1].Value + $directive.Groups[2].Value)
        if ($files[$name] -le 0) { throw "Missing import library $name in $source. See ddisasm.log." }
    }
    if ((Get-FileHash -LiteralPath $inputPath).Hash -ne $inputHash) {
        throw "The input executable changed during export: $inputPath"
    }
    $saved = [ordered]@{
        Key = $key
        Files = $files
        AnalysisSeconds = $analysisSeconds
        PrintSeconds = $printSeconds
    }
    if ($NativeMsvc) {
        $structures = Join-Path $source 'msvc-structures.tsv'
        $header = Get-Content -LiteralPath $structures -TotalCount 1
        if ($header -cne "msvc-structures-v1`towner`tsite`tvalue`twidth`tclass`treason") {
            throw "Invalid native MSVC structure output in $source."
        }
        $files['msvc-structures.tsv'] = (Get-Item -LiteralPath $structures).Length
        $saved.StructuresHash = (Get-FileHash -LiteralPath $structures).Hash
    }
    if ($publish) {
        $saved | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $source "cache-manifest.json") -Encoding utf8
        try {
            [IO.Directory]::Move($source, $cache)
            $source = $cache
        } catch [IO.IOException] {
            # A concurrent run may have published first. Our completed export is still usable.
            if (-not (Test-Path -LiteralPath $cache -PathType Container)) { throw }
        }
    }
}

if ($source -ne $outputPath) {
    [IO.Directory]::CreateDirectory($outputPath) | Out-Null
    foreach ($name in $saved.Files.Keys) {
        [IO.File]::Copy((Join-Path $source $name), (Join-Path $outputPath $name))
    }
}

$debugHit = $false
if ($DebugListing) {
    $debugPath = Join-Path $outputPath "$inputName.debug.asm"
    $debugLog = Join-Path $outputPath "debug-printer.log"
    $ir = Join-Path $outputPath $irName
    # Optional derivative: do not invalidate existing normal exports or IR.
    if (-not $NoCache -and $source -eq $cache) {
        $debugCache = Join-Path $cache "debug-$((Get-FileHash -LiteralPath $ir).Hash)"
        $cachedAsm = Join-Path $debugCache 'listing.asm'
        $hashFile = Join-Path $debugCache 'listing.sha256'
        if ((Test-Path -LiteralPath $hashFile -PathType Leaf) -and
            (Test-Path -LiteralPath $cachedAsm -PathType Leaf) -and
            (Get-FileHash -LiteralPath $cachedAsm).Hash -ceq [IO.File]::ReadAllText($hashFile)) {
            [IO.File]::Copy($cachedAsm, $debugPath)
            "Reused debug listing: $cachedAsm" | Set-Content -LiteralPath $debugLog
            $debugHit = $true
        }
    }
    if (-not $debugHit) {
        if ($CacheOnly) { throw "No valid debug listing for $key. The printer was not started." }
        & $pprinter --ir $ir --asm $debugPath --format pe --syntax masm --listing-mode debug *> $debugLog
        if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $debugPath).Length -eq 0) {
            throw "Debug printing failed. See $debugLog."
        }
        if (-not $NoCache -and $source -eq $cache) {
            [IO.Directory]::CreateDirectory($debugCache) | Out-Null
            $temp = Join-Path $debugCache ([guid]::NewGuid().ToString('N'))
            [IO.File]::Copy($debugPath, $temp)
            [IO.File]::Move($temp, $cachedAsm, $true)
            [IO.File]::WriteAllText($hashFile, (Get-FileHash -LiteralPath $debugPath).Hash)
        }
    }
}

if ($NativeMsvc) {
    $settings.MsvcStructuresSha256 = $saved.StructuresHash
}
$manifest = [ordered]@{
    Input = $inputPath
    CacheKey = $key
    Settings = $settings
    CacheHit = $cacheHit
    DebugCacheHit = $debugHit
    RequestedMappedIndex = [bool]$MappedIndex
    RequestedIndexWorkingMiB = $PSBoundParameters['IndexWorkingMiB']
    DebugListing = [bool]$DebugListing
    AnalysisSeconds = $saved.AnalysisSeconds
    PrintSeconds = $saved.PrintSeconds
    ElapsedSeconds = [math]::Round($total.Elapsed.TotalSeconds, 2)
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $outputPath "export-manifest.json") -Encoding utf8
if ($cacheHit) {
    Write-Host ("Reused cached export in {0:N2}s." -f $manifest.ElapsedSeconds)
} else {
    Write-Host ("Export complete in {0:N2}s (analysis: {1:N2}s; MASM: {2:N2}s)." -f
        $manifest.ElapsedSeconds, $saved.AnalysisSeconds, $saved.PrintSeconds)
}
Write-Output (Join-Path $outputPath $asmName)
