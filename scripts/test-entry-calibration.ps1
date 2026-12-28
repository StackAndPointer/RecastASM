# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param([string]$Recast, [string]$Output, [switch]$Strict)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
if (!$Recast) { $Recast = Join-Path $root 'target/release/recastasm.exe' }
$Recast = (Resolve-Path -LiteralPath $Recast).Path
if (!$Output) {
    $Output = Join-Path $root "artifacts/tests/entry-calibration-$([guid]::NewGuid().ToString('N'))"
}
$out = [IO.Directory]::CreateDirectory($Output).FullName
$vs = & "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe" `
    -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath
if (!$vs) { throw 'Install the Visual Studio C++ x86/x64 toolchain.' }
Import-Module "$vs/Common7/Tools/Microsoft.VisualStudio.DevShell.dll"
$src = Join-Path $root 'tests/fixtures/entry-calibration.cpp'

function Build-Sample($Arch, $Optimization, $Directory) {
    $original = [Environment]::GetEnvironmentVariables()
    try {
        Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation `
            -DevCmdArguments "-arch=$Arch -host_arch=x64 -no_logo" | Out-Host
        & cl.exe /nologo $Optimization /MT /Zi /EHsc "/Fd$Directory/compile.pdb" "/Fe$Directory/sample.exe" `
            "/Fo$Directory/sample.obj" $src /link /nologo "/MAP:$Directory/sample.map" `
            "/PDB:$Directory/sample.pdb" /DEBUG:FULL /INCREMENTAL:NO /OPT:REF /OPT:NOICF | Out-Host
    } finally {
        foreach ($name in [Environment]::GetEnvironmentVariables().Keys) {
            if (!$original.Contains($name)) { [Environment]::SetEnvironmentVariable($name, $null) }
        }
        foreach ($name in $original.Keys) {
            [Environment]::SetEnvironmentVariable($name, $original[$name])
        }
    }
}

$cases = @(
    @{ Symbol = '^\?first@EntrySample@@'; Rule = 'PE-msvc-vftable@1'; Expected = $true }
    @{ Symbol = '^\?second@EntrySample@@'; Rule = 'PE-msvc-vftable@1'; Expected = $true }
    @{ Symbol = '^_?nonentry_bytes$'; Rule = 'PE-msvc-vftable@1'; Expected = $false }
)
$observations = @(foreach ($arch in 'x86', 'x64') {
  foreach ($optimization in '/Od', '/O2') {
    $config = $optimization.TrimStart('/')
    $directory = [IO.Directory]::CreateDirectory((Join-Path $out "$arch/$config")).FullName
    $image = "$directory/sample.exe"
    $map = "$directory/sample.map"
    Build-Sample $arch $optimization $directory
    $run = "$directory/scan"
    # Deliberately omit MAP/PDB inputs: they are exclusively evaluation labels.
    & $Recast rebuild $image --mode relocatable --scan-only --no-cache `
        --threads 2 --max-passes 1 --out $run | Out-Host
    $rows = Import-Csv -LiteralPath "$run/pass-1/evidence-lineage.tsv" -Delimiter "`t"
    $symbols = @(Get-Content -LiteralPath $map | ForEach-Object {
        if ($_ -match '^\s+[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]+)(?:\s+(f)\b)?') {
            [pscustomobject]@{ Symbol = $Matches[1]; Address = "0x$($Matches[2].TrimStart('0'))"; Function = $Matches[3] -eq 'f' }
        }
    })
    $archCases = @($cases)
    if ($arch -eq 'x64') {
        $archCases += @(
            @{ Symbol = '^framed_sample$'; Rule = 'x64-unwind-entry@1'; Expected = $true }
            @{ Symbol = '^nonentry_bytes$'; Rule = 'x64-unwind-entry@1'; Expected = $false }
        )
    }
    foreach ($case in $archCases) {
        $hits = @($symbols.Where({ $_.Symbol -cmatch $case.Symbol }))
        if ($hits.Count -ne 1 -or $hits[0].Function -ne $case.Expected) {
            throw "Expected one matching $arch MAP label of the declared type: $($case.Symbol)"
        }
        $symbol = $hits[0]
        $prediction = @($rows.Where({
            $_.entry -eq $symbol.Address -and $_.rule -eq $case.Rule -and
            $_.state -eq 'supports' -and $_.decision -eq 'accepted'
        })).Count -gt 0
        [pscustomobject]@{
            Architecture = $arch
            Optimization = $optimization
            Rule = $case.Rule
            Symbol = $symbol.Symbol
            Address = $symbol.Address
            Expected = $case.Expected
            Predicted = $prediction
            Result = if ($case.Expected) { if ($prediction) { 'TP' } else { 'FN' } }
                     else { if ($prediction) { 'FP' } else { 'TN' } }
        }
    }
  }
})
$observations | Export-Csv -LiteralPath "$out/observations.tsv" -Delimiter "`t" -NoTypeInformation
$metrics = $observations | Group-Object Architecture, Optimization, Rule | ForEach-Object {
    $result = @{ TP = 0; FP = 0; TN = 0; FN = 0 }
    foreach ($row in $_.Group) { $result[$row.Result]++ }
    [pscustomobject]@{ Sample = $_.Name; TP = $result.TP; FP = $result.FP; TN = $result.TN; FN = $result.FN }
}
$metrics | Export-Csv -LiteralPath "$out/confusion.tsv" -Delimiter "`t" -NoTypeInformation
$metrics | Format-Table -AutoSize
Write-Output "Artifacts: $out"
if ($Strict -and @($observations.Where({ $_.Result -in 'FP', 'FN' })).Count -gt 0) {
    throw 'Entry calibration detected a labeled regression.'
}
