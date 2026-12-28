# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param([string]$Recast, [string]$OutRoot)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
if (!$Recast) {
    $Recast = Join-Path $root 'target/release/recastasm.exe'
}
$Recast = (Resolve-Path -LiteralPath $Recast).Path
if (!$OutRoot) {
    $OutRoot = Join-Path $root 'artifacts/tests'
}
$out = [IO.Directory]::CreateDirectory((Join-Path $OutRoot "guard-cf-$([guid]::NewGuid().ToString('N'))")).FullName
Write-Output "Test directory: $out"
. "$PSScriptRoot/ddisasm/enter-msvc.ps1"

$asm = Join-Path $root 'tests/fixtures/x64-guard-cf.asm'
foreach ($allowed in $true, $false) {
    $case = if ($allowed) { 'allowed' } else { 'not-allowed' }
    $count = if ($allowed) { 2 } else { 1 }
    $expected = if ($allowed) { 0 } else { [int]0xC0000409 }
    $defines = @()
    if (!$allowed) {
        $defines += '/DOMIT_TARGET=1'
    }
    ml64.exe /nologo /c @defines "/Fo$out/$case.obj" $asm
    link.exe /nologo /nodefaultlib /entry:entry /subsystem:console /guard:cf /dynamicbase /incremental:no "/out:$out/$case.exe" "$out/$case.obj"
    & $Recast rebuild "$out/$case.exe" --out "$out/$case-rebuilt" --mode relocatable --threads 2
    $report = Get-Content -LiteralPath "$out/$case-rebuilt/rebuild.json" -Raw | ConvertFrom-Json
    if (!$report.InputControlFlowGuard -or $report.RebuiltGuardCfRows -ne $count) {
        throw "Unexpected CFG target count in $case rebuild"
    }
    foreach ($exe in "$out/$case.exe", "$out/$case-rebuilt/project/bin/Release/Rebuilt.exe") {
        $process = Start-Process -FilePath $exe -Wait -PassThru -WindowStyle Hidden
        if ($process.ExitCode -ne $expected) {
            throw ('{0}: expected 0x{1:X8}, got 0x{2:X8}' -f $exe, $expected, $process.ExitCode)
        }
    }
}
Write-Output 'PASS: original and fully relinked executables enforce the same CFG target policy'
