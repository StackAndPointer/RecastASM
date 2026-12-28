# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param([string]$Recast)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
if (!$Recast) {
    $Recast = Join-Path $root 'target/release/recastasm.exe'
}
$Recast = (Resolve-Path -LiteralPath $Recast).Path
$out = [IO.Directory]::CreateDirectory((Join-Path $root "artifacts/tests/x64-eh-$([guid]::NewGuid().ToString('N'))")).FullName
Write-Output "Test directory: $out"
. "$PSScriptRoot/ddisasm/enter-msvc.ps1"

function Assert-ExceptionResult([string]$Path) {
    $p = Start-Process -FilePath $Path -WindowStyle Hidden -PassThru
    try {
        if (!$p.WaitForExit(5000)) {
            $p.Kill()
            $p.WaitForExit()
            throw "Timeout: $Path"
        }
        if ($p.ExitCode -ne 37) {
            throw "$Path returned $($p.ExitCode); expected both catches and cleanup paths (37)"
        }
    } finally {
        $p.Dispose()
    }
}

$src = Join-Path $root 'tests/fixtures/amd64-exceptions.cpp'
foreach ($format in 'Fh4', 'Fh3') {
    $options = @(if ($format -eq 'Fh3') { '/d2FH4-' })
    $exe = "$out/$format.exe"
    cl.exe /nologo /EHsc /O2 /MT /GS @options "/Fe$exe" "/Fo$out/$format.obj" $src /link /nologo /Brepro /INCREMENTAL:NO
    Assert-ExceptionResult $exe

    $rebuilt = "$out/rebuilt-$format"
    & $Recast rebuild $exe --mode relocatable --out $rebuilt --threads 2
    $report = Get-Content -LiteralPath "$rebuilt/rebuild.json" -Raw | ConvertFrom-Json
    $selectedPass = $report.SelectedPass ?? $report.Passes.Count
    $scan = Get-Content -LiteralPath "$rebuilt/pass-$selectedPass/fixups.txt.report.txt" -Raw
    if (!$report.RebuiltHandlerRows -or !$report.RebuiltUnwindRows -or $scan -notmatch "\($format\)\." -or
        $scan -notmatch '\(Seh\)\.' -or $scan -notmatch '[1-9]\d* ThrowInfo RVAs') {
        throw "Missing rebuilt exception metadata for $format. Check CRT compatibility in $rebuilt."
    }
    Assert-ExceptionResult "$rebuilt/project/bin/Release/Rebuilt.exe"
    Write-Output "PASS: $format and SEH dispatch, typed catch and cleanup after full relink"
}
