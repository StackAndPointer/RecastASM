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
$out = [IO.Directory]::CreateDirectory((Join-Path $OutRoot "dxbc-$([guid]::NewGuid().ToString('N'))")).FullName
Write-Output "Test directory: $out"
. "$PSScriptRoot/ddisasm/enter-msvc.ps1"

function Read-Shader([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $tag = [Text.Encoding]::ASCII.GetString($bytes).IndexOf('DXBC', [StringComparison]::Ordinal)
    if ($tag -lt 0 -or $bytes.Length -lt $tag + 64) {
        throw "Missing DXBC fixture in $Path"
    }
    return [Convert]::ToHexString($bytes, $tag, 64)
}

$asm = Join-Path $root 'tests/fixtures/dxbc-pointer-shaped-data.asm'
ml64.exe /nologo /c "/Fo$out/input.obj" $asm
link.exe /nologo /nodefaultlib /entry:main /subsystem:console /base:0x140000000 "/out:$out/input.exe" "$out/input.obj"
$before = Read-Shader "$out/input.exe"
& $Recast rebuild "$out/input.exe" --out "$out/rebuilt" --mode relocatable --threads 2
$hints = Get-Content -LiteralPath "$out/rebuilt/pass-1/analysis-hints.tsv" -Raw
if ($hints -notmatch '0x140002010\t8\tsymbol\t-100\topaque-dxbc') {
    throw "DDisasm did not receive an opaque DXBC hint for the address-shaped header field"
}
if ((Read-Shader "$out/rebuilt/project/bin/Release/Rebuilt.exe") -cne $before) {
    throw "DXBC container bytes changed after relinking"
}
Write-Output 'PASS: byte-identical DXBC container after full relink'
