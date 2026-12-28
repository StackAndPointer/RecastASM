# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param([string]$ToolDirectory)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true
. "$PSScriptRoot\compiler-cache.ps1"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$engine = if ($ToolDirectory) {
    @{ NativeMsvc = $true; ToolDirectory = (Resolve-Path -LiteralPath $ToolDirectory).Path }
} else {
    @{ MsvcEvidence = $true }
}
$out = Join-Path $root "artifacts\ddisasm-o2-$([guid]::NewGuid().ToString('N'))"
[IO.Directory]::CreateDirectory($out) | Out-Null
$vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
Import-Module "$vs\Common7\Tools\Microsoft.VisualStudio.DevShell.dll"

foreach ($arch in 'x64', 'x86') {
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments "-arch=$arch -host_arch=x64 -no_logo"
    $flags = @('/nologo','/W4','/WX','/O2','/EHsc','/std:c++17')
    if ($arch -eq 'x64') {
        if (-not $ToolDirectory) { & "$PSScriptRoot\build.ps1" -Compatibility }
        Build-CachedExe "$PSScriptRoot\test-loader.cpp" "$out\test" $flags
        & "$out\test.exe"
    }
    $base = Join-Path $out "fixture-$arch"
    Build-CachedExe "$PSScriptRoot\fixture.cpp" $base ($flags + '/MD' + '/GR') @('/FIXED','/DYNAMICBASE:NO',"/MAP:$base.map")
    $pe = [IO.File]::ReadAllBytes("$base.exe")
    $machine = [BitConverter]::ToUInt16($pe, [BitConverter]::ToInt32($pe, 0x3c) + 4)
    $expected = if ($arch -eq 'x86') { 0x14c } else { 0x8664 }
    if ($machine -ne $expected) {
        throw "Unexpected PE machine for $arch (0x$($machine.ToString('X'))). Run from a clean PowerShell 7 session."
    }
    if ((& "$base.exe") -ne '17 2' -or (& "$base.exe" arg) -ne '54 3') {
        throw "Unexpected fixture output ($arch)."
    }
    if ($ToolDirectory) {
        # Exercise the native LIEF reader even when the full export is cached.
        $initial = "$base.initial.gtirb"
        & "$($engine.ToolDirectory)\ddisasm.exe" --no-analysis --ir $initial "$base.exe"
        $magic = Get-Content -LiteralPath $initial -AsByteStream -TotalCount 5
        if ([Text.Encoding]::ASCII.GetString($magic) -cne 'GTIRB' -or (Get-Item $initial).Length -le 8) {
            throw "Invalid initial GTIRB for $arch."
        }
        Write-Host "PASS: $arch native PE loading and initial GTIRB serialization."
        if ($arch -eq 'x86') {
            # Change only the section name; the executable still has the same entry point.
            $coff = [BitConverter]::ToInt32($pe, 0x3c) + 4
            $sections = $coff + 20 + [BitConverter]::ToUInt16($pe, $coff + 16)
            $count = [BitConverter]::ToUInt16($pe, $coff + 2)
            $text = $null
            for ($i = 0; $i -lt $count; $i++) {
                $offset = $sections + 40 * $i
                if ([Text.Encoding]::ASCII.GetString($pe, $offset, 8).TrimEnd([char]0) -ceq '.text') {
                    $text = $offset
                    break
                }
            }
            if ($null -eq $text) { throw 'The fixture has no .text section.' }
            $pe[$text] = 0xff
            $renamed = "$out/fixture-raw-name.exe"
            [IO.File]::WriteAllBytes($renamed, $pe)
            $listing = & "$root/scripts/export-pe.ps1" -InputExe $renamed `
                -OutputDirectory "$out/raw-name" @engine -NoCache
            if (!(Select-String -LiteralPath $listing -Pattern 'raw__FF_74_65_78_74' -SimpleMatch -Quiet)) {
                throw 'The non-UTF-8 section was not printed under its escaped name.'
            }
            Write-Host 'PASS: a raw PE section name survives GTIRB serialization and assembly printing.'
        }
    }
    $asm = & "$root\scripts\export-pe.ps1" -InputExe "$base.exe" -OutputDirectory "$out\$arch" @engine -DebugListing
    $debug = Get-Content -Raw -LiteralPath ([IO.Path]::ChangeExtension($asm, '.debug.asm'))
    if (-not $ToolDirectory) { $evidence = Get-Content -Raw -LiteralPath "$out\$arch\msvc-evidence.tsv" }
    $fields = Import-Csv -Delimiter "`t" -LiteralPath "$out\$arch\msvc-structures.tsv"
    $map = Get-Content -Raw -LiteralPath "$base.map"
    $width = if ($arch -eq 'x86') { 4 } else { 8 }
    $directive = if ($width -eq 4) { 'DWORD' } else { 'QWORD' }
    function SymbolAddress([string]$name) {
        if ($map -notmatch ('\s' + [regex]::Escape($name) + '\S*\s+([0-9a-f]+)\s')) {
            throw "Missing MAP symbol: $name"
        }
        return [Convert]::ToUInt64($Matches[1], 16)
    }
    $prefix = if ($width -eq 4) { '___' } else { '__' }
    foreach ($group in 'xc','xi','xp','xt') {
        $start = SymbolAddress "${prefix}${group}_a"
        $end = SymbolAddress "${prefix}${group}_z"
        $callbacks = @($fields | Where-Object reason -eq "msvc-crt-$group")
        if ($callbacks.Count -ne (($end - $start) / $width - 1)) {
            throw "Incorrect $arch CRT $group callback count."
        }
        foreach ($field in $callbacks) {
            $site = $field.site.Substring(2)
            $target = $field.value.Substring(2)
            if ([uint64]$field.owner -ne $start -or [uint64]$field.site -le $start -or
                [uint64]$field.site -ge $end -or $field.class -ne 'code' -or
                $debug -notmatch ('\b' + $site + ':\s+' + $directive + '\s+(?:\$L_|FUN_)' + $target + '\b')) {
                throw "Incorrect CRT $group callback at 0x$site."
            }
        }
    }
    Write-Host "PASS: $arch CRT arrays match the linker MAP."
    if ($arch -eq 'x86') {
        $table = SymbolAddress '__catchsym$?handle@@'
        foreach ($index in 0,1) {
            $site = ($table + $index * 16 + 12).ToString('x')
            $target = (SymbolAddress ('__catch$?handle@@YAHH@Z$' + $index)).ToString('x')
            $field = @($fields | Where-Object site -eq "0x$site")
            if ($field.Count -ne 1 -or $field[0].reason -ne 'msvc-catch' -or
                $field[0].owner -ne ('0x' + $table.ToString('x')) -or
                $field[0].class -ne 'code' -or $field[0].value -ne "0x$target" -or
                $debug -notmatch ('\b' + $site + ':\s+DWORD\s+(?:\$L_|FUN_)' + $target + '\b')) {
                throw "Missing or incorrect FH3 handler at 0x$site (expected 0x$target)."
            }
        }
        Write-Host "PASS: x86 typed and catch-all handler addresses match the linker MAP."
    }
    foreach ($class in 'Twice','Square') {
        $table = SymbolAddress "??_7$class@@"
        $i = 0
        foreach ($method in 'apply','bias') {
            $site = ($table + $width * $i++).ToString('x')
            $target = (SymbolAddress "?$method@$class@@").ToString('x')
            $field = @($fields | Where-Object site -eq "0x$site")
            if ($field.Count -ne 1 -or $field[0].owner -ne ('0x' + $table.ToString('x')) -or
                $field[0].class -ne 'code' -or $field[0].value -ne "0x$target" -or
                $field[0].reason -ne 'msvc-vftable' -or $field[0].width -ne $width -or
                (-not $ToolDirectory -and $evidence -notmatch "\t0x$site\t$width\tsymbol\t8\tmsvc-vftable") -or
                $debug -notmatch ('\b' + $site + ':\s+' + $directive + '\s+(?:\$L_|FUN_)' + $target + '\b')) {
                throw "Missing or incorrect $class::$method slot at 0x$site (expected 0x$target)."
            }
        }
    }
    Write-Host "PASS: $arch MSVC /O2, four MAP-verified method pointers ($asm)"
}
