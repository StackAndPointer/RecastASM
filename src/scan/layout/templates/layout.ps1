# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
param([ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Name = 'Rebuilt')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$target = '__RECASTASM_ARCH__'
$masm = '__RECASTASM_MASM__'
$relayout = __RECASTASM_LEAF__
if ($env:VSCMD_ARG_TGT_ARCH -ne $target -or !(Get-Command $masm -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    Import-Module "$vs/Common7/Tools/Microsoft.VisualStudio.DevShell.dll"
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments "-arch=$target -host_arch=x64 -no_logo"
}
$dir = [IO.Directory]::CreateDirectory("$PSScriptRoot/build").FullName
$src = "$PSScriptRoot/code.asm"
$key = (Get-FileHash -LiteralPath $src).Hash
$state = "$dir/code.sha256"
$dll = "$dir/code.dll"
if (!(Test-Path $state) -or !(Test-Path $dll) -or (Get-Content $state) -ne $key) {
    $flags = @(if ($target -eq 'x86') { '/coff' })
    & $masm /nologo /c @flags "/Fo$dir/code.obj" $src
    & link.exe /nologo /dll /noentry /nodefaultlib /fixed /incremental:no /opt:noref /manifest:no "/out:$dll" "$dir/code.obj"
    $key | Set-Content $state
}
function Get-Sections([byte[]]$Bytes) {
    $pe = [BitConverter]::ToInt32($Bytes,60)
    $count = [BitConverter]::ToUInt16($Bytes,$pe+6)
    $table = $pe + 24 + [BitConverter]::ToUInt16($Bytes,$pe+20)
    for ($i = 0; $i -lt $count; $i++) {
        $p = $table + $i * 40
        [pscustomobject]@{
            Code = ([BitConverter]::ToUInt32($Bytes,$p+36) -band 0x20000000) -ne 0
            Size = [BitConverter]::ToUInt32($Bytes,$p+16)
            Offset = [BitConverter]::ToUInt32($Bytes,$p+20)
            Rva = [BitConverter]::ToUInt32($Bytes,$p+12)
            Used = [BitConverter]::ToUInt32($Bytes,$p+8)
        }
    }
}
$headers = [IO.File]::ReadAllBytes("$PSScriptRoot/headers.bin")
$linked = [IO.File]::ReadAllBytes($dll)
$text = @(Get-Sections $linked | Where-Object Code)
if ($text.Count -ne 1) { throw 'Unexpected linked code layout.' }
$cursor = 0
$firstRva = $null
$output = [IO.MemoryStream]::new()
try {
    $output.Write($headers)
    foreach ($section in Get-Sections $headers) {
        if (!$section.Size) { continue }
        $output.Position = $section.Offset
        if ($section.Code) {
            if ($relayout) {
                $firstRva ??= $section.Rva
                $cursor = $section.Rva - $firstRva
            }
            if ($cursor + $section.Size -gt $text[0].Used) { throw 'Truncated linked code.' }
            $output.Write($linked, $text[0].Offset + $cursor, $section.Size)
            $cursor += $section.Size
        } else {
            $data = [IO.File]::ReadAllBytes("$PSScriptRoot/data-$($section.Offset).bin")
            if ($data.Length -ne $section.Size) { throw 'Data section size mismatch.' }
            $output.Write($data)
        }
    }
    if ($cursor -ne $text[0].Used) { throw 'Assembly changed code size; fixed layout requires equal lengths.' }
    $pe = [BitConverter]::ToInt32($headers,60)
    $coff = [BitConverter]::ToUInt32($headers,$pe+12)
    if ($coff) {
        $tables = [IO.File]::ReadAllBytes("$PSScriptRoot/coff.bin")
        $strings = 18L * [BitConverter]::ToUInt32($headers,$pe+16)
        if ($coff -lt $output.Length -or $strings + 4 -gt $tables.Length -or
            $strings + [BitConverter]::ToUInt32($tables,$strings) -ne $tables.Length) {
            throw 'Invalid COFF symbol or string table.'
        }
        $output.Position = $coff
        $output.Write($tables)
    }
    $bin = [IO.Directory]::CreateDirectory("$PSScriptRoot/bin/Release").FullName
    [IO.File]::WriteAllBytes("$bin/$Name.exe",$output.ToArray())
} finally { $output.Dispose() }
