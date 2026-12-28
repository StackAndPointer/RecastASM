# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

[CmdletBinding()]
param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [switch]$StabilizeLayout
)

$ErrorActionPreference = "Stop"
$targetArch = "__RECASTASM_ARCH__"
$masm = "__RECASTASM_MASM__"

function Initialize-VsEnvironment {
    if ($env:VSCMD_ARG_TGT_ARCH -eq $targetArch -and (Get-Command $masm -ErrorAction SilentlyContinue)) {
        return
    }

    $vswhere = Join-Path ([Environment]::GetFolderPath("ProgramFilesX86")) `
        "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path -LiteralPath $vswhere)) {
        throw "vswhere.exe was not found. Install Visual Studio C++ build tools."
    }

    $installation = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($installation)) {
        throw "No Visual Studio installation with the C++ x86/x64 toolchain was found."
    }

    $devCmd = Join-Path $installation "Common7\Tools\VsDevCmd.bat"
    if (-not (Test-Path -LiteralPath $devCmd)) {
        throw "Visual Studio developer environment script was not found: $devCmd"
    }

    $command = 'call "' + $devCmd + '" -no_logo -arch=' + $targetArch + ' -host_arch=x64 >nul && set'
    $variables = & $env:ComSpec /d /s /c $command
    if ($LASTEXITCODE -ne 0) {
        throw "VsDevCmd.bat failed with exit code $LASTEXITCODE."
    }
    foreach ($line in $variables) {
        $separator = $line.IndexOf("=")
        if ($separator -gt 0) {
            [Environment]::SetEnvironmentVariable(
                $line.Substring(0, $separator), $line.Substring($separator + 1), "Process")
        }
    }

    if (-not (Get-Command $masm -ErrorAction SilentlyContinue)) {
        throw "$masm is unavailable after initializing the Visual Studio environment."
    }
}

Initialize-VsEnvironment

$cmake = Get-Command cmake.exe -ErrorAction SilentlyContinue
if (-not $cmake) {
    throw "CMake 3.26 or later is required."
}

function Stabilize-AssemblyLayout {
    if (Test-Path -LiteralPath "$PSScriptRoot/asm-parts.tsv" -PathType Leaf) {
        throw '-StabilizeLayout is not supported in split assembly projects.'
    }
    $sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot "src") -Filter "*.asm" -File)
    if ($sources.Count -ne 1) {
        return
    }
    $source = $sources[0].FullName
    if (-not (Select-String -LiteralPath $source -SimpleMatch -Pattern "__recastasm_layout_" -Quiet)) {
        return
    }

    $layoutDirectory = Join-Path $PSScriptRoot "build\layout"
    New-Item -ItemType Directory -Path $layoutDirectory -Force | Out-Null
    $object = Join-Path $layoutDirectory "layout.obj"
    $listing = Join-Path $layoutDirectory "layout.lst"
    $markerPattern = "^\s*(?<offset>[0-9A-Fa-f]+)\s+(?<marker>__recastasm_layout_[0-9A-Fa-f]+_(?<address>[0-9A-Fa-f]+))\s+LABEL\b"

    for ($pass = 1; $pass -le 8; $pass++) {
        Remove-Item -LiteralPath $object, $listing -Force -ErrorAction SilentlyContinue
        $arguments = @("/nologo", "/c", "/coff", "/Fo$object", "/Fl$listing")
        if ($targetArch -eq "x86") {
            $arguments += "/safeseh"
        }
        $arguments += $source
        & $masm @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "MASM layout probe failed on pass $pass."
        }

        $segment = ""
        $bases = @{}
        $records = [System.Collections.Generic.List[object]]::new()
        foreach ($line in [IO.File]::ReadLines($listing)) {
            if ($line -match "\b(?<name>_[A-Za-z0-9]+)\s+SEGMENT\b") {
                $segment = $Matches.name
                continue
            }
            if ($line -match "\b_[A-Za-z0-9]+\s+ENDS\b") {
                $segment = ""
                continue
            }
            if ($line -match $markerPattern) {
                $address = [Convert]::ToInt64($Matches.address, 16)
                if (-not $bases.ContainsKey($segment)) {
                    $bases[$segment] = $address
                }
                $records.Add([pscustomobject]@{
                    Marker = $Matches.marker
                    Segment = $segment
                    Actual = [Convert]::ToInt64($Matches.offset, 16)
                    Expected = $address - $bases[$segment]
                })
            }
        }
        if ($records.Count -eq 0) {
            return
        }

        $pads = @{}
        $cumulative = @{}
        foreach ($record in $records) {
            if (-not $cumulative.ContainsKey($record.Segment)) {
                $cumulative[$record.Segment] = 0
            }
            $needed = $record.Expected - $record.Actual
            if ($needed -lt $cumulative[$record.Segment]) {
                throw "Rebuilt layout is ahead of the original at $($record.Marker); automatic shrinking is not supported."
            }
            $delta = $needed - $cumulative[$record.Segment]
            if ($delta -gt 0) {
                $pads[$record.Marker] = [pscustomobject]@{
                    Count = [int64]$delta
                    Segment = $record.Segment
                }
                $cumulative[$record.Segment] = $needed
            }
        }
        if ($pads.Count -eq 0) {
            return
        }

        $lines = [IO.File]::ReadAllLines($source)
        $output = [System.Collections.Generic.List[string]]::new()
        foreach ($line in $lines) {
            foreach ($marker in @($pads.Keys)) {
                if ($line.Contains($marker)) {
                    $pad = $pads[$marker]
                    $count = $pad.Count
                    $fill = if ($pad.Segment -eq "_TEXT") {
                        "BYTE 0CCh DUP($count)"
                    } else {
                        "BYTE 0 DUP($count)"
                    }
                    $output.Add($fill)
                    break
                }
            }
            $output.Add($line)
        }
        [IO.File]::WriteAllLines($source, $output)
    }
    throw "Assembly layout did not stabilize after eight MASM passes."
}

if ($StabilizeLayout) { Stabilize-AssemblyLayout }

$generator = if (Get-Command ninja.exe -ErrorAction SilentlyContinue) {
    "Ninja"
} elseif (Get-Command nmake.exe -ErrorAction SilentlyContinue) {
    "NMake Makefiles"
} else {
    throw "Ninja or NMake was not found. Install Visual Studio CMake tools."
}

$buildDirectory = Join-Path $PSScriptRoot "build\$Configuration"
& $cmake.Source -S $PSScriptRoot -B $buildDirectory -G $generator `
    "-DCMAKE_BUILD_TYPE=$Configuration" "-DCMAKE_ASM_MASM_COMPILER=$masm" "-DCMAKE_LINKER=link.exe"
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

& $cmake.Source --build $buildDirectory --parallel
exit $LASTEXITCODE
