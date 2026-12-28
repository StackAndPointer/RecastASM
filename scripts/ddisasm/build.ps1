# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$Compatibility,
    [string[]]$CMakeArgs = @(),
    [ValidateRange(1, 64)][int]$Jobs = 1
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source = Join-Path $root "third_party\ddisasm"
$PSNativeCommandUseErrorActionPreference = $true
. "$PSScriptRoot\enter-msvc.ps1"
. "$PSScriptRoot\compiler-cache.ps1"

if (-not $Compatibility) {
    $build = Join-Path $native 'ninja'
    $bin = Join-Path $root 'target/release/ddisasm'
    $sdk = Join-Path $native 'sdk'
    $bundle = Join-Path $native 'gtirb-pprinter'
    $localArgs = @(
        '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', "-DCMAKE_CXX_COMPILER_LAUNCHER=$ccache",
        "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE=$bin", '-DCMAKE_EXE_LINKER_FLAGS_RELEASE=/INCREMENTAL:NO'
    )
    $useSdk = Test-Path "$sdk\bin\souffle.exe"
    if ($useSdk) {
        $env:PATH = "$sdk\bin;$bundle\bin;$env:PATH"
        $localArgs += @(
            "-DDDISASM_WINDOWS_SDK=$bundle",
            "-DCMAKE_PREFIX_PATH=$sdk;$native\LIEF-0.16.6-win64", "-DSOUFFLE=$sdk\bin\souffle.exe",
            "-DBoost_INCLUDE_DIR=$native\boost_1_69_0", '-DBoost_USE_STATIC_LIBS=ON',
            '-DBoost_NO_BOOST_CMAKE=ON', '-DCMAKE_CXX_FLAGS=/EHsc /utf-8 /DBOOST_ALL_NO_LIB /DBOOST_UUID_FORCE_AUTO_LINK'
        )
        foreach ($component in 'filesystem','program_options','system') {
            $localArgs += "-DBoost_$($component.ToUpperInvariant())_LIBRARY_RELEASE=$sdk\lib\libboost_$component.lib"
        }
    }
    & cmake -S $source -B $build @localArgs -DDDISASM_ARM_32=OFF -DDDISASM_ARM_64=OFF `
        -DDDISASM_MIPS_32=OFF -DDDISASM_ENABLE_TESTS=OFF @CMakeArgs
    if ($LASTEXITCODE) { throw 'DDisasm configuration failed.' }
    $prefix = Select-String -LiteralPath "$build\CMakeFiles\rules.ninja" -Pattern '^msvc_deps_prefix = (.+)$'
    if ($prefix) { $env:CCACHE_MSVC_DEP_PREFIX = $prefix.Matches[0].Groups[1].Value.TrimEnd() }
    & cmake --build $build --config Release --target ddisasm --parallel $Jobs
    if ($LASTEXITCODE) { throw 'DDisasm compilation failed.' }
    Copy-Item -LiteralPath "$source/LICENSE.txt" -Destination "$bin/LICENSE-DDisasm.txt"
    if ($useSdk) {
        $runtime = Get-ChildItem -LiteralPath "$bundle\bin" -File | Where-Object {
            $_.Extension -eq '.dll' -or $_.Name -in 'gtirb-layout.exe','gtirb-pprinter.exe'
        }
        & cmake -E copy_if_different $runtime.FullName $bin
        if ($LASTEXITCODE) { throw 'DDisasm runtime copy failed.' }
        & "$bin/ddisasm.exe" --version
    }
    & $ccache --show-stats
    return
}
$out = Join-Path $root ".tools\ddisasm-msvc"
[IO.Directory]::CreateDirectory($out) | Out-Null
Build-CachedExe "$PSScriptRoot\pe-hints.cpp" "$out\msvc-hints" @('/nologo','/O2','/W4','/WX','/EHsc','/std:c++17')
