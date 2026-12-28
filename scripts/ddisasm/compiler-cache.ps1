# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
$native = Join-Path $PSScriptRoot '..\..\.tools\ddisasm-native'
$native = [IO.Path]::GetFullPath($native)
$package = 'ccache-4.14.4-windows-x86_64'
$ccache = Join-Path $native "$package\ccache.exe"
if (-not (Test-Path -LiteralPath $ccache)) {
    $archive = Join-Path $native "$package.zip"
    [IO.Directory]::CreateDirectory($native) | Out-Null
    Invoke-WebRequest "https://github.com/ccache/ccache/releases/download/v4.14.4/$package.zip" -OutFile $archive
    if ((Get-FileHash $archive).Hash -ne 'E3084BD3660319DD27D561EDB95E33A926B11CA1617985EA50ED8A2EC24FE80E') {
        throw "Unexpected ccache archive checksum: $archive"
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $native -Force
}
$env:CCACHE_DIR = Join-Path $native 'ccache'

function Build-CachedExe([string]$Source, [string]$Base, [string[]]$Options, [string[]]$LinkOptions = @()) {
    # Keep /Fo stable across per-test artifact directories and isolate parallel runs.
    $objectDir = Join-Path $native "objects\$env:VSCMD_ARG_TGT_ARCH"
    [IO.Directory]::CreateDirectory($objectDir) | Out-Null
    $object = Join-Path $objectDir "$([IO.Path]::GetFileNameWithoutExtension($Source)).obj"
    $lock = [Threading.Mutex]::new($false, "Local\RecastASM-$env:VSCMD_ARG_TGT_ARCH-$([IO.Path]::GetFileName($object))")
    try {
        try { $null = $lock.WaitOne() } catch [Threading.AbandonedMutexException] {}
        try {
            & $ccache cl.exe @Options /c "/Fo$object" $Source
            Copy-Item -LiteralPath $object -Destination "$Base.obj" -Force
        } finally { $lock.ReleaseMutex() }
    } finally { $lock.Dispose() }
    & link.exe /nologo "/OUT:$Base.exe" "$Base.obj" @LinkOptions
}
