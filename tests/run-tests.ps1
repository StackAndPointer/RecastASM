# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true
$workspaceRoot = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $workspaceRoot "Cargo.toml"
$fixture = Join-Path $PSScriptRoot "fixtures\minimal.asm"
$testOutput = Join-Path $workspaceRoot "artifacts\tests\$([guid]::NewGuid().ToString('N'))"
$generatedProject = Join-Path $testOutput "generated"

. (Join-Path $PSScriptRoot "pe-headers.ps1")

cargo test --locked --all-targets --manifest-path $manifest
cargo run --locked --manifest-path $manifest --release --no-default-features --bin recastasm -- project $fixture `
    --out $generatedProject --arch x64 --subsystem console --entry RecastAsmTestEntry

pwsh -NoProfile -File (Join-Path $generatedProject "build.ps1") -Configuration Release

$executable = Join-Path $generatedProject "bin\Release\minimal-Recast.exe"
$pe = Read-RecastPeHeader $executable
if ($pe.Machine -ne 0x8664 -or $pe.Subsystem -ne 3 -or $pe.EntryRva -eq 0) {
    throw "Generated executable is not an x64 console PE with an entry point."
}

Write-Output "PASS: x64 MASM project generated and linked ($executable)"
