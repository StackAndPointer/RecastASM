# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$workspaceRoot = Split-Path -Parent $PSScriptRoot
$downloadDirectory = Join-Path $workspaceRoot ".tools\downloads"
$installDirectory = Join-Path $workspaceRoot ".tools\gtirb"
$archiveName = "ddisasm-1.9.5.win10.x86_64.zip"
$archivePath = Join-Path $downloadDirectory $archiveName
$downloadUrl = "https://download.grammatech.com/gtirb/files/windows-release/$archiveName"
$expectedHash = "8E24EBF26854BD30E10A793CAE57AF3859D1A058264BF1CB1456F096E4C44CCC"
$ddisasm = Join-Path $installDirectory "ddisasm\bin\ddisasm.exe"

New-Item -ItemType Directory -Force -Path $downloadDirectory | Out-Null
if (-not (Test-Path -LiteralPath $archivePath)) {
    Invoke-WebRequest -Uri $downloadUrl -OutFile $archivePath
}

$actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
if ($actualHash -ne $expectedHash) {
    throw "SHA-256 mismatch for $archiveName. Expected $expectedHash, got $actualHash."
}

New-Item -ItemType Directory -Force -Path $installDirectory | Out-Null
Expand-Archive -LiteralPath $archivePath -DestinationPath $installDirectory -Force
if (-not (Test-Path -LiteralPath $ddisasm)) {
    throw "DDisasm extraction did not produce the expected executable: $ddisasm"
}

& $ddisasm --version
if ($LASTEXITCODE -ne 0) {
    throw "The extracted DDisasm executable failed its version check."
}
