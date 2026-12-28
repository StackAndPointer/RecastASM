# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

function Read-RecastPeHeader {
    param([Parameter(Mandatory)] [string]$Path)

    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d) {
        throw "Invalid DOS header: $Path"
    }
    $pe = [BitConverter]::ToInt32($bytes, 0x3c)
    if ($pe -lt 64 -or $pe -gt ($bytes.Length - 24) -or
        [BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550) {
        throw "Invalid PE signature: $Path"
    }
    $optionalSize = [BitConverter]::ToUInt16($bytes, $pe + 20)
    $optional = $pe + 24
    if ($optionalSize -lt 96 -or ($optional + $optionalSize) -gt $bytes.Length) {
        throw "Invalid PE optional header: $Path"
    }
    $directory = switch ([BitConverter]::ToUInt16($bytes, $optional)) {
        0x10b { $optional + 96 }
        0x20b { $optional + 112 }
        default { throw "Unsupported PE optional-header magic: $Path" }
    }
    if (($directory + 32) -gt ($optional + $optionalSize) -or
        [BitConverter]::ToUInt32($bytes, $directory - 4) -lt 4) {
        throw "PE data directories are missing: $Path"
    }
    [pscustomobject]@{
        Machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
        Subsystem = [BitConverter]::ToUInt16($bytes, $optional + 68)
        EntryRva = [BitConverter]::ToUInt32($bytes, $optional + 16)
        ImportSize = [BitConverter]::ToUInt32($bytes, $directory + 12)
        ResourceSize = [BitConverter]::ToUInt32($bytes, $directory + 20)
        ExceptionSize = [BitConverter]::ToUInt32($bytes, $directory + 28)
    }
}
