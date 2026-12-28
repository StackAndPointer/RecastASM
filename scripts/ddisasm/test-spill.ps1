# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputExe,
    [ValidateSet('Compare','Spill','CompareWriteback')][string]$Mode = 'Compare',
    [string]$ScratchDirectory,
    [ValidateRange(1, 64)][int]$Threads = 2,
    [switch]$MappedIndex,
    [ValidateRange(0, 1048576)][int]$IndexWorkingMiB = 3072,
    [ValidateRange(0, 1048576)][int]$LimitMiB = 0,
    [ValidateRange(0, 1048576)][int]$WorkingLimitMiB = 0,
    [ValidateRange(0, 1048576)][int]$MinFreeMiB = 0,
    [ValidateRange(0, 1048576)][int]$MinDiskMiB = 0
)
$ErrorActionPreference = 'Stop'
if ($Mode -eq 'CompareWriteback' -and !$IndexWorkingMiB) { throw 'CompareWriteback needs a positive -IndexWorkingMiB.' }
if ($Mode -eq 'CompareWriteback' -or $PSBoundParameters.ContainsKey('IndexWorkingMiB')) { $MappedIndex = $true }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$tool = "$root/target/release/ddisasm/ddisasm.exe"
$exe = (Get-Item -LiteralPath $InputExe).FullName
if (!$ScratchDirectory) { $ScratchDirectory = Join-Path $root 'artifacts' }
$scratch = [IO.Path]::GetFullPath($ScratchDirectory, (Get-Location).ProviderPath)
$out = [IO.Directory]::CreateDirectory((Join-Path $scratch "spill-$([guid]::NewGuid().ToString('N'))")).FullName
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($out))
Write-Host $out
$modes = if ($Mode -eq 'Spill') { 1 } else { 0,1 }
foreach ($variant in $modes) {
    $spill = [int]($variant -or $Mode -eq 'CompareWriteback')
    $mapped = $spill -and $MappedIndex
    $targetMiB = if ($mapped -and $variant) { $IndexWorkingMiB } else { 0 }
    $dir = [IO.Directory]::CreateDirectory("$out/$variant").FullName
    $opts = [Diagnostics.ProcessStartInfo]::new($tool)
    $opts.UseShellExecute = $false
    $opts.CreateNoWindow = $true
    $opts.RedirectStandardError = $true
    $opts.WorkingDirectory = $dir
    $opts.Environment['DDISASM_SPILL_FACTS'] = "$spill"
    $opts.Environment['DDISASM_MAPPED_INDEX'] = if ($mapped) { '1' } else { '0' }
    $opts.Environment['DDISASM_INDEX_WORKING_MIB'] = "$targetMiB"
    foreach ($arg in '--threads',"$Threads",'--ir','out.gtirb','--msvc-structures','fields.tsv',$exe) {
        $opts.ArgumentList.Add($arg)
    }
    $log = [IO.FileStream]::new("$dir/ddisasm.log", [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::Read, 1)
    $p = [Diagnostics.Process]::Start($opts)
    $copy = $p.StandardError.BaseStream.CopyToAsync($log)
    $peak = $loadPeak = $loadWorking = $disk = $working = 0L
    $reason = $null
    $minFree = $null
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $nextCheck = 0
    try {
        while (!$p.WaitForExit(100)) {
            $p.Refresh()
            if ($p.HasExited) { break }
            $peak = [Math]::Max([long]$peak, $p.PeakPagedMemorySize64)
            $working = [Math]::Max([long]$working, $p.PeakWorkingSet64)
            if ($clock.ElapsedMilliseconds -ge $nextCheck) {
                $nextCheck = $clock.ElapsedMilliseconds + 1000
                if ($MinFreeMiB) {
                    $available = (Get-CimInstance Win32_OperatingSystem -Property FreePhysicalMemory).FreePhysicalMemory * 1KB
                    if ($null -eq $minFree -or $minFree -gt $available) { $minFree = $available }
                    if ($available -lt $MinFreeMiB * 1MB) { $reason = 'AvailablePhysical' }
                }
                if ($MinDiskMiB -and $drive.AvailableFreeSpace -lt $MinDiskMiB * 1MB) { $reason = 'AvailableDisk' }
            }
            # Directory listings do not reliably report the sizes of open file mappings.
            if (!$loadPeak) {
                $bytes = (Get-ChildItem -LiteralPath $dir -Filter 'ddisasm-*.facts.tmp' | Measure-Object Length -Sum).Sum
                $disk = [Math]::Max($disk, [long]$bytes)
            }
            if ($loadPeak -eq 0 -and (Select-String -LiteralPath "$dir/ddisasm.log" -Pattern 'compute' -Quiet)) {
                $loadPeak = $peak
                $loadWorking = $working
            }
            if ($LimitMiB -and $peak -gt $LimitMiB * 1MB) { $reason = 'Private' }
            if ($WorkingLimitMiB -and $working -gt $WorkingLimitMiB * 1MB) { $reason = 'WorkingSet' }
            if ($reason) {
                $p.Kill()
                $p.WaitForExit()
                break
            }
        }
        $copy.GetAwaiter().GetResult() | Out-Null
        $log.Flush()
        $summary = Select-String -LiteralPath "$dir/ddisasm.log" -Pattern 'index cache: peak (\d+) bytes, (\d+) bytes still mapped'
        $writer = Select-String -LiteralPath "$dir/ddisasm.log" -Pattern 'index cache: target (\d+) MiB, (\d+) writeback ranges'
        $disabled = Select-String -LiteralPath "$dir/ddisasm.log" -Pattern 'index cache: writeback disabled' -Quiet
        $stats = [ordered]@{
            Threads=$Threads
            Spill=$spill
            MappedIndex=$mapped
            IndexWorkingMiB=$targetMiB
            WritebackRanges=if ($writer) { [long]$writer.Matches[0].Groups[2].Value }
            WritebackFailed=[bool]$disabled
            PeakPrivate=$peak
            PeakWorkingSet=$working
            LoadPeak=$loadPeak
            LoadPeakWorkingSet=$loadWorking
            PeakFactFileBytes=$disk
            PeakMappedBytes=if ($summary) { [long]$summary.Matches[0].Groups[1].Value }
            MinAvailablePhysical=$minFree
            StoppedAtLimit=($null -ne $reason)
            StopReason=$reason
            ExitCode=$p.ExitCode
            Seconds=($p.ExitTime-$p.StartTime).TotalSeconds
        }
        $stats | ConvertTo-Json | Tee-Object -FilePath "$dir/stats.json"
        if ($p.ExitCode -ne 0 -and !$reason) { throw "DDisasm failed: $dir/ddisasm.log" }
        if ($mapped -and !$reason -and (!$summary -or $summary.Matches[0].Groups[2].Value -ne '0')) {
            throw "Index mapping was not enabled or not fully released: $dir/ddisasm.log"
        }
        if ($mapped -and !$reason -and ($disabled -or !$writer -or [int]$writer.Matches[0].Groups[1].Value -ne $targetMiB)) {
            throw "Index writer configuration or I/O failure: $dir/ddisasm.log"
        }
        if (!$reason -and $Mode -eq 'CompareWriteback' -and ([bool]$stats.WritebackRanges -ne [bool]$variant)) {
            throw "Unexpected writeback activity. Use a smaller -IndexWorkingMiB or a larger input: $dir/ddisasm.log"
        }
    } finally {
        if (!$p.HasExited) { $p.Kill(); $p.WaitForExit() }
        $log.Dispose()
        $p.Dispose()
    }
    if (Get-ChildItem -LiteralPath $dir -Filter 'ddisasm-*.tmp') { throw 'Leaked cache files' }
    if ($reason) {
        Write-Warning "Stopped at $reason limit; analysis incomplete."
        return
    }
    if ($spill -and !(Select-String -LiteralPath "$dir/ddisasm.log" -Pattern 'bytes replayed and released' -Quiet)) {
        throw 'No evidence of spill and replay'
    }
}
if ($Mode -ne 'Spill') {
    if ((Get-FileHash "$out/0/fields.tsv").Hash -ne (Get-FileHash "$out/1/fields.tsv").Hash) {
        throw 'MSVC structure mismatch'
    }
    $old = $env:PYTHONPATH
    $oldHome = $env:PYTHONHOME
    try {
        $env:PYTHONHOME = $null
        if (Test-Path "$root/.tools/py-gtirb") { $env:PYTHONPATH = "$root/.tools/py-gtirb;$old" }
        & py -3 "$PSScriptRoot/compare-ir.py" --same-ir "$out/0/out.gtirb" "$out/1/out.gtirb"
        if ($LASTEXITCODE) { throw 'GTIRB comparison failed' }
    } finally {
        $env:PYTHONPATH = $old
        $env:PYTHONHOME = $oldHome
    }
    Write-Host 'PASS: same MSVC structures and GTIRB snapshots.'
}
