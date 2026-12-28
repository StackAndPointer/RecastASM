# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param([string]$Souffle, [string]$Output)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (!$Souffle) { $Souffle = Join-Path $root '.tools/ddisasm-native/sdk/bin/souffle.exe' }
$Souffle = (Resolve-Path -LiteralPath $Souffle).Path
if (!$Output) { $Output = Join-Path $root 'artifacts/feedback-scope' }
$Output = [IO.Directory]::CreateDirectory($Output).FullName
$oldPath = $env:PATH
$schedulePath = Join-Path $root 'third_party/ddisasm/src/passes/IncrementalSchedule.h'
$scheduleText = [IO.File]::ReadAllText($schedulePath)
$checkedSchedules = @{}
foreach ($match in [regex]::Matches(
    $scheduleText,
    'std::vector<std::string>\s+(?<arch>IA32|AMD64)\s*=\s*\{(?<body>.*?)\};',
    'Singleline'
)) {
    $checkedSchedules[$match.Groups['arch'].Value] = @(
        [regex]::Matches($match.Groups['body'].Value, '"([^"]+)"') |
            ForEach-Object { $_.Groups[1].Value }
    )
}
if (!$checkedSchedules.ContainsKey('IA32') -or !$checkedSchedules.ContainsKey('AMD64')) {
    throw 'Could not read both checked-in incremental Datalog schedules.'
}
$passSource = [IO.File]::ReadAllText((Join-Path $root 'third_party/ddisasm/src/passes/DatalogAnalysisPass.cpp'))
$cleanupBody = [regex]::Match($passSource, 'DependentRelations\s*=\s*\{(?<body>.*?)\};', 'Singleline')
if (!$cleanupBody.Success) { throw 'Could not read the checked-in relation invalidation set.' }
$cleanupRelations = @([regex]::Matches($cleanupBody.Groups['body'].Value, '"([^"]+)"') |
    ForEach-Object { $_.Groups[1].Value })

function Add-GeneratedAggregates($Cpp, $Distance) {
    # An independent Souffle invocation can number synthetic aggregates
    # differently. Use the compiled translation's relation references for them.
    foreach ($name in @($Distance.Keys | Where-Object { $_ -cmatch '^__agg_' })) {
        [void]$Distance.Remove($name)
    }
    $relationNames = @{}
    foreach ($match in [regex]::Matches($Cpp, 'addRelation\("([^"]+)", wrapper_(rel_\w+),')) {
        $relationNames[$match.Groups[2].Value] = $match.Groups[1].Value
    }
    $aggregates = foreach ($match in [regex]::Matches(
        $Cpp, '(?ms)^void Stratum_agg_\w+::run\([^\n]+\)\{\r?\n(.*?)(?=^void |^class |^struct )'
    )) {
        $body = $match.Groups[1].Value
        $body = [regex]::Replace($body, '(?ms)^void [^\r\n]+\r?\n', '')
        $accesses = @([regex]::Matches($body, '\b(rel_\w+)->(\w+)\(') |
            Where-Object { $_.Groups[2].Value -cnotin @('createContext', 'purge') })
        $writes = @($accesses | Where-Object { $_.Groups[2].Value -ceq 'insert' } |
            ForEach-Object { $relationNames[$_.Groups[1].Value] } | Sort-Object -Unique)
        if ($writes.Count -ne 1 -or $writes[0] -cnotmatch '^__agg_') {
            throw 'Unexpected generated Souffle aggregate writes.'
        }
        $reads = @($accesses | Where-Object { $_.Groups[2].Value -cne 'insert' } |
            ForEach-Object {
                $name = $relationNames[$_.Groups[1].Value]
                if (!$name) { throw "Unknown generated relation $($_.Groups[1].Value) in $($writes[0])." }
                $name
            } | Sort-Object -Unique)
        [pscustomobject]@{ Name = $writes[0]; Reads = $reads }
    }
    if (!$aggregates) { throw 'No generated aggregate strata were found.' }
    do {
        $changed = $false
        foreach ($aggregate in $aggregates) {
            if ($Distance.ContainsKey($aggregate.Name)) { continue }
            $inputs = @($aggregate.Reads | Where-Object { $Distance.ContainsKey($_) } |
                ForEach-Object { $Distance[$_] })
            if ($inputs.Count) {
                $Distance.Add($aggregate.Name, ($inputs | Measure-Object -Minimum).Minimum + 1)
                $changed = $true
            }
        }
    } while ($changed)
}

Push-Location (Join-Path $root 'third_party/ddisasm/src/datalog')
try {
    $env:PATH = "$(Split-Path -Parent $Souffle);$oldPath"
    foreach ($arch in 'IA32', 'AMD64') {
        $graph = & $Souffle main.dl "-MARCH_$arch" --preprocessor=mcpp.exe --show=precedence-graph-text
        if ($LASTEXITCODE) { throw "Souffle dependency graph failed for $arch." }
        $nodes = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new(
            [StringComparer]::Ordinal
        )
        foreach ($line in $graph) {
            if ($line -match '^\s*"([^"]+)" \[label = "[^"]+"\];\s*$') {
                $nodes.Add($Matches[1], [System.Collections.Generic.List[string]]::new())
            }
        }
        foreach ($line in $graph) {
            if ($line -match '^\s*"([^"]+)" -> "([^"]+)";\s*$') {
                if (!$nodes.ContainsKey($Matches[1]) -or !$nodes.ContainsKey($Matches[2])) {
                    throw "Unexpected Souffle graph edge: $line"
                }
                $nodes[$Matches[1]].Add($Matches[2])
            }
        }
        $distance = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
        $pending = [System.Collections.Generic.Queue[string]]::new()
        $distance.Add('known_code', 0)
        $pending.Enqueue('known_code')
        while ($pending.Count) {
            $relation = $pending.Dequeue()
            foreach ($consumer in $nodes[$relation]) {
                if ($distance.TryAdd($consumer, $distance[$relation] + 1)) {
                    $pending.Enqueue($consumer)
                }
            }
        }
        foreach ($required in 'basic_target', 'known_block', 'data_object_point') {
            if (!$distance.ContainsKey($required)) {
                throw "$arch graph did not include the expected consumer: $required"
            }
        }
        $cppArch = if ($arch -eq 'IA32') { 'x86_32' } else { 'x86_64' }
        $cppPath = Join-Path $root ".tools/ddisasm-native/ninja/src/souffle_disasm_$cppArch.cpp"
        $cpp = [IO.File]::ReadAllText($cppPath)
        Add-GeneratedAggregates $cpp $distance
        $dispatchStart = $cpp.IndexOf("::executeSubroutine(std::string name")
        $runStart = $cpp.IndexOf("::runFunction(std::string")
        $runEnd = $cpp.IndexOf("::run(){", $runStart)
        if ($dispatchStart -lt 0 -or $runStart -lt 0 -or $runEnd -lt 0) {
            throw "Could not inspect generated Souffle execution order for $arch."
        }
        $dispatch = $cpp.Substring($dispatchStart)
        $methodToStratum = @{}
        foreach ($match in [regex]::Matches(
            $dispatch, 'if \(name == "([^"]+)"\) \{\s*(stratum_[A-Za-z0-9_]+)\.run\(args, ret\);'
        )) { $methodToStratum[$match.Groups[2].Value] = $match.Groups[1].Value }
        $run = $cpp.Substring($runStart, $runEnd - $runStart)
        $ordered = [System.Collections.Generic.List[object]]::new()
        foreach ($match in [regex]::Matches($run, '(stratum_[A-Za-z0-9_]+)\.run\(args, ret\);')) {
            $method = $match.Groups[1].Value
            if (!$methodToStratum.ContainsKey($method)) {
                throw "Generated stratum '$method' has no callable Souffle name for $arch."
            }
            $name = $methodToStratum[$method]
            if ($distance.ContainsKey($name)) {
                $ordered.Add([pscustomobject]@{
                    Order = $ordered.Count
                    Stratum = $name
                    DependencyDistance = $distance[$name]
                })
            }
        }
        if (!$ordered.Where({ $_.Stratum -eq 'basic_target' })) {
            throw "Generated incremental schedule omitted basic_target for $arch."
        }
        $generatedSchedule = @($ordered | ForEach-Object { $_.Stratum })
        $ordered | Export-Csv -LiteralPath "$Output/$arch-strata.tsv" -Delimiter "`t" -NoTypeInformation
        $checkedSchedule = $checkedSchedules[$arch]
        if (($checkedSchedule -join "`n") -cne ($generatedSchedule -join "`n")) {
            $mismatch = 0
            while ($mismatch -lt [Math]::Min($checkedSchedule.Count, $generatedSchedule.Count) -and
                $checkedSchedule[$mismatch] -ceq $generatedSchedule[$mismatch]) { $mismatch++ }
            $expected = if ($mismatch -lt $checkedSchedule.Count) { $checkedSchedule[$mismatch] } else { '<end>' }
            $actual = if ($mismatch -lt $generatedSchedule.Count) { $generatedSchedule[$mismatch] } else { '<end>' }
            throw "Checked-in $arch schedule differs at $mismatch/$($checkedSchedule.Count): expected '$expected', generated '$actual' ($($generatedSchedule.Count) strata)."
        }
        $orderedNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($item in $ordered) { [void]$orderedNames.Add($item.Stratum) }
        $affectedRelations = $distance.Keys | Where-Object {
            $_ -cne 'known_code' -and !$orderedNames.Contains($_)
        } | Sort-Object -CaseSensitive
        $coveredRelations = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($name in $generatedSchedule) { [void]$coveredRelations.Add($name) }
        foreach ($name in $cleanupRelations) { [void]$coveredRelations.Add($name) }
        $uncovered = @($orderedNames | Where-Object { !$coveredRelations.Contains($_) }) +
            @($affectedRelations | Where-Object { !$coveredRelations.Contains($_) })
        if ($uncovered.Count) {
            throw "$arch known_code dependencies are absent from invalidation/recompute coverage: $($uncovered -join ', ')"
        }
        $affectedRelations | ForEach-Object { [pscustomobject]@{ Relation = $_ } } |
            Export-Csv -LiteralPath "$Output/$arch-relations.tsv" -Delimiter "`t" -NoTypeInformation
        @($nodes.Keys | Where-Object { $_ -cnotmatch '^__agg_' }) +
            @($distance.Keys | Where-Object { $_ -cmatch '^__agg_' }) |
            Sort-Object -CaseSensitive | ForEach-Object {
            [pscustomobject]@{
                Relation = $_
                DependsOnKnownCode = $distance.ContainsKey($_)
                Distance = if ($distance.ContainsKey($_)) { $distance[$_] } else { $null }
            }
        } | Export-Csv -LiteralPath "$Output/$arch.tsv" -Delimiter "`t" -NoTypeInformation
        Write-Output "$arch : $($ordered.Count) callable strata and $(@($affectedRelations).Count) derived relations depend on known_code"
    }
} finally {
    $env:PATH = $oldPath
    Pop-Location
}
