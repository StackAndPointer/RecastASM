# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('x86','x64')][string[]]$Architecture = @('x86','x64'),
    [string]$ReleaseZip
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root "artifacts/tests/layout-$([guid]::NewGuid().ToString('N'))"
Write-Output "Test directory: $out"
$bin = Join-Path $root 'target/release'
if ($ReleaseZip) {
    $root = $bin = Join-Path $out 'Release package'
    Expand-Archive -LiteralPath $ReleaseZip -DestinationPath $root
    $files = Get-ChildItem -LiteralPath $root -Recurse -File -Force
    if (@($files.Extension -eq '.exe').Count -ne 4 -or @($files.Extension -eq '.dll').Count -ne 5 -or
        $files.Extension -match '^\.(ps1|bat|cmd|cpp|pdb|obj|lib|d)$') {
        throw 'Unexpected release binaries, scripts, source files or build artifacts.'
    }
    foreach ($file in 'recastasm.exe','recastasm-gui.exe','ddisasm/ddisasm.exe','ddisasm/gtirb-pprinter.exe','msdia140.dll',
        'README.md','docs/USAGE.md','docs/OPTIONS.md','licenses/DDisasm.txt','licenses/THIRD-PARTY-NOTICES.txt',
        'licenses/Microsoft-DIA.txt','licenses/RUST-NOTICES.txt') {
        if (!(Test-Path -LiteralPath "$root/$file" -PathType Leaf)) { throw "Missing release file: $file" }
    }
}
$recast = Join-Path $bin 'recastasm.exe'
. "$PSScriptRoot/ddisasm/enter-msvc.ps1"
foreach ($conflict in @(
    @('--mode','leaf','--cache-only'),
    @('--mode','fixed-layout','--cache-only'),
    @('--mode','fixed-layout','--functions-per-asm','1'),
    @('--mode','leaf','--index-working-mib','0'),
    @('--mode','auto','--incremental-ddisasm'),
    @('--functions-per-asm','1'),
    @('--mode','relocatable','--incremental-ddisasm','--cache-only'),
    @('--scan-only','--project-only'),
    @('--mode','relocatable','--functions-per-asm','1','--scan-only')
)) {
    try {
        & $recast rebuild "$out/missing.exe" --out "$out/conflict" @conflict
        throw 'Conflicting mode options were accepted'
    } catch [System.Management.Automation.NativeCommandExitException] {
        if ($_.Exception.ExitCode -ne 2) { throw }
    }
}
function Assert-Exit([string]$Path, [int]$Code) {
    $p = Start-Process -FilePath $Path -WindowStyle Hidden -PassThru
    try {
        if (!$p.WaitForExit(5000)) { $p.Kill(); throw "Timeout: $Path" }
        if ($p.ExitCode -ne $Code) { throw "$Path returned $($p.ExitCode), expected $Code" }
    } finally { $p.Dispose() }
}

function Build-Fixture([string]$Base, [string]$Source, [string]$Arch, [string[]]$Libraries = @()) {
    $ml = "$env:VCToolsInstallDir/bin/Hostx64/$Arch"
    Set-Content -LiteralPath "$Base.asm" -Value $Source -Encoding ascii
    if ($Arch -eq 'x86') {
        & "$ml/ml.exe" /nologo /c /coff /safeseh "/Fo$Base.obj" "$Base.asm"
    } else {
        & "$ml/ml64.exe" /nologo /c "/Fo$Base.obj" "$Base.asm"
    }
    & "$ml/link.exe" /nologo /Brepro /entry:testStart /subsystem:console /nodefaultlib /manifest:no "/out:$Base.exe" "$Base.obj" @Libraries
    Assert-Exit "$Base.exe" 37
}

function Test-AnalysisThreads([string]$Directory) {
    foreach ($threads in 1,3) {
        $run = "$Directory/threads-$threads"
        & $recast rebuild "$Directory/input.exe" --out $run --mode relocatable --no-cache --threads $threads
        $report = Get-Content -LiteralPath "$run/rebuild.json" -Raw | ConvertFrom-Json
        $manifest = Get-Content -LiteralPath "$run/pass-1/export-manifest.json" -Raw | ConvertFrom-Json
        $log = Get-Content -LiteralPath "$run/pass-1/ddisasm.log" -Raw
        if ($report.DDisasmThreads -ne $threads -or $manifest.Settings.Threads -ne $threads -or
            $manifest.CacheHit -or $log -notmatch "Datalog threads: requested $threads, OpenMP workers $threads\b") {
            throw "DDisasm did not start with the requested number of workers: $threads"
        }
        Assert-Exit "$run/project/bin/Release/Rebuilt.exe" 37
    }
    Write-Output 'PASS: 1 and 3 DDisasm workers; both rebuilt executables return 37'
}

function Test-RelocatableUnwind([string]$Directory) {
    $fixture = "$Directory/unwind"
    $source = @'
EXTERN __imp_RtlLookupFunctionEntry:QWORD
_TEXT SEGMENT
PUBLIC testStart
testStart PROC FRAME
    sub rsp, 56
    .allocstack 56
    .endprolog
    lea rcx, testStart
    lea rdx, [rsp+32]
    xor r8d, r8d
    call QWORD PTR [__imp_RtlLookupFunctionEntry]
    test rax, rax
    jz no_unwind
    mov rdx, [rsp+32]
    mov ecx, DWORD PTR [rax+8]
    movzx eax, BYTE PTR [rdx+rcx+1]
    cmp al, BYTE PTR [rdx+rcx+4]
    jne no_unwind
    cmp al, 4
    je succeeded
    cmp al, 7
    jne no_unwind
succeeded:
    mov eax, 37
    jmp fixture_ret
no_unwind:
    mov eax, 99
fixture_ret:
    add rsp, 56
    ret
testStart ENDP
BYTE 0CCh
_TEXT ENDS
END
'@
    Build-Fixture $fixture $source x64 @('ntdll.lib')
    $out = "$Directory/reloc-unwind"
    & $recast rebuild "$fixture.exe" --mode relocatable --out $out --threads 2
    $report = Get-Content -LiteralPath "$out/rebuild.json" -Raw | ConvertFrom-Json
    if ($report.RebuiltUnwindRows -ne 1) { throw 'Missing validated exception directory.' }
    $project = "$out/project"
    $exe = "$project/bin/Release/Rebuilt.exe"
    Assert-Exit $exe 37
    $asm = "$project/src/unwind.debug.asm"
    $original = [IO.File]::ReadAllText($asm)
    # Move the instruction that changes RSP. Both metadata bytes must follow.
    $edited = $original -replace '(?im)^([ \t]+sub[ \t]+RSP,56[ \t]*\r?)$', "    BYTE 3 DUP(090h)`n`$1"
    if ($original -ceq $edited) { throw 'No prologue edit point found.' }
    try {
        [IO.File]::WriteAllText($asm, $edited)
        & pwsh -NoProfile -File "$project/build.ps1"
        Assert-Exit $exe 37
        $dumpbin = "$env:VCToolsInstallDir/bin/Hostx64/x64/dumpbin.exe"
        $dump = (& $dumpbin /unwindinfo $exe) -join "`n"
        if ($dump -notmatch 'Size of prologue: 0x07' -or $dump -notmatch '07: ALLOC_SMALL') {
            throw 'Unwind prologue or opcode offset did not follow the inserted bytes.'
        }
    } finally {
        [IO.File]::WriteAllText($asm, $original)
    }
    Write-Output 'PASS: relocatable x64 unwind lookup and prologue offset changes'
}

function Test-ExportCache([string]$Directory) {
    $localAppData = $env:LOCALAPPDATA
    $env:LOCALAPPDATA = "$Directory/cache-profile"
    try {
        $inputExe = "$Directory/input.exe"
        $miss = "$Directory/export-miss"
        try {
            & $recast export $inputExe --out $miss --debug-listing --cache-only
            throw 'Cache-only export accepted an empty cache.'
        } catch [System.Management.Automation.NativeCommandExitException] {
            if ($_.Exception.ExitCode -ne 1 -or (Test-Path -LiteralPath "$miss/ddisasm.log")) { throw }
        }
        & $recast export $inputExe --out "$Directory/export-plain"
        & $recast export $inputExe --out "$Directory/export-debug" --debug-listing
        $printed = Get-Content -LiteralPath "$Directory/export-debug/export-manifest.json" -Raw | ConvertFrom-Json
        if (!$printed.CacheHit -or $printed.DebugCacheHit) { throw 'Expected only a base export cache hit.' }
        $hit = "$Directory/export-hit"
        & $recast export $inputExe --out $hit --debug-listing --cache-only
        $report = Get-Content -LiteralPath "$hit/export-manifest.json" -Raw | ConvertFrom-Json
        if (!$report.CacheHit -or !$report.DebugCacheHit) { throw 'Expected two cache hits.' }
        if ((Get-FileHash -LiteralPath "$hit/input.debug.asm").Hash -ne
            (Get-FileHash -LiteralPath "$Directory/export-debug/input.debug.asm").Hash) {
            throw 'Cached debug MASM differs from the printer output.'
        }
    } finally {
        $env:LOCALAPPDATA = $localAppData
    }
    Write-Output 'PASS: native export, cache-only rejection and separate MASM debug cache'
}

function Test-Edit([string]$Project, [string]$Assembly, [string]$Original, [string]$Edited) {
    $exe = "$Project/bin/Release/Rebuilt.exe"
    try {
        [IO.File]::WriteAllText($Assembly, $Edited)
        & pwsh -NoProfile -File "$Project/build.ps1"
        Assert-Exit $exe 42
    } finally {
        [IO.File]::WriteAllText($Assembly, $Original)
    }
    & pwsh -NoProfile -File "$Project/build.ps1"
    Assert-Exit $exe 37
}

function Test-ProjectOnly([string]$InputExe, [string]$Run, [string]$Mode, [string]$Backend) {
    $splitArgs = if ($Mode -eq 'relocatable') { @('--functions-per-asm', '1') } else { @() }
    & $recast rebuild $InputExe --out $Run --mode $Mode --project-only @splitArgs
    $report = Get-Content -LiteralPath "$Run/rebuild.json" -Raw | ConvertFrom-Json
    $exe = "$Run/project/bin/Release/Rebuilt.exe"
    if ($report.Project -cne 'project' -or $report.Backend -cne $Backend -or
        !$report.Assembly -or !(Test-Path -LiteralPath "$Run/$($report.Assembly)" -PathType Leaf) -or
        $report.OutputSha256 -or (Test-Path -LiteralPath $exe)) {
        throw "Unexpected project-only artifacts: $Mode"
    }
    if ($Mode -eq 'relocatable' -and $report.AssemblyFragments -ne 2) {
        throw 'Project-only assembly fragments are missing.'
    }
    & pwsh -NoProfile -File "$Run/project/build.ps1"
    Assert-Exit $exe 37
    Write-Output "PASS: $Mode project-only artifacts and standalone build"
}

function Test-PdbSplit([string]$Directory) {
    if (!(Test-Path -LiteralPath "$bin/msdia140.dll" -PathType Leaf)) {
        Write-Warning 'Skipping PDB fixture in a CLI-only build. Run the full Release build to test PDB.'
        return
    }
    $fixture = [IO.Directory]::CreateDirectory("$Directory/pdb-fixture").FullName
    $cl = "$env:VCToolsInstallDir/bin/Hostx64/x86/cl.exe"
    $link = "$env:VCToolsInstallDir/bin/Hostx64/x86/link.exe"
    Set-Content -LiteralPath "$fixture/entry.c" -Encoding ascii -Value @'
int readValue(void);
int testStart(void) { return readValue(); }
'@
    Set-Content -LiteralPath "$fixture/value.c" -Encoding ascii -Value @'
int readValue(void) { return 37; }
'@
    foreach ($source in 'entry','value') {
        & $cl /nologo /c /Od /Z7 /GS- /Zl "/Fo$fixture/$source.obj" "$fixture/$source.c"
    }
    & $link /nologo /debug:full /pdbaltpath:fixture.pdb /incremental:no /entry:testStart /subsystem:console `
        /nodefaultlib /manifest:no "/out:$fixture/fixture.exe" "/pdb:$fixture/fixture.pdb" "$fixture/entry.obj" "$fixture/value.obj"
    Assert-Exit "$fixture/fixture.exe" 37

    $run = "$fixture/assisted"
    & $recast rebuild "$fixture/fixture.exe" --out $run --mode relocatable --pdb "$fixture/fixture.pdb" --functions-per-asm 1
    $report = Get-Content -LiteralPath "$run/rebuild.json" -Raw | ConvertFrom-Json
    $index = @(Import-Csv -LiteralPath "$run/project/asm-parts.tsv" -Delimiter "`t")
    $sources = @($index | Where-Object PdbSource | ForEach-Object { [IO.Path]::GetFileName($_.PdbSource) })
    if ('entry.c' -notin $sources -or 'value.c' -notin $sources -or $report.PdbGroupedProcedures -lt 2) {
        throw 'Missing PDB source groups.'
    }
    Assert-Exit "$run/project/bin/Release/Rebuilt.exe" 37

    try {
        & $recast rebuild "$Directory/input.exe" --out "$fixture/mismatch" --pdb "$fixture/fixture.pdb" --scan-only 2>&1 | Out-Null
        throw 'PDB accepted for an unrelated EXE.'
    } catch [System.Management.Automation.NativeCommandExitException] {
        if ($_.Exception.ExitCode -ne 1) { throw }
    }
    Write-Output 'PASS: x86 matched PDB source groups and rejection for an unrelated EXE'
}

foreach ($arch in $Architecture) {
    $dir = [IO.Directory]::CreateDirectory("$out/$arch").FullName
    $preamble = $reserve = $release = ''
    if ($arch -eq 'x86') {
        $preamble = ".686`n.model flat, C"
    } else {
        $reserve = 'sub rsp, 28h'
        $release = 'add rsp, 28h'
    }
    $source = @"
$preamble
.data
fixtureValue DWORD 37
.code
PUBLIC testStart
testStart PROC
    $reserve
    call readValue
    $release
    ret
testStart ENDP
readValue PROC
    mov eax, fixtureValue
    ret
readValue ENDP
END
"@
    Build-Fixture "$dir/input" $source $arch
    $auto = "$dir/auto"
    & $recast rebuild "$dir/input.exe" --out $auto
    $autoReport = Get-Content -LiteralPath "$auto/rebuild.json" -Raw | ConvertFrom-Json
    if ($autoReport.LayoutMode -cne 'FixedLayout' -or $autoReport.Backend -cne 'Layout' -or
        $autoReport.VerifiedSections -lt 2 -or $autoReport.Passes.Count -ne 0) {
        throw "Default mode did not use verified fixed layout for $arch."
    }
    Assert-Exit "$auto/project/bin/Release/Rebuilt.exe" 37
    if ($arch -eq 'x64') { Test-AnalysisThreads $dir }
    if ($arch -eq 'x86') { Test-ExportCache $dir }
    foreach ($mode in 'fixed-layout','relocatable') {
        $run = "$dir/$mode"
        & $recast rebuild "$dir/input.exe" --mode $mode --out $run
        $report = Get-Content "$run/rebuild.json" -Raw | ConvertFrom-Json
        if ($report.RecastSha256 -ne (Get-FileHash -LiteralPath $recast).Hash) {
            throw "Unexpected RecastASM binary for $arch $mode"
        }
        $exe = "$run/project/bin/Release/Rebuilt.exe"
        $layout = if ($mode -eq 'fixed-layout') { 'FixedLayout' } else { 'Relocatable' }
        if ($report.LayoutMode -cne $layout -or $report.OutputSha256 -ne (Get-FileHash $exe).Hash) {
            throw "Unverified $mode output"
        }
        if ((Get-FileHash "$run/project/LICENSE-RecastASM.txt").Hash -ne (Get-FileHash "$root/LICENSE").Hash) {
            throw "Missing or incorrect build script license for $mode"
        }
        Assert-Exit $exe 37
        if ($mode -eq 'fixed-layout') {
            if ($report.VerifiedSections -lt 2) { throw 'Missing section checks' }
            continue
        }
        $manifest = Get-Content "$run/pass-1/export-manifest.json" -Raw | ConvertFrom-Json
        $native = Get-FileHash -LiteralPath "$bin/ddisasm/ddisasm.exe"
        if ($report.Backend -cne 'DDisasm' -or $manifest.Settings.NativeMsvc -ne 1 -or
            $manifest.Settings.ToolHashes.'ddisasm.exe' -ne $native.Hash) {
            throw "Unexpected DDisasm backend for $arch"
        }
        $asm = "$run/project/src/input.debug.asm"
        $original = [IO.File]::ReadAllText($asm)
        # Move the original function and datum across page boundaries. The
        # edited code must reach both of them and the new helper and datum.
        $edited = $original -replace '(?im)^(_DATA SEGMENT[^\r\n]*)', "`$1`naddedValue DWORD 5`nDB 4096 DUP (0)"
        $edited = $edited -replace '(?im)^(\s*call\s+[^\r\n;]+)', "`$1`n    call addedHelper"
        $edited = $edited -replace '(?im)^(__EntryPoint ENDP[^\r\n]*)', "`$1`naddedHelper PROC`n    add eax, addedValue`n    ret`naddedHelper ENDP`nDB 4096 DUP (090h)"
        if (!$edited.Contains('addedHelper PROC') -or !$edited.Contains('addedValue DWORD') -or !$edited.Contains('call addedHelper')) {
            throw 'Missing fixture edit points'
        }
        Test-Edit "$run/project" $asm $original $edited
    }
    Write-Output "PASS: $arch FixedLayout and Relocatable (37 -> 42 -> 37)"

    $split = "$dir/split"
    & $recast rebuild "$dir/input.exe" --out $split --mode relocatable --functions-per-asm 1
    $project = "$split/project"
    $index = @(Import-Csv -LiteralPath "$project/asm-parts.tsv" -Delimiter "`t")
    if ($index.Count -ne 2 -or @($index.Procedures -ne '1').Count -ne 0) { throw 'Unexpected ASM fragments.' }
    Assert-Exit "$project/bin/Release/Rebuilt.exe" 37
    $fragment = "$project/$($index[1].Assembly)"
    $original = [IO.File]::ReadAllText($fragment)
    $edited = $original -replace '(?im)^([ \t]*ret[ \t]*)(?=\r?$)', "    add eax,5`n`$1"
    if ($edited -ceq $original) { throw 'No edit point in the second fragment.' }
    Test-Edit $project $fragment $original $edited
    Write-Output "PASS: $arch split MASM include dependencies (37 -> 42 -> 37)"
    if ($arch -eq 'x86') { Test-PdbSplit $dir }

    # Keep an actual base relocation, and on x64 give only the caller unwind data.
    $frame = $unwind = $gap = ''
    $word = 'DD'
    if ($arch -eq 'x64') {
        $frame = 'FRAME'
        $unwind = ".allocstack 28h`n    .endprolog"
        # Keep the leaf address distinct from the caller's .pdata EndAddress.
        $gap = 'DB 2 DUP(0CCh)'
        $word = 'DQ'
    }
    $leafSource = @"
$preamble
.code
PUBLIC testStart
testStart PROC $frame
    $reserve
    $unwind
    call readValue
    $release
    ret
testStart ENDP
$gap
readValue PROC
    mov eax, 37
    ret
readValue ENDP
.data
anchor $word OFFSET testStart
END
"@
    if ($arch -eq 'x64') { Test-RelocatableUnwind $dir }
    Build-Fixture "$dir/leaf" $leafSource $arch
    if ($arch -eq 'x64') {
        Test-ProjectOnly "$dir/input.exe" "$dir/project-only-fixed" 'fixed-layout' 'Layout'
        Test-ProjectOnly "$dir/input.exe" "$dir/project-only-relocatable" 'relocatable' 'DDisasm'
        Test-ProjectOnly "$dir/leaf.exe" "$dir/project-only-leaf" 'leaf' 'Leaf'
    }
    $run = "$dir/relocated-leaves"
    & $recast rebuild "$dir/leaf.exe" --mode leaf --out $run
    $report = Get-Content "$run/rebuild.json" -Raw | ConvertFrom-Json
    if ($report.MovedFunctions -ne 1 -or $report.VerifiedCalls -ne 1) { throw 'Missing symbolic leaf call.' }
    $exe = "$run/project/bin/Release/Rebuilt.exe"
    Assert-Exit $exe 37
    $asm = "$run/project/code.asm"
    $original = [IO.File]::ReadAllText($asm)
    $edited = $original.Replace('leaf_begin LABEL BYTE', "leaf_begin LABEL BYTE`nDB 2048 DUP(0CCh)") `
        -replace '(?im)^(\s*mov eax,25h[^\r\n]*)', "`$1`n    add eax,5"
    Test-Edit "$run/project" $asm $original $edited
    Write-Output "PASS: $arch Leaf relayout (37 -> 42 -> 37)"
}
