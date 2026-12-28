<!-- SPDX-FileCopyrightText: 2026 StackAndPointer -->
<!-- SPDX-License-Identifier: MIT -->

# Testing and Validation

[Home](../README.md) · [Build from source](BUILD.md)

Run these commands from the root of a full source checkout. Windows integration tests use PowerShell 7 and the [build toolchain](BUILD.md). The test scripts are not included in the runtime package.

## Continuous integration

The [GitHub Actions workflow](../.github/workflows/ci.yml) runs on a Windows x64 MSVC runner for pushes to `main`, pull requests targeting `main`, and manual runs. It checks formatting, runs Clippy with warnings treated as errors, tests the CLI and GUI, and generates and links a minimal x64 MASM project with the Release CLI. The last step also verifies that the generated PE has the expected architecture, subsystem, and entry point.

CI does not install the separate native DDisasm SDK, package releases, or run GUI interaction tests. Use the sections below for backend, package, and runtime validation. No private binaries or diagnostics are required by CI.

## RecastASM

```powershell
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
pwsh -NoProfile -File .\tests\run-tests.ps1
```

`run-tests.ps1` includes `cargo test --locked --all-targets`, then generates a MASM project, links it, and checks the output PE header. Run `cargo test --locked --all-targets` directly to skip the MASM build.

## Rebuild modes and runtime packaging

Build the full toolchain first, then test the build directory or a runtime ZIP:

```powershell
pwsh -NoProfile -File .\scripts\test-layout-modes.ps1
pwsh -NoProfile -File .\scripts\test-layout-modes.ps1 -ReleaseZip $zip
```

Set `$zip` to the package under test. The script verifies that Auto selects fixed layout on x86 and x64, and covers explicit fixed layout, full relayout, and partial relayout. It checks ASM splitting, source grouping from a matching x86 PDB, and rejection of a mismatched PDB. It also builds the `--project-only` output independently for all three layouts. `-ReleaseZip` checks the contents of the package and uses the extracted programs for rebuilds.

```powershell
pwsh -NoProfile -File .\scripts\test-x64-guard-cf.ps1
```

The Guard CF regression builds fixtures with and without registered indirect-call targets. It checks the target count and runtime behavior after full relayout. Windows should still reject a call to an unregistered target.

## Interactive GUI validation

Extract the package under test, launch the GUI, and use MASM and PE fixtures you built yourself:

1. Switch between English and Chinese, collapse and expand the assembly tree, and click a symbol to jump to its source. Check the highlighting of `PROC` declarations, names with digits, registers, and comments.
2. Open an EXE or DLL and confirm that the GUI only prepares the corresponding task. Check the PE metadata and backend defaults. Change a field manually, then switch inputs and confirm the value is preserved.
3. Run all three rebuild modes into separate fresh directories. Verify the command in **Output** and the `Backend` in `rebuild.json`. All modes offer **Advanced**; DDisasm options such as thread count and pass limit appear only for that backend. Partial relayout does not support independent MAP audits.
4. Confirm that **Export ASM** and **Create project** also support the three layouts. A layout-based task should produce ASM and build scripts but no rebuilt executable.
5. Check that a completed task opens the generated ASM and that split projects let you switch files in **Code**. Repeat with unsaved edits: the active document should not be replaced automatically, and opening the new output manually should prompt for confirmation.
6. Copy a selection in **Output**, then try **Copy all**. In a CRLF file, press `End` and Enter on a `PROC` line. Check that the new line is indented and that `Ctrl+S` preserves CRLF.
7. Switch among tabs in **Tools** and confirm that returning to a tab preserves its fields. Hide and reopen the assembly tree. Expanding a section should keep **Tools** active; clicking a symbol should return to its location in **Code**. During a longer task, check that the progress dialog updates and the main window remains responsive.
8. Restart the GUI and use **Open MASM project** on the generated project folder. Save an edit in an `.asm` fragment, then switch to an `.inc` file or the main file. Check the saved content on disk and the prompt for unsaved edits.
9. In **Auto**, confirm that the effective mode is **Fixed layout**. Switch to **Full relayout**, set the thread count to `3`, and enable **Incremental DDisasm (experimental)**. Verify that the command in **Output** includes `--threads 3` and `--incremental-ddisasm`, with no separate cache option, and that `rebuild.json` records `IncrementalSessionV1`. Switching back to **Auto** must stop passing DDisasm options.

## DDisasm backend

```powershell
pwsh -NoProfile -File .\scripts\ddisasm\test.ps1 -ToolDirectory .\target\release\ddisasm
```

The script checks x86 and x64 PE loading, GTIRB generation, and MSVC structure recognition. Without `-ToolDirectory`, it uses the legacy compatibility test path.

| Area | Validated | Not covered |
| --- | --- | --- |
| Entry boundaries and overlapping fields | Bidirectional CFG checks, closure across conditional branches, and suppression of automatic fixes or `known_code` for overlapping fields | Correctness of all function boundaries in real programs |
| Evidence retraction | Rust tests for withdrawn support, boundary vetoes, fallback from a selected pass, and retries with only valid hints | A multi-pass real application that triggers retraction |
| Incremental DDisasm feedback | x86 and x64 protocol comparisons and scanner-driven two-pass comparisons that reuse backend state | Real inputs have only been compared on the first pass; multi-pass timing and peak memory have not been established |
| Independently labeled calibration | Small MSVC fixtures and independent labels from one open-source project built for x86 and x64 with `/O2`, including non-entry addresses in code sections | More real source projects and independent labels for real conflicting candidates |

### Entry boundary and evidence regressions

Both scanner overlap tests pass end to end: address-shaped strings and overlapping structure fields are sent for review, and conflicting fields cannot emit automatic fixes or `known_code` hints. The following focused tests also cover indirect self-confirmation from previous hints, both successors of a conditional branch, mislabeled or contradictory jump edges, and retries containing only still-supported hints:

```powershell
cargo test --locked --workspace overlapping_address_shaped_string_candidates_are_reviewed_end_to_end
cargo test --locked --workspace overlapping_structured_field_cannot_emit_a_known_code_hint
cargo test --locked --workspace hints_cannot_supply_support_for_a_different_target_indirectly
cargo test --locked --workspace conditional_function_closure_requires_both_verified_successors
cargo test --locked --workspace incoming_jump_rejects_indirect_labels_and_conflicting_destinations
cargo test --locked --workspace selected_pass_falls_back_when_its_input_loses_all_support
cargo test --locked --workspace invalid_mixed_round_cannot_preempt_clean_retry_with_apparent_boundary_loss
```

See [Entry evidence and feedback](OPTIONS.md#entry-evidence-and-feedback) for the rules and retraction fields. The reverse dependency index determines what to requeue; it does not implement partial rescanning.

### Labeled entry regression

```powershell
$calibration = Join-Path $PWD "artifacts/tests/entry-calibration-$([guid]::NewGuid())"
pwsh -NoProfile -File .\scripts\test-entry-calibration.ps1 -Strict -Output $calibration
```

The script compiles and links x86 and x64 PE fixtures with MSVC, using both `/Od` and `/O2` with the export cache disabled. The linker MAP locates previously labeled functions and non-entry data. Neither MAP nor PDB files are passed to the scanner. `observations.tsv` records labels and predictions. `confusion.tsv` counts true positives, false positives, true negatives, and false negatives by architecture, optimization level, and rule. Only explicitly labeled addresses count. `-Strict` fails on any labeled false positive or false negative.

| Rule | Configurations | True positives | False positives | True negatives | False negatives |
| --- | --- | ---: | ---: | ---: | ---: |
| `PE-msvc-vftable@1` | x86/x64, `/Od` and `/O2` | 8 | 0 | 4 | 0 |
| `x64-unwind-entry@1` | x64, `/Od` and `/O2` | 2 | 0 | 2 | 0 |

These counts are from small fixtures and do not estimate error rates across real software. See [Real PE calibration](#real-pe-calibration) for the labeled real-project results. Evidence levels in reports are not calibrated probabilities.

### Experimental DDisasm feedback

First [build the matching backend](BUILD.md#build-ddisasm-separately). For the CLI smoke test, point `$inputExe` at a local x86 or x64 executable and `$output` at a new directory:

```powershell
.\target\release\recastasm.exe rebuild $inputExe --mode relocatable `
  --scan-only --incremental-ddisasm --max-passes 3 --out $output
```

Check that `rebuild.json` records `DDisasmExecution: IncrementalSessionV1`. This confirms that the session was enabled. First-pass convergence does not exercise an incremental update. A later pass must report `IncrementalUpdate: true` to confirm reuse.

Use the following command to check the dependency closure and generated execution order for IA32 and AMD64. The current audit matches 231 callable strata and 47 additional derived relations to invalidate on each architecture.

```powershell
pwsh -NoProfile -File .\scripts\ddisasm\measure-feedback-scope.ps1
```

The protocol comparison requires the Python `gtirb` package and two hint addresses that change different code blocks. The first pass prints `feedback-v1 ready 1`. Send `replace 0x...` to replace the entire hint set, or `replace` on its own to clear it. `feedback-v1 ready N` means the files for pass N have been written. Close stdin to end the session. The script compares normalized GTIRB (including code blocks, CFG, strongly connected components, and functions), structure TSVs, and fixup listings across passes with no hints, added hints, replaced hints, and cleared hints. It also checks that an invalid request terminates the session.

The example uses the x64 `/O2` fixture generated in the previous section. The addresses are from a verified debug listing. After recompiling or changing the toolchain, check that they still change different code blocks.

```powershell
$sampleExe = Join-Path $calibration 'x64/O2/sample.exe'
$feedbackOut = Join-Path $PWD "artifacts/tests/feedback-x64-$([guid]::NewGuid())"
python .\scripts\ddisasm\test-feedback.py $sampleExe --arch x64 `
  --hint-a 0x140001034 --hint-b 0x140001046 --out $feedbackOut `
  --ddisasm .\target\release\ddisasm\ddisasm.exe `
  --printer .\target\release\ddisasm\gtirb-pprinter.exe `
  --recast .\target\release\recastasm.exe
```

The same-process Rust export regression uses that fixture and the matching native backend:

```powershell
$env:RECASTASM_FEEDBACK_TEST_PE = $sampleExe
$env:RECASTASM_FEEDBACK_TEST_HINTS = '0x140001034 0x140001046'
cargo test --locked --bin recastasm feedback_exports_all_rounds -- --ignored
Remove-Item Env:RECASTASM_FEEDBACK_TEST_PE, Env:RECASTASM_FEEDBACK_TEST_HINTS
```

You can also build a fixed-base x86 fixture from the repository root in PowerShell 7 with the MSVC x86 tools loaded:

```powershell
$fixtureOut = Join-Path $PWD "artifacts/tests/feedback-fixture-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $fixtureOut | Out-Null
ml.exe /nologo /c /coff /DPE32 "/Fo$fixtureOut\feedback.obj" .\tests\fixtures\ddisasm-feedback.asm
link.exe /NOLOGO /MACHINE:X86 /NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:fixture_entry `
  /BASE:0x400000 /FIXED /SAFESEH:NO "/MAP:$fixtureOut\feedback.map" `
  "/OUT:$fixtureOut\feedback.exe" "$fixtureOut\feedback.obj"
```

Repeat the protocol comparison with `$fixtureOut\feedback.exe`, a new output directory, and `--arch x86 --hint-a 0x401003 --hint-b 0x401026`. These addresses are padding locations in the fixture, not verified function entries. Four-pass comparisons passed for x86 and x64, as did the four-pass Rust export test using the same process ID. Both tests inject hints explicitly.

The x86 fixture also has a function that starts with `INT3`. A matching linker MAP marks its entry. This end-to-end comparison does not inject `known_code`: the scanner should schedule `0x401040` in the first pass, recover it in the second, and select that pass. The fixture is analyzed but not executed.

```powershell
python .\scripts\ddisasm\test-rebuild-feedback.py "$fixtureOut\feedback.exe" `
  --map "$fixtureOut\feedback.map" --require-update `
  --expect-recovered 0x401040 --expect-rule MAP-symbol@1 `
  --recast .\target\release\recastasm.exe --out "$fixtureOut\pair"
```

The two-pass comparison matched normalized GTIRB, structure TSVs, fixup listings, evidence lineage, and feedback hints between independent and incremental modes in both passes. This verifies feedback and pass selection with MAP assistance.

A separate x64 fixture uses neither MAP nor PDB assistance. Its linker emits a PE unwind record for an uncalled function that starts with `INT3`, which can be classified as padding in the first pass. Only the EXE is passed to the scanner. The linker MAP independently verifies the fixture symbol's address. The fixture is not executed.

```powershell
. .\scripts\ddisasm\enter-msvc.ps1
$unwindOut = Join-Path $PWD "artifacts/tests/unwind-feedback-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $unwindOut | Out-Null
ml64.exe /nologo /c "/Fo$unwindOut\unwind.obj" .\tests\fixtures\ddisasm-unwind-feedback.asm
link.exe /NOLOGO /MACHINE:X64 /NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:fixture_entry `
  /BASE:0x140000000 /FIXED "/MAP:$unwindOut\unwind.map" `
  "/OUT:$unwindOut\unwind.exe" "$unwindOut\unwind.obj"
Select-String -LiteralPath "$unwindOut\unwind.map" -Pattern 'fixture_framed'
python .\scripts\ddisasm\test-rebuild-feedback.py "$unwindOut\unwind.exe" `
  --require-update --expect-recovered 0x140001020 --expect-rule x64-unwind-entry@1 `
  --recast .\target\release\recastasm.exe --out "$unwindOut\pair"
```

The x64 comparison passed as well: unwind evidence queued the missing entry in the first pass, and the second pass recovered it and was selected. Both fixtures reported `SelectedPass: 2` and `IncrementalUpdate` values of `false` then `true`, without retractions. Together they validate feedback with and without symbol assistance. Retractions and retries are covered by the Rust tests.

The native `IncrementalDatalogSessionTest.*` tests cover replacing and clearing input facts and rejecting updates after a session failure. The existing ARM64 `DatalogIOTest.TestInsertTuple` does not apply to local builds with only the x86 and x64 analyzers.

### Real PE integration regression

Set `$inputExe` to the local EXE under test and choose an output directory that does not exist. Omit `--map` to run without symbol assistance.

```powershell
$pairOut = Join-Path $PWD "artifacts/tests/real-feedback-$([guid]::NewGuid())"
python .\scripts\ddisasm\test-rebuild-feedback.py $inputExe `
  --recast .\target\release\recastasm.exe --out $pairOut `
  --threads 2 --max-passes 3 --require-update
```

`--require-update` rejects inputs that converge on the first pass; omit it for first-pass comparisons. The script saves logs, reports, and per-pass outputs for both modes. When validating retraction, confirm that `RetractedEvidence` was populated and check the reason, hint set, and selected pass. A matching comparison does not prove that retraction occurred. The script reports end-to-end timing but not peak memory. To benchmark, hold the input, thread count, and backend configuration constant and repeat both modes on a sample that actually needs multiple passes.

### Real PE calibration

The local calibration uses one fixed source revision, built for x86 and x64 with MSVC `/O2 /MT`. Labels come from MAP files generated by the same link. Verify the PE timestamp, image base, and architecture before scoring. The scanner receives only the EXE, without MAP, PDB, cache, or feedback hints. Positive virtual-function labels come from overrides declared in the source. Positive unwind labels require corresponding linker unwind symbols in the MAP. Negative labels include data symbols, non-entry instruction boundaries in function prologues, and addresses inside instructions; the latter two are checked independently with `dumpbin`. The reproducible public test uses the [labeled synthetic fixture](#labeled-entry-regression).

| Architecture | Rule | True positives | False positives | True negatives | False negatives |
| --- | --- | ---: | ---: | ---: | ---: |
| x86 | `PE-msvc-vftable@1` | 6 | 0 | 4 | 0 |
| x64 | `PE-msvc-vftable@1` | 6 | 0 | 4 | 0 |
| x64 | `x64-unwind-entry@1` | 3 | 0 | 4 | 0 |

Both labeled scans converged on the first pass. Separate independent and incremental comparisons covered that pass only, with no queued hints, backend reuse, or retraction. The table includes only predefined labels, not thunks or candidates that caused an actual evidence conflict. It cannot estimate the overall false positive rate in real programs. When adding samples, keep the same identity checks: a PDB must match the image's RSDS GUID and age, a MAP file must come from the same link, and unlabeled addresses must not count as negatives.

## Runtime verification

Passing automated tests does not prove that an arbitrary executable can be relaid correctly. Verify the executable path and working directory, provide the original program's DLLs, resources, and configuration, and exercise the behavior that matters. If a rebuild fails, start with `rebuild.json` and the build logs.

### x64 application with Guard CF

Set `$original` to the local EXE and `$out` to a new output directory. The samples and their dependencies are not distributed with the repository.

```powershell
.\target\release\recastasm.exe rebuild $original --mode relocatable `
  --threads 8 --name Rebuilt --out $out
$exe = (Resolve-Path (Join-Path $out 'project/bin/Release/Rebuilt.exe')).Path
Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $original)
```

Compare the Guard CF targets, unwind records, and unwind records with handlers in `rebuild.json` against the original image or known results for the same build. Equivalent unwind records covering the same range may be coalesced. Launch the rebuilt executable and exercise its key interactions. Repeat in another output directory with `--mode fixed-layout` if testing fixed layout.

### Running tests and sharing diagnostics

Test the original and rebuilt executables with the same input and runtime environment. Compare exit codes, output, and key interactions. A successful link or a visible main window is not enough. Verify the output hash in `rebuild.json` to make sure you tested the executable described by that report.

Keep local samples, sample-specific test scripts, and raw diagnostics in the Git-ignored `artifacts/` directory. Check in only general procedures, synthetic fixtures, and anonymized summaries. Do not publish disassembly listings for real applications, application-specific commands, absolute paths, or raw reports.
