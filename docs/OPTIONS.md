<!-- SPDX-FileCopyrightText: 2026 StackAndPointer -->
<!-- SPDX-License-Identifier: MIT -->

# CLI Options and Reports

[Home](../README.md) · [User guide](USAGE.md)

Run `recastasm --help` for the command list, or `recastasm rebuild --help` and `recastasm export --help` for command-specific options.

## Rebuild an executable: `recastasm rebuild`

| Option | Purpose |
| --- | --- |
| `<exe>`, `--out <directory>` | Required. The output directory must be new or empty. |
| `--mode <mode>` | The default, `auto`, is equivalent to `fixed-layout` and preserves the original section layout. `relocatable` uses DDisasm to create a relocatable project. `leaf` moves only eligible leaf functions. Architecture, file size, and symbol assistance do not change the chosen mode. A failure does not trigger a fallback. |
| `--name <name>` | Output filename without `.exe`. Defaults to `Rebuilt`. |
| `--functions-per-asm <N>` | Relocatable projects only. Each fragment contains at most N complete `PROC` definitions. With `--pdb`, the limit applies separately to each source-file group. |
| `--pdb <pdb>` | Read the given PDB using the bundled Microsoft DIA DLL and verify the RSDS GUID, age, and entry addresses. Relocatable projects are grouped by PDB source file by default. Fixed and partial layout modes use entries as hints but do not split the assembly. |
| `--map <map>` | Use a matching MAP file as symbol assistance and verify its timestamp. Can be combined with `--pdb`. The parser expects a format compatible with MSVC linker output. |
| `--scan-only` | Do not build the final EXE. Full relayout only exports and scans; the other two modes still generate a project and probe instruction encoding. Incompatible with `--functions-per-asm`. |
| `--project-only` | Analyze the selected layout and generate the assembly project without linking. Supports splitting and is incompatible with `--scan-only`. |

Full relayout supports x64 Control Flow Guard (Guard CF) images whose Load Config pointers can be symbolized and whose function table contains sorted four-byte RVAs. It relinks the table and the check and dispatch slots, then records `RebuiltGuardCfRows` after validation. Full relayout does not yet support x86 CFG or images with extended target tables, such as IAT, long-jump, or EH continuation tables. Use `--mode fixed-layout` to preserve the original layout, or `--mode relocatable --scan-only` for an analysis report.

### Diagnostics and tuning

| Option | Purpose |
| --- | --- |
| `--audit-map <map>` | Compare against a MAP file without feeding symbols into analysis. Incompatible with `--map`, `--pdb`, and `--mode leaf`. |
| `--threads <N>` / `--max-passes <N>` | Set the DDisasm thread count (up to 8 by default) and pass limit (default 2, range 1–5, including the initial pass and retraction retries). Only still-supported missing entries whose evidence or dependencies changed are queued for another pass. Fixed and partial layout do not use these options. |
| `--cache-only` / `--no-cache` | Require an existing valid cache entry, or bypass the cache without writing to it. Mutually exclusive. For `rebuild`, explicitly select `--mode relocatable`. |
| `--incremental-ddisasm` | Experimental; requires explicit `--mode relocatable` and a matching backend that supports `--feedback-stdin`. Uses one DDisasm process across feedback passes. Implies `--no-cache` and cannot be combined with `--cache-only`. |
| `--index-working-mib <MiB>` | Enable the disk-mapped index and set a soft target for writeback. It is not a process-wide memory limit. |

On large inputs, decoding facts can spill to disk in batches and are removed after replay into Souffle. This reduces temporary memory during loading only. Inference still retains relations and indexes that are in use.

The export cache is separate. If the input, backend, and analysis settings match, cached GTIRB and MASM can be reused without starting DDisasm. A new set of entry hints changes the cache key. On a cache miss, `ddisasm.log` lists the requested thread count and the workers started by OpenMP. The mapped index only affects storage and writeback for some inference indexes; it does not limit memory for relations, the printer, or the rebuild scanner.

### Entry evidence and feedback

The scanner verifies a field's width, original PE bytes, listing layout, and target section before evaluating an MSVC structure field as a possible entry. A PE relocation shows that the field contains an address, not that the address is a function entry. Supporting evidence can include an x64 PE unwind entry, a DDisasm procedure boundary, a verified control-flow graph (CFG), and independently symbolized code fields in the same table segment. CFG support requires an incoming call or jump from outside the forward-reachable subgraph and a coherent path through basic blocks to a terminal block. An internal loop back edge does not establish an entry. Direct edges must match the original instruction's encoded target; contradictory edges do not count as support. Table evidence currently covers recognized MSVC vftables and CRT tables. Segments use a pointer-sized stride and can bridge a single empty slot only if the original bytes of that slot are all zero.

Entry-boundary conflicts, such as landing in the middle of a decoded instruction, veto an entry. Overlapping field intervals reject conflicting field interpretations and prevent them from producing automatic fixes or `known_code` hints. They do not invalidate entry evidence from independent sources. Scanner reports classify candidates as `strong`, `weak`, or `conflict` and show accepted or rejected rules. These levels are not probabilities.

Later passes can ask DDisasm to decode a target via `known_code`, but the result does not replace evidence from the first pass, which runs without feedback. For feedback-sensitive structure, jump-table, and chained-unwind evidence, a supporting record must have a counterpart in the first pass. New records without a counterpart remain `unknown`. `pass-N/evidence-lineage.tsv` records `supports`, `opposes`, and `unknown` and distinguishes field `interpretation` from `entry-boundary` evidence. It lists the entry decision, source, rule ID and version, conclusion, and dependencies. The backend exports MSVC rule metadata; the Rust scanner consumes it and applies its byte and boundary checks.

After each scan, refinement retracts invalid records and uses a reverse dependency index to requeue the affected unresolved entries. Losing support does not count as recovery. A pass that used invalid hints cannot be selected. If the previously selected pass used an invalid hint, selection falls back to the first pass. When supported hints remain and the pass limit allows it, refinement retries without the invalid hints. `RetryAfterEvidenceRetraction: true` indicates that a retry was scheduled, even if no new entries were queued. The retry rechecks recovery and boundary loss rather than selecting a pass that used invalid hints. The worklist does not replace the Rust scanner's full scan on each pass.

The default backend mode is `IndependentPasses`. The experimental option selects `IncrementalSessionV1`: the first pass runs normally, and later passes replace the complete `known_code` input in the same x86 or x64 PE analysis session and recompute affected Souffle strata. GTIRB conversion and function-related analysis still run again. The experiment bypasses the export cache and does not guarantee lower runtime or memory use.

## Export, project generation, and inspection

| Command | Input and result |
| --- | --- |
| `export <exe> --out <directory>` | Write GTIRB, MASM, and `export-manifest.json`. `--debug-listing` adds an address-annotated `.debug.asm` file. Supports thread, cache, and mapped-index options. |
| `project <asm> --out <directory>` | Generate a MASM project and build files without compiling. `--arch` is `x86` or `x64` (default `x64`); `--subsystem` is `console` or `windows` (default `console`). `--lib-dir` and `--resource` are repeatable. |
| `inspect-pe <exe\|dll>` | Return PE metadata such as architecture, subsystem, and image base as JSON. |
| `parameter-defaults [<exe\|dll>]` | Return default CLI settings as JSON, with PE metadata and file size when a path is supplied and the information is available. |
| `scan-fixups` / `audit-map` / `pdb-check` | Scan an address-annotated listing for fixups, independently audit a MAP file, or validate a RecastASM PDB entry table. See `recastasm --help` for input formats. |

When running `scan-fixups` standalone, x64 jump-table validation requires `--gtirb <file>`. Use the GTIRB and address-annotated listing from the same export. `rebuild --mode relocatable` supplies the current pass's GTIRB automatically.

For x64 inputs whose listings contain the required boundaries, full relayout regenerates the exception directory and writes the validated `RebuiltUnwindRows` and `RebuiltHandlerRows` to `rebuild.json`. Supported handlers include MSVC static CRT FH3, FH4, SEH, and GS wrappers identified by code fingerprints. If boundaries are missing or the handler is unknown, the scan report explains why the records were not generated. Structural validation does not prove correct runtime behavior. Use `scripts/test-x64-exceptions.ps1` from a source checkout to exercise C++ and SEH exceptions.

## Split assembly files

Splitting is available only for relocatable projects. You can use the two rules separately or together:

```powershell
# At most 200 functions per fragment, without a PDB
.\recastasm.exe rebuild .\input.exe --out .\by-count --mode relocatable --functions-per-asm 200

# Group by source file using a matching PDB
.\recastasm.exe rebuild .\input.exe --out .\by-source --mode relocatable --pdb .\input.pdb

# Group by source file and cap the functions in each fragment
.\recastasm.exe rebuild .\input.exe --out .\by-source-chunked --mode relocatable `
  --pdb .\input.pdb --functions-per-asm 200
```

The main `.asm` uses `INCLUDE` to load fragments from `project/src/parts/` in the original listing order. Fragments are not separate MASM modules, so references across fragments do not need rewriting. Nonconsecutive runs of procedures from the same source file produce separate fragments within its group. Procedures without a unique source match go in `unmapped/`. Without a PDB or function limit, or when the listing has no `PROC` definitions, the project keeps a single `.asm` file. Custom rule files and grouping by function name are not supported.

`project/asm-parts.tsv` lists each fragment, procedure count, and original source path when available. `pdb.tsv` can also contain absolute paths from the PDB. Review both before sharing the generated project. After editing fragments, run `project/build.ps1` without reanalyzing the original EXE. `-StabilizeLayout` is not supported on split projects.

For existing MASM, use `recastasm project <input.asm> --out <directory> --functions-per-asm 200`. Splitting supports UTF-8 listings with conventional `name PROC` and `name ENDP` declarations. See `recastasm --help` for options on lower-level stages.

## Read the results

`LayoutMode` and `Backend` in `rebuild.json` identify what actually ran. `Backend` is `Layout`, `DDisasm`, or `Leaf`. `Mode` is `exe-only` or `assisted`, indicating whether symbol assistance was used.

- `InputSha256`, `RecastSha256`, and `OutputSha256` identify the input, tool, and output. There is no output hash when no executable was built.
- `VerifiedSections` counts verified original sections. The `Leaf` backend also reports `MovedFunctions` and `VerifiedCalls`.
- `DDisasmExecution` records the backend mode. `Passes[].IncrementalUpdate` is `true` only when the pass reused backend state. Convergence on the first pass means there was no incremental update.
- `Passes[].MissingEntries` counts still-supported entries not decoded in the current pass. `NewCodeHints` and `ScheduledCodeHints` count entries queued for feedback; `ScheduledEntries` lists their addresses. No further pass runs at the pass limit, even if entries remain queued. `RecoveredEntries` and `LostEntries` are evaluated against the boundaries retained at that point.
- `EvidenceLineage` contains the relative path to a pass's evidence file. `RemovedEvidenceRecords` lists earlier records absent from the new pass. `RetractedEntries` and `RetractedEvidence` describe entries no longer accepted. Each retraction records its dependency `Sources` and `PriorSupport`. It distinguishes `support-withdrawn` from `boundary-veto`, whose records are in `BoundaryVetoes`. A boundary veto can retract an entry even if earlier support records were not removed. Use `WorklistEntries` and `ChangedEvidenceSourceNames` to investigate why an entry was requeued.
- `SelectedPass` identifies the selected output. `UnresolvedEntries` counts currently supported entries that are not instruction boundaries in that output. See `unresolved-entries.tsv` at the end of refinement. `RefinementStop` explains why refinement ended: `converged` (no missing supported entries), `no-new-evidence` (no schedulable hints), `pass-limit`, `boundary-regression` (confirmed boundaries were lost), or `evidence-retraction` (hints lost support and no further retry was possible). Build failures are reported separately in `Failure`. Zero missing entries does not mean there is nothing to review or that runtime validation passed.
- `AssemblyFragments` counts fragments; `PdbGroupedProcedures` counts procedures grouped by PDB source file.
- A standalone `audit.txt` distinguishes instruction-boundary coverage from procedure-entry coverage. When entry point and image base match but the MAP timestamp differs, the statistics are informational only.
