<!-- SPDX-FileCopyrightText: 2026 StackAndPointer -->
<!-- SPDX-License-Identifier: MIT -->

# Building from Source

Run these commands in PowerShell 7 from the source root. The separate DDisasm source archive contains only the backend and its build scripts; start with [Build DDisasm separately](#build-ddisasm-separately) if you are using that archive.

## Build RecastASM

Install stable Rust (`x86_64-pc-windows-msvc`), Cargo, Visual Studio C++ x86/x64 build tools with MASM, and the Windows SDK. Building a generated relocatable project also requires CMake 3.26 or later and Ninja or NMake.

```powershell
cargo build --locked --release
.\target\release\recastasm.exe --help
.\target\release\recastasm-gui.exe
```

The default build produces `target/release/recastasm.exe` and `target/release/recastasm-gui.exe`. The GUI invokes the CLI in the same directory. This step neither builds nor embeds DDisasm. For a CLI-only build, use `cargo build --locked --release --no-default-features --bin recastasm`. By default `cargo run` starts the GUI; select `--bin recastasm` explicitly for the CLI, for example `cargo run --locked --bin recastasm -- --help`.

### Source layout

- `src/main.rs` is the CLI entry point. `src/scan/image.rs` handles backend PE parsing.
- `src/gui/` contains the GUI entry point, the `app` module, and the MASM highlighting rules in `syntaxes/`.
- `src/lib.rs` exposes the shared types in `src/shared/`, including target architecture, subsystem, and the `inspect-pe` JSON schema. The CLI and GUI still run as separate executables.
- `src/project/templates/build.ps1` and `src/scan/layout/templates/layout.ps1` are embedded at compile time and produce the `build.ps1` scripts for regular and fixed-layout projects, respectively. Distribute them with the source, not as separate files in the runtime package.

## Build the runtime package

Set up the native backend dependencies listed below and install the DIA SDK from a release version of Visual Studio or Build Tools. Then run:

```powershell
.\scripts\build-release.ps1
```

The script builds RecastASM and this repository's DDisasm fork, checks the backend version and feedback support, and writes `RecastASM-<version>-win-x64.zip` under `target/dist/`. It does not create a source archive or upload to GitHub.

The package includes `recastasm-gui.exe` and `recastasm.exe` at the root, the matching `ddisasm/` directory, `msdia140.dll`, offline documentation, and licenses. It does not include scripts, source code, or debug symbols. Give testers the entire ZIP. If all runtime files are already available, use `.\scripts\package-release.ps1 -Version <version>` to repackage them.

Publish the exact source revision that corresponds to a runtime package, such as a public repository tag. To archive the backend source and build scripts separately, run `.\scripts\package-release.ps1 -Version <version> -SourceOnly`. Update `scripts/release/THIRD-PARTY-NOTICES.txt` when dependency versions change.

## Build DDisasm separately

`third_party/ddisasm/` is vendored source maintained in this repository, not a submodule. Install the Visual Studio C++ x64 toolchain, CMake, and Ninja. Set up the dependencies below relative to `.tools/ddisasm-native/` in the source root.

| Path | Dependency |
| --- | --- |
| `gtirb-pprinter/` | GrammaTech's `gtirb-pprinter-dev-dev.win10.x86_64.zip`, revision `2db43446`, containing GTIRB 2.3.3, GTIRB-PPrinter 2.2.6, and Capstone 5.0.1. Use matching headers, import libraries, and DLLs. |
| `sdk/bin/`, `sdk/include/` | Souffle 2.4 (`SOUFFLE_DOMAIN_64BIT=ON`), matching headers, and `mcpp.exe`. |
| `sdk/include/`, `sdk/lib/`, `boost_1_69_0/` | Protobuf 3.15.5 headers, static libehp (`5e41e26`), and the static Boost 1.69.0 filesystem, program_options, and system libraries. Put the Boost headers in `boost_1_69_0/`. |
| `LIEF-0.16.6-win64/` | LIEF 0.16.6 CMake files and headers, with the `/MD` build of `lib/LIEF.lib` from `LIEF-rs-MD-x86_64-pc-windows-msvc.zip`. |

```powershell
.\scripts\ddisasm\build.ps1
.\target\release\ddisasm\ddisasm.exe --version
```

The script builds a Release backend for IA32 and X64 inputs and copies the matching printer and DLLs to `target/release/ddisasm/`.

This fork is based on GrammaTech DDisasm revision `cd44c0c5b3353100eb9e29112a72f23fd6856cb9`. It adds Windows build support, PE/MSVC structure recognition and validation, structure evidence export, and analysis improvements. It is provided under AGPL-3.0-or-later without warranty; see `third_party/ddisasm/LICENSE.txt`.

When testing `rebuild --mode relocatable --incremental-ddisasm` or the matching GUI option, build the GUI, CLI, and backend from the same revision. Keep the matching printer and DLLs together. `ddisasm.exe --help` should list `--feedback-stdin`; `--version` alone does not confirm support. The CMake build directory is `.tools/ddisasm-native/ninja/`; `target/release/ddisasm/` contains runtime files only.

### Compare performance and analysis results

Keep separate Release builds of the baseline and candidate backends, each with its own DLLs. Alternate runs on the same input on an idle machine, holding thread count, fact spilling, and mapped index settings constant. For example:

```powershell
python .\scripts\ddisasm\benchmark.py $baseline $candidate $inputExe `
  --output .\artifacts\ddisasm-ab --threads 2 --repeats 3 --spill 0
```

The script saves logs, GTIRB, and PE/MSVC structure tables for each run and records the median end-to-end time. Add `--load-only` to measure the time up to the start of disassembly inference. That mode terminates the process without producing usable GTIRB. Omit `--spill 0` to test normal automatic spilling.

Install the Python `gtirb` package and compare GTIRB from full runs. The comparison ignores generated UUIDs and checks code and data blocks, control flow, functions, symbols, and symbolic expressions:

```powershell
python .\scripts\ddisasm\compare-analysis.py `
  .\artifacts\ddisasm-ab\1-baseline\out.gtirb `
  .\artifacts\ddisasm-ab\1-candidate\out.gtirb
```

Compare PE `structures.tsv` separately with `Get-FileHash`. For small fixtures, run both backends with `ddisasm --debug-dir` and pass `--debug-dirs $oldDebug $newDebug` to `compare-analysis.py` to compare Datalog inputs and outputs table by table. Debug exports affect performance; exclude them from benchmarks.

If query-plan changes renumber Souffle's generated `__agg_single*.csv` and `__agg_subclause*.csv` files, add `--match-generated-aggregates`. This option still compares the count and contents of both kinds of tables within each stage; other tables are matched by filename.

After modifying PE Datalog rules or the incremental execution plan, also run the [dependency-scope checks and multi-pass comparisons](https://github.com/StackAndPointer/RecastASM/blob/main/docs/TESTING.md#experimental-ddisasm-feedback) from a full checkout. The standalone-process benchmarks above do not measure incremental update times or how much memory a persistent session retains.
