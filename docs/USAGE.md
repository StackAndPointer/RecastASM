<!-- SPDX-FileCopyrightText: 2026 StackAndPointer -->
<!-- SPDX-License-Identifier: MIT -->

# User Guide

[Home](../README.md) · [CLI options and reports](OPTIONS.md)

## Requirements

- Use the Windows x64 runtime package to work with native x86 or x64 PE files. Extract the entire archive to a writable directory. `recastasm-gui.exe` calls `recastasm.exe` in the same directory; keep both executables alongside `ddisasm/` and `msdia140.dll`.
- The package requires the x64 Visual C++ runtime. To build reconstructed executables, install Visual Studio C++ x86/x64 build tools with MASM and the Windows SDK. Relocatable projects also require CMake 3.26 or later and Ninja or NMake.
- You do not need Rust, Cargo, or a separate DIA SDK to use the package. Set up PowerShell if you plan to run generated `build.ps1` scripts yourself.

## Desktop workbench

Launch `recastasm-gui.exe`. Open, save, and task controls are at the top. Use the top-left icon to show or hide the assembly tree from any page. Clicking a symbol takes you to its location in the editor. The editor uses Syntect and a separate MASM syntax definition. Use the language control in the upper-right corner to switch between English and Chinese.

| To do this | Start here |
| --- | --- |
| Write or edit MASM | Use **Open** or drop an `.asm` file into the window, then edit it in **Code** and save with `Ctrl+S`. Or edit the startup example and use `Ctrl+Shift+S` to save a new `.asm`. |
| Open a MASM project | Select **Open MASM project** from the file menu (`Ctrl+Shift+O`) or drop a project folder into the window. Open, edit, and save individual `.asm` or `.inc` files from the left pane. Opening a project does not execute its build script. |
| Export assembly only | Select **Export ASM** or open an `.exe`. Choose a layout mode to generate an assembly project without linking, or select **Raw listing** for an unmodified DDisasm listing with optional addresses. Leave the output directory blank to use a temporary directory. |
| Rebuild an executable | Select **Rebuild EXE**, then choose the input, the rebuild mode, and a new or empty output directory. The run button is at the bottom of the task page. |
| Create a project without linking | **Create project** can take an executable and a layout mode, or use existing MASM with architecture, subsystem, and link options. |
| Inspect an EXE or DLL header | Select **Inspect PE** under **Tools** or open a `.dll`. This only inspects PE metadata; it does not rebuild DLLs. |

Opening an EXE or DLL prepares a task without running it. Task fields depend on the operation and layout mode. Defaults come from the CLI, which also reads the architecture, subsystem, and image base when they are available. For a standalone MASM project, you can select a PE file to supply defaults. Background updates do not overwrite values you entered manually. Enter multiple library directories or resources one path per line.

**Auto** always uses fixed layout. PE architecture, size, or PDB input does not switch it to full relayout. All three layout modes offer **Advanced** settings. Select **Symbol assistance** to use a MAP or PDB in analysis, or **Independent MAP audit** to verify results without feeding symbols into analysis. The options are mutually exclusive, and partial relayout does not support the audit. **Full relayout** uses DDisasm and adds options for threads, analysis passes, caching, the mapped index, and ASM splitting.

To try feedback across passes, select **Full relayout**, expand **Advanced**, and enable **Incremental DDisasm (experimental)** in the **DDisasm** section. It is off by default and bypasses the export cache when enabled. Other layout modes do not pass the flag.

The thread count controls DDisasm inference, not MASM, linking, or assembly printing. For verification, select **Bypass cache**. **Output** shows the requested thread count and the workers started by OpenMP. A cache hit explicitly reports that DDisasm was not started.

In **Output**, select text to copy or click **Copy all**. A completed task opens the generated ASM automatically. If the current document has unsaved edits, open the new assembly manually from **Output**. For split projects, use the file selector in **Code** to switch between the main file and fragments. Pressing Enter preserves the current indentation and adds a level after block openers such as `PROC` or `MACRO`. **Tools** has separate tabs for scanning, MAP audits, PDB table checks, and fixed layout.

## Common commands

Run these commands from the extracted directory. Replace the input filenames with your own EXE or MASM file. Each output directory must be new or empty.

```powershell
# Inspect architecture, subsystem, image base, and other PE metadata (EXE or DLL)
.\recastasm.exe inspect-pe .\input.exe

# Export GTIRB, MASM, and a separate address-annotated listing without building an EXE
.\recastasm.exe export .\input.exe --out .\listing --debug-listing

# Preserve the original section layout
.\recastasm.exe rebuild .\input.exe --out .\fixed --mode fixed-layout

# Create a relocatable project with at most 200 functions per ASM fragment
.\recastasm.exe rebuild .\input.exe --out .\reloc --mode relocatable --functions-per-asm 200

# Try incremental analysis with the matching backend; scan only, without building an EXE
.\recastasm.exe rebuild .\input.exe --out .\feedback-scan --mode relocatable `
  --scan-only --incremental-ddisasm --max-passes 3

# Create a project from an existing x64 console MASM listing
.\recastasm.exe project .\input.asm --out .\asm-project --arch x64 --subsystem console
```

Incremental feedback requires matching builds of the GUI, CLI, and DDisasm. Check that `recastasm rebuild --help` lists `--incremental-ddisasm` and the bundled `ddisasm.exe --help` lists `--feedback-stdin`. A pass with `IncrementalUpdate: true` in `rebuild.json` reused state from the previous pass. There is no reuse when the first pass converges. See [Entry evidence and feedback](OPTIONS.md#entry-evidence-and-feedback) for details.

## Edit and verify output

1. Start with `rebuild.json` in the rebuild directory to identify the backend, output, and errors. For export-only tasks, look at `export-manifest.json` and `*.asm`. Address annotations go into a separate `*.debug.asm` when enabled.
2. Edit the assembly under `project/`, or the fragments containing the instructions under `project/src/parts/`. Run the generated `project/build.ps1` to rebuild without reanalyzing the original EXE. Relocatable projects can also be built directly with CMake.
3. Test `project/bin/Release/Rebuilt.exe` separately. RecastASM does not launch it or deploy the original program's external DLLs, resources, or configuration files.

When investigating an inferred entry, start with `SelectedPass` to identify the output that was used. Compare each `pass-N/evidence-lineage.tsv` with `RemovedEvidenceRecords` in `rebuild.json`. Addresses without independent evidence remain candidates for review. `UnresolvedEntries: 0` does not mean there are no addresses to review or that every function was identified.

Fixed layout prioritizes the original section bytes and locations. Instructions are emitted as mnemonics only when their encodings can be verified. Uncertain bytes or instructions that cannot be re-encoded exactly remain `DB` directives. A count of `DB` directives is not a measure of disassembly coverage, and the full PE may still differ byte for byte. Consider full relayout if you need to change instruction lengths or reorganize code and data.

If the backend is missing, check that `ddisasm/` beside the CLI is complete. To use a separate directory, set `RECASTASM_DDISASM_DIR` and use matching builds of `ddisasm.exe`, `gtirb-pprinter.exe`, and their DLLs. After an analysis failure, check **Output** or `Failure` in `rebuild.json`, then inspect the task logs. Retry in a new output directory.
