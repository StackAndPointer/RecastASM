<!-- SPDX-FileCopyrightText: 2026 StackAndPointer -->
<!-- SPDX-License-Identifier: MIT -->

<img src="icon.png" width="80" align="right" alt="RecastASM icon">

# RecastASM

**Turn native Windows x86 and x64 executables into editable, buildable MASM projects.** RecastASM includes a bilingual English and Chinese desktop workbench and a standalone CLI. You can also export disassembly without rebuilding or turn existing MASM sources into a project.

[Windows downloads](https://github.com/StackAndPointer/RecastASM/releases) · [User guide](docs/USAGE.md) · [CLI options and reports](docs/OPTIONS.md) · [Build from source](docs/BUILD.md) · [Testing and CI](docs/TESTING.md)

![RecastASM desktop workbench in English: assembly tree and MASM editor](docs/assets/workbench.png)

## Quick start

Extract the entire `RecastASM-<version>-win-x64.zip`; do not move either executable out on its own. If a release with the GUI is unavailable, follow the [build guide](docs/BUILD.md). The package runs on x64 Windows and accepts both x86 and x64 inputs. To build a reconstructed executable, first install the [required tools](docs/USAGE.md#requirements).

**Desktop:** Launch `recastasm-gui.exe` and choose **Rebuild EXE**. Select the original executable and a new or empty output directory. Leave the mode set to **Auto** and click the run button at the bottom of the task page. You can edit the generated assembly or use **Output** to copy logs and reopen files. Choose **Export ASM** or **Create project** if you do not need a linked executable.

**CLI:** Run these commands from the extracted directory:

```powershell
# Use the default fixed layout
.\recastasm.exe rebuild .\input.exe --out .\output

# Explicitly request full relayout
.\recastasm.exe rebuild .\input.exe --mode relocatable --out .\relayout
```

| Result | Default location |
| --- | --- |
| Assembly and build files | `output/project/` |
| Analysis and build report | `output/rebuild.json` |
| Successfully rebuilt executable | `output/project/bin/Release/Rebuilt.exe` |

## Choose a rebuild mode

| Goal | Mode |
| --- | --- |
| Preserve the original section layout and make same-length edits without changing addresses | **Fixed layout** (`fixed-layout`) |
| Add or remove code or data, relink, or split MASM by function count or PDB source file | **Full relayout** (`relocatable`) |
| Move eligible leaf functions while preserving the rest of the layout | **Partial relayout** (`leaf`) |
| Use fixed layout regardless of input architecture, size, or symbol options | **Auto** (`auto`, default) |

Full relayout and standalone export use the bundled DDisasm fork and GTIRB-PPrinter. The export cache can reuse earlier results. Fact spilling and an optional mapped index let you trade disk I/O for memory on larger inputs.

Full relayout records [entry evidence and retractions](docs/OPTIONS.md#entry-evidence-and-feedback). Successful decoding after a `known_code` hint does not count as independent evidence. For experimental incremental feedback, select **Full relayout** and enable **Incremental DDisasm (experimental)** under **Advanced**, in the **DDisasm** section. The CLI equivalent is `--mode relocatable --incremental-ddisasm`. It is off by default and bypasses the export cache. Passes marked `IncrementalUpdate: true` are the ones that reused backend state.

When a rebuild fails, start with `Backend`, `SelectedPass`, and `Failure` in `rebuild.json`. Reports, assembly, and logs may contain input paths, symbols, and addresses. For public issues, share a minimal reproducible example and sanitized diagnostics.

RecastASM does not recover C or C++ source code or require that the executable was built with MSVC. MAP and PDB files are optional. Fixed layout does not guarantee a byte-for-byte identical PE, and a successful build does not prove equivalent runtime behavior. RecastASM never launches rebuilt executables. Test them separately with the required DLLs, resources, and configuration.

## Upstream sources and licenses

**Original RecastASM code: Copyright (c) 2026 StackAndPointer.** The application, project templates, standalone scripts, tests, and documentation are available under the [MIT License](LICENSE). The `LICENSE-RecastASM.txt` in generated projects does not change the copyright or license of inputs, exported assembly, libraries, or resources.

**Microsoft DIA:** The runtime package includes `msdia140.dll`, which is not checked into the repository and is subject to Microsoft's terms. See the [distribution notice](scripts/release/Microsoft-DIA.txt).

**DDisasm:** This repository's [unofficial fork](third_party/ddisasm) is based on GrammaTech DDisasm revision `cd44c0c5b3353100eb9e29112a72f23fd6856cb9` and modified by StackAndPointer. Changes include Windows build support, PE/MSVC structure recognition and validation, structure evidence export, and experimental incremental feedback.

The DDisasm fork and the scripts that directly reuse its code (`legacy-policy.h`, `pe-hints.cpp`, and `test-loader.cpp` in `scripts/ddisasm/`) retain the [AGPL-3.0-or-later license](third_party/ddisasm/LICENSE.txt) and upstream notices. The root MIT license does not apply to them. When distributing a runtime package, provide access to the corresponding backend source and build scripts. Other dependencies are subject to their own licenses and distribution notices.
