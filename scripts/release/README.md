<!-- SPDX-FileCopyrightText: 2026 StackAndPointer -->
<!-- SPDX-License-Identifier: MIT -->

# RecastASM for Windows x64

Extract the entire ZIP into a writable directory. Launch `recastasm-gui.exe` for the workbench or run the CLI from the extracted directory. Keep both executables and `ddisasm/` together. The package accepts native x86 and x64 inputs. The GUI does not launch rebuilt executables.

```powershell
.\recastasm.exe --version
.\recastasm.exe rebuild .\input.exe --out .\output
```

Choose a new or empty output directory for each run. The generated project is under `output\project\`, the report is `output\rebuild.json`, and the default executable is `output\project\bin\Release\Rebuilt.exe`.

Fixed layout is the default. To use full relayout, select **Full relayout** in the GUI or pass `--mode relocatable`. In the GUI, **Advanced** has an **Incremental DDisasm (experimental)** option in the **DDisasm** section. It is off by default.

- [User guide](docs/USAGE.md): Requirements, desktop workflow, command examples, and output verification.
- [CLI options and reports](docs/OPTIONS.md): Layout modes, MAP and PDB files, ASM splitting, and diagnostics.

## Licenses and source code

Original RecastASM code: Copyright (c) 2026 StackAndPointer. See `LICENSE` (MIT). Dependency notices are in `licenses/THIRD-PARTY-NOTICES.txt`; Rust license declarations and corresponding license texts are in `licenses/RUST-NOTICES.txt`. The MIT license does not apply to `msdia140.dll`; see `licenses/Microsoft-DIA.txt`.

DDisasm: Copyright (C) 2019-2023 GrammaTech, Inc. Provided under AGPL-3.0-or-later without warranty; see `licenses/DDisasm.txt`. This unofficial fork is based on revision `cd44c0c5b3353100eb9e29112a72f23fd6856cb9` and modified by StackAndPointer. It includes Windows build support, PE/MSVC structure recognition, structure evidence export, mapped index improvements, and experimental incremental feedback.

See the package download page for the corresponding backend source and build scripts. The source repository's `docs/BUILD.md` explains how to set up the native SDK.
