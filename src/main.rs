// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#[cfg(windows)]
mod dia;
mod export;
mod fixups;
mod masm;
mod project;
mod rebuild;
mod scan;
mod toolchain;

use std::{env, ffi::OsString, num::NonZeroUsize, path::PathBuf, process::ExitCode};

use project::{Architecture, Options, Subsystem};
use recastasm::shared::BackendDefaults;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_ARCHITECTURE: Architecture = Architecture::X64;
const DEFAULT_SUBSYSTEM: Subsystem = Subsystem::Console;
const HELP: &str = r"Create a buildable Windows x86 or x64 project from MASM assembly.

Usage:
  recastasm rebuild <original.exe> --out <directory> [--pdb <file>] [options]
  recastasm export <original.exe> --out <directory> [--debug-listing] [options]
  recastasm inspect-pe <input.exe|input.dll>
  recastasm parameter-defaults [<input.exe|input.dll>]
  recastasm project <input.asm> --out <directory> [options]
  recastasm scan-fixups <original.exe> <debug.asm> --out <manifest> [options]
  recastasm audit-map <original.exe> <debug.asm> <original.map>
  recastasm pdb-check <original.exe> <pdb-entries.tsv>
  recastasm layout-x86 <original.exe> --out <directory> [--map <file>] [--pdb-entries <file>]
  recastasm layout-x64 <original.exe> --out <directory> [--map <file>] [--pdb-entries <file>]
  recastasm --version

Options:
  -o, --out <directory>       New or empty output directory (required)
  --name <name>               Output executable name, without extension
  --arch <x86|x64>            Target architecture (default: x64)
  --subsystem <console|windows>
  --entry <symbol>            Optional PE entry point
  --image-base <hex>          Preferred PE image base
  --fixed-image-base          Do not emit a base-relocation fallback
  --move-leaves               layout-x86/x64: relink eligible leaf procedures in a separate section
  --address-fixups <file>     Apply verified fixes to a PPrinter debug listing
  --functions-per-asm <n>     Limit procedures per fragment in a relocatable project
  --original <file.exe>      Verify --pdb-entries when grouping project fragments
  --evidence <file.tsv>       Verify DDisasm MSVC structures or legacy hints
  --map <file.map>            Matching MAP file (MSVC-compatible format)
  --pdb-entries <file.tsv>    Use a RecastASM-generated DIA entry table
  --report <file>             Write detailed scan-fixups diagnostics
  --gtirb <file>             Matching x64 GTIRB for RVA and switch-table verification
  --lib-dir <directory>       Copy .lib files from a directory (repeatable)
  --resource <file.res>       Add a resource file (repeatable)
  -h, --help                  Show this help

Adjacent lib\ and resources\ directories are discovered automatically.";

const REBUILD_HELP: &str = r"Rebuild a Windows x86/x64 executable.

Usage:
  recastasm rebuild <original.exe> --out <directory> [options]

Options:
  -o, --out <directory>     New or empty output directory (required)
  --mode <auto|fixed-layout|relocatable|leaf>
                            Auto (default) uses fixed layout
  --project-only            Generate the editable project without linking an EXE
  --pdb <file.pdb>          Use the matching PDB (relocatable: split by source)
  --functions-per-asm <n>   Split relocatable assembly by function count
  --name <name>             Output executable name (default: Rebuilt)
  --scan-only               Analyze without building the final executable
  --map <file.map>          Matching MAP file (MSVC-compatible format)
  --audit-map <file.map>    Audit independently against a MAP
  --threads <1-64>          DDisasm threads (default: up to 8)
  --max-passes <1-5>        DDisasm feedback passes (default: 2)
  --incremental-ddisasm    Experimental; requires --mode relocatable, implies --no-cache
  --cache-only              Require cached export and debug listing
  --no-cache                Bypass and do not populate the export cache
  --index-working-mib <n>   Enable mapped indexes with soft writeback target
  -h, --help                Show rebuild help";

const EXPORT_HELP: &str = r"Export GTIRB and MASM using the bundled DDisasm backend.

Usage:
  recastasm export <original.exe> --out <directory> [options]

Options:
  -o, --out <directory>     New or empty output directory (required)
  --debug-listing           Also export the address-bearing MASM listing
  --threads <1-64>          DDisasm analysis threads (default: up to 8)
  --code-hints <file.tsv>    Known-code hints from scan-fixups
  --skip-function-analysis Disable DDisasm function analysis
  --cache-only              Require a cached export
  --no-cache                Bypass and do not populate the export cache
  --index-working-mib <n>   Enable mapped indexes with soft writeback target
  -h, --help                Show export help";

enum Command {
    Help,
    RebuildHelp,
    ExportHelp,
    Version,
    Rebuild(rebuild::Options),
    Export(export::Request),
    InspectPe(PathBuf),
    ParameterDefaults(Option<PathBuf>),
    Project(Box<Options>),
    Scan(scan::Options),
    Audit(PathBuf, PathBuf, PathBuf),
    PdbCheck(PathBuf, PathBuf),
    Layout(scan::layout::Options),
}

fn argument(args: &mut impl Iterator<Item = OsString>) -> Option<OsString> {
    args.next()
        .filter(|arg| !arg.is_empty() && !arg.to_string_lossy().starts_with('-'))
}

fn option_value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, String> {
    argument(args).ok_or_else(|| format!("option '{flag}' requires a value"))
}

fn architecture(value: OsString) -> Result<Architecture, String> {
    match value.to_ascii_lowercase().to_str() {
        Some("x86" | "i386") => Ok(Architecture::X86),
        Some("x64" | "amd64") => Ok(Architecture::X64),
        _ => Err("--arch must be 'x86' or 'x64'".into()),
    }
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter().peekable();
    let Some(command) = args.next() else {
        return Ok(Command::Help);
    };
    match command.to_str() {
        Some("--help" | "-h" | "help") => Ok(Command::Help),
        Some("--version") => Ok(Command::Version),
        Some("rebuild") => {
            if args.peek().is_none_or(|arg| arg == "--help" || arg == "-h") {
                return Ok(Command::RebuildHelp);
            }
            let input = argument(&mut args).ok_or("rebuild requires an EXE")?.into();
            rebuild::parse(input, args).map(Command::Rebuild)
        }
        Some("export") => {
            if args.peek().is_none_or(|arg| arg == "--help" || arg == "-h") {
                return Ok(Command::ExportHelp);
            }
            let input = argument(&mut args).ok_or("export requires an EXE")?.into();
            export::Request::parse(input, args).map(Command::Export)
        }
        Some("inspect-pe") => {
            let path = argument(&mut args).ok_or("inspect-pe requires an EXE or DLL")?;
            if args.next().is_some() {
                return Err("inspect-pe accepts exactly one input file".into());
            }
            Ok(Command::InspectPe(path.into()))
        }
        Some("parameter-defaults") => {
            let path = if args.peek().is_some() {
                Some(
                    argument(&mut args)
                        .ok_or("expected an EXE or DLL path")?
                        .into(),
                )
            } else {
                None
            };
            if args.next().is_some() {
                return Err("parameter-defaults accepts at most one input file".into());
            }
            Ok(Command::ParameterDefaults(path))
        }
        Some(
            "project" | "scan-fixups" | "layout-x86" | "layout-x64" | "audit-map" | "pdb-check",
        ) if args
            .peek()
            .is_some_and(|arg| arg == "--help" || arg == "-h") =>
        {
            Ok(Command::Help)
        }
        Some("scan-fixups") => parse_scan(args),
        Some(cmd @ ("layout-x86" | "layout-x64")) => {
            let original = argument(&mut args)
                .ok_or("fixed layout requires an EXE")?
                .into();
            let (mut out, mut map, mut pdb_entries) = (None, None, None);
            let mut move_leaves = false;
            while let Some(flag) = args.next() {
                let flag = flag.to_string_lossy();
                let mut path = || option_value(&mut args, &flag).map(PathBuf::from);
                match flag.as_ref() {
                    "--help" | "-h" => return Ok(Command::Help),
                    "--move-leaves" => move_leaves = true,
                    "-o" | "--out" | "--output" => out = Some(path()?),
                    "--map" => map = Some(path()?),
                    "--pdb-entries" => pdb_entries = Some(path()?),
                    _ => return Err(format!("unknown option '{flag}'")),
                }
            }
            Ok(Command::Layout(scan::layout::Options {
                arch: if cmd == "layout-x86" {
                    Architecture::X86
                } else {
                    Architecture::X64
                },
                original,
                output: out.ok_or("fixed layout requires --out")?,
                map,
                pdb_entries,
                move_leaves,
            }))
        }
        Some("audit-map") => {
            let (Some(exe), Some(listing), Some(map), None) = (
                argument(&mut args),
                argument(&mut args),
                argument(&mut args),
                args.next(),
            ) else {
                return Err("audit-map requires exactly an EXE, a debug listing and a MAP".into());
            };
            Ok(Command::Audit(exe.into(), listing.into(), map.into()))
        }
        Some("pdb-check") => {
            let (Some(exe), Some(entries), None) =
                (argument(&mut args), argument(&mut args), args.next())
            else {
                return Err("pdb-check requires an EXE and a DIA PDB entry table".into());
            };
            Ok(Command::PdbCheck(exe.into(), entries.into()))
        }
        Some("project") => parse_project(args),
        _ => Err(format!("unknown command '{}'", command.to_string_lossy())),
    }
}

fn parse_project(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let input = argument(&mut args).ok_or("the project command requires an input .asm file")?;
    let mut output = None;
    let mut name = None;
    let mut arch = DEFAULT_ARCHITECTURE;
    let mut image_base = None;
    let mut fixed_image_base = false;
    let mut subsystem = DEFAULT_SUBSYSTEM;
    let mut entry = None;
    let mut address_fixups = None;
    let mut functions_per_asm = None;
    let mut original = None;
    let mut pdb_entries = None;
    let mut lib_dirs = Vec::new();
    let mut resources = Vec::new();

    while let Some(flag) = args.next() {
        let flag = flag.to_string_lossy();
        let mut value = || option_value(&mut args, &flag);
        let mut text = || {
            value()?
                .into_string()
                .map_err(|_| format!("option '{flag}' requires valid Unicode text"))
        };
        match flag.as_ref() {
            "--help" | "-h" => return Ok(Command::Help),
            "-o" | "--out" | "--output" => output = Some(PathBuf::from(value()?)),
            "--name" => name = Some(text()?),
            "--arch" | "--architecture" => arch = architecture(value()?)?,
            "--image-base" => {
                image_base = Some(
                    parse_hex(&text()?).ok_or("--image-base must be a hexadecimal PE address")?,
                );
            }
            "--fixed-image-base" => fixed_image_base = true,
            "--subsystem" => {
                subsystem = match text()?.to_ascii_lowercase().as_str() {
                    "console" => Subsystem::Console,
                    "windows" => Subsystem::Windows,
                    _ => return Err("--subsystem must be 'console' or 'windows'".into()),
                };
            }
            "--entry" => entry = Some(text()?),
            "--address-fixups" => address_fixups = Some(PathBuf::from(value()?)),
            "--functions-per-asm" => {
                functions_per_asm = Some(
                    text()?
                        .parse::<NonZeroUsize>()
                        .map_err(|_| "--functions-per-asm requires a positive integer")?,
                );
            }
            "--original" => original = Some(PathBuf::from(value()?)),
            "--pdb-entries" => pdb_entries = Some(PathBuf::from(value()?)),
            "--lib-dir" => lib_dirs.push(value()?.into()),
            "--resource" => resources.push(value()?.into()),
            _ => return Err(format!("unknown option '{flag}'")),
        }
    }

    let pdb = match (original, pdb_entries) {
        (Some(exe), Some(entries)) => Some((exe, entries)),
        (None, None) => None,
        _ => return Err("project requires --original and --pdb-entries together".into()),
    };
    Ok(Command::Project(Box::new(Options {
        input: input.into(),
        output: output.ok_or("specify an output directory with --out")?,
        arch,
        image_base,
        fixed_image_base,
        name,
        subsystem,
        entry,
        address_fixups,
        unwind: None,
        guard: None,
        functions_per_asm,
        pdb,
        lib_dirs,
        resources,
    })))
}

fn parse_scan(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let original =
        argument(&mut args).ok_or("the scan-fixups command requires an original .exe file")?;
    let listing =
        argument(&mut args).ok_or("the scan-fixups command requires a debug .asm listing")?;
    let mut output = None;
    let mut report = None;
    let mut gtirb = None;
    let mut evidence = None;
    let mut map = None;
    let mut pdb_entries = None;
    let mut arch = DEFAULT_ARCHITECTURE;
    while let Some(flag) = args.next() {
        let flag = flag.to_string_lossy();
        let mut value = || option_value(&mut args, &flag);
        match flag.as_ref() {
            "--help" | "-h" => return Ok(Command::Help),
            "-o" | "--out" | "--output" => output = Some(PathBuf::from(value()?)),
            "--report" => report = Some(PathBuf::from(value()?)),
            "--gtirb" => gtirb = Some(PathBuf::from(value()?)),
            "--evidence" => evidence = Some(PathBuf::from(value()?)),
            "--map" => map = Some(PathBuf::from(value()?)),
            "--pdb-entries" => pdb_entries = Some(PathBuf::from(value()?)),
            "--arch" | "--architecture" => arch = architecture(value()?)?,
            _ => return Err(format!("unknown option '{flag}'")),
        }
    }
    Ok(Command::Scan(scan::Options {
        original: original.into(),
        listing: listing.into(),
        gtirb,
        output: output.ok_or("specify a manifest path with --out")?,
        report,
        evidence,
        known_code: None,
        map,
        pdb_entries,
        arch,
    }))
}

fn parse_hex(text: &str) -> Option<u64> {
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
}

fn execute(command: Command) -> Result<(), String> {
    use recastasm::progress::{Stage, report};

    match command {
        Command::Help => println!("RecastASM {VERSION}\n{HELP}"),
        Command::RebuildHelp => println!("{REBUILD_HELP}"),
        Command::ExportHelp => println!("{EXPORT_HELP}"),
        Command::Version => println!("{VERSION}"),
        Command::Rebuild(options) => rebuild::run(options)?,
        Command::Export(request) => request.run()?,
        Command::InspectPe(path) => {
            report(Stage::InspectingPe);
            let info = scan::pe_info(&path)?;
            println!("{}", serde_json::to_string(&info).map_err(export::error)?);
        }
        Command::ParameterDefaults(path) => {
            let defaults = BackendDefaults {
                threads: export::default_threads(),
                rebuild_max_passes: rebuild::DEFAULT_MAX_PASSES,
                rebuild_name: rebuild::DEFAULT_NAME.into(),
                architecture: DEFAULT_ARCHITECTURE,
                subsystem: DEFAULT_SUBSYSTEM,
                inspection: path.as_deref().map(scan::pe_info),
                input_file_size: path
                    .as_deref()
                    .and_then(|path| std::fs::metadata(path).ok())
                    .map(|metadata| metadata.len()),
            };
            println!(
                "{}",
                serde_json::to_string(&defaults).map_err(export::error)?
            );
        }
        Command::Project(options) => {
            report(Stage::CreatingProject);
            let report = project::create(&options)?;
            println!(
                "Created {}",
                report.directory.join("CMakeLists.txt").display()
            );
            println!("Assembly: {}", report.assembly.display());
            if report.parts != 0 {
                println!("Assembly fragments: {}", report.parts);
            }
            if report.address_fixups > 0 {
                println!("Address fixups applied: {}", report.address_fixups);
            }
            println!(
                "Libraries copied: {}; resources copied: {}",
                report.libraries, report.resources
            );
            for library in report.unresolved {
                eprintln!(
                    "warning: INCLUDELIB '{library}' was not copied; it must be on the linker library search path"
                );
            }
            println!(
                "Build with: pwsh -NoProfile -File \"{}\" -Configuration Release",
                report.directory.join("build.ps1").display()
            );
        }
        Command::Layout(options) => {
            report(Stage::GeneratingLayout);
            scan::layout::generate(&options)?;
        }
        Command::Audit(exe, listing, map) => {
            report(Stage::Verifying);
            print!("{}", scan::audit(&exe, &listing, &map)?);
        }
        Command::PdbCheck(exe, entries) => {
            report(Stage::Verifying);
            let pdb = scan::load_pdb_symbols(&exe, &entries)?;
            println!(
                "Matched PDB: {} function entries; {} with source files.",
                pdb.entries.len(),
                pdb.sources.len()
            );
        }
        Command::Scan(options) => {
            report(Stage::Scanning);
            let report = scan::run(&options)?;
            println!(
                "Scanned {} candidates; emitted {} fixups; {} require review.",
                report.candidates, report.emitted, report.reviewed
            );
            println!("Manifest: {}", report.manifest.display());
            println!("Report: {}", report.report.display());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let command = match parse(env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("error: {error}\nRun 'recastasm --help' for usage.");
            return ExitCode::from(2);
        }
    };
    match execute(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
