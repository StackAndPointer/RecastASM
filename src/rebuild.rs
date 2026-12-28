// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    env,
    ffi::OsString,
    fs,
    num::NonZeroUsize,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use crate::{
    export::{self, error, hash, write_json},
    option_value,
    project::{self, Architecture, Subsystem},
    scan::{self, PeMetadata, layout},
    toolchain::{Tools, check},
};

mod refinement;

pub(crate) const DEFAULT_NAME: &str = "Rebuilt";
pub(crate) const DEFAULT_MAX_PASSES: u8 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    FixedLayout,
    Relocatable,
    Leaf,
}

#[derive(Debug)]
pub struct Options {
    input: PathBuf,
    output: PathBuf,
    name: String,
    mode: Mode,
    functions_per_asm: Option<NonZeroUsize>,
    map: Option<PathBuf>,
    pdb: Option<PathBuf>,
    audit_map: Option<PathBuf>,
    threads: u8,
    max_passes: u8,
    cache_only: bool,
    no_cache: bool,
    incremental_ddisasm: bool,
    index_working_mib: Option<u32>,
    scan_only: bool,
    project_only: bool,
}

pub fn parse(input: PathBuf, mut args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let (mut output, mut name) = (None, String::from(DEFAULT_NAME));
    let mut mode = Mode::default();
    let (mut functions_per_asm, mut map, mut pdb, mut audit_map) = (None, None, None, None);
    let mut threads = export::default_threads();
    let mut max_passes = DEFAULT_MAX_PASSES;
    let (mut cache_only, mut no_cache, mut index_working_mib, mut scan_only) =
        (false, false, None, false);
    let (mut project_only, mut incremental_ddisasm) = (false, false);
    while let Some(flag) = args.next() {
        let flag = flag.to_string_lossy();
        let mut value = || option_value(&mut args, &flag);
        let mut text = || {
            value()?
                .into_string()
                .map_err(|_| format!("Invalid value for {flag}"))
        };
        match flag.as_ref() {
            "-o" | "--out" => output = Some(value()?.into()),
            "--name" => name = text()?,
            "--mode" => {
                mode = match text()?.as_str() {
                    "auto" | "fixed-layout" => Mode::FixedLayout,
                    "relocatable" => Mode::Relocatable,
                    "leaf" => Mode::Leaf,
                    _ => {
                        return Err("--mode must be auto, fixed-layout, relocatable or leaf".into());
                    }
                }
            }
            "--functions-per-asm" => {
                functions_per_asm = Some(
                    bounded(&text()?, 1, i32::MAX as usize, &flag)?
                        .try_into()
                        .map_err(error)?,
                )
            }
            "--map" => map = Some(value()?.into()),
            "--pdb" => pdb = Some(value()?.into()),
            "--audit-map" => audit_map = Some(value()?.into()),
            "--threads" => threads = bounded(&text()?, 1, 64, &flag)? as u8,
            "--max-passes" => max_passes = bounded(&text()?, 1, 5, &flag)? as u8,
            "--index-working-mib" => {
                index_working_mib = Some(bounded(&text()?, 0, 1_048_576, &flag)? as u32)
            }
            "--cache-only" => cache_only = true,
            "--no-cache" => no_cache = true,
            "--incremental-ddisasm" => incremental_ddisasm = true,
            "--scan-only" => scan_only = true,
            "--project-only" => project_only = true,
            _ => return Err(format!("unknown rebuild option '{flag}'")),
        }
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("--name must contain only letters, digits, underscore or hyphen".into());
    }
    no_cache |= incremental_ddisasm;
    if mode != Mode::Relocatable
        && (functions_per_asm.is_some() || index_working_mib.is_some() || cache_only || no_cache)
    {
        return Err("DDisasm incremental mode, cache control, mapped indexes and ASM fragments require --mode relocatable; auto uses fixed layout".into());
    }
    if functions_per_asm.is_some() && scan_only {
        return Err("--functions-per-asm requires a project build, not --scan-only".into());
    }
    if scan_only && project_only {
        return Err("Choose --scan-only or --project-only, not both".into());
    }
    if audit_map.is_some() && (map.is_some() || pdb.is_some()) {
        return Err("Run independent acceptance without --map or --pdb".into());
    }
    if audit_map.is_some() && mode == Mode::Leaf {
        return Err(
            "Leaf relayout changes function RVAs; original-address MAP auditing is not supported"
                .into(),
        );
    }
    if cache_only && no_cache {
        return Err("Choose --cache-only or --no-cache, not both".into());
    }
    Ok(Options {
        input,
        output: output.ok_or("rebuild requires --out")?,
        name,
        mode,
        functions_per_asm,
        map,
        pdb,
        audit_map,
        threads,
        max_passes,
        cache_only,
        no_cache,
        incremental_ddisasm,
        index_working_mib,
        scan_only,
        project_only,
    })
}

pub(crate) fn bounded(value: &str, min: usize, max: usize, flag: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| format!("{flag} must be an integer from {min} to {max}"))
}

pub fn run(options: Options) -> Result<(), String> {
    recastasm::progress::report(recastasm::progress::Stage::InspectingPe);
    let input = input_exe(&options.input)?;
    let out = empty_directory(&options.output)?;
    let input_folder = out.join("input");
    fs::create_dir(&input_folder).map_err(error)?;
    let original = input_folder.join(input.file_name().ok_or("Missing input file name")?);
    fs::copy(&input, &original).map_err(error)?;
    let metadata = scan::pe_metadata(&original)?;
    let mode = options.mode;
    let mut report = json!({
        "InputSha256": hash(&original)?, "RecastSha256": hash(&env::current_exe().map_err(error)?)?,
        "Architecture": metadata.arch.name(), "ImageBase": format!("{:X}", metadata.base),
        "Subsystem": match metadata.subsystem { Subsystem::Windows => "windows", Subsystem::Console => "console" },
        "Mode": if options.map.is_some() || options.pdb.is_some() { "assisted" } else { "exe-only" },
        "Backend": match mode { Mode::FixedLayout => "Layout", Mode::Leaf => "Leaf", _ => "DDisasm" },
        "LayoutMode": if mode == Mode::FixedLayout { "FixedLayout" } else { "Relocatable" },
        "InputControlFlowGuard": metadata.control_flow_guard,
        "Passes": [],
    });
    let result = rebuild(&options, mode, &metadata, &out, original, &mut report);
    if let Err(message) = &result {
        if report.get("Failure").is_none() {
            report["Failure"] = json!({ "Message": message });
        }
    }
    let saved = write_json(&out.join("rebuild.json"), &report);
    result.and(saved)
}

fn rebuild(
    options: &Options,
    mode: Mode,
    metadata: &PeMetadata,
    out: &Path,
    original: PathBuf,
    report: &mut Value,
) -> Result<(), String> {
    use recastasm::progress::{Stage, report as progress};

    println!(
        "Layout mode: {} ({}, {})",
        report["LayoutMode"].as_str().unwrap_or_default(),
        report["Backend"].as_str().unwrap_or_default(),
        metadata.arch.name()
    );
    let guard = if mode == Mode::Relocatable && metadata.control_flow_guard && !options.scan_only {
        match scan::GuardPlan::load(&original) {
            Ok(plan) => {
                report["InputGuardCfRows"] = plan.rows.len().into();
                Some(plan)
            }
            Err(reason) => {
                let message = format!(
                    "Relocatable rebuild cannot preserve Control Flow Guard (CFG): {reason}. Use --mode fixed-layout to preserve it, or --scan-only for diagnostics."
                );
                report["Failure"] = json!({ "Stage": "InspectPE", "Message": message });
                return Err(message);
            }
        }
    } else {
        None
    };
    if let Some(map) = &options.map {
        report["MapSha256"] = hash(map)?.into();
    }
    let pdb = options
        .pdb
        .as_deref()
        .map(|pdb| -> Result<PathBuf, String> {
            report["PdbSha256"] = hash(pdb)?.into();
            let table = read_pdb(pdb)?;
            let path = out.join("pdb.tsv");
            fs::write(&path, table).map_err(error)?;
            let symbols = scan::load_pdb_symbols(&original, &path)?;
            report["PdbEntries"] = symbols.entries.len().into();
            Ok(path)
        })
        .transpose()?;
    let project = out.join("project");
    let tools = Tools::discover(metadata.arch)?;
    if matches!(mode, Mode::FixedLayout | Mode::Leaf) {
        let layout = layout::Options {
            arch: metadata.arch,
            original,
            output: project,
            map: options.map.clone(),
            pdb_entries: pdb,
            move_leaves: mode == Mode::Leaf,
        };
        if layout.move_leaves {
            report["RelocationScope"] = "DirectCallLeaves".into();
        }
        progress(Stage::GeneratingLayout);
        layout::generate_with_tools(&layout, Some(&tools))?;
        report["Project"] = "project".into();
        report["Assembly"] = "project/code.asm".into();
        if !options.scan_only && !options.project_only {
            progress(Stage::Building);
            let build = layout::assemble(&layout, &tools, &options.name)?;
            report["VerifiedSections"] = build.sections.into();
            if layout.move_leaves {
                report["MovedFunctions"] = build.moved.into();
                report["VerifiedCalls"] = build.calls.into();
            }
            report["OutputSha256"] = hash(&build.executable)?.into();
            println!("Rebuilt: {}", build.executable.display());
        }
        progress(Stage::Verifying);
        return audit(
            &layout.original,
            &layout.output.join("code.boundaries"),
            options.audit_map.as_deref(),
            out,
        );
    }
    report["DDisasmThreads"] = options.threads.into();
    report["DDisasmExecution"] = if options.incremental_ddisasm {
        "IncrementalSessionV1"
    } else {
        "IndependentPasses"
    }
    .into();

    let engine = export::Engine::new(&tools)?;
    let mut feedback = None;
    let mut refinement = refinement::Refinement::default();
    let mut hints = None;
    let mut selected = None;
    let mut baseline = None;
    let mut baseline_artifacts = None;
    for pass in 1..=options.max_passes {
        let dir = out.join(format!("pass-{pass}"));
        let input_hash = report["InputSha256"].as_str().ok_or("Missing input hash")?;
        let export_options = export::Options {
            input: &original,
            input_hash,
            output: &dir,
            hints: hints.as_deref(),
            threads: options.threads,
            cache_only: options.cache_only,
            no_cache: options.no_cache,
            debug: true,
            skip_function_analysis: false,
            index_working_mib: options.index_working_mib,
            has_resources: metadata.resources,
        };
        let incremental_update = feedback.is_some();
        let export = if options.incremental_ddisasm {
            engine.run_with_feedback(&tools, &export_options, &mut feedback)
        } else {
            engine.run(&tools, &export_options)
        };
        let export = match export {
            Ok(result) => result,
            Err(message) => {
                report["Failure"] = json!({ "Stage": "Export", "Pass": pass, "Message": message });
                return Err(message);
            }
        };
        let listing = export.debug_listing;
        let fixes = dir.join("fixups.txt");
        progress(Stage::Scanning);
        let scan = scan::run_with_baseline(
            &scan::Options {
                original: original.clone(),
                listing: listing.clone(),
                gtirb: Some(export.ir),
                output: fixes.clone(),
                report: None,
                evidence: None,
                known_code: hints.clone(),
                map: options.map.clone(),
                pdb_entries: pdb.clone(),
                arch: metadata.arch,
            },
            baseline.as_ref(),
        )?;
        if pass == 1 {
            baseline = Some(scan.entries.evidence.clone());
        }
        let round = refinement.observe(scan.entries, pass == options.max_passes);
        let lineage = dir.join("evidence-lineage.tsv");
        fs::write(&lineage, refinement.lineage_tsv()).map_err(error)?;
        let manifest_hash = hash(&fixes)?;
        report["Passes"].as_array_mut().ok_or("Invalid rebuild report")?.push(json!({
            "Key": export.key, "CacheHit": export.cache_hit, "DebugCacheHit": export.debug_hit,
            "IncrementalUpdate": incremental_update,
            "HintsSha256": export.hints_hash, "ManifestSha256": manifest_hash, "MissingEntries": round.missing,
            "NewCodeHints": round.new_hints, "RecoveredEntries": round.recovered, "LostEntries": round.lost,
            "RetractedEntries": round.retracted,
            "WorklistEntries": round.worklist_entries,
            "ChangedEvidenceSources": round.changed_sources,
            "ChangedEvidenceSourceNames": round.changed_source_names,
            "ScheduledCodeHints": round.new_hints,
            "ScheduledEntries": round.scheduled_entries.iter().map(|entry| format!("0x{entry:X}")).collect::<Vec<_>>(),
            "RetryAfterEvidenceRetraction": round.retry_after_retraction,
            "EvidenceDependencies": refinement.dependency_count(),
            "ReverseEvidenceDependencies": refinement.reverse_dependency_count(),
            "EvidenceLineage": format!("pass-{pass}/evidence-lineage.tsv"),
            "RemovedEvidenceRecords": round.removed_records.iter().map(|(entry, record)| json!({
                "Entry": format!("0x{entry:X}"), "Record": record,
            })).collect::<Vec<_>>(),
            "RetractedEvidence": round.retractions.iter().map(|retraction| json!({
                "Entry": format!("0x{:X}", retraction.entry),
                "Sources": retraction.sources,
                "Reason": if retraction.boundary_vetoes.is_empty() {
                    "support-withdrawn"
                } else {
                    "boundary-veto"
                },
                "PriorSupport": retraction.prior_support,
                "BoundaryVetoes": retraction.boundary_vetoes,
            })).collect::<Vec<_>>(),
        }));
        let artifacts = (listing, fixes, scan.unwind);
        if pass == 1 {
            baseline_artifacts = Some(artifacts);
            report["SelectedPass"] = 1.into();
        } else if round.select {
            report["SelectedPass"] = pass.into();
            selected = Some(artifacts);
        } else if round.fallback {
            report["SelectedPass"] = 1.into();
            selected = None;
        }
        let unresolved = refinement.unresolved();
        report["UnresolvedEntries"] = unresolved.len().into();
        if let Some(reason) = round.stop {
            report["RefinementStop"] = reason.into();
        }
        write_json(&out.join("rebuild.json"), report)?;
        if let Some(reason) = round.stop {
            if !unresolved.is_empty() {
                let path = out.join("unresolved-entries.tsv");
                let detail: String = unresolved.iter().map(|va| format!("0x{va:x}\n")).collect();
                fs::write(&path, detail).map_err(error)?;
                eprintln!(
                    "warning: {} unresolved entries in pass {}; {reason}; see {} and {}",
                    unresolved.len(),
                    report["SelectedPass"],
                    path.display(),
                    scan.report.display()
                );
            } else if round.lost > 0 {
                eprintln!(
                    "warning: pass {pass} lost {} verified entries; keeping pass {}",
                    round.lost, report["SelectedPass"]
                );
            }
            break;
        }
        let next = dir.join("next.tsv");
        fs::write(&next, refinement.hints()).map_err(error)?;
        hints = Some(next);
    }
    if let Some(session) = feedback {
        session.finish()?;
    }
    let (listing, fixes, unwind) = selected
        .or(baseline_artifacts)
        .ok_or("No export passes completed")?;
    if !options.scan_only {
        if guard.as_ref().is_some_and(|plan| plan.has_unwind) && unwind.is_none() {
            return Err(
                "Cannot relink CFG image without its x64 exception directory; see fixups report"
                    .into(),
            );
        }
        let unwind_validation = unwind.as_ref().map(|plan| plan.validation());
        progress(Stage::CreatingProject);
        let project_report = project::create(&project::Options {
            input: listing.clone(),
            output: project.clone(),
            arch: metadata.arch,
            image_base: Some(metadata.base),
            fixed_image_base: metadata.fixed,
            name: Some(options.name.clone()),
            subsystem: metadata.subsystem,
            entry: Some("__EntryPoint".into()),
            address_fixups: Some(fixes),
            unwind,
            guard: guard.clone(),
            functions_per_asm: options.functions_per_asm,
            pdb: pdb.map(|path| (original.clone(), path)),
            lib_dirs: vec![],
            resources: vec![],
        })?;
        report["Project"] = "project".into();
        report["Assembly"] = relative_artifact(out, &project_report.assembly)?.into();
        if project.join("asm-parts.tsv").is_file() {
            report["AssemblyFragments"] = project_report.parts.into();
            if let Some(count) = options.functions_per_asm {
                report["FunctionsPerAsm"] = count.get().into();
            }
            if options.pdb.is_some() {
                let rows = fs::read_to_string(project.join("asm-parts.tsv")).map_err(error)?;
                let grouped: usize = rows
                    .lines()
                    .skip(1)
                    .filter_map(|row| {
                        let (_, rest) = row.split_once('\t')?;
                        let (procedures, source) = rest.split_once('\t')?;
                        (!source.is_empty())
                            .then(|| procedures.parse::<usize>().ok())
                            .flatten()
                    })
                    .sum();
                report["PdbGroupedProcedures"] = grouped.into();
            }
        }
        if options.project_only {
            return audit(&original, &listing, options.audit_map.as_deref(), out);
        }
        progress(Stage::Building);
        assemble_project(&tools, &project, metadata.arch)?;
        progress(Stage::Verifying);
        let executable = project
            .join("bin/Release")
            .join(format!("{}.exe", options.name));
        if let Some(validation) = unwind_validation {
            scan::validate_rebuilt_unwind(&executable, &validation)?;
            report["RebuiltUnwindRows"] = validation.rows().into();
            report["RebuiltHandlerRows"] = validation.handler_rows().into();
        }
        if let Some(guard) = guard {
            guard.validate_rebuilt(&executable)?;
            report["RebuiltGuardCfRows"] = guard.rows.len().into();
        }
        report["OutputSha256"] = hash(&executable)?.into();
        println!("Rebuilt: {}", executable.display());
    } else {
        report["Assembly"] = relative_artifact(out, &listing)?.into();
    }
    progress(Stage::Verifying);
    audit(&original, &listing, options.audit_map.as_deref(), out)
}

fn relative_artifact(root: &Path, path: &Path) -> Result<String, String> {
    Ok(path
        .strip_prefix(root)
        .map_err(error)?
        .to_string_lossy()
        .replace('\\', "/"))
}

fn assemble_project(tools: &Tools, project: &Path, arch: Architecture) -> Result<(), String> {
    let generator = if tools.find("ninja.exe").is_ok() {
        "Ninja"
    } else {
        tools
            .find("nmake.exe")
            .map_err(|_| "Install Ninja or NMake")?;
        "NMake Makefiles"
    };
    let mut cmake = tools
        .run("cmake.exe")
        .map_err(|_| "Install CMake 3.26 or later")?;
    check(cmake.current_dir(project).args([
        "-S",
        ".",
        "-B",
        "build/Release",
        "-G",
        generator,
        "-DCMAKE_BUILD_TYPE=Release",
        &format!("-DCMAKE_ASM_MASM_COMPILER={}", arch.masm()),
        "-DCMAKE_LINKER=link.exe",
    ]))?;
    check(tools.run("cmake.exe")?.current_dir(project).args([
        "--build",
        "build/Release",
        "--parallel",
    ]))
}

fn audit(
    original: &Path,
    listing: &Path,
    audit_map: Option<&Path>,
    output: &Path,
) -> Result<(), String> {
    if let Some(map) = audit_map {
        let summary = scan::audit(original, listing, map)?;
        print!("{summary}");
        fs::write(output.join("audit.txt"), summary).map_err(error)?;
    }
    Ok(())
}

fn read_pdb(pdb: &Path) -> Result<String, String> {
    #[cfg(windows)]
    {
        let exe = env::current_exe().map_err(error)?;
        let directory = exe.parent().ok_or("Missing executable directory")?;
        let mut dll = directory.join("msdia140.dll");
        if !dll.is_file() && directory.ends_with("target/debug") {
            dll = directory.with_file_name("release").join("msdia140.dll");
        }
        crate::dia::read(&dll, pdb)
    }
    #[cfg(not(windows))]
    {
        let _ = pdb;
        Err("Microsoft DIA requires Windows".into())
    }
}

pub(crate) fn input_exe(input: &Path) -> Result<PathBuf, String> {
    let path = std::path::absolute(input).map_err(error)?;
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        || !path.is_file()
    {
        return Err(format!("Expected an existing EXE: {}", path.display()));
    }
    Ok(path)
}

pub(crate) fn empty_directory(output: &Path) -> Result<PathBuf, String> {
    let out = std::path::absolute(output).map_err(error)?;
    fs::create_dir_all(&out).map_err(error)?;
    if fs::read_dir(&out).map_err(error)?.next().is_some() {
        return Err(format!(
            "Use a new or empty output directory: {}",
            out.display()
        ));
    }
    Ok(out)
}
