// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::*;
use recastasm::shared::{Architecture, PeInfo};

const LANG: Language = Language::English;

fn form(operation: Operation, input: Option<&str>) -> BackendForm {
    BackendForm::new(operation, input.map(PathBuf::from), None)
}

fn defaults() -> BackendDefaults {
    BackendDefaults {
        threads: 6,
        rebuild_max_passes: 2,
        rebuild_name: "Rebuilt".into(),
        architecture: Architecture::X64,
        subsystem: Subsystem::Console,
        input_file_size: Some(8 * 1024 * 1024),
        inspection: Some(Ok(PeInfo {
            architecture: Architecture::X86,
            subsystem: Subsystem::Windows,
            machine: 0x14c,
            timestamp: 0,
            image_base: 0x400000,
            entry_point_rva: 0x1000,
            image_size: 0x2000,
            headers_size: 0x400,
            file_characteristics: 1,
            sections: vec![],
        })),
    }
}

#[test]
fn prefill_project_from_pe_without_passing_reference_or_guessing_entry() {
    let mut form = form(Operation::Project, Some("listing.asm"));
    let reference = "test sample.exe";
    form.values.insert(DEFAULTS_PE.key, reference.into());
    assert_eq!(form.defaults_input(), Some(reference.into()));
    form.apply_defaults(Some(&defaults()));
    assert_eq!(
        form.arguments(LANG).unwrap(),
        [
            "project",
            "listing.asm",
            "--out",
            "listing-RecastASM",
            "--arch",
            "x86",
            "--subsystem",
            "windows",
            "--image-base",
            "0x400000",
            "--fixed-image-base",
        ]
    );
}

#[test]
fn manual_values_survive_switches_and_detaching_the_original_clears_pe_defaults() {
    let mut form = BackendForm::new(
        Operation::Project,
        Some("exported.asm".into()),
        Some("original.exe".into()),
    );
    assert_eq!(form.defaults_input(), Some("original.exe".into()));
    let mut defaults = defaults();
    form.apply_defaults(Some(&defaults));
    form.values.insert(SUBSYSTEM.key, "windows".into());
    form.edited.insert(SUBSYSTEM.key);
    form.select(Operation::Rebuild);
    form.apply_defaults(Some(&defaults));
    assert_eq!(form.values[THREADS.key], "6");
    assert_eq!(form.values[PASSES.key], "2");
    assert_eq!(form.values[MODE.key], "auto");
    form.select(Operation::Project);
    form.values.insert(ASM.key, "other.asm".into());
    assert_eq!(form.defaults_input(), None);
    defaults.inspection = None;
    form.apply_defaults(Some(&defaults));
    assert_eq!(form.values[ARCH.key], "x64");
    assert_eq!(form.values[SUBSYSTEM.key], "windows");
    assert!(form.values[BASE.key].is_empty());
    assert!(form.values[FIXED_BASE.key].is_empty());
}

#[test]
fn export_preserves_paths_cache_options_and_explicit_zero() {
    let mut form = form(Operation::Export, Some("some folder/Example Name.exe"));
    form.values.insert(DEBUG.key, String::new());
    form.values.insert(OUTPUT.key, "output folder".into());
    form.values.insert(THREADS.key, "1".into());
    form.values.insert(CACHE.key, "--no-cache".into());
    form.values.insert(INDEX.key, "0".into());
    assert_eq!(
        form.arguments(LANG).unwrap(),
        [
            "export",
            "some folder/Example Name.exe",
            "--out",
            "output folder",
            "--threads",
            "1",
            "--no-cache",
            "--index-working-mib",
            "0",
        ]
    );
    assert!(!form.debug_listing());
}

#[test]
fn blank_export_path_is_left_for_the_background_job() {
    let mut form = form(Operation::Export, Some("sample.exe"));
    form.values.insert(OUTPUT.key, " \t ".into());
    assert_eq!(form.output(), None);
    assert_eq!(
        form.arguments(LANG).unwrap(),
        ["export", "sample.exe", "--debug-listing"]
    );
}

#[test]
fn layout_exports_run_the_same_project_pipeline_without_linking() {
    let mut form = form(Operation::Export, Some("sample.exe"));
    form.values.insert(THREADS.key, "2".into());
    for mode in [RebuildMode::Fixed, RebuildMode::Leaf] {
        form.values.insert(MODE.key, mode.key().into());
        assert_eq!(
            form.arguments(LANG).unwrap(),
            [
                "rebuild",
                "sample.exe",
                "--mode",
                mode.key(),
                "--project-only"
            ]
        );
    }
    form.values
        .insert(MODE.key, RebuildMode::Relocatable.key().into());
    assert_eq!(
        form.arguments(LANG).unwrap(),
        [
            "rebuild",
            "sample.exe",
            "--mode",
            "relocatable",
            "--threads",
            "2",
            "--project-only"
        ]
    );
}

#[test]
fn project_from_pe_uses_layout_pipeline_while_masm_keeps_its_own_flags() {
    let mut form = BackendForm::new(
        Operation::Project,
        Some("listing.asm".into()),
        Some("original.exe".into()),
    );
    form.values.insert(SPLIT.key, "12".into());
    for mode in RebuildMode::ALL {
        form.values.insert(MODE.key, mode.key().into());
        let args = form.arguments(LANG).unwrap();
        assert_eq!(args[..2], ["rebuild", "original.exe"]);
        assert!(args.iter().any(|arg| arg == "--project-only"));
        assert!(!args.iter().any(|arg| arg == "--arch"));
        assert_eq!(
            args.iter().any(|arg| arg == "--functions-per-asm"),
            mode == RebuildMode::Relocatable
        );
    }
    form.values
        .insert(MODE.key, RebuildMode::ExistingAsm.key().into());
    assert_eq!(
        form.arguments(LANG).unwrap()[..2],
        ["project", "listing.asm"]
    );
}

#[test]
fn new_document_refreshes_inferred_inputs_without_replacing_manual_drafts() {
    let mut form = form(Operation::Project, Some("before.asm"));
    form.select(Operation::Scan);
    form.values.insert(ASM_LISTING.key, "manual.asm".into());
    form.edited.insert(ASM_LISTING.key);
    form.update_seed(Some("after.asm".into()), Some("sample.exe".into()));
    assert_eq!(form.assembly_input(), Some("manual.asm".into()));
    form.select(Operation::Project);
    assert_eq!(form.assembly_input(), Some("after.asm".into()));
}

#[test]
fn project_passes_repeatable_flags_and_keeps_explicit_target() {
    let mut form = form(Operation::Project, Some("test source.asm"));
    form.values.insert(ARCH.key, "x86".into());
    form.values.insert(SUBSYSTEM.key, "windows".into());
    form.values
        .insert(LIBS.key, "first library\n\nsecond library".into());
    form.values
        .insert(RESOURCES.key, "first icon.res\nsecond icon.res".into());
    assert_eq!(
        form.arguments(LANG).unwrap(),
        [
            "project",
            "test source.asm",
            "--out",
            "test source-RecastASM",
            "--arch",
            "x86",
            "--subsystem",
            "windows",
            "--lib-dir",
            "first library",
            "--lib-dir",
            "second library",
            "--resource",
            "first icon.res",
            "--resource",
            "second icon.res",
        ]
    );
    form.select(Operation::Export);
    assert!(form.arguments(LANG).is_err());
    form.select(Operation::Project);
    assert_eq!(form.values[ARCH.key], "x86");
    assert_eq!(form.values[LIBS.key], "first library\n\nsecond library");
    form.values.insert(PDB_TABLE.key, "entries.tsv".into());
    assert!(form.arguments(LANG).unwrap_err().contains("set together"));
}

#[test]
fn ranges_and_required_fields_are_checked_without_defaulting() {
    let mut form = form(Operation::Rebuild, Some("sample.exe"));
    form.values.insert(MODE.key, "relocatable".into());
    form.values.insert(THREADS.key, "65".into());
    assert!(form.arguments(LANG).unwrap_err().contains("1..=64"));
    form.values.insert(THREADS.key, String::new());
    form.values.insert(OUTPUT.key, " ".into());
    assert!(form.arguments(LANG).unwrap_err().contains("required"));
}

#[test]
fn only_relocatable_sends_advanced_ddisasm_drafts() {
    let mut form = form(Operation::Rebuild, Some("sample.exe"));
    for (key, value) in [
        (SPLIT_REBUILD.key, "20"),
        (THREADS.key, "4"),
        (PASSES.key, "3"),
        (CACHE.key, "--no-cache"),
        (INDEX.key, "0"),
    ] {
        form.values.insert(key, value.into());
    }
    for mode in RebuildMode::ALL {
        form.values.insert(MODE.key, mode.key().into());
        let mut expected = vec![
            "rebuild",
            "sample.exe",
            "--out",
            "sample-rebuild",
            "--mode",
            mode.key(),
        ];
        if mode == RebuildMode::Relocatable {
            expected.extend([
                "--functions-per-asm",
                "20",
                "--threads",
                "4",
                "--max-passes",
                "3",
                "--no-cache",
                "--index-working-mib",
                "0",
            ]);
        }
        assert_eq!(form.arguments(LANG).unwrap(), expected);
    }
    form.values.insert(MODE.key, "relocatable".into());
    form.values.insert(SCAN_ONLY.key, "true".into());
    form.values.insert(NAME.key, "!invalid hidden draft".into());
    let args = form.arguments(LANG).unwrap();
    assert!(args.iter().any(|arg| arg == "--scan-only"));
    assert!(
        !args
            .iter()
            .any(|arg| arg == "--functions-per-asm" || arg == "--name")
    );
}

#[test]
fn verification_and_symbol_drafts_cannot_conflict_or_leak_into_leaf_mode() {
    let mut form = form(Operation::Rebuild, Some("sample.exe"));
    form.values.insert(PDB.key, "sample.pdb".into());
    form.values.insert(MAP.key, "sample.map".into());
    form.values.insert(SYMBOL_SOURCE.key, "audit".into());
    assert!(form.arguments(LANG).is_err());
    form.values.insert(AUDIT_MAP.key, "audit.map".into());
    for (mode, source, flags) in [
        ("fixed-layout", "audit", &["--audit-map", "audit.map"][..]),
        ("leaf", "audit", &[][..]),
        (
            "leaf",
            "assisted",
            &["--pdb", "sample.pdb", "--map", "sample.map"][..],
        ),
        ("relocatable", "audit", &["--audit-map", "audit.map"][..]),
    ] {
        form.values.insert(MODE.key, mode.into());
        form.values.insert(SYMBOL_SOURCE.key, source.into());
        let args = form.arguments(LANG).unwrap();
        assert_eq!(&args[6..], flags);
    }
}

#[test]
fn auto_preserves_symbol_assistance_without_enabling_ddisasm() {
    for operation in Operation::MAIN {
        let mut form = form(operation, Some("sample.exe"));
        form.values.insert(MODE.key, "auto".into());
        form.values.insert(OUTPUT.key, "test-output".into());
        form.values.insert(SYMBOL_SOURCE.key, "assisted".into());
        form.values.insert(PDB.key, "sample.pdb".into());
        form.values.insert(THREADS.key, "3".into());
        let args = form.arguments(LANG).unwrap();
        assert!(args.windows(2).any(|args| args == ["--mode", "auto"]));
        assert!(args.windows(2).any(|args| args == ["--pdb", "sample.pdb"]));
        assert!(!args.iter().any(|arg| arg == "--threads"));
    }
}

#[test]
fn incremental_ddisasm_is_opt_in_and_tracks_compatible_modes() {
    let flag = INCREMENTAL_DDISASM.key;
    for operation in Operation::MAIN {
        let mut form = form(operation, Some("sample.exe"));
        form.values.insert(OUTPUT.key, "test-output".into());
        form.values.insert(MODE.key, "relocatable".into());
        form.values.insert(CACHE.key, "--cache-only".into());
        let args = form.arguments(LANG).unwrap();
        assert!(!args.iter().any(|arg| arg == flag));
        assert!(args.iter().any(|arg| arg == "--cache-only"));

        form.values.insert(flag, "true".into());
        for mode in RebuildMode::ALL {
            form.values.insert(MODE.key, mode.key().into());
            let args = form.arguments(LANG).unwrap();
            let active = mode == RebuildMode::Relocatable;
            assert_eq!(form.active_field(&INCREMENTAL_DDISASM), active);
            assert_eq!(
                args.iter().filter(|arg| *arg == flag).count(),
                usize::from(active)
            );
            assert!(
                !args
                    .iter()
                    .any(|arg| arg == "--cache-only" || arg == "--no-cache")
            );
        }
        if operation != Operation::Rebuild {
            let mode = if operation == Operation::Export {
                RebuildMode::RawListing
            } else {
                form.values.insert(ASM.key, "input.asm".into());
                RebuildMode::ExistingAsm
            };
            form.values.insert(MODE.key, mode.key().into());
            assert!(!form.active_field(&INCREMENTAL_DDISASM));
            assert!(!form.arguments(LANG).unwrap().iter().any(|arg| arg == flag));
        }

        form.values.insert(MODE.key, "relocatable".into());
        form.values.insert(flag, String::new());
        assert!(
            form.arguments(LANG)
                .unwrap()
                .iter()
                .any(|arg| arg == "--cache-only")
        );
    }
}

#[test]
fn output_suggestion_moves_with_the_input_until_manually_changed() {
    let mut form = form(Operation::Rebuild, Some("old.exe"));
    form.set_input("new.exe".into());
    assert_eq!(form.output(), Some("new-rebuild".into()));
    form.edited.insert(OUTPUT.key);
    form.values.insert(OUTPUT.key, "chosen output".into());
    form.set_input("another.exe".into());
    assert_eq!(form.output(), Some("chosen output".into()));
}

#[test]
fn dll_prefills_inspection_but_not_export() {
    let mut form = form(Operation::Inspect, Some("sample.dll"));
    assert_eq!(form.arguments(LANG).unwrap(), ["inspect-pe", "sample.dll"]);
    form.select(Operation::Export);
    assert!(form.arguments(LANG).is_err());
}
