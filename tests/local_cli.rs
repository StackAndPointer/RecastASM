// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_recastasm"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn parameter_defaults_report_settings_even_when_pe_inspection_fails() {
    use recastasm::shared::{Architecture, BackendDefaults, Subsystem};

    let read = |args: &[&str]| {
        let output = run(args);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<BackendDefaults>(&output.stdout).unwrap()
    };
    let defaults = read(&["parameter-defaults"]);
    assert!((1..=8).contains(&defaults.threads));
    assert_eq!(defaults.rebuild_max_passes, 2);
    assert_eq!(defaults.rebuild_name, "Rebuilt");
    assert_eq!(defaults.architecture, Architecture::X64);
    assert_eq!(defaults.subsystem, Subsystem::Console);
    assert!(defaults.inspection.is_none());
    assert!(defaults.input_file_size.is_none());

    let invalid = read(&["parameter-defaults", "tests/fixtures/minimal.asm"]);
    assert_eq!(invalid.threads, defaults.threads);
    assert!(matches!(invalid.inspection, Some(Err(_))));

    #[cfg(windows)]
    {
        let cli = env!("CARGO_BIN_EXE_recastasm");
        let result = read(&["parameter-defaults", cli]);
        assert_eq!(
            result.input_file_size,
            Some(std::fs::metadata(cli).unwrap().len())
        );
        let inspected = result.inspection.unwrap().unwrap();
        let output = run(&["inspect-pe", cli]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(inspected, serde_json::from_slice(&output.stdout).unwrap());
    }
}

#[test]
fn cfg_relocatable_rebuild_stops_before_export_on_pe32_and_pe32_plus() {
    let dir = tempfile::tempdir().unwrap();
    for (machine, magic, optional_size) in [(0x014cu16, 0x010bu16, 0xe0u16), (0x8664, 0x020b, 0xf0)]
    {
        let pe = 0x80;
        let optional = pe + 24;
        let mut bytes = vec![0; optional + usize::from(optional_size)];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        bytes[pe..pe + 4].copy_from_slice(b"PE\0\0");
        bytes[pe + 4..pe + 6].copy_from_slice(&machine.to_le_bytes());
        bytes[pe + 20..pe + 22].copy_from_slice(&optional_size.to_le_bytes());
        bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
        bytes[optional + 70..optional + 72].copy_from_slice(&0x4000u16.to_le_bytes());
        let input = dir.path().join(format!("cfg-{magic:x}.exe"));
        let out = dir.path().join(format!("cfg-{magic:x}"));
        fs::write(&input, bytes).unwrap();

        let result = run(&[
            "rebuild",
            input.to_str().unwrap(),
            "--mode",
            "relocatable",
            "--out",
            out.to_str().unwrap(),
        ]);
        assert!(!result.status.success(), "{result:?}");
        assert!(!out.join("pass-1").exists());
        assert!(!out.join("project").exists());
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("rebuild.json")).unwrap()).unwrap();
        assert_eq!(report["InputControlFlowGuard"], true);
        assert_eq!(report["Failure"]["Stage"], "InspectPE");
        assert!(
            report["Failure"]["Message"]
                .as_str()
                .unwrap()
                .contains("--mode fixed-layout")
        );
    }
}

struct Fixture(PathBuf);

impl Fixture {
    fn new(case: &str, source: &[u8]) -> Self {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("artifacts/tests")
            .join(format!(
                "{case}-{}-{}",
                std::process::id(),
                timestamp.as_nanos()
            ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("example input.asm"), source).unwrap();
        Self(dir)
    }

    fn generate(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_recastasm"))
            .current_dir(&self.0)
            .args(["project", "example input.asm", "-o", "project"])
            .args(extra)
            .output()
            .unwrap()
    }
}

#[test]
fn parses_switches_and_copies_sidecars() {
    let source = b"\xef\xbb\xbfINCLUDELIB \"A B.lib\" ; comment\r\n\
                   includelib \"a b.LIB\"\n\
                   COMMENT # .section .text\n\
                   INCLUDELIB ignored.lib\n#\n\
                   .code\nEND\n";
    let fixture = Fixture::new("sidecars", source);
    fs::create_dir(fixture.0.join("extra")).unwrap();
    fs::write(fixture.0.join("extra/A B.lib"), b"library").unwrap();
    fs::write(fixture.0.join("game icon.res"), b"icon").unwrap();
    let result = fixture.generate(&[
        "--arch",
        "X64",
        "--subsystem",
        "windows",
        "--entry",
        "__EntryPoint",
        "--name",
        "Example Name",
        "--lib-dir",
        "extra",
    ]);
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    let project = fixture.0.join("project");
    assert_eq!(
        fs::read(project.join("LICENSE-RecastASM.txt")).unwrap(),
        include_bytes!("../LICENSE")
    );
    let cmake = fs::read_to_string(project.join("CMakeLists.txt")).unwrap();
    assert!(cmake.contains(" WIN32 "));
    assert!(cmake.contains("/ENTRY:__EntryPoint"));
    assert!(cmake.contains("OUTPUT_NAME \"Example-Name\""));
    assert_eq!(
        fs::read(project.join("src/example input.asm")).unwrap(),
        source
    );
    assert_eq!(fs::read(project.join("lib/A B.lib")).unwrap(), b"library");
    assert_eq!(
        fs::read(project.join("resources/game icon.res")).unwrap(),
        b"icon"
    );
    assert!(!fixture.generate(&[]).status.success());
}

#[test]
fn rejects_invalid_options() {
    for invalid in [
        &["project", "x.asm"][..],
        &["project", "x.asm", "--out", "--arch"][..],
        &["project", "x.asm", "--out", "out", "--arch", "arm64"][..],
        &["project", "x.asm", "--out", "out", "--unknown"][..],
        &[
            "project",
            "x.asm",
            "--out",
            "out",
            "--functions-per-asm",
            "0",
        ][..],
        &[
            "project",
            "x.asm",
            "--out",
            "out",
            "--pdb-entries",
            "symbols.tsv",
        ][..],
        &["layout-x86", "x.exe", "--out", "--move-leaves"][..],
        &[
            "layout-x64",
            "x.exe",
            "--out",
            "out",
            "--map",
            "--move-leaves",
        ][..],
        &["scan-fixups", "x.exe", "x.asm", "-o", "m", "--arch", "arm"][..],
        &["audit-map", "x.exe", "x.asm", "--map"][..],
        &["unknown", "--help"][..],
    ] {
        assert_eq!(run(invalid).status.code(), Some(2), "{invalid:?}");
    }
}

#[test]
fn subcommands_distinguish_help_from_execution_failure() {
    for command in [
        "project",
        "scan-fixups",
        "layout-x86",
        "layout-x64",
        "audit-map",
        "pdb-check",
    ] {
        let help = run(&[command, "--help"]);
        assert!(help.status.success(), "{command}: {help:?}");
        assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
    }
    let missing = run(&["layout-x64", "missing.exe", "-o", "unused"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stderr.starts_with(b"error: "));
}

#[test]
fn splits_only_complete_procedures_and_retains_top_level_data() {
    let fixture = Fixture::new(
        "parts",
        b"COMMENT #\nfake PROC\n#\n.data\nn DWORD 42\n.code\n\
          a PROC\ncall b\nret\na ENDP\nALIGN 2\nb proc\nmov eax,n\nret\nb endp\n\
          c PROC\nret\nc ENDP\nEND\n",
    );
    let result = fixture.generate(&["--functions-per-asm", "2"]);
    assert!(result.status.success(), "{result:?}");
    let project = fixture.0.join("project");
    let master = fs::read_to_string(project.join("src/example input.asm")).unwrap();
    assert!(master.contains("n DWORD 42"));
    assert!(master.contains("INCLUDE parts\\00001.asm\nINCLUDE parts\\00002.asm\nEND"));
    let first = fs::read_to_string(project.join("src/parts/00001.asm")).unwrap();
    assert!(first.contains("a PROC\ncall b\nret\na ENDP\nALIGN 2\nb proc"));
    assert!(first.ends_with("b endp\n"));
    let second = fs::read_to_string(project.join("src/parts/00002.asm")).unwrap();
    assert_eq!(second, "c PROC\nret\nc ENDP\n");
    let index = fs::read_to_string(project.join("asm-parts.tsv")).unwrap();
    assert!(index.contains("src/parts/00001.asm\t2\t\nsrc/parts/00002.asm\t1\t\n"));
}

#[test]
fn rejects_non_masm_or_missing_library_name() {
    for source in [
        ".section .text",
        "BITS 64",
        "mov eax, 3",
        "INCLUDELIB ;comment",
    ] {
        let fixture = Fixture::new("dialect", source.as_bytes());
        assert!(!fixture.generate(&[]).status.success(), "{source}");
        assert!(!fixture.0.join("project").exists());
    }
}

#[test]
fn validates_windows_names_and_masm_symbols() {
    let fixture = Fixture::new("names", b".code\nEND\n");
    for args in [
        ["--name", "COM1.test"],
        ["--name", "__"],
        ["--entry", "something /NOENTRY"],
    ] {
        assert!(!fixture.generate(&args).status.success(), "{args:?}");
    }
    assert!(fixture.generate(&["--entry", "_Entry@4"]).status.success());
}

#[test]
fn supports_x86_projects_and_normalizes_printer_quirks() {
    let source = b".686p\n.MODEL FLAT\nINCLUDELIB KERNEL32.lib\n$L_401000::\n    salc\n    jne 4198400\nEND\n";
    let fixture = Fixture::new("x86", source);
    let result = fixture.generate(&[
        "--arch",
        "x86",
        "--subsystem",
        "windows",
        "--entry",
        "__EntryPoint",
    ]);
    assert!(result.status.success(), "{result:?}");
    let project = fixture.0.join("project");
    let asm = fs::read_to_string(project.join("src/example input.asm")).unwrap();
    assert!(asm.contains("DB 0D6h"));
    assert!(asm.contains("jne $L_401000"));
    let cmake = fs::read_to_string(project.join("CMakeLists.txt")).unwrap();
    assert!(cmake.contains("CMAKE_SIZEOF_VOID_P EQUAL 4"));
    assert!(cmake.contains("/MACHINE:X86"));
    assert!(cmake.contains("/SAFESEH"));
    assert!(cmake.contains("/ENTRY:_EntryPoint"));
    let build = fs::read_to_string(project.join("build.ps1")).unwrap();
    assert!(build.contains("$targetArch = \"x86\""));
    assert!(build.contains("$masm = \"ml.exe\""));
}

#[test]
fn supports_a_fixed_preferred_image_base() {
    let fixture = Fixture::new("image-base", b".code\nEND\n");
    let result = fixture.generate(&[
        "--arch",
        "x86",
        "--image-base",
        "400000",
        "--fixed-image-base",
    ]);
    assert!(result.status.success(), "{result:?}");
    let cmake = fs::read_to_string(fixture.0.join("project/CMakeLists.txt")).unwrap();
    assert!(cmake.contains("\"/BASE:0x400000\""));
    assert!(cmake.contains("\"/FIXED\""));
}
