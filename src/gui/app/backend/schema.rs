// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use crate::app::Language;

pub(super) type Label = (&'static str, &'static str);

pub(super) fn tr(lang: Language, label: Label) -> &'static str {
    lang.text(label.0, label.1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::app) enum Operation {
    Export,
    Rebuild,
    Project,
    Scan,
    LayoutX86,
    LayoutX64,
    Audit,
    PdbCheck,
    Inspect,
}

impl Operation {
    pub(in crate::app) const MAIN: [Self; 3] = [Self::Rebuild, Self::Export, Self::Project];
    pub(in crate::app) const TOOLS: [Self; 6] = [
        Self::Inspect,
        Self::Scan,
        Self::Audit,
        Self::PdbCheck,
        Self::LayoutX86,
        Self::LayoutX64,
    ];

    pub(in crate::app) fn command(self) -> &'static str {
        match self {
            Self::Export => "export",
            Self::Rebuild => "rebuild",
            Self::Project => "project",
            Self::Scan => "scan-fixups",
            Self::LayoutX86 => "layout-x86",
            Self::LayoutX64 => "layout-x64",
            Self::Audit => "audit-map",
            Self::PdbCheck => "pdb-check",
            Self::Inspect => "inspect-pe",
        }
    }

    pub(in crate::app) fn title(self, lang: Language) -> &'static str {
        tr(lang, self.label())
    }

    fn label(self) -> Label {
        match self {
            Self::Export => ("Export ASM", "导出汇编"),
            Self::Rebuild => ("Rebuild EXE", "重建 EXE"),
            Self::Project => ("Create project", "生成工程"),
            Self::Scan => ("Scan fixups", "扫描修复项"),
            Self::LayoutX86 => ("Fixed layout (x86)", "固定布局 (x86)"),
            Self::LayoutX64 => ("Fixed layout (x64)", "固定布局 (x64)"),
            Self::Audit => ("Audit MAP", "审计 MAP"),
            Self::PdbCheck => ("Check PDB table", "检查 PDB 表"),
            Self::Inspect => ("Inspect PE", "查看 PE"),
        }
    }

    pub(super) fn fields(self) -> &'static [Field] {
        match self {
            Self::Export => &[
                EXE,
                TEMP_OUT,
                MODE,
                DEBUG,
                THREADS,
                CACHE,
                INDEX,
                HINTS,
                SKIP_FUNCTIONS,
                SYMBOL_SOURCE,
                PDB,
                MAP,
                AUDIT_MAP,
                SPLIT_REBUILD,
                PASSES,
                INCREMENTAL_DDISASM,
            ],
            Self::Rebuild => &[
                EXE,
                OUTPUT,
                MODE,
                NAME,
                SCAN_ONLY,
                SYMBOL_SOURCE,
                PDB,
                MAP,
                AUDIT_MAP,
                SPLIT_REBUILD,
                THREADS,
                PASSES,
                INCREMENTAL_DDISASM,
                CACHE,
                INDEX,
            ],
            Self::Project => &[
                ASM,
                SOURCE_EXE,
                OUTPUT,
                MODE,
                DEFAULTS_PE,
                ARCH,
                SUBSYSTEM,
                NAME,
                ENTRY,
                BASE,
                FIXED_BASE,
                SPLIT,
                LIBS,
                RESOURCES,
                FIXUPS,
                ORIGINAL,
                PDB_TABLE,
                SYMBOL_SOURCE,
                PDB,
                MAP,
                AUDIT_MAP,
                THREADS,
                PASSES,
                INCREMENTAL_DDISASM,
                CACHE,
                INDEX,
            ],
            Self::Scan => &[
                EXE,
                ASM_LISTING,
                MANIFEST,
                ARCH,
                REPORT,
                EVIDENCE,
                MAP,
                PDB_TABLE,
            ],
            Self::LayoutX86 | Self::LayoutX64 => &[EXE, OUTPUT, MAP, PDB_TABLE, MOVE_LEAVES],
            Self::Audit => &[EXE, ASM_LISTING, AUDIT_INPUT],
            Self::PdbCheck => &[EXE, PDB_INPUT],
            Self::Inspect => &[PE],
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum PathKind {
    Open(&'static [&'static str]),
    Folder,
    Save(&'static [&'static str]),
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Path(PathKind),
    Many(PathKind),
    Text,
    Number(usize, usize),
    Toggle(bool),
    Choice(&'static [(&'static str, Label)]),
}

#[derive(Clone, Copy)]
pub(super) struct Field {
    pub(super) key: &'static str,
    pub(super) flag: Option<&'static str>,
    pub(super) label: Label,
    pub(super) kind: Kind,
    pub(super) required: bool,
}

const fn position(key: &'static str, label: Label, extensions: &'static [&'static str]) -> Field {
    Field {
        key,
        flag: None,
        label,
        kind: Kind::Path(PathKind::Open(extensions)),
        required: true,
    }
}

const fn option(flag: &'static str, label: Label, kind: Kind) -> Field {
    Field {
        key: flag,
        flag: Some(flag),
        label,
        kind,
        required: false,
    }
}

const fn file(flag: &'static str, label: Label, extensions: &'static [&'static str]) -> Field {
    option(flag, label, Kind::Path(PathKind::Open(extensions)))
}

pub(super) const PE: Field = position("input", ("Input PE", "输入 PE"), &["exe", "dll"]);
pub(super) const EXE: Field = position("input", ("Original EXE", "原始 EXE"), &["exe"]);
pub(super) const ASM: Field = position("input", ("Input assembly", "输入汇编"), &["asm"]);
pub(super) const SOURCE_EXE: Field =
    position("project-exe", ("Original EXE", "原始 EXE"), &["exe"]);
pub(super) const DEFAULTS_PE: Field = Field {
    required: false,
    ..position(
        "defaults-pe",
        ("Defaults from PE", "默认值来源 PE"),
        &["exe", "dll"],
    )
};
pub(super) const ASM_LISTING: Field = position("listing", ("Debug listing", "调试清单"), &["asm"]);
pub(super) const AUDIT_INPUT: Field = position("map", ("MAP file", "MAP 文件"), &["map"]);
pub(super) const PDB_INPUT: Field = position("pdb", ("DIA entry table", "DIA 入口表"), &["tsv"]);
pub(super) const OUTPUT: Field = Field {
    required: true,
    ..option(
        "--out",
        ("Output directory", "输出目录"),
        Kind::Path(PathKind::Folder),
    )
};
pub(super) const TEMP_OUT: Field = Field {
    required: false,
    ..OUTPUT
};
pub(super) const MANIFEST: Field = Field {
    required: true,
    ..option(
        "--out",
        ("Output manifest", "输出清单"),
        Kind::Path(PathKind::Save(&[])),
    )
};
pub(super) const DEBUG: Field = option(
    "--debug-listing",
    ("Include debug listing", "生成带地址清单"),
    Kind::Toggle(true),
);
pub(super) const THREADS: Field = option(
    "--threads",
    ("DDisasm threads", "DDisasm 线程数"),
    Kind::Number(1, 64),
);
pub(super) const CACHE: Field = option(
    "--cache",
    ("Export cache", "导出缓存"),
    Kind::Choice(&[
        ("", ("Default", "默认")),
        ("--cache-only", ("Cache only", "仅用缓存")),
        ("--no-cache", ("Bypass cache", "绕过缓存")),
    ]),
);
pub(super) const INDEX: Field = option(
    "--index-working-mib",
    ("Mapped index (MiB)", "映射索引 (MiB)"),
    Kind::Number(0, 1_048_576),
);
pub(super) const HINTS: Field = file("--code-hints", ("Code hints", "代码提示"), &["tsv"]);
pub(super) const SKIP_FUNCTIONS: Field = option(
    "--skip-function-analysis",
    ("Skip function analysis", "跳过函数分析"),
    Kind::Toggle(false),
);
pub(super) const MODE: Field = option("--mode", ("Rebuild mode", "重建模式"), Kind::Text);
pub(super) const SYMBOL_SOURCE: Field = option("symbol-source", ("Symbols", "符号"), Kind::Text);
pub(super) const NAME: Field = option("--name", ("Executable name", "可执行文件名"), Kind::Text);
pub(super) const PDB: Field = file("--pdb", ("Matching PDB", "匹配的 PDB"), &["pdb"]);
pub(super) const MAP: Field = file("--map", ("MAP file", "MAP 文件"), &["map"]);
pub(super) const AUDIT_MAP: Field =
    file("--audit-map", ("Audit MAP file", "审计 MAP 文件"), &["map"]);
pub(super) const SPLIT: Field = option(
    "--functions-per-asm",
    ("Functions per ASM", "每个 ASM 的函数数"),
    Kind::Number(1, usize::MAX),
);
pub(super) const SPLIT_REBUILD: Field = Field {
    kind: Kind::Number(1, i32::MAX as usize),
    ..SPLIT
};
pub(super) const SCAN_ONLY: Field = option(
    "--scan-only",
    ("Analyze without building", "仅分析，不构建"),
    Kind::Toggle(false),
);
pub(super) const PASSES: Field = option(
    "--max-passes",
    ("Max analysis passes", "最大分析轮次"),
    Kind::Number(1, 5),
);
pub(super) const INCREMENTAL_DDISASM: Field = option(
    "--incremental-ddisasm",
    (
        "Incremental DDisasm (experimental)",
        "增量 DDisasm（实验性）",
    ),
    Kind::Toggle(false),
);
pub(super) const ARCH: Field = option(
    "--arch",
    ("Architecture", "架构"),
    Kind::Choice(&[("x64", ("x64", "x64")), ("x86", ("x86", "x86"))]),
);
pub(super) const SUBSYSTEM: Field = option(
    "--subsystem",
    ("Subsystem", "子系统"),
    Kind::Choice(&[
        ("console", ("Console", "控制台")),
        ("windows", ("Windows", "窗口")),
    ]),
);
pub(super) const ENTRY: Field = option("--entry", ("Entry symbol", "入口符号"), Kind::Text);
pub(super) const BASE: Field = option(
    "--image-base",
    ("Image base (hex)", "映像基址（十六进制）"),
    Kind::Text,
);
pub(super) const FIXED_BASE: Field = option(
    "--fixed-image-base",
    ("Fixed image base", "固定映像基址"),
    Kind::Toggle(false),
);
pub(super) const LIBS: Field = option(
    "--lib-dir",
    ("Library directories", "库目录"),
    Kind::Many(PathKind::Folder),
);
pub(super) const RESOURCES: Field = option(
    "--resource",
    ("Resource files", "资源文件"),
    Kind::Many(PathKind::Open(&["res"])),
);
pub(super) const FIXUPS: Field = file("--address-fixups", ("Address fixups", "地址修复清单"), &[]);
pub(super) const ORIGINAL: Field = file("--original", ("Original EXE", "原始 EXE"), &["exe"]);
pub(super) const PDB_TABLE: Field =
    file("--pdb-entries", ("DIA entry table", "DIA 入口表"), &["tsv"]);
pub(super) const REPORT: Field = option(
    "--report",
    ("Diagnostics report", "诊断报告"),
    Kind::Path(PathKind::Save(&["txt"])),
);
pub(super) const EVIDENCE: Field = file("--evidence", ("MSVC evidence", "MSVC 证据表"), &["tsv"]);
pub(super) const MOVE_LEAVES: Field = option(
    "--move-leaves",
    ("Move eligible leaf functions", "重排符合条件的叶函数"),
    Kind::Toggle(false),
);
