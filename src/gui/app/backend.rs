// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

use recastasm::shared::{BackendDefaults, Subsystem};

use super::Language;

mod controls;
mod defaults;
mod schema;
#[cfg(test)]
mod tests;
mod workspace;

use defaults::DefaultsPreview;
pub(super) use schema::Operation;
use schema::*;

type Values = BTreeMap<&'static str, String>;
type Edited = BTreeSet<&'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RebuildMode {
    Auto,
    Fixed,
    Relocatable,
    Leaf,
    ExistingAsm,
    RawListing,
}

impl RebuildMode {
    const ALL: [Self; 4] = [Self::Auto, Self::Fixed, Self::Relocatable, Self::Leaf];

    fn key(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fixed => "fixed-layout",
            Self::Relocatable => "relocatable",
            Self::Leaf => "leaf",
            Self::ExistingAsm => "existing-asm",
            Self::RawListing => "raw-listing",
        }
    }

    fn label(self) -> Label {
        match self {
            Self::Auto => ("Auto", "自动"),
            Self::Fixed => ("Fixed layout", "固定布局"),
            Self::Relocatable => ("Full relayout", "全量重排"),
            Self::Leaf => ("Partial relayout", "部分重排"),
            Self::ExistingAsm => ("From MASM", "已有 MASM"),
            Self::RawListing => ("Raw listing", "原始清单"),
        }
    }
}

pub(super) struct BackendForm {
    pub(super) operation: Operation,
    values: Values,
    edited: Edited,
    drafts: BTreeMap<Operation, (Values, Edited)>,
    seed: Option<PathBuf>,
    original: Option<PathBuf>,
    preview: Option<DefaultsPreview>,
}

impl BackendForm {
    pub(super) fn new(
        operation: Operation,
        seed: Option<PathBuf>,
        original: Option<PathBuf>,
    ) -> Self {
        let mut form = Self {
            operation,
            values: BTreeMap::new(),
            edited: BTreeSet::new(),
            drafts: BTreeMap::new(),
            seed,
            original,
            preview: None,
        };
        form.reset(operation);
        form
    }

    pub(super) fn select(&mut self, operation: Operation) {
        if self.operation == operation {
            return;
        }
        self.drafts.insert(
            self.operation,
            (
                std::mem::take(&mut self.values),
                std::mem::take(&mut self.edited),
            ),
        );
        if let Some((values, edited)) = self.drafts.remove(&operation) {
            self.operation = operation;
            self.values = values;
            self.edited = edited;
        } else {
            self.reset(operation);
        }
    }

    fn reset(&mut self, operation: Operation) {
        self.operation = operation;
        self.values.clear();
        self.edited.clear();
        for field in operation.fields() {
            let initial = match field.kind {
                _ if field.key == MODE.key => match operation {
                    Operation::Export => RebuildMode::RawListing,
                    Operation::Project
                        if self.original.is_none()
                            || self
                                .seed
                                .as_deref()
                                .is_some_and(|path| has_extension(path, &["asm"])) =>
                    {
                        RebuildMode::ExistingAsm
                    }
                    _ => RebuildMode::Auto,
                }
                .key(),
                Kind::Toggle(true) => "true",
                Kind::Choice(choices) => choices[0].0,
                _ => "",
            };
            self.values.insert(field.key, initial.into());
        }
        if operation == Operation::Project {
            if let Some(pe) = self
                .original
                .as_ref()
                .or(self.seed.as_ref())
                .filter(|path| has_extension(path, &["exe"]))
            {
                self.values
                    .insert(SOURCE_EXE.key, pe.to_string_lossy().into_owned());
            }
            if let Some(source) = self
                .seed
                .clone()
                .filter(|path| has_extension(path, &["asm"]))
            {
                self.values
                    .insert(ASM.key, source.to_string_lossy().into_owned());
            }
            let output_seed = self.original.clone().unwrap_or_else(|| self.input());
            self.suggest_output(output_seed);
        } else {
            let pe = self.original.as_ref().or(self.seed.as_ref());
            let extensions = if operation == Operation::Inspect {
                &["exe", "dll"][..]
            } else {
                &["exe"][..]
            };
            if let Some(pe) = pe.filter(|path| has_extension(path, extensions)) {
                self.set_input(pe.clone());
            }
            if operation
                .fields()
                .iter()
                .any(|field| field.key == "listing")
                && let Some(listing) = &self.seed
                && has_extension(listing, &["asm"])
            {
                self.values
                    .insert("listing", listing.to_string_lossy().into_owned());
            }
        }
    }

    fn defaults_input(&self) -> Option<PathBuf> {
        let input = self.input();
        if self.project_from_asm() {
            for field in [DEFAULTS_PE, ORIGINAL] {
                let path = self.values[field.key].trim();
                if !path.is_empty() {
                    return Some(path.into());
                }
            }
            // Only the listing opened from this PE inherits that PE's defaults.
            return self
                .original
                .clone()
                .filter(|_| self.seed.as_ref() == Some(&input));
        }
        (!input.as_os_str().is_empty()).then_some(input)
    }

    fn set_default(&mut self, field: Field, value: impl Into<String>) {
        if !self.edited.contains(field.key)
            && let Some(current) = self.values.get_mut(field.key)
        {
            *current = value.into();
        }
    }

    fn apply_defaults(&mut self, defaults: Option<&BackendDefaults>) {
        let info = defaults.and_then(|d| d.inspection.as_ref()?.as_ref().ok());
        if let Some(defaults) = defaults {
            self.set_default(THREADS, defaults.threads.to_string());
            self.set_default(PASSES, defaults.rebuild_max_passes.to_string());
            if self.operation == Operation::Rebuild
                || (self.operation == Operation::Project && self.uses_rebuild())
            {
                self.set_default(NAME, defaults.rebuild_name.as_str());
            }
        }
        let arch = info
            .map(|info| info.architecture)
            .or(defaults.map(|d| d.architecture));
        let subsystem = info
            .map(|info| info.subsystem)
            .or(defaults.map(|d| d.subsystem));
        self.set_default(ARCH, arch.map_or("x64", |arch| arch.name()));
        self.set_default(SUBSYSTEM, subsystem.map_or("console", subsystem_name));
        self.set_default(
            BASE,
            info.map_or_else(String::new, |info| format!("0x{:X}", info.image_base)),
        );
        self.set_default(
            FIXED_BASE,
            if info.is_some_and(|info| info.relocations_stripped()) {
                "true"
            } else {
                ""
            },
        );
    }

    fn rebuild_mode(&self) -> RebuildMode {
        RebuildMode::ALL
            .into_iter()
            .chain([RebuildMode::ExistingAsm, RebuildMode::RawListing])
            .find(|mode| {
                self.values
                    .get(MODE.key)
                    .is_some_and(|value| mode.key() == value)
            })
            .unwrap_or(RebuildMode::Auto)
    }

    fn scan_only(&self) -> bool {
        self.values
            .get(SCAN_ONLY.key)
            .is_some_and(|value| value == "true")
    }

    fn symbol_source(&self) -> &str {
        let source = self.values[SYMBOL_SOURCE.key].as_str();
        if source == "audit" && self.rebuild_mode() == RebuildMode::Leaf {
            ""
        } else {
            source
        }
    }

    fn active_field(&self, field: &Field) -> bool {
        if field.key == INCREMENTAL_DDISASM.key {
            return self.allows_incremental_ddisasm();
        }
        if !self.uses_rebuild() {
            if self.operation == Operation::Export {
                return ![
                    MODE.key,
                    SYMBOL_SOURCE.key,
                    PDB.key,
                    MAP.key,
                    AUDIT_MAP.key,
                    SPLIT_REBUILD.key,
                    PASSES.key,
                ]
                .contains(&field.key);
            }
            return true;
        }
        match field.key {
            key if [DEBUG.key, HINTS.key, SKIP_FUNCTIONS.key].contains(&key) => false,
            key if key == SYMBOL_SOURCE.key => false, // GUI-only selector.
            key if key == PDB.key || key == MAP.key => self.symbol_source() == "assisted",
            key if key == AUDIT_MAP.key => self.symbol_source() == "audit",
            key if key == NAME.key => !self.scan_only(),
            key if key == SPLIT_REBUILD.key => self.uses_ddisasm() && !self.scan_only(),
            key if key == CACHE.key && self.incremental_ddisasm() => false,
            key if [THREADS.key, CACHE.key, INDEX.key, PASSES.key].contains(&key) => {
                self.uses_ddisasm()
            }
            _ => true,
        }
    }

    fn allows_incremental_ddisasm(&self) -> bool {
        self.uses_rebuild() && self.rebuild_mode() == RebuildMode::Relocatable
    }

    fn incremental_ddisasm(&self) -> bool {
        self.allows_incremental_ddisasm()
            && self
                .values
                .get(INCREMENTAL_DDISASM.key)
                .is_some_and(|value| value == "true")
    }

    fn uses_ddisasm(&self) -> bool {
        matches!(
            self.rebuild_mode(),
            RebuildMode::Relocatable | RebuildMode::RawListing
        )
    }

    fn set_input(&mut self, path: PathBuf) {
        self.values
            .insert(EXE.key, path.to_string_lossy().into_owned());
        self.suggest_output(path);
    }

    fn suggest_output(&mut self, path: PathBuf) {
        let suffix = match self.operation {
            Operation::Project => "-RecastASM",
            Operation::Rebuild => "-rebuild",
            Operation::LayoutX86 | Operation::LayoutX64 => "-layout",
            _ => return,
        };
        if !self.edited.contains(OUTPUT.key)
            && let Some(stem) = path.file_stem()
        {
            let mut name = stem.to_owned();
            name.push(suffix);
            let output = path.with_file_name(name);
            self.values
                .insert("--out", output.to_string_lossy().into_owned());
        }
    }

    pub(super) fn input(&self) -> PathBuf {
        let key = if self.operation == Operation::Project && !self.project_from_asm() {
            SOURCE_EXE.key
        } else {
            "input"
        };
        self.values[key].trim().into()
    }

    pub(super) fn output(&self) -> Option<PathBuf> {
        self.values
            .get("--out")
            .map(|path| path.trim())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    }

    pub(super) fn debug_listing(&self) -> bool {
        self.values
            .get("--debug-listing")
            .is_some_and(|value| value == "true")
    }

    pub(super) fn project_original(&self) -> Option<PathBuf> {
        self.project_from_asm()
            .then(|| self.defaults_input())
            .flatten()
            .filter(|path| has_extension(path, &["exe"]))
    }

    pub(super) fn assembly_input(&self) -> Option<PathBuf> {
        match self.operation {
            Operation::Project if self.project_from_asm() => Some(self.input()),
            Operation::Scan | Operation::Audit => Some(self.values["listing"].trim().into()),
            _ => None,
        }
    }

    fn project_from_asm(&self) -> bool {
        self.operation == Operation::Project && self.rebuild_mode() == RebuildMode::ExistingAsm
    }

    pub(super) fn uses_rebuild(&self) -> bool {
        match self.operation {
            Operation::Rebuild => true,
            Operation::Project => !self.project_from_asm(),
            Operation::Export => self.rebuild_mode() != RebuildMode::RawListing,
            _ => false,
        }
    }

    fn arguments(&self, lang: Language) -> Result<Vec<OsString>, String> {
        let rebuild = self.uses_rebuild();
        let mut args = vec![
            if rebuild {
                "rebuild"
            } else {
                self.operation.command()
            }
            .into(),
        ];
        let fields = match self.operation {
            Operation::Project if rebuild => &[
                SOURCE_EXE,
                OUTPUT,
                MODE,
                NAME,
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
            ][..],
            Operation::Project => &[
                ASM, OUTPUT, ARCH, SUBSYSTEM, NAME, ENTRY, BASE, FIXED_BASE, SPLIT, LIBS,
                RESOURCES, FIXUPS, ORIGINAL, PDB_TABLE,
            ][..],
            _ => self.operation.fields(),
        };
        for field in fields {
            if !self.active_field(field) {
                continue;
            }
            let value = self.values[field.key].trim();
            if rebuild
                && field.key == NAME.key
                && !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            {
                return Err(lang
                    .text(
                        "Executable name: use letters, digits, _ or - (without .exe).",
                        "可执行文件名仅支持英文字母、数字、_ 和 -（不含 .exe）。",
                    )
                    .into());
            }
            if rebuild && field.key == AUDIT_MAP.key && value.is_empty() {
                return Err(lang
                    .text("Audit MAP file: required", "审计 MAP 文件：必填")
                    .into());
            }
            match field.kind {
                Kind::Toggle(_) => {
                    if value == "true" {
                        args.push(field.key.into());
                    }
                }
                Kind::Choice(_) if field.key == CACHE.key => {
                    if !value.is_empty() {
                        args.push(value.into());
                    }
                }
                Kind::Many(_) => {
                    for path in value.lines().map(str::trim).filter(|path| !path.is_empty()) {
                        append(&mut args, field, path.into(), lang)?;
                    }
                }
                _ if value.is_empty() => {
                    if field.required {
                        return Err(format!(
                            "{}: {}",
                            tr(lang, field.label),
                            lang.text("required", "必填")
                        ));
                    }
                }
                Kind::Number(min, max)
                    if value
                        .parse::<usize>()
                        .ok()
                        .is_none_or(|n| !(min..=max).contains(&n)) =>
                {
                    return Err(format!("{}: {min}..={max}", tr(lang, field.label)));
                }
                _ => append(&mut args, field, value.into(), lang)?,
            }
        }
        if self.project_from_asm()
            && self.values[ORIGINAL.key].trim().is_empty()
                != self.values[PDB_TABLE.key].trim().is_empty()
        {
            return Err(lang
                .text(
                    "Original EXE and DIA entry table must be set together.",
                    "原始 EXE 和 DIA 入口表必须同时填写。",
                )
                .into());
        }
        if self.project_from_asm()
            && self.values[FIXED_BASE.key] == "true"
            && self.values[BASE.key].trim().is_empty()
        {
            return Err(lang
                .text(
                    "Fixed image base requires an image base.",
                    "固定映像基址需要填写映像基址。",
                )
                .into());
        }
        if rebuild && self.operation != Operation::Rebuild {
            args.push("--project-only".into());
        }
        Ok(args)
    }

    pub(super) fn update_seed(&mut self, assembly: Option<PathBuf>, original: Option<PathBuf>) {
        if self.seed == assembly && self.original == original {
            return;
        }
        self.seed = assembly;
        self.original = original;
        let operation = self.operation;
        self.refresh_seed();
        let others: Vec<_> = self.drafts.keys().copied().collect();
        for other in others {
            self.select(other);
            self.refresh_seed();
        }
        self.select(operation);
    }

    fn refresh_seed(&mut self) {
        let path_text = |path: Option<&Path>| {
            path.map_or_else(String::new, |p| p.to_string_lossy().into_owned())
        };
        let original = self.original.as_deref();
        let assembly = path_text(self.seed.as_deref().filter(|p| has_extension(p, &["asm"])));
        if self.operation == Operation::Project {
            let pe = path_text(original.filter(|p| has_extension(p, &["exe"])));
            self.set_default(SOURCE_EXE, pe);
            self.set_default(ASM, assembly);
        } else {
            let extensions: &[_] = if self.operation == Operation::Inspect {
                &["exe", "dll"]
            } else {
                &["exe"]
            };
            let pe = path_text(original.filter(|p| has_extension(p, extensions)));
            self.set_default(EXE, pe);
            self.set_default(ASM_LISTING, assembly);
        }
        if self.operation != Operation::Project || !self.project_from_asm() {
            self.suggest_output(self.input());
        } else if let Some(path) = self.original.clone().or_else(|| self.seed.clone()) {
            self.suggest_output(path);
        }
    }

    pub(super) fn override_input(&mut self, path: PathBuf) {
        self.edited.remove(EXE.key);
        self.set_input(path);
    }
}

fn subsystem_name(subsystem: Subsystem) -> &'static str {
    match subsystem {
        Subsystem::Console => "console",
        Subsystem::Windows => "windows",
    }
}

fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            extensions
                .iter()
                .any(|expected| ext.eq_ignore_ascii_case(expected))
        })
}

fn append(
    args: &mut Vec<OsString>,
    field: &Field,
    value: OsString,
    lang: Language,
) -> Result<(), String> {
    if value.to_string_lossy().starts_with('-') || value.to_string_lossy().contains('\0') {
        return Err(format!(
            "{}: {}",
            tr(lang, field.label),
            lang.text("invalid value", "参数值无效")
        ));
    }
    if let Some(flag) = field.flag {
        args.push(flag.into());
    }
    args.push(value);
    Ok(())
}
