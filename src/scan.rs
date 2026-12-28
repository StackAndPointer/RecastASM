// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

mod candidates;
mod cfg;
mod copy_tables;
mod direct_input;
mod entries;
mod evidence;
pub(crate) use evidence::HEADER as STRUCTURES_HEADER;
mod guard;
mod image;
pub mod layout;
mod listing;
mod locale;
mod map;
mod patterns;
mod pe;
mod radix;
mod report;
mod rtti;
mod rva;
mod shader;
mod structure_entries;
mod unwind;

use candidates::{Action, Candidate};
use image::{PeImage, Section, parse_pe, read_u16, read_u32, read_u64};
use listing::{Listing, parse_listing};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use crate::{masm::listing::annotated, project::Architecture};

pub(crate) use copy_tables::analysis_hints as copy_table_hints;
pub(crate) use direct_input::data_hints as direct_input_data_hints;
pub(crate) use guard::Plan as GuardPlan;
pub use image::PeMetadata;
pub(crate) use image::{pe_info, pe_metadata};
pub(crate) use shader::analysis_hints as shader_hints;
pub(crate) use unwind::Plan as UnwindPlan;
pub(crate) use unwind::validate_rebuilt as validate_rebuilt_unwind;

pub struct Options {
    pub original: PathBuf,
    pub listing: PathBuf,
    pub gtirb: Option<PathBuf>,
    pub output: PathBuf,
    pub report: Option<PathBuf>,
    pub evidence: Option<PathBuf>,
    pub known_code: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub pdb_entries: Option<PathBuf>,
    pub arch: Architecture,
}

pub struct Report {
    pub emitted: usize,
    pub candidates: usize,
    pub reviewed: usize,
    pub manifest: PathBuf,
    pub report: PathBuf,
    pub unwind: Option<UnwindPlan>,
    pub(crate) entries: EntryScan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum EvidenceState {
    Supports,
    Opposes,
    Unknown,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum EvidenceScope {
    #[default]
    Interpretation,
    EntryBoundary,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct EvidenceRecord {
    pub(crate) source: String,
    pub(crate) rule: String,
    pub(crate) conclusion: String,
    pub(crate) state: EvidenceState,
    pub(crate) scope: EvidenceScope,
    pub(crate) dependencies: BTreeSet<String>,
}

impl EvidenceRecord {
    pub(crate) fn new(
        source: impl Into<String>,
        rule: impl Into<String>,
        conclusion: impl Into<String>,
        state: EvidenceState,
        dependencies: BTreeSet<String>,
    ) -> Self {
        Self {
            source: source.into(),
            rule: rule.into(),
            conclusion: conclusion.into(),
            state,
            scope: EvidenceScope::Interpretation,
            dependencies,
        }
    }

    pub(crate) fn dependency_keys(&self) -> impl Iterator<Item = String> + '_ {
        self.dependencies
            .iter()
            .map(|dependency| format!("dependency:{dependency}"))
    }

    fn needs_baseline(&self) -> bool {
        self.rule.starts_with("PE-msvc-")
            || matches!(self.source.as_str(), "DDisasm-switch" | "PE-chained-unwind")
    }
}

pub(crate) type EntryEvidence = BTreeMap<u64, BTreeSet<EvidenceRecord>>;

fn require_unhinted_support(evidence: &mut EntryEvidence, baseline: Option<&EntryEvidence>) {
    for (&entry, records) in evidence {
        *records = std::mem::take(records)
            .into_iter()
            .map(|mut record| {
                if record.state == EvidenceState::Supports
                    && record.needs_baseline()
                    && !baseline
                        .and_then(|rows| rows.get(&entry))
                        .is_some_and(|rows| rows.contains(&record))
                {
                    record.state = EvidenceState::Unknown;
                    record
                        .dependencies
                        .insert("prior-hypothesis:no-matching-unhinted-support".into());
                }
                record
            })
            .collect();
    }
}

pub(crate) struct EntryScan {
    pub(crate) expected: BTreeSet<u64>,
    pub(crate) decoded: BTreeSet<u64>,
    pub(crate) evidence: EntryEvidence,
}

impl EntryScan {
    pub(crate) fn from_evidence(evidence: EntryEvidence, decoded: BTreeSet<u64>) -> Self {
        let expected = evidence
            .iter()
            .filter(|(_, records)| {
                records
                    .iter()
                    .any(|record| record.state == EvidenceState::Supports)
                    && !records.iter().any(|record| {
                        record.state == EvidenceState::Opposes
                            && record.scope == EvidenceScope::EntryBoundary
                    })
            })
            .map(|(&entry, _)| entry)
            .collect();
        Self {
            expected,
            decoded,
            evidence,
        }
    }
}

pub struct PdbSymbols {
    pub entries: BTreeSet<u64>,
    pub sources: BTreeMap<u64, String>,
}

pub fn load_pdb_symbols(original: &Path, path: &Path) -> Result<PdbSymbols, String> {
    read_pdb_symbols(&parse_pe(original)?, path)
}

fn read_pdb_symbols(image: &PeImage, path: &Path) -> Result<PdbSymbols, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    pe::pdb_symbols(image, &text)
}

fn read_map(path: &Path, image: &PeImage, listing: &Listing) -> Result<map::Entries, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    map::check(
        &String::from_utf8_lossy(&bytes),
        image,
        &listing.instruction_addresses,
    )
}

pub fn audit(exe: &Path, asm: &Path, path: &Path) -> Result<String, String> {
    let image = parse_pe(exe)?;
    if asm.extension().is_some_and(|ext| ext == "boundaries") {
        return layout::audit(&image, asm, path);
    }
    let listing = parse_listing(asm)?;
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let (entries, warning) = map::audit(
        &String::from_utf8_lossy(&bytes),
        &image,
        &listing.instruction_addresses,
    )?;
    Ok(warning + &audit_summary(entries, &listing.procedures))
}

fn audit_summary(entries: map::Entries, procedures: &BTreeSet<u64>) -> String {
    let total = entries.functions.len();
    let boundary = total - entries.missing.len();
    let starts = entries.functions.intersection(procedures).count();
    let pct = |n: usize| 100.0 * n as f64 / total as f64;
    let mut summary = format!(
        "MAP unique functions: {total}\nInstruction boundaries: {boundary}/{total} ({:.4}%)\nPROC starts: {starts}/{total} ({:.4}%)\nDecoded PROC starts not in MAP: {}\n",
        pct(boundary),
        pct(starts),
        procedures.len() - starts
    );
    for (va, name) in entries.missing {
        summary.push_str(&format!("missing-instruction 0x{va:X} {name}\n"));
    }
    summary
}

pub fn run(options: &Options) -> Result<Report, String> {
    run_with_baseline(options, None)
}

pub(crate) fn run_with_baseline(
    options: &Options,
    baseline: Option<&EntryEvidence>,
) -> Result<Report, String> {
    let image = parse_pe(&options.original)?;
    verify_architecture(&image, options.arch)?;
    let evidence = evidence::load(options, &image)?;
    let listing = parse_listing(&options.listing)?;
    let entries = options
        .map
        .as_ref()
        .map(|path| read_map(path, &image, &listing))
        .transpose()?;
    let pdb = options
        .pdb_entries
        .as_deref()
        .map(|path| read_pdb_symbols(&image, path).map(|symbols| symbols.entries))
        .transpose()?;
    let width = options.arch.pointer_size();
    let mut candidates = candidates::collect(&image, &listing, width, evidence.as_ref())?;
    let functions = (width == 4).then(|| {
        let mut functions = listing.procedures.clone();
        if let Some(entries) = &entries {
            functions.extend(&entries.functions);
        }
        if let Some(entries) = &pdb {
            functions.extend(entries);
        }
        patterns::masked_callbacks(&image, &listing, &functions, &mut candidates);
        locale::repair(&image, &listing, &mut candidates, |site, target| {
            listing
                .records
                .get(&site)
                .is_some_and(|r| listing.can_fold(r, site, target, 4))
        });
        functions
    });
    candidates::resolve_overlaps(&mut candidates);
    let mut manifest = report::render_manifest(
        image.image_base,
        options.arch,
        pe::symbolic_tls_directory(&image, &listing, options.arch),
        &candidates,
    );
    let mut pattern_report = String::new();
    let (switches, switch_reviews) = if let Some(functions) = functions {
        patterns::switches(
            &image,
            &listing,
            &functions,
            &mut manifest.text,
            &mut pattern_report,
        )
    } else {
        patterns::switches64(
            &image,
            &listing,
            options.gtirb.as_deref(),
            &mut manifest.text,
            &mut pattern_report,
        )?
    };
    let (rtti, rtti_reviews) = if options.arch == Architecture::X64 {
        let relocations = pe::pointer_relocations(&image, options.arch);
        rtti::emit(
            &image,
            &listing,
            &relocations,
            &mut manifest.text,
            &mut pattern_report,
        )
    } else {
        (0, 0)
    };
    let radix = if options.arch == Architecture::X86 {
        radix::emit(&image, &listing, &mut manifest.text)
    } else {
        0
    };
    let extra_entries = switches + rtti + radix;
    let extra_reviews = switch_reviews + rtti_reviews;
    write_file(&options.output, manifest.text.as_bytes())?;

    let report_path = options
        .report
        .clone()
        .unwrap_or_else(|| sidecar(&options.output, ".report.txt"));
    let mut report_text = report::render_report(
        &image,
        options,
        &candidates,
        evidence.as_ref().map(BTreeMap::len),
        extra_entries,
        extra_reviews,
    );
    report_text.insert_str(0, &pattern_report);
    let unwind = if options.arch == Architecture::X64 {
        match unwind::analyze(&image, &listing) {
            Ok(Some(unwind)) => {
                report_text.insert_str(0, &unwind.report);
                unwind.plan
            }
            Ok(None) => None,
            Err(error) => {
                report_text.insert_str(0, &format!("x64 unwind: {error}; not emitted.\n"));
                None
            }
        }
    } else {
        None
    };
    let mut evidence = entries::infer(&image, &listing, options.arch, &mut report_text);
    let prior_hints = options
        .known_code
        .as_deref()
        .map(read_known_code)
        .transpose()?;
    let structure = structure_entries::infer(
        &image,
        &listing,
        &candidates,
        options.arch,
        prior_hints.as_ref(),
        options.gtirb.as_deref(),
        &mut report_text,
    );
    for (entry, records) in structure {
        evidence.entry(entry).or_default().extend(records);
    }
    let path = sidecar(&options.output, ".code.tsv");
    if let Some(pdb) = pdb {
        let missed = pdb.difference(&listing.instruction_addresses);
        let summary = format!(
            "PDB: {} unique function entries; {} missing.\n",
            pdb.len(),
            missed.clone().count()
        );
        print!("{summary}");
        report_text.insert_str(0, &summary);
        for &entry in &pdb {
            evidence
                .entry(entry)
                .or_default()
                .insert(EvidenceRecord::new(
                    "PE-PDB",
                    "PDB-symbol@1",
                    "function-entry",
                    EvidenceState::Supports,
                    BTreeSet::from(["PDB-symbol".to_owned()]),
                ));
        }
    }
    if let Some(entries) = entries {
        for (va, name) in &entries.missing {
            report_text.push_str(&format!("missing-entry 0x{va:X} {name}\n"));
        }
        let summary = format!(
            "MAP: {} unique function entries; {} missing. Hints: {}\n",
            entries.functions.len(),
            entries.missing.len(),
            path.display()
        );
        print!("{summary}");
        report_text.insert_str(0, &summary);
        for &entry in &entries.functions {
            evidence
                .entry(entry)
                .or_default()
                .insert(EvidenceRecord::new(
                    "PE-MAP",
                    "MAP-symbol@1",
                    "function-entry",
                    EvidenceState::Supports,
                    BTreeSet::from(["MAP-symbol".to_owned()]),
                ));
        }
    }
    if prior_hints.is_some() {
        require_unhinted_support(&mut evidence, baseline);
    }
    let entries = EntryScan::from_evidence(evidence, listing.instruction_addresses);
    report::render_entry_decisions(&mut report_text, &entries);
    let hints: String = entries
        .expected
        .difference(&entries.decoded)
        .map(|va| format!("disassembly.known_code\t0x{va:x}\n"))
        .collect();
    write_file(&path, hints.as_bytes())?;
    write_file(&report_path, report_text.as_bytes())?;
    Ok(Report {
        emitted: manifest.emitted + extra_entries,
        candidates: candidates.len() + extra_entries + extra_reviews,
        reviewed: manifest.reviewed + extra_reviews,
        manifest: options.output.clone(),
        report: report_path,
        unwind,
        entries,
    })
}

fn read_known_code(path: &Path) -> Result<BTreeSet<u64>, String> {
    let text =
        fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    text.lines()
        .map(|line| {
            let value = line
                .strip_prefix("disassembly.known_code\t0x")
                .ok_or_else(|| format!("invalid known_code hint in {}", path.display()))?;
            u64::from_str_radix(value, 16)
                .map_err(|_| format!("invalid known_code address in {}", path.display()))
        })
        .collect()
}

#[cfg(test)]
mod known_code_tests {
    use super::*;

    #[test]
    fn reads_only_explicit_known_code_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hints.tsv");
        fs::write(
            &path,
            "disassembly.known_code\t0x401000\ndisassembly.known_code\t0x401010\n",
        )
        .unwrap();
        assert_eq!(
            read_known_code(&path).unwrap(),
            BTreeSet::from([0x401000, 0x401010])
        );
        fs::write(&path, "disassembly.known_code\tnope\n").unwrap();
        assert!(read_known_code(&path).is_err());
    }

    #[test]
    fn hints_cannot_supply_support_for_a_different_target_indirectly() {
        let baseline_record = EvidenceRecord::new(
            "msvc-vftable",
            "PE-msvc-vftable@1",
            "entry-boundary",
            EvidenceState::Supports,
            BTreeSet::from(["cross-field-peer:0x402000->0x401000".into()]),
        );
        let baseline = BTreeMap::from([(0x401010, BTreeSet::from([baseline_record.clone()]))]);
        let new_record = EvidenceRecord::new(
            "msvc-vftable",
            "PE-msvc-vftable@1",
            "entry-boundary",
            EvidenceState::Supports,
            BTreeSet::from(["cross-field-peer:0x402004->0x401018".into()]),
        );
        let mut after = BTreeMap::from([
            (
                0x401010,
                BTreeSet::from([baseline_record, new_record.clone()]),
            ),
            (0x401020, BTreeSet::from([new_record])),
        ]);
        require_unhinted_support(&mut after, Some(&baseline));
        let scan = EntryScan::from_evidence(after, BTreeSet::from([0x401010, 0x401018]));
        assert_eq!(scan.expected, BTreeSet::from([0x401010]));
        assert!(scan.evidence[&0x401020].iter().all(|record| {
            record.state == EvidenceState::Unknown
                && record
                    .dependencies
                    .contains("prior-hypothesis:no-matching-unhinted-support")
        }));
        let mut report = String::new();
        report::render_entry_decisions(&mut report, &scan);
        assert!(report.contains("entry-decision 0x401020 state=unknown"));
    }

    #[test]
    fn only_a_target_boundary_veto_blocks_independent_support() {
        let positive = EvidenceRecord::new(
            "PE-MAP",
            "MAP-symbol@1",
            "function-entry",
            EvidenceState::Supports,
            BTreeSet::new(),
        );
        let mut negative = EvidenceRecord::new(
            "msvc-vftable",
            "PE-msvc-vftable@1",
            "conflict",
            EvidenceState::Opposes,
            BTreeSet::new(),
        );
        let scan = |record| {
            EntryScan::from_evidence(
                BTreeMap::from([(1, BTreeSet::from([positive.clone(), record]))]),
                BTreeSet::new(),
            )
        };
        assert!(scan(negative.clone()).expected.contains(&1));
        negative.scope = EvidenceScope::EntryBoundary;
        assert!(scan(negative).expected.is_empty());
    }
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn verify_architecture(image: &PeImage, arch: Architecture) -> Result<(), String> {
    let machine = read_u16(
        &image.bytes,
        usize::try_from(read_u32(&image.bytes, 0x3C).unwrap_or(0)).unwrap_or(0) + 4,
    )
    .unwrap_or_default();
    let expected = match arch {
        Architecture::X86 => 0x14C,
        Architecture::X64 => 0x8664,
    };
    if machine != expected {
        return Err(format!(
            "PE machine 0x{machine:X} does not match --arch {}",
            arch.name()
        ));
    }
    Ok(())
}

fn decode_pointer(bytes: &[u8], width: usize) -> u64 {
    match width {
        4 => u64::from(u32::from_le_bytes(bytes.try_into().unwrap_or([0; 4]))),
        8 => u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8])),
        _ => 0,
    }
}

fn is_internal_address(image: &PeImage, address: u64) -> bool {
    address >= image.image_base
        && address
            < image
                .image_base
                .saturating_add(u64::from(image.size_of_image))
}

fn section_at(image: &PeImage, address: u64) -> Option<&Section> {
    image.sections.iter().find(|section| {
        let start = image.image_base + u64::from(section.virtual_address);
        let size = u64::from(section.virtual_size.max(section.raw_size));
        address >= start && address < start.saturating_add(size)
    })
}

fn scannable(section: &Section) -> bool {
    !section.executable()
        && !matches!(
            section.name.to_ascii_lowercase().as_str(),
            ".rsrc" | "_rsrc" | ".reloc" | ".pdata" | ".debug"
        )
}

impl Section {
    fn executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
}

fn parse_hex(text: &str) -> Option<u64> {
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .or_else(|| text.strip_suffix('h'))
        .or_else(|| text.strip_suffix('H'))
        .unwrap_or(text)
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create {}: {error}", parent.display()))?;
    }
    fs::write(path, bytes).map_err(|error| format!("write {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pe() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        let mut put = |pos: usize, n: u32| bytes[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
        put(0, 0x5a4d);
        put(0x3c, 0x80);
        put(0x80, 0x4550);
        put(0x84, 0x0002_014c);
        put(0x94, 0xe0);
        put(0x98, 0x10b);
        put(0x98 + 28, 0x400000);
        put(0x98 + 56, 0x3000);
        for (section, rva, offset, flags) in [
            (0x178, 0x1000, 0x200, 0x60000020),
            (0x1a0, 0x2000, 0x300, 0x40000040),
        ] {
            put(section + 8, 0x100);
            put(section + 12, rva);
            put(section + 16, 0x100);
            put(section + 20, offset);
            put(section + 36, flags);
        }
        put(0x200, 0xc3);
        bytes
    }

    #[test]
    fn structure_feedback_requires_cross_evidence_and_safe_boundaries() {
        let mut labeled = BTreeMap::<&'static str, (bool, bool)>::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let opts = Options {
            original: path.join("test.exe"),
            listing: path.join("test.debug.asm"),
            gtirb: None,
            output: path.join("fixups.txt"),
            report: None,
            evidence: None,
            known_code: None,
            map: None,
            pdb_entries: None,
            arch: Architecture::X86,
        };
        let mut bytes = sample_pe();
        bytes[0x210..0x216].copy_from_slice(&[0xb8, 0xc3, 0, 0, 0, 0xc3]);
        bytes[0x300..0x304].copy_from_slice(&0x401000u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&0x401010u32.to_le_bytes());
        bytes[0x308..0x30c].copy_from_slice(&0x401011u32.to_le_bytes());
        fs::write(&opts.original, bytes).unwrap();
        let listing = "_TEXT SEGMENT\n401000: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
            402000: DWORD $L_401000\n402004: DWORD 0401010H\n402008: DWORD 0401011H\n\
            _RDATA ENDS\nEND\n";
        let structures = path.join("msvc-structures.tsv");
        let fields = "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
            field\t0x402000\t0x402000\t0x401000\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n\
            field\t0x402000\t0x402004\t0x401010\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n";
        fs::write(&opts.listing, listing).unwrap();
        fs::write(&structures, fields).unwrap();
        let hints = path.join("fixups.txt.code.tsv");
        let first = run(&opts).unwrap();
        assert!(!first.entries.decoded.contains(&0x401010));
        assert_eq!(first.emitted, 0);
        assert_eq!(
            fs::read_to_string(&hints).unwrap(),
            "disassembly.known_code\t0x401010\n"
        );

        fs::write(
            &opts.listing,
            listing.replace("_TEXT ENDS", "401010: mov eax, 0C3H\n_TEXT ENDS"),
        )
        .unwrap();
        fs::write(
            &structures,
            format!("{fields}field\t0x402000\t0x402008\t0x401011\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n"),
        )
        .unwrap();
        // Make the second entry a symbolic neighbor so the interior target
        // passes corroboration and reaches the instruction-overlap check.
        let recovered = fs::read_to_string(&opts.listing).unwrap();
        fs::write(
            &opts.listing,
            recovered.replace("DWORD 0401010H", "DWORD $L_401010"),
        )
        .unwrap();
        let second = run(&opts).unwrap();
        assert!(second.entries.decoded.contains(&0x401010));
        assert!(second.entries.expected.contains(&0x401010));
        labeled.insert(
            "table-peer-recovers-entry",
            (true, second.entries.expected.contains(&0x401010)),
        );
        assert!(!second.entries.expected.contains(&0x401011));
        labeled.insert(
            "entry-inside-instruction",
            (false, second.entries.expected.contains(&0x401011)),
        );
        assert!(fs::read_to_string(&hints).unwrap().is_empty());
        assert!(
            fs::read_to_string(second.report)
                .unwrap()
                .contains("state=opposed source=msvc-vftable")
        );

        fs::write(&opts.listing, &recovered).unwrap();
        let repaired = run(&opts).unwrap();
        assert_eq!(repaired.emitted, 1);
        let manifest = fs::read_to_string(&opts.output).unwrap();
        assert!(manifest.contains("pointer32 402004 401010"));
        assert_eq!(
            crate::fixups::apply(recovered.as_bytes(), &manifest, opts.arch)
                .unwrap()
                .1,
            1
        );

        fs::write(&opts.listing, listing).unwrap();
        fs::write(
            &structures,
            fields.replace(
                "0x402004\t0x401010\t4\tcode",
                "0x402004\t0x401010\t4\tliteral",
            ),
        )
        .unwrap();
        let literal = run(&opts).unwrap();
        labeled.insert(
            "literal-field-is-not-entry",
            (false, literal.entries.expected.contains(&0x401010)),
        );
        fs::write(&structures, fields).unwrap();
        fs::write(
            &opts.listing,
            listing.replace("DWORD $L_401000", "DWORD 0401000H"),
        )
        .unwrap();
        let unsymbolized = run(&opts).unwrap();
        labeled.insert(
            "unsymbolized-peer-is-not-support",
            (false, unsymbolized.entries.expected.contains(&0x401010)),
        );

        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401010: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DWORD 0401010H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            &structures,
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402000\t0x402000\t0x401010\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n",
        )
        .unwrap();
        let mut decoded_only_image = fs::read(&opts.original).unwrap();
        decoded_only_image[0x300..0x304].copy_from_slice(&0x401010u32.to_le_bytes());
        fs::write(&opts.original, decoded_only_image).unwrap();
        let decoded_only = run(&opts).unwrap();
        assert!(!decoded_only.entries.expected.contains(&0x401010));
        labeled.insert(
            "decoded-single-instruction",
            (false, decoded_only.entries.expected.contains(&0x401010)),
        );
        assert!(
            fs::read_to_string(decoded_only.report)
                .unwrap()
                .contains("a single instruction boundary is not entry evidence")
        );

        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401000: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DWORD 0401010H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            &structures,
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402000\t0x402000\t0x401010\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n",
        )
        .unwrap();
        let opcode_data = run(&opts).unwrap();
        assert!(!opcode_data.entries.expected.contains(&0x401010));
        assert!(
            fs::read_to_string(opcode_data.report)
                .unwrap()
                .contains("no independent decoded peer or function-boundary evidence")
        );
        labeled.insert(
            "legal-opcode-data-without-entry-evidence",
            (false, opcode_data.entries.expected.contains(&0x401010)),
        );

        let mut integer_image = fs::read(&opts.original).unwrap();
        integer_image[0x220..0x222].copy_from_slice(&[0x90, 0xc3]);
        integer_image[0x300..0x304].copy_from_slice(&0x401020u32.to_le_bytes());
        fs::write(&opts.original, integer_image).unwrap();
        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401000: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DWORD 0401020H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            &structures,
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402000\t0x402000\t0x401020\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n",
        )
        .unwrap();
        let integer_target = run(&opts).unwrap();
        assert!(!integer_target.entries.expected.contains(&0x401020));
        labeled.insert(
            "integer-coincides-with-executable-address",
            (false, integer_target.entries.expected.contains(&0x401020)),
        );

        let mut data_target_image = fs::read(&opts.original).unwrap();
        data_target_image[0x300..0x304].copy_from_slice(&0x402018u32.to_le_bytes());
        data_target_image[0x318] = 0x90;
        fs::write(&opts.original, data_target_image).unwrap();
        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401000: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DWORD 0402018H\n402018: DB 90H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            &structures,
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402000\t0x402000\t0x402018\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n",
        )
        .unwrap();
        let data_target = run(&opts).unwrap();
        assert!(!data_target.entries.expected.contains(&0x402018));
        assert!(
            fs::read_to_string(data_target.report)
                .unwrap()
                .contains("state=opposed source=msvc-vftable")
        );
        labeled.insert(
            "code-role-points-to-initialized-data",
            (false, data_target.entries.expected.contains(&0x402018)),
        );

        let hinted = path.join("prior-hints.tsv");
        fs::write(&hinted, "disassembly.known_code\t0x401010\n").unwrap();
        let mut hinted_image = fs::read(&opts.original).unwrap();
        hinted_image[0x300..0x304].copy_from_slice(&0x401010u32.to_le_bytes());
        fs::write(&opts.original, hinted_image).unwrap();
        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401010: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
            402000: DWORD 0401010H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            &structures,
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402000\t0x402000\t0x401010\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n",
        )
        .unwrap();
        let mut hinted_opts = opts;
        hinted_opts.known_code = Some(hinted);
        let result = run(&hinted_opts).unwrap();
        assert!(!result.entries.expected.contains(&0x401010));
        labeled.insert(
            "prior-known-code-cannot-self-confirm",
            (false, result.entries.expected.contains(&0x401010)),
        );
        assert!(
            fs::read_to_string(result.report)
                .unwrap()
                .contains("state=unknown")
        );

        hinted_opts.known_code = None;
        let mut hole_table_image = fs::read(&hinted_opts.original).unwrap();
        hole_table_image[0x200] = 0xc3;
        hole_table_image[0x210] = 0xc3;
        hole_table_image[0x220] = 0xc3;
        hole_table_image[0x304..0x308].fill(0);
        for (offset, target) in [(0x300, 0x401000u32), (0x308, 0x401010), (0x30c, 0x401020)] {
            hole_table_image[offset..offset + 4].copy_from_slice(&target.to_le_bytes());
        }
        fs::write(&hinted_opts.original, hole_table_image).unwrap();
        fs::write(
            &hinted_opts.listing,
            "_TEXT SEGMENT\n401000: ret\n401010: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DWORD $L_401000\nDB 4 DUP(0)\n402008: DWORD $L_401010\n\
             40200C: DWORD 0401020H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            &structures,
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402000\t0x402000\t0x401000\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n\
             field\t0x402000\t0x402008\t0x401010\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n\
             field\t0x402000\t0x40200C\t0x401020\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,valid-complete-object-locator,consecutive-executable-slots\n",
        )
        .unwrap();
        let hole_table = run(&hinted_opts).unwrap();
        let recovered_from_hole = hole_table.entries.expected.contains(&0x401020);
        labeled.insert("hole-table-recovers-entry", (true, recovered_from_hole));
        assert!(recovered_from_hole);
        let hole_report = fs::read_to_string(hole_table.report).unwrap();
        assert!(hole_report.contains("table-segment:"));
        assert!(hole_report.contains("tiers=cross-field"));

        let fixture = include_str!("../tests/fixtures/entry-inference-cases.tsv");
        let labels: BTreeMap<_, _> = fixture
            .lines()
            .skip(1)
            .map(|line| {
                let mut columns = line.split('|');
                let name = columns.next().expect("fixture case");
                let rule = columns.next().expect("fixture rule");
                let expected = columns.next().expect("fixture label") == "entry";
                assert_eq!(rule, "PE-msvc-vftable@1");
                (name, expected)
            })
            .collect();
        assert_eq!(
            labeled.len(),
            labels.len(),
            "every labeled fixture must execute"
        );
        let (mut tp, mut fp, mut tn, mut fn_) = (0, 0, 0, 0);
        for (name, (expected, predicted)) in &labeled {
            assert_eq!(
                Some(expected),
                labels.get(name).copied().as_ref(),
                "fixture label drift: {name}"
            );
            match (*expected, *predicted) {
                (true, true) => tp += 1,
                (false, true) => fp += 1,
                (false, false) => tn += 1,
                (true, false) => fn_ += 1,
            }
        }
        eprintln!(
            "entry-inference confusion rule=PE-msvc-vftable@1 TP={tp} FP={fp} TN={tn} FN={fn_}"
        );
        assert_eq!((fp, fn_), (0, 0));
    }

    #[test]
    fn overlapping_address_shaped_string_candidates_are_reviewed_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let opts = Options {
            original: dir.path().join("overlap.exe"),
            listing: dir.path().join("overlap.asm"),
            gtirb: None,
            output: dir.path().join("overlap.fixups"),
            report: None,
            evidence: None,
            known_code: None,
            map: None,
            pdb_entries: None,
            arch: Architecture::X86,
        };
        let mut image = sample_pe();
        image[0x178 + 8..0x178 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        image[0x178 + 16..0x178 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        // Windows three bytes apart overlap by one byte and both name code VAs.
        image[0x300..0x307].copy_from_slice(&[0x00, 0x10, 0x40, 0x00, 0x10, 0x40, 0x00]);
        image[0x200] = 0xC3;
        image[0x210] = 0xC3;
        fs::write(&opts.original, image).unwrap();
        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401000: ret\n401010: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DB 00H\n402001: DB 10H\n402002: DB 40H\n402003: DB 00H\n\
             402004: DB 10H\n402005: DB 40H\n402006: DB 00H\n_RDATA ENDS\nEND\n",
        )
        .unwrap();

        let result = run(&opts).unwrap();
        let manifest = fs::read_to_string(&result.manifest).unwrap();
        let report = fs::read_to_string(&result.report).unwrap();
        assert_eq!(result.emitted, 0);
        assert!(manifest.lines().all(|line| !line.starts_with("pointer32 ")));
        assert!(report.contains("overlap-group=1"));
        assert!(
            report.contains("overlap-interpretations=0x402000->0x401000/4,0x402003->0x401000/4")
        );
        assert!(report.contains("mutually exclusive field interpretations"));
    }

    #[test]
    fn overlapping_structured_field_cannot_emit_a_known_code_hint() {
        let dir = tempfile::tempdir().unwrap();
        let opts = Options {
            original: dir.path().join("overlap.exe"),
            listing: dir.path().join("overlap.debug.asm"),
            gtirb: None,
            output: dir.path().join("overlap.fixups"),
            report: None,
            evidence: None,
            known_code: None,
            map: None,
            pdb_entries: None,
            arch: Architecture::X86,
        };
        let mut image = sample_pe();
        image[0x200..0x202].copy_from_slice(&[0x50, 0xc3]);
        image[0x210] = 0xc3;
        // Unaligned 0x402001 overlaps the structured field at 0x402004.
        image[0x301..0x308].copy_from_slice(&[0, 0x10, 0x40, 0, 0x10, 0x40, 0]);
        image[0x308..0x30c].copy_from_slice(&0x401010u32.to_le_bytes());
        fs::write(&opts.original, &image).unwrap();
        fs::write(
            &opts.listing,
            "_TEXT SEGMENT\n401010: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
             402000: DB 00H,00H,10H,40H\n402004: DWORD 0401000H\n402008: DWORD $L_401010\n_RDATA ENDS\nEND\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("msvc-structures.tsv"),
            "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
             field\t0x402004\t0x402004\t0x401000\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,test-fixture\n\
             field\t0x402004\t0x402008\t0x401010\t4\tcode\tmsvc-vftable\tPE-msvc-vftable\t1\tpe-data-bounds,test-fixture\n",
        )
        .unwrap();
        let conflicted = run(&opts).unwrap();
        assert!(!conflicted.entries.expected.contains(&0x401000));
        assert!(conflicted.entries.evidence[&0x401000].iter().any(|record| {
            record.state == EvidenceState::Opposes
                && record.conclusion == "overlapping-field-interpretations"
        }));
        let hints = sidecar(&opts.output, ".code.tsv");
        assert!(fs::read_to_string(&hints).unwrap().is_empty());

        // Remove only the competing interpretation; the same field can now
        // recover the two-instruction function using its adjacent peer.
        image[0x302] = 0xff;
        fs::write(&opts.original, image).unwrap();
        let listing = fs::read_to_string(&opts.listing).unwrap();
        fs::write(
            &opts.listing,
            listing.replace("00H,00H,10H", "00H,00H,0FFH"),
        )
        .unwrap();
        let clear = run(&opts).unwrap();
        assert!(
            clear.entries.expected.contains(&0x401000),
            "{}",
            fs::read_to_string(&clear.report).unwrap()
        );
        assert_eq!(
            fs::read_to_string(hints).unwrap(),
            "disassembly.known_code\t0x401000\n"
        );
    }

    #[test]
    fn evidence_restricts_folding_but_still_repairs_verified_omissions() {
        let dir = std::env::temp_dir().join(format!("recastasm-evidence-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let opts = Options {
            original: dir.join("test.exe"),
            listing: dir.join("test.debug.asm"),
            gtirb: None,
            output: dir.join("fixups.txt"),
            report: None,
            evidence: None,
            known_code: None,
            map: None,
            pdb_entries: None,
            arch: Architecture::X86,
        };
        let mut bytes = sample_pe();
        let mut put = |pos: usize, n: u32| bytes[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
        for offset in [0x300, 0x304, 0x314] {
            put(offset, 0x401000);
        }
        fs::write(&opts.original, bytes).unwrap();
        let listing = b"_TEXT SEGMENT\n401000: ret\n_TEXT ENDS\n_RDATA SEGMENT\n\
            402000: DWORD 0401000H\n402004: DWORD 0401000H\nDB 12 DUP(0)\n\
            402014: DWORD $L_401000\n_RDATA ENDS\nEND\n";
        fs::write(&opts.listing, listing).unwrap();
        let hints = dir.join("msvc-evidence.tsv");
        fs::write(
            &hints,
            "disassembly.data_object_point\t0x402000\t4\tsymbol\t8\tmsvc-vftable\n\
                           disassembly.data_object_point\t0x402014\t4\tsymbol\t6\tmsvc-unwind\n",
        )
        .unwrap();
        let result = run(&opts).unwrap();
        assert_eq!(result.emitted, 1);
        let manifest = fs::read_to_string(&opts.output).unwrap();
        assert!(manifest.contains("pointer32 402000 401000"));
        assert!(!manifest.contains("pointer32 402004"));
        assert_eq!(
            crate::fixups::apply(listing, &manifest, opts.arch)
                .unwrap()
                .1,
            1
        );
        let report = fs::read_to_string(result.report).unwrap();
        assert!(report.contains("1 symbolic code references"));
        let structures = dir.join("msvc-structures.tsv");
        let fields = "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions\n\
            field\t0x402000\t0x402000\t0x401000\t4\tliteral\tmsvc-new-literal\tPE-msvc-new-literal\t1\tpe-data-bounds,test-fixture\n\
            field\t0x402000\t0x402004\t0x401000\t4\tcode\tmsvc-new-handler\tPE-msvc-new-handler\t1\tpe-data-bounds,test-fixture\n\
            field\t0x402000\t0x402014\t0x401000\t4\tliteral\tmsvc-new-literal\tPE-msvc-new-literal\t1\tpe-data-bounds,test-fixture\n";
        fs::write(&structures, fields).unwrap();
        let nearby = String::from_utf8_lossy(listing)
            .replace("_RDATA ENDS", "402018: DB 'name'\n_RDATA ENDS");
        fs::write(&opts.listing, &nearby).unwrap();
        let checked = run(&opts).unwrap();
        assert_eq!((checked.emitted, checked.reviewed), (1, 1));
        let report = fs::read_to_string(checked.report).unwrap();
        assert!(report.contains("1 preserved literals"));
        assert!(report.contains("All candidates: 3; 1 for review."));
        assert!(report.contains("(first 0x402014) literal evidence conflicts"));
        assert!(report.contains(
            "evidence=msvc-new-handler rule-adopted=PE-msvc-new-handler rule-rejected=- evidence-rule=PE-msvc-new-handler@1 evidence-conditions=pe-data-bounds,test-fixture owner=0x402000"
        ));
        let split = nearby.replace(
            "402004: DWORD 0401000H",
            "402004: BYTE 0\nBYTE 16\nDB '@'\nBYTE 0",
        );
        fs::write(&opts.listing, split).unwrap();
        let blocked = run(&opts).unwrap();
        assert_eq!(blocked.emitted, 0);
        assert!(
            fs::read_to_string(blocked.report)
                .unwrap()
                .contains("listing emits a string literal")
        );
        fs::write(&opts.listing, nearby).unwrap();
        run(&opts).unwrap();
        assert!(
            fs::read_to_string(&opts.output)
                .unwrap()
                .contains("pointer32 402004 401000")
        );
        fs::write(&structures, fields.replace("0x401000", "0x401001")).unwrap();
        assert!(run(&opts).err().unwrap().contains("PE bounds or bytes"));
        fs::remove_file(structures).unwrap();
        fs::write(&opts.listing, listing).unwrap();
        fs::remove_file(hints).unwrap();
        assert_eq!(run(&opts).unwrap().emitted, 2);
        fs::write(
            &opts.listing,
            "_RDATA SEGMENT\n402010: DB 'a''bcde'\nBYTE 00h\nBYTE 0\n_RDATA ENDS\n",
        )
        .unwrap();
        let parsed = parse_listing(&opts.listing).unwrap();
        assert_eq!(parsed.bytes_match(0x402014, b"de\0\0"), Some(true));
        assert_eq!(parsed.bytes_match(0x402014, b"Xe\0\0"), Some(false));
        assert_eq!(parsed.bytes_match(0x402014, b"Xe\0\0\0"), None);
        assert!(!parsed.records.contains_key(&0x402014));
        for path in [
            opts.original,
            opts.listing,
            opts.output,
            dir.join("fixups.txt.code.tsv"),
            dir.join("fixups.txt.report.txt"),
        ] {
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
