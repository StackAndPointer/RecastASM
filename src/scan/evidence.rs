// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{Options, PeImage, Section, decode_pointer, scannable};
use std::{collections::BTreeMap, fs, path::Path};

pub(crate) const HEADER: &str = "msvc-structures-v2\towner\tsite\tvalue\twidth\tclass\treason\trule_id\trule_version\trule_conditions";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Class {
    Code,
    Literal,
}

#[derive(Debug)]
pub(super) struct Field {
    pub class: Class,
    pub reason: String,
    pub owner: Option<u64>,
    pub rule_id: Option<String>,
    pub rule_version: Option<u32>,
    pub rule_conditions: Option<String>,
}

pub(super) type Evidence = BTreeMap<u64, Field>;

pub(super) fn load(options: &Options, image: &PeImage) -> Result<Option<Evidence>, String> {
    let width = options.arch.pointer_size();
    let read = |path: &Path| {
        let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let text = text.trim_start_matches('\u{feff}');
        let structured = path.file_name().is_some_and(|n| n == "msvc-structures.tsv")
            || text.starts_with("msvc-structures-");
        parse(text, width, image, structured)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display()))
    };
    if let Some(path) = &options.evidence {
        return read(path);
    }
    if options.listing.to_string_lossy().ends_with(".debug.asm") {
        for name in ["msvc-structures.tsv", "msvc-evidence.tsv"] {
            let path = options.listing.with_file_name(name);
            if path.try_exists().map_err(|e| e.to_string())? {
                return read(&path);
            }
        }
    }
    Ok(None)
}

fn address(s: &str, width: usize) -> Option<u64> {
    let digits = s.strip_prefix("0x")?;
    if !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let va = u64::from_str_radix(digits, 16).ok()?;
    (width == 8 || va <= u32::MAX as u64).then_some(va)
}

// Only the compatibility reader knows the old hint vocabulary. Scores are
// Datalog weights, not Rust confidence levels.
fn legacy_class(reason: &str, weight: &str, width: usize, site: u64) -> Option<Class> {
    let score = weight.parse::<i32>().ok()?;
    match (reason, width) {
        ("msvc-vftable" | "msvc-crt-xc" | "msvc-crt-xi" | "msvc-crt-xp" | "msvc-crt-xt", _)
            if score > 0 =>
        {
            Some(Class::Code)
        }
        (
            "msvc-unwind" | "msvc-catch" | "msvc-seh-filter" | "msvc-seh-handler" | "msvc-finally",
            4,
        ) if score > 0 => Some(Class::Code),
        ("msvc-split-integers", 4) if score < 0 && site % 4 == 2 => Some(Class::Literal),
        ("msvc-ascii-tail" | "msvc-utf16", 4) if score < 0 && site % 4 == 0 => Some(Class::Literal),
        ("msvc-type-name", _) if score < 0 && site % width as u64 == 0 => Some(Class::Literal),
        _ => None,
    }
}

fn matches_pe(image: &PeImage, owner: u64, site: u64, value: u64, width: usize) -> bool {
    // Both addresses must be backed by initialized bytes in the same data section.
    let contains = |s: &Section| -> Option<bool> {
        let start = image.image_base.checked_add(u64::from(s.virtual_address))?;
        let offset = site.checked_sub(start)?;
        let size = if s.virtual_size == 0 {
            s.raw_size
        } else {
            s.raw_size.min(s.virtual_size)
        };
        if owner < start || owner > site || offset.checked_add(width as u64)? > u64::from(size) {
            return None;
        }
        let raw = usize::try_from(offset)
            .ok()?
            .checked_add(s.raw_offset as usize)?;
        let bytes = image.bytes.get(raw..raw.checked_add(width)?)?;
        Some(decode_pointer(bytes, width) == value)
    };
    image
        .sections
        .iter()
        .filter(|s| scannable(s))
        .find_map(contains)
        == Some(true)
}

fn parse(text: &str, width: usize, image: &PeImage, structured: bool) -> Result<Evidence, String> {
    let mut rows = Evidence::new();
    let mut lines = text.lines().enumerate();
    if structured && lines.next() != Some((0, HEADER)) {
        return Err("invalid or unsupported MSVC structure header".into());
    }
    for (i, line) in lines {
        let invalid = || format!("invalid or incompatible DDisasm evidence on line {}", i + 1);
        let va = |s: &str| address(s, width).ok_or_else(invalid);
        let fields: Vec<_> = line.split('\t').collect();
        let (site, size, class, reason, owner, rule_id, rule_version, rule_conditions) =
            match fields.as_slice() {
                [
                    "field",
                    owner,
                    site,
                    value,
                    size,
                    role,
                    reason,
                    rule_id,
                    rule_version,
                    rule_conditions,
                ] if structured => {
                    let (owner, site, value) = (va(owner)?, va(site)?, va(value)?);
                    let class = match *role {
                        "code" => Class::Code,
                        "literal" => Class::Literal,
                        _ => return Err(invalid()),
                    };
                    if owner % width as u64 != 0 || !matches_pe(image, owner, site, value, width) {
                        return Err(format!(
                            "structure at 0x{site:X} does not match PE bounds or bytes"
                        ));
                    }
                    let version = rule_version
                        .parse::<u32>()
                        .ok()
                        .filter(|version| *version == 1);
                    let valid_conditions = !rule_conditions.is_empty()
                        && rule_conditions.split(',').all(|condition| {
                            !condition.is_empty()
                                && condition.bytes().all(|byte| {
                                    byte.is_ascii_lowercase()
                                        || byte.is_ascii_digit()
                                        || byte == b'-'
                                })
                        });
                    if rule_id != &format!("PE-{reason}") || version.is_none() || !valid_conditions
                    {
                        return Err(format!(
                            "unsupported evidence rule provenance on line {}",
                            i + 1
                        ));
                    }
                    (
                        site,
                        size,
                        class,
                        reason,
                        Some(owner),
                        Some((*rule_id).to_owned()),
                        version,
                        Some((*rule_conditions).to_owned()),
                    )
                }
                [
                    "disassembly.data_object_point",
                    site,
                    size,
                    "symbol",
                    score,
                    reason,
                ] if !structured => {
                    let site = va(site)?;
                    let class = legacy_class(reason, score, width, site).ok_or_else(invalid)?;
                    (site, size, class, reason, None, None, None, None)
                }
                _ => return Err(invalid()),
            };
        if size.parse::<usize>() != Ok(width)
            || (class == Class::Code && site % width as u64 != 0)
            || !reason.starts_with("msvc-")
            || !(6..=96).contains(&reason.len())
            || !reason
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(invalid());
        }
        let field = Field {
            class,
            reason: (*reason).to_owned(),
            owner,
            rule_id,
            rule_version,
            rule_conditions,
        };
        if rows.insert(site, field).is_some() {
            return Err(format!("duplicate DDisasm evidence at 0x{site:X}"));
        }
    }
    let mut end = 0;
    for &site in rows.keys() {
        if site < end {
            return Err(format!("overlapping DDisasm evidence at 0x{site:X}"));
        }
        end = site
            .checked_add(width as u64)
            .ok_or("evidence address overflow")?;
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PeImage {
        PeImage {
            image_base: 0x400000,
            size_of_image: 0x3000,
            sections: vec![Section {
                name: ".data".into(),
                virtual_address: 0x2000,
                virtual_size: 8,
                raw_offset: 0,
                raw_size: 8,
                characteristics: 0x40000040,
            }],
            bytes: vec![0, 0, 0, 0, 0, 16, 64, 0],
        }
    }

    #[test]
    fn accepts_new_reasons_but_checks_schema_addresses_and_bytes() {
        let image = sample();
        let read = |s: &str| parse(s, 4, &image, true);
        let row = "field\t0x402000\t0x402004\t0x401000\t4\tcode\tmsvc-new-kind\tPE-msvc-new-kind\t1\tpe-data-bounds,test-fixture";
        let text = format!("{HEADER}\n{row}");
        let fields = read(&text).unwrap();
        assert_eq!(fields[&0x402004].owner, Some(0x402000));
        assert_eq!(fields[&0x402004].class, Class::Code);
        assert_eq!(
            fields[&0x402004].rule_id.as_deref(),
            Some("PE-msvc-new-kind")
        );
        assert_eq!(fields[&0x402004].rule_version, Some(1));
        assert_eq!(
            fields[&0x402004].rule_conditions.as_deref(),
            Some("pe-data-bounds,test-fixture")
        );
        assert!(read(&format!("{text}\n{row}")).is_err());
        for (from, to) in [
            ("v2", "v1"),
            ("code", "data"),
            ("0x402000", "0x401000"),
            ("0x402004", "0x402008"),
            ("0x401000", "0x401004"),
            ("0x402000", "0x402005"),
            ("\t4\t", "\t8\t"),
        ] {
            assert!(read(&text.replace(from, to)).is_err(), "{from} -> {to}");
        }
        assert!(read(&text.replace("PE-msvc-new-kind", "PE-other-rule")).is_err());
        assert!(read(&text.replace("\t1", "\t2")).is_err());
        assert!(
            read(&format!(
                "{text}\nfield\t0x402000\t0x402002\t0x10000000\t4\tliteral\tmsvc-x\tPE-msvc-x\t1\tpe-data-bounds,test-fixture"
            ))
            .unwrap_err()
            .contains("overlapping")
        );
    }

    #[test]
    fn rejects_invalid_rule_provenance_and_schema_versions() {
        let image = sample();
        let row = "field\t0x402000\t0x402004\t0x401000\t4\tcode\tmsvc-new-kind\tPE-msvc-new-kind\t1\tpe-data-bounds,test-fixture";
        let text = format!("{HEADER}\n{row}");
        for (from, to) in [
            ("\t1\tpe-data-bounds", "\t2\tpe-data-bounds"),
            ("\t1\tpe-data-bounds", "\t1\t"),
            ("pe-data-bounds,test-fixture", "pe-data-bounds,Test"),
            ("pe-data-bounds,test-fixture", "pe-data-bounds,bad_token"),
            (
                "pe-data-bounds,test-fixture",
                "pe-data-bounds,,test-fixture",
            ),
        ] {
            assert!(
                parse(&text.replace(from, to), 4, &image, true).is_err(),
                "{to}"
            );
        }
        assert!(
            parse(
                &text.replace("rule_conditions", "conditions"),
                4,
                &image,
                true
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_incompatible_and_conflicting_legacy_evidence() {
        let image = sample();
        let read = |s: &str| parse(s, 4, &image, false);
        let row = "disassembly.data_object_point\t0x402000\t4\tsymbol\t8\tmsvc-vftable";
        assert_eq!(read(row).unwrap()[&0x402000].reason, "msvc-vftable");
        assert!(parse(row, 8, &image, false).is_err());
        assert!(read(&row.replace("0x402000", "0x402002")).is_err());
        assert!(read(&row.replace("msvc-vftable", "unknown")).is_err());
        assert!(read(&row.replace("\t8\t", "\t-8\t")).is_err());
        let other = row.replace("8\tmsvc-vftable", "6\tmsvc-unwind");
        assert!(read(&format!("{row}\n{other}")).is_err());
    }
}
