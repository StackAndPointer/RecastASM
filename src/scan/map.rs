// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{PeImage, parse_hex, read_u32};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Entries {
    pub functions: BTreeSet<u64>,
    pub missing: BTreeMap<u64, String>,
}

pub(super) fn check(
    text: &str,
    image: &PeImage,
    instructions: &BTreeSet<u64>,
) -> Result<Entries, String> {
    parse(text, image, instructions, false).map(|(entries, _)| entries)
}

pub(super) fn audit(
    text: &str,
    image: &PeImage,
    instructions: &BTreeSet<u64>,
) -> Result<(Entries, String), String> {
    parse(text, image, instructions, true)
}

fn parse(
    text: &str,
    image: &PeImage,
    instructions: &BTreeSet<u64>,
    audit_only: bool,
) -> Result<(Entries, String), String> {
    let pe = read_u32(&image.bytes, 0x3c).ok_or("missing PE offset")? as usize;
    let timestamp = read_u32(&image.bytes, pe + 8).ok_or("missing PE timestamp")?;
    let header = |prefix| {
        text.lines().find_map(|line| {
            line.trim()
                .strip_prefix(prefix)?
                .split_whitespace()
                .next()
                .and_then(parse_hex)
        })
    };
    let stamp = header("Timestamp is ").ok_or("missing MAP timestamp")?;
    let mut warning = String::new();
    if header("Preferred load address is ") != Some(image.image_base) {
        return Err("MSVC MAP timestamp or preferred base does not match the PE".into());
    }
    if stamp != u64::from(timestamp) {
        let entry = text.lines().find_map(|line| {
            let (seg, off) = line
                .trim()
                .strip_prefix("entry point at")?
                .trim()
                .split_once(':')?;
            let s = image
                .sections
                .get(usize::from_str_radix(seg, 16).ok()?.checked_sub(1)?)?;
            s.executable().then_some(())?;
            u64::from(s.virtual_address).checked_add(parse_hex(off)?)
        });
        if !audit_only || entry.is_none() || entry != read_u32(&image.bytes, pe + 40).map(u64::from)
        {
            return Err("MSVC MAP timestamp or entry point does not match the PE".into());
        }
        warning = format!(
            "WARNING: reference only, MAP timestamp 0x{stamp:X} differs from PE 0x{timestamp:X}. Entry point and base match. Not accepted for assistance.\n"
        );
    }
    let mut entries = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let mut words = line.split_ascii_whitespace();
        let Some((segment, offset)) = words.next().and_then(|s| s.split_once(':')) else {
            continue;
        };
        let (Some(name), Some(va), Some("f")) = (words.next(), words.next(), words.next()) else {
            continue;
        };
        let invalid = || format!("invalid or mismatched MAP function on line {}", i + 1);
        let index = usize::from_str_radix(segment, 16)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .ok_or_else(invalid)?;
        let section = image.sections.get(index).ok_or_else(invalid)?;
        let offset = parse_hex(offset).ok_or_else(invalid)?;
        let va = parse_hex(va).ok_or_else(invalid)?;
        // Discarded COMDATs and their sub-labels can have offsets wrapped
        // back into the PE headers. Never use these as function addresses.
        let first_rva = image
            .sections
            .iter()
            .map(|s| s.virtual_address)
            .min()
            .unwrap_or(0);
        if let Ok(offset) = u32::try_from(offset) {
            let (rva, wrapped) = section.virtual_address.overflowing_add(offset);
            if wrapped
                && rva < first_rva
                && image.image_base.checked_add(u64::from(rva)) == Some(va)
            {
                continue;
            }
        }
        if !section.executable()
            || offset >= u64::from(section.raw_size)
            || (section.virtual_size != 0 && offset >= u64::from(section.virtual_size))
            || image
                .image_base
                .checked_add(u64::from(section.virtual_address) + offset)
                != Some(va)
            || u64::from(section.raw_offset) + offset >= image.bytes.len() as u64
        {
            return Err(invalid());
        }
        entries.entry(va).or_insert_with(|| name.to_owned());
    }
    if entries.is_empty() {
        return Err("no MSVC MAP function entries".into());
    }
    let functions = entries.keys().copied().collect();
    entries.retain(|va, _| !instructions.contains(va));
    Ok((
        Entries {
            functions,
            missing: entries,
        },
        warning,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Section;

    #[test]
    fn checks_map_identity_offsets_and_duplicates() {
        let mut bytes = vec![0u8; 0x200];
        bytes[0x3c] = 0x80;
        bytes[0x88] = 0x42;
        let image = PeImage {
            bytes,
            image_base: 0x400000,
            size_of_image: 0x2000,
            sections: vec![Section {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x80,
                raw_size: 0x100,
                raw_offset: 0x100,
                characteristics: 0x60000020,
            }],
        };
        let text = " Timestamp is 42\n Preferred load address is 00400000\n\
            0001:00000000 _a 00401000 f a.obj\n0001:00000000 _alias 00401000 f a.obj\n\
            0001:00000010 _b 00401010 f a.obj\n";
        let known = BTreeSet::from([0x401000]);
        let entries = check(text, &image, &known).unwrap();
        let discarded = format!("{text}0001:fffff000 _dead 00400000 f a.obj\n");
        assert_eq!(
            check(&discarded, &image, &known).unwrap().functions,
            entries.functions
        );
        let mut with_entry = image.bytes.clone();
        with_entry[0xa9] = 0x10;
        let mismatch = format!("{}\nentry point at 0001:00000000", text.replace("42", "43"));
        let reference = PeImage {
            bytes: with_entry,
            sections: image.sections.clone(),
            ..image
        };
        assert!(check(&mismatch, &reference, &known).is_err());
        assert!(
            audit(&mismatch, &reference, &known)
                .unwrap()
                .1
                .contains("reference only")
        );
        assert!(
            audit(
                &mismatch.replace(
                    "entry point at 0001:00000000",
                    "entry point at 0001:00000001"
                ),
                &reference,
                &known
            )
            .is_err()
        );
        assert_eq!(entries.functions.len(), 2);
        assert_eq!(entries.missing[&0x401010], "_b");
        for invalid in [
            text.replace("42", "43"),
            text.replace("00400000", "00500000"),
            text.replace("00401010", "00401020"),
            text.replace("0001:", "0002:"),
            text.replace("00000010 _b 00401010", "00000080 _b 00401080"),
        ] {
            assert!(check(&invalid, &image, &known).is_err());
        }
    }
}
