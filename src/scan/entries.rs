// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{
    Architecture, EntryEvidence, EvidenceRecord, EvidenceState, Listing, PeImage, annotated,
    parse_hex, patterns::image_bytes, pe::RuntimeRegion, read_u32,
};
use std::collections::{BTreeMap, BTreeSet};

// A switch table sometimes decodes as instructions which straddle the next
// procedure. Do not infer entries from a raw E8 or from alignment alone.
fn after_switch(code: &[u8], base: u64, i: usize) -> Option<(usize, usize)> {
    let head = code.get(i..i + 16)?;
    if head[0] != 0x83 || !(0xf8..=0xff).contains(&head[1]) || !(3..=127).contains(&head[2]) {
        return None;
    }
    let reg = head[1] & 7;
    let j = match head[3..] {
        [0x77, _, ..] => 5,
        [0x0f, 0x87, ..] => 9,
        _ => return None,
    };
    if reg == 4 || head[j..j + 3] != [0xff, 0x24, 0x85 | (reg << 3)] {
        return None;
    }
    let table = u64::from(read_u32(head, j + 3)?).checked_sub(base)? as usize;
    let low = i + j + 7;
    let end = table.checked_add((usize::from(head[2]) + 1) * 4)?;
    let next = end.checked_add(15)? & !15;
    if table < low
        || table % 4 != 0
        || next >= code.len()
        || !code[end..next].iter().all(|b| matches!(b, 0x90 | 0xcc))
    {
        return None;
    }
    let mut cases = BTreeSet::new();
    for offset in (table..end).step_by(4) {
        let target = u64::from(read_u32(code, offset)?).checked_sub(base)? as usize;
        if !(low..table).contains(&target) {
            return None;
        }
        cases.insert(target);
    }
    (cases.len() >= 2).then_some((table, next))
}

fn x86(image: &PeImage, listing: &Listing, report: &mut String) -> EntryEvidence {
    let mut hints = EntryEvidence::new();
    for section in image.sections.iter().filter(|s| s.executable()) {
        let base = image.image_base + u64::from(section.virtual_address);
        let Some(code) = image_bytes(
            image,
            base,
            section.raw_size.min(section.virtual_size) as usize,
        ) else {
            continue;
        };
        let mut suspect = BTreeMap::new();
        for (i, _) in code.iter().enumerate().filter(|(_, b)| **b == 0x83) {
            let Some((table, next)) = after_switch(code, base, i) else {
                continue;
            };
            let entry = base + next as u64;
            let table = base + table as u64;
            if !listing.instruction_addresses.contains(&(base + i as u64))
                || listing
                    .instruction_addresses
                    .range(table..entry)
                    .next()
                    .is_none()
                || !matches!(
                    code[next..],
                    [0x53 | 0x55 | 0x56 | 0x57, 0x8b, ..] | [0x83, 0xec, ..]
                )
            {
                continue;
            }
            suspect.insert(entry, (table, BTreeSet::new()));
        }
        for (i, b) in code.windows(5).enumerate().filter(|(_, b)| b[0] == 0xe8) {
            let site = base + i as u64;
            let Some(target) =
                (site + 5).checked_add_signed(i64::from(read_u32(b, 1).unwrap() as i32))
            else {
                continue;
            };
            let Some((table, sites)) = suspect.get_mut(&target) else {
                continue;
            };
            if (*table..target).contains(&site) {
                continue;
            }
            // The collapsed call must be present verbatim in the listing.
            if listing.bytes_match(site, b) == Some(true)
                && (listing.instruction_addresses.contains(&(site + 5))
                    || code[..i].ends_with(&[0x8b, 0xc8]))
            {
                sites.insert(site);
            }
        }
        for (entry, (table, sites)) in suspect {
            let mut dependencies =
                BTreeSet::from([format!("switch-table:0x{table:X}-0x{entry:X}")]);
            dependencies.extend(
                sites
                    .iter()
                    .map(|site| format!("call-bytes:0x{site:X}-0x{:X}", site + 5)),
            );
            hints.entry(entry).or_default().insert(EvidenceRecord::new(
                "DDisasm-switch",
                "x86-after-switch@1",
                "function-entry-after-switch",
                if sites.is_empty() {
                    EvidenceState::Unknown
                } else {
                    EvidenceState::Supports
                },
                dependencies,
            ));
            if sites.is_empty() {
                report.push_str(&format!(
                    "review-entry 0x{entry:X} table=0x{table:X} missing call evidence\n"
                ));
                continue;
            }
            if !listing.instruction_addresses.contains(&entry) {
                report.push_str(&format!(
                    "infer-entry 0x{entry:X} table=0x{table:X} raw-call-sites={sites:X?}\n"
                ));
            }
        }
    }
    hints
}

// A chained unwind region can cover inline data without starting a prologue.
// Two original RVA entries must agree with the printer's symbolic operands
// and point to decoded instructions before we treat its start as a table.
fn rva_table_head(image: &PeImage, listing: &Listing, region: &RuntimeRegion) -> Option<()> {
    let start = region.start;
    if !region.chained_without_prologue
        || start % 4 != 0
        || region.end - start < 8
        || listing
            .instruction_addresses
            .range(start..start + 8)
            .next()
            .is_some()
    {
        return None;
    }
    let bytes = image_bytes(image, start, 8)?;
    for i in [0, 4] {
        let record = listing.records.get(&(start + i as u64))?;
        let (_, _, body) = annotated(listing.text[record.offset..].lines().next()?)?;
        let target = parse_hex(body.trim_end().strip_prefix("DWORD IMAGEREL $L_")?)?;
        let original = image
            .image_base
            .checked_add(u64::from(read_u32(bytes, i)?))?;
        if target != original || target >= start || !listing.instruction_addresses.contains(&target)
        {
            return None;
        }
    }
    Some(())
}

pub(super) fn infer(
    image: &PeImage,
    listing: &Listing,
    arch: Architecture,
    report: &mut String,
) -> EntryEvidence {
    let hints = match arch {
        Architecture::X86 => x86(image, listing, report),
        Architecture::X64 => {
            let mut expected = EntryEvidence::new();
            let mut count = 0;
            let mut skipped = 0;
            let mut missing = 0;
            for region in super::pe::runtime_regions(image) {
                count += 1;
                let va = region.start;
                if rva_table_head(image, listing, &region).is_some() {
                    skipped += 1;
                    expected.entry(va).or_default().insert(EvidenceRecord::new(
                        "PE-chained-unwind",
                        "x64-unwind-entry@1",
                        "verified-rva-table-head",
                        EvidenceState::Opposes,
                        BTreeSet::from([
                            format!("runtime-range:0x{va:X}-0x{:X}", region.end),
                            format!("symbolic-rva-table-head:0x{va:X}-0x{:X}", va + 8),
                        ]),
                    ));
                    report.push_str(&format!(
                        "skip-entry 0x{va:X} source=RUNTIME_FUNCTION: verified RVA table head\n"
                    ));
                } else {
                    let new = !expected.contains_key(&va);
                    expected.entry(va).or_default().insert(EvidenceRecord::new(
                        if region.chained_without_prologue {
                            "PE-chained-unwind"
                        } else {
                            "PE-RUNTIME_FUNCTION"
                        },
                        "x64-unwind-entry@1",
                        "function-entry",
                        EvidenceState::Supports,
                        BTreeSet::from([
                            format!("runtime-range:0x{va:X}-0x{:X}", region.end),
                            if region.chained_without_prologue {
                                "evidence-tier:ddisasm-analysis".to_owned()
                            } else {
                                "evidence-tier:raw-pe-metadata".to_owned()
                            },
                        ]),
                    ));
                    if new && !listing.instruction_addresses.contains(&va) {
                        missing += 1;
                        report.push_str(&format!("infer-entry 0x{va:X} source=RUNTIME_FUNCTION\n"));
                    }
                }
            }
            report.push_str(&format!(
                "x64: {count} validated runtime regions; {skipped} cover RVA table heads; {missing} missing instruction starts.\n"
            ));
            expected
        }
    };
    report.insert_str(
        0,
        &format!(
            "EXE-only: {} decoded PROC starts, {} inferred missing entries.\n",
            listing.procedures.len(),
            hints
                .iter()
                .filter(|(entry, records)| {
                    !listing.instruction_addresses.contains(entry)
                        && records
                            .iter()
                            .any(|record| record.state == EvidenceState::Supports)
                })
                .count()
        ),
    );
    hints
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_switch_rejects_non_local_cases_and_dirty_padding() {
        let mut bytes = [0xcc; 96];
        bytes[..12].copy_from_slice(&[0x83, 0xf8, 3, 0x77, 7, 0xff, 0x24, 0x85, 36, 0x10, 0, 0]);
        for (i, va) in [0x100cu32, 0x1010, 0x100c, 0x1010].into_iter().enumerate() {
            bytes[36 + i * 4..40 + i * 4].copy_from_slice(&va.to_le_bytes());
        }
        assert_eq!(after_switch(&bytes, 0x1000, 0), Some((36, 64)));
        bytes[52] = 1;
        assert_eq!(after_switch(&bytes, 0x1000, 0), None);
        bytes[52] = 0x90;
        bytes[40] = 77;
        assert_eq!(after_switch(&bytes, 0x1000, 0), None);
    }
}
