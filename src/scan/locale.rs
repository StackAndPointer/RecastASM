// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use super::{Action, Candidate, Listing, PeImage, patterns::image_bytes, read_u32, section_at};

const NAMES: [&[u8]; 6] = [
    b"LC_ALL\0",
    b"LC_COLLATE\0",
    b"LC_CTYPE\0",
    b"LC_MONETARY\0",
    b"LC_NUMERIC\0",
    b"LC_TIME\0",
];

type Rows = [(u64, u64); NAMES.len()];

// The legacy MSVC locale-category array has name, shared cache and initializer
// fields. LC_ALL is exceptional: its cache field is null.
fn categories(image: &PeImage, start: u64) -> Option<Rows> {
    let table = image_bytes(image, start, 12 * NAMES.len())?;
    let value = |offset| read_u32(table, offset).map(u64::from);
    let cache = value(16)?;
    let section = section_at(image, start)?;
    let storage = section_at(image, cache)?;
    if value(4)? != 0 || storage.executable() || storage.characteristics & 0x8000_0000 == 0 {
        return None;
    }
    let mut rows = [(0, 0); NAMES.len()];
    for (index, name) in NAMES.into_iter().enumerate() {
        let at = index * 12;
        let text = value(at)?;
        let callback = value(at + 8)?;
        if !(start.saturating_sub(512)..start).contains(&text)
            || !std::ptr::eq(section_at(image, text)?, section)
            || image_bytes(image, text, name.len())? != name
            || (index != 0 && value(at + 4)? != cache)
            || !section_at(image, callback)?.executable()
        {
            return None;
        }
        rows[index] = (text, callback);
    }
    Some(rows)
}

pub(super) fn repair(
    image: &PeImage,
    listing: &Listing,
    candidates: &mut [Candidate<'_>],
    can_fold: impl Fn(u64, u64) -> bool,
) {
    let mut verified = BTreeMap::new();
    for (&start, rec) in &listing.records {
        if start % 4 != 0 || !rec.writable_listing {
            continue;
        }
        let Some(name) = rec.symbolic else { continue };
        if !section_at(image, start).is_some_and(|s| s.name.eq_ignore_ascii_case(".rdata"))
            || image_bytes(image, name, NAMES[0].len()) != Some(NAMES[0])
        {
            continue;
        }
        let Some(rows) = categories(image, start) else {
            continue;
        };
        if rows[0].0 != name
            || !rows
                .iter()
                .all(|(_, callback)| listing.instruction_addresses.contains(callback))
            || rows
                .iter()
                .enumerate()
                .filter(|(i, (name, cb))| {
                    let pos = start + *i as u64 * 12;
                    listing.records.get(&pos).and_then(|r| r.symbolic) == Some(*name)
                        && listing.records.get(&(pos + 8)).and_then(|r| r.symbolic) == Some(*cb)
                })
                .count()
                < 3
        {
            continue;
        }
        for (i, (name, callback)) in rows.into_iter().enumerate() {
            let pos = start + i as u64 * 12;
            if listing.strings.get(&name) == Some(&(name + NAMES[i].len() as u64 - 1)) {
                verified.insert(pos, (name, Action::EmitString));
            }
            verified.insert(pos + 8, (callback, Action::EmitPointer));
        }
    }
    for c in candidates {
        if let Some(&(target, action)) = verified.get(&c.site).filter(|(target, _)| {
            c.target == *target
                && c.original_bytes.len() == 4
                && c.source_bytes_match
                && !c.symbolic
                && c.evidence.is_none()
                && c.action == Action::Review
                && can_fold(c.site, *target)
        }) {
            debug_assert_eq!(target, c.target);
            c.action = action;
            c.level = super::candidates::EvidenceLevel::Strong;
            c.reason = "verified MSVC locale-category record with symbolic peers";
        }
    }
}
