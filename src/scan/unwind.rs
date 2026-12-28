// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{
    Listing, PeImage, image::parse_pe, patterns::image_bytes, pe::directory, read_u32, section_at,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};

mod classic;
mod fh4;
mod handler;
mod language;

mod diagnostics;
mod emit;
mod records;
#[cfg(test)]
mod tests;
mod throw_info;

use diagnostics::{audit_classic, audit_fh4};
use emit::code_name;
use records::{Directory, Offset, RuntimeFunction, Tail, offsets};
use throw_info::throw_relocations;

pub(crate) struct Plan {
    anchors: BTreeSet<u64>,
    types: BTreeSet<u64>,
    text_end: Option<u64>,
    throw_rvas: BTreeMap<u64, (u32, u64, bool)>,
    assembly: String,
    validation: Validation,
}

impl Plan {
    pub(crate) fn anchors(&self) -> &BTreeSet<u64> {
        &self.anchors
    }

    pub(crate) fn types(&self) -> &BTreeSet<u64> {
        &self.types
    }

    pub(crate) fn text_end(&self) -> Option<u64> {
        self.text_end
    }

    pub(crate) fn throw_rvas(&self) -> &BTreeMap<u64, (u32, u64, bool)> {
        &self.throw_rvas
    }

    pub(crate) fn assembly(&self) -> &str {
        &self.assembly
    }

    pub(crate) fn validation(&self) -> Validation {
        self.validation.clone()
    }
}

#[derive(Clone)]
pub(crate) struct Validation {
    records: Vec<(u8, Option<(u64, handler::Format)>)>,
}

impl Validation {
    pub(crate) fn rows(&self) -> usize {
        self.records.len()
    }

    pub(crate) fn handler_rows(&self) -> usize {
        self.records.iter().filter(|(_, h)| h.is_some()).count()
    }
}

pub(super) struct Scan {
    pub report: String,
    pub plan: Option<Plan>,
}

pub(crate) fn validate_rebuilt(path: &Path, expected: &Validation) -> Result<(), String> {
    let image = parse_pe(path)?;
    let (_, bytes) = directory(&image, 3).ok_or("rebuilt x64 exception directory is missing")?;
    let dir = Directory::read(&image, bytes)?;
    let rows = dir.rows();
    if rows.len() != expected.rows() {
        return Err(format!(
            "rebuilt x64 exception directory has {} rows, expected {}",
            rows.len(),
            expected.rows()
        ));
    }
    let mut entries = BTreeMap::new();
    let mut inverse = BTreeMap::new();
    for (&row, &(flags, handler)) in rows.iter().zip(&expected.records) {
        let rebuilt = &dir.info()[&row.unwind];
        if rebuilt.bytes[0] != flags {
            return Err(format!(
                "changed unwind flags for rebuilt function 0x{:X}",
                row.begin
            ));
        }
        offsets(rebuilt, row)
            .ok_or_else(|| format!("invalid rebuilt unwind offsets at 0x{:X}", row.unwind))?;
        if let (Tail::Handler { entry, payload }, Some((original, format))) =
            (rebuilt.tail, handler)
        {
            if *entries.entry(original).or_insert(entry) != entry
                || *inverse.entry(entry).or_insert(original) != original
            {
                return Err(format!("inconsistent rebuilt handler RVA 0x{entry:X}"));
            }
            // Relinking can change instruction encodings. The input handler
            // determines the format; validate the new data with that format.
            language::read(&image, rows, row, payload, format)?;
        }
    }
    Ok(())
}

fn address_at_text_end(image: &PeImage, listing: &Listing) -> Option<u64> {
    let text = image
        .sections
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(".text") && s.executable())?;
    let begin = image
        .image_base
        .checked_add(u64::from(text.virtual_address))?;
    let end = begin.checked_add(u64::from(text.virtual_size))?;
    let (&last, _) = listing.records.range(begin..end).next_back()?;
    let bytes = image_bytes(image, last, (end - last).try_into().ok()?)?;
    if listing.instruction_addresses.contains(&last) {
        let ins =
            iced_x86::Decoder::with_ip(64, bytes, last, iced_x86::DecoderOptions::NONE).decode();
        (!ins.is_invalid() && ins.next_ip() == end).then_some(end)
    } else {
        (listing.bytes_match(last, bytes) == Some(true)).then_some(end)
    }
}

pub(super) fn analyze(image: &PeImage, listing: &Listing) -> Result<Option<Scan>, String> {
    let Some((_, bytes)) = directory(image, 3) else {
        return Ok(None);
    };
    let mut dir = Directory::read(image, bytes)?;
    let mut report = format!(
        "x64 unwind: {} runtime functions, {} distinct unwind records.\n",
        dir.rows().len(),
        dir.info().len()
    );
    let aliases = dir.coalesce_aliases();
    if aliases != 0 {
        writeln!(
            report,
            "x64 unwind: combined {aliases} equivalent range aliases for the MSVC linker."
        )
        .unwrap();
    }
    let rows = dir.rows();
    let info = dir.info();
    let mut handlers = BTreeMap::<u64, usize>::new();
    let mut chained = 0;
    let mut v2 = 0;
    for info in info.values() {
        v2 += usize::from(info.bytes[0] & 7 == 2);
        match info.tail {
            Tail::Handler { entry, .. } => *handlers.entry(entry).or_default() += 1,
            Tail::Chain(_) => chained += 1,
            Tail::None => {}
        }
    }
    writeln!(
        report,
        "x64 unwind: {chained} chained records, {v2} version-2 records."
    )
    .unwrap();
    let mut formats = BTreeMap::new();
    for (&code, count) in &handlers {
        let format = if let Some(format) = handler::classify(image, code) {
            formats.insert(code, format);
            format!("{format:?}")
        } else {
            "unknown".into()
        };
        writeln!(
            report,
            "x64 unwind: language handler 0x{code:X} in {count} records ({format})."
        )
        .unwrap();
    }
    if formats.len() != handlers.len() {
        audit_fh4(image, listing, rows, info, &mut report);
        audit_classic(image, listing, rows, info, &mut report);
        report.push_str("x64 unwind: unknown handler ABI; not emitted.\n");
        return Ok(Some(Scan { report, plan: None }));
    }

    let mut anchors = BTreeSet::new();
    let mut types = BTreeSet::new();
    let mut records = Vec::with_capacity(rows.len());
    let mut validation = Validation {
        records: Vec::with_capacity(rows.len()),
    };
    let mut tables = language::Tables::default();
    for &row in rows {
        let record = &info[&row.unwind];
        let edits = offsets(record, row).ok_or_else(|| {
            format!(
                "invalid unwind codes for 0x{:X} at 0x{:X}",
                row.begin, row.unwind
            )
        })?;
        anchors.extend([row.begin, row.end]);
        let handler = if let Tail::Handler { entry, payload } = record.tail {
            anchors.insert(entry);
            let format = formats[&entry];
            if let Err(error) = language::read(image, rows, row, payload, format)
                .and_then(|data| tables.insert(row, data))
            {
                writeln!(report, "x64 unwind: {error}; not emitted.").unwrap();
                return Ok(Some(Scan { report, plan: None }));
            }
            Some((entry, format))
        } else {
            None
        };
        validation.records.push((record.bytes[0], handler));
        for edit in &edits {
            match *edit {
                Offset::Prologue { end, .. } => {
                    anchors.insert(end);
                }
                Offset::EpilogueSize { start, end } => anchors.extend([start, end]),
                Offset::EpilogueDistance { start, .. } => {
                    anchors.insert(start);
                }
            }
        }
        records.push(emit::Record {
            row,
            info: record,
            edits,
        });
    }
    tables.anchors(&mut anchors, &mut types);
    let throw_rvas = throw_relocations(image, listing, rows)?;
    for &(_, va, code) in throw_rvas.values() {
        if code {
            anchors.insert(va);
        } else {
            types.insert(va);
        }
    }
    let text_end = address_at_text_end(image, listing)
        .filter(|a| anchors.contains(a) && !listing.records.contains_key(a));
    let mut missing = anchors
        .iter()
        .filter(|&&a| Some(a) != text_end)
        .chain(&types)
        .filter(|a| !listing.records.contains_key(a));
    if let Some(first) = missing.next() {
        let count = missing.count() + 1;
        writeln!(
            report,
            "x64 unwind: {count} missing MASM boundary anchors (first 0x{first:X}); not emitted."
        )
        .unwrap();
    } else {
        let assembly = emit::render(&records, &tables);
        writeln!(
            report,
            "x64 unwind: rebuilding the complete exception directory ({} handler rows, {} code anchors, {} data anchors, {} ThrowInfo RVAs).",
            validation.handler_rows(), anchors.len(), types.len(), throw_rvas.len()
        )
        .unwrap();
        return Ok(Some(Scan {
            report,
            plan: Some(Plan {
                anchors,
                types,
                text_end,
                throw_rvas,
                assembly,
                validation,
            }),
        }));
    }
    Ok(Some(Scan { report, plan: None }))
}
