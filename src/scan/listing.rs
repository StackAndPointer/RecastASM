// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use crate::masm::listing::{annotated, is_instruction, masm_number, verify_pointer_bytes};

use super::parse_hex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DataKind {
    Byte,
    Word,
    Dword,
    Qword,
    Other,
}

#[derive(Clone)]
pub(super) struct Record {
    pub(super) line: usize,
    pub(super) offset: usize,
    pub(super) writable_listing: bool,
    pub(super) symbolic: Option<u64>,
}

const BYTE_PAGE_SIZE: usize = u64::BITS as usize;

struct BytePage {
    bytes: [u8; BYTE_PAGE_SIZE],
    present: u64,
}

#[derive(Default)]
struct ListingBytes(BTreeMap<u64, BytePage>);

impl ListingBytes {
    fn insert(&mut self, start: u64, mut bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.is_empty() {
            return Ok(());
        }
        start
            .checked_add((bytes.len() - 1) as u64)
            .ok_or("listing address overflow")?;
        let mut page_index = start / BYTE_PAGE_SIZE as u64;
        let mut offset = (start % BYTE_PAGE_SIZE as u64) as usize;
        while !bytes.is_empty() {
            let size = bytes.len().min(BYTE_PAGE_SIZE - offset);
            let (chunk, tail) = bytes.split_at(size);
            let page = self.0.entry(page_index).or_insert(BytePage {
                bytes: [0; BYTE_PAGE_SIZE],
                present: 0,
            });
            let mask = (u64::MAX >> (BYTE_PAGE_SIZE - size)) << offset;
            if page.present & mask == 0 {
                page.bytes[offset..offset + size].copy_from_slice(chunk);
            } else {
                // Keep the first byte at each address, even for overlapping rows.
                for (i, &byte) in chunk.iter().enumerate() {
                    let index = offset + i;
                    if page.present & (1 << index) == 0 {
                        page.bytes[index] = byte;
                    }
                }
            }
            page.present |= mask;
            bytes = tail;
            page_index += 1;
            offset = 0;
        }
        Ok(())
    }

    fn get(&self, address: u64) -> Option<u8> {
        let page = self.0.get(&(address / BYTE_PAGE_SIZE as u64))?;
        let offset = (address % BYTE_PAGE_SIZE as u64) as usize;
        (page.present & (1 << offset) != 0).then(|| page.bytes[offset])
    }
}

pub(super) struct Listing {
    pub(super) text: String,
    pub(super) records: BTreeMap<u64, Record>,
    bytes: ListingBytes,
    pub(super) instruction_addresses: BTreeSet<u64>,
    pub(super) procedures: BTreeSet<u64>,
    pub(super) label_addresses: BTreeSet<u64>,
    pub(super) strings: BTreeMap<u64, u64>,
}

impl Listing {
    pub(super) fn can_fold(&self, record: &Record, site: u64, target: u64, width: usize) -> bool {
        if !record.writable_listing {
            return false;
        }
        let mut lines = self.text[record.offset..].split_inclusive('\n').peekable();
        let Some((address, _, body)) = lines.next().and_then(|s| annotated(s.trim_end())) else {
            return false;
        };
        address == site && verify_pointer_bytes(&mut lines, site, body, target, width).is_ok()
    }

    pub(super) fn overlaps_string(&self, start: u64, end: u64) -> bool {
        self.strings
            .range(..end)
            .next_back()
            .is_some_and(|(_, &limit)| limit > start)
    }

    pub(super) fn bytes_match(&self, site: u64, expected: &[u8]) -> Option<bool> {
        // A missing byte takes precedence over a mismatch earlier in the span.
        let mut matches = true;
        for (offset, &byte) in expected.iter().enumerate() {
            matches &= self.bytes.get(site.checked_add(offset as u64)?)? == byte;
        }
        Some(matches)
    }
}

pub(super) fn parse_listing(path: &Path) -> Result<Listing, String> {
    let text =
        fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let mut records = BTreeMap::new();
    let mut bytes = ListingBytes::default();
    let mut instruction_addresses = BTreeSet::new();
    let mut procedures = BTreeSet::new();
    let mut pending_proc = false;
    let mut label_addresses = BTreeSet::new();
    let mut strings = BTreeMap::new();
    let mut segment = String::new();
    let mut cursor = None;

    let mut next_offset = 0;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let offset = next_offset;
        next_offset += raw.len();
        let line_number = index + 1;
        let line = raw.trim_end_matches(['\r', '\n']);
        let mut words = line.split_ascii_whitespace();
        match (words.next(), words.next()) {
            (Some(name), Some(directive)) if directive.eq_ignore_ascii_case("SEGMENT") => {
                segment = name.to_owned();
                pending_proc = false;
                cursor = None;
            }
            (_, Some("PROC")) => pending_proc = true,
            (_, Some("ENDP")) => pending_proc = false,
            (_, Some(directive)) if directive.eq_ignore_ascii_case("ENDS") => {
                segment.clear();
                cursor = None;
            }
            _ => {}
        }
        let (address, prefix, body, annotated_line) =
            if let Some((address, prefix, body)) = annotated(line) {
                (address, prefix, body, true)
            } else {
                let Some(address) = cursor else {
                    continue;
                };
                let body = line.trim();
                if body.is_empty() {
                    continue;
                }
                (address, "", body, false)
            };
        let is_code = segment.eq_ignore_ascii_case("_TEXT");
        let (_kind, data, symbolic) = parse_data(body);
        if annotated_line && is_code && is_instruction(body) {
            instruction_addresses.insert(address);
            if pending_proc {
                procedures.insert(address);
            }
        }
        if annotated_line {
            pending_proc = false;
        }
        if let Some(data) = &data {
            let start = address;
            bytes.insert(start, data)?;
            cursor = start.checked_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            if !data.is_empty() && is_string_literal(body) {
                strings.insert(start, cursor.ok_or("listing string address overflow")?);
            }
        } else {
            cursor = None;
        }
        if annotated_line {
            if !prefix.trim().is_empty() {
                label_addresses.insert(address);
            }
            records.insert(
                address,
                Record {
                    line: line_number,
                    offset,
                    writable_listing: segment.eq_ignore_ascii_case("_DATA")
                        || segment.eq_ignore_ascii_case("_RDATA"),
                    symbolic,
                },
            );
        }
    }
    if records.is_empty() {
        return Err(
            "absolute-address scanning requires a GTIRB-PPrinter debug MASM listing".into(),
        );
    }
    Ok(Listing {
        text,
        records,
        bytes,
        instruction_addresses,
        procedures,
        label_addresses,
        strings,
    })
}

fn parse_data(body: &str) -> (DataKind, Option<Vec<u8>>, Option<u64>) {
    let mut parts = body.splitn(2, char::is_whitespace);
    let directive = parts.next().unwrap_or_default();
    let value = parts.next().unwrap_or_default().trim();
    let kind = if directive.eq_ignore_ascii_case("BYTE") || directive.eq_ignore_ascii_case("DB") {
        DataKind::Byte
    } else if directive.eq_ignore_ascii_case("WORD") || directive.eq_ignore_ascii_case("DW") {
        DataKind::Word
    } else if directive.eq_ignore_ascii_case("DWORD") || directive.eq_ignore_ascii_case("DD") {
        DataKind::Dword
    } else if directive.eq_ignore_ascii_case("QWORD") || directive.eq_ignore_ascii_case("DQ") {
        DataKind::Qword
    } else {
        DataKind::Other
    };
    if kind == DataKind::Other {
        return (kind, None, None);
    }
    if let Some(string) = value
        .strip_prefix('\'')
        .and_then(|text| text.strip_suffix('\''))
    {
        if kind != DataKind::Byte || !string.is_ascii() {
            return (kind, None, None);
        }
        // MASM represents an embedded apostrophe as two apostrophes.
        let mut raw = Vec::with_capacity(string.len());
        let mut chars = string.bytes();
        while let Some(b) = chars.next() {
            if b == b'\'' && chars.next() != Some(b'\'') {
                return (kind, None, None);
            }
            raw.push(b);
        }
        return (kind, Some(raw), None);
    }
    if kind == DataKind::Byte {
        let upper = value.to_ascii_uppercase();
        if let Some((count, repeated)) = upper.split_once(" DUP(") {
            let Some(count) = masm_number(count.trim()).filter(|&n| n <= 1_048_576) else {
                return (kind, None, None);
            };
            let Some(repeated) = repeated.strip_suffix(')') else {
                return (kind, None, None);
            };
            let Some(byte) = masm_number(repeated.trim()) else {
                return (kind, None, None);
            };
            let Ok(count) = usize::try_from(count) else {
                return (kind, None, None);
            };
            let Ok(byte) = u8::try_from(byte) else {
                return (kind, None, None);
            };
            return (kind, Some(vec![byte; count]), None);
        }
    }
    let (value, symbolic) = if let Some(target) = value
        .strip_prefix("$L_")
        .or_else(|| value.strip_prefix("FUN_"))
        .and_then(parse_hex)
    {
        (target, Some(target))
    } else {
        let Some(value) = masm_number(value) else {
            return (kind, None, None);
        };
        (value, None)
    };
    let size = match kind {
        DataKind::Byte => 1,
        DataKind::Word => 2,
        DataKind::Dword => 4,
        DataKind::Qword => 8,
        DataKind::Other => return (kind, None, None),
    };
    let mut bytes = Vec::with_capacity(size);
    if size < 8 && value >= (1u64 << (size * 8)) {
        return (kind, None, symbolic);
    }
    bytes.extend_from_slice(&value.to_le_bytes()[..size]);
    (kind, Some(bytes), symbolic)
}

fn is_string_literal(body: &str) -> bool {
    let mut parts = body.splitn(2, char::is_whitespace);
    let directive = parts.next().unwrap_or_default();
    let value = parts.next().unwrap_or_default().trim();
    (directive.eq_ignore_ascii_case("BYTE") || directive.eq_ignore_ascii_case("DB"))
        && value.starts_with('\'')
        && value.ends_with('\'')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_sparse_listing_bytes_in_first_seen_order() {
        let mut bytes = ListingBytes::default();
        bytes.insert(62, &[1, 0, 3, 4]).unwrap();
        bytes.insert(64, &[8, 9, 10]).unwrap();
        bytes.insert(128, &[0; BYTE_PAGE_SIZE]).unwrap();
        bytes.insert(u64::MAX, &[11]).unwrap();
        assert!(bytes.insert(u64::MAX, &[42, 43]).is_err());
        assert_eq!(
            (61..68)
                .map(|address| bytes.get(address))
                .collect::<Vec<_>>(),
            vec![None, Some(1), Some(0), Some(3), Some(4), Some(10), None]
        );
        assert_eq!(bytes.get(192), None);
        assert_eq!(bytes.get(191), Some(0));
        assert_eq!(bytes.get(u64::MAX), Some(11));
    }

    #[test]
    fn decodes_listing_data_and_symbol_targets() {
        let (kind, bytes, symbolic) = parse_data("DWORD $L_401000");
        assert_eq!(kind, DataKind::Dword);
        assert_eq!(bytes, Some(vec![0, 16, 64, 0]));
        assert_eq!(symbolic, Some(0x401000));

        let (kind, bytes, symbolic) = parse_data("DB 3 DUP(0FFH)");
        assert_eq!(kind, DataKind::Byte);
        assert_eq!(bytes, Some(vec![0xFF, 0xFF, 0xFF]));
        assert_eq!(symbolic, None);
    }

    #[test]
    fn recognizes_string_context_without_treating_it_as_a_pointer() {
        assert!(is_string_literal("DB 'x%d'"));
        assert!(!is_string_literal("BYTE 078H"));
        assert_eq!(parse_data("DB 'can''t'").1, Some(b"can't".to_vec()));
        assert_eq!(parse_data("DB 'a', 'b'").1, None);
        assert_eq!(parse_data("DWORD 'abcd'").1, None);
    }

    #[test]
    fn distinguishes_decimal_masm_counts_from_hex_addresses() {
        assert_eq!(parse_data("DB 12 DUP(0)").1, Some(vec![0; 12]));
        assert_eq!(parse_data("DB 12h DUP(10)").1, Some(vec![10; 18]));
        assert_eq!(parse_data("DB 999999999 DUP(0)").1, None);
        assert_eq!(parse_data("DWORD 100").1, Some(vec![100, 0, 0, 0]));
        assert_eq!(annotated("   401000: ret").unwrap().0, 0x401000);
    }
}
