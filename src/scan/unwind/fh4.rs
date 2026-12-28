// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{PeImage, RuntimeFunction, image_bytes, read_u32, section_at};
use std::{collections::BTreeMap, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Function,
    Unwind,
    Try,
    Catch,
    Separated,
    Ip,
}

/// Several functions can share the same original bytes, while interpreting
/// the relative IPs and continuations from different function starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Table {
    kind: Kind,
    va: u64,
    origin: u64,
}

impl Table {
    fn new(kind: Kind, va: u64, origin: u64) -> Self {
        Self { kind, va, origin }
    }

    pub(super) fn label(self) -> String {
        format!(
            "__recastasm_uf_{:?}_{:X}_{:X}",
            self.kind, self.va, self.origin
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reference {
    Table(Table),
    Code(u64),
    Type(u64),
    /// The replacement uses the full-width compressed unsigned encoding.
    Delta {
        from: u64,
        to: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Fix {
    pub bytes: Range<usize>,
    pub reference: Reference,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Record<'a> {
    pub original: &'a [u8],
    pub fixes: Vec<Fix>,
}

pub(super) struct Plan<'a> {
    pub root: Table,
    pub records: BTreeMap<Table, Record<'a>>,
}

struct Reader<'a> {
    image: &'a PeImage,
    bytes: &'a [u8],
    offset: usize,
    fixes: Vec<Fix>,
}

// The bounded reads below implement the on-image format documented by
// Microsoft's ehdata4_export.h, without its pointer overreads.
fn compressed(bytes: &[u8]) -> Option<(u32, usize)> {
    let first = *bytes.first()?;
    let prefix = first.trailing_ones().min(4) as usize;
    let width = prefix + 1;
    if width == 5 {
        return Some((read_u32(bytes, 1)?, width));
    }
    let mut word = [0; 4];
    word[..width].copy_from_slice(bytes.get(..width)?);
    Some((u32::from_le_bytes(word) >> width, width))
}

impl<'a> Reader<'a> {
    fn new(image: &'a PeImage, table: Table) -> Option<Self> {
        let section = section_at(image, table.va)?;
        if section.executable() || section.characteristics & 0x8000_0000 != 0 {
            return None;
        }
        let begin = image
            .image_base
            .checked_add(u64::from(section.virtual_address))?;
        let span = if section.virtual_size == 0 {
            section.raw_size
        } else {
            section.raw_size.min(section.virtual_size)
        };
        let end = begin.checked_add(u64::from(span))?;
        let len = usize::try_from(end.checked_sub(table.va)?).ok()?;
        Some(Self {
            image,
            bytes: image_bytes(image, table.va, len)?,
            offset: 0,
            fixes: Vec::new(),
        })
    }

    fn byte(&mut self) -> Option<u8> {
        let value = *self.bytes.get(self.offset)?;
        self.offset += 1;
        Some(value)
    }

    fn unsigned(&mut self) -> Option<u32> {
        let (value, width) = compressed(self.bytes.get(self.offset..)?)?;
        self.offset += width;
        Some(value)
    }

    fn count(&mut self, min_width: usize) -> Option<usize> {
        let count = self.unsigned()? as usize;
        // Bound work per table even if unrelated data resembles a header.
        (count <= 65536 && count <= (self.bytes.len() - self.offset) / min_width).then_some(count)
    }

    fn rva(&mut self) -> Option<Option<u64>> {
        let value = read_u32(self.bytes, self.offset)?;
        self.offset += 4;
        // These fields are signed in the CRT decoder.
        (value <= i32::MAX as u32).then_some(())?;
        Some((value != 0).then(|| self.image.image_base + u64::from(value)))
    }

    fn patch(&mut self, start: usize, reference: Reference) {
        self.fixes.push(Fix {
            bytes: start..self.offset,
            reference,
        });
    }

    fn code(&mut self) -> Option<u64> {
        let start = self.offset;
        let va = self.rva()??;
        executable(self.image, va)?;
        self.patch(start, Reference::Code(va));
        Some(va)
    }

    fn type_descriptor(&mut self) -> Option<()> {
        let start = self.offset;
        let va = self.rva()??;
        if va % 8 != 0 || section_at(self.image, va)?.executable() {
            return None;
        }
        let name = image_bytes(self.image, va, 18)?;
        (name[16] == b'.' && name[17].is_ascii_graphic()).then_some(())?;
        self.patch(start, Reference::Type(va));
        Some(())
    }

    fn delta(&mut self, from: u64, max: u64) -> Option<u64> {
        let start = self.offset;
        let to = from.checked_add(u64::from(self.unsigned()?))?;
        (to <= max).then_some(())?;
        if to != max {
            executable(self.image, to)?;
        }
        if to != from {
            self.patch(start, Reference::Delta { from, to });
        }
        Some(to)
    }

    fn link(&mut self, kind: Kind, origin: u64) -> Option<Option<Table>> {
        let start = self.offset;
        let table = self.rva()?.map(|va| Table::new(kind, va, origin));
        if let Some(table) = table {
            self.patch(start, Reference::Table(table));
        }
        Some(table)
    }

    fn finish(self) -> Record<'a> {
        Record {
            original: &self.bytes[..self.offset],
            fixes: self.fixes,
        }
    }
}

fn executable(image: &PeImage, va: u64) -> Option<()> {
    section_at(image, va)?.executable().then_some(())?;
    image_bytes(image, va, 1).map(|_| ())
}

struct Parser<'a, 'b> {
    image: &'a PeImage,
    rows: &'b [RuntimeFunction],
    records: BTreeMap<Table, Record<'a>>,
}

impl<'a> Parser<'a, '_> {
    fn row(&self, begin: u64) -> Option<RuntimeFunction> {
        let i = self
            .rows
            .binary_search_by_key(&begin, |row| row.begin)
            .ok()?;
        Some(self.rows[i])
    }

    fn parse(&mut self, key: Table) -> Result<(), Table> {
        if self.records.contains_key(&key) {
            return Ok(());
        }
        let record = self.decode(key).ok_or(key)?;
        for fix in &record.fixes {
            if let Reference::Table(table) = fix.reference {
                self.parse(table)?;
            }
        }
        self.records.insert(key, record);
        Ok(())
    }

    fn decode(&self, key: Table) -> Option<Record<'a>> {
        let mut input = Reader::new(self.image, key)?;
        match key.kind {
            Kind::Function => {
                let flags = input.byte()?;
                (flags & 0x80 == 0).then_some(())?;
                if flags & 4 != 0 {
                    input.unsigned()?;
                }
                if flags & 8 != 0 {
                    input.link(Kind::Unwind, 0)??;
                }
                if flags & 16 != 0 {
                    input.link(Kind::Try, key.origin)??;
                }
                if flags & 2 != 0 {
                    input.link(Kind::Separated, 0)??;
                } else {
                    input.link(Kind::Ip, key.origin)?;
                }
                if flags & 1 != 0 {
                    input.unsigned()?;
                }
            }
            Kind::Unwind => {
                let count = input.count(1)?;
                let entries_start = input.offset;
                let mut positions = Vec::with_capacity(count);
                for _ in 0..count {
                    let position = input.offset;
                    let header = input.unsigned()?;
                    let previous = position.checked_sub((header >> 2) as usize)?;
                    // The virtual state -1 is before the entry buffer. With
                    // a multibyte count it can point to the start of the count.
                    if previous >= entries_start {
                        positions.binary_search(&previous).ok()?;
                    }
                    positions.push(position);
                    let kind = header & 3;
                    if kind != 0 {
                        input.code()?;
                    }
                    if matches!(kind, 1 | 2) {
                        input.unsigned()?;
                    }
                }
            }
            Kind::Try => {
                for _ in 0..input.count(7)? {
                    let lo = input.unsigned()?;
                    let hi = input.unsigned()?;
                    let last = input.unsigned()?;
                    (lo <= hi && hi < last && last <= i32::MAX as u32).then_some(())?;
                    input.link(Kind::Catch, key.origin)??;
                }
            }
            Kind::Catch => {
                for _ in 0..input.count(5)? {
                    let flags = input.byte()?;
                    let count = (flags >> 4) & 3;
                    (flags & 0xc0 == 0 && count != 3).then_some(())?;
                    if flags & 1 != 0 {
                        input.unsigned()?;
                    }
                    if flags & 2 != 0 {
                        input.type_descriptor()?;
                    }
                    if flags & 4 != 0 {
                        input.unsigned()?;
                    }
                    input.code()?;
                    for _ in 0..count {
                        if flags & 8 != 0 {
                            input.code()?;
                        } else {
                            let row = self.row(key.origin)?;
                            input.delta(key.origin, row.end)?;
                        }
                    }
                }
            }
            Kind::Separated => {
                let count = input.count(8)?;
                (count != 0).then_some(())?;
                let mut fragments = Vec::with_capacity(count);
                for _ in 0..count {
                    let origin = input.code()?;
                    self.row(origin)?;
                    input.link(Kind::Ip, origin)??;
                    fragments.push(origin);
                }
                fragments.sort_unstable();
                fragments.windows(2).all(|w| w[0] != w[1]).then_some(())?;
            }
            Kind::Ip => {
                let row = self.row(key.origin)?;
                let mut previous = key.origin;
                for _ in 0..input.count(2)? {
                    previous = input.delta(previous, row.end)?;
                    (input.unsigned()? <= i32::MAX as u32 + 1).then_some(())?;
                }
            }
        }
        Some(input.finish())
    }
}

#[derive(Debug)]
pub(super) enum Invalid {
    Payload(u64),
    Table(Table),
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Payload(va) => write!(f, "invalid FuncInfo4 reference at 0x{va:X}"),
            Self::Table(key) => write!(
                f,
                "invalid {:?} table at 0x{:X} (origin 0x{:X})",
                key.kind, key.va, key.origin
            ),
        }
    }
}

/// Validate a candidate payload; this alone does not identify the handler ABI.
pub(super) fn parse<'a>(
    image: &'a PeImage,
    rows: &[RuntimeFunction],
    row: RuntimeFunction,
    payload: u64,
) -> Result<Plan<'a>, Invalid> {
    let va = image_bytes(image, payload, 4)
        .and_then(|bytes| read_u32(bytes, 0))
        .filter(|&rva| rva != 0 && rva <= i32::MAX as u32)
        .and_then(|rva| image.image_base.checked_add(u64::from(rva)))
        .filter(|&va| section_at(image, va).is_some_and(|s| !s.executable()))
        .ok_or(Invalid::Payload(payload))?;
    let root = Table::new(Kind::Function, va, row.begin);
    let mut parser = Parser {
        image,
        rows,
        records: BTreeMap::new(),
    };
    parser.parse(root).map_err(Invalid::Table)?;
    Ok(Plan {
        root,
        records: parser.records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::image::Section;

    fn fixture() -> (PeImage, [RuntimeFunction; 2]) {
        let mut bytes = vec![0; 0x300];
        let mut data = |address: usize, contents: &[u8]| {
            bytes[address..address + contents.len()].copy_from_slice(contents)
        };
        data(0x200, &[0x10, 0x02, 0, 0]); // handler data points at FuncInfo4
        data(0x210, &[0x10, 0x30, 0x02, 0, 0, 0x20, 0x02, 0, 0]); // try and IP map
        data(0x220, &[4, 4, 2, 8, 0]); // IPs +2, +4; encoded states 1, 0
        data(0x230, &[2, 0, 0, 2, 0x40, 0x02, 0, 0]); // one try, one catch array
        data(0x240, &[2, 0x10, 0x70, 0x01, 0, 0, 0x20]); // catch with +16 continuation
        let image = PeImage {
            bytes,
            image_base: 0x140000000,
            size_of_image: 0x300,
            sections: [
                (".text", 0x100, 0x6000_0020),
                (".rdata", 0x200, 0x4000_0040),
            ]
            .map(|(name, start, characteristics)| Section {
                name: name.into(),
                virtual_address: start,
                virtual_size: 0x100,
                raw_offset: start,
                raw_size: 0x100,
                characteristics,
            })
            .into(),
        };
        let rows = [0x100, 0x120].map(|begin| RuntimeFunction {
            begin: image.image_base + begin,
            end: image.image_base + begin + 0x20,
            unwind: image.image_base + 0x280,
        });
        (image, rows)
    }

    #[test]
    fn compressed_integer_widths_and_truncation() {
        assert_eq!(compressed(&[0xfe]), Some((127, 1)));
        assert_eq!(compressed(&[1, 2]), Some((128, 2)));
        assert_eq!(compressed(&[3, 0, 2]), Some((16384, 3)));
        assert_eq!(compressed(&[7, 0, 0, 2]), Some((2097152, 4)));
        assert_eq!(
            compressed(&[15, 0xff, 0xff, 0xff, 0xff]),
            Some((u32::MAX, 5))
        );
        assert_eq!(compressed(&[15, 0, 0, 0]), None);
        assert_eq!(compressed(&[1]), None);
    }

    #[test]
    fn shared_tables_keep_their_own_ip_and_continuation_origins() {
        let (image, rows) = fixture();
        for row in rows {
            let plan = parse(&image, &rows, row, image.image_base + 0x200).unwrap();
            assert_eq!(plan.root.origin, row.begin);
            let record = |kind| {
                plan.records
                    .iter()
                    .find_map(|(key, record)| (key.kind == kind).then_some(record))
                    .unwrap()
            };
            assert_eq!(
                record(Kind::Ip).fixes[1].reference,
                Reference::Delta {
                    from: row.begin + 2,
                    to: row.begin + 6
                }
            );
            assert_eq!(
                record(Kind::Catch).fixes[1].reference,
                Reference::Delta {
                    from: row.begin,
                    to: row.begin + 16
                }
            );
        }
    }

    #[test]
    fn rejects_out_of_function_ips_and_reserved_catch_fields() {
        let (mut image, rows) = fixture();
        let payload = image.image_base + 0x200;
        image.bytes[0x241] = 0x30;
        assert!(parse(&image, &rows, rows[0], payload).is_err());
        image.bytes[0x241] = 0x10;
        image.bytes[0x223] = 0x7e;
        assert!(parse(&image, &rows, rows[0], payload).is_err());
    }

    #[test]
    fn unwind_can_point_to_start_of_multibyte_count_but_not_into_an_entry() {
        let (mut image, rows) = fixture();
        let base = image.image_base;
        image.bytes[0x210..0x219].copy_from_slice(&[8, 0x50, 2, 0, 0, 0, 0, 0, 0]);
        // Two entries: call an RVA with next state -1, then go to entry zero.
        image.bytes[0x250..0x258].copy_from_slice(&[9, 0, 22, 0x70, 1, 0, 0, 40]);
        let plan = parse(&image, &rows, rows[0], base + 0x200).unwrap();
        let map = &plan.records[&Table::new(Kind::Unwind, base + 0x250, 0)];
        assert_eq!(map.fixes[0].reference, Reference::Code(base + 0x170));
        image.bytes[0x257] = 32; // jump into the RVA field of the first entry
        assert!(parse(&image, &rows, rows[0], base + 0x200).is_err());
    }
}
