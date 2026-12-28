// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{PeImage, RuntimeFunction, image_bytes, read_u32, section_at};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Target {
    Code(u64),
    Boundary(u64),
    Table(u64),
    Type(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Fix {
    pub offset: usize,
    pub target: Target,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Record<'a> {
    pub original: &'a [u8],
    pub fixes: Vec<Fix>,
}

impl Record<'_> {
    fn retarget(&mut self, offset: usize, target: Target) {
        self.fixes.push(Fix { offset, target });
    }
}

pub(super) struct Fh3<'a> {
    pub root: Record<'a>,
    pub tables: BTreeMap<u64, Record<'a>>,
}

struct Reader<'a>(&'a PeImage);

impl<'a> Reader<'a> {
    fn read(&self, va: u64, len: usize) -> Option<Record<'a>> {
        let section = section_at(self.0, va)?;
        (!section.executable() && section.characteristics & 0x8000_0000 == 0).then_some(())?;
        Some(Record {
            original: image_bytes(self.0, va, len)?,
            fixes: Vec::new(),
        })
    }

    fn rva(&self, record: &Record<'_>, offset: usize) -> Option<Option<u64>> {
        let rva = read_u32(record.original, offset)?;
        if rva == 0 {
            return Some(None);
        }
        (rva < self.0.size_of_image).then_some(())?;
        Some(Some(self.0.image_base.checked_add(u64::from(rva))?))
    }

    fn code(&self, record: &mut Record<'_>, offset: usize, optional: bool) -> Option<()> {
        if let Some(va) = self.rva(record, offset)? {
            section_at(self.0, va)?.executable().then_some(())?;
            image_bytes(self.0, va, 1)?;
            record.retarget(offset, Target::Code(va));
        } else if !optional {
            return None;
        }
        Some(())
    }

    fn count(&self, record: &Record<'_>, offset: usize) -> Option<usize> {
        let value = read_u32(record.original, offset)? as usize;
        (value <= 65536).then_some(value)
    }

    fn table(
        &self,
        record: &mut Record<'_>,
        offset: usize,
        count: usize,
        width: usize,
    ) -> Option<Option<(u64, Record<'a>)>> {
        let Some(va) = self.rva(record, offset)? else {
            return (count == 0).then_some(None);
        };
        if va % 4 != 0 || count == 0 {
            return None;
        }
        let table = self.read(va, count.checked_mul(width)?)?;
        record.retarget(offset, Target::Table(va));
        Some(Some((va, table)))
    }

    fn type_descriptor(&self, table: &mut Record<'_>, offset: usize, optional: bool) -> Option<()> {
        if let Some(va) = self.rva(table, offset)? {
            (va % 8 == 0 && !section_at(self.0, va)?.executable()).then_some(())?;
            let name = image_bytes(self.0, va, 18)?;
            (name[16] == b'.' && name[17].is_ascii_graphic()).then_some(())?;
            table.retarget(offset, Target::Type(va));
        } else if !optional {
            return None;
        }
        Some(())
    }

    fn handlers(&self, mut table: Record<'a>) -> Option<Record<'a>> {
        for start in (0..table.original.len()).step_by(20) {
            self.type_descriptor(&mut table, start + 4, true)?;
            self.code(&mut table, start + 12, false)?;
        }
        Some(table)
    }
}

fn insert<'a>(tables: &mut BTreeMap<u64, Record<'a>>, va: u64, table: Record<'a>) -> Option<()> {
    use std::collections::btree_map::Entry;
    match tables.entry(va) {
        Entry::Vacant(entry) => {
            entry.insert(table);
            Some(())
        }
        Entry::Occupied(entry) => (*entry.get() == table).then_some(()),
    }
}

/// MSVC's v3 FuncInfo and its four-byte image-relative fields on AMD64.
pub(super) fn fh3(image: &PeImage, payload: u64) -> Option<Fh3<'_>> {
    let reader = Reader(image);
    let mut root = reader.read(payload, 4)?;
    let mut tables = BTreeMap::new();
    let (address, mut info) = reader.table(&mut root, 0, 1, 40)??;
    let magic = read_u32(info.original, 0)? & 0x1fff_ffff;
    (magic == 0x1993_0522).then_some(())?;

    let states = reader.count(&info, 4)?;
    if let Some((va, mut map)) = reader.table(&mut info, 8, states, 8)? {
        for i in 0..states {
            let state = read_u32(map.original, 8 * i)? as i32;
            (-1..i as i32).contains(&state).then_some(())?;
            reader.code(&mut map, 8 * i + 4, true)?;
        }
        insert(&mut tables, va, map)?;
    }

    let tries = reader.count(&info, 12)?;
    if let Some((va, mut map)) = reader.table(&mut info, 16, tries, 20)? {
        for i in 0..tries {
            let start = 20 * i;
            let lo = read_u32(map.original, start)? as i32;
            let hi = read_u32(map.original, start + 4)? as i32;
            let last = read_u32(map.original, start + 8)? as i32;
            (-1 <= lo && lo <= hi && hi < last && last < states as i32).then_some(())?;
            let count = reader.count(&map, start + 12)?;
            let (va, handlers) = reader.table(&mut map, start + 16, count, 20)??;
            insert(&mut tables, va, reader.handlers(handlers)?)?;
        }
        insert(&mut tables, va, map)?;
    }

    let ip_count = reader.count(&info, 20)?;
    if let Some((va, mut map)) = reader.table(&mut info, 24, ip_count, 8)? {
        let mut previous = 0;
        for start in (0..map.original.len()).step_by(8) {
            let ip = reader.rva(&map, start)??;
            (ip >= previous).then_some(())?;
            let state = read_u32(map.original, start + 4)? as i32;
            (-1..states as i32).contains(&state).then_some(())?;
            reader.code(&mut map, start, false)?;
            previous = ip;
        }
        insert(&mut tables, va, map)?;
    }

    if let Some((va, mut list)) = reader
        .table(&mut info, 32, 1, 8)
        .or_else(|| (read_u32(info.original, 32)? == 0).then_some(None))?
    {
        let count = reader.count(&list, 0)?;
        if let Some((va, handlers)) = reader.table(&mut list, 4, count, 20)? {
            insert(&mut tables, va, reader.handlers(handlers)?)?;
        }
        insert(&mut tables, va, list)?;
    }
    insert(&mut tables, address, info)?;
    Some(Fh3 { root, tables })
}

pub(super) fn throw_info(image: &PeImage, root: u64) -> Option<BTreeMap<u64, Target>> {
    let reader = Reader(image);
    let mut info = reader.read(root, 16)?;
    (root % 4 == 0 && read_u32(info.original, 0)? & !0x1f == 0).then_some(())?;
    reader.code(&mut info, 4, true)?;
    reader.code(&mut info, 8, true)?;
    let array = reader.rva(&info, 12)??;
    let count = reader.count(&reader.read(array, 4)?, 0)?;
    (array % 4 == 0 && (1..=4096).contains(&count)).then_some(())?;
    info.retarget(12, Target::Table(array));
    let mut list = reader.read(array, 4 + 4 * count)?;
    let mut tables = BTreeMap::new();
    for i in 0..count {
        let (address, mut item) = reader.table(&mut list, 4 + 4 * i, 1, 28)??;
        (read_u32(item.original, 0)? & !0x1f == 0).then_some(())?;
        reader.type_descriptor(&mut item, 4, false)?;
        reader.code(&mut item, 24, true)?;
        insert(&mut tables, address, item)?;
    }
    insert(&mut tables, root, info)?;
    insert(&mut tables, array, list)?;
    let mut sites = BTreeMap::new();
    for (table, record) in tables {
        for fix in record.fixes {
            let site = table.checked_add(fix.offset as u64)?;
            if sites
                .insert(site, fix.target)
                .is_some_and(|old| old != fix.target)
            {
                return None;
            }
        }
    }
    Some(sites)
}

/// The inline SCOPE_TABLE_AMD64 array consumed by __C_specific_handler.
pub(super) fn scopes(image: &PeImage, row: RuntimeFunction, payload: u64) -> Option<Record<'_>> {
    let reader = Reader(image);
    let header = reader.read(payload, 4)?;
    let count = reader.count(&header, 0)?;
    let mut table = reader.read(payload, 4 + count * 16)?;
    for start in (4..table.original.len()).step_by(16) {
        let begin = reader.rva(&table, start)??;
        let end = reader.rva(&table, start + 4)??;
        (row.begin <= begin && begin < end && end <= row.end).then_some(())?;
        reader.code(&mut table, start, false)?;
        table.retarget(start + 4, Target::Boundary(end));
        let has_jump = read_u32(table.original, start + 12)? != 0;
        // Value 1 denotes EXCEPTION_EXECUTE_HANDLER only for a filter.
        if !has_jump || read_u32(table.original, start + 8)? != 1 {
            reader.code(&mut table, start + 8, false)?;
        }
        if has_jump {
            let jump = reader.rva(&table, start + 12)??;
            (row.begin <= jump && jump < row.end).then_some(())?;
            reader.code(&mut table, start + 12, false)?;
        }
    }
    Some(table)
}

/// GS handlers consume only stack-relative displacement and alignment data.
/// The two optional DWORDs are present iff the frame is dynamically aligned.
pub(super) fn gs(image: &PeImage, payload: u64, wrapper: bool) -> Option<&[u8]> {
    let reader = Reader(image);
    let header = reader.read(payload, 4)?.original;
    let cookie = read_u32(header, 0)?;
    ((cookie & 3 != 0) == wrapper).then_some(())?;
    if cookie & 4 == 0 {
        return Some(header);
    }
    let record = reader.read(payload, 12)?.original;
    let frame = read_u32(record, 4)?;
    let align = read_u32(record, 8)?;
    (frame % 8 == 0 && align >= 8 && align.is_power_of_two()).then_some(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::image::Section;

    fn image() -> (PeImage, RuntimeFunction) {
        let image = PeImage {
            bytes: vec![0; 0x300],
            image_base: 0x140000000,
            size_of_image: 0x300,
            sections: vec![
                Section {
                    name: ".text".into(),
                    virtual_address: 0x100,
                    virtual_size: 0x100,
                    raw_offset: 0x100,
                    raw_size: 0x100,
                    characteristics: 0x6000_0020,
                },
                Section {
                    name: ".rdata".into(),
                    virtual_address: 0x200,
                    virtual_size: 0x100,
                    raw_offset: 0x200,
                    raw_size: 0x100,
                    characteristics: 0x4000_0040,
                },
            ],
        };
        let row = RuntimeFunction {
            begin: image.image_base + 0x100,
            end: image.image_base + 0x180,
            unwind: image.image_base + 0x200,
        };
        (image, row)
    }

    fn put(image: &mut PeImage, offset: usize, words: &[u32]) {
        for (index, word) in words.iter().enumerate() {
            let start = offset + 4 * index;
            image.bytes[start..start + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    #[test]
    fn scope_sentinels_stay_literal_and_aligned_gs_consumes_its_own_tail() {
        let (mut image, row) = image();
        let payload = row.unwind;
        put(
            &mut image,
            0x200,
            &[2, 0x110, 0x120, 1, 0x130, 0x100, 0x170, 0x190, 0],
        );
        put(&mut image, 0x224, &[0x107, 0x40, 0x20, 0x12]);
        let table = scopes(&image, row, payload).unwrap();
        assert_eq!(table.original.len(), 36);
        assert_eq!(
            table.fixes.iter().map(|f| f.offset).collect::<Vec<_>>(),
            [4, 8, 16, 20, 24, 28]
        );
        assert_eq!(gs(&image, payload + 36, true).unwrap().len(), 12);
        assert!(gs(&image, payload + 36, false).is_none());
        put(&mut image, 0x218, &[0x181]);
        assert!(scopes(&image, row, payload).is_none());
    }

    #[test]
    fn fh3_relocates_actions_and_state_ips_and_rejects_a_forward_transition() {
        let (mut image, row) = image();
        let payload = row.unwind;
        let base = image.image_base;
        put(&mut image, 0x200, &[0x210]);
        put(
            &mut image,
            0x210,
            &[0x1993_0522, 1, 0x240, 0, 0, 1, 0x248, 0x30, 0, 1],
        );
        put(&mut image, 0x240, &[u32::MAX, 0x190, 0x120, 0]);
        let plan = fh3(&image, payload).unwrap();
        assert_eq!(plan.root.fixes[0].target, Target::Table(base + 0x210));
        assert_eq!(
            plan.tables[&(base + 0x240)].fixes[0].target,
            Target::Code(base + 0x190)
        );
        assert_eq!(
            plan.tables[&(base + 0x248)].fixes[0].target,
            Target::Code(base + 0x120)
        );
        put(&mut image, 0x240, &[0]);
        assert!(fh3(&image, payload).is_none());
    }
}
