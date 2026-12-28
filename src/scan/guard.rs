// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{collections::BTreeMap, path::Path};

use super::{
    Architecture, PeImage, parse_pe,
    patterns::image_bytes,
    pe::{directory, relocation_sites},
    read_u16, read_u32, read_u64, section_at,
};

const TABLE_VA: usize = 0x80;
const TABLE_COUNT: usize = 0x88;
const FLAGS: usize = 0x90;
const INSTRUMENTED_AND_TABLE: u32 = 0x500;
const LONG_JUMP_TABLE_PRESENT: u32 = 0x10000;
const POINTERS: [usize; 8] = [0x58, 0x70, 0x78, TABLE_VA, 0x118, 0x120, 0x128, 0x130];
const SLOTS: [usize; 5] = [0x70, 0x78, 0x118, 0x120, 0x128];

#[derive(Clone)]
pub(crate) struct Plan {
    pub config: u64,
    pub pointers: BTreeMap<u64, u64>,
    pub slots: BTreeMap<u64, u64>,
    pub table: u64,
    pub rows: Vec<u32>,
    pub base: u64,
    pub has_unwind: bool,
    scalar_config: Vec<u8>,
}

impl Plan {
    pub fn load(path: &Path) -> Result<Self, String> {
        Self::parse(&parse_pe(path)?)
    }

    fn parse(image: &PeImage) -> Result<Self, String> {
        let pe = read_u32(&image.bytes, 0x3c).ok_or("missing PE header")? as usize;
        if read_u16(&image.bytes, pe + 4) != Some(0x8664)
            || read_u16(&image.bytes, pe + 24) != Some(0x20b)
        {
            return Err("only x64 CFG load configurations are supported".into());
        }
        let characteristics = read_u16(&image.bytes, pe + 24 + 70).unwrap_or_default();
        if characteristics & 0x4000 == 0 {
            return Err("the PE lacks the Guard CF characteristic".into());
        }
        let (config, bytes) = directory(image, 10).ok_or("missing CFG load configuration")?;
        if !(0x94..=0x140).contains(&bytes.len())
            || read_u32(bytes, 0) != Some(bytes.len() as u32)
            || config % 8 != 0
            || !read_only(image, config)
        {
            return Err("unsupported CFG load configuration size or location".into());
        }
        let flags = read_u32(bytes, FLAGS).unwrap();
        if flags & !LONG_JUMP_TABLE_PRESENT != INSTRUMENTED_AND_TABLE {
            return Err(format!("unsupported CFG guard flags {flags:#X}"));
        }
        let relocs = relocation_sites(image, Architecture::X64, true)
            .ok_or("invalid CFG base relocation directory")?;
        let mut scalars = bytes.to_vec();
        let mut pointers = BTreeMap::new();
        let mut slots = BTreeMap::new();
        for offset in POINTERS {
            if let Some(target) = read_u64(bytes, offset).filter(|&value| value != 0) {
                let site = config + offset as u64;
                if !relocs.contains(&site)
                    || !section_at(image, target).is_some_and(|s| !s.executable())
                    || (offset != TABLE_VA && target % 8 != 0)
                {
                    return Err(format!("invalid CFG pointer at {site:#X}"));
                }
                if SLOTS.contains(&offset) {
                    let dest = image_bytes(image, target, 8)
                        .and_then(|b| read_u64(b, 0))
                        .filter(|&va| executable(image, va))
                        .ok_or_else(|| {
                            format!("invalid CFG dispatch/check target at {target:#X}")
                        })?;
                    if !read_only(image, target) || !relocs.contains(&target) {
                        return Err(format!("invalid CFG dispatch/check slot at {target:#X}"));
                    }
                    slots.insert(target, dest);
                }
                pointers.insert(site, target);
                scalars[offset..offset + 8].fill(0);
            }
        }
        let table = *pointers
            .get(&(config + TABLE_VA as u64))
            .ok_or("missing CFG function table pointer")?;
        let count = usize::try_from(read_u64(bytes, TABLE_COUNT).unwrap())
            .map_err(|_| "CFG function table count overflows")?;
        // Other pointer-bearing metadata (IAT, long-jump, EH continuation,
        // dynamic relocation, XFG-enabled targets, etc.) needs separate plans.
        if scalars[4..TABLE_COUNT]
            .iter()
            .chain(&scalars[FLAGS + 4..])
            .any(|&b| b != 0)
            || !pointers.contains_key(&(config + 0x70))
            || !pointers.contains_key(&(config + 0x78))
            || !read_only(image, table)
        {
            return Err("unsupported fields in CFG load configuration".into());
        }
        let table_len = count
            .checked_mul(4)
            .ok_or("CFG function table size overflows")?;
        let data = image_bytes(image, table, table_len).ok_or("invalid CFG function table size")?;
        if table < config + bytes.len() as u64 && config < table + table_len as u64 {
            return Err("CFG function table overlaps the load configuration".into());
        }
        let mut rows = Vec::with_capacity(count);
        for row in data.chunks_exact(4) {
            let rva = read_u32(row, 0).unwrap();
            if rva % 16 != 0
                || !executable(image, image.image_base + u64::from(rva))
                || rows.last().is_some_and(|&prev| prev >= rva)
            {
                return Err(format!(
                    "unaligned, out-of-order or invalid CFG target {rva:#X}"
                ));
            }
            rows.push(rva);
        }
        let entry = read_u32(&image.bytes, pe + 40).ok_or("missing PE entry point")?;
        if (entry != 0 && rows.binary_search(&entry).is_err()) || rows.is_empty() {
            return Err("missing CFG entry point or empty function table".into());
        }
        Ok(Self {
            config,
            pointers,
            slots,
            table,
            rows,
            base: image.image_base,
            has_unwind: directory(image, 3).is_some(),
            scalar_config: scalars,
        })
    }

    pub fn target(&self, address: u64) -> bool {
        address
            .checked_sub(self.base)
            .and_then(|rva| u32::try_from(rva).ok())
            .is_some_and(|rva| self.rows.binary_search(&rva).is_ok())
    }

    pub fn table_row(&self, address: u64) -> Option<u32> {
        let offset = address.checked_sub(self.table)?;
        (offset % 4 == 0)
            .then(|| usize::try_from(offset / 4).ok())
            .flatten()
            .and_then(|index| self.rows.get(index).copied())
    }

    pub fn validate_rebuilt(&self, path: &Path) -> Result<(), String> {
        let image = parse_pe(path)?;
        let rebuilt = Self::parse(&image).map_err(|err| format!("rebuilt CFG: {err}"))?;
        let pe = read_u32(&image.bytes, 0x3c).unwrap() as usize;
        if read_u16(&image.bytes, pe + 94).is_none_or(|flags| flags & 0x40 == 0) {
            return Err("rebuilt CFG image lacks the Dynamic Base characteristic".into());
        }
        if self.scalar_config != rebuilt.scalar_config
            || !self
                .pointers
                .keys()
                .map(|site| site - self.config)
                .eq(rebuilt.pointers.keys().map(|site| site - rebuilt.config))
        {
            return Err("rebuilt CFG has different load configuration fields".into());
        }
        Ok(())
    }
}

fn read_only(image: &PeImage, addr: u64) -> bool {
    section_at(image, addr).is_some_and(|s| s.characteristics & 0xe000_0000 == 0x4000_0000)
}

fn executable(image: &PeImage, addr: u64) -> bool {
    section_at(image, addr).is_some_and(|s| s.executable()) && image_bytes(image, addr, 1).is_some()
}
