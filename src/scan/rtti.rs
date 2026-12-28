// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{
    Listing, PeImage,
    patterns::{image_bytes, line},
    read_u32, read_u64, section_at,
};
use crate::masm::listing::rva_fingerprint;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const COL_SIZE: usize = 24;
const MAX_BASES: usize = 1024;
const MAX_HIERARCHIES: usize = 4096;

struct Rtti<'a> {
    image: &'a PeImage,
    listing: &'a Listing,
    relocations: &'a BTreeSet<u64>,
}

impl Rtti<'_> {
    fn readonly(&self, va: u64, len: usize) -> Option<&[u8]> {
        let section = section_at(self.image, va)?;
        (section.name.eq_ignore_ascii_case(".rdata")
            && section.characteristics & 0xE000_0000 == 0x4000_0000)
            .then_some(())?;
        image_bytes(self.image, va, len)
    }

    fn locator(&self, slot: u64) -> Option<(u64, u64, u64)> {
        // A CompleteObjectLocator is named by the relocated slot immediately
        // before a vftable, not by searching for coincidental small integers.
        if slot % 8 != 0 || !self.relocations.contains(&slot.checked_add(8)?) {
            return None;
        }
        let ptrs = self.readonly(slot, 16)?;
        let loc = read_u64(ptrs, 0)?;
        let method = read_u64(ptrs, 8)?;
        if loc % 4 != 0
            || !self.listing.instruction_addresses.contains(&method)
            || !section_at(self.image, method)?.executable()
        {
            return None;
        }
        let data = self.readonly(loc, COL_SIZE)?;
        let self_rva = read_u32(data, 20)?;
        if read_u32(data, 0)? != 1 || self.target(self_rva)? != loc {
            return None;
        }
        Some((
            loc,
            self.target(read_u32(data, 12)?)?,
            self.target(read_u32(data, 16)?)?,
        ))
    }

    fn target(&self, rva: u32) -> Option<u64> {
        (rva != 0 && rva <= i32::MAX as u32 && rva < self.image.size_of_image)
            .then(|| self.image.image_base.checked_add(u64::from(rva)))?
    }

    fn rva(&self, target: u64) -> u32 {
        (target - self.image.image_base) as u32
    }

    fn type_descriptor(&self, va: u64) -> Option<()> {
        let section = section_at(self.image, va)?;
        if va % 8 != 0 || section.executable() || !self.relocations.contains(&va) {
            return None;
        }
        let header = image_bytes(self.image, va, 16)?;
        let type_vft = read_u64(header, 0)?;
        self.readonly(type_vft, 8)?;
        if read_u64(header, 8)? != 0 {
            return None;
        }
        let name = va.checked_add(16)?;
        if !image_bytes(self.image, name, 4)?.starts_with(b".?A") {
            return None;
        }
        for i in 4..512 {
            let b = image_bytes(self.image, name.checked_add(i)?, 1)?[0];
            if b == 0 {
                return Some(());
            }
            if !b.is_ascii_graphic() {
                return None;
            }
        }
        None
    }

    fn graph(&self, loc: u64, ty: u64, hierarchy: u64) -> Option<BTreeMap<u64, u64>> {
        let mut fields = BTreeMap::from([(loc + 12, ty), (loc + 16, hierarchy), (loc + 20, loc)]);
        let mut pending = vec![(hierarchy, ty)];
        let mut seen = BTreeMap::new();
        let mut types = BTreeSet::new();
        while let Some((chd, root_ty)) = pending.pop() {
            if let Some(previous) = seen.insert(chd, root_ty) {
                if previous != root_ty {
                    return None;
                }
                continue;
            }
            if seen.len() > MAX_HIERARCHIES || chd % 4 != 0 {
                return None;
            }
            let data = self.readonly(chd, 16)?;
            let count = read_u32(data, 8)? as usize;
            if read_u32(data, 0)? != 0
                || read_u32(data, 4)? > 7
                || !(1..=MAX_BASES).contains(&count)
            {
                return None;
            }
            let array = self.target(read_u32(data, 12)?)?;
            if array % 4 != 0 {
                return None;
            }
            fields.insert(chd + 12, array);
            let data = self.readonly(array, count * 4)?;
            for i in 0..count {
                let bcd = self.target(read_u32(data, i * 4)?)?;
                if bcd % 4 != 0 {
                    return None;
                }
                let base = self.readonly(bcd, 24)?;
                let ty = self.target(read_u32(base, 0)?)?;
                let descendants = read_u32(base, 4)? as usize;
                let pdisp = read_u32(base, 12)? as i32;
                let flags = read_u32(base, 20)?;
                if flags > 0x7f
                    || descendants >= count - i
                    || (i == 0 && (ty != root_ty || descendants != count - 1))
                    || pdisp < -1
                {
                    return None;
                }
                if types.insert(ty) {
                    self.type_descriptor(ty)?;
                }
                fields.insert(array + (i * 4) as u64, bcd);
                fields.insert(bcd, ty);
                if flags & 0x40 != 0 {
                    let subordinate = self.target(read_u32(self.readonly(bcd, 28)?, 24)?)?;
                    fields.insert(bcd + 24, subordinate);
                    pending.push((subordinate, ty));
                }
            }
        }
        Some(fields)
    }

    fn edits(&self, graph: BTreeMap<u64, u64>) -> Option<Vec<(u64, u64, u64)>> {
        let mut edits = Vec::new();
        for (site, target) in graph {
            let src = self.listing.records.get(&site)?;
            let dst = self.listing.records.get(&target)?;
            if !src.writable_listing || !dst.writable_listing {
                return None;
            }
            let body = line(self.listing, site)?;
            let mut parts = body.split_ascii_whitespace();
            if matches!((parts.next(), parts.next(), parts.next(), parts.next()),
                (Some("DWORD"), Some("IMAGEREL"), Some(label), None)
                if label.strip_prefix("$L_").and_then(super::parse_hex) == Some(target))
            {
                continue;
            }
            if !self
                .listing
                .can_fold(src, site, u64::from(self.rva(target)), 4)
            {
                return None;
            }
            edits.push((site, target, rva_fingerprint(line(self.listing, target)?)));
        }
        Some(edits)
    }
}

pub(super) fn emit(
    image: &PeImage,
    listing: &Listing,
    relocations: &BTreeSet<u64>,
    manifest: &mut String,
    report: &mut String,
) -> (usize, usize) {
    let rtti = Rtti {
        image,
        listing,
        relocations,
    };
    let mut roots = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut sites = BTreeSet::new();
    let mut reviewed = 0;
    for &slot in relocations {
        let Some((loc, ty, hierarchy)) = rtti.locator(slot) else {
            continue;
        };
        if !roots.insert(loc) {
            continue;
        }
        let Some(edits) = rtti
            .graph(loc, ty, hierarchy)
            .and_then(|graph| rtti.edits(graph))
        else {
            writeln!(
                report,
                "review-rtti64 0x{loc:X}: unsupported hierarchy or listing"
            )
            .unwrap();
            reviewed += 1;
            continue;
        };
        for (site, target, hash) in edits {
            if targets.insert(target) {
                writeln!(manifest, "rtti-data64 {target:X} {hash:X}").unwrap();
            }
            if sites.insert(site) {
                writeln!(
                    manifest,
                    "rtti-rva64 {site:X} {target:X} {:X}",
                    rtti.rva(target)
                )
                .unwrap();
            }
        }
    }
    if !roots.is_empty() {
        writeln!(
            report,
            "x64 RTTI: {} verified locators, {reviewed} for review, {} RVA fields.",
            roots.len() - reviewed,
            sites.len()
        )
        .unwrap();
    }
    (sites.len(), reviewed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Section, parse_listing};

    #[test]
    fn emits_only_relocation_backed_rtti_graphs() {
        const BASE: u64 = 0x140000000;
        let section = |name: &str, rva, offset, characteristics| Section {
            name: name.into(),
            virtual_address: rva,
            virtual_size: 0x100,
            raw_offset: offset,
            raw_size: 0x100,
            characteristics,
        };
        let mut image = PeImage {
            bytes: vec![0; 0x300],
            image_base: BASE,
            size_of_image: 0x4000,
            sections: vec![
                section(".text", 0x1000, 0, 0x6000_0000),
                section(".rdata", 0x2000, 0x100, 0x4000_0000),
                section(".data", 0x3000, 0x200, 0xC000_0000),
            ],
        };
        for (offset, rva) in [(0x100, 0x2010), (0x108, 0x1000), (0x200, 0x2080)] {
            image.bytes[offset..offset + 8].copy_from_slice(&(BASE + rva).to_le_bytes());
        }
        for (offset, value) in [
            (0x110, 1u32),     // Complete object locator signature
            (0x11C, 0x3000),   // Type descriptor
            (0x120, 0x2040),   // Hierarchy descriptor
            (0x124, 0x2010),   // Self RVA
            (0x148, 1),        // Base count
            (0x14C, 0x2050),   // Base array
            (0x150, 0x2060),   // Base descriptor
            (0x160, 0x3000),   // Base type
            (0x16C, u32::MAX), // No virtual base displacement
            (0x174, 0x40),     // Has hierarchy
            (0x178, 0x2040),   // Shared hierarchy
        ] {
            image.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        image.bytes[0x210..0x21A].copy_from_slice(b".?AVFoo@@\0");
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "\
_TEXT SEGMENT
140001000: ret
_TEXT ENDS
_RDATA SEGMENT
140002010: DWORD 1
14000201C: DWORD 03000H
140002020: DWORD 02040H
140002024: DWORD 02010H
140002040: DWORD 0
14000204C: DWORD 02050H
140002050: DWORD IMAGEREL $L_140002060
140002060: DWORD 03000H
140002078: DWORD 02040H
_RDATA ENDS
_DATA SEGMENT
140003000: QWORD $L_140002080
_DATA ENDS
",
        )
        .unwrap();
        let listing = parse_listing(file.path()).unwrap();
        let relocations = BTreeSet::from([BASE + 0x2000, BASE + 0x2008, BASE + 0x3000]);
        let scan = |image: &PeImage, relocations: &BTreeSet<u64>| {
            let mut manifest = String::new();
            let counts = emit(
                image,
                &listing,
                relocations,
                &mut manifest,
                &mut String::new(),
            );
            (counts, manifest)
        };
        let (counts, manifest) = scan(&image, &relocations);
        assert_eq!(counts, (6, 0));
        assert!(manifest.contains("rtti-rva64 140002024 140002010 2010\n"));
        assert!(!manifest.contains("rtti-rva64 140002050"));
        let mut no_vftable = relocations.clone();
        no_vftable.remove(&(BASE + 0x2008));
        assert_eq!(scan(&image, &no_vftable), ((0, 0), String::new()));
        image.bytes[0x148] = 0;
        assert_eq!(scan(&image, &relocations), ((0, 1), String::new()));
    }
}
