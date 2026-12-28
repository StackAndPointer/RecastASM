// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{
    Architecture, Listing, PeImage, decode_pointer, patterns::image_bytes, read_u16, read_u32,
    read_u64, section_at,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct RuntimeRegion {
    pub start: u64,
    pub end: u64,
    pub chained_without_prologue: bool,
}

// Check the bounds of each RUNTIME_FUNCTION and its unwind record.
pub(super) fn runtime_regions(image: &PeImage) -> impl Iterator<Item = RuntimeRegion> + '_ {
    let data = directory(image, 3)
        .map(|(_, data)| data)
        .filter(|data| data.len() % 12 == 0)
        .unwrap_or_default();
    data.chunks_exact(12).filter_map(move |row| {
        let rva = |i| u64::from(read_u32(row, i).unwrap());
        let (start, end, unwind) = (rva(0), rva(4), rva(8));
        if start >= end
            || end > u64::from(image.size_of_image)
            || unwind == 0
            || unwind % 4 != 0
            || unwind >= u64::from(image.size_of_image)
        {
            return None;
        }
        let va = image.image_base + start;
        let info = image.image_base + unwind;
        if !section_at(image, va).is_some_and(|s| s.executable())
            || image_bytes(image, va, (end - start) as usize).is_none()
        {
            return None;
        }
        let header = image_bytes(image, info, 4)?;
        let flags = header[0] >> 3;
        let tail = match flags {
            0 => 0,
            1..=3 => 4,
            4 => 12,
            _ => return None,
        };
        let size = 4 + usize::from(header[2]).div_ceil(2) * 4 + tail;
        (matches!(header[0] & 7, 1 | 2) && image_bytes(image, info, size).is_some()).then_some(
            RuntimeRegion {
                start: va,
                end: image.image_base + end,
                chained_without_prologue: flags == 4 && header[1] == 0,
            },
        )
    })
}

pub(super) fn runtime_entries(image: &PeImage) -> BTreeSet<u64> {
    runtime_regions(image).map(|region| region.start).collect()
}

pub(super) fn pointer_relocations(image: &PeImage, arch: Architecture) -> BTreeSet<u64> {
    relocation_sites(image, arch, false).unwrap_or_default()
}

pub(super) fn relocation_sites(
    image: &PeImage,
    arch: Architecture,
    strict: bool,
) -> Option<BTreeSet<u64>> {
    let (kind, width) = match arch {
        Architecture::X86 => (3, 4),  // HIGHLOW
        Architecture::X64 => (10, 8), // DIR64
    };
    let mut sites = BTreeSet::new();
    let (_, mut data) = directory(image, 5)?;
    while data.len() >= 8 {
        let page = u64::from(read_u32(data, 0).unwrap());
        let size = read_u32(data, 4).unwrap() as usize;
        // Some linkers include the final zero-filled file alignment in the directory.
        if page == 0 && size == 0 {
            break;
        }
        if page % 4096 != 0 || size < 8 || size % 4 != 0 || size > data.len() {
            return None;
        }
        for word in data[8..size].chunks_exact(2) {
            let entry = read_u16(word, 0).unwrap();
            let rva = page + u64::from(entry & 0xfff);
            if entry >> 12 == 0 {
                continue;
            }
            if entry >> 12 != kind || rva + width > u64::from(image.size_of_image) {
                if strict {
                    return None;
                }
                continue;
            }
            sites.insert(image.image_base + rva);
        }
        data = &data[size..];
    }
    data.iter().all(|&byte| byte == 0).then_some(sites)
}

pub(super) fn code_pointers(
    image: &PeImage,
    sites: &BTreeSet<u64>,
    arch: Architecture,
) -> BTreeSet<u64> {
    sites
        .iter()
        .filter_map(|&site| {
            if section_at(image, site)?.executable() {
                return None;
            }
            let bytes = image_bytes(image, site, arch.pointer_size())?;
            let target = match arch {
                Architecture::X86 => u64::from(read_u32(bytes, 0)?),
                Architecture::X64 => read_u64(bytes, 0)?,
            };
            (section_at(image, target)?.executable() && image_bytes(image, target, 1).is_some())
                .then_some(target)
        })
        .collect()
}

// Directories used here contain RVAs, not file offsets. Never follow an
// embedded debug path: identity comes from the in-image RSDS record.
pub(super) fn directory(image: &PeImage, index: usize) -> Option<(u64, &[u8])> {
    let b = &image.bytes;
    let opt = read_u32(b, 0x3c)? as usize + 24;
    let size = read_u16(b, opt - 4)? as usize;
    let first = match read_u16(b, opt)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    let offset = first + index * 8;
    if offset + 8 > size || index >= read_u32(b, opt + first - 4)? as usize {
        return None;
    }
    let rva = read_u32(b, opt + offset)?;
    let len = read_u32(b, opt + offset + 4)? as usize;
    if rva == 0 || len == 0 {
        return None;
    }
    let va = image.image_base.checked_add(u64::from(rva))?;
    Some((va, image_bytes(image, va, len)?))
}

// A TLS directory survives relinking only when the linker can find its label
// and the pointers in the listing already name their relocatable targets.
pub(super) fn symbolic_tls_directory(
    image: &PeImage,
    listing: &Listing,
    arch: Architecture,
) -> Option<u64> {
    let (site, bytes) = directory(image, 9)?;
    let width = arch.pointer_size();
    if bytes.len() != 4 * width + 8 {
        return None;
    }
    let label = crate::fixups::tls_symbol(arch);
    if listing.text.lines().any(|line| {
        let mut words = line.split_ascii_whitespace();
        words.next().is_some_and(|word| {
            let name = if word.eq_ignore_ascii_case("PUBLIC") {
                words.next().unwrap_or("")
            } else {
                word.trim_end_matches(':')
            };
            name.eq_ignore_ascii_case(label)
        })
    }) {
        return None;
    }
    for (i, field) in bytes[..4 * width].chunks_exact(width).enumerate() {
        let address = site + (i * width) as u64;
        let target = decode_pointer(field, width);
        let record = listing.records.get(&address)?;
        let matches = if target == 0 {
            record.symbolic.is_none()
        } else {
            record.symbolic == Some(target)
        };
        if !record.writable_listing || !matches || listing.bytes_match(address, field) != Some(true)
        {
            return None;
        }
    }
    Some(site)
}

fn identity(image: &PeImage) -> Option<String> {
    let (_, debug) = directory(image, 6)?;
    for row in debug.chunks_exact(28) {
        if read_u32(row, 12)? != 2 || read_u32(row, 16)? < 24 {
            continue;
        }
        let va = image
            .image_base
            .checked_add(u64::from(read_u32(row, 20)?))?;
        let data = image_bytes(image, va, 24)?;
        if data.starts_with(b"RSDS") {
            return Some(data[4..24].iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    None
}

pub(super) fn pdb_symbols(image: &PeImage, text: &str) -> Result<super::PdbSymbols, String> {
    let mut lines = text.lines();
    let id = identity(image).ok_or("PDB mode requires a CodeView RSDS record in the EXE")?;
    if lines.next().and_then(|s| s.strip_prefix("RSDS\t")) != Some(id.as_str()) {
        return Err("PDB GUID or age does not match the EXE".into());
    }
    let mut entries = BTreeSet::new();
    let mut sources = BTreeMap::new();
    for line in lines {
        let (rva, source) = line.split_once('\t').unwrap_or((line, ""));
        let rva = u32::from_str_radix(rva, 16).map_err(|_| "invalid PDB function RVA")?;
        let va = image
            .image_base
            .checked_add(u64::from(rva))
            .ok_or("PDB VA overflow")?;
        if !section_at(image, va).is_some_and(|s| s.executable())
            || image_bytes(image, va, 1).is_none()
        {
            return Err(format!("invalid PDB function RVA 0x{rva:X}"));
        }
        entries.insert(va);
        if !source.is_empty() {
            if source.chars().any(char::is_control) {
                return Err(format!("invalid PDB source path for RVA 0x{rva:X}"));
            }
            if sources.insert(va, source.to_string()).is_some() {
                return Err(format!("duplicate PDB source for RVA 0x{rva:X}"));
            }
        }
    }
    if entries.is_empty() {
        return Err("no PDB function entries".into());
    }
    Ok(super::PdbSymbols { entries, sources })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Section;

    fn fixture() -> PeImage {
        let mut bytes = vec![0u8; 0x500];
        bytes[0x3c] = 0x80;
        bytes[0x94] = 0xf0;
        bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[0x98 + 108] = 16;
        let mut put = |at: usize, n: u32| bytes[at..at + 4].copy_from_slice(&n.to_le_bytes());
        for (id, rva, len) in [(3, 0x1020, 12), (5, 0x1040, 12), (6, 0x1080, 28)] {
            put(0x98 + 112 + id * 8, rva);
            put(0x98 + 116 + id * 8, len);
        }
        put(0x220, 0x1000);
        put(0x224, 0x1010);
        put(0x228, 0x1030);
        put(0x230, 1);
        put(0x240, 0x1000);
        put(0x244, 12);
        put(0x248, 0xa058);
        put(0x28c, 2);
        put(0x290, 24);
        put(0x294, 0x10a0);
        bytes[0x2a0..0x2a4].copy_from_slice(b"RSDS");
        PeImage {
            bytes,
            image_base: 0x140000000,
            size_of_image: 0x2000,
            sections: vec![Section {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x300,
                raw_size: 0x300,
                raw_offset: 0x200,
                characteristics: 0x60000020,
            }],
        }
    }

    #[test]
    fn validates_runtime_and_relocation_blocks() {
        let mut image = fixture();
        assert_eq!(runtime_entries(&image), BTreeSet::from([0x140001000]));
        assert_eq!(
            pointer_relocations(&image, Architecture::X64),
            BTreeSet::from([0x140001058])
        );
        image.bytes[0x230] = 0;
        image.bytes[0x244] = 16;
        assert!(runtime_entries(&image).is_empty());
        assert!(pointer_relocations(&image, Architecture::X64).is_empty());
    }

    #[test]
    fn chained_runtime_coverage_does_not_hint_verified_rva_table_heads() {
        let mut image = fixture();
        image.bytes[0x220..0x224].copy_from_slice(&0x1010u32.to_le_bytes());
        image.bytes[0x224..0x228].copy_from_slice(&0x1018u32.to_le_bytes());
        image.bytes[0x230] = (4 << 3) | 1;
        image.bytes[0x210..0x214].copy_from_slice(&0x1000u32.to_le_bytes());
        image.bytes[0x214..0x218].copy_from_slice(&0x1004u32.to_le_bytes());
        let table = image.image_base + 0x1010;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.asm");
        std::fs::write(
            &path,
            "_TEXT SEGMENT\n\
             140001000: ret\n140001004: ret\n\
             $L_140001010 140001010: DWORD IMAGEREL $L_140001000\n\
             140001014: DWORD IMAGEREL $L_140001004\n_TEXT ENDS\n",
        )
        .unwrap();
        let listing = super::super::parse_listing(&path).unwrap();
        let scan = |image: &PeImage| {
            super::super::EntryScan::from_evidence(
                super::super::entries::infer(
                    image,
                    &listing,
                    Architecture::X64,
                    &mut String::new(),
                ),
                listing.instruction_addresses.clone(),
            )
        };
        assert_eq!(runtime_entries(&image), BTreeSet::from([table]));
        let skipped = scan(&image);
        assert!(skipped.expected.is_empty());
        assert!(skipped.evidence[&table].iter().any(|record| {
            record.state == super::super::EvidenceState::Opposes
                && record.conclusion == "verified-rva-table-head"
        }));

        image.bytes[0x230] = 1; // A non-chained record remains a hint.
        assert_eq!(scan(&image).expected, BTreeSet::from([table]));
        image.bytes[0x230] = (4 << 3) | 1;
        image.bytes[0x231] = 1; // So does a real prologue.
        assert_eq!(scan(&image).expected, BTreeSet::from([table]));
        image.bytes[0x231] = 0;
        image.bytes[0x214] = 0; // Symbolic entry disagrees with the original.
        assert_eq!(scan(&image).expected, BTreeSet::from([table]));
    }

    #[test]
    fn tls_requires_the_directory_fields_to_remain_symbolic() {
        let mut image = fixture();
        let site = image.image_base + 0x10c0;
        let target = image.image_base + 0x1100;
        let slot = 0x98 + 112 + 9 * 8;
        image.bytes[slot..slot + 4].copy_from_slice(&0x10c0u32.to_le_bytes());
        image.bytes[slot + 4..slot + 8].copy_from_slice(&40u32.to_le_bytes());
        image.bytes[0x2c0..0x2c8].copy_from_slice(&target.to_le_bytes());

        let temp = tempfile::tempdir().unwrap();
        let asm = temp.path().join("debug.asm");
        let listing = |value: &str| {
            let mut text = format!("_RDATA SEGMENT\n{site:X}: QWORD {value}\n");
            for i in 1..4 {
                text.push_str(&format!("{:X}: QWORD 0\n", site + 8 * i));
            }
            text.push_str("_RDATA ENDS\n");
            std::fs::write(&asm, text).unwrap();
            super::super::parse_listing(&asm).unwrap()
        };
        assert_eq!(
            symbolic_tls_directory(
                &image,
                &listing(&format!("$L_{target:X}")),
                Architecture::X64,
            ),
            Some(site)
        );
        assert_eq!(
            symbolic_tls_directory(
                &image,
                &listing(&format!("0{target:X}h")),
                Architecture::X64,
            ),
            None
        );
    }

    #[test]
    fn relocation_padding_must_be_zero() {
        let mut image = fixture();
        image.bytes[0x98 + 112 + 5 * 8 + 4] = 32;
        assert_eq!(
            pointer_relocations(&image, Architecture::X64),
            BTreeSet::from([0x140001058])
        );
        image.bytes[0x25f] = 1;
        assert!(relocation_sites(&image, Architecture::X64, true).is_none());
    }

    #[test]
    fn pe32_accepts_highlow_only_and_reads_four_bytes() {
        let mut image = fixture();
        image.image_base = 0x400000;
        image.bytes[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
        image.bytes[0x98 + 92] = 16;
        image
            .bytes
            .copy_within(0x98 + 112 + 40..0x98 + 112 + 48, 0x98 + 96 + 40);
        image.bytes[0x248..0x24c].copy_from_slice(&[0x58, 0x30, 0x5c, 0xa0]);
        image.bytes[0x258..0x260].copy_from_slice(&0xffff_ffff_0040_2000u64.to_le_bytes());
        image.size_of_image = 0x3000;
        image.sections[0].characteristics = 0x40000040;
        image.sections.push(Section {
            name: ".text".into(),
            virtual_address: 0x2000,
            virtual_size: 1,
            raw_size: 1,
            raw_offset: 0x400,
            characteristics: 0x60000020,
        });
        let sites = pointer_relocations(&image, Architecture::X86);
        assert_eq!(sites, BTreeSet::from([0x401058]));
        assert_eq!(
            code_pointers(&image, &sites, Architecture::X86),
            BTreeSet::from([0x402000])
        );
    }
    #[test]
    fn rejects_pdb_age_and_out_of_range() {
        let mut image = fixture();
        let header = format!("RSDS\t{}\n", "0".repeat(40));
        let text = format!("{header}1000\n1002\tC:\\sources\\one.cpp\n");
        let symbols = pdb_symbols(&image, &text).unwrap();
        assert_eq!(symbols.entries, BTreeSet::from([0x140001000, 0x140001002]));
        assert_eq!(
            symbols.sources,
            BTreeMap::from([(0x140001002, "C:\\sources\\one.cpp".into())])
        );
        assert!(pdb_symbols(&image, &format!("{header}1400\n")).is_err());
        assert!(pdb_symbols(&image, &format!("{header}1002\tone\ttwo\n")).is_err());
        image.bytes[0x2b4] = 2;
        assert!(pdb_symbols(&image, &text).is_err());
    }
}
