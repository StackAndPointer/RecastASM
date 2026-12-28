// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{fs, path::Path};

use recastasm::shared::{Architecture, PeInfo, PeSectionInfo, Subsystem};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

pub(super) struct PeImage {
    pub bytes: Vec<u8>,
    pub image_base: u64,
    pub size_of_image: u32,
    pub sections: Vec<Section>,
}

pub struct PeMetadata {
    pub arch: Architecture,
    pub subsystem: Subsystem,
    pub base: u64,
    pub fixed: bool,
    pub resources: bool,
    pub control_flow_guard: bool,
}

pub(super) fn parse_pe(path: &Path) -> Result<PeImage, String> {
    let bytes = fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    parse_pe_bytes(bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_pe_bytes(bytes: Vec<u8>) -> Result<PeImage, String> {
    if bytes.len() < 64 || read_u16(&bytes, 0) != Some(0x5A4D) {
        return Err("invalid DOS header".into());
    }
    let pe = usize::try_from(read_u32(&bytes, 0x3C).ok_or("invalid PE offset")?)
        .map_err(|_| "invalid PE offset")?;
    if pe.checked_add(24).is_none_or(|end| end > bytes.len())
        || read_u32(&bytes, pe) != Some(0x0000_4550)
    {
        return Err("invalid PE signature".into());
    }
    let sections = usize::from(read_u16(&bytes, pe + 6).ok_or("missing PE sections")?);
    let optional_size = usize::from(read_u16(&bytes, pe + 20).ok_or("missing optional header")?);
    let optional = pe + 24;
    if optional_size < 68
        || optional
            .checked_add(optional_size)
            .is_none_or(|end| end > bytes.len())
    {
        return Err("invalid PE optional header".into());
    }
    let magic = read_u16(&bytes, optional).ok_or("missing PE optional-header magic")?;
    let (image_base, size_of_image) = match magic {
        0x10B => (
            u64::from(read_u32(&bytes, optional + 28).ok_or("missing PE image base")?),
            read_u32(&bytes, optional + 56).ok_or("missing PE image size")?,
        ),
        0x20B => (
            read_u64(&bytes, optional + 24).ok_or("missing PE image base")?,
            read_u32(&bytes, optional + 56).ok_or("missing PE image size")?,
        ),
        _ => return Err(format!("unsupported PE optional-header magic: 0x{magic:X}")),
    };
    let section_table = optional + optional_size;
    image_base
        .checked_add(u64::from(size_of_image))
        .ok_or("PE image range overflows")?;
    let table_size = sections
        .checked_mul(40)
        .ok_or("PE section table overflows")?;
    if section_table
        .checked_add(table_size)
        .is_none_or(|end| end > bytes.len())
    {
        return Err("invalid PE section table".into());
    }
    let mut parsed = Vec::with_capacity(sections);
    for index in 0..sections {
        let offset = section_table + index * 40;
        let name = String::from_utf8_lossy(&bytes[offset..offset + 8])
            .trim_end_matches('\0')
            .to_owned();
        parsed.push(Section {
            name,
            virtual_size: read_u32(&bytes, offset + 8).ok_or("missing section size")?,
            virtual_address: read_u32(&bytes, offset + 12).ok_or("missing section RVA")?,
            raw_size: read_u32(&bytes, offset + 16).ok_or("missing section raw size")?,
            raw_offset: read_u32(&bytes, offset + 20).ok_or("missing section raw offset")?,
            characteristics: read_u32(&bytes, offset + 36).ok_or("missing section flags")?,
        });
    }
    Ok(PeImage {
        bytes,
        image_base,
        size_of_image,
        sections: parsed,
    })
}

pub fn pe_metadata(path: &Path) -> Result<PeMetadata, String> {
    let image = parse_pe(path)?;
    let pe = read_u32(&image.bytes, 60).ok_or("Missing PE header")? as usize;
    let (arch, dirs) = match (
        read_u16(&image.bytes, pe + 4),
        read_u16(&image.bytes, pe + 24),
    ) {
        (Some(0x14c), Some(0x10b)) => (Architecture::X86, 96),
        (Some(0x8664), Some(0x20b)) => (Architecture::X64, 112),
        _ => return Err("Only PE32/x86 and PE32+/AMD64 are supported".into()),
    };
    let subsystem = match read_u16(&image.bytes, pe + 92) {
        Some(2) => Subsystem::Windows,
        Some(3) => Subsystem::Console,
        _ => return Err("Only Windows GUI and console applications are supported".into()),
    };
    let dirs_start = pe + 24 + dirs;
    let optional_size = usize::from(read_u16(&image.bytes, pe + 20).unwrap_or(0));
    let resources = optional_size >= dirs + 24
        && read_u32(&image.bytes, dirs_start - 4).is_some_and(|n| n > 2)
        && read_u32(&image.bytes, dirs_start + 20).is_some_and(|n| n != 0);
    const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;
    let control_flow_guard = optional_size >= 72
        && read_u16(&image.bytes, pe + 24 + 70)
            .is_some_and(|flags| flags & IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0);
    Ok(PeMetadata {
        arch,
        subsystem,
        base: image.image_base,
        fixed: read_u16(&image.bytes, pe + 22).is_some_and(|v| v & 1 != 0),
        resources,
        control_flow_guard,
    })
}

pub fn pe_info(path: &Path) -> Result<PeInfo, String> {
    let image = parse_pe(path)?;
    let pe = read_u32(&image.bytes, 0x3C).ok_or("Missing PE header")? as usize;
    let machine = read_u16(&image.bytes, pe + 4).ok_or("Missing PE machine")?;
    let architecture = match machine {
        0x014C => Architecture::X86,
        0x8664 => Architecture::X64,
        _ => return Err(format!("Unsupported PE machine: 0x{machine:04X}")),
    };
    let optional = pe + 24;
    let optional_size =
        usize::from(read_u16(&image.bytes, pe + 20).ok_or("Missing optional header")?);
    let magic = read_u16(&image.bytes, optional).ok_or("Missing optional-header magic")?;
    let subsystem = match read_u16(&image.bytes, optional + 68) {
        Some(2) => Subsystem::Windows,
        Some(3) => Subsystem::Console,
        _ => return Err("Unsupported PE subsystem".into()),
    };
    let image_base = match magic {
        0x010B => u64::from(read_u32(&image.bytes, optional + 28).ok_or("Missing image base")?),
        0x020B => read_u64(&image.bytes, optional + 24).ok_or("Missing image base")?,
        _ => return Err(format!("Unsupported optional-header magic: 0x{magic:04X}")),
    };
    if (architecture == Architecture::X86 && magic != 0x010B)
        || (architecture == Architecture::X64 && magic != 0x020B)
        || optional_size < 70
    {
        return Err("PE machine and optional header are inconsistent".into());
    }
    let sections = image
        .sections
        .iter()
        .map(|section| {
            let start = usize::try_from(section.raw_offset).ok();
            let size = usize::try_from(section.raw_size)
                .unwrap_or(usize::MAX)
                .min(128);
            let preview = start
                .and_then(|start| {
                    let end = start.checked_add(size)?.min(image.bytes.len());
                    image.bytes.get(start..end)
                })
                .unwrap_or_default()
                .to_vec();
            PeSectionInfo {
                name: section.name.clone(),
                virtual_address: section.virtual_address,
                virtual_size: section.virtual_size,
                raw_offset: section.raw_offset,
                raw_size: section.raw_size,
                characteristics: section.characteristics,
                preview,
            }
        })
        .collect();
    Ok(PeInfo {
        architecture,
        subsystem,
        machine,
        timestamp: read_u32(&image.bytes, pe + 8).ok_or("Missing PE timestamp")?,
        image_base,
        entry_point_rva: read_u32(&image.bytes, optional + 16).ok_or("Missing entry point")?,
        image_size: read_u32(&image.bytes, optional + 56).ok_or("Missing image size")?,
        headers_size: read_u32(&image.bytes, optional + 60).ok_or("Missing header size")?,
        file_characteristics: read_u16(&image.bytes, pe + 22).ok_or("Missing PE flags")?,
        sections,
    })
}

pub(super) fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset.checked_add(2)?)
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_le_bytes)
}

pub(super) fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset.checked_add(4)?)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)
}

pub(super) fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset.checked_add(8)?)
        .and_then(|slice| slice.try_into().ok())
        .map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_pe_headers_section_ranges_and_bounded_preview() {
        let path =
            std::env::temp_dir().join(format!("recastasm-pe-info-{}.exe", std::process::id()));
        let mut bytes = vec![0u8; 0x300];
        let put16 = |bytes: &mut [u8], offset, value: u16| {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        };
        let put32 = |bytes: &mut [u8], offset, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put16(&mut bytes, 0, 0x5A4D);
        put32(&mut bytes, 0x3C, 0x80);
        put32(&mut bytes, 0x80, 0x0000_4550);
        put16(&mut bytes, 0x84, 0x8664);
        put16(&mut bytes, 0x86, 1);
        put32(&mut bytes, 0x88, 0x65A0_0102);
        put16(&mut bytes, 0x94, 0xF0);
        put16(&mut bytes, 0x96, 0x2022);
        let optional = 0x98;
        put16(&mut bytes, optional, 0x20B);
        put32(&mut bytes, optional + 16, 0x1234);
        bytes[optional + 24..optional + 32]
            .copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        put32(&mut bytes, optional + 56, 0x5000);
        put32(&mut bytes, optional + 60, 0x400);
        put16(&mut bytes, optional + 68, 3);
        let section = optional + 0xF0;
        bytes[section..section + 6].copy_from_slice(b".text\0");
        put32(&mut bytes, section + 8, 0x90);
        put32(&mut bytes, section + 12, 0x1000);
        put32(&mut bytes, section + 16, 0x100);
        put32(&mut bytes, section + 20, 0x200);
        put32(&mut bytes, section + 36, 0x6000_0020);
        bytes[0x200..0x204].copy_from_slice(&[0x48, 0x31, 0xC0, 0xC3]);
        fs::write(&path, bytes).unwrap();
        let info = pe_info(&path).unwrap();
        fs::remove_file(path).unwrap();

        assert_eq!(info.architecture, Architecture::X64);
        assert_eq!(info.subsystem, Subsystem::Console);
        assert_eq!(info.image_base, 0x0000_0001_4000_0000);
        assert_eq!(info.entry_point_rva, 0x1234);
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert_eq!(info.sections[0].preview[..4], [0x48, 0x31, 0xC0, 0xC3]);
        assert_eq!(info.sections[0].preview.len(), 128);
    }
}
