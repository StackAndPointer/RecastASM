// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{collections::BTreeSet, fmt::Write, path::Path};

use super::{PeImage, Section, image::parse_pe, read_u16, read_u32, section_at};

const FORMAT_SIZE: usize = 24;
const OBJECT_SIZE: usize = 16;

pub(crate) fn data_hints(path: &Path) -> Result<String, String> {
    let image = parse_pe(path)?;
    let pe = read_u32(&image.bytes, 0x3c).unwrap_or_default() as usize;
    if read_u16(&image.bytes, pe + 4) != Some(0x14c) {
        return Ok(String::new());
    }
    let mut hints = String::new();
    for (address, size) in object_tables(&image) {
        writeln!(hints, "disassembly.data_region\t0x{address:X}\t{size}").unwrap();
    }
    Ok(hints)
}

fn object_tables(image: &PeImage) -> BTreeSet<(u64, usize)> {
    let mut tables = BTreeSet::new();
    for section in image
        .sections
        .iter()
        .filter(|section| super::scannable(section))
    {
        let Some(bytes) = initialized(image, section) else {
            continue;
        };
        for offset in (0..bytes.len().saturating_sub(FORMAT_SIZE - 1)).step_by(4) {
            if let Some(region) = object_table(image, &bytes[offset..offset + FORMAT_SIZE]) {
                tables.insert(region);
            }
        }
    }
    tables
}

fn object_table(image: &PeImage, format: &[u8]) -> Option<(u64, usize)> {
    if read_u32(format, 0)? != FORMAT_SIZE as u32
        || read_u32(format, 4)? != OBJECT_SIZE as u32
        || !matches!(read_u32(format, 8)?, 1 | 2)
    {
        return None;
    }
    let data_size = read_u32(format, 12)?;
    let objects = read_u32(format, 16)? as usize;
    let address = u64::from(read_u32(format, 20)?);
    // Only override executable-section classification for well-supported
    // tables. Small or custom formats without recognizable GUIDs are left alone.
    if !(4..=4096).contains(&objects) || address % 4 != 0 || data_size == 0 {
        return None;
    }
    let size = objects * OBJECT_SIZE;
    let section = section_at(image, address)?;
    if !section.executable() {
        return None;
    }
    let bytes = section_bytes(image, section, address, size)?;
    let mut guids = 0;
    for object in bytes.chunks_exact(OBJECT_SIZE) {
        let guid = u64::from(read_u32(object, 0)?);
        let offset = read_u32(object, 4)?;
        let kind = read_u32(object, 8)? & 0xff;
        let flags = read_u32(object, 12)?;
        let width = match kind {
            1..=3 | 0x10 => 4, // Axis or POV.
            4 | 8 | 0xc => 1,  // Button or key.
            _ => return None,
        };
        if offset.checked_add(width)? > data_size || flags & !0x700 != 0 {
            return None;
        }
        if guid != 0 {
            let section = section_at(image, guid)?;
            let bytes = section_bytes(image, section, guid, 16)?;
            if section.executable() || !object_guid(bytes) {
                return None;
            }
            guids += 1;
        }
    }
    (guids >= 4).then_some((address, size))
}

fn initialized<'a>(image: &'a PeImage, section: &Section) -> Option<&'a [u8]> {
    let start = section.raw_offset as usize;
    let size = section.raw_size.min(section.virtual_size) as usize;
    image.bytes.get(start..start.checked_add(size)?)
}

fn section_bytes<'a>(
    image: &'a PeImage,
    section: &Section,
    address: u64,
    len: usize,
) -> Option<&'a [u8]> {
    let offset = usize::try_from(
        address.checked_sub(image.image_base + u64::from(section.virtual_address))?,
    )
    .ok()?;
    initialized(image, section)?.get(offset..offset.checked_add(len)?)
}

fn object_guid(bytes: &[u8]) -> bool {
    let expected_suffix = [0xcf, 0x11, 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0, 0];
    bytes.get(6..) == Some(expected_suffix.as_slice())
        && matches!(
            (read_u32(bytes, 0), read_u16(bytes, 4)),
            (Some(0x5572_8220), Some(0xd33c)) // GUID_Key
                | (Some(0xa36d_02e0..=0xa36d_02e4 | 0xa36d_02f0 | 0xa36d_02f2..=0xa36d_02f5), Some(0xc9f3))
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x400000;
    const TABLE: u32 = BASE as u32 + 0x1000;
    const GUID: u32 = BASE as u32 + 0x2018;
    const OBJECTS: usize = 4;

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> PeImage {
        let mut bytes = vec![0; 128];
        for (i, object) in bytes[..64].chunks_exact_mut(OBJECT_SIZE).enumerate() {
            put(object, 0, GUID);
            put(object, 4, i as u32);
            put(object, 8, 0x8000_000c | (i as u32) << 8);
        }
        for (word, value) in [24, 16, 2, 4, OBJECTS as u32, TABLE]
            .into_iter()
            .enumerate()
        {
            put(&mut bytes, 64 + word * 4, value);
        }
        bytes[88..104].copy_from_slice(&[
            0x20, 0x82, 0x72, 0x55, 0x3c, 0xd3, 0xcf, 0x11, 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0,
            0,
        ]);
        PeImage {
            bytes,
            image_base: BASE,
            size_of_image: 0x3000,
            sections: vec![
                Section {
                    name: ".text".into(),
                    virtual_address: 0x1000,
                    virtual_size: 64,
                    raw_offset: 0,
                    raw_size: 64,
                    characteristics: 0x6000_0020,
                },
                Section {
                    name: ".rdata".into(),
                    virtual_address: 0x2000,
                    virtual_size: 64,
                    raw_offset: 64,
                    raw_size: 64,
                    characteristics: 0x4000_0040,
                },
            ],
        }
    }

    #[test]
    fn finds_keyboard_objects_embedded_in_code() {
        assert_eq!(
            object_tables(&fixture()),
            BTreeSet::from([(u64::from(TABLE), OBJECTS * OBJECT_SIZE)])
        );
    }

    #[test]
    fn rejects_truncated_or_inconsistent_tables() {
        for (offset, value) in [
            (0, GUID + 4),   // Not an object GUID.
            (20, 4),         // Object offset exceeds the declared data size.
            (80, 5),         // Table extends into unbacked bytes.
            (84, GUID - 24), // Already in a non-executable section.
        ] {
            let mut image = fixture();
            put(&mut image.bytes, offset, value);
            assert!(object_tables(&image).is_empty(), "offset {offset}");
        }
    }
}
