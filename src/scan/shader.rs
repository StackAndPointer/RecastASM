// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{Architecture, PeImage, image::parse_pe, pe, read_u16, read_u32, read_u64};
use std::{fmt::Write, path::Path};

pub(crate) fn analysis_hints(path: &Path) -> Result<String, String> {
    let image = parse_pe(path)?;
    let opt = read_u32(&image.bytes, 0x3c).unwrap_or_default() as usize + 24;
    let arch = match read_u16(&image.bytes, opt) {
        Some(0x10b) => Architecture::X86,
        Some(0x20b) => Architecture::X64,
        _ => return Ok(String::new()),
    };
    Ok(hints(&image, arch))
}

fn container(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.get(..4)? != b"DXBC" || read_u32(bytes, 20)? != 1 {
        return None;
    }
    let size = read_u32(bytes, 24)? as usize;
    let count = read_u32(bytes, 28)? as usize;
    let offsets_end = 32usize.checked_add(count.checked_mul(4)?)?;
    let bytes = bytes.get(..size)?;
    let offsets = bytes.get(32..offsets_end)?;
    let mut parts = Vec::new();
    let mut shader = false;
    for offset in offsets.chunks_exact(4) {
        let start = read_u32(offset, 0)? as usize;
        if start < offsets_end {
            return None;
        }
        let payload = start.checked_add(8)?;
        let end = payload.checked_add(read_u32(bytes, start.checked_add(4)?)? as usize)?;
        let name = bytes.get(start..start.checked_add(4)?)?;
        if end > size || !name.iter().all(u8::is_ascii_alphanumeric) {
            return None;
        }
        shader |= matches!(name, b"SHDR" | b"SHEX" | b"DXIL") && end > payload;
        parts.push((start, end));
    }
    parts.sort_unstable();
    (shader && parts.windows(2).all(|p| p[0].1 <= p[1].0)).then_some(bytes)
}

fn hints(image: &PeImage, arch: Architecture) -> String {
    // A real base relocation in a candidate span takes precedence over
    // recognizing the surrounding bytes as a shader container.
    let relocations = pe::pointer_relocations(image, arch);
    let width = arch.pointer_size();
    let mut result = String::new();
    for section in image.sections.iter().filter(|s| super::scannable(s)) {
        let file = section.raw_offset as usize;
        let size = section.raw_size.min(section.virtual_size) as usize;
        let Some(bytes) = file
            .checked_add(size)
            .and_then(|end| image.bytes.get(file..end))
        else {
            continue;
        };
        let base = image.image_base + u64::from(section.virtual_address);
        let mut next = 0;
        for (start, tag) in bytes.windows(4).enumerate() {
            if start < next || tag != b"DXBC" {
                continue;
            }
            let Some(blob) = container(&bytes[start..]) else {
                continue;
            };
            let first = base + start as u64;
            let last = first + blob.len() as u64;
            if relocations
                .range(first.saturating_sub(width as u64 - 1)..last)
                .next()
                .is_some()
            {
                continue;
            }
            next = start + blob.len();
            for (offset, candidate) in blob.windows(width).enumerate() {
                let target = match arch {
                    Architecture::X86 => u64::from(read_u32(candidate, 0).unwrap()),
                    Architecture::X64 => read_u64(candidate, 0).unwrap(),
                };
                if !(image.image_base..image.image_base + u64::from(image.size_of_image))
                    .contains(&target)
                {
                    continue;
                }
                let site = first + offset as u64;
                writeln!(
                    result,
                    "disassembly.data_object_point\t0x{site:X}\t{width}\tsymbol\t-100\topaque-dxbc"
                )
                .unwrap();
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[..4].copy_from_slice(b"DXBC");
        bytes[16..24].copy_from_slice(&0x140001020u64.to_le_bytes());
        bytes[24..28].copy_from_slice(&64u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&2u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&40u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&52u32.to_le_bytes());
        bytes[40..44].copy_from_slice(b"SHEX");
        bytes[44..48].copy_from_slice(&4u32.to_le_bytes());
        bytes[52..56].copy_from_slice(b"STAT");
        bytes[56..60].copy_from_slice(&4u32.to_le_bytes());
        bytes
    }

    #[test]
    fn suppresses_only_address_candidates_in_valid_shader_containers() {
        let blob = fixture();
        let mut image = PeImage {
            bytes: blob.clone(),
            image_base: 0x140000000,
            size_of_image: 0x2000,
            sections: vec![super::super::Section {
                name: ".rdata".into(),
                virtual_address: 0x1000,
                virtual_size: blob.len() as u32,
                raw_size: blob.len() as u32,
                raw_offset: 0,
                characteristics: 0x40000040,
            }],
        };
        assert_eq!(
            hints(&image, Architecture::X64),
            "disassembly.data_object_point\t0x140001010\t8\tsymbol\t-100\topaque-dxbc\n"
        );
        assert!(container(&blob[..63]).is_none());
        image.bytes[36..40].copy_from_slice(&44u32.to_le_bytes());
        assert!(hints(&image, Architecture::X64).is_empty());
        image.bytes = blob;
        image.bytes[40..44].copy_from_slice(b"JUNK");
        assert!(hints(&image, Architecture::X64).is_empty());
    }
}
