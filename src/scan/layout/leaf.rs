// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

//! Optional relayout for straight-line leaves with only direct callers.
//! Imports, unwind records and all other RVAs stay pinned.
use super::{
    Architecture, Code, Decoder, DecoderOptions, FlowControl, PROC, PeImage, err, pe, read_u16,
    read_u32,
};
use std::{collections::BTreeMap, fmt::Write, fs, path::Path};

pub(super) struct Body {
    pub size: usize,
    target: u64,
}

pub(super) struct Plan {
    pub base: u64,
    pub capacity: u32,
    pub bodies: BTreeMap<u64, Body>,
    pub calls: BTreeMap<u64, u64>,
}

fn leaf_size(code: &Code<'_>, start: usize) -> Option<usize> {
    // Require a real boundary on the left, not just a branch to an interior label.
    if start == 0 || code.marks[start] & PROC == 0 {
        return None;
    }
    let prev = &code.bytes[..start];
    if !prev.ends_with(&[0xcc])
        && !prev.ends_with(&[0xc3])
        && !(start >= 3 && prev[start - 3] == 0xc2 && code.marks[start - 3] & 15 == 3)
    {
        return None;
    }
    let mut decoder = Decoder::with_ip(
        code.bitness,
        &code.bytes[start..],
        code.base + start as u64,
        DecoderOptions::NONE,
    );
    while decoder.can_decode() && decoder.position() < 128 {
        let i = start + decoder.position();
        let ins = decoder.decode();
        if ins.is_invalid()
            || ins.is_ip_rel_memory_operand()
            || (code.marks[i] & 15) as usize != ins.len()
            || (i != start && code.marks[i] & PROC != 0)
        {
            return None;
        }
        match ins.flow_control() {
            FlowControl::Next => (),
            FlowControl::Return if matches!(code.bytes[i], 0xc2 | 0xc3) => {
                return (decoder.position() >= 3).then_some(decoder.position());
            }
            _ => return None,
        }
    }
    None
}

impl Plan {
    pub fn new(image: &PeImage, arch: Architecture, parts: &[Code<'_>]) -> Result<Self, String> {
        let opt = read_u32(&image.bytes, 60).unwrap() as usize + 24;
        let align = read_u32(&image.bytes, opt + 32).unwrap();
        let file = read_u32(&image.bytes, opt + 36).unwrap();
        let size = image.size_of_image;
        if !align.is_power_of_two()
            || align < 4096
            || !file.is_power_of_two()
            || file > align
            || size % align != 0
            || size > 256 * 1024 * 1024
            || parts[0].base % 16 != 0
        {
            return Err("unsupported image size or alignment for leaf relayout".into());
        }
        let base = image.image_base + u64::from(size);
        let mut pinned = vec![false; size as usize];
        let entry = read_u32(&image.bytes, opt + 16).unwrap() as usize;
        *pinned.get_mut(entry).ok_or("invalid entry point")? = true;
        if arch == Architecture::X64 {
            let (_, rows) = pe::directory(image, 3).ok_or("missing x64 exception directory")?;
            if rows.len() % 12 != 0 {
                return Err("truncated exception directory".into());
            }
            for row in rows.chunks_exact(12) {
                let begin = read_u32(row, 0).unwrap() as usize;
                let end = read_u32(row, 4).unwrap() as usize;
                pinned
                    .get_mut(begin..end)
                    .ok_or("bad runtime function range")?
                    .fill(true);
            }
        }
        let sites = pe::relocation_sites(image, arch, true)
            .ok_or("missing or unsupported PE base relocations")?;
        for site in sites {
            let offset = (site - image.image_base) as usize;
            pinned[offset..offset + arch.pointer_size()].fill(true);
        }
        // Even an unaligned RVA or VA may be an address-taken entry (e.g. a
        // jump table or callback). False positives just leave a function pinned.
        for (i, word) in image.bytes.windows(4).enumerate() {
            let value = u64::from(read_u32(word, 0).unwrap());
            if value < u64::from(size) {
                pinned[value as usize] = true;
            }
            let va = if arch == Architecture::X64 {
                super::super::read_u64(&image.bytes, i).unwrap_or_default()
            } else {
                value
            };
            if (image.image_base..base).contains(&va) {
                pinned[(va - image.image_base) as usize] = true;
            }
        }
        let mut incoming = BTreeMap::<u64, Vec<u64>>::new();
        let mut pin = |va: u64| {
            if (image.image_base..base).contains(&va) {
                pinned[(va - image.image_base) as usize] = true;
            }
        };
        for part in parts {
            let mut d = Decoder::with_ip(part.bitness, part.bytes, part.base, DecoderOptions::NONE);
            for (i, &byte) in part.bytes.iter().enumerate() {
                let va = part.base + i as u64;
                let len = part.marks[i] & 15;
                if len > 0 {
                    d.set_position(i).unwrap();
                    d.set_ip(va);
                    let ins = d.decode();
                    if ins.is_ip_rel_memory_operand() {
                        pin(ins.ip_rel_memory_address());
                    }
                    if ins.near_branch_target() != 0 && !(byte == 0xe8 && len == 5) {
                        pin(ins.near_branch_target());
                    }
                }
                // Unknown callers and branches are vetoes, never new evidence.
                let n = match byte {
                    0xe8 | 0xe9 => 5,
                    0x0f if matches!(part.bytes.get(i + 1), Some(0x80..=0x8f)) => 6,
                    0xeb | 0x70..=0x7f | 0xe0..=0xe3 if i + 1 < part.bytes.len() => {
                        pin((va + 2).wrapping_add_signed(part.bytes[i + 1] as i8 as i64));
                        continue;
                    }
                    _ => continue,
                };
                if let Some(delta) = read_u32(part.bytes, i + n - 4) {
                    let target = (va + n as u64).wrapping_add_signed(delta as i32 as i64);
                    if byte == 0xe8 && len == 5 {
                        incoming.entry(target).or_default().push(va);
                    } else {
                        pin(target);
                    }
                }
            }
        }
        let mut bodies = BTreeMap::new();
        let mut calls = BTreeMap::new();
        let mut used = 0u32;
        for (&va, refs) in &incoming {
            let Some((part, i)) = parts.iter().find_map(|p| p.offset(va).map(|i| (p, i))) else {
                continue;
            };
            let Some(len) = leaf_size(part, i) else {
                continue;
            };
            let offset = (va - image.image_base) as usize;
            if pinned[offset..offset + len].contains(&true)
                || incoming.range(va + 1..va + len as u64).next().is_some()
            {
                continue;
            }
            used = used.next_multiple_of(16);
            bodies.insert(
                va,
                Body {
                    size: len,
                    target: base + u64::from(used),
                },
            );
            used += len as u32;
            for &site in refs {
                calls.insert(site, va);
            }
        }
        if bodies.is_empty() {
            return Err("no eligible directly called leaf functions".into());
        }
        let capacity = (used + 4096)
            .checked_next_multiple_of(align)
            .ok_or("leaf section too large")?;
        if u64::from(capacity) + u64::from(size) > i32::MAX as u64
            || base
                .checked_add(u64::from(capacity))
                .is_none_or(|end| arch == Architecture::X86 && end > u32::MAX as u64)
        {
            return Err("leaf section out of reach".into());
        }
        Ok(Self {
            base,
            capacity,
            bodies,
            calls,
        })
    }

    pub fn report(&self, image: &PeImage, out: &Path, report: &mut String) -> Result<(), String> {
        let mut rows = String::from("OldRva\tNewRva\tLength\tCallRvas\n");
        let mut refs = BTreeMap::<u64, Vec<String>>::new();
        for (&site, &target) in &self.calls {
            refs.entry(target)
                .or_default()
                .push((site - image.image_base).to_string());
        }
        for (&va, b) in &self.bodies {
            writeln!(
                rows,
                "{}\t{}\t{}\t{}",
                va - image.image_base,
                b.target - image.image_base,
                b.size,
                refs[&va].join(",")
            )
            .unwrap();
        }
        writeln!(
            report,
            "Leaf relayout: {} moved functions, {} symbolic calls; other RVAs pinned",
            self.bodies.len(),
            self.calls.len()
        )
        .unwrap();
        fs::write(out.join("leaf-moves.tsv"), rows).map_err(err)
    }

    pub fn add_section(
        &self,
        headers: &mut [u8],
        image: &PeImage,
        opt: usize,
        end: usize,
    ) -> Result<(), String> {
        let count = image.sections.len();
        let at = opt + read_u16(headers, opt - 4).unwrap() as usize + count * 40;
        if count >= 96
            || headers
                .get(at..at + 40)
                .is_none_or(|slot| slot.iter().any(|&b| b != 0))
            || read_u32(headers, opt - 12) != Some(0)
            || image.sections.iter().any(|s| s.name == ".leaf")
        {
            return Err("leaf relayout requires a free section header and no COFF table".into());
        }
        let file_align = read_u32(headers, opt + 36).unwrap();
        let raw = u32::try_from(end)
            .ok()
            .and_then(|n| n.checked_next_multiple_of(file_align))
            .ok_or("leaf file offset overflow")?;
        raw.checked_add(self.capacity)
            .ok_or("leaf file size overflow")?;
        let total = read_u32(headers, opt + 4)
            .unwrap()
            .checked_add(self.capacity)
            .ok_or("code size overflow")?;
        headers[opt - 18..opt - 16].copy_from_slice(&((count + 1) as u16).to_le_bytes());
        headers[at..at + 5].copy_from_slice(b".leaf");
        for (p, v) in [
            (opt + 4, total),
            (opt + 56, image.size_of_image + self.capacity),
            (at + 8, self.capacity),
            (at + 12, image.size_of_image),
            (at + 16, self.capacity),
            (at + 20, raw),
            (at + 36, 0x60000020),
        ] {
            headers[p..p + 4].copy_from_slice(&v.to_le_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify(bytes: &[u8]) -> Option<usize> {
        let mut code = Code {
            bitness: 64,
            base: 0x140001000,
            bytes,
            marks: vec![0; bytes.len()],
        };
        code.walk(vec![(code.base + 1, true)], &mut Vec::new());
        leaf_size(&code, 1)
    }

    #[test]
    fn leaf_requires_a_boundary_and_position_independent_fallthrough_to_ret() {
        assert_eq!(classify(&[0xcc, 0x33, 0xc0, 0xc3]), Some(3));
        assert_eq!(classify(&[0x90, 0x33, 0xc0, 0xc3]), None);
        assert_eq!(classify(&[0xcc, 0x8b, 0x05, 0, 0, 0, 0, 0xc3]), None);
        assert_eq!(classify(&[0xcc, 0xe8, 0, 0, 0, 0, 0xc3]), None);
        assert_eq!(classify(&[0xcc, 0x75, 1, 0x90, 0xc3]), None);
        assert_eq!(classify(&[0xcc, 0x33, 0xc0]), None);
    }
}
