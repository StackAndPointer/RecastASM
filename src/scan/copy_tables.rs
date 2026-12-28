// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{collections::BTreeSet, fmt::Write, path::Path};

use super::{image::parse_pe, patterns::image_bytes, read_u16, read_u32};

const MASK_AND_LIMIT: &[u8] = &[0x83, 0xe2, 3, 0x83, 0xf9, 8, 0x72];
const RETURN: &[u8] = &[0x8b, 0x45, 8, 0x5e, 0x5f, 0xc9, 0xc3];

struct CopyTables {
    tail: usize,
    tail_targets: [usize; 4],
    words: usize,
    word_targets: [usize; 8],
}

// Legacy x86 CRT memmove has a masked byte tail and an eight-way DWORD
// fallthrough table. In the backward path NEG ECX indexes the DWORD table
// from its last slot. Both tables must match the complete copy sequence.
fn recognize(code: &[u8], base: u64, start: usize) -> Option<CopyTables> {
    let at = |pos: usize, len| code.get(pos..pos.checked_add(len)?);
    let indexed = |pos, sib| {
        let inst = at(pos, 7)?;
        if inst[..3] != [0xff, 0x24, sib] {
            return None;
        }
        usize::try_from(u64::from(read_u32(inst, 3)?).checked_sub(base)?).ok()
    };
    let starts = |table: usize, count: usize| -> Option<Vec<usize>> {
        if (base.checked_add(table as u64)? & 3) != 0 {
            return None;
        }
        at(table, count * 4)?
            .chunks_exact(4)
            .map(|slot| usize::try_from(u64::from(read_u32(slot, 0)?).checked_sub(base)?).ok())
            .collect()
    };
    if at(start, MASK_AND_LIMIT.len())? != MASK_AND_LIMIT {
        return None;
    }
    let branch_end = start.checked_add(8)?;
    let short = *code.get(branch_end - 1)? as i8;
    let short_target = branch_end.checked_add_signed(short as isize)?;
    let (backward, bulk) = match code.get(branch_end..)? {
        [0xf3, 0xa5, ..] => (false, branch_end + 2),
        [0xfd, 0xf3, 0xa5, 0xfc, ..] => (true, branch_end + 4),
        _ => return None,
    };
    if short_target < bulk + 7 || short_target - start > 64 {
        return None;
    }
    let tail = indexed(bulk, 0x95)?;
    let words = if backward {
        if at(short_target, 2)? != [0xf7, 0xd9] {
            return None;
        }
        indexed(short_target + 2, 0x8d)?.checked_sub(7 * 4)?
    } else {
        indexed(short_target, 0x8d)?
    };
    let word_targets: [usize; 8] = starts(words, 8)?.try_into().ok()?;
    let tail_targets: [usize; 4] = starts(tail, 4)?.try_into().ok()?;
    let word_code = words.checked_add(32)?;
    if words < short_target + 7 || words - start > 512 || tail_targets[0] != tail.checked_add(16)? {
        return None;
    }
    let adjust = word_code.checked_add(7 * 8)?;
    // ECX is already negative on the backward path.
    let adjustment = [0x8d, 0x04, 0x8d, 0, 0, 0, 0, 0x03, 0xf0, 0x03, 0xf8];
    if at(adjust, adjustment.len())? != adjustment {
        return None;
    }
    let jmp_tail = adjust + adjustment.len();
    if indexed(jmp_tail, 0x95)? != tail || tail < jmp_tail + 7 || tail - jmp_tail > 16 {
        return None;
    }
    for i in 0..7 {
        let pos = word_code + i * 8;
        let displacement = (if backward {
            28 - i as i32 * 4
        } else {
            -28 + i as i32 * 4
        }) as u8;
        if at(pos, 8)?
            != [
                0x8b,
                0x44,
                0x8e,
                displacement,
                0x89,
                0x44,
                0x8f,
                displacement,
            ]
            || word_targets[if backward { i } else { 7 - i }] != pos
        {
            return None;
        }
    }
    if word_targets[if backward { 7 } else { 0 }] != jmp_tail {
        return None;
    }
    let mut end = tail + 16;
    for (count, pos) in tail_targets.into_iter().enumerate() {
        if pos < end || pos - end > 3 {
            return None;
        }
        let mut next = pos;
        for i in 0..count {
            let disp = if backward { 3 - i } else { i } as u8;
            let pair = [0x8a, 0x46, disp, 0x88, 0x47, disp];
            let zero_pair = [0x8a, 0x06, 0x88, 0x07];
            let pair = if disp == 0 { &zero_pair[..] } else { &pair[..] };
            if at(next, pair.len())? != pair {
                return None;
            }
            next += pair.len();
        }
        if at(next, RETURN.len())? != RETURN {
            return None;
        }
        end = next + RETURN.len();
    }
    Some(CopyTables {
        tail,
        tail_targets,
        words,
        word_targets,
    })
}

pub(crate) fn analysis_hints(path: &Path) -> Result<String, String> {
    let image = parse_pe(path)?;
    let pe = read_u32(&image.bytes, 0x3c).unwrap_or_default() as usize;
    if read_u16(&image.bytes, pe + 4) != Some(0x14c) {
        return Ok(String::new());
    }
    let mut regions = BTreeSet::new();
    let mut entries = BTreeSet::new();
    for section in image.sections.iter().filter(|s| s.executable()) {
        let base = image.image_base + u64::from(section.virtual_address);
        let Some(code) = image_bytes(
            &image,
            base,
            section.raw_size.min(section.virtual_size) as usize,
        ) else {
            continue;
        };
        for (i, bytes) in code.windows(MASK_AND_LIMIT.len()).enumerate() {
            if bytes != MASK_AND_LIMIT {
                continue;
            }
            let Some(tables) = recognize(code, base, i) else {
                continue;
            };
            regions.insert((base + tables.tail as u64, 16));
            regions.insert((base + tables.words as u64, 32));
            entries.extend(
                tables
                    .tail_targets
                    .into_iter()
                    .chain(tables.word_targets)
                    .map(|offset| base + offset as u64),
            );
        }
    }
    let mut hints = String::new();
    for (va, size) in regions {
        writeln!(hints, "disassembly.data_region\t0x{va:X}\t{size}").unwrap();
    }
    for va in entries {
        writeln!(hints, "disassembly.known_code\t0x{va:X}").unwrap();
    }
    Ok(hints)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x401000;

    fn put_address(code: &mut [u8], at: usize, target: usize) {
        let address = (BASE + target as u64) as u32;
        code[at..at + 4].copy_from_slice(&address.to_le_bytes());
    }

    fn fixture(backward: bool) -> Vec<u8> {
        let mut code = MASK_AND_LIMIT.to_vec();
        code.push(16);
        if backward {
            code.extend([0xfd, 0xf3, 0xa5, 0xfc]);
        } else {
            code.extend([0xf3, 0xa5]);
        }
        let bulk = code.len();
        code.extend([0xff, 0x24, 0x95, 0, 0, 0, 0]);
        code.resize(24, 0x90);
        if backward {
            code.extend([0xf7, 0xd9]);
        }
        let small = code.len();
        code.extend([0xff, 0x24, 0x8d, 0, 0, 0, 0]);
        code.resize(40, 0x90);
        put_address(&mut code, small + 3, if backward { 68 } else { 40 });
        code.extend([0; 32]);
        for i in 0..7 {
            let case = code.len();
            put_address(&mut code, 40 + 4 * if backward { i } else { 7 - i }, case);
            let disp = (if backward {
                28 - i as i32 * 4
            } else {
                -28 + i as i32 * 4
            }) as u8;
            code.extend([0x8b, 0x44, 0x8e, disp, 0x89, 0x44, 0x8f, disp]);
        }
        code.extend([0x8d, 0x04, 0x8d, 0, 0, 0, 0, 0x03, 0xf0, 0x03, 0xf8]);
        let jmp = code.len();
        put_address(&mut code, if backward { 68 } else { 40 }, jmp);
        code.extend([0xff, 0x24, 0x95, 0, 0, 0, 0]);
        let tail = code.len().next_multiple_of(4);
        code.resize(tail + 16, 0);
        put_address(&mut code, bulk + 3, tail);
        put_address(&mut code, jmp + 3, tail);
        for i in 0..4 {
            let case = code.len();
            put_address(&mut code, tail + i * 4, case);
            for j in 0..i {
                let disp = if backward { 3 - j } else { j } as u8;
                if disp == 0 {
                    code.extend([0x8a, 0x06, 0x88, 0x07]);
                } else {
                    code.extend([0x8a, 0x46, disp, 0x88, 0x47, disp]);
                }
            }
            code.extend(RETURN);
        }
        code
    }

    #[test]
    fn finds_both_directions_and_rejects_corrupt_tables() {
        for backward in [false, true] {
            let mut code = fixture(backward);
            let tables = recognize(&code, BASE, 0).expect("CRT copy tables");
            assert_eq!(tables.words, 40);
            assert_eq!(tables.tail_targets[0], tables.tail + 16);
            assert!(recognize(&code[..code.len() - 1], BASE, 0).is_none());
            code[tables.tail + 4] ^= 1;
            assert!(recognize(&code, BASE, 0).is_none());
        }
    }
}
