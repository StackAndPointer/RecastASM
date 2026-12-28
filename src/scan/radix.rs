// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{collections::BTreeSet, fmt::Write};

use crate::{masm::listing::radix_operand, project::Architecture};

use super::{Listing, PeImage, annotated, patterns::image_bytes, pe, read_u32};

pub(super) fn emit(image: &PeImage, listing: &Listing, manifest: &mut String) -> usize {
    let relocations = pe::pointer_relocations(image, Architecture::X86);
    let mut emitted = 0;
    for &site in &listing.instruction_addresses {
        let record = &listing.records[&site];
        let Some((_, value)) = listing.text[record.offset..]
            .lines()
            .next()
            .and_then(annotated)
            .and_then(|(_, _, body)| radix_operand(body))
        else {
            continue;
        };
        let Some(seed) = image_bytes(image, site, 7) else {
            continue;
        };
        if seed[..2] != [0xc7, 0x45]
            || seed[2] < 0x80
            || read_u32(seed, 3) != Some(value)
            || relocations.range(site..site + 7).next().is_some()
        {
            continue;
        }
        let end = listing
            .procedures
            .range(site + 1..)
            .next()
            .copied()
            .unwrap_or(u64::MAX)
            .min(site + 512);
        if has_digit_loop(
            site,
            end,
            seed[2],
            &listing.instruction_addresses,
            |va, len| image_bytes(image, va, len),
        ) {
            writeln!(manifest, "radix32 {site:X} {value:X}").unwrap();
            emitted += 1;
        }
    }
    emitted
}

// mov eax,[ebp+slot]; cdq; mov ecx,10; idiv ecx; mov [ebp+slot],eax; jmp back
// The loop must also use that exact slot as a divisor before reducing it.
fn has_digit_loop<'a>(
    site: u64,
    end: u64,
    slot: u8,
    code: &BTreeSet<u64>,
    bytes: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> bool {
    let reducer = [
        0x8b, 0x45, slot, 0x99, 0xb9, 10, 0, 0, 0, 0xf7, 0xf9, 0x89, 0x45, slot,
    ];
    code.range(site + 7..end).copied().any(|va| {
        let jump = va + reducer.len() as u64;
        if jump >= end
            || bytes(va, reducer.len()) != Some(reducer.as_slice())
            || ![3, 4, 9, 11, 14].iter().all(|n| code.contains(&(va + n)))
        {
            return false;
        }
        let Some(target) = (match bytes(jump, 1) {
            Some([0xe9]) if jump + 5 <= end => bytes(jump + 1, 4)
                .and_then(|b| read_u32(b, 0))
                .and_then(|d| (jump + 5).checked_add_signed(i64::from(d as i32))),
            Some([0xeb]) if jump + 2 <= end => bytes(jump + 1, 1)
                .and_then(|b| (jump + 2).checked_add_signed(i64::from(b[0] as i8))),
            _ => None,
        }) else {
            return false;
        };
        target >= site + 7
            && target < va
            && code.contains(&target)
            && code
                .range(target..va)
                .any(|&at| bytes(at, 3) == Some(&[0xf7, 0x7d, slot]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_division_and_decimal_reduction_on_the_same_local() {
        let mut bytes = [
            0xc7, 0x45, 0xfc, 0x80, 0x96, 0x98, 0, 0xf7, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x99, 0xb9,
            10, 0, 0, 0, 0xf7, 0xf9, 0x89, 0x45, 0xfc, 0xeb, 0xed,
        ];
        let code = BTreeSet::from([0, 7, 10, 13, 14, 19, 21, 24]);
        let detects = |b: &[u8]| {
            has_digit_loop(0, 26, 0xfc, &code, |va, len| {
                b.get(va as usize..va as usize + len)
            })
        };
        assert!(detects(&bytes));
        bytes[9] = 0xf8;
        assert!(!detects(&bytes));
        bytes[9] = 0xfc;
        bytes[15] = 16;
        assert!(!detects(&bytes));
    }
}
