// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use super::{Listing, PeImage, RuntimeFunction, classic, handler, image_bytes, read_u32};

pub(super) fn throw_relocations(
    image: &PeImage,
    listing: &Listing,
    rows: &[RuntimeFunction],
) -> Result<BTreeMap<u64, (u32, u64, bool)>, String> {
    use iced_x86::{
        Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, Register,
    };
    let Some(throw) = rows
        .iter()
        .map(|r| r.begin)
        .find(|&va| handler::is_throw(image, va))
    else {
        return Ok(BTreeMap::new());
    };
    let mut roots = BTreeSet::new();
    let mut regs = InstructionInfoFactory::new();
    for section in image.sections.iter().filter(|s| s.executable()) {
        let begin = image.image_base + u64::from(section.virtual_address);
        let size = section.raw_size.min(section.virtual_size) as usize;
        let Some(bytes) = image_bytes(image, begin, size) else {
            continue;
        };
        // Scan for direct calls cheaply, then require verified instruction
        // boundaries and a contiguous local definition of the second argument.
        for (offset, call) in bytes.windows(5).enumerate() {
            if call[0] != 0xe8 {
                continue;
            }
            let site = begin + offset as u64;
            let delta = i64::from(read_u32(call, 1).unwrap() as i32);
            if (site + 5).checked_add_signed(delta) != Some(throw)
                || !listing.instruction_addresses.contains(&site)
            {
                continue;
            }
            let mut next = site;
            for &va in listing
                .instruction_addresses
                .range(begin..site)
                .rev()
                .take(8)
            {
                let len = (next - va) as usize;
                let Some(bytes) = image_bytes(image, va, len).filter(|b| b.len() <= 15) else {
                    break;
                };
                let ins = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE).decode();
                if ins.is_invalid()
                    || ins.next_ip() != next
                    || ins.flow_control() != FlowControl::Next
                {
                    break;
                }
                if ins.mnemonic() == Mnemonic::Lea
                    && ins.op0_register() == Register::RDX
                    && ins.is_ip_rel_memory_operand()
                {
                    roots.insert(ins.ip_rel_memory_address());
                    break;
                }
                if regs.info(&ins).used_registers().iter().any(|reg| {
                    reg.register().full_register() == Register::RDX
                        && matches!(
                            reg.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        )
                }) || listing.label_addresses.contains(&va)
                    || listing.procedures.contains(&va)
                {
                    break;
                }
                next = va;
            }
        }
    }
    let mut sites = BTreeMap::new();
    for root in roots {
        let graph = classic::throw_info(image, root)
            .ok_or_else(|| format!("invalid ThrowInfo graph at 0x{root:X}"))?;
        for (site, field) in graph {
            let (va, code) = match field {
                classic::Target::Code(va) => (va, true),
                classic::Target::Table(va) | classic::Target::Type(va) => (va, false),
                classic::Target::Boundary(_) => unreachable!(),
            };
            let rva = (va - image.image_base) as u32;
            if !listing
                .records
                .get(&site)
                .is_some_and(|r| r.writable_listing)
                || listing.bytes_match(site, &rva.to_le_bytes()) != Some(true)
            {
                return Err(format!("unverified ThrowInfo field at 0x{site:X}"));
            }
            let data = (rva, va, code);
            if sites.insert(site, data).is_some_and(|old| old != data) {
                return Err(format!("conflicting ThrowInfo field at 0x{site:X}"));
            }
        }
    }
    Ok(sites)
}
