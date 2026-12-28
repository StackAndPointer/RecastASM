// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{
    Listing, PeImage, annotated, cfg,
    patterns::{has_image_base, image_bytes, line, procedure_scope},
    section_at,
};
use crate::masm::listing::{rva_data, rva_displacement, rva_fingerprint};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, InstructionInfoFactory, MasmFormatter,
    MemorySizeOptions, Mnemonic, NumberBase, OpAccess, OpKind, Register,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    ops::Range,
};

pub(super) struct Load {
    site: u64,
    target: u64,
    rva: u32,
    len: usize,
    body_hash: u64,
    target_hash: u64,
    registers: [Register; 2],
}

pub(super) type Scopes = BTreeMap<u64, (Range<u64>, Vec<Load>)>;

pub(super) fn find(image: &PeImage, listing: &Listing) -> Scopes {
    let mut declarations = BTreeSet::new();
    for (offset, _) in listing.text.match_indices(",QWORD PTR [__ImageBase]") {
        let start = listing.text[..offset].rfind('\n').map_or(0, |i| i + 1);
        let Some((site, _, _)) = annotated(&listing.text[start..offset]) else {
            continue;
        };
        if let Some(scope) = procedure_scope(image, listing, site) {
            declarations.insert(scope.start);
        }
    }
    if declarations.is_empty() {
        return BTreeMap::new();
    }
    let mut scopes = Scopes::new();
    let mut formatter = MasmFormatter::new();
    let options = formatter.options_mut();
    options.set_number_base(NumberBase::Decimal);
    options.set_always_show_scale(true);
    options.set_memory_size_options(MemorySizeOptions::Always);
    options.set_masm_displ_in_brackets(true);
    let mut formatted = String::new();
    let mut info = InstructionInfoFactory::new();
    for raw in listing.text.lines() {
        if !raw.contains(" PTR [") || rva_displacement(raw).is_none() {
            continue;
        }
        let Some((site, _, body)) = annotated(raw) else {
            continue;
        };
        let Some(scope) = procedure_scope(image, listing, site) else {
            continue;
        };
        if !declarations.contains(&scope.start) || !listing.instruction_addresses.contains(&site) {
            continue;
        }
        if let Some(load) = candidate(
            image,
            listing,
            site,
            body,
            &mut formatter,
            &mut formatted,
            &mut info,
        ) {
            scopes
                .entry(scope.start)
                .or_insert_with(|| (scope, Vec::new()))
                .1
                .push(load);
        }
    }
    scopes
}

fn candidate(
    image: &PeImage,
    listing: &Listing,
    site: u64,
    body: &str,
    formatter: &mut MasmFormatter,
    formatted: &mut String,
    info: &mut InstructionInfoFactory,
) -> Option<Load> {
    let (_, rva) = rva_displacement(body)?;
    let target = image.image_base.checked_add(u64::from(rva))?;
    let section = section_at(image, target)?;
    if !section.name.eq_ignore_ascii_case(".rdata")
        || section.characteristics & 0xE000_0000 != 0x4000_0000
    {
        return None;
    }
    let target_line = line(listing, target)?;
    let data = rva_data(target_line)?;
    if Some(data.as_slice()) != image_bytes(image, target, data.len()) {
        return None;
    }
    let raw = image_bytes(image, site, 15)?;
    let mut decoder = Decoder::with_ip(64, raw, site, DecoderOptions::NONE);
    let ins = decoder.decode();
    let base = ins.memory_base();
    let index = ins.memory_index();
    let registers = [
        if base.is_gpr64() {
            base
        } else {
            Register::None
        },
        if index.is_gpr64() && ins.memory_index_scale() == 1 {
            index
        } else {
            Register::None
        },
    ];
    if ins.is_invalid()
        || ins.has_segment_prefix()
        || ins.flow_control() != FlowControl::Next
        || ins.op_kinds().filter(|&op| op == OpKind::Memory).count() != 1
        || registers == [Register::None; 2]
        || (base != Register::None && !base.is_gpr64())
        || (index != Register::None && !index.is_gpr64())
        || decoder.get_constant_offsets(&ins).displacement_size() != 4
        || ins.memory_displacement64() != u64::from(rva)
        || !(ins.mnemonic() == Mnemonic::Lea
            || matches!(info.info(&ins).used_memory(), [mem] if mem.access() == OpAccess::Read)
                && image_bytes(image, target, ins.memory_size().size()).is_some())
    {
        return None;
    }
    formatted.clear();
    formatter.format(&ins, formatted);
    if !formatted
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| b.to_ascii_lowercase())
        .eq(body
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| b.to_ascii_lowercase()))
    {
        return None;
    }
    Some(Load {
        site,
        target,
        rva,
        len: ins.len(),
        body_hash: rva_fingerprint(body),
        target_hash: rva_fingerprint(target_line),
        registers,
    })
}

pub(super) fn emit(
    image: &PeImage,
    listing: &Listing,
    graph: &cfg::Graph,
    scopes: Scopes,
    info: &mut InstructionInfoFactory,
    manifest: &mut String,
    report: &mut String,
) -> (usize, usize) {
    let mut targets = BTreeSet::new();
    let mut emitted = 0;
    let mut reviewed = 0;
    for (scope, loads) in scopes.into_values() {
        let unresolved = graph.unresolved_indirect.range(scope.clone()).next();
        for load in loads {
            let Load {
                site,
                target,
                rva,
                len,
                body_hash,
                target_hash,
                registers,
            } = load;
            let mut failure = None;
            let mut proven = None;
            if let Some(va) = unresolved {
                failure = Some(format!("unresolved indirect branch at 0x{va:X}"));
            } else {
                for register in registers.into_iter().filter(|r| *r != Register::None) {
                    match has_image_base(image, listing, graph, &scope, site, register, info) {
                        Ok(()) => {
                            proven = Some(register);
                            break;
                        }
                        Err(reason) => failure = Some(reason),
                    }
                }
            }
            if let Some(register) = proven {
                if targets.insert(target) {
                    writeln!(manifest, "rva-data64 {target:X} {target_hash:X}").unwrap();
                }
                writeln!(
                    manifest,
                    "rva-load64 {site:X} {target:X} {rva:X} {len:X} {body_hash:X}"
                )
                .unwrap();
                writeln!(
                    report,
                    "emit-rva-load64 0x{site:X} -> 0x{target:X} via {register:?}"
                )
                .unwrap();
                emitted += 1;
            } else {
                let reason = failure.as_deref().unwrap_or("no image base");
                writeln!(
                    report,
                    "review-rva-load64 0x{site:X} -> 0x{target:X}: {reason}"
                )
                .unwrap();
                reviewed += 1;
            }
        }
    }
    (emitted, reviewed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fixups::apply,
        project::Architecture,
        scan::{Section, parse_listing},
    };

    const BASE: u64 = 0x140000000;
    const START: u64 = BASE + 0x1000;
    const LOAD: u64 = START + 9;
    const TARGET: u64 = BASE + 0x2000;
    const ASM: &str = "_TEXT SEGMENT\nentry PROC\n\
        140001000: lea R11,QWORD PTR [__ImageBase]\n\
        140001007: xor EAX,EAX\n\
        140001009: movzx EAX,BYTE PTR [RAX+R11*1+8192]\n\
        140001012: nop\n\
        140001015: jmp loopstart\nentry ENDP\n_TEXT ENDS\n\
        _RDATA SEGMENT\ntable 140002000: BYTE 3\n_RDATA ENDS\nEND\n";

    fn listing(text: &str) -> Listing {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("listing.asm");
        std::fs::write(&path, text).unwrap();
        parse_listing(&path).unwrap()
    }

    fn image() -> PeImage {
        let mut bytes = vec![0x90; 0x80];
        bytes[..23].copy_from_slice(&[
            0x4c, 0x8d, 0x1d, 0xf9, 0xef, 0xff, 0xff, // lea R11,[__ImageBase]
            0x31, 0xc0, // xor EAX,EAX
            0x42, 0x0f, 0xb6, 0x84, 0x18, 0, 0x20, 0, 0, // movzx EAX,[RAX+R11+8192]
            0x90, 0x90, 0x90, 0xeb, 0xf0, // nop; nop; nop; jmp $+7
        ]);
        bytes[0x40] = 3;
        PeImage {
            bytes,
            image_base: BASE,
            size_of_image: 0x3000,
            sections: vec![
                Section {
                    name: ".text".into(),
                    virtual_address: 0x1000,
                    virtual_size: 0x40,
                    raw_size: 0x40,
                    raw_offset: 0,
                    characteristics: 0x6000_0020,
                },
                Section {
                    name: ".rdata".into(),
                    virtual_address: 0x2000,
                    virtual_size: 0x40,
                    raw_size: 0x40,
                    raw_offset: 0x40,
                    characteristics: 0x4000_0040,
                },
            ],
        }
    }

    fn graph() -> cfg::Graph {
        cfg::Graph {
            blocks: BTreeMap::from([(START, START + 7), (START + 7, START + 23)]),
            incoming: BTreeMap::from([(
                START + 7,
                BTreeSet::from([
                    cfg::Predecessor {
                        address: Some(START),
                        kind: cfg::Kind::Fallthrough,
                    },
                    cfg::Predecessor {
                        address: Some(START + 7),
                        kind: cfg::Kind::Branch,
                    },
                ]),
            )]),
            outgoing: BTreeMap::new(),
            unresolved_indirect: BTreeSet::new(),
        }
    }

    fn collect(image: &PeImage, listing: &Listing, graph: &cfg::Graph) -> (usize, String) {
        let mut manifest = String::new();
        let (count, _) = emit(
            image,
            listing,
            graph,
            find(image, listing),
            &mut InstructionInfoFactory::new(),
            &mut manifest,
            &mut String::new(),
        );
        (count, manifest)
    }

    #[test]
    fn patches_scale_one_image_base_only_after_cfg_and_byte_checks() {
        let image = image();
        let listing = listing(ASM);
        let (count, manifest) = collect(&image, &listing, &graph());
        assert_eq!(count, 1, "{manifest}");
        assert!(manifest.contains(&format!("rva-load64 {LOAD:X} {TARGET:X} 2000")));
        let (asm, _) = apply(ASM.as_bytes(), &manifest, Architecture::X64).unwrap();
        let asm = String::from_utf8(asm).unwrap();
        assert!(asm.contains("[RAX+R11*1+(IMAGEREL __recastasm_rva_140002000)]"));
        assert!(asm.contains("__recastasm_rva_140002000 LABEL BYTE\n"));
        for stale in [
            ASM.replace("R11*1+8192", "R9*1+8192"),
            ASM.replace("R11*1+8192", "R11*1+8193"),
            ASM.replace("BYTE 3", "BYTE 4"),
            ASM.replace("_RDATA", "_DATA"),
        ] {
            assert!(apply(stale.as_bytes(), &manifest, Architecture::X64).is_err());
        }
    }

    #[test]
    fn refuses_unproven_values_even_when_the_displacement_names_real_data() {
        let listing = listing(ASM);
        let mut image = image();
        let mut graph = graph();
        graph
            .incoming
            .get_mut(&(START + 7))
            .unwrap()
            .insert(cfg::Predecessor {
                address: None,
                kind: cfg::Kind::Branch,
            });
        assert_eq!(collect(&image, &listing, &graph).0, 0);
        graph
            .incoming
            .get_mut(&(START + 7))
            .unwrap()
            .retain(|p| p.address.is_some());
        graph.unresolved_indirect.insert(START + 7);
        assert_eq!(collect(&image, &listing, &graph).0, 0);
        graph.unresolved_indirect.clear();
        // The partial block before the first use is clean, but the backedge
        // reaches that use again after the now-clobbered R11.
        image.bytes[18..21].copy_from_slice(&[0x45, 0x31, 0xdb]); // xor R11D,R11D
        assert_eq!(collect(&image, &listing, &graph).0, 0);
        image.bytes[18..21].copy_from_slice(&[0x41, 0xff, 0xd2]); // call R10
        assert_eq!(collect(&image, &listing, &graph).0, 0);
        image.bytes[18..21].fill(0x90);
        image.bytes[2] = 0x0d; // lea R9,[__ImageBase], despite the listing
        assert_eq!(collect(&image, &listing, &graph).0, 0);
    }
}
