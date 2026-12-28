// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{Action, Candidate, Listing, PeImage, annotated, cfg, read_u32, section_at};
use crate::masm::listing::{masked_operand, rva_index_span, rva_table_span, switch_span};
use iced_x86::{FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, Register};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    path::Path,
};

pub(super) fn image_bytes(image: &PeImage, va: u64, len: usize) -> Option<&[u8]> {
    let section = section_at(image, va)?;
    let offset =
        usize::try_from(va - image.image_base - u64::from(section.virtual_address)).ok()?;
    let end = offset.checked_add(len)?;
    if end > section.raw_size as usize
        || (section.virtual_size != 0 && end > section.virtual_size as usize)
    {
        return None;
    }
    let base = section.raw_offset as usize;
    image.bytes.get(base + offset..base + end)
}

// Only fill isolated holes in a column of local, read-only, NUL-terminated names.
pub(super) fn string_column(image: &PeImage, listing: &Listing, site: u64, target: u64) -> bool {
    let Some(section) = section_at(image, target) else {
        return false;
    };
    if section.characteristics & 0xa000_0000 != 0 || !section.name.eq_ignore_ascii_case(".rdata") {
        return false;
    }
    let valid_string = |va: u64| {
        let Some(&end) = listing.strings.get(&va) else {
            return false;
        };
        let len = (end - va) as usize;
        if !(2..=128).contains(&len)
            || !section_at(image, va).is_some_and(|s| std::ptr::eq(s, section))
        {
            return false;
        }
        let Some(raw) = image_bytes(image, va, len + 1) else {
            return false;
        };
        raw[len] == 0
            && raw[..len]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
            && listing.bytes_match(va, raw) == Some(true)
    };
    if !valid_string(target) {
        return false;
    }
    (4..=64u64).step_by(4).any(|stride| {
        let Some(start) = site.checked_sub(2 * stride) else {
            return false;
        };
        if image_bytes(image, start, (4 * stride + 4) as usize).is_none() {
            return false;
        }
        let mut last = None;
        let mut ascending = None;
        for i in 0..5 {
            let pos = start + i * stride;
            let Some(value) = image_bytes(image, pos, 4)
                .and_then(|b| read_u32(b, 0))
                .map(u64::from)
            else {
                return false;
            };
            if i != 2
                && (listing.records.get(&pos).and_then(|r| r.symbolic) != Some(value)
                    || !valid_string(value))
            {
                return false;
            }
            if let Some(prev) = last {
                if !(1..=128).contains(&value.abs_diff(prev))
                    || ascending.is_some_and(|up| up != (value > prev))
                {
                    return false;
                }
                ascending = Some(value > prev);
            }
            last = Some(value);
        }
        true
    })
}

// MSVC x86: neg r; sbb r,r; not r; push a; and r,callback; push r; push b; call rel32.
// The AND selects null or a function. Ordinary immediate masks must stay literal.
fn callback(
    bytes: &[u8],
    start: u64,
    functions: &BTreeSet<u64>,
) -> Option<(&'static str, u64, usize)> {
    let r = bytes.get(1)?.checked_sub(0xd8)?;
    let reg = *["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"].get(r as usize)?;
    if r == 4
        || bytes.get(..6)? != [0xf7, 0xd8 + r, 0x1b, 0xc0 + r * 9, 0xf7, 0xd0 + r]
        || !(0x50..=0x57).contains(bytes.get(6)?)
    {
        return None;
    }
    let immediate = match bytes.get(7..)? {
        [0x25, ..] if r == 0 => 8, // AND EAX, imm32
        [0x81, modrm, ..] if *modrm == 0xe0 + r => 9,
        _ => return None,
    };
    let push = immediate + 4;
    if *bytes.get(push)? != 0x50 + r
        || !(0x50..=0x57).contains(bytes.get(push + 1)?)
        || *bytes.get(push + 2)? != 0xe8
    {
        return None;
    }
    let target = u64::from(read_u32(bytes, immediate)?);
    let callee = start
        .checked_add((push + 7) as u64)?
        .checked_add_signed(i64::from(read_u32(bytes, push + 3)? as i32))?;
    (functions.contains(&target) && functions.contains(&callee)).then_some((reg, target, immediate))
}

// Recover a misdecoded prefix only if a bounded dispatch and an intact
// symbolic suffix independently agree on the table's boundaries and targets.
pub(super) fn switches(
    image: &PeImage,
    listing: &Listing,
    functions: &BTreeSet<u64>,
    manifest: &mut String,
    report: &mut String,
) -> (usize, usize) {
    let mut repaired = BTreeSet::new();
    let mut reviewed = 0;
    for section in image.sections.iter().filter(|s| s.executable()) {
        let base = image.image_base + u64::from(section.virtual_address);
        let Some(code) = image_bytes(
            image,
            base,
            section.raw_size.min(section.virtual_size) as usize,
        ) else {
            continue;
        };
        for (i, b) in code
            .windows(16)
            .enumerate()
            .filter(|(_, b)| b[0] == 0x83 && b[3..5] == [0x0f, 0x87] && b[9..11] == [0xff, 0x24])
        {
            let reg = (b[11] >> 3) & 7;
            if reg == 4 || b[11] & 0xc7 != 0x85 || b[1] != 0xf8 + reg || !(3..128).contains(&b[2]) {
                continue;
            }
            let start = base + i as u64;
            let dispatch = start + 9;
            let table = u64::from(read_u32(b, 12).unwrap());
            let count = usize::from(b[2]) + 1;
            if table % 4 != 0
                || ![start, start + 3, dispatch, table]
                    .iter()
                    .all(|v| listing.instruction_addresses.contains(v))
                || repaired.contains(&table)
            {
                continue;
            }
            let Some(raw) = image_bytes(image, table, count * 4) else {
                continue;
            };
            let targets: Vec<_> = raw
                .chunks_exact(4)
                .map(|s| u64::from(read_u32(s, 0).unwrap()))
                .collect();
            let end = table + count as u64 * 4;
            let first = targets.iter().enumerate().position(|(j, _)| {
                listing
                    .records
                    .get(&(table + j as u64 * 4))
                    .is_some_and(|r| r.symbolic.is_some())
            });
            let Some(n) = first.filter(|&n| n > 0 && n + 2 <= count) else {
                continue;
            };
            let line = |va| {
                listing.text[listing.records[&va].offset..]
                    .lines()
                    .next()
                    .and_then(annotated)
                    .map(|(_, _, s)| s)
            };
            let reg = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"][reg as usize];
            if line(dispatch) != Some(format!("jmp DWORD PTR [{reg}*4+$L_{table:x}]").as_str())
                || line(start) != Some(format!("cmp {reg},{}", count - 1).as_str())
                || !line(start + 3).is_some_and(|s| s.starts_with("ja "))
            {
                continue;
            }
            let mut lines = listing.text[listing.records[&table].offset..]
                .split_inclusive('\n')
                .peekable();
            let head = lines.next().unwrap();
            let hash = switch_span(&mut lines, head, table, table + n as u64 * 4);
            let valid = targets.iter().enumerate().all(|(j, v)| {
                listing.instruction_addresses.contains(v)
                    && (dispatch + 7..table).contains(v)
                    && (j < n
                        || listing
                            .records
                            .get(&(table + j as u64 * 4))
                            .and_then(|r| r.symbolic)
                            == Some(*v))
            });
            let Some(hash) = hash.filter(|_| valid && functions.range(table..end).next().is_none())
            else {
                reviewed += 1;
                report.push_str(&format!("review-switch 0x{table:X} dispatch=0x{dispatch:X} entries={count} conflicting target, boundary or label\n"));
                continue;
            };
            manifest.push_str(&format!("switch32 {table:X} {hash:X}"));
            for v in &targets[..n] {
                manifest.push_str(&format!(" {v:X}"));
            }
            manifest.push('\n');
            repaired.insert(table);
            report.push_str(&format!("emit-switch 0x{table:X} dispatch=0x{dispatch:X} entries={count} repaired={n} intact={}\n",count-n));
        }
    }
    (repaired.len(), reviewed)
}

// The compiler emits CMP/JA, CDQE, MOV ECX,[R11+RAX*4+rva], ADD RCX,R11,
// JMP RCX. Only recover tables the printer explicitly reports as missed.
fn bounded_rva_dispatch(code: &[u8]) -> Option<(usize, u32, usize, i64)> {
    if code.get(..2)? != [0x83, 0xf8] || !(1..=127).contains(code.get(2)?) {
        return None;
    }
    let count = usize::from(code[2]) + 1;
    let (after_guard, skip) = match code.get(3..)? {
        [0x77, displacement, ..] => (5, i64::from(*displacement as i8)),
        [0x0f, 0x87, a, b, c, d, ..] => (9, i64::from(i32::from_le_bytes([*a, *b, *c, *d]))),
        _ => return None,
    };
    let load = after_guard + 2;
    if code.get(after_guard..load + 4)? != [0x48, 0x98, 0x41, 0x8b, 0x8c, 0x83]
        || code.get(load + 8..load + 13)? != [0x49, 0x03, 0xcb, 0xff, 0xe1]
    {
        return None;
    }
    let rva = read_u32(code, load + 4)?;
    (rva % 4 == 0 && rva <= i32::MAX as u32).then_some((
        load,
        rva,
        count,
        after_guard as i64 + skip,
    ))
}

pub(super) fn line(listing: &Listing, va: u64) -> Option<&str> {
    let record = listing.records.get(&va)?;
    annotated(listing.text[record.offset..].lines().next()?).map(|(_, _, body)| body.trim_end())
}

pub(super) fn has_image_base(
    image: &PeImage,
    listing: &Listing,
    graph: &cfg::Graph,
    scope: &Range<u64>,
    site: u64,
    register: Register,
    info: &mut InstructionInfoFactory,
) -> Result<(), String> {
    let start = graph
        .block_start(site)
        .ok_or_else(|| format!("no code block at 0x{site:X}"))?;
    let mut todo = vec![(start, Some(site))];
    let mut seen = BTreeSet::new();
    let mut defined = false;
    let nonvolatile = matches!(
        register,
        Register::RBX
            | Register::RBP
            | Register::RSI
            | Register::RDI
            | Register::R12
            | Register::R13
            | Register::R14
            | Register::R15
    );
    let definition = format!("lea {register:?},QWORD PTR [__ImageBase]");
    'path: while let Some((block, stop)) = todo.pop() {
        // A loop can revisit the use's own block. In that case the tail of
        // the block (including the use itself) can reach the next iteration.
        if !seen.insert((block, stop)) {
            continue;
        }
        if !scope.contains(&block) || graph.blocks.get(&block).is_none_or(|&end| end > scope.end) {
            return Err(format!("code block outside the procedure at 0x{block:X}"));
        }
        let code = graph
            .instructions(image, block)
            .ok_or_else(|| format!("invalid code block at 0x{block:X}"))?;
        let end = match stop {
            Some(va) => code
                .iter()
                .position(|ins| ins.ip() == va)
                .ok_or_else(|| format!("0x{va:X} is not an instruction boundary"))?,
            None => code.len(),
        };
        for ins in code[..end].iter().rev() {
            let va = ins.ip();
            if !nonvolatile
                && matches!(
                    ins.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                )
            {
                return Err(format!("reachable call at 0x{va:X}"));
            }
            if !info.info(ins).used_registers().iter().any(|reg| {
                reg.register().full_register() == register
                    && matches!(
                        reg.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
            }) {
                continue;
            }
            if ins.mnemonic() == Mnemonic::Lea
                && ins.op0_register() == register
                && ins.is_ip_rel_memory_operand()
                && ins.ip_rel_memory_address() == image.image_base
                && line(listing, va) == Some(definition.as_str())
            {
                defined = true;
                continue 'path;
            }
            return Err(format!("unverified {register:?} definition at 0x{va:X}"));
        }
        let Some(preds) = graph.incoming.get(&block).filter(|p| !p.is_empty()) else {
            return Err(format!("no predecessor for 0x{block:X}"));
        };
        if block == scope.start || listing.procedures.contains(&block) {
            return Err(format!("{register:?} is live across entry at 0x{block:X}"));
        }
        for pred in preds {
            match pred {
                cfg::Predecessor {
                    address: Some(previous),
                    kind: cfg::Kind::Branch | cfg::Kind::Fallthrough,
                } if scope.contains(previous) => todo.push((*previous, None)),
                _ => {
                    return Err(format!(
                        "non-local or non-branch predecessor of 0x{block:X}"
                    ));
                }
            }
        }
    }
    defined
        .then_some(())
        .ok_or_else(|| "no verified image-base definition".into())
}

// CMP ECX,limit; JA default; MOVSXD RCX,ECX; MOVZX ECX,[R11+RCX+indices];
// MOV EDX,[R11+RCX*4+table]; ADD RDX,R11; JMP RDX.
fn indexed_rva_dispatch(raw: &[u8]) -> Option<(usize, usize, u32, u32, usize, i64)> {
    let (cmp, limit) = match raw {
        [0x83, 0xf9, n, ..] if *n <= 127 => (3, u32::from(*n)),
        [0x81, 0xf9, ..] => (6, read_u32(raw, 2)?),
        _ => return None,
    };
    if !(1..=255).contains(&limit) {
        return None;
    }
    let (dispatch, skip) = match raw.get(cmp..)? {
        [0x77, n, ..] => (cmp + 2, i64::from(*n as i8)),
        [0x0f, 0x87, ..] => (cmp + 6, i64::from(read_u32(raw, cmp + 2)? as i32)),
        _ => return None,
    };
    let index = dispatch + 3;
    let load = index + 9;
    if raw.get(dispatch..index + 5)? != [0x48, 0x63, 0xc9, 0x41, 0x0f, 0xb6, 0x8c, 0x0b]
        || raw.get(load..load + 4)? != [0x41, 0x8b, 0x94, 0x8b]
        || raw.get(load + 8..)? != [0x49, 0x03, 0xd3, 0xff, 0xe2]
    {
        return None;
    }
    let indices = read_u32(raw, index + 5)?;
    let rva = read_u32(raw, load + 4)?;
    (indices <= i32::MAX as u32 && rva <= i32::MAX as u32 && rva % 4 == 0).then_some((
        dispatch,
        load,
        rva,
        indices,
        (limit + 1) as usize,
        dispatch as i64 + skip,
    ))
}

struct RvaDispatch {
    scope: Range<u64>,
    guard: u64,
    start: u64,
    jump: u64,
    load: u64,
    rva: u32,
    table: u64,
    targets: Vec<u64>,
    index_load: Option<SwitchIndex>,
    hash: Option<u64>,
}

struct SwitchIndex {
    load: u64,
    address: u64,
    values: Vec<u8>,
    hash: u64,
}

pub(super) fn procedure_scope(image: &PeImage, listing: &Listing, site: u64) -> Option<Range<u64>> {
    let &entry = listing.procedures.range(..=site).next_back()?;
    let section = section_at(image, site)?;
    if !section.executable() || !std::ptr::eq(section, section_at(image, entry)?) {
        return None;
    }
    let section_end =
        image.image_base + u64::from(section.virtual_address) + u64::from(section.virtual_size);
    let end = listing
        .procedures
        .range(site + 1..)
        .next()
        .copied()
        .unwrap_or(section_end)
        .min(section_end);
    (site < end).then_some(entry..end)
}

fn rva_dispatch(
    image: &PeImage,
    listing: &Listing,
    jump: u64,
    operand: &str,
) -> Option<RvaDispatch> {
    if !listing.instruction_addresses.contains(&jump) {
        return None;
    }
    let scope = procedure_scope(image, listing, jump)?;
    let (guard, start, load, rva, count, skip, index_load) = match operand {
        "jmp RCX" => [18, 22].into_iter().find_map(|distance| {
            let guard = jump.checked_sub(distance)?;
            let raw = image_bytes(image, guard, (jump - guard + 2) as usize)?;
            let (load, rva, count, skip) = bounded_rva_dispatch(raw)?;
            (guard + load as u64 + 11 == jump
                && line(listing, guard) == Some(format!("cmp EAX,{}", count - 1).as_str())
                && line(listing, guard + load as u64)
                    == Some(format!("mov ECX,DWORD PTR [R11+RAX*4+{rva}]").as_str())
                && line(listing, jump - 3) == Some("add RCX,R11"))
            .then_some((
                guard,
                guard + load as u64 - 2,
                guard + load as u64,
                rva,
                count,
                skip,
                None,
            ))
        })?,
        "jmp RDX" => [28, 31, 32, 35].into_iter().find_map(|distance| {
            let guard = jump.checked_sub(distance)?;
            let raw = image_bytes(image, guard, (distance + 2) as usize)?;
            let (dispatch, load, rva, indices, count, skip) = indexed_rva_dispatch(raw)?;
            let site = guard + dispatch as u64 + 3;
            let indices_va = image.image_base + u64::from(indices);
            let raw = image_bytes(image, indices_va, count)?;
            let target_count = usize::from(*raw.iter().max()?) + 1;
            let table = image.image_base + u64::from(rva);
            let offset = listing.records.get(&indices_va)?.offset;
            let hash = rva_index_span(
                listing.text[offset..].lines(),
                indices_va,
                table,
                target_count,
                count,
                Some(raw),
            )?;
            (guard + load as u64 + 11 == jump
                && (2..=128).contains(&target_count)
                && (table + target_count as u64 * 4..scope.end).contains(&indices_va)
                && indices_va.checked_add(count as u64)? <= scope.end
                && listing
                    .instruction_addresses
                    .range(indices_va..indices_va + count as u64)
                    .next()
                    .is_none()
                && line(listing, guard) == Some(format!("cmp ECX,{}", count - 1).as_str())
                && line(listing, site)
                    == Some(format!("movzx ECX,BYTE PTR [R11+RCX*1+{indices}]").as_str())
                && line(listing, guard + load as u64)
                    == Some(format!("mov EDX,DWORD PTR [R11+RCX*4+{rva}]").as_str())
                && line(listing, jump - 3) == Some("add RDX,R11"))
            .then_some((
                guard,
                guard + dispatch as u64,
                guard + load as u64,
                rva,
                target_count,
                skip,
                Some(SwitchIndex {
                    load: site,
                    address: indices_va,
                    values: raw.to_vec(),
                    hash,
                }),
            ))
        })?,
        _ => return None,
    };
    let table = image.image_base + u64::from(rva);
    let end = table + count as u64 * 4;
    let default = guard.checked_add_signed(skip)?;
    if !scope.contains(&guard)
        || !(jump + 2..scope.end).contains(&table)
        || end > scope.end
        || !(jump + 2..table).contains(&default)
        || !listing.instruction_addresses.contains(&default)
        || listing
            .instruction_addresses
            .range(table..end)
            .next()
            .is_some()
        || listing.procedures.range(table..end).next().is_some()
    {
        return None;
    }
    let raw = image_bytes(image, table, count * 4)?;
    let targets: Vec<_> = raw
        .chunks_exact(4)
        .map(|entry| image.image_base + u64::from(read_u32(entry, 0).unwrap()))
        .collect();
    if !targets
        .iter()
        .all(|va| (scope.start..table).contains(va) && listing.instruction_addresses.contains(va))
        || !targets.windows(2).any(|w| w[0] != w[1])
    {
        return None;
    }
    let record = listing.records.get(&table)?;
    let mut lines = listing.text[record.offset..]
        .split_inclusive('\n')
        .peekable();
    let head = lines.next()?;
    let hash =
        rva_table_span(&mut lines, head, table, image.image_base, &targets).map(|(hash, _)| hash);
    Some(RvaDispatch {
        scope,
        guard,
        start,
        jump,
        load,
        rva,
        table,
        targets,
        index_load,
        hash,
    })
}

fn complete_dispatch_edges(image: &PeImage, graph: &mut cfg::Graph, d: &RvaDispatch) -> bool {
    let Some(guard_block) = graph.block_start(d.guard) else {
        return false;
    };
    if graph.blocks.get(&d.start) != Some(&(d.jump + 2))
        || graph.blocks.get(&guard_block) != Some(&d.start)
        || !graph
            .instructions(image, guard_block)
            .is_some_and(|code| code.iter().any(|i| i.ip() == d.guard))
        || !graph.incoming.get(&d.start).is_some_and(|preds| {
            preds.len() == 1
                && preds.contains(&cfg::Predecessor {
                    address: Some(guard_block),
                    kind: cfg::Kind::Fallthrough,
                })
        })
        || !graph.unresolved_indirect.contains(&d.start)
    {
        return false;
    }
    let targets: BTreeSet<_> = if let Some(index) = &d.index_load {
        index
            .values
            .iter()
            .map(|i| d.targets[usize::from(*i)])
            .collect()
    } else {
        d.targets.iter().copied().collect()
    };
    if !targets
        .iter()
        .all(|target| graph.blocks.contains_key(target))
    {
        return false;
    }
    graph.unresolved_indirect.remove(&d.start);
    for target in targets {
        graph
            .incoming
            .entry(target)
            .or_default()
            .insert(cfg::Predecessor {
                address: Some(d.start),
                kind: cfg::Kind::Branch,
            });
    }
    true
}

pub(super) fn switches64(
    image: &PeImage,
    listing: &Listing,
    gtirb: Option<&Path>,
    manifest: &mut String,
    report: &mut String,
) -> Result<(usize, usize), String> {
    use std::fmt::Write;

    let mut scopes = BTreeMap::<u64, (Range<u64>, Vec<RvaDispatch>)>::new();
    let marker = "; missed_jump_table";
    for (offset, _) in listing.text.match_indices(marker) {
        let tail = &listing.text[offset + marker.len()..];
        let Some((jump, _, body)) = tail
            .strip_prefix('\n')
            .or_else(|| tail.strip_prefix("\r\n"))
            .and_then(|tail| tail.lines().next())
            .and_then(annotated)
        else {
            continue;
        };
        if let Some(d) = rva_dispatch(image, listing, jump, body.trim_end()) {
            scopes
                .entry(d.scope.start)
                .or_insert_with(|| (d.scope.clone(), Vec::new()))
                .1
                .push(d);
        }
    }
    let loads = super::rva::find(image, listing);
    if scopes.is_empty() && loads.is_empty() {
        return Ok((0, 0));
    }
    let Some(path) = gtirb else {
        writeln!(
            report,
            "review-rva64: matching GTIRB is required for CFG verification"
        )
        .unwrap();
        return Ok((
            0,
            scopes.values().map(|(_, ds)| ds.len()).sum::<usize>()
                + loads.values().map(|(_, ls)| ls.len()).sum::<usize>(),
        ));
    };
    let ranges: Vec<_> = scopes
        .values()
        .map(|(scope, _)| scope.clone())
        .chain(loads.values().map(|(scope, _)| scope.clone()))
        .map(|range| (range.start, range))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect();
    let mut graph = cfg::load(path, image, &ranges)?;
    let mut repaired = BTreeSet::new();
    let mut reviewed = 0;
    let mut info = InstructionInfoFactory::new();
    for (scope, dispatches) in scopes.values() {
        // The new edges are hypotheses until every local dispatch that depends
        // on them has a proven base. Reject the whole group on any ambiguity.
        let mut failure = None;
        for d in dispatches {
            if !complete_dispatch_edges(image, &mut graph, d) {
                failure = Some(format!("unverified dispatch block at 0x{:X}", d.start));
                break;
            }
        }
        if failure.is_none() {
            failure = graph
                .unresolved_indirect
                .range(scope.clone())
                .next()
                .map(|va| format!("unresolved indirect branch at 0x{va:X}"));
        }
        if failure.is_none() {
            failure = dispatches.iter().find_map(|d| {
                has_image_base(
                    image,
                    listing,
                    &graph,
                    scope,
                    d.start,
                    Register::R11,
                    &mut info,
                )
                .err()
            });
        }
        if failure.is_some() {
            for d in dispatches {
                graph.unresolved_indirect.insert(d.start);
            }
        }
        for d in dispatches {
            let (load, table, rva, jump) = (d.load, d.table, d.rva, d.jump);
            let reason = failure.as_deref().or_else(|| {
                if d.hash.is_none() || !repaired.insert(table) {
                    Some("conflicting table bytes, label or boundary")
                } else {
                    None
                }
            });
            if let Some(reason) = reason {
                graph.unresolved_indirect.insert(d.start);
                reviewed += 1;
                writeln!(
                    report,
                    "review-switch64 0x{table:X} dispatch=0x{jump:X}: {reason}"
                )
                .unwrap();
                continue;
            }
            let hash = d.hash.unwrap();
            if let Some(index) = &d.index_load {
                write!(
                    manifest,
                    "switch64i {load:X} {table:X} {rva:X} {hash:X} {:X} {:X} {:X} {:X}",
                    index.load,
                    index.address,
                    index.values.len(),
                    index.hash
                )
                .unwrap();
            } else {
                write!(manifest, "switch64 {load:X} {table:X} {rva:X} {hash:X}").unwrap();
            }
            for va in &d.targets {
                write!(manifest, " {va:X}").unwrap();
            }
            manifest.push('\n');
            writeln!(
                report,
                "emit-switch64 0x{table:X} dispatch=0x{jump:X} entries={}",
                d.targets.len()
            )
            .unwrap();
        }
    }
    let (loads, load_reviews) =
        super::rva::emit(image, listing, &graph, loads, &mut info, manifest, report);
    Ok((repaired.len() + loads, reviewed + load_reviews))
}

pub(super) fn masked_callbacks<'a>(
    image: &'a PeImage,
    listing: &Listing,
    functions: &BTreeSet<u64>,
    out: &mut Vec<Candidate<'a>>,
) {
    for section in image.sections.iter().filter(|s| s.executable()) {
        let base = image.image_base + u64::from(section.virtual_address);
        let size = if section.virtual_size == 0 {
            section.raw_size
        } else {
            section.raw_size.min(section.virtual_size)
        };
        let Some(code) = image_bytes(image, base, size as usize) else {
            continue;
        };
        for (i, _) in code.windows(19).enumerate().filter(|(_, b)| b[0] == 0xf7) {
            let bytes = &code[i..];
            let start = base + i as u64;
            let site = start + 7;
            let Some((reg, target, immediate)) = callback(bytes, start, functions) else {
                continue;
            };
            let push = immediate + 4;
            if !listing.instruction_addresses.contains(&target)
                || ![0, 2, 4, 6, 7, push, push + 1, push + 2]
                    .iter()
                    .all(|&offset| {
                        listing
                            .instruction_addresses
                            .contains(&(start + offset as u64))
                    })
            {
                continue;
            }
            let record = &listing.records[&site];
            let operand = listing.text[record.offset..]
                .lines()
                .next()
                .and_then(annotated)
                .and_then(|(_, _, body)| masked_operand(body));
            if operand != Some((reg, target)) {
                continue;
            }
            out.push(Candidate {
                site,
                target,
                section: &section.name,
                source_line: Some(record.line),
                original_bytes: &bytes[immediate..push],
                source_bytes_match: true,
                symbolic: false,
                evidence: None,
                action: Action::EmitMasked,
                level: super::candidates::EvidenceLevel::Strong,
                reason: "verified x86 conditional callback; callback and callee are known function entries",
                overlap_group: None,
                overlap_span: None,
                overlap_interpretations: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fixups,
        project::Architecture,
        scan::{Section, parse_listing},
    };

    #[test]
    fn masked_callback_requires_both_entries_and_same_register() {
        let mut b = [
            0xf7, 0xd9, 0x1b, 0xc9, 0xf7, 0xd1, 0x52, 0x81, 0xe1, 0x50, 0x10, 0x40, 0, 0x51, 0x56,
            0xe8, 0, 0, 0, 0,
        ];
        let functions = BTreeSet::from([0x401050, 0x401014]);
        assert_eq!(
            callback(&b, 0x401000, &functions),
            Some(("ECX", 0x401050, 9))
        );
        assert_eq!(callback(&b, 0x401000, &BTreeSet::from([0x401050])), None);
        b[13] = 0x52;
        assert_eq!(callback(&b, 0x401000, &functions), None);
        b[13] = 0x51;
        b[9..13].fill(0xff);
        assert_eq!(callback(&b, 0x401000, &functions), None);
    }

    #[test]
    fn recognizes_accumulator_encoding_and_rejects_an_unrelated_mask() {
        let mut b = [
            0xf7, 0xd8, 0x1b, 0xc0, 0xf7, 0xd0, 0x52, 0x25, 0x50, 0x10, 0x40, 0, 0x50, 0x56, 0xe8,
            1, 0, 0, 0,
        ];
        let functions = BTreeSet::from([0x401050, 0x401014]);
        assert_eq!(
            callback(&b, 0x401000, &functions),
            Some(("EAX", 0x401050, 8))
        );
        assert_eq!(masked_operand("and EAX,4198480"), Some(("EAX", 0x401050)));
        assert_eq!(callback(&b[..18], 0x401000, &functions), None);
        b[12] = 0x51;
        assert_eq!(callback(&b, 0x401000, &functions), None);
    }

    #[test]
    fn bounded_switch_preserves_suffix_and_rejects_stale_span() {
        let mut bytes = vec![0u8; 0x60];
        bytes[..16].copy_from_slice(&[
            0x83, 0xf8, 3, 0x0f, 0x87, 7, 0, 0, 0, 0xff, 0x24, 0x85, 0x40, 0x10, 0x40, 0,
        ]);
        for (i, v) in [0x401010u32, 0x401012, 0x401014, 0x401017]
            .iter()
            .enumerate()
        {
            bytes[0x40 + i * 4..0x44 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        let image = PeImage {
            bytes,
            image_base: 0x400000,
            size_of_image: 0x2000,
            sections: vec![Section {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x60,
                raw_size: 0x60,
                raw_offset: 0,
                characteristics: 0x60000020,
            }],
        };
        let path =
            std::env::temp_dir().join(format!("recastasm-switch-{}.asm", std::process::id()));
        let text = "_TEXT SEGMENT\n401000: cmp EAX,3\n401003: ja $L_401017\n401009: jmp DWORD PTR [EAX*4+$L_401040]\n\
            401010: ret\n401012: ret\n401014: ret\n401017: ret\n$L_401040::\n401040: adc BYTE PTR [EAX],DL\n401044: adc DL,BYTE PTR [EAX]\n\
            401048: DWORD $L_401014\n40104c: DWORD $L_401017\n_TEXT ENDS\n";
        std::fs::write(&path, text).unwrap();
        let listing = parse_listing(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        let mut manifest = String::new();
        assert_eq!(
            switches(
                &image,
                &listing,
                &BTreeSet::new(),
                &mut manifest,
                &mut String::new()
            ),
            (1, 0)
        );
        let asm = fixups::apply(text.as_bytes(), &manifest, Architecture::X86)
            .unwrap()
            .0;
        let asm = String::from_utf8(asm).unwrap();
        assert!(asm.contains("DWORD __recastasm_va_401012\nDWORD $L_401014"));
        for stale in [
            text.replace("401044:", "inner::\n401044:"),
            text.replace("adc", "mov"),
        ] {
            assert!(fixups::apply(stale.as_bytes(), &manifest, Architecture::X86).is_err());
        }
        assert_eq!(
            switches(
                &image,
                &listing,
                &BTreeSet::from([0x401044]),
                &mut String::new(),
                &mut String::new()
            ),
            (0, 1)
        );
    }

    #[test]
    fn bounded_x64_switch_relocates_load_and_table_together() {
        let base = 0x140000000;
        let mut bytes = vec![0xcc; 0x60];
        bytes[..7].copy_from_slice(&[0x4c, 0x8d, 0x1d, 0xf9, 0xef, 0xff, 0xff]);
        bytes[7..27].copy_from_slice(&[
            0x83, 0xf8, 1, 0x77, 16, 0x48, 0x98, 0x41, 0x8b, 0x8c, 0x83, 0x40, 0x10, 0, 0, 0x49,
            0x03, 0xcb, 0xff, 0xe1,
        ]);
        bytes[27..29].fill(0xc3);
        bytes[0x40..0x48].copy_from_slice(&[0x1b, 0x10, 0, 0, 0x1c, 0x10, 0, 0]);
        let mut image = PeImage {
            bytes,
            image_base: base,
            size_of_image: 0x2000,
            sections: vec![Section {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x60,
                raw_size: 0x60,
                raw_offset: 0,
                characteristics: 0x60000020,
            }],
        };
        let text = "_TEXT SEGMENT\nFUN_140001000 PROC\n\
            140001000: lea R11,QWORD PTR [__ImageBase]\n\
            140001007: cmp EAX,1\n14000100a: ja $L_14000101c\n\
            14000100c: cdqe\n14000100e: mov ECX,DWORD PTR [R11+RAX*4+4160]\n\
            140001016: add RCX,R11\n; missed_jump_table\n140001019: jmp RCX\n\
            14000101b: ret\n$L_14000101c::\n14000101c: ret\nFUN_140001000 ENDP\n\
            140001040: BYTE 01bH\n140001041: BYTE 010H\n140001042: BYTE 0\n140001043: BYTE 0\n\
            140001044: BYTE 01cH\n140001045: BYTE 010H\n140001046: BYTE 0\n140001047: BYTE 0\n\
            \n$L_140001048::\n140001048: BYTE 090H\n_TEXT ENDS\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("switch64.asm");
        std::fs::write(&path, text).unwrap();
        let listing = parse_listing(&path).unwrap();
        let dispatch = rva_dispatch(&image, &listing, base + 0x1019, "jmp RCX").unwrap();
        let guard = base + 0x1000;
        let mut graph = cfg::Graph {
            blocks: BTreeMap::from([
                (guard, dispatch.start),
                (dispatch.start, base + 0x101b),
                (base + 0x101b, base + 0x101c),
                (base + 0x101c, base + 0x101d),
            ]),
            incoming: BTreeMap::from([(
                dispatch.start,
                BTreeSet::from([cfg::Predecessor {
                    address: Some(guard),
                    kind: cfg::Kind::Fallthrough,
                }]),
            )]),
            outgoing: BTreeMap::new(),
            unresolved_indirect: BTreeSet::from([dispatch.start]),
        };
        assert!(complete_dispatch_edges(&image, &mut graph, &dispatch));
        let mut info = InstructionInfoFactory::new();
        assert!(
            has_image_base(
                &image,
                &listing,
                &graph,
                &dispatch.scope,
                dispatch.start,
                Register::R11,
                &mut info
            )
            .is_ok()
        );
        let mut manifest = format!(
            "switch64 {:X} {:X} {:X} {:X}",
            dispatch.load,
            dispatch.table,
            dispatch.rva,
            dispatch.hash.unwrap()
        );
        for target in dispatch.targets {
            manifest.push_str(&format!(" {target:X}"));
        }
        let asm = fixups::apply(text.as_bytes(), &manifest, Architecture::X64)
            .unwrap()
            .0;
        let asm = String::from_utf8(asm).unwrap();
        assert!(asm.contains("[R11+RAX*4+(IMAGEREL __recastasm_table_140001040)]"));
        assert!(asm.contains("DWORD IMAGEREL __recastasm_va_14000101C"));
        for stale in [
            text.replace("4160]", "4156]"),
            text.replace("BYTE 01bH", "BYTE 01aH"),
            text.replace("140001047: BYTE 0", "140001047: DWORD 0"),
            text.replace("140001047: BYTE 0", "140001047: nop"),
        ] {
            assert!(fixups::apply(stale.as_bytes(), &manifest, Architecture::X64).is_err());
        }
        image.bytes[2] = 0x0d; // The LEA no longer defines R11.
        assert!(
            has_image_base(
                &image,
                &listing,
                &graph,
                &dispatch.scope,
                dispatch.start,
                Register::R11,
                &mut info
            )
            .is_err()
        );
    }
}
