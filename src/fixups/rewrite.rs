// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{collections::BTreeSet, iter::Peekable, str::SplitInclusive};

use crate::{
    masm::listing::{
        hex, masked_operand, radix_operand, rva_displacement, rva_fingerprint, rva_index_span,
        rva_table_span, switch_span, verify_pointer_bytes,
    },
    project::Architecture,
};

use super::{manifest::Fixup, tls_symbol};

pub(super) struct RewriteLine<'a> {
    pub(super) raw_line: &'a str,
    pub(super) address: u64,
    pub(super) prefix: &'a str,
    pub(super) body: &'a str,
    pub(super) ending: &'a str,
    pub(super) code: bool,
    pub(super) data: bool,
}

pub(super) fn rewrite<'a>(
    output: &mut String,
    lines: &mut Peekable<SplitInclusive<'a, char>>,
    row: RewriteLine<'a>,
    fixup: Option<Fixup>,
    arch: Architecture,
    targets: &BTreeSet<u64>,
) -> Result<(), String> {
    let RewriteLine {
        raw_line,
        address,
        prefix,
        body,
        ending,
        code,
        data,
    } = row;
    match fixup {
        None => {
            output.push_str(prefix);
            if let Some((start, end, target)) = crate::masm::numeric_branch(body).filter(|_| code) {
                output.push_str(&body[..start]);
                output.push_str(&format!("__recastasm_va_{target:X}"));
                output.push_str(&body[end..]);
            } else {
                output.push_str(body);
            }
        }
        Some(Fixup::Switch32(hash, entries)) if code => {
            let end = address + entries.len() as u64 * 4;
            if targets.range(address..end).next().is_some()
                || switch_span(lines, raw_line, address, end) != Some(hash)
            {
                return Err(format!("mismatched jump table at 0x{address:X}"));
            }
            for (index, target) in entries.iter().enumerate() {
                if index != 0 {
                    output.push_str(ending);
                }
                output.push_str(&format!("          DWORD __recastasm_va_{target:X}"));
            }
        }
        Some(Fixup::SwitchLoad64 {
            table,
            rva,
            indexed,
        }) if code => {
            let operands = if indexed {
                "mov EDX,DWORD PTR [R11+RCX*4+"
            } else {
                "mov ECX,DWORD PTR [R11+RAX*4+"
            };
            if body.trim_end() != format!("{operands}{rva}]") {
                return Err(format!("mismatched jump table load at 0x{address:X}"));
            }
            output.push_str(prefix);
            output.push_str(&format!(
                "{operands}(IMAGEREL __recastasm_table_{table:X})]"
            ));
        }
        Some(Fixup::SwitchIndexLoad64 { table, rva }) if code => {
            let operands = "movzx ECX,BYTE PTR [R11+RCX*1+";
            if body.trim_end() != format!("{operands}{rva}]") {
                return Err(format!("mismatched jump index load at 0x{address:X}"));
            }
            output.push_str(prefix);
            output.push_str(&format!(
                "{operands}(IMAGEREL __recastasm_table_{table:X})]"
            ));
        }
        Some(Fixup::SwitchIndex64 {
            count,
            table,
            entries,
            hash,
        }) if code => {
            if rva_index_span(
                std::iter::once(raw_line).chain(lines.clone()),
                address,
                table,
                entries,
                count,
                None,
            ) != Some(hash)
            {
                return Err(format!("mismatched jump index data at 0x{address:X}"));
            }
            output.push_str(&format!("__recastasm_table_{address:X} LABEL BYTE{ending}"));
            output.push_str(prefix);
            output.push_str(body);
        }
        Some(Fixup::Switch64 {
            hash,
            base,
            entries,
        }) if code => {
            let end = address + entries.len() as u64 * 4;
            let Some((_, labels)) = rva_table_span(lines, raw_line, address, base, &entries)
                .filter(|(actual, _)| {
                    *actual == hash && targets.range(address..end).next().is_none()
                })
            else {
                return Err(format!("mismatched jump table at 0x{address:X}"));
            };
            let mut labels = labels.into_iter().peekable();
            output.push_str(&format!("__recastasm_table_{address:X} LABEL BYTE"));
            for (index, target) in entries.into_iter().enumerate() {
                output.push_str(ending);
                if let Some((_, label)) = labels.next_if(|(offset, _)| *offset == index) {
                    output.push_str(&format!("{label} LABEL BYTE{ending}"));
                }
                output.push_str(&format!(
                    "          DWORD IMAGEREL __recastasm_va_{target:X}"
                ));
            }
        }
        Some(Fixup::RttiField64 { target, rva }) if data => {
            verify_pointer_bytes(lines, address, body, u64::from(rva), 4)?;
            output.push_str(prefix);
            output.push_str(&format!("DWORD IMAGEREL __recastasm_rva_{target:X}"));
        }
        Some(Fixup::RvaLoad64 {
            target, rva, hash, ..
        }) if code => {
            let (disp, _) = rva_displacement(body)
                .filter(|(_, n)| *n == rva && rva_fingerprint(body) == hash)
                .ok_or_else(|| format!("mismatched RVA load at 0x{address:X}"))?;
            output.push_str(prefix);
            output.push_str(&body[..disp.start]);
            output.push_str(&format!("(IMAGEREL __recastasm_rva_{target:X})"));
            output.push_str(&body[disp.end..]);
        }
        Some(Fixup::Masked32(target)) if code => {
            let (reg, _) = masked_operand(body)
                .filter(|(_, imm)| *imm == u64::from(target))
                .ok_or_else(|| format!("expected masked address at 0x{address:X}"))?;
            output.push_str(prefix);
            output.push_str(&format!("and {reg},OFFSET __recastasm_va_{target:X}"));
        }
        Some(Fixup::Radix32(value)) if code => {
            let (left, _) = radix_operand(body)
                .filter(|(_, actual)| *actual == value)
                .ok_or_else(|| format!("expected radix constant at 0x{address:X}"))?;
            output.push_str(prefix);
            output.push_str(&format!("{left},{value}"));
        }
        Some(Fixup::Pointer32(target) | Fixup::String32(target)) if data => {
            verify_pointer_bytes(lines, address, body, u64::from(target), 4)?;
            output.push_str(prefix);
            output.push_str(&format!("DWORD __recastasm_va_{target:X}"));
        }
        Some(Fixup::Pointer64(target)) if data => {
            verify_pointer_bytes(lines, address, body, target, 8)?;
            output.push_str(prefix);
            output.push_str(&format!("QWORD __recastasm_va_{target:X}"));
        }
        Some(Fixup::Literal32(value)) if data => {
            verify_literal(body, value as u64, "DWORD", address)?;
            output.push_str(prefix);
            output.push_str(&format!("DWORD 0{value:X}h"));
        }
        Some(Fixup::Literal64(value)) if data => {
            verify_literal(body, value, "QWORD", address)?;
            output.push_str(prefix);
            output.push_str(&format!("QWORD 0{value:X}h"));
        }
        Some(Fixup::TlsDirectory)
            if data
                && body.split_ascii_whitespace().next()
                    == Some(if arch == Architecture::X86 {
                        "DWORD"
                    } else {
                        "QWORD"
                    }) =>
        {
            let tls_label = tls_symbol(arch);
            output.push_str(&format!("PUBLIC {tls_label}\n{tls_label} LABEL BYTE\n"));
            output.push_str(prefix);
            output.push_str(body);
        }
        Some(_) => return Err(format!("unexpected directive for fixup at 0x{address:X}")),
    }
    Ok(())
}

pub(super) fn verify_literal(
    body: &str,
    value: u64,
    directive: &str,
    address: u64,
) -> Result<(), String> {
    let mut parts = body.split_ascii_whitespace();
    let actual = parts.next().unwrap_or_default();
    let symbol = parts.next().unwrap_or_default();
    let encoded = symbol
        .strip_prefix("$L_")
        .or_else(|| symbol.strip_prefix("FUN_"))
        .and_then(hex);
    if !actual.eq_ignore_ascii_case(directive) || parts.next().is_some() || encoded != Some(value) {
        return Err(format!(
            "expected {directive} symbol with original value 0x{value:X} at 0x{address:X}"
        ));
    }
    Ok(())
}
