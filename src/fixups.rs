// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use crate::{
    masm::listing::{
        annotated, hex, is_instruction, raw_data, rva_data, rva_fingerprint, verify_pointer_bytes,
    },
    project::Architecture,
    scan::{GuardPlan, UnwindPlan},
};

mod manifest;
mod rewrite;

use manifest::{AddressFixups, Fixup, parse};
use rewrite::{RewriteLine, rewrite, verify_literal};

pub(crate) fn tls_symbol(arch: Architecture) -> &'static str {
    match arch {
        Architecture::X86 => "__tls_used",
        Architecture::X64 => "_tls_used",
    }
}

pub fn apply(
    source: &[u8],
    manifest: &str,
    arch: Architecture,
) -> Result<(Vec<u8>, usize), String> {
    apply_with_metadata(source, manifest, arch, None, None)
}

pub(crate) fn apply_with_metadata(
    source: &[u8],
    manifest: &str,
    arch: Architecture,
    unwind: Option<&UnwindPlan>,
    guard: Option<&GuardPlan>,
) -> Result<(Vec<u8>, usize), String> {
    let AddressFixups {
        sites: mut fixes,
        anchors: rva_anchors,
    } = parse(manifest, arch)?;
    let count = fixes.len() + rva_anchors.len();
    let text = std::str::from_utf8(source).map_err(|_| "an address listing must be UTF-8 text")?;
    let mut targets: BTreeSet<_> = fixes
        .values()
        .filter_map(|fix| match fix {
            Fixup::Pointer32(va) | Fixup::Masked32(va) => Some(u64::from(*va)),
            Fixup::Pointer64(va) => Some(*va),
            _ => None,
        })
        .collect();
    for fix in fixes.values() {
        if let Fixup::Switch32(_, entries) | Fixup::Switch64 { entries, .. } = fix {
            targets.extend(entries);
        }
    }
    let mut in_text = false;
    for line in text.lines() {
        if let Some((site, _, body)) = annotated(line) {
            if in_text {
                if let Some((_, _, target)) = crate::masm::numeric_branch(body) {
                    // A verified switch span will replace these pseudo-instructions.
                    if !matches!(fixes.range(..=site).next_back(),
                        Some((&base, Fixup::Switch32(_, entries))) if site - base < entries.len() as u64 * 4)
                    {
                        targets.insert(target);
                    }
                }
            }
        } else {
            let mut words = line.split_ascii_whitespace();
            match (words.next(), words.next()) {
                (Some(name), Some(op)) if op.eq_ignore_ascii_case("SEGMENT") => {
                    in_text = name.eq_ignore_ascii_case("_TEXT");
                }
                (_, Some(op)) if op.eq_ignore_ascii_case("ENDS") => in_text = false,
                _ => {}
            }
        }
    }
    let string_targets: BTreeSet<_> = fixes
        .values()
        .filter_map(|fix| match fix {
            Fixup::String32(va) => Some(u64::from(*va)),
            _ => None,
        })
        .collect();
    let mut strings_found = BTreeSet::new();
    let mut found = BTreeSet::new();
    let mut rva_data_seen = BTreeSet::new();
    let mut output = String::with_capacity(source.len());
    let mut unwind_anchors = BTreeSet::new();
    let mut unwind_types = BTreeSet::new();
    let mut throw_rvas = BTreeSet::new();
    let mut unwind_emitted = false;
    let mut guard_config_seen = false;
    let mut guard_pointers_seen = BTreeSet::new();
    let mut guard_rows_seen = BTreeSet::new();
    let mut guard_targets_seen = BTreeSet::new();
    let mut guard_code_label = None;
    if unwind.is_some() {
        output.push_str("OPTION DOTNAME\n");
    }
    let mut lines = text.split_inclusive('\n').peekable();
    let mut segment = "";
    let mut segment_seen = false;
    let mut pending_anchor = false;
    let mut annotated_lines = 0;
    let mut has_tls_label = false;
    let patched_tls = fixes.values().any(|fix| matches!(fix, Fixup::TlsDirectory));
    let tls_label = tls_symbol(arch);
    while let Some(raw_line) = lines.next() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let ending = &raw_line[line.len()..];
        let trimmed = line.trim();
        if let Some(unwind) = unwind.filter(|_| trimmed.eq_ignore_ascii_case("END")) {
            if !segment.is_empty() || unwind_emitted {
                return Err("unexpected MASM END while emitting unwind records".into());
            }
            output.push_str(unwind.assembly());
            unwind_emitted = true;
        }
        if trimmed.ends_with("PROC") || trimmed.ends_with("::") {
            pending_anchor = true;
        }
        let mut words = line.split_ascii_whitespace();
        match (words.next(), words.next()) {
            (Some(name), Some(directive)) if directive.eq_ignore_ascii_case("SEGMENT") => {
                segment = name;
                segment_seen = false;
            }
            (Some(name), Some(directive)) if directive.eq_ignore_ascii_case("ENDS") => {
                if name.eq_ignore_ascii_case("_TEXT") {
                    if let Some(end) = unwind.and_then(UnwindPlan::text_end) {
                        if !unwind_anchors.insert(end) {
                            return Err(format!("ambiguous unwind boundary at 0x{end:X}"));
                        }
                        output.push_str(&format!("__recastasm_uw_{end:X} LABEL BYTE\n"));
                    }
                }
                segment = "";
                segment_seen = false;
                guard_code_label = None;
            }
            (Some(name), _) if name.trim_end_matches(':').eq_ignore_ascii_case(tls_label) => {
                has_tls_label = true;
            }
            (Some("PUBLIC"), Some(name)) if name.eq_ignore_ascii_case(tls_label) => {
                has_tls_label = true;
            }
            _ => {}
        }
        let Some((address, prefix, body)) = annotated(line).filter(|_| !segment.is_empty()) else {
            if !segment.is_empty()
                && let Some((label, width, comment)) = lines
                    .peek()
                    .and_then(|next| standalone_data_label(line, next))
            {
                output.push_str(&format!("{label} LABEL {width} ;{comment}{ending}"));
                pending_anchor = true;
                continue;
            }
            if guard.is_some() && segment.eq_ignore_ascii_case("_TEXT") {
                let mut words = trimmed.split_ascii_whitespace();
                if words.next().is_some_and(|name| name.ends_with(':'))
                    || matches!(words.next(), Some("PROC" | "LABEL"))
                {
                    guard_code_label.get_or_insert(output.len());
                }
            }
            output.push_str(raw_line);
            continue;
        };
        annotated_lines += 1;
        let code = segment.eq_ignore_ascii_case("_TEXT");
        let data = segment.eq_ignore_ascii_case("_DATA") || segment.eq_ignore_ascii_case("_RDATA");
        let label_start = guard_code_label.take();
        if let Some(guard) = guard {
            if code && guard.target(address) {
                if !is_instruction(body)
                    || guard_targets_seen
                        .last()
                        .is_some_and(|&prev| prev >= address)
                {
                    return Err(format!("invalid CFG code anchor at {address:#X}"));
                }
                guard_targets_seen.insert(address);
                // Align all aliases of the entry, not only the new GFID label.
                output.insert_str(label_start.unwrap_or(output.len()), "ALIGN 16\n");
                output.push_str(&format!("__recastasm_cfg_{address:X} LABEL BYTE\n"));
            }
            if address == guard.config {
                if guard_config_seen || !data || fixes.contains_key(&address) {
                    return Err(format!("invalid CFG load config anchor at {address:#X}"));
                }
                guard_config_seen = true;
                output
                    .push_str("ALIGN 8\nPUBLIC _load_config_used\n_load_config_used LABEL BYTE\n");
            }
            if let Some(&target) = guard
                .pointers
                .get(&address)
                .or_else(|| guard.slots.get(&address))
            {
                if code || fixes.contains_key(&address) || !guard_pointers_seen.insert(address) {
                    return Err(format!("conflicting CFG pointer at {address:#X}"));
                }
                verify_literal(body, target, "QWORD", address)?;
            }
        }
        if let Some(anchor) = rva_anchors.get(&address) {
            let valid = data
                && rva_fingerprint(body) == anchor.hash
                && (!anchor.load
                    || (segment.eq_ignore_ascii_case("_RDATA") && rva_data(body).is_some()));
            if !valid || !rva_data_seen.insert(address) {
                return Err(format!("mismatched RVA data anchor at 0x{address:X}"));
            }
            output.push_str(&format!("__recastasm_rva_{address:X} LABEL BYTE{ending}"));
        }
        if code && unwind.is_some_and(|plan| plan.anchors().contains(&address)) {
            if !unwind_anchors.insert(address) {
                return Err(format!("ambiguous unwind boundary at 0x{address:X}"));
            }
            output.push_str(&format!("__recastasm_uw_{address:X} LABEL BYTE\n"));
        }
        if data && unwind.is_some_and(|plan| plan.types().contains(&address)) {
            if !unwind_types.insert(address) {
                return Err(format!("ambiguous unwind type descriptor at 0x{address:X}"));
            }
            output.push_str(&format!("__recastasm_ut_{address:X} LABEL BYTE\n"));
        }
        let anchor = !segment_seen
            || pending_anchor
            || !prefix.trim().is_empty()
            || string_targets.contains(&address)
            || (code && targets.contains(&address));
        if anchor {
            output.push_str(&format!(
                "__recastasm_layout_{annotated_lines:06X}_{address:X} LABEL BYTE\n"
            ));
        }
        segment_seen = true;
        pending_anchor = false;
        if code && targets.contains(&address) && is_instruction(body) {
            if !found.insert(address) {
                return Err(format!("ambiguous code target at 0x{address:X}"));
            }
            output.push_str(&format!("__recastasm_va_{address:X}::\n"));
        }
        if data && string_targets.contains(&address) {
            let mut bytes = Vec::new();
            if raw_data(body, &mut bytes).is_none()
                || !body.contains('\'')
                || bytes.is_empty()
                || !strings_found.insert(address)
            {
                return Err(format!("expected unique string at 0x{address:X}"));
            }
            output.push_str(&format!("__recastasm_va_{address:X} LABEL BYTE\n"));
        }
        if let Some(&(rva, target, target_is_code)) =
            unwind.and_then(|p| p.throw_rvas().get(&address))
        {
            if !data || fixes.contains_key(&address) || !throw_rvas.insert(address) {
                return Err(format!("conflicting ThrowInfo fixup at 0x{address:X}"));
            }
            let end = address + 4;
            if unwind.is_some_and(|p| p.types().range(address + 1..end).next().is_some()) {
                return Err(format!(
                    "ThrowInfo fixup overlaps data label at 0x{address:X}"
                ));
            }
            verify_pointer_bytes(&mut lines, address, body, u64::from(rva), 4)?;
            let kind = if target_is_code { "uw" } else { "ut" };
            output.push_str(prefix);
            output.push_str(&format!(
                "DWORD IMAGEREL __recastasm_{kind}_{target:X}{ending}"
            ));
            continue;
        }
        if let Some((guard, rva)) =
            guard.and_then(|plan| plan.table_row(address).map(|rva| (plan, rva)))
        {
            if !data
                || fixes.range(address..address + 4).next().is_some()
                || !guard_rows_seen.insert(address)
            {
                return Err(format!("conflicting CFG table entry at {address:#X}"));
            }
            verify_pointer_bytes(&mut lines, address, body, u64::from(rva), 4)?;
            output.push_str(prefix);
            output.push_str(&format!(
                "DWORD IMAGEREL __recastasm_cfg_{:X}{ending}",
                guard.base + u64::from(rva)
            ));
            continue;
        }
        rewrite(
            &mut output,
            &mut lines,
            RewriteLine {
                raw_line,
                address,
                prefix,
                body,
                ending,
                code,
                data,
            },
            fixes.remove(&address),
            arch,
            &targets,
        )?;
        output.push_str(ending);
    }
    if annotated_lines == 0 {
        return Err("address fixups require a GTIRB-PPrinter debug MASM listing".into());
    }
    if let Some(address) = fixes.keys().next() {
        return Err(format!(
            "address 0x{address:X} is missing from the debug listing"
        ));
    }
    if let Some(address) = rva_anchors
        .keys()
        .find(|site| !rva_data_seen.contains(site))
    {
        return Err(format!(
            "RVA data anchor 0x{address:X} is missing from the debug listing"
        ));
    }
    if let Some(address) = string_targets.difference(&strings_found).next() {
        return Err(format!("missing string target at 0x{address:X}"));
    }
    if let Some(address) = targets.difference(&found).next() {
        return Err(format!(
            "code target 0x{address:X} is missing from the debug listing"
        ));
    }
    if has_tls_label && patched_tls {
        return Err(format!("the listing already defines {tls_label}"));
    }
    if let Some(unwind) = unwind {
        if !unwind_emitted {
            return Err("missing MASM END for the unwind directory".into());
        }
        if let Some(address) = unwind.anchors().difference(&unwind_anchors).next() {
            return Err(format!(
                "unwind boundary 0x{address:X} is missing from the code listing"
            ));
        }
        if let Some(address) = unwind.types().difference(&unwind_types).next() {
            return Err(format!(
                "unwind type descriptor 0x{address:X} is missing from the data listing"
            ));
        }
        if throw_rvas.len() != unwind.throw_rvas().len() {
            return Err("missing ThrowInfo fixups in the data listing".into());
        }
    }
    if let Some(guard) = guard {
        if !guard_config_seen {
            return Err("CFG load configuration anchor is missing from the listing".into());
        }
        if let Some(&site) = guard
            .pointers
            .keys()
            .chain(guard.slots.keys())
            .find(|site| !guard_pointers_seen.contains(site))
        {
            return Err(format!(
                "CFG pointer at {site:#X} is missing from the listing"
            ));
        }
        for (index, &rva) in guard.rows.iter().enumerate() {
            let site = guard.table + index as u64 * 4;
            let target = guard.base + u64::from(rva);
            if !guard_rows_seen.contains(&site) || !guard_targets_seen.contains(&target) {
                return Err(format!(
                    "CFG row at {site:#X} or its target {target:#X} is missing from the listing"
                ));
            }
        }
    }
    Ok((output.into_bytes(), count))
}

// The annotated printer can put a data label on a bare line before its
// declaration. Match the address before changing it into a typed alias.
fn standalone_data_label<'a>(
    line: &'a str,
    next: &str,
) -> Option<(&'a str, &'static str, &'a str)> {
    let (label, comment) = line.split_once(';')?;
    let label = label.trim();
    let expected = hex(label.strip_prefix("$L_")?)?;
    let (address, prefix, data) = annotated(next.trim_end())?;
    if expected != address || !prefix.trim().is_empty() {
        return None;
    }
    let width = match data
        .split_ascii_whitespace()
        .next()?
        .to_ascii_uppercase()
        .as_str()
    {
        "BYTE" | "DB" => "BYTE",
        "WORD" | "DW" => "WORD",
        "DWORD" | "DD" => "DWORD",
        "QWORD" | "DQ" => "QWORD",
        _ => return None,
    };
    Some((label, width, comment))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::masm::listing::{rva_index_span, rva_table_span};

    #[test]
    fn annotates_bare_printer_data_labels_only_at_matching_addresses() {
        let listing = b"_TEXT SEGMENT\n\
            $L_140001000 ; table entry\n\
            140001000: DWORD IMAGEREL $L_14000100C\n\
            $L_140001008 ; different address\n\
            140001004: BYTE 0\n\
            $L_140001009 ; not data\n\
            140001009: nop\n\
            $L_14000100C::\n\
            14000100C: ret\n\
            _TEXT ENDS\n";
        let (asm, _) = apply(listing, "", Architecture::X64).unwrap();
        let asm = String::from_utf8(asm).unwrap();
        assert!(asm.contains("$L_140001000 LABEL DWORD ; table entry"));
        assert!(asm.contains("DWORD IMAGEREL $L_14000100C"));
        assert!(asm.contains("$L_140001008 ; different address"));
        assert!(asm.contains("$L_140001009 ; not data"));
    }

    #[test]
    fn numeric_branches_follow_the_instruction_not_the_nearest_label() {
        let listing = b"_TEXT SEGMENT\n401000: jne 4198407 ; forward\n401002: call 0401000h\n401007: ret\n_TEXT ENDS\n";
        let (asm, _) = apply(listing, "", Architecture::X86).unwrap();
        let asm = String::from_utf8(asm).unwrap();
        assert!(asm.contains("__recastasm_va_401000::\njne __recastasm_va_401007 ; forward"));
        assert!(asm.contains("call __recastasm_va_401000"));
        assert!(asm.contains("__recastasm_va_401007::\nret"));
        let missing = b"_TEXT SEGMENT\n401000: jmp 0401001h\n_TEXT ENDS\n";
        assert!(
            apply(missing, "", Architecture::X86)
                .unwrap_err()
                .contains("0x401001")
        );
    }

    const SAMPLE: &[u8] = b"_TEXT SEGMENT\nentry PROC\n  401000:   nop\n  401001:   ret\n\
        entry ENDP\n_TEXT ENDS\n_RDATA SEGMENT\n\
        $L_402000    402000: DB '\\x01'\n_RDATA ENDS\n\
        _DATA SEGMENT\n  403002: DWORD $L_500000\n_DATA ENDS\nEND\n";

    #[test]
    fn converts_verified_pointer_and_literal() {
        let sample = String::from_utf8_lossy(SAMPLE).replace(
            "DB '\\x01'",
            "BYTE 001H\n   402001: BYTE 010H\n   402002: DB '@'\n   BYTE 000H",
        );
        let (actual, count) = apply(
            sample.as_bytes(),
            "pointer32 402000 401001\nliteral32 403002 500000",
            Architecture::X86,
        )
        .unwrap();
        let actual = String::from_utf8(actual).unwrap();
        assert_eq!(count, 2);
        assert!(actual.contains("__recastasm_va_401001::\n  ret"));
        assert!(actual.contains("$L_402000    DWORD __recastasm_va_401001"));
        assert!(actual.contains("  DWORD 0500000h"));
        assert!(!actual.contains("402001:"));
    }

    #[test]
    fn rejects_missing_duplicate_and_mismatching_fixups() {
        for manifest in [
            "literal32 403003 500000",
            "literal32 403002 400000",
            "literal32 403002 500000\nliteral32 403002 500000",
            "literal32 403002 500000\nliteral32 403004 500000",
            "pointer32 402000 401001",
            "tls64 402000",
        ] {
            assert!(
                apply(SAMPLE, manifest, Architecture::X86).is_err(),
                "{manifest}"
            );
        }
    }

    #[test]
    fn verifies_string_and_masked_fixups() {
        let source = "_TEXT SEGMENT\n401000: and ECX,0401010H\n401010: ret\n_TEXT ENDS\n\
            _RDATA SEGMENT\n402000: DB 'Field'\nBYTE 0\n_RDATA ENDS\n\
            _DATA SEGMENT\n403000: DWORD 0402000H\n_DATA ENDS\n";
        let manifest = "string32 403000 402000\nmasked32 401000 401010";
        let result = apply(source.as_bytes(), manifest, Architecture::X86)
            .unwrap()
            .0;
        let asm = String::from_utf8(result).unwrap();
        assert!(asm.contains("and ECX,OFFSET __recastasm_va_401010"));
        assert!(asm.contains("__recastasm_va_402000 LABEL BYTE\nDB 'Field'"));
        assert!(asm.contains("DWORD __recastasm_va_402000"));
        for invalid in [
            source.replace("0401010H", "1"),
            source.replace("DB 'Field'", "BYTE 0"),
            source.replace("0402000H", "0"),
        ] {
            assert!(apply(invalid.as_bytes(), manifest, Architecture::X86).is_err());
        }
        assert!(apply(source.as_bytes(), manifest, Architecture::X64).is_err());
    }

    #[test]
    fn converts_verified_x64_pointer() {
        let sample = b"_TEXT SEGMENT\nentry PROC\n  140001000:   ret\nentry ENDP\n_TEXT ENDS\n_RDATA SEGMENT\n  140002000: BYTE 000H\n  BYTE 010H\n  BYTE 000H\n  BYTE 040H\n  BYTE 001H\n  BYTE 000H\n  BYTE 000H\n  BYTE 000H\n_RDATA ENDS\nEND\n";
        let (actual, count) =
            apply(sample, "pointer64 140002000 140001000", Architecture::X64).unwrap();
        let actual = String::from_utf8(actual).unwrap();
        assert_eq!(count, 1);
        assert!(actual.contains("QWORD __recastasm_va_140001000"));
    }

    #[test]
    fn relocates_x64_rtti_fields_and_anchors_at_field_starts() {
        let listing = "\
_RDATA SEGMENT
$L_140002000 140002000: DWORD 03000H
140002004: DWORD 02000H
_RDATA ENDS
_DATA SEGMENT
$L_140003000 140003000: QWORD $L_140004000
_DATA ENDS
END
";
        let manifest = format!(
            "rtti-data64 140002000 {root:X}\n\
             rtti-data64 140003000 {ty:X}\n\
             rtti-rva64 140002000 140003000 3000\n\
             rtti-rva64 140002004 140002000 2000\n",
            root = rva_fingerprint("DWORD 03000H"),
            ty = rva_fingerprint("QWORD $L_140004000"),
        );
        let (asm, count) = apply(listing.as_bytes(), &manifest, Architecture::X64).unwrap();
        let asm = String::from_utf8(asm).unwrap();
        assert_eq!(count, 4);
        let mut lines = asm
            .split_once("__recastasm_rva_140002000 LABEL BYTE\n")
            .unwrap()
            .1
            .lines();
        assert_eq!(
            lines.next(),
            Some("__recastasm_layout_000001_140002000 LABEL BYTE")
        );
        assert_eq!(
            lines.next(),
            Some("$L_140002000 DWORD IMAGEREL __recastasm_rva_140003000")
        );
        assert!(asm.contains("DWORD IMAGEREL __recastasm_rva_140002000\n_RDATA ENDS"));
        assert!(asm.contains("__recastasm_rva_140003000 LABEL BYTE\n"));

        let stale = listing.replace("DWORD 02000H", "DWORD 02004H");
        assert!(apply(stale.as_bytes(), &manifest, Architecture::X64).is_err());
        let stale = listing.replace("QWORD $L_140004000", "QWORD $L_140004008");
        assert!(apply(stale.as_bytes(), &manifest, Architecture::X64).is_err());
        assert!(apply(listing.as_bytes(), &manifest, Architecture::X86).is_err());

        let interior = format!("{manifest}rtti-data64 140002001 0\n");
        assert!(parse(&interior, Architecture::X64).is_err());
        let missing = manifest.replacen("rtti-data64", "rva-data64", 1);
        assert!(parse(&missing, Architecture::X64).is_err());
        let shared = format!(
            "{manifest}rva-data64 140002000 {:X}\n",
            rva_fingerprint("DWORD 03000H")
        );
        assert_eq!(
            apply(listing.as_bytes(), &shared, Architecture::X64)
                .unwrap()
                .1,
            4
        );
        let duplicate = format!("{shared}{}\n", manifest.lines().next().unwrap());
        assert!(parse(&duplicate, Architecture::X64).is_err());
    }

    #[test]
    fn relocates_verified_x64_rva_table_and_its_load() {
        let table = "140001040: DWORD 01018H\n140001044: DWORD 01019H\n";
        let listing = format!(
            "_TEXT SEGMENT\n\
             14000100E: mov ECX,DWORD PTR [R11+RAX*4+4160]\n\
             140001018: ret\n140001019: ret\n{table}\
             \nnext_table LABEL BYTE\n140001048: BYTE 0\n_TEXT ENDS\n"
        );
        let mut lines = table.split_inclusive('\n').peekable();
        let head = lines.next().unwrap();
        let (hash, _) = rva_table_span(
            &mut lines,
            head,
            0x140001040,
            0x140000000,
            &[0x140001018, 0x140001019],
        )
        .unwrap();
        let record = format!("switch64 14000100E 140001040 1040 {hash:X} 140001018 140001019");
        let (asm, count) = apply(listing.as_bytes(), &record, Architecture::X64).unwrap();
        let asm = String::from_utf8(asm).unwrap();
        assert_eq!(count, 2);
        assert!(
            asm.contains("mov ECX,DWORD PTR [R11+RAX*4+(IMAGEREL __recastasm_table_140001040)]")
        );
        assert!(asm.contains("DWORD IMAGEREL __recastasm_va_140001018"));
        assert!(asm.contains("DWORD IMAGEREL __recastasm_va_140001019\n\nnext_table LABEL BYTE"));
        assert!(apply(listing.as_bytes(), &record, Architecture::X86).is_err());
        let wrong_target = record.replace("140001018 140001019", "140001019 140001018");
        assert!(apply(listing.as_bytes(), &wrong_target, Architecture::X64).is_err());
        for stale in [
            listing.replace("4160]", "4164]"),
            listing.replace("DWORD 01019H", "QWORD 01019H"),
            listing.replace("140001044:", "interior 140001044:"),
        ] {
            assert!(apply(stale.as_bytes(), &record, Architecture::X64).is_err());
        }
    }

    #[test]
    fn indexed_rva_table_preserves_labels_and_strips_debug_addresses() {
        let asm = "\
_TEXT SEGMENT
140001010: movzx ECX,BYTE PTR [R11+RCX*1+4168]
140001019: mov EDX,DWORD PTR [R11+RCX*4+4160]
140001030: ret
140001031: ret
$L_140001040 140001040: DWORD 4144
$L_140001044 140001044: DWORD 4145
140001048: BYTE ($L_140001044-$L_140001040)/4
140001049: BYTE 0
_TEXT ENDS
";
        let base = 0x140000000;
        let start = asm.find("$L_140001040 140001040").unwrap();
        let mut table = asm[start..].split_inclusive('\n').peekable();
        let head = table.next().unwrap();
        let (fingerprint, _) = rva_table_span(
            &mut table,
            head,
            base + 0x1040,
            base,
            &[base + 0x1030, base + 0x1031],
        )
        .unwrap();
        let index = &asm[asm.find("140001048:").unwrap()..];
        assert!(
            rva_index_span(
                index.lines(),
                base + 0x1048,
                base + 0x1040,
                2,
                2,
                Some(&[0, 0])
            )
            .is_none()
        );
        let index_hash = rva_index_span(
            index.lines(),
            base + 0x1048,
            base + 0x1040,
            2,
            2,
            Some(&[1, 0]),
        )
        .unwrap();
        let manifest = format!(
            "switch64i 140001019 140001040 1040 {fingerprint:X} 140001010 140001048 2 {index_hash:X} 140001030 140001031"
        );
        let (output, count) = apply(asm.as_bytes(), &manifest, Architecture::X64).unwrap();
        assert_eq!(count, 4);
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("IMAGEREL __recastasm_table_140001048"));
        assert!(output.contains("IMAGEREL __recastasm_table_140001040"));
        assert!(output.contains("$L_140001044 LABEL BYTE"));
        let index_table = output
            .split_once("__recastasm_table_140001048 LABEL BYTE\n")
            .unwrap()
            .1;
        assert_eq!(
            index_table.lines().next().unwrap().trim(),
            "BYTE ($L_140001044-$L_140001040)/4"
        );
        assert!(!output.contains("140001048:"));
        let stale = asm.replace("140001049: BYTE 0", "140001049: BYTE 1");
        assert!(apply(stale.as_bytes(), &manifest, Architecture::X64).is_err());
    }

    #[test]
    fn labels_tls_directory_using_the_coff_symbol_for_each_machine() {
        for (arch, mode, directive, symbol) in [
            (Architecture::X86, "tls32", "DWORD", "__tls_used"),
            (Architecture::X64, "tls64", "QWORD", "_tls_used"),
        ] {
            let source =
                format!("_RDATA SEGMENT\n402000: {directive} $L_403000\n_RDATA ENDS\nEND\n");
            let manifest = format!("{mode} 402000");
            let (result, count) = apply(source.as_bytes(), &manifest, arch).unwrap();
            assert_eq!(count, 1);
            assert!(String::from_utf8(result).unwrap().contains(&format!(
                "PUBLIC {symbol}\n{symbol} LABEL BYTE\n{directive} $L_403000\n"
            )));
            let existing =
                source.replace("_RDATA SEGMENT\n", &format!("_RDATA SEGMENT\n{symbol}:\n"));
            assert!(apply(existing.as_bytes(), &manifest, arch).is_err());
        }
    }
}
