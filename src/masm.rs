// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

pub(crate) mod listing;

// Inspect directives only: MASM, not RecastASM, parses the instruction stream.
pub fn included_libraries(source: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let text = String::from_utf8_lossy(source);
    let mut found_masm = false;
    let mut libraries = BTreeMap::new();
    let mut comment_delimiter = None;

    for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        if let Some(delimiter) = comment_delimiter {
            if line.contains(delimiter) {
                comment_delimiter = None;
            }
            continue;
        }
        let line = line.trim_start();
        let end = line
            .find(|c: char| c.is_ascii_whitespace() || c == ';')
            .unwrap_or(line.len());
        let (directive, rest) = line.split_at(end);
        let rest = rest.trim_start();
        let mut operands = rest.split(|c: char| c.is_ascii_whitespace() || c == ';');
        let operand = operands.next().unwrap_or_default();

        if directive.eq_ignore_ascii_case("COMMENT") {
            if let Some(delimiter) = rest.chars().next() {
                if !rest[delimiter.len_utf8()..].contains(delimiter) {
                    comment_delimiter = Some(delimiter);
                }
            }
            continue;
        }
        if [
            ".intel_syntax",
            ".att_syntax",
            ".globl",
            ".section",
            "GLOBAL",
            "BITS",
        ]
        .iter()
        .any(|marker| directive.eq_ignore_ascii_case(marker))
            || (directive.eq_ignore_ascii_case("SECTION") && operand.starts_with('.'))
        {
            return Err(format!(
                "line {} looks like GAS or NASM; expected Microsoft MASM syntax",
                index + 1
            ));
        }
        if directive.eq_ignore_ascii_case("INCLUDELIB") {
            let name = if let Some(quoted) = rest.strip_prefix('"') {
                quoted.split_once('"').map(|(name, _)| name)
            } else {
                Some(operand)
            };
            let name = name.and_then(|name| name.rsplit(['/', '\\']).next());
            let name = name
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(|| format!("invalid INCLUDELIB name on line {}", index + 1))?;
            libraries
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| name.into());
            found_masm = true;
        } else if [
            "EXTERN", "EXTRN", "PUBLIC", "END", ".CODE", ".DATA", ".DATA?", ".CONST",
        ]
        .iter()
        .any(|marker| directive.eq_ignore_ascii_case(marker))
            || (!directive.is_empty()
                && ["SEGMENT", "PROC"]
                    .iter()
                    .any(|marker| operand.eq_ignore_ascii_case(marker)))
        {
            found_masm = true;
        }
    }

    if found_masm {
        Ok(libraries)
    } else {
        Err("no recognizable MASM directives were found".into())
    }
}

// GTIRB-PPrinter can emit byte-valid x86 instructions that MASM does not
// accept as source syntax, and an occasional absolute branch target without a
// label. Keep these rewrites textual and local so the intended object bytes
// are preserved. Layout markers are emitted while applying the verified debug
// listing for the generated build script's optional -StabilizeLayout probe.
pub fn normalize_for_masm(source: &[u8], generated_listing: bool) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(source);
    let mut labels = BTreeMap::new();
    for raw_line in text.split_inclusive('\n') {
        if let Some((address, name)) = address_label(raw_line) {
            labels.entry(address).or_insert(name);
        }
    }

    let mut current_label = None;
    let mut changed = false;
    let mut output = String::with_capacity(text.len());
    for raw_line in text.split_inclusive('\n') {
        let (body, ending) = raw_line
            .strip_suffix("\r\n")
            .map(|line| (line, "\r\n"))
            .or_else(|| raw_line.strip_suffix('\n').map(|line| (line, "\n")))
            .unwrap_or((raw_line, ""));
        if let Some((address, name)) = address_label(body) {
            current_label = Some((address, name));
        }

        let mut line = body.to_owned();
        if let Some((start, end)) = instruction_token(body) {
            let token = &body[start..end];
            if token.eq_ignore_ascii_case("salc") {
                line.replace_range(start..end, "DB 0D6h");
                changed = true;
            } else if let Some((operand_end, bytes)) = legacy_instruction_bytes(token, &body[end..])
            {
                line.replace_range(start..end + operand_end, &bytes);
                changed = true;
            } else if let Some((at, width)) = far_load_width(token, &body[end..]) {
                line.replace_range(end + at..end + at + width.len(), "FWORD");
                changed = true;
            } else if is_jump_token(token) {
                if let Some((operand_start, operand_end, operand)) = first_operand(body, end) {
                    if let Ok(target) = operand.parse::<u64>() {
                        let (base, label) = labels
                            .get(&target)
                            .map(|name| (target, name.as_str()))
                            .or_else(|| {
                                current_label
                                    .as_ref()
                                    .map(|(address, name)| (*address, name.as_str()))
                            })
                            .ok_or_else(|| {
                                format!(
                                    "numeric jump target {target} has no address label near: {body}"
                                )
                            })?;
                        let expression = if target == base {
                            label.to_owned()
                        } else if target > base {
                            format!("{label}+{:X}h", target - base)
                        } else {
                            format!("{label}-{:X}h", base - target)
                        };
                        line.replace_range(operand_start..operand_end, &expression);
                        changed = true;
                    }
                }
            }
        }
        if generated_listing && wrap_listing_comment(&line, ending, &mut output) {
            changed = true;
        } else {
            output.push_str(&line);
        }
        output.push_str(ending);
    }

    if changed {
        Ok(output.into_bytes())
    } else {
        Ok(source.to_vec())
    }
}

// Keep the instruction and its first annotation together; only wrap the
// printer's comment, never an operand or the semicolon in a quoted operand.
fn wrap_listing_comment(line: &str, ending: &str, output: &mut String) -> bool {
    const LIMIT: usize = 480;
    if line.len() <= LIMIT {
        return false;
    }
    let mut quote = None;
    let comment = line.bytes().position(|byte| {
        match quote {
            Some(delimiter) if byte == delimiter => quote = None,
            None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
            None if byte == b';' => return true,
            _ => {}
        }
        false
    });
    if comment.is_none_or(|offset| offset >= LIMIT) {
        return false;
    }
    let mut rest = line;
    let mut limit = LIMIT;
    while rest.len() > limit {
        let mut boundary = limit;
        while !rest.is_char_boundary(boundary) {
            boundary -= 1;
        }
        let (head, tail) = rest.split_at(boundary);
        output.push_str(head);
        output.push_str(if ending.is_empty() { "\n" } else { ending });
        output.push_str("; ");
        rest = tail;
        limit = LIMIT - 2;
    }
    output.push_str(rest);
    true
}

fn legacy_instruction_bytes(mnemonic: &str, tail: &str) -> Option<(usize, String)> {
    if !mnemonic.eq_ignore_ascii_case("lcall") && !mnemonic.eq_ignore_ascii_case("aam") {
        return None;
    }
    let operands = tail.split(';').next()?.trim_end();
    let mut directive = String::from("DB ");
    if mnemonic.eq_ignore_ascii_case("lcall") {
        // The PE32 listing prints the selector first; the encoding puts it last.
        let (selector, offset) = operands.split_once(',')?;
        let selector = selector.trim().parse::<u16>().ok()?;
        let offset = offset.trim().parse::<u32>().ok()?;
        directive.push_str("09Ah");
        for byte in offset
            .to_le_bytes()
            .into_iter()
            .chain(selector.to_le_bytes())
        {
            directive.push_str(&format!(",0{byte:02X}h"));
        }
    } else {
        let base = operands.trim().parse::<u8>().ok()?;
        directive.push_str(&format!("0D4h,0{base:02X}h"));
    }
    Some((operands.len(), directive))
}

fn far_load_width<'a>(mnemonic: &str, operands: &'a str) -> Option<(usize, &'a str)> {
    if !["LDS", "LES", "LFS", "LGS", "LSS"]
        .iter()
        .any(|name| mnemonic.eq_ignore_ascii_case(name))
    {
        return None;
    }
    let (register, source) = operands.split_once(',')?;
    if !["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
        .iter()
        .any(|name| register.trim().eq_ignore_ascii_case(name))
    {
        return None;
    }
    // The memory operand includes the 16-bit selector, not just the offset.
    let trimmed = source.trim_start();
    let mut tokens = trimmed.split_ascii_whitespace();
    let width = tokens.next()?;
    let ptr = tokens.next()?;
    (width.eq_ignore_ascii_case("DWORD") && ptr.eq_ignore_ascii_case("PTR"))
        .then_some((register.len() + 1 + source.len() - trimmed.len(), width))
}

fn address_label(line: &str) -> Option<(u64, String)> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("$L_")?;
    let end = rest.find("::")?;
    let address = u64::from_str_radix(&rest[..end], 16).ok()?;
    Some((address, format!("$L_{}", &rest[..end])))
}

fn instruction_token(line: &str) -> Option<(usize, usize)> {
    let start = line.len() - line.trim_start().len();
    let token = &line[start..];
    let end = token
        .find(|character: char| character.is_ascii_whitespace() || character == ';')
        .unwrap_or(token.len());
    (end > 0).then_some((start, start + end))
}

fn first_operand(line: &str, token_end: usize) -> Option<(usize, usize, &str)> {
    let rest = &line[token_end..];
    let leading = rest.len() - rest.trim_start().len();
    let start = token_end + leading;
    let operand = &line[start..];
    let end = operand
        .find(|character: char| character.is_ascii_whitespace() || character == ';')
        .unwrap_or(operand.len());
    (end > 0).then_some((start, start + end, &line[start..start + end]))
}

fn is_jump_token(token: &str) -> bool {
    let token = token.to_ascii_uppercase();
    (token.starts_with('J') && token.len() > 1)
        || matches!(
            token.as_str(),
            "LOOP" | "LOOPE" | "LOOPZ" | "LOOPNE" | "LOOPNZ"
        )
}

// A debug listing has exact instruction addresses. Bind direct transfers
// before the annotations are removed, rather than using a nearby label+delta.
pub(crate) fn numeric_branch(body: &str) -> Option<(usize, usize, u64)> {
    if !matches!(
        body.as_bytes().first()?,
        b'j' | b'J' | b'c' | b'C' | b'l' | b'L'
    ) {
        return None;
    }
    let (start, end) = instruction_token(body)?;
    let op = &body[start..end];
    if !op.eq_ignore_ascii_case("call") && !is_jump_token(op) {
        return None;
    }
    let (start, end, operand) = first_operand(body, end)?;
    let rest = body[end..].trim_start();
    if !operand.as_bytes()[0].is_ascii_digit() || !(rest.is_empty() || rest.starts_with(';')) {
        return None;
    }
    Some((start, end, listing::masm_number(operand)?))
}

#[cfg(test)]
mod tests {
    fn normalize_for_masm(source: &[u8]) -> Result<Vec<u8>, String> {
        super::normalize_for_masm(source, false)
    }

    #[test]
    fn wraps_only_generated_masm_comments_without_touching_operands() {
        let annotation = "é".repeat(645);
        let prefix = "    BYTE 'a;''b' ;";
        let source = format!(";{annotation}\r\n{prefix}{annotation}");
        let normalized = super::normalize_for_masm(source.as_bytes(), true).unwrap();
        let normalized = std::str::from_utf8(&normalized).unwrap();
        let lines: Vec<_> = normalized.lines().collect();
        let first = lines
            .iter()
            .position(|line| line.starts_with(prefix))
            .unwrap();
        assert!(first > 1);
        assert!(lines.iter().all(|line| line.len() <= 480));
        assert_eq!(
            lines[0].strip_prefix(';').unwrap().to_owned()
                + &lines[1..first]
                    .iter()
                    .map(|line| line.strip_prefix("; ").unwrap())
                    .collect::<String>(),
            annotation
        );
        assert!(normalized.contains(&format!("\r\n{prefix}")));
        assert_eq!(
            normalize_for_masm(source.as_bytes()).unwrap(),
            source.as_bytes()
        );
        let operand = format!("BYTE '{}'", "a;".repeat(300));
        assert_eq!(
            super::normalize_for_masm(operand.as_bytes(), true).unwrap(),
            operand.as_bytes()
        );
    }

    #[test]
    fn preserves_sources_without_masm_compatibility_rewrites() {
        let source = b".686p\r\n.code\r\nstart PROC\r\n ret\r\nstart ENDP\r\nEND\r\n";
        assert_eq!(normalize_for_masm(source).unwrap(), source);
    }

    #[test]
    fn rewrites_salc_to_its_original_byte() {
        let source = b"$L_401000::\r\n    salc ; preserve\r\n";
        let actual = normalize_for_masm(source).unwrap();
        assert_eq!(actual, b"$L_401000::\r\n    DB 0D6h ; preserve\r\n");
    }

    #[test]
    fn encodes_far_calls_as_the_original_instruction_bytes() {
        let source = b"  lcall 43981, 2587557972 ; preserve\r\n";
        let actual = normalize_for_masm(source).unwrap();
        assert_eq!(
            actual,
            b"  DB 09Ah,054h,000h,03Bh,09Ah,0CDh,0ABh ; preserve\r\n"
        );
    }

    #[test]
    fn encodes_non_default_aam_base_as_the_original_instruction_bytes() {
        let source = b"  aam 173 ; preserve\r\n  aam\r\n  aam 256\r\n";
        let actual = normalize_for_masm(source).unwrap();
        assert_eq!(
            actual,
            b"  DB 0D4h,0ADh ; preserve\r\n  aam\r\n  aam 256\r\n"
        );
    }

    #[test]
    fn rewrites_far_pointer_width_for_32_bit_destinations_only() {
        let source = b"  les ESP,DWORD PTR [EAX]\r\n  lds eax, dword ptr [label+4]\r\n  lss ax,DWORD PTR [bx]\r\n  mov eax,DWORD PTR [ebx]\r\n";
        let actual = normalize_for_masm(source).unwrap();
        assert_eq!(
            actual,
            b"  les ESP,FWORD PTR [EAX]\r\n  lds eax, FWORD ptr [label+4]\r\n  lss ax,DWORD PTR [bx]\r\n  mov eax,DWORD PTR [ebx]\r\n"
        );
    }

    #[test]
    fn rewrites_numeric_jump_relative_to_an_address_label() {
        let source = b"$L_5fffd0::\r\n    jne 6291456\r\n";
        let actual = normalize_for_masm(source).unwrap();
        assert_eq!(actual, b"$L_5fffd0::\r\n    jne $L_5fffd0+30h\r\n");
    }
}
