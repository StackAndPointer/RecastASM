// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

pub(crate) fn hex(text: &str) -> Option<u64> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
}

// A debug MASM line can have a data label before its virtual address.
pub(crate) fn annotated(line: &str) -> Option<(u64, &str, &str)> {
    let (before, after) = line.split_once(':')?;
    let addr = before.split_ascii_whitespace().next_back()?;
    if addr.len() < 4 || !addr.as_bytes()[0].is_ascii_hexdigit() {
        return None;
    }
    let prefix = &before[..before.len() - addr.len()];
    let name = prefix.trim();
    if !name.is_empty()
        && !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.$?@".contains(&b))
    {
        return None;
    }
    let body = after.trim_start();
    if body.is_empty() || body.starts_with(':') {
        return None;
    }
    Some((hex(addr)?, prefix, body))
}

// PPrinter uses bare decimal counts for DUP, but hexadecimal VA annotations.
pub(crate) fn masm_number(value: &str) -> Option<u64> {
    if let Some(digits) = value.strip_suffix(['h', 'H']) {
        hex(digits)
    } else if value.starts_with("0x") {
        hex(value)
    } else {
        value.parse().ok()
    }
}

pub(crate) fn rva_displacement(body: &str) -> Option<(std::ops::Range<usize>, u32)> {
    let begin = body.find('[')?;
    let end = begin + 1 + body[begin + 1..].find(']')?;
    if body[end + 1..].contains(['[', ']']) {
        return None;
    }
    let start = begin + 2 + body[begin + 1..end].rfind('+')?;
    let rva = masm_number(&body[start..end])?;
    (1..=i32::MAX as u64)
        .contains(&rva)
        .then_some((start..end, rva as u32))
}

pub(crate) fn rva_fingerprint(body: &str) -> u64 {
    body.trim_end().bytes().fold(0xcbf29ce484222325, |hash, b| {
        (hash ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

pub(crate) fn rva_data(body: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    raw_data(body, &mut bytes)?;
    (!bytes.is_empty()).then_some(bytes)
}

pub(crate) fn raw_data(line: &str, data: &mut Vec<u8>) -> Option<()> {
    let mut words = line.trim().splitn(2, char::is_whitespace);
    let directive = words.next()?;
    let value = words.next()?.trim();
    if directive.eq_ignore_ascii_case("BYTE") || directive.eq_ignore_ascii_case("DB") {
        if let Some(string) = value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            if !string.is_ascii() || string.contains('\'') {
                return None;
            }
            data.extend_from_slice(string.as_bytes());
        } else {
            data.push(u8::try_from(masm_number(value)?).ok()?);
        }
        return Some(());
    }
    let size = if directive.eq_ignore_ascii_case("DWORD") || directive.eq_ignore_ascii_case("DD") {
        4
    } else if directive.eq_ignore_ascii_case("QWORD") || directive.eq_ignore_ascii_case("DQ") {
        8
    } else {
        return None;
    };
    let value = masm_number(value)?;
    if size < 8 && value >= (1u64 << (size * 8)) {
        return None;
    }
    data.extend_from_slice(&value.to_le_bytes()[..size]);
    Some(())
}

pub(crate) fn is_instruction(body: &str) -> bool {
    body.split_ascii_whitespace().next().is_some_and(|op| {
        !matches!(
            op.to_ascii_uppercase().as_str(),
            "ALIGN" | "DB" | "DW" | "DD" | "DQ" | "BYTE" | "WORD" | "DWORD" | "QWORD"
        ) && op.as_bytes()[0].is_ascii_alphabetic()
    })
}

pub(crate) fn masked_operand(body: &str) -> Option<(&str, u64)> {
    let (op, operands) = body.split_once(char::is_whitespace)?;
    let (reg, imm) = operands.split_once(',')?;
    let reg = reg.trim();
    (op.eq_ignore_ascii_case("and")
        && matches!(reg, "EAX" | "ECX" | "EDX" | "EBX" | "EBP" | "ESI" | "EDI"))
    .then_some((reg, masm_number(imm.trim())?))
}

pub(crate) fn radix_operand(body: &str) -> Option<(&str, u32)> {
    let (left, right) = body.split_once(',')?;
    let slot = left
        .strip_prefix("mov DWORD PTR [EBP-")?
        .strip_suffix(']')?;
    if !(1..=128).contains(&slot.parse::<u8>().ok()?) {
        return None;
    }
    let value = u32::try_from(hex(right.trim().strip_prefix("OFFSET $L_")?)?).ok()?;
    (6..=9)
        .any(|power| 10u32.pow(power) == value)
        .then_some((left, value))
}

// Bind an instruction-to-table replacement to the exact annotated span. Never
// swallow an intervening label, directive, or a partial last instruction.
pub(crate) fn switch_span(
    lines: &mut std::iter::Peekable<std::str::SplitInclusive<'_, char>>,
    first: &str,
    site: u64,
    end: u64,
) -> Option<u64> {
    let mut hash = 0xcbf29ce484222325u64;
    let mut line = first;
    let mut address = site;
    loop {
        let (va, label, body) = annotated(line.trim_end())?;
        if va != address
            || !label.trim().is_empty()
            || !(is_instruction(body) || body.starts_with("BYTE "))
        {
            return None;
        }
        for b in line.trim_end().bytes().chain(*b"\n") {
            hash = (hash ^ u64::from(b)).wrapping_mul(0x100000001b3);
        }
        let (next, _, _) = annotated(lines.peek()?.trim_end())?;
        if next <= address || next > end || next - address > 15 {
            return None;
        }
        if next == end {
            return Some(hash);
        }
        address = next;
        line = lines.next()?;
    }
}

// Unlike a recovered x86 table, an RVA table here contains only data
// directives. Their widths establish the end even before padding or a label.
pub(crate) fn rva_table_span<'a>(
    lines: &mut std::iter::Peekable<std::str::SplitInclusive<'a, char>>,
    first: &'a str,
    site: u64,
    base: u64,
    entries: &[u64],
) -> Option<(u64, Vec<(usize, &'a str)>)> {
    let expected: Vec<_> = entries
        .iter()
        .map(|va| Some(u32::try_from(va.checked_sub(base)?).ok()?.to_le_bytes()))
        .collect::<Option<Vec<_>>>()?;
    let expected = expected.as_flattened();
    let mut hash = 0xcbf29ce484222325u64;
    let mut line = first;
    let mut offset = 0;
    let mut data = Vec::with_capacity(4);
    let mut labels = Vec::new();
    while offset < expected.len() {
        let (va, label, body) = annotated(line.trim_end())?;
        if va != site.checked_add(offset as u64)? {
            return None;
        }
        if !label.trim().is_empty() {
            if offset % 4 != 0 || label.trim() != format!("$L_{va:x}") {
                return None;
            }
            labels.push((offset / 4, label.trim()));
        }
        data.clear();
        raw_data(body, &mut data)?;
        let next = offset + data.len();
        if !matches!(data.len(), 1 | 4) || expected.get(offset..next)? != data {
            return None;
        }
        offset = next;
        for byte in line.trim_end().bytes().chain(*b"\n") {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
        if offset < expected.len() {
            line = lines.next()?;
        }
    }
    (offset != 0).then_some((hash, labels))
}

pub(crate) fn rva_index_span<'a>(
    lines: impl Iterator<Item = &'a str>,
    site: u64,
    table: u64,
    entries: usize,
    count: usize,
    expected: Option<&[u8]>,
) -> Option<u64> {
    let mut hash = 0xcbf29ce484222325u64;
    let mut seen = 0;
    let mut data = Vec::with_capacity(1);
    let base = format!("-$L_{table:x})/4");
    for (offset, line) in lines.take(count).enumerate() {
        let (va, _, body) = annotated(line.trim_end())?;
        if va != site.checked_add(offset as u64)? {
            return None;
        }
        let index = if let Some(label) = body
            .strip_prefix("BYTE ($L_")
            .and_then(|v| v.strip_suffix(&base))
        {
            match hex(label)?.checked_sub(table)? {
                n if n % 4 == 0 => usize::try_from(n / 4).ok()?,
                _ => return None,
            }
        } else {
            data.clear();
            raw_data(body, &mut data)?;
            if data.len() != 1 {
                return None;
            }
            usize::from(data[0])
        };
        if index >= entries
            || expected
                .is_some_and(|bytes| bytes.get(offset).map(|n| usize::from(*n)) != Some(index))
        {
            return None;
        }
        seen += 1;
        for byte in line.trim_end().bytes().chain(*b"\n") {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
    }
    (seen == count).then_some(hash)
}

pub(crate) fn verify_pointer_bytes(
    lines: &mut std::iter::Peekable<std::str::SplitInclusive<'_, char>>,
    address: u64,
    body: &str,
    target: u64,
    size: usize,
) -> Result<(), String> {
    let mismatch = || format!("expected raw pointer bytes at 0x{address:X}");
    let target_bytes = target.to_le_bytes();
    let expected = target_bytes.get(..size).ok_or_else(mismatch)?;
    let mut bytes = Vec::with_capacity(size);
    raw_data(body, &mut bytes).ok_or_else(mismatch)?;
    while bytes.len() < size {
        let next = lines.next().ok_or_else(mismatch)?;
        let next_address = address
            .checked_add(bytes.len() as u64)
            .ok_or_else(mismatch)?;
        let body = match annotated(next.trim_end_matches(['\r', '\n'])) {
            Some((va, label, body)) if va == next_address && label.trim().is_empty() => body,
            Some(_) => return Err(mismatch()),
            None if !next.trim().is_empty() => next,
            None => return Err(mismatch()),
        };
        raw_data(body, &mut bytes).ok_or_else(mismatch)?;
    }
    if bytes.as_slice() != expected {
        return Err(mismatch());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_verification_consumes_only_contiguous_unlabelled_bytes() {
        let mut rows = "  401001: BYTE 20h\r\n  401002: BYTE 40h\r\n  401003: BYTE 0\r\nnext\r\n"
            .split_inclusive('\n')
            .peekable();
        verify_pointer_bytes(&mut rows, 0x401000, "BYTE 0", 0x402000, 4).unwrap();
        assert_eq!(rows.next(), Some("next\r\n"));

        for input in [
            "$L_401001 401001: BYTE 20h\n",
            "401002: BYTE 20h\n",
            "BYTE 3 DUP(0)\n",
        ] {
            let mut rows = input.split_inclusive('\n').peekable();
            assert!(verify_pointer_bytes(&mut rows, 0x401000, "BYTE 0", 0x402000, 4).is_err());
        }
    }

    #[test]
    fn pointer_verification_rejects_continuation_address_overflow() {
        let mut rows = "BYTE 0\n".split_inclusive('\n').peekable();
        assert!(verify_pointer_bytes(&mut rows, u64::MAX, "BYTE 0", 0, 4).is_err());
    }
}
