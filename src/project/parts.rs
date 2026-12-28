// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{collections::BTreeMap, num::NonZeroUsize, ops::Range};

pub(super) struct Part<'a> {
    pub path: String,
    pub bytes: &'a [u8],
    pub procedures: usize,
    pub source: Option<&'a str>,
}

pub(super) struct Split<'a> {
    pub master: Vec<u8>,
    pub parts: Vec<Part<'a>>,
}

struct Procedure<'a> {
    span: Range<usize>,
    source: Option<&'a str>,
}

pub(super) fn split<'a>(
    bytes: &'a [u8],
    limit: Option<NonZeroUsize>,
    sources: Option<&'a BTreeMap<u64, String>>,
) -> Result<Option<Split<'a>>, String> {
    if limit.is_none() && sources.is_none() {
        return Ok(None);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "assembly splitting requires UTF-8 text")?;
    let procedures = procedures(text, sources)?;
    if procedures.is_empty() {
        return Ok(None);
    }

    let mut master = Vec::new();
    let mut parts = Vec::new();
    let mut groups = BTreeMap::new();
    let mut cursor = 0;
    let mut start = 0;
    while let Some(first) = procedures.get(start) {
        let mut end = start + 1;
        while let Some(next) = procedures.get(end) {
            if next.source != first.source || limit.is_some_and(|max| end - start == max.get()) {
                break;
            }
            end += 1;
        }
        let number = parts.len() + 1;
        let path = if let Some(source) = first.source {
            let next_id = groups.len() + 1;
            let group = groups.entry(source).or_insert_with(|| {
                let basename = source.rsplit(['\\', '/']).next().unwrap_or_default();
                let label: String = basename
                    .chars()
                    .take(48)
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect();
                format!("{next_id:04}-{label}")
            });
            format!("parts/{group}/{number:05}.asm")
        } else if sources.is_some() {
            format!("parts/unmapped/{number:05}.asm")
        } else {
            format!("parts/{number:05}.asm")
        };
        master.extend(&bytes[cursor..first.span.start]);
        master.extend(format!("INCLUDE {}\n", path.replace('/', "\\")).as_bytes());
        cursor = procedures[end - 1].span.end;
        parts.push(Part {
            path,
            bytes: &bytes[first.span.start..cursor],
            procedures: end - start,
            source: first.source,
        });
        start = end;
    }
    master.extend(&bytes[cursor..]);
    Ok(Some(Split { master, parts }))
}

fn procedures<'a>(
    text: &str,
    sources: Option<&'a BTreeMap<u64, String>>,
) -> Result<Vec<Procedure<'a>>, String> {
    let mut result = Vec::new();
    let mut open: Option<(&str, usize, Option<u64>)> = None;
    let mut comment = None;
    let mut continued = false;
    let mut offset = 0;
    for raw in text.split_inclusive('\n') {
        let start = offset;
        offset += raw.len();
        if let Some(delimiter) = comment {
            if raw.contains(delimiter) {
                comment = None;
            }
            continue;
        }
        let line = if start == 0 {
            raw.trim_start_matches('\u{feff}')
        } else {
            raw
        };
        let code = line.split(';').next().unwrap_or_default().trim();
        let continues = code.ends_with('\\');
        if std::mem::replace(&mut continued, continues) {
            continue;
        }
        let mut words = code.split_ascii_whitespace();
        let name = words.next().unwrap_or_default();
        let op = words.next().unwrap_or_default();
        if name.eq_ignore_ascii_case("COMMENT") {
            continued = false;
            if let Some((_, tail)) = line.trim_start().split_at_checked(name.len()) {
                let mut chars = tail.trim_start().chars();
                if let Some(delimiter) = chars.next().filter(|&c| c != '\n' && c != '\r') {
                    if !chars.as_str().contains(delimiter) {
                        comment = Some(delimiter);
                    }
                }
            }
            continue;
        }
        if op.eq_ignore_ascii_case("PROC")
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.$?@".contains(&c))
        {
            if open.is_some() {
                return Err(format!("nested PROC while splitting at {name}"));
            }
            // Keep a BOM at the beginning of the master, not at an include boundary.
            let start = start + raw.len() - line.len();
            open = Some((name, start, None));
        } else if op.eq_ignore_ascii_case("ENDP") {
            if continues {
                return Err(format!("unexpected line continuation on {name} ENDP"));
            }
            let Some((symbol, start, va)) = open.take() else {
                return Err(format!("ENDP without PROC while splitting at {name}"));
            };
            if !name.eq_ignore_ascii_case(symbol) {
                return Err(format!("expected {symbol} ENDP, got {name} ENDP"));
            }
            result.push(Procedure {
                span: start..offset,
                source: va.and_then(|va| sources?.get(&va)).map(String::as_str),
            });
        } else if let Some((_, _, va @ None)) = &mut open {
            // Fixups preserve the original address of the first emitted bytes in each PROC.
            if let Some((_, address)) = name
                .strip_prefix("__recastasm_layout_")
                .and_then(|marker| marker.split_once('_'))
                .filter(|_| op == "LABEL")
            {
                *va = u64::from_str_radix(address, 16).ok();
            }
        }
    }
    if let Some((symbol, _, _)) = open {
        return Err(format!("unclosed PROC while splitting at {symbol}"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_noncontiguous_source_runs_without_reordering() {
        let text = ".data\r\nload_config STRUCT_TYPE {\\\r\n0\\\r\n}\r\n.code\r\n\
                    a PROC\r\n__recastasm_layout_01_401000 LABEL BYTE\r\nret\r\na ENDP\r\n\
                    ALIGN 4\r\n\
                    b PROC\r\n__recastasm_layout_02_401004 LABEL BYTE\r\nret\r\nb ENDP\r\n\
                    c PROC\r\n__recastasm_layout_03_401005 LABEL BYTE\r\nret\r\nc ENDP\r\n\
                    d PROC\r\nret\r\nd ENDP\r\nEND\r\n";
        let paths = BTreeMap::from([
            (0x401000, "C:\\first\\same.cpp".into()),
            (0x401004, "C:\\second\\same.cpp".into()),
            (0x401005, "C:\\first\\same.cpp".into()),
        ]);
        let split = split(text.as_bytes(), None, Some(&paths)).unwrap().unwrap();
        let [a, b, c, d] = split.parts.as_slice() else {
            panic!("expected four source runs");
        };
        assert_eq!(a.path, "parts/0001-same_cpp/00001.asm");
        assert_eq!(b.path, "parts/0002-same_cpp/00002.asm");
        assert_eq!(c.path, "parts/0001-same_cpp/00003.asm");
        assert_eq!(d.path, "parts/unmapped/00004.asm");
        let mut expanded = String::from_utf8(split.master).unwrap();
        for part in split.parts {
            expanded = expanded.replace(
                &format!("INCLUDE {}\n", part.path.replace('/', "\\")),
                std::str::from_utf8(part.bytes).unwrap(),
            );
        }
        assert_eq!(expanded, text);
    }
}
