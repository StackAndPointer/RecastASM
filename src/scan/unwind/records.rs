// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use super::{PeImage, image_bytes, read_u32, section_at};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RuntimeFunction {
    pub(super) begin: u64,
    pub(super) end: u64,
    pub(super) unwind: u64,
}

impl RuntimeFunction {
    fn read(bytes: &[u8], base: u64) -> Option<Self> {
        let va = |offset| base.checked_add(u64::from(read_u32(bytes, offset)?));
        Some(Self {
            begin: va(0)?,
            end: va(4)?,
            unwind: va(8)?,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Tail {
    None,
    Chain(RuntimeFunction),
    Handler { entry: u64, payload: u64 },
}

pub(super) struct Info<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) tail: Tail,
}

fn read_info(image: &PeImage, va: u64) -> Option<Info<'_>> {
    let section = section_at(image, va)?;
    if section.executable() || va % 4 != 0 {
        return None;
    }
    let h = image_bytes(image, va, 4)?;
    if !matches!(h[0] & 7, 1 | 2) {
        return None;
    }
    let codes = 4 + usize::from(h[2]).div_ceil(2) * 4;
    let bytes = image_bytes(image, va, codes)?;
    let after = va.checked_add(codes as u64)?;
    let tail = match h[0] >> 3 {
        0 => Tail::None,
        1..=3 => {
            let handler = image
                .image_base
                .checked_add(u64::from(read_u32(image_bytes(image, after, 4)?, 0)?))?;
            if !section_at(image, handler)?.executable() {
                return None;
            }
            Tail::Handler {
                entry: handler,
                payload: after.checked_add(4)?,
            }
        }
        4 => Tail::Chain(RuntimeFunction::read(
            image_bytes(image, after, 12)?,
            image.image_base,
        )?),
        _ => return None,
    };
    Some(Info { bytes, tail })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Offset {
    Prologue { slot: usize, end: u64 },
    EpilogueSize { start: u64, end: u64 },
    EpilogueDistance { slot: usize, start: u64 },
}

/// Only opcode slots carry code offsets. A slot used for a large stack
/// allocation or a save displacement must retain both of its original bytes.
pub(super) fn offsets(info: &Info<'_>, row: RuntimeFunction) -> Option<Vec<Offset>> {
    let bytes = info.bytes;
    let prologue = bytes[1];
    let mut result = Vec::new();
    let mut slot = 4;
    let end = 4 + usize::from(bytes[2]) * 2;
    let boundary = |n: u8| {
        row.begin
            .checked_add(u64::from(n))
            .filter(|&a| a <= row.end)
    };
    if prologue != 0 {
        result.push(Offset::Prologue {
            slot: 1,
            end: boundary(prologue)?,
        });
    }

    if bytes[0] & 7 == 2 && slot < end && bytes[slot + 1] & 15 == 6 {
        let size = u64::from(bytes[slot]);
        let flags = bytes[slot + 1] >> 4;
        if size == 0 || flags > 1 {
            return None;
        }
        let mut starts = Vec::new();
        if flags == 1 {
            starts.push(row.end.checked_sub(size)?);
        }
        slot += 2;
        while slot < end && bytes[slot + 1] & 15 == 6 {
            let distance = u64::from(bytes[slot]) + (u64::from(bytes[slot + 1] >> 4) << 8);
            if distance != 0 {
                let start = row.end.checked_sub(distance)?;
                starts.push(start);
                result.push(Offset::EpilogueDistance { slot, start });
            }
            slot += 2;
        }
        // A single encoded length describes all epilogues for the function.
        for start in starts {
            let end = start.checked_add(size)?;
            if start < row.begin || end > row.end {
                return None;
            }
            result.push(Offset::EpilogueSize { start, end });
        }
        if !result
            .iter()
            .any(|op| matches!(op, Offset::EpilogueSize { .. }))
        {
            return None;
        }
    }

    let mut previous = prologue;
    while slot < end {
        let code_offset = bytes[slot];
        let op = bytes[slot + 1] & 15;
        let arg = bytes[slot + 1] >> 4;
        let width = match (op, arg) {
            (0 | 2 | 3, _) | (10, 0 | 1) => 2,
            (1, 0) | (4 | 8, _) => 4,
            (1, 1) | (5 | 9, _) => 6,
            _ => return None,
        };
        if code_offset > previous || slot + width > end {
            return None;
        }
        if code_offset != 0 {
            result.push(Offset::Prologue {
                slot,
                end: boundary(code_offset)?,
            });
        }
        previous = code_offset;
        slot += width;
    }
    Some(result)
}

pub(super) struct Directory<'a> {
    rows: Vec<RuntimeFunction>,
    info: BTreeMap<u64, Info<'a>>,
}

impl<'a> Directory<'a> {
    pub(super) fn read(image: &'a PeImage, bytes: &[u8]) -> Result<Self, String> {
        let rows = read_rows(image, bytes)?;
        let mut info = BTreeMap::new();
        for row in &rows {
            if let std::collections::btree_map::Entry::Vacant(entry) = info.entry(row.unwind) {
                entry.insert(
                    read_info(image, row.unwind)
                        .ok_or_else(|| format!("invalid UNWIND_INFO at 0x{:X}", row.unwind))?,
                );
            }
        }
        validate_aliases(&rows, &info)?;
        validate_chains(&rows, &info)?;
        Ok(Self { rows, info })
    }

    pub(super) fn rows(&self) -> &[RuntimeFunction] {
        &self.rows
    }

    pub(super) fn info(&self) -> &BTreeMap<u64, Info<'a>> {
        &self.info
    }

    pub(super) fn coalesce_aliases(&mut self) -> usize {
        // The reader proved that same-range aliases unwind identically.
        // LINK rejects duplicate .pdata ranges; retain the first row.
        coalesce_aliases(&mut self.rows, &mut self.info)
    }
}

pub(super) fn read_rows(image: &PeImage, bytes: &[u8]) -> Result<Vec<RuntimeFunction>, String> {
    if bytes.len() % 12 != 0 {
        return Err("invalid size of RUNTIME_FUNCTION table".into());
    }
    let mut previous: Option<RuntimeFunction> = None;
    bytes
        .chunks_exact(12)
        .enumerate()
        .map(|(index, bytes)| {
            let row = RuntimeFunction::read(bytes, image.image_base)
                .filter(|r| r.begin < r.end)
                .filter(|r| {
                    previous.is_none_or(|old| {
                        r.begin >= old.end || (r.begin, r.end) == (old.begin, old.end)
                    })
                })
                .filter(|r| {
                    section_at(image, r.begin).is_some_and(|s| s.executable())
                        && image_bytes(image, r.begin, (r.end - r.begin) as usize).is_some()
                })
                .ok_or_else(|| format!("invalid or overlapping RUNTIME_FUNCTION row {index}"))?;
            previous = Some(row);
            Ok(row)
        })
        .collect()
}

pub(super) fn validate_chains(
    rows: &[RuntimeFunction],
    info: &BTreeMap<u64, Info<'_>>,
) -> Result<(), String> {
    // Check reachability without recursion: a malformed table may contain
    // cycles, or a very long chain of otherwise well-formed rows.
    let mut states = vec![0u8; rows.len()];
    let mut path = Vec::new();
    for index in 0..rows.len() {
        let mut current = index;
        while states[current] == 0 {
            states[current] = 1;
            path.push(current);
            let Tail::Chain(parent) = info[&rows[current].unwind].tail else {
                break;
            };
            let first = rows.partition_point(|r| r.begin < parent.begin);
            current = (first..rows.len())
                .take_while(|&i| rows[i].begin == parent.begin)
                .find(|&i| rows[i] == parent)
                .ok_or_else(|| format!("dangling chained function at 0x{:X}", parent.begin))?;
            if states[current] == 1 {
                return Err(format!("cycle in chained function at 0x{:X}", parent.begin));
            }
        }
        for marked in path.drain(..) {
            states[marked] = 2;
        }
    }
    Ok(())
}

pub(super) fn validate_aliases(
    rows: &[RuntimeFunction],
    info: &BTreeMap<u64, Info<'_>>,
) -> Result<(), String> {
    // A lookup can select any matching row after the linker sorts .pdata.
    // Accept an exact range alias only when every choice unwinds identically.
    for pair in rows
        .windows(2)
        .filter(|pair| pair[0].begin == pair[1].begin)
    {
        let a = &info[&pair[0].unwind];
        let b = &info[&pair[1].unwind];
        if !matches!((a.tail, b.tail), (Tail::None, Tail::None)) || a.bytes != b.bytes {
            return Err(format!("ambiguous unwind aliases at 0x{:X}", pair[0].begin));
        }
    }
    Ok(())
}

pub(super) fn coalesce_aliases(
    rows: &mut Vec<RuntimeFunction>,
    info: &mut BTreeMap<u64, Info<'_>>,
) -> usize {
    let original_count = rows.len();
    let mut canonical = None::<RuntimeFunction>;
    let mut aliases = BTreeMap::new();
    rows.retain(|&row| {
        if let Some(first) = canonical.filter(|r| (r.begin, r.end) == (row.begin, row.end)) {
            aliases.insert(row, first);
            false
        } else {
            canonical = Some(row);
            true
        }
    });
    for record in info.values_mut() {
        if let Tail::Chain(parent) = &mut record.tail {
            if let Some(&first) = aliases.get(parent) {
                *parent = first;
            }
        }
    }
    original_count - rows.len()
}
