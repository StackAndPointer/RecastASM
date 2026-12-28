// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{PeImage, RuntimeFunction, classic, code_name, fh4, handler::Format};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fmt::Write,
};

enum Inline<'a> {
    Empty,
    Classic(classic::Record<'a>),
    Fh4(fh4::Table),
}

pub(super) struct Payload<'a> {
    inline: Inline<'a>,
    gs: &'a [u8],
    classic: BTreeMap<u64, classic::Record<'a>>,
    compressed: BTreeMap<fh4::Table, fh4::Record<'a>>,
}

pub(super) fn read<'a>(
    image: &'a PeImage,
    rows: &[RuntimeFunction],
    row: RuntimeFunction,
    site: u64,
    format: Format,
) -> Result<Payload<'a>, String> {
    let bad = || {
        format!(
            "invalid {format:?} data at 0x{site:X} for function 0x{:X}",
            row.begin
        )
    };
    let mut payload = Payload {
        inline: Inline::Empty,
        gs: &[],
        classic: BTreeMap::new(),
        compressed: BTreeMap::new(),
    };
    let start_of_gs = match format {
        Format::Gs => Some((site, false)),
        Format::Fh3 | Format::GsFh3 => {
            let fh3 = classic::fh3(image, site).ok_or_else(bad)?;
            payload.inline = Inline::Classic(fh3.root);
            payload.classic = fh3.tables;
            (format == Format::GsFh3).then_some((site + 4, true))
        }
        Format::Fh4 | Format::GsFh4 => {
            let fh4 = fh4::parse(image, rows, row, site)
                .map_err(|error| format!("{}: {error}", bad()))?;
            payload.inline = Inline::Fh4(fh4.root);
            payload.compressed = fh4.records;
            (format == Format::GsFh4).then_some((site + 4, true))
        }
        Format::Seh | Format::GsSeh => {
            let scopes = classic::scopes(image, row, site).ok_or_else(bad)?;
            let tail = site + scopes.original.len() as u64;
            payload.inline = Inline::Classic(scopes);
            (format == Format::GsSeh).then_some((tail, true))
        }
    };
    if let Some((start, wrapper)) = start_of_gs {
        payload.gs = classic::gs(image, start, wrapper).ok_or_else(bad)?;
    }
    Ok(payload)
}

fn classic_name(va: u64) -> String {
    format!("__recastasm_ue_{va:X}")
}

pub(super) fn type_name(va: u64) -> String {
    format!("__recastasm_ut_{va:X}")
}

fn literal(asm: &mut String, bytes: &[u8]) {
    for line in bytes.chunks(16) {
        asm.push_str("    BYTE ");
        for (i, byte) in line.iter().enumerate() {
            if i != 0 {
                asm.push_str(", ");
            }
            write!(asm, "0{byte:02X}h").unwrap();
        }
        asm.push('\n');
    }
}

fn rva(asm: &mut String, label: &str) {
    writeln!(asm, "    DWORD IMAGEREL {label}").unwrap();
}

fn classic_record(asm: &mut String, record: &classic::Record<'_>) {
    let mut start = 0;
    for fix in &record.fixes {
        literal(asm, &record.original[start..fix.offset]);
        let label = match fix.target {
            classic::Target::Code(va) | classic::Target::Boundary(va) => code_name(va),
            classic::Target::Table(va) => classic_name(va),
            classic::Target::Type(va) => type_name(va),
        };
        rva(asm, &label);
        start = fix.offset + 4;
    }
    literal(asm, &record.original[start..]);
}

fn fh4_record(asm: &mut String, record: &fh4::Record<'_>) {
    let mut start = 0;
    for fix in &record.fixes {
        literal(asm, &record.original[start..fix.bytes.start]);
        match fix.reference {
            fh4::Reference::Code(va) => rva(asm, &code_name(va)),
            fh4::Reference::Type(va) => rva(asm, &type_name(va)),
            fh4::Reference::Table(key) => rva(asm, &key.label()),
            fh4::Reference::Delta { from, to } => {
                let delta = format!("({} - {})", code_name(to), code_name(from));
                // The FH4 decoder accepts a five-byte unsigned integer at
                // any value; no pre-link decision about its width is needed.
                writeln!(
                    asm,
                    "    .ERRNZ ({delta} LT 0)\n    BYTE 0Fh\n    DWORD {delta}"
                )
                .unwrap();
            }
        }
        start = fix.bytes.end;
    }
    literal(asm, &record.original[start..]);
}

#[derive(Default)]
pub(super) struct Tables<'a> {
    inline: BTreeMap<u64, (Inline<'a>, &'a [u8])>,
    classic: BTreeMap<u64, classic::Record<'a>>,
    compressed: BTreeMap<fh4::Table, fh4::Record<'a>>,
}

fn merge<K: Ord, V: PartialEq>(
    to: &mut BTreeMap<K, V>,
    from: BTreeMap<K, V>,
) -> Result<(), String> {
    for (key, value) in from {
        match to.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
            Entry::Occupied(entry) if *entry.get() == value => {}
            Entry::Occupied(_) => return Err("contradictory shared exception tables".into()),
        }
    }
    Ok(())
}

impl<'a> Tables<'a> {
    pub(super) fn insert(&mut self, row: RuntimeFunction, data: Payload<'a>) -> Result<(), String> {
        merge(&mut self.classic, data.classic)?;
        merge(&mut self.compressed, data.compressed)?;
        self.inline.insert(row.begin, (data.inline, data.gs));
        Ok(())
    }

    pub(super) fn anchors(&self, code: &mut BTreeSet<u64>, types: &mut BTreeSet<u64>) {
        for record in self
            .classic
            .values()
            .chain(self.inline.values().filter_map(|(inline, _)| match inline {
                Inline::Classic(record) => Some(record),
                _ => None,
            }))
        {
            for fix in &record.fixes {
                match fix.target {
                    classic::Target::Code(va) | classic::Target::Boundary(va) => {
                        code.insert(va);
                    }
                    classic::Target::Type(va) => {
                        types.insert(va);
                    }
                    classic::Target::Table(_) => {}
                }
            }
        }
        for record in self.compressed.values() {
            for fix in &record.fixes {
                match fix.reference {
                    fh4::Reference::Code(va) => {
                        code.insert(va);
                    }
                    fh4::Reference::Type(va) => {
                        types.insert(va);
                    }
                    fh4::Reference::Delta { from, to } => code.extend([from, to]),
                    fh4::Reference::Table(_) => {}
                }
            }
        }
    }

    pub(super) fn emit_inline(&self, asm: &mut String, row: RuntimeFunction, handler: u64) {
        rva(asm, &code_name(handler));
        let (inline, gs) = &self.inline[&row.begin];
        match inline {
            Inline::Empty => {}
            Inline::Classic(record) => classic_record(asm, record),
            Inline::Fh4(root) => rva(asm, &root.label()),
        }
        literal(asm, gs);
    }

    pub(super) fn emit_tables(&self, asm: &mut String) {
        for (&va, record) in &self.classic {
            writeln!(asm, "ALIGN 4\n{} LABEL BYTE", classic_name(va)).unwrap();
            classic_record(asm, record);
        }
        for (key, record) in &self.compressed {
            writeln!(asm, "{} LABEL BYTE", key.label()).unwrap();
            fh4_record(asm, record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_rvas_and_full_width_fh4_deltas_without_changing_state_values() {
        let record = fh4::Record {
            original: &[2, 0x20, 0, 0x00, 0x02, 0, 0],
            fixes: vec![
                fh4::Fix {
                    bytes: 1..2,
                    reference: fh4::Reference::Delta {
                        from: 0x1000,
                        to: 0x1010,
                    },
                },
                fh4::Fix {
                    bytes: 3..7,
                    reference: fh4::Reference::Type(0x2000),
                },
            ],
        };
        let mut asm = String::new();
        fh4_record(&mut asm, &record);
        assert!(asm.contains("BYTE 002h\n"));
        assert!(asm.contains("BYTE 0Fh\n    DWORD (__recastasm_uw_1010 - __recastasm_uw_1000)\n"));
        assert!(asm.contains("BYTE 000h\n    DWORD IMAGEREL __recastasm_ut_2000\n"));
    }
}
