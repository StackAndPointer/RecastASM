// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::fmt::Write;

use super::{
    language::Tables,
    records::{Info, Offset, RuntimeFunction, Tail},
};

pub(super) struct Record<'a> {
    pub(super) row: RuntimeFunction,
    pub(super) info: &'a Info<'a>,
    pub(super) edits: Vec<Offset>,
}

pub(super) fn render(records: &[Record<'_>], tables: &Tables<'_>) -> String {
    let mut assembly = String::from("\n.xdata SEGMENT READ 'DATA'\n");
    for record in records {
        render_record(&mut assembly, record.row, record.info, &record.edits);
        if let Tail::Handler { entry, .. } = record.info.tail {
            tables.emit_inline(&mut assembly, record.row, entry);
        }
    }
    tables.emit_tables(&mut assembly);
    assembly.push_str(".xdata ENDS\n\n.pdata SEGMENT READ 'DATA'\nALIGN 4\n");
    for record in records {
        triple(&mut assembly, record.row);
    }
    assembly.push_str(".pdata ENDS\n\n");
    assembly
}

pub(super) fn code_name(address: u64) -> String {
    format!("__recastasm_uw_{address:X}")
}

pub(super) fn info_name(row: RuntimeFunction) -> String {
    format!("__recastasm_ui_{:X}_{:X}", row.begin, row.unwind)
}

fn triple(asm: &mut String, row: RuntimeFunction) {
    for target in [code_name(row.begin), code_name(row.end), info_name(row)] {
        writeln!(asm, "    DWORD IMAGEREL {target}").unwrap();
    }
}

pub(super) fn render_record(
    asm: &mut String,
    row: RuntimeFunction,
    info: &Info<'_>,
    edits: &[Offset],
) {
    writeln!(asm, "ALIGN 4\n{} LABEL BYTE", info_name(row)).unwrap();
    let mut offset = 0;
    let mut sizes = edits.iter().filter_map(|edit| match *edit {
        Offset::EpilogueSize { start, end } => {
            Some(format!("({} - {})", code_name(end), code_name(start)))
        }
        _ => None,
    });
    let size = sizes.next();
    while offset < info.bytes.len() {
        let edit = edits.iter().find(|edit| match **edit {
            Offset::Prologue { slot, .. } | Offset::EpilogueDistance { slot, .. } => slot == offset,
            Offset::EpilogueSize { .. } => false,
        });
        match edit {
            Some(Offset::Prologue { end, .. }) => {
                let delta = format!("({} - {})", code_name(*end), code_name(row.begin));
                writeln!(asm, "    .ERRNZ ({delta} SHR 8)\n    BYTE {delta}").unwrap();
            }
            Some(Offset::EpilogueDistance { start, .. }) => {
                let delta = format!("({} - {})", code_name(row.end), code_name(*start));
                writeln!(asm, "    .ERRNZ ({delta} SHR 12)\n    BYTE ({delta} AND 0FFh), (6 OR (({delta} SHR 8) SHL 4))").unwrap();
                offset += 1;
            }
            _ if offset == 4 && size.is_some() => {
                let size = size.as_deref().unwrap();
                for other in sizes.by_ref() {
                    writeln!(asm, "    .ERRNZ ({other} - {size})").unwrap();
                }
                writeln!(asm, "    .ERRNZ ({size} SHR 8)\n    BYTE {size}").unwrap();
            }
            _ => writeln!(asm, "    BYTE 0{:02X}h", info.bytes[offset]).unwrap(),
        }
        offset += 1;
    }
    if let Tail::Chain(parent) = info.tail {
        triple(asm, parent);
    }
}
