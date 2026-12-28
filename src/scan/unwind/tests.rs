// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use super::{
    emit::{info_name, render_record},
    records::{Info, coalesce_aliases, read_rows, validate_aliases, validate_chains},
    *,
};

fn row(begin: u64, end: u64, unwind: u64) -> RuntimeFunction {
    RuntimeFunction { begin, end, unwind }
}

#[test]
fn exact_range_aliases_require_equivalent_handler_free_records() {
    let image = PeImage {
        bytes: vec![0; 0x100],
        image_base: 0,
        size_of_image: 0x2000,
        sections: vec![super::super::Section {
            name: ".text".into(),
            virtual_address: 0x1000,
            virtual_size: 0x100,
            raw_size: 0x100,
            raw_offset: 0,
            characteristics: 0x60000020,
        }],
    };
    let a = row(0x1000, 0x1030, 0x2000);
    let b = row(0x1000, 0x1030, 0x2010);
    let c = row(0x1030, 0x1040, 0x2020);
    let encode = |rows: [RuntimeFunction; 3]| {
        rows.into_iter()
            .flat_map(|r| [r.begin, r.end, r.unwind])
            .flat_map(|n| (n as u32).to_le_bytes())
            .collect::<Vec<_>>()
    };
    assert_eq!(read_rows(&image, &encode([a, b, c])).unwrap(), [a, b, c]);
    assert_ne!(info_name(a), info_name(b));
    for bad in [row(0x1001, 0x1030, 0x2010), row(0x1000, 0x1031, 0x2010)] {
        assert!(read_rows(&image, &encode([a, bad, c])).is_err());
    }
    let mut info = BTreeMap::from([
        (
            a.unwind,
            Info {
                bytes: &[1, 0, 0, 0],
                tail: Tail::None,
            },
        ),
        (
            b.unwind,
            Info {
                bytes: &[1, 0, 0, 0],
                tail: Tail::None,
            },
        ),
        (
            c.unwind,
            Info {
                bytes: &[0x21, 0, 0, 0],
                tail: Tail::Chain(b),
            },
        ),
    ]);
    assert!(validate_aliases(&[a, b, c], &info).is_ok());
    assert!(validate_chains(&[a, b, c], &info).is_ok());
    let mut unique = vec![a, b, c];
    coalesce_aliases(&mut unique, &mut info);
    assert_eq!(unique, [a, c]);
    assert!(matches!(info[&c.unwind].tail, Tail::Chain(parent) if parent == a));
    assert!(validate_chains(&unique, &info).is_ok());
    info.get_mut(&b.unwind).unwrap().bytes = &[1, 1, 0, 0];
    assert!(validate_aliases(&[a, b, c], &info).is_err());
}

#[test]
fn chains_use_all_three_fields_and_reject_cycles() {
    let parent = row(0x1000, 0x1030, 0x2000);
    let child = row(0x1030, 0x1060, 0x2004);
    let rows = [parent, child];
    let mut records = BTreeMap::from([
        (
            parent.unwind,
            Info {
                bytes: &[1, 0, 0, 0],
                tail: Tail::None,
            },
        ),
        (
            child.unwind,
            Info {
                bytes: &[0x21, 0, 0, 0],
                tail: Tail::Chain(parent),
            },
        ),
    ]);
    assert!(validate_chains(&rows, &records).is_ok());
    let mut asm = String::new();
    render_record(&mut asm, child, &records[&child.unwind], &[]);
    assert!(asm.contains("DWORD IMAGEREL __recastasm_uw_1000"));
    assert!(asm.contains("DWORD IMAGEREL __recastasm_uw_1030"));
    assert!(asm.contains("DWORD IMAGEREL __recastasm_ui_1000_2000"));
    records.get_mut(&child.unwind).unwrap().tail = Tail::Chain(row(0x1000, 0x102F, 0x2000));
    assert!(
        validate_chains(&rows, &records)
            .unwrap_err()
            .contains("dangling")
    );
    records.get_mut(&child.unwind).unwrap().tail = Tail::Chain(parent);
    records.get_mut(&parent.unwind).unwrap().tail = Tail::Chain(child);
    assert!(
        validate_chains(&rows, &records)
            .unwrap_err()
            .contains("cycle")
    );
}

#[test]
fn v2_epilogue_and_prologue_use_different_reference_points() {
    let info = Info {
        bytes: &[2, 4, 3, 0, 1, 6, 2, 6, 4, 0x42, 0, 0],
        tail: Tail::None,
    };
    let row = row(0x1000, 0x1030, 0x2000);
    let edits = offsets(&info, row).unwrap();
    assert_eq!(
        edits,
        [
            Offset::Prologue {
                slot: 1,
                end: 0x1004
            },
            Offset::EpilogueDistance {
                slot: 6,
                start: 0x102e
            },
            Offset::EpilogueSize {
                start: 0x102e,
                end: 0x102f
            },
            Offset::Prologue {
                slot: 8,
                end: 0x1004
            },
        ]
    );
    let mut asm = String::new();
    render_record(&mut asm, row, &info, &edits);
    assert!(asm.contains("__recastasm_uw_1030 - __recastasm_uw_102E"));
    assert!(asm.contains("__recastasm_uw_102F - __recastasm_uw_102E"));
    assert!(asm.contains("__recastasm_uw_1004 - __recastasm_uw_1000"));
}

#[test]
fn leaves_multi_slot_operands_unchanged() {
    let info = Info {
        bytes: &[1, 8, 4, 0, 8, 0x34, 0x20, 0, 4, 0x53, 2, 0x50],
        tail: Tail::None,
    };
    let row = row(0x1000, 0x1030, 0x2000);
    let edits = offsets(&info, row).unwrap();
    assert_eq!(
        edits,
        [
            Offset::Prologue {
                slot: 1,
                end: 0x1008
            },
            Offset::Prologue {
                slot: 4,
                end: 0x1008
            },
            Offset::Prologue {
                slot: 8,
                end: 0x1004
            },
            Offset::Prologue {
                slot: 10,
                end: 0x1002
            },
        ]
    );
    let mut asm = String::new();
    render_record(&mut asm, row, &info, &edits);
    assert!(asm.contains("BYTE 034h\n    BYTE 020h\n    BYTE 000h"));
    assert!(asm.contains("BYTE 053h"));
}
