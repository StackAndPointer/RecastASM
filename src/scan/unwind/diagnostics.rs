// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use super::{
    Listing, PeImage, classic, fh4,
    records::{Info, RuntimeFunction, Tail},
};

#[derive(Default)]
struct Fh4Audit {
    matched: usize,
    total: usize,
    anchors: BTreeSet<u64>,
    first_error: Option<(u64, fh4::Invalid)>,
}

pub(super) fn audit_fh4(
    image: &PeImage,
    listing: &Listing,
    rows: &[RuntimeFunction],
    info: &BTreeMap<u64, Info<'_>>,
    report: &mut String,
) {
    let mut groups = BTreeMap::<_, Fh4Audit>::new();
    for &row in rows {
        let Tail::Handler { entry, payload } = info[&row.unwind].tail else {
            continue;
        };
        let group = groups.entry(entry).or_default();
        group.total += 1;
        match fh4::parse(image, rows, row, payload) {
            Ok(plan) => {
                group.matched += 1;
                debug_assert!(plan.records.contains_key(&plan.root));
                for record in plan.records.values() {
                    for fix in &record.fixes {
                        match fix.reference {
                            fh4::Reference::Code(va) | fh4::Reference::Type(va) => {
                                group.anchors.insert(va);
                            }
                            fh4::Reference::Delta { from, to } => group.anchors.extend([from, to]),
                            fh4::Reference::Table(_) => {}
                        }
                    }
                }
            }
            Err(error) => {
                group.first_error.get_or_insert((row.begin, error));
            }
        }
    }
    for (entry, group) in groups {
        if group.matched == 0 {
            continue;
        }
        let missing = group
            .anchors
            .iter()
            .filter(|va| !listing.records.contains_key(va))
            .count();
        writeln!(
            report,
            "x64 unwind: handler 0x{entry:X}: {}/{} FH4-shaped payloads; {missing}/{} missing metadata anchors.",
            group.matched,
            group.total,
            group.anchors.len()
        )
        .unwrap();
        if let Some((begin, error)) = group.first_error {
            writeln!(
                report,
                "x64 unwind: first FH4 mismatch for 0x{begin:X}: {error}."
            )
            .unwrap();
        }
    }
}

#[derive(Default)]
struct ClassicAudit {
    total: usize,
    fh3: usize,
    gs_fh3: usize,
    scope: usize,
    gs_scope: usize,
    gs_only: usize,
    anchors: BTreeSet<u64>,
}

impl ClassicAudit {
    fn include(&mut self, record: &classic::Record<'_>) {
        for fix in &record.fixes {
            match fix.target {
                classic::Target::Code(va)
                | classic::Target::Boundary(va)
                | classic::Target::Type(va) => {
                    self.anchors.insert(va);
                }
                classic::Target::Table(_) => {}
            }
        }
    }
}

pub(super) fn audit_classic(
    image: &PeImage,
    listing: &Listing,
    rows: &[RuntimeFunction],
    info: &BTreeMap<u64, Info<'_>>,
    report: &mut String,
) {
    let mut groups = BTreeMap::<_, ClassicAudit>::new();
    for &row in rows {
        let Tail::Handler { entry, payload } = info[&row.unwind].tail else {
            continue;
        };
        let audit = groups.entry(entry).or_default();
        audit.total += 1;
        if let Some(fh3) = classic::fh3(image, payload) {
            audit.fh3 += 1;
            audit.gs_fh3 += usize::from(classic::gs(image, payload + 4, true).is_some());
            audit.include(&fh3.root);
            for record in fh3.tables.values() {
                audit.include(record);
            }
        }
        if let Some(scope) = classic::scopes(image, row, payload).filter(|s| !s.fixes.is_empty()) {
            audit.scope += 1;
            let tail = payload + scope.original.len() as u64;
            audit.gs_scope += usize::from(classic::gs(image, tail, true).is_some());
            audit.include(&scope);
        }
        audit.gs_only += usize::from(classic::gs(image, payload, false).is_some());
    }
    for (entry, g) in groups {
        if g.fh3 == 0 && g.scope == 0 && g.gs_only != g.total {
            continue;
        }
        let missing = g
            .anchors
            .iter()
            .filter(|va| !listing.records.contains_key(va))
            .count();
        writeln!(
            report,
            "x64 unwind: handler 0x{entry:X}: {} payloads, {} FH3-shaped ({} with GS-shaped suffix), {} SEH-shaped ({} with GS-shaped suffix), {} GS-only-shaped; {missing}/{} missing metadata anchors.",
            g.total,
            g.fh3,
            g.gs_fh3,
            g.scope,
            g.gs_scope,
            g.gs_only,
            g.anchors.len(),
        )
        .unwrap();
    }
}
