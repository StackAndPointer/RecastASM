// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic};

use super::{
    Architecture, Candidate, EvidenceRecord, EvidenceScope, EvidenceState, Listing, PeImage, cfg,
    evidence::Class, patterns::image_bytes, pe, section_at,
};

enum BoundaryFailure {
    Opposed(&'static str, EvidenceScope),
    Unknown(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Basis {
    Cfg,
    FunctionBoundary,
    Table,
    Adjacent,
    Unproven,
}

struct BoundaryCheck {
    instruction_end: u64,
    function_end: u64,
    instruction_count: usize,
    terminal: bool,
    control: &'static str,
}

#[derive(Debug)]
struct TableSegment {
    owner: u64,
    kind: String,
    start: u64,
    end: u64,
    peers: BTreeMap<u64, u64>,
}

type TableField<'a> = (u64, &'a str, u64, bool, &'a str, u32, &'a str);

fn table_identity(kind: &str, owner: u64, width: u64) -> Option<u64> {
    match kind {
        "msvc-vftable" => owner.checked_sub(width),
        "msvc-crt-xc" | "msvc-crt-xi" | "msvc-crt-xp" | "msvc-crt-xt" => Some(owner),
        _ => None,
    }
}

fn add_evidence(
    evidence: &mut BTreeMap<u64, BTreeSet<EvidenceRecord>>,
    target: u64,
    source: (&str, &str, u32),
    conclusion: &str,
    state: EvidenceState,
    scope: EvidenceScope,
    dependencies: BTreeSet<String>,
) {
    let (kind, rule_id, rule_version) = source;
    let mut record = EvidenceRecord::new(
        kind,
        format!("{rule_id}@{rule_version}"),
        conclusion,
        state,
        dependencies,
    );
    record.scope = scope;
    evidence.entry(target).or_default().insert(record);
}

fn table_segments(
    fields: &BTreeMap<u64, TableField<'_>>,
    width: u64,
    prior_hints: Option<&BTreeSet<u64>>,
    decoded: &BTreeSet<u64>,
    empty_slot: impl Fn(u64) -> bool,
) -> Vec<TableSegment> {
    let mut groups = BTreeMap::<(u64, &str), Vec<(u64, u64, bool)>>::new();
    for (&site, &(owner, kind, target, symbolic, _, _, _)) in fields {
        if let Some(table) = table_identity(kind, owner, width) {
            groups
                .entry((table, kind))
                .or_default()
                .push((site, target, symbolic));
        }
    }
    let mut result = Vec::new();
    for ((table, kind), rows) in groups {
        let mut start = None;
        let mut previous = 0u64;
        let mut peers = BTreeMap::new();
        let flush = |start: Option<u64>,
                     previous: u64,
                     peers: &mut BTreeMap<u64, u64>,
                     result: &mut Vec<TableSegment>| {
            if let Some(start) = start {
                result.push(TableSegment {
                    owner: table,
                    kind: kind.to_owned(),
                    start,
                    end: previous + width,
                    peers: std::mem::take(peers),
                });
            }
        };
        for (site, target, symbolic) in rows {
            if start.is_some()
                && !(site == previous + width
                    || (site == previous + width * 2 && empty_slot(previous + width)))
            {
                flush(start, previous, &mut peers, &mut result);
                start = None;
            }
            start.get_or_insert(site);
            previous = site;
            if symbolic
                && !prior_hints.is_some_and(|hints| hints.contains(&target))
                && decoded.contains(&target)
            {
                peers.insert(site, target);
            }
        }
        flush(start, previous, &mut peers, &mut result);
    }
    result
}

pub(super) fn infer(
    image: &PeImage,
    listing: &Listing,
    candidates: &[Candidate<'_>],
    arch: Architecture,
    prior_hints: Option<&BTreeSet<u64>>,
    cfg_path: Option<&std::path::Path>,
    report: &mut String,
) -> super::EntryEvidence {
    let width = arch.pointer_size() as u64;
    let mut evidence = super::EntryEvidence::new();
    let fields: BTreeMap<_, _> = candidates
        .iter()
        .filter_map(|candidate| {
            let field = candidate.evidence?;
            if field.class != Class::Code {
                return None;
            }
            let owner = field.owner?;
            let site = candidate.site;
            let target = candidate.target;
            let end = site.checked_add(width)?;
            let rule = field.rule_id.as_deref()?;
            let version = field.rule_version?;
            let conditions = field.rule_conditions.as_deref()?;
            if let Some((start, group_end)) = candidate.overlap_span {
                add_evidence(
                    &mut evidence,
                    target,
                    (&field.reason, rule, version),
                    "overlapping-field-interpretations",
                    EvidenceState::Opposes,
                    EvidenceScope::Interpretation,
                    BTreeSet::from([
                        format!("field-range:0x{site:X}-0x{end:X}"),
                        format!("owner:0x{owner:X}"),
                        format!("rule-conditions:{conditions}"),
                        format!("conflicting-field-range:0x{start:X}-0x{group_end:X}"),
                    ]),
                );
                return None;
            }
            let record = listing.records.get(&site);
            let failure = if listing.overlaps_string(site, end) {
                Some((EvidenceState::Opposes, "field-overlaps-listing-string"))
            } else if listing
                .label_addresses
                .range(site + 1..end)
                .next()
                .is_some()
            {
                Some((EvidenceState::Opposes, "field-crosses-interior-label"))
            } else if !candidate.source_bytes_match {
                Some((
                    EvidenceState::Unknown,
                    "field-bytes-not-verified-in-listing",
                ))
            } else if !record.is_some_and(|record| {
                record.writable_listing
                    && (candidate.symbolic
                        || listing.can_fold(record, site, target, width as usize))
            }) {
                Some((
                    EvidenceState::Unknown,
                    "field-layout-not-verified-in-listing",
                ))
            } else if image_bytes(image, target, 1).is_none() {
                Some((EvidenceState::Unknown, "target-not-backed-by-pe-bytes"))
            } else {
                None
            };
            if let Some((state, conclusion)) = failure {
                add_evidence(
                    &mut evidence,
                    target,
                    (&field.reason, rule, version),
                    conclusion,
                    state,
                    EvidenceScope::Interpretation,
                    BTreeSet::from([
                        format!("field-range:0x{site:X}-0x{end:X}"),
                        format!("owner:0x{owner:X}"),
                        format!("rule-conditions:{conditions}"),
                    ]),
                );
                return None;
            }
            Some((
                site,
                (
                    owner,
                    field.reason.as_str(),
                    target,
                    candidate.symbolic,
                    rule,
                    version,
                    conditions,
                ),
            ))
        })
        .collect();

    let relocations = pe::pointer_relocations(image, arch);
    let runtime_entries: BTreeSet<_> = if arch == Architecture::X64 {
        pe::runtime_regions(image)
            .filter(|region| !region.chained_without_prologue)
            .map(|region| region.start)
            .collect()
    } else {
        BTreeSet::new()
    };
    let cfg_graph = match cfg_path {
        Some(path) => match cfg::load_for_arch(path, image, &[], arch) {
            Ok(graph) => Some(graph),
            Err(error) => {
                writeln!(report, "evidence-state unknown source=GTIRB-CFG: {error}").unwrap();
                None
            }
        },
        None => {
            writeln!(
                report,
                "evidence-state unknown source=GTIRB-CFG: no GTIRB provided"
            )
            .unwrap();
            None
        }
    };
    let table_segments = table_segments(
        &fields,
        width,
        prior_hints,
        &listing.instruction_addresses,
        |site| {
            image_bytes(image, site, width as usize)
                .is_some_and(|bytes| bytes.iter().all(|&byte| byte == 0))
        },
    );
    let mut proposed = BTreeMap::<_, Vec<_>>::new();
    for (&site, &(owner, kind, target, _, rule_id, rule_version, conditions)) in &fields {
        let base_dependencies = BTreeSet::from([
            format!("field:0x{site:X}"),
            format!("field-range:0x{site:X}-0x{:X}", site + width),
            format!("owner:0x{owner:X}"),
            format!("rule:{rule_id}@{rule_version}"),
            format!("rule-conditions:{conditions}"),
            format!("target:0x{target:X}"),
        ]);
        if section_at(image, target).is_some_and(|section| !section.executable()) {
            writeln!(
                report,
                "review-entry 0x{target:X} state=opposed source={kind} rule={rule_id}@{rule_version} conditions={conditions} evidence=target-in-initialized-data-section site=0x{site:X} owner=0x{owner:X}: code-role field points to non-executable PE data"
            )
            .unwrap();
            add_evidence(
                &mut evidence,
                target,
                (kind, rule_id, rule_version),
                "target-in-non-executable-section",
                EvidenceState::Opposes,
                EvidenceScope::EntryBoundary,
                base_dependencies,
            );
            continue;
        }
        // A structured role is not enough by itself: corroborate it with a
        // table peer or an independently established function boundary.
        let table = table_identity(kind, owner, width);
        let segment = table_segments.iter().find(|segment| {
            Some(segment.owner) == table
                && segment.kind == kind
                && segment.start <= site
                && site < segment.end
        });
        let table_peer = segment
            .filter(|segment| {
                segment
                    .peers
                    .values()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .len()
                    >= 2
            })
            .and_then(|segment| {
                segment
                    .peers
                    .iter()
                    .find_map(|(&site, &peer_target)| (peer_target != target).then_some(site))
            });
        let adjacent_peer = [site.checked_sub(width), site.checked_add(width)]
            .into_iter()
            .flatten()
            .find(|va| {
                segment.is_some_and(|segment| (segment.start..segment.end).contains(va))
                    && fields.get(va).is_some_and(|&(o, k, t, symbolic, _, _, _)| {
                        o == owner
                            && k == kind
                            && t != target
                            && symbolic
                            && !prior_hints.is_some_and(|hints| hints.contains(&t))
                            && listing.instruction_addresses.contains(&t)
                    })
            });
        let relocated = relocations.contains(&site);
        let hinted = prior_hints.is_some_and(|hints| hints.contains(&target));
        let boundary =
            (listing.procedures.contains(&target) && !hinted) || runtime_entries.contains(&target);
        let incoming: BTreeSet<_> = cfg_graph
            .as_ref()
            .map(|graph| graph.incoming_coherent(image, target, arch))
            .unwrap_or_default()
            .into_iter()
            .filter(|from| !prior_hints.is_some_and(|hints| hints.contains(from)))
            .collect();
        let cfg_function = (!incoming.is_empty() && !hinted)
            .then(|| cfg_graph.as_ref()?.function_coherent(image, target, arch))
            .flatten();
        let cfg_coherence = cfg_function.as_ref().and_then(|function| {
            // A predecessor within the same forward closure is not an
            // independent entry witness (e.g. a loop backedge).
            incoming
                .iter()
                .any(|from| !function.blocks.contains_key(from))
                .then(|| {
                    cfg_graph
                        .as_ref()?
                        .entry_coherent_for_arch(image, target, arch)
                })
                .flatten()
        });
        let bases = [
            cfg_coherence.is_some().then_some(Basis::Cfg),
            boundary.then_some(Basis::FunctionBoundary),
            table_peer.map(|_| Basis::Table),
            adjacent_peer.map(|_| Basis::Adjacent),
        ];
        for basis in bases
            .into_iter()
            .flatten()
            .chain(bases.iter().all(Option::is_none).then_some(Basis::Unproven))
        {
            let cfg_entry = basis == Basis::Cfg;
            let boundary = basis == Basis::FunctionBoundary;
            let table_peer = table_peer.filter(|_| basis == Basis::Table);
            let peer = table_peer.or(adjacent_peer.filter(|_| basis == Basis::Adjacent));
            let decoded_without_boundary = listing.instruction_addresses.contains(&target)
                && peer.is_none()
                && !boundary
                && !cfg_entry;
            let supported = peer.is_some() || boundary || cfg_entry;
            let result = if !supported {
                Err(BoundaryFailure::Unknown(if relocated {
                    "PE relocation supports an address, but no independent function-boundary evidence"
                } else if hinted {
                    "prior known_code decoded this target; entry evidence remains unknown"
                } else if decoded_without_boundary {
                    "DDisasm decoded this target, but a single instruction boundary is not entry evidence"
                } else if !incoming.is_empty() && cfg_coherence.is_none() {
                    "CFG entry lacks a coherent forward function or an external predecessor"
                } else {
                    "no independent decoded peer or function-boundary evidence"
                }))
            } else {
                validate_boundary(
                    image,
                    listing,
                    arch,
                    target,
                    listing.instruction_addresses.contains(&target),
                    cfg_entry,
                    cfg_function.as_ref(),
                )
            };
            let check = match result {
                Ok(check) => check,
                Err(failure) => {
                    let (state, state_name, scope, reason) = match failure {
                        BoundaryFailure::Opposed(reason, scope) => {
                            (EvidenceState::Opposes, "opposed", scope, reason)
                        }
                        BoundaryFailure::Unknown(reason) => (
                            EvidenceState::Unknown,
                            "unknown",
                            EvidenceScope::Interpretation,
                            reason,
                        ),
                    };
                    writeln!(
                    report,
                    "review-entry 0x{target:X} state={state_name} source={kind} rule={rule_id}@{rule_version} conditions={conditions} site=0x{site:X} owner=0x{owner:X} relocation={relocated}: {reason}"
                )
                .unwrap();
                    let mut dependencies = base_dependencies.clone();
                    dependencies.insert(format!("boundary-reason:{reason}"));
                    add_evidence(
                        &mut evidence,
                        target,
                        (kind, rule_id, rule_version),
                        reason,
                        state,
                        scope,
                        dependencies,
                    );
                    continue;
                }
            };
            if peer.is_some()
                && !boundary
                && !cfg_entry
                && check.instruction_count < 2
                && table_peer.is_none()
            {
                writeln!(
                report,
                "review-entry 0x{target:X} state=unknown source={kind} rule={rule_id}@{rule_version} conditions={conditions} site=0x{site:X} owner=0x{owner:X} relocation={relocated}: cross-field peer reaches only a single decoded instruction without independent CFG or function-boundary evidence"
            )
            .unwrap();
                let mut dependencies = base_dependencies.clone();
                dependencies.insert(
                    "boundary-reason:single-instruction-without-independent-evidence".to_owned(),
                );
                add_evidence(
                    &mut evidence,
                    target,
                    (kind, rule_id, rule_version),
                    "single-instruction-without-independent-evidence",
                    EvidenceState::Unknown,
                    EvidenceScope::Interpretation,
                    dependencies,
                );
                continue;
            }
            let proof = if cfg_entry {
                let block = cfg_coherence
                    .as_ref()
                    .expect("cfg_entry requires coherent CFG evidence");
                let function = cfg_function
                    .as_ref()
                    .expect("cfg_entry requires coherent function evidence");
                format!(
                    "cfg-bidirectional:block-0x{target:X}-0x{:X}:function-end-0x{:X}:blocks-{}:incoming-{}:outgoing-{}:terminal-{}",
                    block.end,
                    function.end,
                    function.blocks.len(),
                    incoming
                        .iter()
                        .filter(|source| !function.blocks.contains_key(source))
                        .map(|source| format!("0x{source:X}"))
                        .collect::<Vec<_>>()
                        .join(","),
                    block
                        .outgoing
                        .iter()
                        .map(|successor| format!("0x{successor:X}"))
                        .collect::<Vec<_>>()
                        .join(","),
                    block.terminal
                )
            } else if let (Some(peer), Some(segment)) = (table_peer, segment) {
                format!(
                    "table-segment:0x{:X}-0x{:X}:peer-0x{peer:X}",
                    segment.start, segment.end
                )
            } else if let Some(peer) = peer {
                format!("adjacent-field-peer:0x{peer:X}")
            } else if boundary {
                "function-boundary".to_owned()
            } else {
                unreachable!("supported entry must have independent corroboration")
            };
            let mut dependencies = base_dependencies.clone();
            dependencies.extend([
                format!("target-bytes:0x{target:X}-0x{:X}", check.instruction_end),
                format!("function-range:0x{target:X}-0x{:X}", check.function_end),
                format!("function-instructions:{}", check.instruction_count),
                format!("function-control:{}", check.control),
                format!("function-terminal:{}", check.terminal),
            ]);
            if relocated {
                dependencies.insert(format!("pe-relocation:0x{site:X}->0x{target:X}"));
            }
            if let Some(peer) = peer {
                dependencies.insert("evidence-tier:cross-field".to_owned());
                let mut add_peer = |peer| {
                    let (_, _, peer_target, _, _, _, _) = fields[&peer];
                    dependencies.insert(format!("cross-field-peer:0x{peer:X}->0x{peer_target:X}"));
                };
                if let (Some(_), Some(segment)) = (table_peer, segment) {
                    for &peer in segment.peers.keys().filter(|&&peer| peer != site) {
                        add_peer(peer);
                    }
                } else {
                    add_peer(peer);
                }
            }
            if boundary {
                if runtime_entries.contains(&target) {
                    dependencies.insert("evidence-tier:raw-pe-metadata".to_owned());
                    dependencies.insert(format!("pe-runtime-function-boundary:0x{target:X}"));
                } else {
                    dependencies.insert("evidence-tier:ddisasm-analysis".to_owned());
                    dependencies.insert(format!("ddisasm-function-boundary:0x{target:X}"));
                }
            }
            if cfg_entry {
                dependencies.insert("evidence-tier:ddisasm-analysis".to_owned());
                let block = cfg_coherence
                    .as_ref()
                    .expect("cfg_entry requires coherent CFG evidence");
                let function = cfg_function
                    .as_ref()
                    .expect("cfg_entry requires coherent function evidence");
                dependencies.insert(format!("cfg-block:0x{target:X}-0x{:X}", block.end));
                dependencies.insert(format!(
                    "cfg-block-instructions:{}",
                    block.instruction_count
                ));
                dependencies.insert(format!("cfg-block-control:{}", block.control));
                dependencies.insert(format!("cfg-block-terminal:{}", block.terminal));
                dependencies.insert(format!(
                    "cfg-function:0x{:X}-0x{:X}",
                    function.start, function.end
                ));
                dependencies.extend(
                    function
                        .blocks
                        .iter()
                        .map(|(start, end)| format!("cfg-function-block:0x{start:X}-0x{end:X}")),
                );
                dependencies.extend(function.edges.iter().map(|(source, successor)| {
                    format!("cfg-function-edge:0x{source:X}->0x{successor:X}")
                }));
                dependencies.insert(format!(
                    "cfg-function-instructions:{}",
                    function.instruction_count
                ));
                dependencies.extend(
                    incoming
                        .iter()
                        .filter(|source| !function.blocks.contains_key(source))
                        .map(|source| format!("cfg-call-or-branch:0x{source:X}->0x{target:X}")),
                );
                dependencies.extend(
                    block
                        .outgoing
                        .iter()
                        .map(|successor| format!("cfg-outgoing:0x{target:X}->0x{successor:X}")),
                );
            }
            debug_assert!(peer.is_some() || boundary || cfg_entry);
            proposed.entry(target).or_default().push((
                check.instruction_end,
                kind,
                site,
                owner,
                proof,
                relocated,
                rule_id,
                rule_version,
                conditions,
                dependencies,
            ));
        }
    }
    let proposals: Vec<_> = proposed.into_iter().collect();
    let mut rejected = BTreeSet::new();
    let mut group_start = 0;
    while group_start < proposals.len() {
        let mut group_end = group_start + 1;
        let mut max_end = proposals[group_start].1[0].0;
        while group_end < proposals.len() && proposals[group_end].0 < max_end {
            max_end = max_end.max(proposals[group_end].1[0].0);
            group_end += 1;
        }
        if group_end - group_start > 1 {
            for (target, _) in &proposals[group_start..group_end] {
                rejected.insert(*target);
            }
        }
        group_start = group_end;
    }
    for (target, fields) in proposals {
        for (
            end,
            kind,
            site,
            owner,
            proof,
            relocated,
            rule_id,
            rule_version,
            conditions,
            sources,
        ) in fields
        {
            let tiers = sources
                .iter()
                .filter_map(|source| source.strip_prefix("evidence-tier:"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
                .join(",");
            if rejected.contains(&target) {
                writeln!(
                report,
                "review-entry 0x{target:X} state=opposed source={kind} rule={rule_id}@{rule_version} conditions={conditions} tiers={tiers} site=0x{site:X} span=0x{target:X}-0x{end:X}: overlapping proposed entry instructions; entire overlap group rejected"
            )
            .unwrap();
                let mut dependencies = sources.clone();
                dependencies.insert("conflict:overlapping-proposed-entry".to_owned());
                add_evidence(
                    &mut evidence,
                    target,
                    (kind, rule_id, rule_version),
                    "overlapping-proposed-entry",
                    EvidenceState::Opposes,
                    EvidenceScope::Interpretation,
                    dependencies,
                );
            } else {
                writeln!(
                report,
                "check-entry 0x{target:X} boundary-check=passed source={kind} rule={rule_id}@{rule_version} conditions={conditions} tiers={tiers} site=0x{site:X} owner=0x{owner:X} proof={proof} relocation={relocated}"
            )
            .unwrap();
                add_evidence(
                    &mut evidence,
                    target,
                    (kind, rule_id, rule_version),
                    "entry-boundary",
                    EvidenceState::Supports,
                    EvidenceScope::Interpretation,
                    sources,
                );
            }
        }
    }
    evidence
}

fn validate_boundary(
    image: &PeImage,
    listing: &Listing,
    arch: Architecture,
    target: u64,
    already_decoded: bool,
    cfg_entry: bool,
    cfg_function: Option<&cfg::FunctionEvidence>,
) -> Result<BoundaryCheck, BoundaryFailure> {
    let decode = |va| {
        let section = section_at(image, va).filter(|s| s.executable())?;
        let offset = va - image.image_base - u64::from(section.virtual_address);
        let size = if section.virtual_size == 0 {
            section.raw_size
        } else {
            section.raw_size.min(section.virtual_size)
        };
        let len = u64::from(size).checked_sub(offset)?.min(15) as usize;
        let bytes = image_bytes(image, va, len)?;
        let instruction = Decoder::with_ip(
            (arch.pointer_size() * 8) as u32,
            bytes,
            va,
            DecoderOptions::NONE,
        )
        .decode();
        (!instruction.is_invalid()).then_some((instruction, bytes))
    };
    if let Some(&previous) = listing
        .instruction_addresses
        .range(target.saturating_sub(14)..target)
        .next_back()
    {
        let (instruction, _) = decode(previous).ok_or(BoundaryFailure::Unknown(
            "preceding instruction cannot be checked",
        ))?;
        if instruction.len() as u64 > target - previous {
            return Err(BoundaryFailure::Opposed(
                "target is inside a decoded instruction",
                EvidenceScope::EntryBoundary,
            ));
        }
    }
    let (instruction, bytes) = decode(target).ok_or(BoundaryFailure::Unknown(
        "target does not decode in initialized code",
    ))?;
    let end = target
        .checked_add(instruction.len() as u64)
        .ok_or(BoundaryFailure::Unknown(
            "target instruction address overflows",
        ))?;
    if matches!(instruction.mnemonic(), Mnemonic::Int3 | Mnemonic::Ud2)
        || bytes[..instruction.len()].iter().all(|&byte| byte == 0)
        || listing.overlaps_string(target, end)
    {
        return Err(BoundaryFailure::Opposed(
            "target overlaps data or starts with padding/trap bytes",
            EvidenceScope::Interpretation,
        ));
    }
    if !already_decoded
        && listing
            .instruction_addresses
            .range(target..end)
            .next()
            .is_some()
    {
        return Err(BoundaryFailure::Opposed(
            "target instruction would overlap a decoded boundary",
            EvidenceScope::EntryBoundary,
        ));
    }
    if cfg_entry {
        let function = cfg_function.expect("cfg entry must have function evidence");
        return Ok(BoundaryCheck {
            instruction_end: end,
            function_end: function.end,
            instruction_count: function.instruction_count,
            terminal: function.terminal_blocks > 0,
            control: "cfg-function",
        });
    }

    let mut cursor = target;
    let mut instruction_count = 0;
    let mut terminal = false;
    let mut control = "fallthrough";
    let mut function_end = end;
    for _ in 0..16 {
        let (instruction, bytes) = decode(cursor).ok_or(BoundaryFailure::Unknown(
            "function prefix does not decode in initialized code",
        ))?;
        let next = cursor
            .checked_add(instruction.len() as u64)
            .ok_or(BoundaryFailure::Unknown(
                "function prefix address overflows",
            ))?;
        if listing
            .instruction_addresses
            .range(cursor.saturating_add(1)..next)
            .next()
            .is_some()
        {
            return Err(BoundaryFailure::Opposed(
                "function prefix contains an interior decoded boundary",
                EvidenceScope::Interpretation,
            ));
        }
        if matches!(instruction.mnemonic(), Mnemonic::Int3 | Mnemonic::Ud2)
            || bytes[..instruction.len()].iter().all(|&byte| byte == 0)
            || listing.overlaps_string(cursor, next)
        {
            return Err(BoundaryFailure::Opposed(
                "function prefix overlaps data or padding/trap bytes",
                EvidenceScope::Interpretation,
            ));
        }
        instruction_count += 1;
        function_end = next;
        match instruction.flow_control() {
            FlowControl::Next => cursor = next,
            FlowControl::Call => {
                let branch = instruction.near_branch_target();
                let (_, _) = decode(branch).ok_or(BoundaryFailure::Unknown(
                    "direct call target does not decode",
                ))?;
                control = "call";
                cursor = next;
            }
            FlowControl::IndirectCall => {
                control = "indirect-call";
                cursor = next;
            }
            FlowControl::ConditionalBranch => {
                let branch = instruction.near_branch_target();
                let (_, _) = decode(branch).ok_or(BoundaryFailure::Unknown(
                    "conditional branch target does not decode",
                ))?;
                let (_, _) = decode(next).ok_or(BoundaryFailure::Unknown(
                    "conditional branch fallthrough does not decode",
                ))?;
                control = "conditional-branch";
                break;
            }
            FlowControl::UnconditionalBranch => {
                let branch = instruction.near_branch_target();
                let (_, _) = decode(branch)
                    .ok_or(BoundaryFailure::Unknown("branch target does not decode"))?;
                control = "branch";
                terminal = true;
                break;
            }
            FlowControl::IndirectBranch => {
                control = "indirect-branch";
                terminal = true;
                break;
            }
            FlowControl::Return => {
                control = "return";
                terminal = true;
                break;
            }
            FlowControl::Exception | FlowControl::Interrupt => {
                return Err(BoundaryFailure::Opposed(
                    "function prefix terminates with an exception or interrupt",
                    EvidenceScope::Interpretation,
                ));
            }
            _ => {
                control = "other-control-flow";
                break;
            }
        }
    }
    if !terminal && control == "fallthrough" {
        return Err(BoundaryFailure::Unknown(
            "function prefix has no coherent control-flow boundary",
        ));
    }
    Ok(BoundaryCheck {
        instruction_end: end,
        function_end,
        instruction_count,
        terminal,
        control,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_segments_cross_one_empty_slot_and_split_at_longer_gaps() {
        let fields = BTreeMap::from([
            (
                0x100,
                (
                    0x104,
                    "msvc-vftable",
                    0x1000,
                    true,
                    "PE-msvc-vftable",
                    1,
                    "test",
                ),
            ),
            (
                0x108,
                (
                    0x104,
                    "msvc-vftable",
                    0x1010,
                    true,
                    "PE-msvc-vftable",
                    1,
                    "test",
                ),
            ),
            (
                0x118,
                (
                    0x104,
                    "msvc-vftable",
                    0x1020,
                    true,
                    "PE-msvc-vftable",
                    1,
                    "test",
                ),
            ),
        ]);
        let decoded = BTreeSet::from([0x1000, 0x1010, 0x1020]);
        let segments = table_segments(&fields, 4, None, &decoded, |site| site == 0x104);
        assert_eq!(segments.len(), 2);
        assert_eq!((segments[0].start, segments[0].end), (0x100, 0x10c));
        assert_eq!((segments[1].start, segments[1].end), (0x118, 0x11c));
        assert_eq!(
            segments[0].peers,
            BTreeMap::from([(0x100, 0x1000), (0x108, 0x1010)])
        );
        assert_eq!(segments[1].peers, BTreeMap::from([(0x118, 0x1020)]));
        assert_eq!(
            table_segments(&fields, 4, None, &decoded, |_| false).len(),
            3
        );
    }

    #[test]
    fn table_segments_exclude_targets_created_only_by_prior_hints() {
        let fields = BTreeMap::from([
            (
                0x100,
                (
                    0x100,
                    "msvc-crt-xc",
                    0x1000,
                    true,
                    "PE-msvc-crt-xc",
                    1,
                    "test",
                ),
            ),
            (
                0x104,
                (
                    0x100,
                    "msvc-crt-xc",
                    0x1010,
                    true,
                    "PE-msvc-crt-xc",
                    1,
                    "test",
                ),
            ),
        ]);
        let decoded = BTreeSet::from([0x1000, 0x1010]);
        let hints = BTreeSet::from([0x1010]);
        let segments = table_segments(&fields, 4, Some(&hints), &decoded, |_| false);
        assert_eq!(segments[0].peers, BTreeMap::from([(0x100, 0x1000)]));
    }

    #[test]
    fn table_identity_uses_vftable_first_slot_and_excludes_non_table_owners() {
        assert_eq!(table_identity("msvc-vftable", 0x1008, 8), Some(0x1000));
        assert_eq!(table_identity("msvc-crt-xc", 0x2000, 8), Some(0x2000));
        assert_eq!(table_identity("msvc-unwind", 0x3000, 8), None);
    }
}
