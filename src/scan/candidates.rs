// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Listing, PeImage, Section, decode_pointer,
    evidence::{Class, Field},
    is_internal_address, patterns, scannable, section_at,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    EmitPointer,
    EmitString,
    EmitMasked,
    AlreadyRelocatable,
    KeepLiteral,
    Review,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EvidenceLevel {
    Strong,
    Weak,
    Conflict,
}

pub(super) struct Candidate<'a> {
    pub(super) site: u64,
    pub(super) target: u64,
    pub(super) section: &'a str,
    pub(super) source_line: Option<usize>,
    pub(super) original_bytes: &'a [u8],
    pub(super) source_bytes_match: bool,
    pub(super) symbolic: bool,
    pub(super) evidence: Option<&'a Field>,
    pub(super) action: Action,
    pub(super) level: EvidenceLevel,
    pub(super) reason: &'static str,
    pub(super) overlap_group: Option<usize>,
    pub(super) overlap_span: Option<(u64, u64)>,
    pub(super) overlap_interpretations: Option<String>,
}

pub(super) fn collect<'a>(
    image: &'a PeImage,
    listing: &Listing,
    width: usize,
    evidence: Option<&'a BTreeMap<u64, Field>>,
) -> Result<Vec<Candidate<'a>>, String> {
    let mut candidates = Vec::new();

    for section in &image.sections {
        if !scannable(section) {
            continue;
        }
        let raw_size = usize::try_from(section.raw_size).map_err(|_| "PE section is too large")?;
        let raw_offset =
            usize::try_from(section.raw_offset).map_err(|_| "PE section offset is too large")?;
        if raw_size < width
            || raw_offset
                .checked_add(raw_size)
                .is_none_or(|end| end > image.bytes.len())
        {
            continue;
        }
        for offset in 0..=raw_size - width {
            let site = image.image_base
                + u64::from(section.virtual_address)
                + u64::try_from(offset).map_err(|_| "PE section offset is too large")?;
            let original = &image.bytes[raw_offset + offset..raw_offset + offset + width];
            if let Some(candidate) = classify(image, listing, section, site, original, evidence) {
                candidates.push(candidate);
            }
        }
    }

    if let Some(rows) = evidence {
        let seen: BTreeSet<_> = candidates
            .iter()
            .filter(|c| c.evidence.is_some())
            .map(|c| c.site)
            .collect();
        if let Some(site) = rows.keys().find(|site| !seen.contains(site)) {
            return Err(format!(
                "DDisasm evidence at 0x{site:X} does not match a scannable PE candidate"
            ));
        }
    }
    Ok(candidates)
}

pub(super) fn resolve_overlaps(candidates: &mut [Candidate<'_>]) {
    candidates.sort_by_key(|candidate| candidate.site);
    let mut group = 0;
    let mut index = 0;
    while index < candidates.len() {
        let start = index;
        let mut end = candidates[index]
            .site
            .saturating_add(candidates[index].original_bytes.len() as u64);
        index += 1;
        while index < candidates.len() && candidates[index].site < end {
            end = end.max(
                candidates[index]
                    .site
                    .saturating_add(candidates[index].original_bytes.len() as u64),
            );
            index += 1;
        }
        if index - start < 2 {
            continue;
        }
        group += 1;
        let span = (
            candidates[start].site,
            candidates[start..index]
                .iter()
                .map(|candidate| {
                    candidate
                        .site
                        .saturating_add(candidate.original_bytes.len() as u64)
                })
                .max()
                .unwrap_or(end),
        );
        for candidate in &mut candidates[start..index] {
            candidate.overlap_group = Some(group);
            candidate.overlap_span = Some(span);
            candidate.level = EvidenceLevel::Conflict;
            candidate.reason =
                "overlapping pointer candidates have mutually exclusive field interpretations";
            if matches!(
                candidate.action,
                Action::EmitPointer | Action::EmitString | Action::EmitMasked
            ) {
                candidate.action = Action::Review;
            }
        }
        let interpretations = candidates[start..index]
            .iter()
            .map(|candidate| {
                format!(
                    "0x{:X}->0x{:X}/{}",
                    candidate.site,
                    candidate.target,
                    candidate.original_bytes.len()
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        for candidate in &mut candidates[start..index] {
            candidate.overlap_interpretations = Some(interpretations.clone());
        }
    }
}

fn classify<'a>(
    image: &'a PeImage,
    listing: &Listing,
    section: &'a Section,
    site: u64,
    original: &'a [u8],
    evidence: Option<&'a BTreeMap<u64, Field>>,
) -> Option<Candidate<'a>> {
    let width = original.len();
    let target = decode_pointer(original, width);
    if !is_internal_address(image, target) {
        return None;
    }
    let target_section = section_at(image, target)?;
    // A DB string or DUP can span the site without a new VA annotation.
    // Only an exact record, never a covering line, is eligible for folding.
    let record = listing.records.get(&site);
    let source = listing.bytes_match(site, original);
    let source_bytes_match = source == Some(true);
    let source_line = record.map(|r| r.line).or_else(|| {
        source?;
        listing
            .records
            .range(..site)
            .next_back()
            .map(|(_, r)| r.line)
    });
    let symbolic = record.is_some_and(|r| r.symbolic == Some(target));
    let hint = evidence.and_then(|rows| rows.get(&site));
    let literal = hint.is_some_and(|h| h.class == Class::Literal);
    let target_is_instruction =
        target_section.executable() && listing.instruction_addresses.contains(&target);
    let target_is_known = listing.records.contains_key(&target);
    let aligned = site % width as u64 == 0;
    let end = site + width as u64;
    // The old scanner padded each string by 128 bytes, then searched
    // another 128 bytes either side of the candidate (inclusive).
    let text_nearby = evidence.is_none()
        && listing.overlaps_string(site.saturating_sub(257), end.saturating_add(257));
    let has_interior_label = listing
        .label_addresses
        .range((site + 1)..end)
        .next()
        .is_some();

    let (action, level, reason) = if literal && source_bytes_match && !symbolic {
        (
            Action::KeepLiteral,
            EvidenceLevel::Strong,
            "listing preserves the non-pointer field identified by DDisasm",
        )
    } else if literal {
        (
            Action::Review,
            EvidenceLevel::Conflict,
            "literal evidence conflicts with listing symbol or bytes",
        )
    } else if hint.is_some() && (!target_is_instruction || !source_bytes_match) {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "MSVC code pointer evidence lacks matching bytes or an executable instruction boundary",
        )
    } else if symbolic && source_bytes_match {
        (
            Action::AlreadyRelocatable,
            EvidenceLevel::Strong,
            "listing already emits a symbolic internal address",
        )
    } else if !aligned && source_bytes_match {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "internal address is unaligned; packed data may be valid, but automatic pointer repair is disabled",
        )
    } else if listing.overlaps_string(site, end) && source_bytes_match {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "listing emits a string literal whose bytes also resemble an internal address",
        )
    } else if text_nearby && source_bytes_match {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "pointer candidate is adjacent to printer-emitted string data; automatic repair is disabled",
        )
    } else if has_interior_label && source_bytes_match {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "a source label falls inside the pointer bytes; automatic folding would lose that label",
        )
    } else if source_bytes_match && target_is_instruction && evidence.is_some() && hint.is_none() {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "instruction boundary alone is insufficient without MSVC pointer evidence",
        )
    } else if source_bytes_match
        && target_is_instruction
        && record.is_some_and(|r| listing.can_fold(r, site, target, width))
    {
        (
            Action::EmitPointer,
            EvidenceLevel::Strong,
            if hint.is_some() {
                "verified missing code reference in a DDisasm structure"
            } else {
                "raw bytes match and target is a known instruction boundary"
            },
        )
    } else if source_bytes_match && target_is_instruction {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "instruction target verified, but MASM directives cannot be folded safely",
        )
    } else if source_bytes_match && target_section.executable() && target_is_known {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "raw bytes match an internal executable address, but the target is not a known instruction boundary",
        )
    } else if width == 4
        && aligned
        && source_bytes_match
        && !has_interior_label
        && section.characteristics & 0x8000_0000 != 0
        && record.is_some_and(|r| listing.can_fold(r, site, target, width))
        && patterns::string_column(image, listing, site, target)
    {
        (
            Action::EmitString,
            EvidenceLevel::Strong,
            "verified string pointer between four symbolic peers in a fixed-stride table",
        )
    } else if source_bytes_match && target_is_known && !target_section.executable() {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "raw bytes match an internal data address; inspect whether this is a pointer or a numeric constant",
        )
    } else if source_bytes_match {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "raw bytes match an internal address, but the listing target evidence is incomplete",
        )
    } else if source.is_none() {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "listing does not provide all bytes at this site",
        )
    } else {
        (
            Action::Review,
            EvidenceLevel::Weak,
            "internal address found in PE bytes, but listing bytes do not match",
        )
    };
    Some(Candidate {
        site,
        target,
        section: &section.name,
        source_line,
        original_bytes: original,
        source_bytes_match,
        symbolic,
        evidence: hint,
        action,
        level,
        reason,
        overlap_group: None,
        overlap_span: None,
        overlap_interpretations: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(site: u64, action: Action) -> Candidate<'static> {
        Candidate {
            site,
            target: 0x1000,
            section: ".data",
            source_line: None,
            original_bytes: &[0; 8],
            source_bytes_match: true,
            symbolic: false,
            evidence: None,
            action,
            level: EvidenceLevel::Strong,
            reason: "verified candidate",
            overlap_group: None,
            overlap_span: None,
            overlap_interpretations: None,
        }
    }

    #[test]
    fn overlapping_intervals_form_transitive_conflict_groups() {
        let mut candidates = vec![
            candidate(0x100, Action::EmitPointer),
            candidate(0x104, Action::Review),
            candidate(0x108, Action::EmitString),
            candidate(0x120, Action::EmitPointer),
        ];
        resolve_overlaps(&mut candidates);
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.overlap_group)
                .collect::<Vec<_>>(),
            vec![Some(1), Some(1), Some(1), None]
        );
        assert_eq!(candidates[0].action, Action::Review);
        assert_eq!(candidates[2].action, Action::Review);
        assert_eq!(candidates[0].level, EvidenceLevel::Conflict);
        assert_eq!(candidates[1].level, EvidenceLevel::Conflict);
        assert!(candidates[1].reason.contains("mutually exclusive"));
        assert_eq!(candidates[0].overlap_span, Some((0x100, 0x110)));
        assert_eq!(candidates[1].overlap_span, candidates[0].overlap_span);
        assert_eq!(candidates[2].overlap_span, candidates[0].overlap_span);
        assert_eq!(candidates[3].action, Action::EmitPointer);

        let labeled = [
            (
                "transitive-overlap-component",
                true,
                candidates[0].overlap_group.is_some(),
            ),
            (
                "isolated-interval",
                false,
                candidates[3].overlap_group.is_some(),
            ),
        ];
        let (mut tp, mut fp, mut tn, mut fn_) = (0, 0, 0, 0);
        for (_, expected_conflict, predicted_conflict) in labeled {
            match (expected_conflict, predicted_conflict) {
                (true, true) => tp += 1,
                (false, true) => fp += 1,
                (false, false) => tn += 1,
                (true, false) => fn_ += 1,
            }
        }
        eprintln!(
            "candidate-overlap confusion rule=pointer-overlap@1 TP={tp} FP={fp} TN={tn} FN={fn_}"
        );
        assert_eq!((fp, fn_), (0, 0));
    }
}
