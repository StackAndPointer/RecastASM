// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use crate::scan::{EntryScan, EvidenceRecord, EvidenceScope, EvidenceState};

#[derive(Default)]
pub(super) struct Refinement {
    expected: BTreeSet<u64>,
    active: BTreeSet<u64>,
    evidence: BTreeMap<u64, BTreeSet<EvidenceRecord>>,
    reverse_dependencies: BTreeMap<String, BTreeSet<u64>>,
    decoded: BTreeSet<u64>,
    selected_expected: Option<BTreeSet<u64>>,
    selected_boundaries: Option<BTreeSet<u64>>,
    selected_inputs: BTreeSet<u64>,
    baseline_boundaries: Option<BTreeSet<u64>>,
}

pub(super) struct Round {
    pub(super) select: bool,
    pub(super) fallback: bool,
    pub(super) missing: usize,
    pub(super) new_hints: usize,
    pub(super) recovered: usize,
    pub(super) lost: usize,
    pub(super) retracted: usize,
    pub(super) retractions: Vec<Retraction>,
    pub(super) removed_records: Vec<(u64, EvidenceRecord)>,
    pub(super) worklist_entries: usize,
    pub(super) changed_sources: usize,
    pub(super) scheduled_entries: Vec<u64>,
    pub(super) retry_after_retraction: bool,
    pub(super) changed_source_names: Vec<String>,
    pub(super) stop: Option<&'static str>,
}

pub(super) struct Retraction {
    pub(super) entry: u64,
    pub(super) sources: BTreeSet<String>,
    pub(super) prior_support: Vec<EvidenceRecord>,
    pub(super) boundary_vetoes: Vec<EvidenceRecord>,
}

impl Refinement {
    pub(super) fn observe(&mut self, scan: EntryScan, at_limit: bool) -> Round {
        let inputs = std::mem::take(&mut self.active);
        let pending: BTreeSet<_> = scan.expected.difference(&scan.decoded).copied().collect();
        let retractions: Vec<_> = self
            .expected
            .difference(&scan.expected)
            .map(|&entry| {
                let before = self.evidence.get(&entry).into_iter().flatten();
                Retraction {
                    entry,
                    sources: before
                        .clone()
                        .flat_map(|record| record.dependencies.iter().cloned())
                        .collect(),
                    prior_support: before
                        .filter(|record| record.state == EvidenceState::Supports)
                        .cloned()
                        .collect(),
                    boundary_vetoes: scan
                        .evidence
                        .get(&entry)
                        .into_iter()
                        .flatten()
                        .filter(|record| {
                            record.state == EvidenceState::Opposes
                                && record.scope == EvidenceScope::EntryBoundary
                        })
                        .cloned()
                        .collect(),
                }
            })
            .collect();
        let retracted = retractions.len();
        let mut changed_sources = BTreeSet::new();
        let mut affected_entries = BTreeSet::new();
        let mut worklist = self
            .expected
            .symmetric_difference(&scan.expected)
            .copied()
            .collect::<BTreeSet<_>>();
        let mut removed_records = Vec::new();
        let empty = BTreeSet::new();
        for entry in self
            .evidence
            .keys()
            .chain(scan.evidence.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            let before = self.evidence.get(&entry).unwrap_or(&empty);
            let after = scan.evidence.get(&entry).unwrap_or(&empty);
            if before != after {
                worklist.insert(entry);
                let old_keys: BTreeSet<_> = before
                    .iter()
                    .flat_map(EvidenceRecord::dependency_keys)
                    .collect();
                let new_keys: BTreeSet<_> = after
                    .iter()
                    .flat_map(EvidenceRecord::dependency_keys)
                    .collect();
                changed_sources.extend(old_keys.symmetric_difference(&new_keys).cloned());
                affected_entries.extend(
                    old_keys
                        .iter()
                        .chain(new_keys.iter())
                        .filter_map(|source| self.reverse_dependencies.get(source))
                        .flatten()
                        .copied(),
                );
                removed_records.extend(
                    before
                        .difference(after)
                        .cloned()
                        .map(|record| (entry, record)),
                );
            }
        }
        for address in self.decoded.symmetric_difference(&scan.decoded) {
            if self.expected.contains(address) || scan.expected.contains(address) {
                worklist.insert(*address);
            }
        }
        self.evidence = scan.evidence;
        self.reverse_dependencies.clear();
        for (&entry, records) in &self.evidence {
            for source in records.iter().flat_map(|record| {
                record
                    .dependency_keys()
                    .chain(std::iter::once(format!("rule:{}", record.rule)))
            }) {
                self.reverse_dependencies
                    .entry(source)
                    .or_default()
                    .insert(entry);
            }
        }
        for source in &changed_sources {
            if let Some(entries) = self.reverse_dependencies.get(source) {
                affected_entries.extend(entries.iter().copied());
            }
        }
        worklist.extend(affected_entries);
        let invalid_inputs = !inputs.is_subset(&scan.expected);
        let fallback = !self.selected_inputs.is_subset(&scan.expected);
        if fallback {
            self.selected_boundaries
                .clone_from(&self.baseline_boundaries);
            self.selected_expected = Some(scan.expected.clone());
            self.selected_inputs.clear();
        }
        let scheduled: BTreeSet<_> = pending
            .intersection(&worklist)
            .filter(|va| {
                !invalid_inputs
                    || !self
                        .selected_boundaries
                        .as_ref()
                        .is_some_and(|boundaries| boundaries.contains(va))
            })
            .copied()
            .collect();
        self.expected = scan.expected;
        self.decoded = scan.decoded.clone();
        let missing = self.expected.difference(&scan.decoded).count();
        let recovered = self.selected_boundaries.as_ref().map_or(0, |previous| {
            self.expected
                .intersection(&scan.decoded)
                .filter(|va| {
                    self.selected_expected
                        .as_ref()
                        .is_some_and(|selected| selected.contains(va))
                        && !previous.contains(va)
                })
                .count()
        });
        let lost = match (&self.selected_expected, &self.selected_boundaries) {
            (Some(expected), Some(boundaries)) => expected
                .iter()
                .filter(|va| boundaries.contains(va) && !scan.decoded.contains(va))
                .count(),
            _ => 0,
        };
        let select =
            !invalid_inputs && lost == 0 && (self.selected_boundaries.is_none() || recovered > 0);
        let new_hints = scheduled.len();
        // A mixed pass cannot establish recovery. Retry its surviving inputs
        // without the withdrawn hints, even when all survivors appeared decoded.
        let retry_after_retraction =
            invalid_inputs && !at_limit && (new_hints != 0 || !inputs.is_disjoint(&self.expected));
        let stop = if invalid_inputs {
            (!retry_after_retraction).then_some("evidence-retraction")
        } else if lost > 0 {
            Some("boundary-regression")
        } else if missing == 0 {
            Some("converged")
        } else if new_hints == 0 {
            Some("no-new-evidence")
        } else if at_limit {
            Some("pass-limit")
        } else {
            None
        };
        if stop.is_none() {
            self.active = scheduled.clone();
            self.active.extend(
                inputs
                    .intersection(&self.expected)
                    .filter(|va| retry_after_retraction || scan.decoded.contains(va))
                    .copied(),
            );
        }
        if select {
            if self.baseline_boundaries.is_none() {
                self.baseline_boundaries = Some(scan.decoded.clone());
            }
            self.selected_expected = Some(self.expected.clone());
            self.selected_boundaries = Some(scan.decoded);
            self.selected_inputs = inputs;
        }
        Round {
            select,
            fallback,
            missing,
            new_hints,
            recovered,
            lost,
            retracted,
            retractions,
            removed_records,
            worklist_entries: worklist.len(),
            changed_sources: changed_sources.len(),
            scheduled_entries: scheduled.iter().copied().collect(),
            retry_after_retraction,
            changed_source_names: changed_sources.into_iter().collect(),
            stop,
        }
    }

    pub(super) fn hints(&self) -> String {
        self.active
            .iter()
            .map(|va| format!("disassembly.known_code\t0x{va:x}\n"))
            .collect()
    }

    pub(super) fn dependency_count(&self) -> usize {
        self.evidence
            .values()
            .flatten()
            .map(|record| record.dependency_keys().count())
            .sum()
    }

    pub(super) fn reverse_dependency_count(&self) -> usize {
        self.reverse_dependencies.values().map(BTreeSet::len).sum()
    }

    pub(super) fn lineage_tsv(&self) -> String {
        let mut text =
            String::from("entry\tstate\tscope\tdecision\tsource\trule\tconclusion\tdependencies\n");
        for (&entry, records) in &self.evidence {
            for record in records {
                let state = match record.state {
                    crate::scan::EvidenceState::Supports => "supports",
                    crate::scan::EvidenceState::Opposes => "opposes",
                    crate::scan::EvidenceState::Unknown => "unknown",
                };
                let dependencies = serde_json::to_string(&record.dependencies)
                    .expect("string dependency arrays serialize");
                let scope = match record.scope {
                    crate::scan::EvidenceScope::Interpretation => "interpretation",
                    crate::scan::EvidenceScope::EntryBoundary => "entry-boundary",
                };
                let decision = if self.expected.contains(&entry) {
                    "accepted"
                } else {
                    "not-accepted"
                };
                text.push_str(&format!(
                    "0x{entry:X}\t{state}\t{scope}\t{decision}\t{}\t{}\t{}\t{dependencies}\n",
                    record.source, record.rule, record.conclusion
                ));
            }
        }
        text
    }

    pub(super) fn unresolved(&self) -> Vec<u64> {
        self.selected_boundaries
            .as_ref()
            .map(|decoded| self.expected.difference(decoded).copied().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(expected: &[u64], decoded: &[u64]) -> EntryScan {
        let evidence = expected
            .iter()
            .map(|&va| {
                (
                    va,
                    BTreeSet::from([EvidenceRecord::new(
                        "test-source",
                        "test-rule@1",
                        "test-conclusion",
                        crate::scan::EvidenceState::Supports,
                        BTreeSet::from(["test-source".to_owned()]),
                    )]),
                )
            })
            .collect();
        EntryScan {
            expected: expected.iter().copied().collect(),
            decoded: decoded.iter().copied().collect(),
            evidence,
        }
    }

    #[test]
    fn supported_missing_entries_drive_feedback_and_decoded_hints_are_retired() {
        let mut refinement = Refinement::default();
        let first = refinement.observe(scan(&[0x20, 0x2], &[0x2]), false);
        assert!(first.select);
        assert_eq!((first.missing, first.new_hints, first.stop), (1, 1, None));
        assert_eq!(refinement.hints(), "disassembly.known_code\t0x20\n");
        let next = refinement.observe(scan(&[0x9, 0x20], &[0x2, 0x20]), false);
        assert!(next.select);
        assert_eq!((next.recovered, next.missing, next.stop), (1, 1, None));
        assert_eq!(
            refinement.hints(),
            "disassembly.known_code\t0x9\ndisassembly.known_code\t0x20\n"
        );
        let last = refinement.observe(scan(&[0x9, 0x20], &[0x2, 0x9, 0x20]), true);
        assert!(last.select);
        assert_eq!((last.recovered, last.stop), (1, Some("converged")));
        assert!(refinement.unresolved().is_empty());
    }

    #[test]
    fn lost_trusted_boundary_rejects_round_even_if_it_recovers_other_entries() {
        let mut refinement = Refinement::default();
        refinement.observe(scan(&[1, 2, 3], &[1]), false);
        let next = refinement.observe(scan(&[1, 2, 3], &[2, 3]), false);
        assert!(!next.select);
        assert_eq!(
            (next.recovered, next.lost, next.stop),
            (2, 1, Some("boundary-regression"))
        );
        assert_eq!(refinement.unresolved(), vec![2, 3]);
    }

    #[test]
    fn disappeared_evidence_is_not_counted_as_recovery_or_forced_again() {
        let mut refinement = Refinement::default();
        refinement.observe(scan(&[1], &[]), false);
        let next = refinement.observe(scan(&[2], &[]), false);
        assert!(!next.select);
        assert_eq!((next.missing, next.retracted), (1, 1));
        let retracted = &next.retractions[0];
        assert_eq!(retracted.entry, 1);
        assert_eq!(
            retracted.sources,
            BTreeSet::from(["test-source".to_owned()])
        );
        assert_eq!(retracted.prior_support.len(), 1);
        assert!(retracted.boundary_vetoes.is_empty());
        assert_eq!(refinement.hints(), "disassembly.known_code\t0x2\n");
        let stuck = refinement.observe(scan(&[2], &[]), false);
        assert_eq!(stuck.stop, Some("no-new-evidence"));
        assert_eq!(refinement.unresolved(), vec![2]);
    }

    #[test]
    fn removing_one_record_preserves_independently_supported_selected_round() {
        let mut refinement = Refinement::default();
        let mut baseline = scan(&[1, 2], &[1]);
        let extra = EvidenceRecord::new(
            "test-source",
            "test-rule@1",
            "test-conclusion",
            EvidenceState::Supports,
            BTreeSet::from(["second-field".to_owned()]),
        );
        baseline.evidence.get_mut(&2).unwrap().insert(extra.clone());
        refinement.observe(baseline, false);
        let round = refinement.observe(scan(&[1, 2], &[1, 2]), false);
        assert_eq!(round.removed_records, vec![(2, extra)]);
        assert_eq!(round.retracted, 0);
        assert!(round.select && !round.fallback);
        assert!(refinement.unresolved().is_empty());
    }

    #[test]
    fn selected_pass_falls_back_when_its_input_loses_all_support() {
        let mut refinement = Refinement::default();
        refinement.observe(scan(&[1, 2], &[1]), false);
        let selected = refinement.observe(scan(&[1, 2, 3], &[1, 2]), false);
        assert!(selected.select);
        assert_eq!(refinement.unresolved(), vec![3]);

        // Even if the last pass appears to recover 3, it still carried 2
        // as a known_code input. It cannot replace the unhinted artifacts.
        let retracted = refinement.observe(scan(&[1, 3], &[1, 2, 3]), false);
        assert!(retracted.fallback && !retracted.select);
        assert_eq!(refinement.unresolved(), vec![3]);
        assert_eq!(retracted.stop, None);
        assert!(retracted.retry_after_retraction);
        assert_eq!(refinement.hints(), "disassembly.known_code\t0x3\n");

        let clean = refinement.observe(scan(&[1, 3], &[1, 3]), true);
        assert!(clean.select && !clean.fallback);
        assert_eq!(clean.stop, Some("converged"));
        assert!(refinement.unresolved().is_empty());
        assert!(refinement.hints().is_empty());
    }

    #[test]
    fn invalid_mixed_round_cannot_preempt_clean_retry_with_apparent_boundary_loss() {
        let mut refinement = Refinement::default();
        refinement.observe(scan(&[1, 2, 3], &[1]), false);
        let mut evidence = scan(&[1, 2, 3], &[]).evidence;
        let mut veto = EvidenceRecord::new(
            "PE",
            "boundary-check@1",
            "inside-decoded-instruction",
            EvidenceState::Opposes,
            BTreeSet::from(["instruction-range:0x1-0x3".to_owned()]),
        );
        veto.scope = EvidenceScope::EntryBoundary;
        evidence.get_mut(&2).unwrap().insert(veto.clone());
        let mixed = refinement.observe(EntryScan::from_evidence(evidence, [2, 3].into()), false);
        assert_eq!((mixed.lost, mixed.new_hints), (1, 0));
        assert_eq!(mixed.retracted, 1);
        assert!(mixed.removed_records.is_empty());
        assert_eq!(mixed.retractions[0].entry, 2);
        assert_eq!(mixed.retractions[0].prior_support.len(), 1);
        assert_eq!(mixed.retractions[0].boundary_vetoes, vec![veto]);
        assert!(
            refinement
                .lineage_tsv()
                .contains("0x2\topposes\tentry-boundary\tnot-accepted")
        );
        assert!(!mixed.select && mixed.retry_after_retraction);
        assert_eq!(refinement.hints(), "disassembly.known_code\t0x3\n");

        let clean = refinement.observe(scan(&[1, 3], &[1, 3]), true);
        assert!(clean.select);
        assert_eq!(clean.stop, Some("converged"));
    }

    #[test]
    fn one_pass_can_collect_evidence_without_scheduling_another_export() {
        let mut refinement = Refinement::default();
        let first = refinement.observe(scan(&[1], &[]), true);
        assert!(first.select);
        assert_eq!(first.stop, Some("pass-limit"));
        assert_eq!(refinement.unresolved(), vec![1]);
        assert!(refinement.hints().is_empty());
    }

    #[test]
    fn regression_checks_only_selected_expected_boundaries() {
        let mut refinement = Refinement::default();
        refinement.observe(scan(&[0x10], &[0x10, 0x20]), false);
        let next = refinement.observe(scan(&[0x10], &[0x20]), false);
        assert_eq!(next.lost, 1);
        assert_eq!(next.stop, Some("boundary-regression"));
    }

    #[test]
    fn reverse_index_maps_each_evidence_source_to_its_conclusions() {
        let mut refinement = Refinement::default();
        let mut current = scan(&[1, 2], &[]);
        current.evidence.insert(
            1,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "PE-vftable@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x100".into()]),
            )]),
        );
        current.evidence.insert(
            2,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "PE-vftable@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x108".into()]),
            )]),
        );
        refinement.observe(current, false);
        assert_eq!(refinement.reverse_dependency_count(), 4);
        assert_eq!(
            refinement.reverse_dependencies["rule:PE-vftable@1"],
            BTreeSet::from([1, 2])
        );
    }

    #[test]
    fn changed_evidence_requeues_only_affected_unresolved_entries() {
        let mut refinement = Refinement::default();
        let mut first = scan(&[0x10, 0x20], &[]);
        first.evidence.insert(
            0x10,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x100".into()]),
            )]),
        );
        first.evidence.insert(
            0x20,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x200".into()]),
            )]),
        );
        let initial = refinement.observe(first, false);
        assert_eq!(initial.new_hints, 2);

        let mut next = scan(&[0x10, 0x20], &[]);
        next.evidence.insert(
            0x10,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x108".into()]),
            )]),
        );
        next.evidence.insert(
            0x20,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x200".into()]),
            )]),
        );
        let changed = refinement.observe(next, false);
        assert_eq!((changed.worklist_entries, changed.changed_sources), (1, 2));
        assert_eq!(changed.new_hints, 1);
        assert_eq!(refinement.hints(), "disassembly.known_code\t0x10\n");

        let mut stable = scan(&[0x10, 0x20], &[]);
        stable.evidence.insert(
            0x10,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x108".into()]),
            )]),
        );
        stable.evidence.insert(
            0x20,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["field:0x200".into()]),
            )]),
        );
        let unchanged = refinement.observe(stable, false);
        assert_eq!((unchanged.worklist_entries, unchanged.new_hints), (0, 0));
        assert_eq!(unchanged.stop, Some("no-new-evidence"));
    }

    #[test]
    fn changed_dependency_requeues_other_conclusions_that_use_it() {
        let mut refinement = Refinement::default();
        let mut first = scan(&[0x10, 0x20], &[]);
        first.evidence.insert(
            0x10,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["cfg-edge:0x1000->0x2000".into()]),
            )]),
        );
        first.evidence.insert(
            0x20,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["cfg-edge:0x1000->0x2000".into()]),
            )]),
        );
        refinement.observe(first, false);

        let mut changed = scan(&[0x10, 0x20], &[]);
        changed.evidence.insert(
            0x10,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["cfg-edge:0x1000->0x2010".into()]),
            )]),
        );
        changed.evidence.insert(
            0x20,
            BTreeSet::from([EvidenceRecord::new(
                "PE",
                "rule@1",
                "entry",
                crate::scan::EvidenceState::Supports,
                BTreeSet::from(["cfg-edge:0x1000->0x2000".into()]),
            )]),
        );

        let round = refinement.observe(changed, false);
        assert_eq!(round.scheduled_entries, vec![0x10, 0x20]);
        assert_eq!(round.worklist_entries, 2);
    }
}
