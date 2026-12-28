# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

"""Compare scanner-driven rebuild rounds with and without DDisasm state reuse."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys
import time


COMPARE = Path(__file__).with_name("compare-analysis.py").resolve()
PASS_FIELDS = (
    "HintsSha256", "ManifestSha256", "MissingEntries", "RecoveredEntries",
    "LostEntries", "RetractedEntries", "RetractedEvidence", "RemovedEvidenceRecords",
    "WorklistEntries", "ChangedEvidenceSourceNames", "ScheduledEntries",
    "RetryAfterEvidenceRetraction",
)
ARTIFACTS = (
    "msvc-structures.tsv", "fixups.txt", "fixups.txt.code.tsv",
    "evidence-lineage.tsv", "next.tsv",
)


def run(args, command, name, flag, expected_mode):
    directory = args.out / name
    start = time.monotonic()
    print(f"Running {name}: {args.input.name}", flush=True)
    with (args.out / f"{name}.log").open("wb") as log:
        subprocess.run(
            [*command, flag, "--out", directory],
            stdout=log, stderr=subprocess.STDOUT, check=True, timeout=args.timeout,
        )
    report = json.loads((directory / "rebuild.json").read_text(encoding="utf-8"))
    if report["DDisasmExecution"] != expected_mode or not report["Passes"]:
        raise ValueError(f"Unexpected {name} execution mode or missing pass reports")
    print(f"{name}: {len(report['Passes'])} round(s), {time.monotonic() - start:.2f}s", flush=True)
    return directory, report


def compare(args, left, right):
    for field in ("InputSha256", "Mode", "SelectedPass", "UnresolvedEntries", "RefinementStop"):
        if left[1][field] != right[1][field]:
            raise ValueError(f"Reports disagree on {field}")
    if len(left[1]["Passes"]) != len(right[1]["Passes"]):
        raise ValueError("Modes ran a different number of rounds")

    for index, (full, session) in enumerate(
        zip(left[1]["Passes"], right[1]["Passes"]), 1
    ):
        if full["IncrementalUpdate"] or session["IncrementalUpdate"] != (index > 1):
            raise ValueError(f"Round {index}: unexpected reuse status")
        for field in PASS_FIELDS:
            if full[field] != session[field]:
                raise ValueError(f"Round {index}: reports disagree on {field}")
        full_dir, session_dir = (run[0] / f"pass-{index}" for run in (left, right))
        subprocess.run(
            [sys.executable, COMPARE, full_dir / f"{args.input.stem}.gtirb",
             session_dir / f"{args.input.stem}.gtirb"],
            check=True, timeout=args.timeout,
        )
        for name in ARTIFACTS:
            a, b = full_dir / name, session_dir / name
            if name == "next.tsv" and not a.exists() and not b.exists():
                continue
            if a.read_bytes() != b.read_bytes():
                raise ValueError(f"Round {index}: {name} differs")
        print(f"Round {index}: analysis, fixups, evidence and hints matched.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--recast", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--map", type=Path, help="optional matching linker MAP for assistance")
    parser.add_argument("--expect-recovered", type=lambda text: int(text, 0),
                        help="require this sole scheduled entry to be recovered on round two")
    parser.add_argument("--expect-rule",
                        help="require this accepted support rule for --expect-recovered in round one")
    parser.add_argument("--require-update", action="store_true",
                        help="fail if the backend did not reuse analysis state")
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--max-passes", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=900, help="per-command timeout in seconds")
    args = parser.parse_args()
    if args.expect_rule and args.expect_recovered is None:
        parser.error("--expect-rule requires --expect-recovered")
    args.input = args.input.resolve(strict=True)
    args.recast = args.recast.resolve(strict=True)
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=False)
    command = [
        args.recast, "rebuild", args.input, "--mode", "relocatable", "--scan-only",
        "--threads", str(args.threads), "--max-passes", str(args.max_passes),
    ]
    if args.map is not None:
        command.extend(["--map", args.map.resolve(strict=True)])

    full = run(args, command, "independent", "--no-cache", "IndependentPasses")
    session = run(args, command, "incremental", "--incremental-ddisasm", "IncrementalSessionV1")
    report = session[1]
    expected_mode = "assisted" if args.map is not None else "exe-only"
    if report["Mode"] != expected_mode:
        raise ValueError(f"Expected {expected_mode} entry discovery")
    rounds = report["Passes"]
    if (args.require_update or args.expect_recovered is not None) and len(rounds) < 2:
        raise ValueError("The scanner did not trigger a feedback update")
    if args.expect_recovered is not None:
        target = f"0x{args.expect_recovered:X}"
        if (rounds[0]["ScheduledEntries"] != [target]
                or rounds[1]["RecoveredEntries"] != 1 or report["SelectedPass"] != 2
                or report["UnresolvedEntries"] or report["RefinementStop"] != "converged"):
            raise ValueError(f"Expected a clean recovery of {target} on round two")
        if args.expect_rule:
            path = session[0] / rounds[0]["EvidenceLineage"]
            with path.open(encoding="utf-8", newline="") as lineage:
                if not any(row["entry"] == target and row["rule"] == args.expect_rule
                           and row["state"] == "supports" and row["decision"] == "accepted"
                           for row in csv.DictReader(lineage, delimiter="\t")):
                    raise ValueError(f"Expected accepted {args.expect_rule} support for {target}")
    compare(args, full, session)


if __name__ == "__main__":
    main()
