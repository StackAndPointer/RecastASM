# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

"""Compare a persistent PE disassembly with fresh runs of the same hint sets."""

import argparse
from pathlib import Path
import subprocess
import sys

import gtirb


STRUCTURES = "msvc-structures.tsv"
IR = "out.gtirb"
COMPARE = Path(__file__).with_name("compare-analysis.py").resolve()


def run(command, directory, log, timeout, **kwargs):
    with (directory / log).open("wb") as stream:
        return subprocess.run(
            command, cwd=directory, stderr=stream, check=True, timeout=timeout, **kwargs
        )


def code_blocks(path):
    (module,) = gtirb.IR.load_protobuf(str(path)).modules
    return {(block.address, block.size) for block in module.code_blocks}


def scan(args, directory):
    run(
        [args.printer, "--ir", IR, "--asm", "debug.asm", "--format", "pe",
         "--syntax", "masm", "--listing-mode", "debug"],
        directory, "printer.log", args.timeout,
    )
    run(
        [args.recast, "scan-fixups", args.input, "debug.asm", "--arch", args.arch,
         "--gtirb", IR, "--out", "fixups.txt"],
        directory, "scan.log", args.timeout, stdout=subprocess.DEVNULL,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--ddisasm", type=Path, required=True)
    parser.add_argument("--printer", type=Path, required=True)
    parser.add_argument("--recast", type=Path, required=True)
    parser.add_argument("--arch", choices=("x86", "x64"), required=True)
    parser.add_argument("--hint-a", type=lambda text: int(text, 0), required=True)
    parser.add_argument("--hint-b", type=lambda text: int(text, 0), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    for name in ("input", "ddisasm", "printer", "recast"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.out = args.out.resolve()
    args.out.mkdir(parents=True)
    if args.hint_a == args.hint_b:
        parser.error("the two hint addresses must be distinct")

    baseline = [args.ddisasm, "--ir", IR, "--msvc-structures", STRUCTURES, args.input]
    hint_sets = [[], [args.hint_a], [args.hint_b], []]
    request = "".join(
        " ".join(["replace", *(f"{address:#x}" for address in hints)]) + "\n"
        for hints in hint_sets[1:]
    )
    session = args.out / "session"
    session.mkdir()
    process = run(
        [*baseline, "--feedback-stdin"], session, "ddisasm.log", args.timeout,
        input=request.encode("ascii"), stdout=subprocess.PIPE,
    )
    expected = [f"feedback-v1 ready {i}".encode() for i in range(1, 5)]
    if process.stdout.splitlines() != expected:
        raise ValueError(f"incorrect protocol replies: {process.stdout!r}")

    observed = []
    for i, hints in enumerate(hint_sets, 1):
        fresh = args.out / f"full-{i}"
        fresh.mkdir()
        retained = session if i == 1 else session / f"feedback-{i}"
        command = list(baseline)
        if hints:
            (fresh / "hints.tsv").write_text(
                "".join(f"disassembly.known_code\t{address:#x}\n" for address in hints),
                encoding="ascii",
            )
            command.extend(["--hints", "hints.tsv"])
        run(command, fresh, "ddisasm.log", args.timeout)
        subprocess.run(
            [sys.executable, COMPARE, fresh / IR, retained / IR], check=True,
            timeout=args.timeout,
        )
        for directory in (fresh, retained):
            scan(args, directory)
        for name in (STRUCTURES, "fixups.txt"):
            if (fresh / name).read_bytes() != (retained / name).read_bytes():
                raise ValueError(f"round {i}: {name} differs")
        observed.append(code_blocks(retained / IR))
        print(f"Round {i}: normalized GTIRB, structure evidence and fixups matched.", flush=True)

    before, added, replaced, cleared = observed
    if before == added or before == replaced or added == replaced or before != cleared:
        raise ValueError("fixture did not change distinct code blocks and restore the baseline")

    failure = args.out / "invalid-request"
    failure.mkdir()
    with (failure / "ddisasm.log").open("wb") as stream:
        result = subprocess.run(
            [*baseline, "--feedback-stdin"], cwd=failure, timeout=args.timeout,
            input=b"replace invalid\nreplace\n", stdout=subprocess.PIPE, stderr=stream,
        )
    if result.returncode == 0 or result.stdout.splitlines() != expected[:1]:
        raise ValueError("invalid request did not terminate the session without an acknowledgement")
    print("Invalid update terminated the session; no later request was accepted.", flush=True)


if __name__ == "__main__":
    main()
