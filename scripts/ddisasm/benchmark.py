# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

"""Benchmark two DDisasm builds sequentially on the same inputs."""

import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import time


def run(tool, binary, directory, threads, pe, env, load_only):
    directory.mkdir()
    cmd = [str(tool), "--threads", str(threads), "--ir", "out.gtirb"]
    if pe:
        cmd.extend(("--msvc-structures", "structures.tsv"))
    cmd.append(str(binary))
    with (directory / "ddisasm.log").open("wb") as log:
        start = time.perf_counter()
        if not load_only:
            subprocess.run(cmd, cwd=directory, env=env, stdout=log, stderr=log, check=True)
            return time.perf_counter() - start

        # The native CLI flushes phase progress to stderr. Stop as soon as
        # loading is complete; this mode intentionally produces no usable IR.
        marker = b"]    compute "
        with subprocess.Popen(cmd, cwd=directory, env=env, stdout=log,
                              stderr=subprocess.PIPE) as process:
            tail = b""
            try:
                while byte := process.stderr.read(1):
                    log.write(byte)
                    tail = (tail + byte)[-len(marker):]
                    if tail == marker:
                        return time.perf_counter() - start
                raise RuntimeError(f"disassembly did not reach compute: {directory / 'ddisasm.log'}")
            finally:
                if process.poll() is None:
                    process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="path to the baseline ddisasm.exe")
    parser.add_argument("candidate", type=Path, help="path to the candidate ddisasm.exe")
    parser.add_argument("input", type=Path, help="input binary")
    parser.add_argument("--output", type=Path, required=True, help="new directory for logs and IR")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--spill", choices=("auto", "0", "1"), default="auto")
    parser.add_argument("--mapped-index", action="store_true")
    parser.add_argument("--load-only", action="store_true",
                        help="stop at disassembly compute to isolate startup and fact loading")
    args = parser.parse_args()
    if args.repeats < 1 or args.threads < 1:
        parser.error("--repeats and --threads must be positive")

    binary = args.input.resolve(strict=True)
    tools = {"baseline": args.baseline.resolve(strict=True),
             "candidate": args.candidate.resolve(strict=True)}
    with binary.open("rb") as stream:
        pe = stream.read(2) == b"MZ"
    env = os.environ.copy()
    env["DDISASM_MAPPED_INDEX"] = str(int(args.mapped_index))
    env.pop("DDISASM_SPILL_FACTS", None)
    if args.spill != "auto":
        env["DDISASM_SPILL_FACTS"] = args.spill

    args.output.mkdir(parents=True)
    samples = {name: [] for name in tools}
    for trial in range(args.repeats):
        order = tuple(tools) if trial % 2 == 0 else tuple(reversed(tools))
        for name in order:
            directory = args.output / f"{trial + 1}-{name}"
            seconds = run(tools[name], binary, directory, args.threads, pe, env, args.load_only)
            samples[name].append(seconds)
            print(f"{directory.name}: {seconds:.3f} s", flush=True)

    medians = {name: statistics.median(values) for name, values in samples.items()}
    report = {
        "input": str(binary),
        "threads": args.threads,
        "spill": args.spill,
        "mapped_index": args.mapped_index,
        "load_only": args.load_only,
        "seconds": samples,
        "median_seconds": medians,
        "speedup": medians["baseline"] / medians["candidate"],
    }
    (args.output / "timings.json").write_text(json.dumps(report, indent=2) + "\n",
                                             encoding="utf-8")
    print(f"Median speedup: {report['speedup']:.3f}x")


if __name__ == "__main__":
    main()
