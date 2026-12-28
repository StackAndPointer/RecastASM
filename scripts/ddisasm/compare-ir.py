# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

"""Compare two export-pe runs, using the GTIRB protobufs rather than printer text."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from gtirb.proto import IR_pb2


def snapshot(path):
    ir = IR_pb2.IR()
    with path.open("rb") as stream:
        if not stream.read(8).startswith(b"GTIRB"):
            raise ValueError(f"invalid GTIRB header: {path}")
        ir.ParseFromString(stream.read())
    (module,) = ir.modules
    blocks = {}
    code = set()
    for section in module.sections:
        for interval in section.byte_intervals:
            for block in interval.blocks:
                address = interval.address + block.offset
                if block.HasField("code"):
                    obj = block.code
                    code.add(address)
                else:
                    obj = block.data
                blocks[obj.uuid] = (address, obj.size)
    symbols = {}
    for symbol in module.symbols:
        if symbol.referent_uuid in blocks:
            address, size = blocks[symbol.referent_uuid]
            symbols[symbol.uuid] = address + (size if symbol.at_end else 0)
        elif symbol.HasField("value"):
            symbols[symbol.uuid] = symbol.value
    pointers = {}
    contents = []
    for section in module.sections:
        for interval in section.byte_intervals:
            contents.append((interval.address, interval.contents))
            for offset, expr in interval.symbolic_expressions.items():
                if expr.HasField("addr_const") and expr.addr_const.symbol_uuid in symbols:
                    ref = expr.addr_const
                    pointers[interval.address + offset] = symbols[ref.symbol_uuid] + ref.offset
    return pointers, code, sorted(contents)


def read_run(directory):
    manifest = directory / "export-manifest.json"
    settings = json.loads(manifest.read_text(encoding="utf-8-sig"))["Settings"]
    native = settings.pop("NativeMsvc", False)
    if native and "MsvcStructuresSha256" not in settings:
        raise ValueError(f"missing native structure hash: {manifest}")
    rows = {}
    structures = {}
    for key, name in (("MsvcEvidenceSha256", "msvc-evidence.tsv"),
                      ("MsvcStructuresSha256", "msvc-structures.tsv")):
        if key not in settings:
            continue
        path = directory / name
        content = path.read_bytes()
        if settings.pop(key).lower() != hashlib.sha256(content).hexdigest():
            raise ValueError(f"hash mismatch: {path}")
        lines = content.decode("ascii").splitlines()
        if key == "MsvcEvidenceSha256":
            for line in lines:
                relation, site, width, item, score, kind = line.split("\t")
                site = int(site, 16)
                if relation != "disassembly.data_object_point" or item != "symbol" or site in rows:
                    raise ValueError(f"bad or duplicate hint: {line}")
                rows[site] = (int(width), int(score), kind)
        else:
            if not lines or lines[0] != "msvc-structures-v1\towner\tsite\tvalue\twidth\tclass\treason":
                raise ValueError(f"invalid structure header: {path}")
            for line in lines[1:]:
                tag, owner, site, value, size, role, reason = line.split("\t")
                site = int(site, 16)
                if native:
                    rows[site] = (int(size), {"code": 1, "literal": -1}[role], reason)
                width, score, kind = rows[site]
                if (tag != "field" or site in structures or int(size) != width
                        or role != ("code" if score > 0 else "literal") or reason != kind):
                    raise ValueError(f"structure/hint mismatch: {line}")
                structures[site] = (int(owner, 16), int(value, 16))
            if structures.keys() != rows.keys():
                raise ValueError(f"incomplete structure evidence: {path}")
    return settings, rows, structures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("enhanced", type=Path)
    parser.add_argument("--same-ir", action="store_true",
                        help="Compare two GTIRB files directly, ignoring generated UUIDs")
    args = parser.parse_args()
    if args.same_ir:
        left, right = snapshot(args.baseline), snapshot(args.enhanced)
        for label, old, new in zip(("pointers", "code starts", "section bytes"), left, right):
            if old != new:
                raise ValueError(f"GTIRB mismatch: {label}")
        print(f"Matched {len(left[0])} pointers, {len(left[1])} code starts and "
              f"{len(left[2])} byte intervals.")
        return
    before, prior, _ = read_run(args.baseline)
    after, rows, structures = read_run(args.enhanced)
    if before != after:
        raise ValueError("input, tools or analysis settings differ")
    name = Path(before["InputName"]).with_suffix(".gtirb")
    old, old_code, old_data = snapshot(args.baseline / name)
    new, code, data = snapshot(args.enhanced / name)
    if old_data != data:
        raise ValueError("GTIRB input bytes differ")
    added = new.keys() - old.keys()
    lost = old.keys() - new.keys()
    changed = {a for a in old.keys() & new.keys() if old[a] != new[a]}
    counts = Counter()
    bad = []
    missing = []
    literals = []
    for site, (width, score, kind) in rows.items():
        counts[kind, "scored"] += 1
        if site in old:
            counts[kind, "before"] += 1
        if site in new:
            counts[kind, "after"] += 1
        raw = next((buf[site - va : site - va + width] for va, buf in data
                    if va <= site and site + width <= va + len(buf)), b"")
        value = int.from_bytes(raw, "little")
        if len(raw) != width or (site in structures and structures[site][1] != value):
            raise ValueError(f"evidence does not match GTIRB bytes at {site:#x}")
        if score > 0 and site not in new:
            missing.append(hex(site))
        elif score > 0 and (new[site] != value or new[site] not in code):
            bad.append(hex(site))
        elif score < 0 and site in new:
            literals.append(hex(site))
    reasons = sorted({kind for _, _, kind in rows.values()})
    report = {
        "input_sha256": before["InputSha256"],
        "resolved_absolute_expressions": {"before": len(old), "after": len(new)},
        "by_reason": {k: {m: counts[k, m] for m in ("scored", "before", "after")} for k in reasons},
        "added": len(added),
        "removed": len(lost),
        "retargeted": len(changed),
        "changed_outside_evidence": len((added | lost | changed) - rows.keys() - prior.keys()),
        "evidence_sites_added": len(rows.keys() - prior.keys()),
        "evidence_sites_removed": len(prior.keys() - rows.keys()),
        "code_block_starts_added": len(code - old_code),
        "code_block_starts_removed": len(old_code - code),
        "invalid_positive_targets": bad,
        "unresolved_positive_sites": missing,
        "symbolized_literal_sites": literals,
    }
    print(json.dumps(report, indent=2))
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
