# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

"""Compare DDisasm analysis results without comparing generated GTIRB UUIDs."""

import argparse
from collections import Counter, defaultdict
from pathlib import Path
import re

import gtirb


def snapshot(path):
    ir = gtirb.IR.load_protobuf(str(path))
    nodes = {}
    module_keys = []
    results = []

    for index, module in enumerate(ir.modules):
        key = (index, module.name)
        module_keys.append(key)
        for section in module.sections:
            section_key = (key, section.name, section.address, frozenset(section.flags))
            for interval in section.byte_intervals:
                interval_key = (section_key, interval.address, interval.size,
                                bytes(interval.contents))
                nodes[interval.uuid] = interval_key
                for block in interval.blocks:
                    nodes[block.uuid] = (key, section.name, interval.address, block.offset,
                                         block.size, type(block).__name__,
                                         getattr(block, "decode_mode", None))
        for symbol in module.symbols:
            if isinstance(symbol.referent, gtirb.ProxyBlock):
                # A proxy has no address. Use the multiset of its referencing symbols.
                nodes.setdefault(symbol.referent.uuid, []).append(
                    (symbol.name, symbol.at_end))
        for proxy in module.proxies:
            nodes[proxy.uuid] = (key, "proxy", tuple(sorted(nodes.get(proxy.uuid, []))))
        for symbol in module.symbols:
            target = nodes[symbol.referent.uuid] if symbol.referent else symbol.value
            nodes[symbol.uuid] = (symbol.name, symbol.at_end, target)

    for key, module in zip(module_keys, ir.modules):
        expressions = []
        for interval in module.byte_intervals:
            for offset, expr in interval.symbolic_expressions.items():
                if isinstance(expr, gtirb.SymAddrConst):
                    operands = (nodes[expr.symbol.uuid],)
                elif isinstance(expr, gtirb.SymAddrAddr):
                    operands = (nodes[expr.symbol1.uuid], nodes[expr.symbol2.uuid], expr.scale)
                else:
                    raise ValueError(f"unsupported symbolic expression: {type(expr)}")
                expressions.append((nodes[interval.uuid], offset, operands, expr.offset,
                                    frozenset(expr.attributes)))

        def aux(name):
            table = module.aux_data.get(name)
            return table.data if table is not None else {}

        def node_key(ref):
            # The GTIRB decoder resolves UUIDs to nodes when they exist in the IR.
            return nodes[ref.uuid if isinstance(ref, gtirb.Node) else ref]

        def members(mapping, identifier):
            return frozenset(node_key(ref) for ref in mapping.get(identifier, ()))

        entries, blocks, names = (aux(name) for name in
                                  ("functionEntries", "functionBlocks", "functionNames"))
        functions = Counter(
            (members(entries, fn), members(blocks, fn), node_key(names[fn]) if fn in names else None)
            for fn in entries.keys() | blocks.keys() | names.keys()
        )
        sccs = defaultdict(list)
        for node, component in aux("SCCs").items():
            sccs[component].append(node_key(node))

        def offset_table(name):
            return Counter((node_key(offset.element_id), offset.displacement, value)
                           for offset, value in aux(name).items())

        results.append({
            "module metadata": (key, module.isa, module.file_format, module.byte_order,
                                module.preferred_addr, module.rebase_delta,
                                nodes[module.entry_point.uuid] if module.entry_point else None),
            "sections": Counter((s.name, s.address, frozenset(s.flags)) for s in module.sections),
            "byte intervals": Counter(nodes[bi.uuid] for bi in module.byte_intervals),
            "blocks": Counter(nodes[b.uuid] for b in module.byte_blocks),
            "proxies": Counter(nodes[p.uuid] for p in module.proxies),
            "symbols": Counter(nodes[s.uuid] for s in module.symbols),
            "symbolic expressions": Counter(expressions),
            "symbolic expression sizes": offset_table("symbolicExpressionSizes"),
            "padding": offset_table("padding"),
            "forwarded symbols": Counter((node_key(src), node_key(dst))
                                         for src, dst in aux("symbolForwarding").items()),
            "functions": functions,
            "strongly connected components": Counter(
                frozenset(Counter(group).items()) for group in sccs.values()),
        })

    cfg = Counter((nodes[e.source.uuid], nodes[e.target.uuid], e.label) for e in ir.cfg)
    return results, cfg


def compare(left, right):
    old_modules, old_cfg = snapshot(left)
    new_modules, new_cfg = snapshot(right)
    if len(old_modules) != len(new_modules):
        raise ValueError("module count differs")
    for index, (old, new) in enumerate(zip(old_modules, new_modules)):
        for label, value in old.items():
            if value != new[label]:
                raise ValueError(f"module {index}: {label} differ")
    if old_cfg != new_cfg:
        raise ValueError("CFG edges differ")
    print(f"Matched {len(old_modules)} module(s) and {sum(old_cfg.values())} CFG edges.")


def compare_relations(left, right, match_generated_aggregates=False):
    def files(root):
        return {p.relative_to(root): p for p in root.rglob("*")
                if p.suffix in {".facts", ".csv"}}

    def split_aggregates(relations):
        named = {}
        generated = defaultdict(Counter)
        for rel, path in relations.items():
            aggregate = re.fullmatch(r"(__agg_(?:single|subclause))\d*\.csv", rel.name)
            if aggregate is None:
                named[rel] = path
            else:
                with path.open("rb") as stream:
                    rows = frozenset(Counter(stream).items())
                generated[rel.parent, aggregate[1]][rows] += 1
        return named, generated

    old, new = files(left), files(right)
    if not old:
        raise ValueError("no baseline debug relations")
    count = len(old)
    if match_generated_aggregates:
        old, old_aggregates = split_aggregates(old)
        new, new_aggregates = split_aggregates(new)
        if old_aggregates != new_aggregates:
            raise ValueError("generated aggregate relations differ")

    if old.keys() != new.keys():
        raise ValueError("missing or different sets of debug relations")
    for rel in sorted(old):
        with old[rel].open("rb") as a, new[rel].open("rb") as b:
            if Counter(a) != Counter(b):
                raise ValueError(f"relation differs: {rel}")
    print(f"Matched {count} debug relations.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--debug-dirs", nargs=2, type=Path, metavar=("BASELINE", "CANDIDATE"))
    parser.add_argument("--match-generated-aggregates", action="store_true",
                        help="match numbered Souffle aggregate tables by content within each stage")
    args = parser.parse_args()
    if args.match_generated_aggregates and not args.debug_dirs:
        parser.error("--match-generated-aggregates requires --debug-dirs")
    compare(args.baseline, args.candidate)
    if args.debug_dirs:
        compare_relations(*args.debug_dirs, match_generated_aggregates=args.match_generated_aggregates)


if __name__ == "__main__":
    main()
