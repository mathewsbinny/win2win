"""Inventory scoped CFG evidence and reject regressions against protected graph records."""

from bisect import bisect_left
from functools import lru_cache
from hashlib import sha256
import json
from struct import Struct


# Layout of the pinned edge stream emitted for the full graph audit.
PINNED_KINDS = {"fallthrough": 0, "branch_taken": 1, "branch_not_taken": 2,
                "call_continuation": 3, "call_direct": 4, "jump_direct": 5}


EDGE = Struct("<III")


class GraphEdges:
    """Query the exact edge stream, keeping incoming edge order and duplicates."""

    def __init__(self, path, digest=None, incoming_targets=()):
        self._data = path.read_bytes()
        if len(self._data) % EDGE.size:
            raise ValueError("pinned edge stream contains a partial record")
        if digest is not None and sha256(self._data).hexdigest() != digest:
            raise ValueError(f"pinned graph changed: {path.name}")
        self._indices = range(len(self._data) // EDGE.size)
        self._incoming = {target: [] for target in incoming_targets}
        self._sorted = True
        previous = (0, 0, 0)
        for edge in EDGE.iter_unpack(self._data):
            if edge < previous:
                self._sorted = False
            previous = edge
            source, target, kind = edge
            if target in self._incoming:
                self._incoming[target].append({"site_va": source, "graph_edge_kind": kind})

    def _at(self, index):
        return EDGE.unpack_from(self._data, index * EDGE.size)

    def matching_records(self, records):
        if not records:
            return set()
        if not self._sorted:
            return {edge for edge in EDGE.iter_unpack(self._data) if edge in records}
        found = set()
        for edge in records:
            position = bisect_left(self._indices, edge, key=self._at)
            if position < len(self._indices) and self._at(position) == edge:
                found.add(edge)
        return found

    def matching_kinds(self, pairs):
        kinds = {pair: set() for pair in pairs}
        if not kinds:
            return kinds
        if not self._sorted:
            for source, target, kind in EDGE.iter_unpack(self._data):
                pair = (source, target)
                if pair in kinds:
                    kinds[pair].add(kind)
            return kinds
        for pair, observed in kinds.items():
            position = bisect_left(self._indices, (*pair, 0), key=self._at)
            while position < len(self._indices):
                source, target, kind = self._at(position)
                if (source, target) != pair:
                    break
                observed.add(kind)
                position += 1
        return kinds

    def outgoing_for(self, source):
        if not self._sorted:
            return [edge for edge in EDGE.iter_unpack(self._data) if edge[0] == source]
        start = bisect_left(self._indices, (source, 0, 0), key=self._at)
        end = bisect_left(self._indices, (source + 1, 0, 0), lo=start, key=self._at)
        return [self._at(index) for index in range(start, end)]

    def incoming_for(self, targets):
        remaining = {target: [] for target in targets if target not in self._incoming}
        if remaining:
            for source, target, kind in EDGE.iter_unpack(self._data):
                if target in remaining:
                    remaining[target].append({"site_va": source, "graph_edge_kind": kind})
            self._incoming.update(remaining)
        return {target: self._incoming[target] for target in targets}


@lru_cache(maxsize=2)
def cached_graph_edges(path, digest, incoming_targets):
    return GraphEdges(path, digest, incoming_targets)


def snapshot(boundaries, directory, digest, pins, pcs, graph_edges):
    functions = {}
    pinned_pcs = set()
    seen_edges = set()
    for boundary in boundaries:
        name = boundary["name"]
        if name in functions:
            raise ValueError(f"duplicate coverage boundary name: {name}")
        row = functions[name] = {}
        for side in ("original", "rebuilt"):
            if side not in boundary:
                continue
            info = boundary[side]
            cfg = json.loads((directory / info["cfg"]).read_bytes())
            entry, end = info["entry_va"], info["window_end_va"]
            covered = {item["address"]: item["bytes"] for item in cfg["instructions"] if entry <= item["address"] < end}
            edges = {}
            for item in cfg["edges"]:
                src, target, kind, detail = item["from"], item["to"], item["kind"], item["detail"]
                if src not in covered:
                    continue
                edges.setdefault(f"{src:#x}/{kind}", set()).add((target, detail))
                if side == "original" and target is not None and kind in PINNED_KINDS:
                    seen_edges.add((src, target, PINNED_KINDS[kind]))
            row[side] = {"entry": entry, "instructions": {f"{va:#x}": code for va, code in sorted(covered.items())},
                         "edges": {key: sorted([list(pair) for pair in values],
                                               key=lambda pair: (pair[0] is None, pair[0] or 0, pair[1]))
                                   for key, values in sorted(edges.items())},
                         "unresolved": info["unresolved_edges"], "budget_exhausted": info["cfg_budget_exhausted"]}
            if side == "original" and pcs is not None:
                for va in covered:
                    index = bisect_left(pcs, va)
                    if index < len(pcs) and pcs[index] == va:
                        pinned_pcs.add(va)
    protected = graph_edges.matching_records(seen_edges) if graph_edges is not None else set()
    return {"schema": "win2win.coverage-snapshot.v1", "original_sha256": digest, "graph_pins": pins,
            "boundaries": functions, "protected_pcs": sorted(pinned_pcs), "protected_edges": sorted(protected)}


def delta(before, after):
    return {"added": {key: after[key] for key in sorted(after.keys() - before.keys())},
            "removed": {key: before[key] for key in sorted(before.keys() - after.keys())},
            "changed": {key: {"before": before[key], "after": after[key]}
                        for key in sorted(before.keys() & after.keys()) if before[key] != after[key]}}


def compare(baseline, current):
    if baseline is not None:
        if (baseline.get("schema") != current["schema"] or baseline["original_sha256"] != current["original_sha256"]
                or baseline["graph_pins"] != current["graph_pins"]):
            raise ValueError("coverage baseline belongs to a different image or graph pin set")
    old = baseline["boundaries"] if baseline else {}
    new = current["boundaries"]
    old_entries = {f"{name}/{side}": data["entry"] for name, row in old.items() for side, data in row.items()}
    new_entries = {f"{name}/{side}": data["entry"] for name, row in new.items() for side, data in row.items()}
    changed = {}
    for name in sorted(old.keys() | new.keys()):
        for side in ("original", "rebuilt"):
            a = old.get(name, {}).get(side, {})
            b = new.get(name, {}).get(side, {})
            if not a and not b:
                continue
            changed[f"{name}/{side}"] = {
                "instructions": delta(a.get("instructions", {}), b.get("instructions", {})),
                "edges": delta(a.get("edges", {}), b.get("edges", {})),
                "unresolved": b.get("unresolved", []),
                "budget_exhausted": b.get("budget_exhausted"),
            }
    old_pcs = set(baseline["protected_pcs"]) if baseline else set()
    old_edges = {tuple(edge) for edge in baseline["protected_edges"]} if baseline else set()
    lost = {"instructions": sorted(old_pcs - set(current["protected_pcs"])),
            "edges": sorted(old_edges - {tuple(edge) for edge in current["protected_edges"]})}
    return {"schema": "win2win.coverage-diff.v1", "compared_to_baseline": baseline is not None,
            "entries": delta(old_entries, new_entries), "boundaries": changed,
            "lost_pinned_coverage": lost, "passed": not any(lost.values())}


def compare_observed_replays(baseline, current):
    """Compare measured dispatch and discovery on the same pinned image."""
    if (baseline["image_sha256"] != current["image_sha256"] or
            baseline["graph_pins"] != current["graph_pins"]):
        raise ValueError("observed replay belongs to a different image or graph pin set")
    diff = {}
    for name, key in (("instructions", "instruction_vas"), ("direct_edges", "direct_edges"),
                      ("indirect_dispatch", "observed_indirect_dispatch")):
        def records(replay):
            return {tuple(record) if isinstance(record, list) else record for record in replay[key]}

        before, after = records(baseline), records(current)
        diff[name] = {"baseline": len(before), "current": len(after),
                      "added": sorted(after - before), "unobserved_in_current": sorted(before - after)}
    return {"schema": "win2win.observed-replay-diff.v1", "image_sha256": current["image_sha256"],
            "graph_pins": current["graph_pins"], "observations": diff}
