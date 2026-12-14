"""Create a separate PE32 function index from rechecked archived leaf calls."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess

import pefile

from audit_pointer_publications import digest, verify_graph
from plan_image import has_pc, indexed_functions, load_pcs
from reconstruction_coverage import GraphEdges, PINNED_KINDS
from reconstruction_frontier import run_cfg


def load(path):
    return json.loads(path.read_bytes())


def call_witnesses(trace_root, evidence, pe, image_hash, pcs):
    wanted = {(site, row["target_va"]) for row in evidence["candidates"] for site in row["observed_call_sites"]}
    witnessed = defaultdict(list)
    cache = {}
    image_base = pe.OPTIONAL_HEADER.ImageBase
    for row in evidence["witnesses"]:
        key = row["site_va"], row["target_va"]
        if key not in wanted:
            raise ValueError("archived witness does not belong to a reviewed pair")
        relative = row["trace"]
        if relative not in cache:
            path = (trace_root / relative).resolve(strict=True)
            if not path.is_relative_to(trace_root):
                raise ValueError("archived trace escapes the supplied root")
            raw = path.read_bytes()
            archive_hash = sha256(raw).hexdigest()
            events = [json.loads(line) for line in raw.splitlines()]
            header = events[0]
            if header["type"] != "run" or header["sha256"] != image_hash or header["image_base"] != image_base:
                raise ValueError("archived trace does not describe this image")
            cache[relative] = archive_hash, {event["seq"]: event for event in events if "seq" in event}
        archive_hash, events = cache[relative]
        event = events[row["sequence"]]
        if archive_hash != row["trace_sha256"] or event["type"] != row["kind"] or event.get("branch") != "call":
            raise ValueError("archived call witness changed")
        for name, address in zip(("source", "target"), key):
            recorded = event[name]
            if address != recorded["preferred_va"] or address != image_base + recorded["rva"] or not has_pc(pcs, address):
                raise ValueError("archived call endpoints disagree with the pinned image")
        witnessed[key].append(row)
    if set(witnessed) != wanted:
        raise ValueError("one or more reviewed calls lack a matching trace event")
    return witnessed


def source_is_indirect_call(tool, image, site):
    graph, _ = run_cfg(tool, image, site, 1)
    return any(row["from"] == site and row["kind"] == "call_indirect" for row in graph["edges"])


def verify_leaf(tool, image, entry, next_entry, pcs, incoming, graph_edges):
    if any(row["graph_edge_kind"] != 4 for row in incoming):
        raise ValueError("a pinned non-call predecessor reaches the proposed entry")
    position = bisect_left(pcs, entry)
    if position:
        previous = pcs[position - 1]
        before, _ = run_cfg(tool, image, previous, 1)
        if any(row["address"] == previous and previous + row["size"] > entry for row in before["instructions"]):
            raise ValueError("entry overlaps the previous pinned instruction")
    graph, raw = run_cfg(tool, image, entry, 128)
    instructions = graph["instructions"]
    if (graph["budget_exhausted"] or not instructions or instructions[0]["address"] != entry
            or any(not has_pc(pcs, row["address"]) or row["address"] + row["size"] > next_entry
                   for row in instructions)):
        raise ValueError("leaf does not fit within pinned instructions and neighboring indexed entries")
    addresses = {row["address"] for row in instructions}
    outgoing = defaultdict(set)
    direct = set()
    for edge in graph["edges"]:
        source, target, kind = edge["from"], edge["to"], edge["kind"]
        if source not in addresses:
            raise ValueError("leaf graph contains an edge from outside the decoded body")
        if kind == "return" and target is None:
            outgoing[source].add(kind)
            continue
        if kind not in ("fallthrough", "branch_taken", "branch_not_taken") or target not in addresses or target <= source:
            raise ValueError("leaf has a call, transfer outside its body, or a backward edge")
        outgoing[source].add(kind)
        direct.add((source, target, PINNED_KINDS[kind]))
    valid_outgoing = ({"return"}, {"fallthrough"}, {"branch_taken", "branch_not_taken"})
    if any(outgoing[va] not in valid_outgoing for va in addresses) or graph_edges.matching_records(direct) != direct:
        raise ValueError("leaf has an incomplete or unpinned forward path")
    interior = addresses - {entry}
    incoming_interior = graph_edges.incoming_for(interior)
    if any(edge["site_va"] not in addresses for edges in incoming_interior.values() for edge in edges):
        raise ValueError("a pinned edge from outside the leaf enters its interior")
    return instructions, raw


def admit(image, index, graph, review, trace_root, tool, out):
    raw_index = index.read_bytes()
    index_hash = sha256(raw_index).hexdigest()
    image_hash, tool_hash = digest(image), digest(tool)
    original = json.loads(raw_index)
    evidence = load(review)
    if evidence["image_sha256"] != image_hash or evidence["index_sha256"] != index_hash:
        raise ValueError("archived review does not match the PE and original index")
    pins = evidence["pinned_graph"]
    verify_graph(graph, pins)
    pcs = load_pcs(graph / "pcs.u32le", pins["pcs.u32le"])
    candidates = {row["target_va"]: row for row in evidence["candidates"]}
    if not candidates or len(candidates) != len(evidence["candidates"]):
        raise ValueError("missing or duplicate review entries")
    graph_edges = GraphEdges(graph / "edges.u32le", pins["edges.u32le"], candidates)
    incoming = graph_edges.incoming_for(candidates)
    with pefile.PE(str(image), fast_load=True) as pe:
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
            raise ValueError("expected i386 PE32")
        original_rows = indexed_functions(original, pe, image_hash)
        image_base = pe.OPTIONAL_HEADER.ImageBase
        image_end = image_base + pe.OPTIONAL_HEADER.SizeOfImage
        witnessed = call_witnesses(trace_root, evidence, pe, image_hash, pcs)
    for site in sorted({site for site, _ in witnessed}):
        if not source_is_indirect_call(tool, image, site):
            raise ValueError(f"{site:#x}: observed source does not decode as an indirect call")
    existing = {row["preferred_va"] for row in original_rows}
    if existing & candidates.keys():
        raise ValueError("review attempts to change an existing function entry")
    addresses = sorted(existing | candidates.keys())
    out.mkdir(parents=True, exist_ok=False)
    admitted, rejected = [], []
    for entry, candidate in sorted(candidates.items()):
        following = bisect_left(addresses, entry) + 1
        next_entry = addresses[following] if following < len(addresses) else image_end
        cfg_path = out / f"cfg-{entry:08x}.json"
        coverage_path = out / f"coverage-{entry:08x}.json"
        try:
            instructions, raw = verify_leaf(tool, image, entry, next_entry, pcs, incoming[entry], graph_edges)
            cfg_path.write_bytes(raw)
            subprocess.run([tool, "coverage", image, coverage_path, "--entry", hex(entry), "--entry-only",
                            "--max-instructions", "128"], timeout=90, check=True)
            coverage = load(coverage_path)
            if (coverage["schema"] != "win2win.coverage.v1" or coverage["unsupported"]
                    or coverage["budget_exhausted"] or coverage["supported_instruction_forms"] != len(instructions)
                    or coverage["admitted_instructions"] != len(instructions) or coverage["discovery_diagnostics"]):
                raise ValueError("coverage does not support every instruction in the reviewed leaf")
        except (ValueError, subprocess.SubprocessError) as error:
            rejected.append({"entry_va": entry, "reason": str(error)})
            continue
        admitted.append({"entry_va": entry, "body_end_va": instructions[-1]["address"] + instructions[-1]["size"],
                         "instructions": len(instructions), "sites": candidate["observed_call_sites"],
                         "observations": sum(len(witnessed[(site, entry)]) for site in candidate["observed_call_sites"]),
                         "cfg": cfg_path.name, "coverage": coverage_path.name})
    verify_graph(graph, pins)
    if digest(image) != image_hash or digest(index) != index_hash or digest(tool) != tool_hash:
        raise ValueError("an admission input changed during verification")
    added = [{"rva": row["entry_va"] - image_base, "preferred_va": row["entry_va"], "translation_status": "admitted"}
             for row in admitted]
    merged = sorted([*original_rows, *added], key=lambda row: row["preferred_va"])
    derived = {**original, "function_count": len(merged), "functions": merged}
    (out / "derived-index.json").write_text(json.dumps(derived, indent=2) + "\n", encoding="utf-8")
    report = {"schema": "win2win.observed-leaf-admission.v1", "image_sha256": image_hash,
              "original_index_sha256": index_hash, "derived_index_sha256": digest(out / "derived-index.json"),
              "graph_pins": pins, "prior_entries": len(original_rows), "derived_entries": len(merged),
              "admitted": admitted, "rejected": rejected}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "index", "graph", "review", "trace-root", "tool", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = admit(args.image.resolve(), args.index.resolve(), args.graph.resolve(), args.review.resolve(),
                       args.trace_root.resolve(), args.tool.resolve(), args.out.resolve())
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(2, f"{error}\n")
    print(f'{len(report["admitted"])} admitted, {len(report["rejected"])} held, '
          f'{report["derived_entries"]} total entries')
    return int(bool(report["rejected"]))


if __name__ == "__main__":
    raise SystemExit(main())
