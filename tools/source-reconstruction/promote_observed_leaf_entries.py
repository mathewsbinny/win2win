"""Create a separate PE32 function index from rechecked archived leaf calls."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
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


def trace_events(trace_root, relative, sequences, image_hash, image_base):
    path = (trace_root / relative).resolve(strict=True)
    if not path.is_relative_to(trace_root):
        raise ValueError("archived trace escapes the supplied root")
    hasher = sha256()
    events = {}
    with path.open("rb") as stream:
        first = stream.readline()
        hasher.update(first)
        header = json.loads(first)
        if header["type"] != "run" or header["sha256"] != image_hash or header["image_base"] != image_base:
            raise ValueError("archived trace does not describe this image")
        for line in stream:
            hasher.update(line)
            event = json.loads(line)
            sequence = event.get("seq")
            if sequence in sequences:
                events[sequence] = event
    return hasher.hexdigest(), events


def call_witnesses(trace_root, evidence, pe, image_hash, pcs, *, allow_missing=False):
    wanted = {(site, row["target_va"]) for row in evidence["candidates"] for site in row["observed_call_sites"]}
    witnessed = defaultdict(list)
    endpoint_faults, archive_faults = [], []
    by_trace = defaultdict(list)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    for row in evidence["witnesses"]:
        if (row["site_va"], row["target_va"]) not in wanted:
            raise ValueError("archived witness does not belong to a reviewed pair")
        by_trace[row["trace"]].append(row)
    for relative, rows in by_trace.items():
        sequences = {row["sequence"] for row in rows}
        try:
            archive_hash, events = trace_events(trace_root, relative, sequences, image_hash, image_base)
        except (OSError, ValueError, KeyError) as error:
            if not allow_missing:
                raise
            archive_faults.extend({"site_va": row["site_va"], "target_va": row["target_va"],
                                   "trace": relative, "sequence": row["sequence"], "reason": str(error)}
                                  for row in rows)
            continue
        for row in rows:
            event = events.get(row["sequence"])
            key = row["site_va"], row["target_va"]
            if archive_hash != row["trace_sha256"]:
                reason = "archived trace SHA-256 differs"
            elif event is None:
                reason = "archived sequence is missing"
            elif event.get("type") != row["kind"] or event.get("branch") != "call":
                reason = "archived sequence no longer identifies the claimed call"
            else:
                reason = None
            if reason is not None:
                if not allow_missing:
                    raise ValueError(f"archived call witness changed: {reason}")
                archive_faults.append({"site_va": key[0], "target_va": key[1], "trace": relative,
                                       "sequence": row["sequence"], "reason": reason})
                continue
            for name, address in zip(("source", "target"), key):
                recorded = event.get(name)
                if (not isinstance(recorded, dict) or address != recorded.get("preferred_va")
                        or address - image_base != recorded.get("rva") or not has_pc(pcs, address)):
                    detail = {"site_va": key[0], "target_va": key[1], "trace": relative,
                              "sequence": row["sequence"], "endpoint": name}
                    if not allow_missing:
                        raise ValueError(f"archived call endpoint disagrees with the pinned image: {detail}")
                    endpoint_faults.append(detail)
                    break
            else:
                witnessed[key].append(row)
    missing = wanted - witnessed.keys()
    if missing and not allow_missing:
        raise ValueError("one or more reviewed calls lack a matching trace event")
    return witnessed, missing, endpoint_faults, archive_faults


def review_join(join, limit, offset):
    if join.get("schema") != "win2win.entry-witness-join.v1":
        raise ValueError("expected an entry witness join")
    candidates, witnesses = [], []
    remaining = 0
    for row in join["unindexed_typed_call_targets"]:
        if row["non_call_predecessor"]:
            continue
        calls = [call for call in row["witnesses"] if call["typed_guest_call"]
                 and call["archive_branches"] == ["call"] and call["native_witnesses"]]
        if not calls:
            continue
        if offset <= remaining < offset + limit:
            target = row["address"]
            candidates.append({"target_va": target, "observed_call_sites": sorted({call["site"] for call in calls})})
            witnesses.extend({**event, "site_va": call["site"], "target_va": target}
                             for call in calls for event in call["native_witnesses"])
        remaining += 1
    return {"image_sha256": join["image_sha256"], "index_sha256": join["index_sha256"],
            "pinned_graph": join["graph_pins"], "candidates": candidates, "witnesses": witnesses,
            "join_candidate_count": remaining}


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
    if graph["budget_exhausted"]:
        raise ValueError("leaf exceeded the 128-instruction CFG budget")
    if not instructions or instructions[0]["address"] != entry:
        raise ValueError(f"leaf has no decoded instruction at its proposed entry {entry:#x}")
    for row in instructions:
        address, end = row["address"], row["address"] + row["size"]
        if not has_pc(pcs, address):
            raise ValueError(f"decoded instruction {address:#x} is outside the pinned PC set")
        if end > next_entry:
            raise ValueError(f"instruction {address:#x} ends at {end:#x} beyond the neighboring entry {next_entry:#x}")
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
            destination = "unresolved" if target is None else hex(target)
            raise ValueError(f"leaf has a nonlocal or nonforward {kind} edge from {source:#x} to {destination}")
        outgoing[source].add(kind)
        direct.add((source, target, PINNED_KINDS[kind]))
    valid_outgoing = ({"return"}, {"fallthrough"}, {"branch_taken", "branch_not_taken"})
    if any(outgoing[va] not in valid_outgoing for va in addresses) or graph_edges.matching_records(direct) != direct:
        raise ValueError("leaf has an incomplete or unpinned forward path")
    return instructions, raw


def resume_join(path, image_hash, index_hash, review_hash, join):
    raw = path.read_bytes()
    previous = json.loads(raw)
    if (previous.get("schema"), previous.get("image_sha256"), previous.get("derived_index_sha256"),
            previous.get("review_sha256"), previous.get("graph_pins"),
            previous.get("review_index_sha256", previous.get("original_index_sha256"))) != (
            "win2win.observed-leaf-admission.v1", image_hash, index_hash, review_hash,
            join["graph_pins"], join["index_sha256"]):
        raise ValueError("previous admission does not match the PE, graph, witness join and supplied index")
    if previous.get("join_limit") is None:
        raise ValueError("previous admission was not a bounded witness-join batch")
    attempted = len(previous["admitted"]) + len(previous["rejected"])
    end = previous.get("next_join_offset", attempted)
    start = previous.get("join_offset", 0)
    if type(start) is not int or type(end) is not int or start < 0 or attempted < 1 or end != start + attempted:
        raise ValueError("previous admission has an invalid witness-join cursor")
    extents = previous.get("admitted_extents")
    if extents is None:
        extents = [[row["entry_va"], row["body_end_va"]] for row in previous["admitted"]]
    if any(type(lo) is not int or type(hi) is not int or lo >= hi for lo, hi in extents):
        raise ValueError("previous admission has invalid accepted leaf bounds")
    return end, extents, sha256(raw).hexdigest()


def admit(image, index, graph, review, trace_root, tool, out, *, join_limit=None, previous=None, jobs=1):
    raw_index = index.read_bytes()
    index_hash = sha256(raw_index).hexdigest()
    image_hash, tool_hash = digest(image), digest(tool)
    original = json.loads(raw_index)
    raw_review = review.read_bytes()
    review_hash = sha256(raw_review).hexdigest()
    evidence = json.loads(raw_review)
    offset, preserved_extents, previous_hash = 0, [], None
    if previous is not None:
        if join_limit is None:
            raise ValueError("resuming requires a bounded witness join")
        offset, preserved_extents, previous_hash = resume_join(previous, image_hash, index_hash, review_hash, evidence)
    if join_limit is not None:
        evidence = review_join(evidence, join_limit, offset)
    if evidence["image_sha256"] != image_hash or (previous is None and evidence["index_sha256"] != index_hash):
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
        witnessed, missing, endpoint_faults, archive_faults = call_witnesses(
            trace_root, evidence, pe, image_hash, pcs, allow_missing=previous is not None)
    missing_sites = defaultdict(list)
    for site, entry in sorted(missing):
        missing_sites[entry].append(site)
    existing = {row["preferred_va"] for row in original_rows}
    if existing & candidates.keys():
        raise ValueError("review attempts to change an existing function entry")
    if any(lo not in existing or hi > image_end for lo, hi in preserved_extents):
        raise ValueError("the continuation index does not preserve an accepted extent")
    addresses = sorted(existing | candidates.keys())
    out.mkdir(parents=True, exist_ok=False)
    admitted, rejected = [], []
    sites = sorted({site for site, _ in witnessed})

    def inspect(entry):
        following = bisect_left(addresses, entry) + 1
        next_entry = addresses[following] if following < len(addresses) else image_end
        try:
            if entry in missing_sites:
                sites_text = ", ".join(f"{site:#x}" for site in missing_sites[entry])
                raise ValueError(f"archived call endpoints were not confirmed at {sites_text}")
            if any(lo < entry < hi for lo, hi in preserved_extents):
                raise ValueError("entry would split a previously accepted leaf")
            instructions, raw = verify_leaf(tool, image, entry, next_entry, pcs, incoming[entry], graph_edges)
        except (ValueError, subprocess.SubprocessError) as error:
            return entry, None, None, str(error)
        return entry, instructions, raw, None

    def finish(item):
        entry, instructions, raw, error = item
        if error is not None:
            return False, {"entry_va": entry, "reason": error}
        body = {row["address"] for row in instructions}
        if any(edge["site_va"] not in body for pc in body - {entry} for edge in interior_incoming[pc]):
            return False, {"entry_va": entry, "reason": "a pinned edge from outside the leaf enters its interior"}
        cfg_path = out / f"cfg-{entry:08x}.json"
        coverage_path = out / f"coverage-{entry:08x}.json"
        try:
            cfg_path.write_bytes(raw)
            subprocess.run([tool, "coverage", image, coverage_path, "--entry", hex(entry), "--entry-only",
                            "--max-instructions", "128"], timeout=90, check=True)
            coverage = load(coverage_path)
            if (coverage["schema"] != "win2win.coverage.v1" or coverage["unsupported"]
                    or coverage["budget_exhausted"] or coverage["supported_instruction_forms"] != len(instructions)
                    or coverage["admitted_instructions"] != len(instructions) or coverage["discovery_diagnostics"]):
                raise ValueError("coverage does not support every instruction in the reviewed leaf")
        except (ValueError, subprocess.SubprocessError) as error:
            return False, {"entry_va": entry, "reason": str(error)}
        return True, {"entry_va": entry, "body_end_va": max(row["address"] + row["size"] for row in instructions),
                      "instructions": len(instructions), "sites": candidates[entry]["observed_call_sites"],
                      "observations": sum(len(witnessed[(site, entry)]) for site in candidates[entry]["observed_call_sites"]),
                      "cfg": cfg_path.name, "coverage": coverage_path.name}

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        confirmed = pool.map(lambda site: source_is_indirect_call(tool, image, site), sites)
        for site, is_indirect in zip(sites, confirmed, strict=True):
            if not is_indirect:
                raise ValueError(f"{site:#x}: observed source does not decode as an indirect call")
        inspected = list(pool.map(inspect, sorted(candidates)))
        interiors = {row["address"] for entry, instructions, _, error in inspected if error is None
                     for row in instructions if row["address"] != entry}
        interior_incoming = graph_edges.incoming_for(interiors)
        for accepted, row in pool.map(finish, inspected):
            (admitted if accepted else rejected).append(row)
    verify_graph(graph, pins)
    if (digest(image) != image_hash or digest(index) != index_hash or digest(tool) != tool_hash
            or digest(review) != review_hash or (previous is not None and digest(previous) != previous_hash)):
        raise ValueError("an admission input changed during verification")
    added = [{"rva": row["entry_va"] - image_base, "preferred_va": row["entry_va"], "translation_status": "admitted"}
             for row in admitted]
    merged = sorted([*original_rows, *added], key=lambda row: row["preferred_va"])
    derived = {**original, "function_count": len(merged), "functions": merged}
    (out / "derived-index.json").write_text(json.dumps(derived, indent=2) + "\n", encoding="utf-8")
    report = {"schema": "win2win.observed-leaf-admission.v1", "image_sha256": image_hash,
              "original_index_sha256": index_hash, "derived_index_sha256": digest(out / "derived-index.json"),
              "graph_pins": pins, "prior_entries": len(original_rows), "derived_entries": len(merged),
              "review_sha256": review_hash, "review_index_sha256": evidence["index_sha256"],
              "join_limit": join_limit, "join_offset": offset if join_limit is not None else None,
              "next_join_offset": offset + len(candidates) if join_limit is not None else None,
              "join_candidate_count": evidence.get("join_candidate_count"), "previous_admission_sha256": previous_hash,
              "admitted_extents": sorted([*preserved_extents, *[[row["entry_va"], row["body_end_va"]]
                                                               for row in admitted]]),
              "witness_endpoint_faults": endpoint_faults, "witness_archive_faults": archive_faults,
              "admitted": admitted, "rejected": rejected}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "index", "graph", "review", "trace-root", "tool", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--join-limit", type=int,
                        help="read a witness join and review at most this many archive-backed entries")
    parser.add_argument("--continue-from", type=Path, help="resume a bounded witness join with its previous admission report")
    parser.add_argument("--jobs", type=int, default=1, help="number of concurrent static CFG and coverage checks")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 16:
        parser.error("--jobs must be between 1 and 16")
    if args.join_limit is not None and args.join_limit < 1:
        parser.error("--join-limit must be positive")
    try:
        report = admit(args.image.resolve(), args.index.resolve(), args.graph.resolve(), args.review.resolve(),
                       args.trace_root.resolve(), args.tool.resolve(), args.out.resolve(),
                       join_limit=args.join_limit, previous=args.continue_from, jobs=args.jobs)
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(2, f"{error}\n")
    print(f'{len(report["admitted"])} admitted, {len(report["rejected"])} held, '
          f'{report["derived_entries"]} total entries')
    return int(bool(report["rejected"]))


if __name__ == "__main__":
    raise SystemExit(main())
