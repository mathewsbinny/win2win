"""Account for every indexed x86 entry against a pinned offline graph export."""

import argparse
from bisect import bisect_left
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
import pefile

from export_leaf import read_code
from plan_image import indexed_functions, load_pcs
from reconstruction_cache import digest
from reconstruction_coverage import GraphEdges
from verify_graph_export import RECORDS, compare as verify_export, read_json


HANDOFF_GRAPH_FILES = ("graph-manifest.json", "pcs.u32le", "edges.u32le", "switches.u32le",
                       "ingress.u32le", "ingress-provenance.u32le")
REVIEW_SCHEMA = "win2win.graph-index-review.v1"
REVIEW_STATES = {"historical_exclusion", "explained", "open"}


def index_rows(path, image_hash, pe, raw_sha256):
    data = path.read_bytes()
    index_hash = sha256(data).hexdigest()
    if path.suffix.lower() != ".csv":
        if raw_sha256 is not None:
            raise ValueError("a raw index digest is only applicable to CSV")
        return indexed_functions(json.loads(data), pe, image_hash), index_hash

    if raw_sha256 != index_hash:
        raise ValueError("raw index CSV requires its matching --raw-index-sha256")
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""))
    if not reader.fieldnames or "pc" not in reader.fieldnames:
        raise ValueError("raw index CSV requires a pc column")
    base = pe.OPTIONAL_HEADER.ImageBase
    end = base + pe.OPTIONAL_HEADER.SizeOfImage
    rows = {}
    for row in reader:
        entry = int(row["pc"], 16)
        if not base <= entry < end or entry in rows:
            raise ValueError(f"invalid or duplicate indexed entry {entry:#x}")
        rows[entry] = {"preferred_va": entry, "name": row.get("name"),
                       "index_origin": row.get("origin"), "index_scan_status": row.get("status")}
    if not rows:
        raise ValueError("raw index CSV has no entries")
    return [rows[entry] for entry in sorted(rows)], index_hash


def load_review(path, image_hash, index_hash, graph_hashes, unadmitted):
    if path is None:
        return {}, None, None
    raw = path.read_bytes()
    review = json.loads(raw)
    identity = (review.get("schema"), review.get("image_sha256"), review.get("index_sha256"))
    legacy_pins = {name: graph_hashes[name] for name in RECORDS}
    review_pins = review.get("graph_pins")
    if (identity != (REVIEW_SCHEMA, image_hash, index_hash)
            or review_pins not in (graph_hashes, legacy_pins)):
        raise ValueError("entry review belongs to a different image, index, or pinned graph")
    evidence_hashes = {}
    reviews = {}
    for record in review["entries"]:
        entry = record["entry"]
        if type(entry) is not int or entry not in unadmitted or entry in reviews:
            raise ValueError(f"review must identify a unique unadmitted indexed entry: {entry!r}")
        if (record["disposition"] not in REVIEW_STATES or not isinstance(record["reason"], str)
                or not record["reason"].strip()):
            raise ValueError(f"invalid review disposition or empty reason for {entry:#x}")
        blockers = record.get("blocked_by", [])
        if (not isinstance(blockers, list)
                or any(type(target) is not int or target == entry or target not in unadmitted
                       for target in blockers)
                or len(set(blockers)) != len(blockers)):
            raise ValueError(f"invalid blocked_by entries for {entry:#x}")
        evidence = record["evidence"]
        if not isinstance(evidence, list) or not evidence:
            raise ValueError(f"review has no evidence for {entry:#x}")
        for item in evidence:
            reference = (path.parent / item["path"]).resolve()
            if reference not in evidence_hashes:
                evidence_hashes[reference] = digest(reference)
            if item["sha256"] != evidence_hashes[reference]:
                raise ValueError(f"review evidence digest changed: {reference}")
        reviews[entry] = record
    return reviews, sha256(raw).hexdigest(), review_pins


def instruction_at(pe, decoder, entry):
    try:
        data = read_code(pe, entry, 15)
    except ValueError:
        return None
    instruction = next(decoder.disasm(data, entry, count=1), None)
    if instruction is None:
        return None
    return {"pc": entry, "size": instruction.size, "bytes": instruction.bytes.hex(),
            "instruction": f"{instruction.mnemonic} {instruction.op_str}".strip()}


def open_priority(incoming, owner, review):
    group = review.get("evidence_group") if review else None
    if incoming:
        return 0, "pinned-incoming-edge"
    if group == "pinned_callback_publication":
        return (2 if review.get("blocked_by") else 1), group
    if group in {"pinned_transfer_requires_review", "pinned_operand_requires_use_proof",
                 "installed_table_slot"}:
        return 3, group
    if owner or group == "pinned_instruction_overlap":
        return 4, "pinned-instruction-overlap"
    if group == "unadmitted_transfer_sources":
        return 5, group
    if group == "pinned_non_pointer_operands":
        return 7, group
    return 6, "entry-provenance"


def audit(image, index, raw_sha256, pins, graph, review, output):
    graph_report = verify_export(pins, graph)
    if not graph_report["matches"]:
        raise ValueError("graph export failed pin verification")
    raw_image = image.read_bytes()
    image_hash = sha256(raw_image).hexdigest()
    pe = pefile.PE(data=raw_image, fast_load=True)
    base, size = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.SizeOfImage
    if not any((item["sha256"], item["base"], item["size"]) == (image_hash, base, size)
               for item in graph_report["candidate_images"]):
        raise ValueError("indexed image identity does not match the graph export")
    graph_hashes = {name: record["actual"] for name, record in graph_report["streams"].items()}
    if graph_report["full_graph_pins"]:
        graph_hashes["graph-manifest.json"] = graph_report["manifest_file"]["actual"]
    functions, index_hash = index_rows(index, image_hash, pe, raw_sha256)
    pcs = load_pcs(graph / "pcs.u32le", graph_hashes["pcs.u32le"])
    positions = {row["preferred_va"]: bisect_left(pcs, row["preferred_va"]) for row in functions}
    unadmitted = {entry for entry, position in positions.items()
                  if position == len(pcs) or pcs[position] != entry}
    reviews, review_hash, review_pins = load_review(review, image_hash, index_hash, graph_hashes, unadmitted)
    edges = GraphEdges(graph / "edges.u32le", graph_hashes["edges.u32le"], unadmitted)
    incoming_edges = edges.incoming_for(unadmitted)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    summary_counts = Counter()
    priorities = Counter()
    ranked = []
    output.mkdir(parents=True, exist_ok=False)
    with (output / "index-entries.jsonl").open("w", encoding="utf-8", newline="\n") as ledger:
        for function in functions:
            entry = function["preferred_va"]
            record = {"entry": entry, "graph_entry_admitted": entry not in unadmitted}
            for key in ("name", "translation_status", "index_origin", "index_scan_status"):
                if function.get(key) is not None:
                    record[key] = function[key]
            if entry not in unadmitted:
                state = "graph_admitted"
            else:
                prior = positions[entry] - 1
                owner = None
                if prior >= 0 and 0 < entry - pcs[prior] < 15:
                    candidate = instruction_at(pe, decoder, pcs[prior])
                    if candidate and entry < candidate["pc"] + candidate["size"]:
                        owner = candidate
                incoming = incoming_edges[entry]
                review_row = reviews.get(entry)
                record.update(pinned_instruction_owner=owner, pinned_incoming_edges=incoming,
                              standalone_instruction=instruction_at(pe, decoder, entry))
                state = "open_unreviewed"
                if review_row:
                    record["review"] = review_row
                    state = review_row["disposition"]
                    if state == "open":
                        state = "open_reviewed"
                    elif incoming:
                        state = "open_review_conflict"
                if state in {"open_reviewed", "open_unreviewed", "open_review_conflict"}:
                    rank, priority = open_priority(incoming, owner, review_row)
                    record.update(priority=priority)
                    priorities[priority] += 1
                    ranked.append((rank, entry, {
                        "entry": entry, "priority": priority, "reviewed": review_row is not None,
                        "pinned_incoming_edge_count": len(incoming),
                        "blocked_by": review_row.get("blocked_by", []) if review_row else [],
                        "pinned_instruction_owner": owner,
                        "reason": review_row["reason"] if review_row else None,
                    }))
            record["disposition"] = state
            summary_counts[state] += 1
            ledger.write(json.dumps(record, separators=(",", ":")) + "\n")

    counts = {name: summary_counts[name] for name in
              ("graph_admitted", "historical_exclusion", "explained", "open_reviewed",
               "open_unreviewed", "open_review_conflict")}
    summary = {"schema": "win2win.graph-index-accounting.v1", "image_sha256": image_hash,
               "index_sha256": index_hash, "graph_pins": graph_hashes,
               "full_graph_pins": graph_report["full_graph_pins"],
               "review_sha256": review_hash, "review_graph_pins": review_pins,
               "indexed_entries": len(functions),
               "graph_unadmitted": len(unadmitted), "dispositions": counts,
               "all_unadmitted_reviewed": counts["open_unreviewed"] == counts["open_review_conflict"] == 0,
               "open_priorities": dict(sorted(priorities.items())),
               "priority_entries": [row for _, _, row in sorted(ranked)[:24]]}
    (output / "index-accounting.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def handoff_inputs(directory, image):
    directory = directory.resolve(strict=True)
    receipt = read_json(directory / "handoff-manifest.json")
    if not isinstance(receipt, dict) or receipt.get("schema") != "win2win.reconstruction-handoff.v1":
        raise ValueError("unsupported reconstruction handoff schema")
    if receipt["image_sha256"] != digest(image):
        raise ValueError("handoff belongs to a different PE32 image")
    expected = {"function-index.json", "graph-pins.json"}
    expected.update(f"graph/{name}" for name in HANDOFF_GRAPH_FILES)
    files = receipt["files"]
    if not isinstance(files, dict) or files.keys() != expected:
        raise ValueError("handoff must bind the index, pins, and all six graph files")
    for name, sha in files.items():
        path = directory / name
        if not path.resolve(strict=True).is_relative_to(directory) or digest(path) != sha:
            raise ValueError(f"handoff artifact changed or points outside the bundle: {name}")
    pins = directory / "graph-pins.json"
    supplied_pins = read_json(pins)
    full_pins = {"directory": "graph", "sha256": {
        name: files[f"graph/{name}"] for name in HANDOFF_GRAPH_FILES}}
    legacy_pins = {"directory": "graph", "sha256": {
        name: full_pins["sha256"][name] for name in RECORDS}}
    if supplied_pins not in (full_pins, legacy_pins):
        raise ValueError("graph pins disagree with the handoff manifest")
    graph = directory / "graph"
    manifest = read_json(graph / "graph-manifest.json")
    if not isinstance(manifest, dict) or manifest.get("schema") != "win2win.graph-export.v1":
        raise ValueError("unsupported handoff graph schema")
    if manifest.get("diagnostics") != []:
        raise ValueError("handoff graph manifest contains diagnostics or omits the diagnostics list")
    for key, name, width in (("ingress", "ingress.u32le", 4),
                             ("ingress_provenance", "ingress-provenance.u32le", 12)):
        metadata = manifest.get(key)
        count = metadata.get("records") if isinstance(metadata, dict) else None
        if (type(count) is not int or count < 0 or (graph / name).stat().st_size != width * count
                or metadata.get("sha256") != files[f"graph/{name}"]):
            raise ValueError(f"graph stream does not match the handoff graph manifest: {name}")
    return directory / "function-index.json", pins, graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--handoff", type=Path, help="portable reconstruction evidence bundle")
    parser.add_argument("--index", type=Path)
    parser.add_argument("--raw-index-sha256", help="required for a CSV with a pc column")
    parser.add_argument("--pins", type=Path)
    parser.add_argument("--graph", type=Path, help="fresh graph-export directory")
    parser.add_argument("--reviews", type=Path, help="SHA-bound entry review JSON")
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    parser.add_argument("--require-reviewed", action="store_true",
                        help="return 3 for missing reviews or conflicting pinned edges")
    args = parser.parse_args()
    explicit = (args.index, args.pins, args.graph)
    if args.handoff:
        if any(explicit) or args.raw_index_sha256:
            parser.error("--handoff cannot be combined with explicit graph or index inputs")
    elif not all(explicit):
        parser.error("provide --handoff or all of --index, --pins, and --graph")
    try:
        index, pins, graph = handoff_inputs(args.handoff, args.image) if args.handoff else explicit
        report = audit(args.image, index, args.raw_index_sha256, pins, graph,
                       args.reviews, args.out)
    except (OSError, ValueError, KeyError, TypeError, pefile.PEFormatError) as error:
        parser.exit(2, f"function index audit failed: {error}\n")
    print(json.dumps(report, indent=2))
    return 3 if args.require_reviewed and not report["all_unadmitted_reviewed"] else 0


if __name__ == "__main__":
    sys.exit(main())
