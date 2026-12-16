"""Compare a freshly exported graph with the pinned binary graph streams."""

import argparse
import json
from pathlib import Path
from struct import Struct
import sys

from compile_trace_profile import file_sha256 as digest


RECORDS = {
    "pcs.u32le": Struct("<I"),
    "edges.u32le": Struct("<III"),
    "switches.u32le": Struct("<III"),
}
INGRESS_RECORDS = {
    "ingress.u32le": (Struct("<I"), "ingress"),
    "ingress-provenance.u32le": (Struct("<III"), "ingress_provenance"),
}
MANIFEST_FILE = "graph-manifest.json"
FULL_GRAPH_FILES = RECORDS.keys() | INGRESS_RECORDS.keys() | {MANIFEST_FILE}
PROVENANCE = ("images", "discovery", "excluded_edges", "diagnostics")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def iter_records(path, layout):
    previous = None
    with path.open("rb") as stream:
        while block := stream.read(layout.size * 8192):
            for record in layout.iter_unpack(block):
                if previous is not None and record <= previous:
                    raise ValueError(f"graph stream is not sorted and unique: {path}")
                previous = record
                yield record


def record_delta(reference, candidate, layout):
    before = iter_records(reference, layout)
    after = iter_records(candidate, layout)
    left, right = next(before, None), next(after, None)
    added = removed = 0
    added_sample = []
    removed_sample = []
    while left is not None or right is not None:
        if right is None or (left is not None and left < right):
            removed += 1
            if len(removed_sample) < 8:
                removed_sample.append(left)
            left = next(before, None)
        elif left is None or right < left:
            added += 1
            if len(added_sample) < 8:
                added_sample.append(right)
            right = next(after, None)
        else:
            left, right = next(before, None), next(after, None)
    return {"added": added, "removed": removed,
            "added_sample": added_sample, "removed_sample": removed_sample}


def load_manifest(directory):
    path = directory / MANIFEST_FILE
    document = read_json(path)
    if not isinstance(document, dict) or document.get("schema") != "win2win.graph-export.v1":
        raise ValueError(f"unknown graph manifest schema: {path}")
    if set(document["records"]) != RECORDS.keys() or any(key not in document for key in PROVENANCE):
        raise ValueError(f"incomplete graph manifest: {path}")
    return document


def stream_count(path, layout):
    size = path.stat().st_size
    if size % layout.size:
        raise ValueError(f"partial record in {path.name}")
    return size // layout.size


def check_ingress(path, manifest, field, records, sha256):
    metadata = manifest.get(field)
    if (not isinstance(metadata, dict) or type(metadata.get("records")) is not int
            or metadata["records"] != records or metadata.get("sha256") != sha256):
        raise ValueError(f"graph ingress stream disagrees with its manifest: {path}")


def compare(pins_path, candidate):
    pins = read_json(pins_path)
    reference = pins_path.parent / pins["directory"]
    hashes = pins["sha256"]
    full_graph = set(hashes) == FULL_GRAPH_FILES
    if not full_graph and set(hashes) != RECORDS.keys():
        raise ValueError("pins must include either the three legacy streams or all six graph files")

    manifest = load_manifest(candidate)
    reference_manifest = reference / MANIFEST_FILE
    reference_manifest_available = reference_manifest.is_file()
    previous = load_manifest(reference) if full_graph or reference_manifest_available else None
    compared_fields = PROVENANCE + ("ingress", "ingress_provenance") if full_graph else PROVENANCE
    mismatches = [key for key in compared_fields if previous.get(key) != manifest.get(key)] if previous else []
    manifest_file = None
    stream_layouts = dict(RECORDS)
    if full_graph:
        if digest(reference_manifest) != hashes[MANIFEST_FILE]:
            raise ValueError(f"pinned graph no longer matches its digest: {MANIFEST_FILE}")
        actual_hash = digest(candidate / MANIFEST_FILE)
        manifest_file = {"pin": hashes[MANIFEST_FILE], "actual": actual_hash,
                         "matches": actual_hash == hashes[MANIFEST_FILE]}
        stream_layouts.update({name: layout for name, (layout, _) in INGRESS_RECORDS.items()})

    streams = {}
    for name, layout in stream_layouts.items():
        expected_path = reference / name
        current_path = candidate / name
        expected_count = stream_count(expected_path, layout)
        current_count = stream_count(current_path, layout)
        if digest(expected_path) != hashes[name]:
            raise ValueError(f"pinned graph no longer matches its digest: {name}")
        actual_hash = digest(current_path)
        if name in INGRESS_RECORDS:
            _, field = INGRESS_RECORDS[name]
            check_ingress(expected_path, previous, field, expected_count, hashes[name])
            check_ingress(current_path, manifest, field, current_count, actual_hash)
        else:
            if full_graph and expected_count != previous["records"][name]:
                raise ValueError(f"pinned graph record count differs from manifest: {name}")
            if current_count != manifest["records"][name]:
                raise ValueError(f"graph export record count differs from manifest: {name}")
        matches = actual_hash == hashes[name]
        change = {"added": 0, "removed": 0}
        if not matches:
            change = record_delta(expected_path, current_path, layout)
        streams[name] = {"pin": hashes[name], "actual": actual_hash, "matches": matches,
                         "records": current_count, **change}

    return {
        "schema": "win2win.graph-verification.v1",
        "matches": (not mismatches and all(row["matches"] for row in streams.values())
                    and (manifest_file is None or manifest_file["matches"])),
        "reference_manifest_available": reference_manifest_available,
        "full_graph_pins": full_graph,
        "manifest_mismatches": mismatches,
        "manifest_file": manifest_file,
        "candidate_images": manifest["images"],
        "candidate_discovery": manifest["discovery"],
        "candidate_excluded_edges": manifest["excluded_edges"],
        "streams": streams,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path, help="JSON with directory and sha256 for three legacy streams or all six graph files")
    parser.add_argument("candidate", type=Path, help="new graph-export output directory")
    args = parser.parse_args()
    try:
        report = compare(args.pins, args.candidate)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"graph verification failed: {error}\n")
    print(json.dumps(report, indent=2))
    return 0 if report["matches"] else 3


if __name__ == "__main__":
    sys.exit(main())
