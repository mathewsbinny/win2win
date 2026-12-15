"""Compare a freshly exported graph with the pinned binary graph streams."""

import argparse
import json
from pathlib import Path
from struct import Struct
import sys

from reconstruction_cache import digest


RECORDS = {
    "pcs.u32le": Struct("<I"),
    "edges.u32le": Struct("<III"),
    "switches.u32le": Struct("<III"),
}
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
    path = directory / "graph-manifest.json"
    document = read_json(path)
    if not isinstance(document, dict) or document.get("schema") != "win2win.graph-export.v1":
        raise ValueError(f"unknown graph manifest schema: {path}")
    if set(document["records"]) != RECORDS.keys() or any(key not in document for key in PROVENANCE):
        raise ValueError(f"incomplete graph manifest: {path}")
    return document


def compare(pins_path, candidate):
    pins = read_json(pins_path)
    reference = pins_path.parent / pins["directory"]
    hashes = pins["sha256"]
    if set(hashes) != RECORDS.keys():
        raise ValueError("pins must include the PC, edge, and switch streams")
    manifest = load_manifest(candidate)
    reference_manifest = reference / "graph-manifest.json"
    mismatches = []
    if reference_manifest.is_file():
        previous = load_manifest(reference)
        mismatches = [key for key in PROVENANCE if previous[key] != manifest[key]]

    streams = {}
    for name, layout in RECORDS.items():
        expected_path = reference / name
        current_path = candidate / name
        expected_size = expected_path.stat().st_size
        current_size = current_path.stat().st_size
        if expected_size % layout.size or current_size % layout.size:
            raise ValueError(f"partial record in {name}")
        if current_size // layout.size != manifest["records"][name]:
            raise ValueError(f"graph export record count differs from manifest: {name}")
        if digest(expected_path) != hashes[name]:
            raise ValueError(f"pinned graph no longer matches its digest: {name}")
        actual_hash = digest(current_path)
        matches = actual_hash == hashes[name]
        change = {"added": 0, "removed": 0}
        if not matches:
            change = record_delta(expected_path, current_path, layout)
        streams[name] = {"pin": hashes[name], "actual": actual_hash, "matches": matches,
                         "records": current_size // layout.size, **change}

    return {
        "schema": "win2win.graph-verification.v1",
        "matches": not mismatches and all(row["matches"] for row in streams.values()),
        "reference_manifest_available": reference_manifest.is_file(),
        "manifest_mismatches": mismatches,
        "candidate_images": manifest["images"],
        "candidate_discovery": manifest["discovery"],
        "candidate_excluded_edges": manifest["excluded_edges"],
        "streams": streams,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path, help="JSON with directory and sha256 for the three pinned streams")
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
