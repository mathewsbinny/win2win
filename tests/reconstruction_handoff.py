"""Verify a reconstructed Win32 fixture or invoke the compatibility producer CLI."""

import argparse
from pathlib import Path
import re
import sys

from reconstruction_producer import (LIMITS, PROVENANCE, STREAMS, capture, digest,
                                     load, original_evidence, run, verify_producer,
                                     verify_producer_only, write_summary)


def verify(tool, original, rebuilt, consumer, out):
    out.mkdir(parents=True, exist_ok=False)
    reference, index = original_evidence(tool, original, out)
    candidate = out / "rebuilt-graph"
    run(tool, "graph-export", rebuilt, candidate, *LIMITS)
    mismatches = [name for name in STREAMS + PROVENANCE if digest(candidate / name) != digest(reference / name)]
    if mismatches:
        raise ValueError(f"Win32 fixture graph changed after reconstruction: {mismatches}")

    bundle, tampered, summary = verify_producer(original, index, candidate, out)
    accounting = out / "index-accounting"
    audit = (sys.executable, "-B", consumer / "audit_graph_index.py", "--image", rebuilt)
    run(*audit, "--handoff", bundle, "--out", accounting, "--require-reviewed")
    result = load(accounting / "index-accounting.json")
    if not result["full_graph_pins"] or result["graph_pins"] != summary["graph_sha256"]:
        raise ValueError("consumer did not account for the complete pinned graph")
    if not result["indexed_entries"] or result["graph_unadmitted"]:
        raise ValueError("expected every indexed fixture entry in the rebuilt graph")
    if (result["image_sha256"], result["index_sha256"]) != (summary["image_sha256"], summary["index_sha256"]):
        raise ValueError("consumer accounted for a different image or index")
    rejected = capture(*audit, "--handoff", tampered, "--out", out / "tampered-accounting")
    if rejected.returncode != 2 or "ingress-provenance.u32le" not in rejected.stderr:
        raise ValueError("consumer accepted a modified ingress provenance stream")
    write_summary(out, summary | {"fixture_indexed_entries": result["indexed_entries"]})
    print(f"Reconstruction consumer accounted for {result['indexed_entries']} indexed entries and six graph files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("tool", "out"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--original", type=Path)
    parser.add_argument("--rebuilt", type=Path)
    parser.add_argument("--consumer-tools", type=Path, help="reconstruction checkout's tools/source-reconstruction directory")
    parser.add_argument("--producer-only", action="store_true")
    parser.add_argument("--producer-revision", help="full source commit SHA for the portable authored fixture")
    parser.add_argument("--bind-producer-analyzer", action="store_true",
                        help="emit fixture receipt v2 with the analyzer SHA-256")
    args = parser.parse_args()
    if args.bind_producer_analyzer and not args.producer_revision:
        parser.error("--bind-producer-analyzer requires --producer-revision")
    if args.producer_revision is not None and (
        not args.producer_only or not re.fullmatch(r"[0-9a-f]{40}", args.producer_revision)
    ):
        parser.error("--producer-revision requires --producer-only and a 40-character lowercase commit SHA")
    if args.producer_only:
        if args.original or args.rebuilt:
            parser.error("--producer-only supplies its own authored image")
        verify_producer_only(args.tool, args.out, args.producer_revision, args.bind_producer_analyzer)
    else:
        if not args.original or not args.rebuilt:
            parser.error("--original and --rebuilt are required for reconstruction compatibility")
        if args.consumer_tools is None or not (args.consumer_tools / "audit_graph_index.py").is_file():
            parser.error("--consumer-tools must point to the reconstruction tools with audit_graph_index.py")
        verify(args.tool, args.original, args.rebuilt, args.consumer_tools, args.out)
