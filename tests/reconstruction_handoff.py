"""Verify the analyzer's versioned artifacts with the Win32 reconstruction consumer."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
STREAMS = ("pcs.u32le", "edges.u32le", "switches.u32le")
PROVENANCE = ("graph-manifest.json", "ingress.u32le", "ingress-provenance.u32le")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command):
    subprocess.run([str(arg) for arg in command], check=True, timeout=60)


def verify(tool, original, rebuilt, consumer, out):
    out.mkdir(parents=True, exist_ok=False)
    reference = out / "original-graph"
    candidate = out / "rebuilt-graph"
    cfg = out / "original-cfg.json"
    index = out / "function-index.json"
    pins = out / "graph-pins.json"
    limits = ("--entry-only", "--max-instructions", "20000")
    run(tool, "cfg", original, cfg, *limits)
    run(tool, "graph-export", original, reference, *limits)
    run(tool, "graph-export", rebuilt, candidate, *limits)
    run(sys.executable, "-B", ROOT / "tools/build_function_index.py",
        "--image", original, "--cfg", cfg, "--out", index)

    hashes = {name: digest(reference / name) for name in STREAMS + PROVENANCE}
    mismatches = [name for name, expected in hashes.items() if digest(candidate / name) != expected]
    if mismatches:
        raise ValueError(f"Win32 fixture graph changed after reconstruction: {mismatches}")
    pins.write_text(json.dumps({"directory": reference.name, "sha256": {name: hashes[name] for name in STREAMS}},
                               indent=2) + "\n", encoding="utf-8")
    accounting = out / "index-accounting"
    run(sys.executable, "-B", consumer / "audit_graph_index.py", "--image", rebuilt, "--index", index,
        "--pins", pins, "--graph", candidate, "--out", accounting, "--require-reviewed")
    result = json.loads((accounting / "index-accounting.json").read_text(encoding="utf-8"))
    if not result["indexed_entries"] or result["graph_unadmitted"]:
        raise ValueError("expected every indexed fixture entry in the rebuilt graph")
    summary = {"fixture_indexed_entries": result["indexed_entries"], "graph_sha256": hashes,
               "image_sha256": result["image_sha256"], "index_sha256": result["index_sha256"]}
    (out / "handoff.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Reconstruction consumer accounted for {result['indexed_entries']} indexed entries and six graph files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("tool", "original", "rebuilt", "out"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--consumer-tools", type=Path, default=ROOT / "tools/source-reconstruction")
    args = parser.parse_args()
    verify(args.tool, args.original, args.rebuilt, args.consumer_tools, args.out)
