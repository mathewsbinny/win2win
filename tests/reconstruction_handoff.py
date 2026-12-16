"""Check a producer-authored bundle or verify it through Win32 reconstruction."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

from fixtures import make_pe


ROOT = Path(__file__).resolve().parents[1]
STREAMS = ("pcs.u32le", "edges.u32le", "switches.u32le")
PROVENANCE = ("graph-manifest.json", "ingress.u32le", "ingress-provenance.u32le")
LIMITS = ("--entry-only", "--max-instructions", "20000")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def run(*command):
    subprocess.run([str(arg) for arg in command], check=True, timeout=60)


def capture(*command):
    return subprocess.run([str(arg) for arg in command], capture_output=True, text=True, timeout=60)


def original_evidence(tool, original, out):
    cfg = out / "original-cfg.json"
    graph = out / "original-graph"
    index = out / "function-index.json"
    run(tool, "cfg", original, cfg, *LIMITS)
    run(tool, "graph-export", original, graph, *LIMITS)
    run(sys.executable, "-B", ROOT / "tools/build_function_index.py",
        "--image", original, "--cfg", cfg, "--out", index)
    return graph, index


def verify_producer(original, index, graph, out):
    bundle = out / "bundle"
    package = (sys.executable, "-B", ROOT / "tools/package_reconstruction_handoff.py",
               "--image", original, "--index", index, "--graph")
    run(*package, graph, "--out", bundle)
    manifest = bundle / "handoff-manifest.json"
    hashes = {name: digest(graph / name) for name in STREAMS + PROVENANCE}
    pins = bundle / "graph-pins.json"
    expected_pins = {"directory": "graph", "sha256": hashes}
    expected_files = {f"graph/{name}": value for name, value in hashes.items()}
    expected_files.update({"function-index.json": digest(index), pins.name: digest(pins)})
    expected_manifest = {"schema": "win2win.reconstruction-handoff.v1", "image_sha256": digest(original),
                         "files": expected_files}
    if load(manifest) != expected_manifest or load(pins) != expected_pins:
        raise ValueError("producer manifest or graph pins do not match the authored inputs")
    observed = {path.relative_to(bundle).as_posix(): digest(path)
                for path in bundle.rglob("*") if path.is_file() and path != manifest}
    if observed != expected_files:
        raise ValueError("producer bundle files do not match their pinned inputs")

    tampered = out / "tampered-bundle"
    shutil.copytree(bundle, tampered)
    stream = tampered / "graph" / "ingress-provenance.u32le"
    with stream.open("ab") as output:
        output.write(b"\0")
    retry = out / "producer-retry"
    refused = capture(*package, tampered / "graph", "--out", retry)
    if refused.returncode != 1 or stream.name not in refused.stderr or retry.exists():
        raise ValueError("producer left an invalid handoff at the requested output path")
    run(*package, graph, "--out", retry)
    bundle_sha = digest(manifest)
    if digest(retry / manifest.name) != bundle_sha:
        raise ValueError("producer retry did not publish the original verified handoff")
    occupied = capture(*package, graph, "--out", retry)
    if occupied.returncode != 1 or digest(retry / manifest.name) != bundle_sha:
        raise ValueError("producer replaced an existing handoff")
    summary = {"graph_sha256": hashes, "image_sha256": expected_manifest["image_sha256"],
               "index_sha256": expected_files["function-index.json"], "bundle_sha256": bundle_sha,
               "tampered_ingress_rejected": True, "producer_retry_verified": True,
               "existing_bundle_preserved": True}
    return bundle, tampered, summary


def write_summary(out, summary):
    (out / "handoff.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def publish_fixture(out, original, bundle, revision, pcs, functions, summary, analyzer_sha256=None):
    artifact = out / "portable"
    artifact.mkdir()
    shutil.copyfile(original, artifact / "fixture.exe")
    shutil.copytree(bundle, artifact / "bundle")
    receipt = {
        "schema": "win2win.reconstruction-fixture.v1",
        "producer_revision": revision,
        "image_sha256": summary["image_sha256"],
        "bundle_manifest_sha256": summary["bundle_sha256"],
        "instruction_boundaries": pcs,
        "indexed_entries": functions,
    }
    if analyzer_sha256 is not None:
        receipt.update(schema="win2win.reconstruction-fixture.v2", analyzer_sha256=analyzer_sha256)
    path = artifact / "receipt.json"
    path.write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
    print(f"Portable fixture producer revision: {revision}")
    print(f"Portable fixture receipt SHA-256: {digest(path)}")


def verify_producer_only(tool, out, revision, bind_analyzer=False):
    analyzer_sha256 = digest(tool) if bind_analyzer else None
    out.mkdir(parents=True, exist_ok=False)
    original = out / "fixture.exe"
    # call 0x401010; ret. The direct callee returns zero.
    code = bytes.fromhex("e80b000000 c3").ljust(0x10, b"\xcc") + bytes.fromhex("31c0 c3")
    original.write_bytes(make_pe(code))
    graph, index = original_evidence(tool, original, out)
    pcs = [pc for pc, in struct.iter_unpack("<I", (graph / STREAMS[0]).read_bytes())]
    functions = [row["preferred_va"] for row in load(index)["functions"]]
    if pcs != [0x401000, 0x401005, 0x401010, 0x401012] or functions != [0x401000, 0x401010]:
        raise ValueError("producer did not recover the authored fixture boundaries and entries")
    bundle, _, summary = verify_producer(original, index, graph, out)
    if analyzer_sha256 is not None and digest(tool) != analyzer_sha256:
        raise ValueError("producer analyzer changed while generating the fixture")
    if revision is not None:
        publish_fixture(out, original, bundle, revision, pcs, functions, summary, analyzer_sha256)
    write_summary(out, summary | {"producer_only": True, "fixture_indexed_entries": len(functions),
                                  "fixture_instruction_boundaries": len(pcs)})
    print(f"Reconstruction producer packaged {len(functions)} indexed entries and six graph files")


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
    parser.add_argument("--consumer-tools", type=Path, default=ROOT / "tools/source-reconstruction")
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
        verify(args.tool, args.original, args.rebuilt, args.consumer_tools, args.out)
