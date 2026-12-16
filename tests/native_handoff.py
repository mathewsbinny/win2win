"""Qualify the authored Win32 reconstruction with a pinned analyzer."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from handoff_receipts import (NATIVE_REPORTS, PORTABLE_ANALYZER_SCHEMA, digest_file, evidence_digests,
                              require_producer_identity, verify_receipt_pair)
from portable_handoff import ROOT, verify_portable_artifact


GRAPH_FILES = ("pcs.u32le", "edges.u32le", "switches.u32le",
               "graph-manifest.json", "ingress.u32le", "ingress-provenance.u32le")


def verify_native_handoff(tool, tool_sha256, output):
    if not re.fullmatch(r"[0-9a-f]{64}", tool_sha256):
        raise ValueError("expected analyzer digest must be lowercase SHA-256")
    tool = tool.resolve(strict=True)
    if not tool.is_file() or digest_file(tool) != tool_sha256:
        raise ValueError("analyzer SHA-256 does not match the supplied pin")

    output.mkdir(parents=True, exist_ok=False)
    matching = output / "matching"
    subprocess.run(
        [sys.executable, "-B", ROOT / "tools/source-reconstruction/verify_matching_pe.py",
         "--tool", tool, "--out", matching],
        check=True, timeout=300,
    )

    graphs = {}
    for variant in ("original", "rebuilt"):
        image = matching / variant / "fixture.exe"
        graph = output / f"{variant}-graph"
        subprocess.run(
            [tool, "graph-export", image, graph, "--entry-only", "--max-instructions", "20000"],
            check=True, timeout=60,
        )
        graphs[variant] = {name: digest_file(graph / name) for name in GRAPH_FILES}
    mismatches = [name for name in GRAPH_FILES if graphs["original"][name] != graphs["rebuilt"][name]]
    if mismatches:
        raise ValueError(f"reconstructed PE graph differs: {', '.join(mismatches)}")
    if digest_file(tool) != tool_sha256:
        raise ValueError("analyzer changed during qualification")

    report = {
        "schema": "win2win.reconstruction-native-handoff.v1",
        "analyzer_sha256": tool_sha256,
        "image_sha256": digest_file(matching / "rebuilt/fixture.exe"),
        "graph_sha256": graphs["rebuilt"],
        "evidence_files_sha256": evidence_digests(output, NATIVE_REPORTS),
    }
    (output / "native-handoff.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def verify_paired_handoff(artifact, producer_revision, receipt_sha256, tool, tool_sha256, output):
    require_producer_identity(producer_revision, tool_sha256)
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("paired verification requires a new output directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".handoff-pair-", dir=output.parent) as workspace:
        staged = Path(workspace) / "verified"
        portable = verify_portable_artifact(artifact, producer_revision, receipt_sha256, staged / "portable")
        if portable["schema"] != PORTABLE_ANALYZER_SCHEMA or portable["analyzer_sha256"] != tool_sha256:
            raise ValueError("paired verification requires a portable receipt bound to the pinned analyzer")
        verify_native_handoff(tool, tool_sha256, staged / "native")
        portable_path = staged / "portable/fixture-verification.json"
        native_path = staged / "native/native-handoff.json"
        pair = verify_receipt_pair(portable_path, digest_file(portable_path), native_path, digest_file(native_path),
                                   producer_revision, tool_sha256)
        (staged / "handoff-pair.json").write_text(json.dumps(pair, indent=2) + "\n", encoding="utf-8")
        if output.exists() or output.is_symlink():
            raise ValueError("output directory appeared during paired verification")
        staged.rename(output)
    return pair


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--tool-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, help="verify the transported v2 producer fixture and pair both receipts")
    parser.add_argument("--producer-revision")
    parser.add_argument("--receipt-sha256")
    args = parser.parse_args()
    pair_inputs = (args.artifact, args.producer_revision, args.receipt_sha256)
    if any(value is not None for value in pair_inputs) and not all(value is not None for value in pair_inputs):
        parser.error("paired verification requires --artifact, --producer-revision and --receipt-sha256")
    try:
        if args.artifact is None:
            result = verify_native_handoff(args.tool, args.tool_sha256, args.out)
            receipt_name = "native-handoff.json"
        else:
            result = verify_paired_handoff(*pair_inputs, args.tool, args.tool_sha256, args.out)
            receipt_name = "handoff-pair.json"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"native handoff verification failed: {error}\n")
    print(f"{receipt_name} SHA-256: {digest_file(args.out / receipt_name)}", file=sys.stderr)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
