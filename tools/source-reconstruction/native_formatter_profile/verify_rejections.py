"""Check that the formatter profile rejects mismatched evidence before building."""

import argparse
import json
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("original", "graph", "out"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    wrong_image = out / "wrong-image.bin"
    wrong_image.write_bytes(b"Authored negative control: not the pinned PE.")
    profile = json.loads((HERE / "formatter-profile.json").read_bytes())
    wrong_graph, wrong_body = deepcopy(profile), deepcopy(profile)
    wrong_graph["graph_pins"]["pcs.u32le"] = "0" * 64
    wrong_body["bodies"][0]["sha256"] = "0" * 64
    cases = [
        (
            "wrong-image",
            wrong_image,
            profile,
            "Original PE does not match the formatter profile",
        ),
        ("wrong-graph", args.original.resolve(), wrong_graph, "Pinned graph changed"),
        (
            "wrong-body",
            args.original.resolve(),
            wrong_body,
            "Original formatter body SHA-256 changed",
        ),
    ]
    checks = []
    for name, original, modified_profile, expected in cases:
        profile_path = out / f"{name}.json"
        output_path = out / f"{name}-build"
        profile_path.write_text(
            json.dumps(modified_profile, indent=2) + "\n", encoding="utf-8"
        )
        run = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HERE.parent / "verify_formatter_profile.py"),
                "--original",
                str(original),
                "--graph",
                str(args.graph.resolve()),
                "--profile",
                str(profile_path),
                "--out",
                str(output_path),
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=30,
        )
        checks.append(
            {
                "name": name,
                "expected_error": expected,
                "return_code": run.returncode,
                "output_directory_created": output_path.exists(),
                "passed": run.returncode != 0
                and expected in run.stderr
                and not output_path.exists(),
            }
        )
        (out / f"{name}.stderr").write_text(run.stderr, encoding="utf-8")
    report = out / "report.json"
    passed = all(row["passed"] for row in checks)
    report.write_text(
        json.dumps({"cases": checks, "passed": passed}, indent=2) + "\n",
        encoding="utf-8",
    )
    if not passed:
        raise ValueError(f"Formatter rejection control failed: {report}")
    print(f"Rejected {len(checks)} mismatched formatter inputs before build. {report}")


if __name__ == "__main__":
    main()
