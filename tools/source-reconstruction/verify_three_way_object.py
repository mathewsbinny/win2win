"""Run the x64 lane on the same cases that passed the native Win32 source gate."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys


def digest(data):
    return sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "original", "source-report", "compatibility-cases", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--hybrid-report", type=Path)
    args = parser.parse_args()
    source_raw = args.source_report.read_bytes()
    source = json.loads(source_raw)
    input_raw = args.compatibility_cases.read_bytes()
    inputs = json.loads(input_raw)
    original_sha = digest(args.original.read_bytes())
    require(source.get("schema") == "win2win.source-recovery-verification.v1"
            and source.get("behavior_matches") is True and source["original_sha256"] == original_sha,
            "the original and native Win32 comparison must be verified first")
    require(source.get("compatibility_cases_sha256") == digest(input_raw),
            "compatibility cases differ from the verified Win32 input vectors")
    require(len(inputs["functions"]) == 1, "expected one constructor fixture")
    function = inputs["functions"][0]
    source_cases = source["cases"]
    require(bool(source_cases) and len(source_cases) == len(function["cases"]), "incomplete Win32 case report")
    for win32, case in zip(source_cases, function["cases"], strict=True):
        require(win32["first_difference"] is None and win32["original"] == win32["rebuilt_win32"],
                "an individual native Win32 comparison failed")
        require(case["args"] == [win32["argument"]] and
                all(byte == win32["prefill"] for byte in bytes.fromhex(case["memory"][0]["hex"])),
                "the Win32 and x64 case inputs differ")

    hybrid_raw = args.hybrid_report.read_bytes() if args.hybrid_report else None
    if hybrid_raw is not None:
        hybrid = json.loads(hybrid_raw)
        require(hybrid.get("schema") == "win2win.hybrid-win32-verification.v1"
                and hybrid["original_sha256"] == original_sha
                and hybrid["source_report_sha256"] == digest(source_raw),
                "the hybrid boundary report did not use the verified source build")
        require(bool(hybrid["observations"]) and all(value is True for value in hybrid["observations"].values())
                and hybrid["shared_crt_control"]["exit_code"] == 8,
                "the hybrid boundary or its shared-CRT failure control failed")

    args.out.mkdir(parents=True)
    # Snapshot the verified vectors so the compiler and runner use the same inputs.
    persisted_cases = args.out / "compatibility-cases.json"
    persisted_cases.write_bytes(input_raw)
    conformance = Path(__file__).resolve().parents[2] / "tests/conformance.py"
    compat_out = args.out / "compatibility"
    subprocess.run([sys.executable, "-B", str(conformance), "--tool", str(args.tool),
                    "--target", str(args.original), "--function-cases", str(persisted_cases),
                    "--cxx", "cl", "--out", str(compat_out)], check=True, timeout=180)
    compat_report_raw = (compat_out / "report.json").read_bytes()
    compat = json.loads(compat_report_raw)
    labels = [f"{function['name']}/{case['name']}" for case in function["cases"]]
    require(compat["native_pointer_bits"] == 64 and compat["target_sha256"] == original_sha
            and compat.get("function_cases_sha256") == digest(input_raw)
            and compat["total_vectors"] == len(source_cases),
            "compatibility build does not match the original, architecture, or vector manifest")
    require([row["name"] for row in compat["cases"]] == labels
            and all(row["result"] == "pass" for row in compat["cases"]),
            "compatibility x64 case coverage is incomplete")
    result = {
        "schema": "win2win.three-way-object-verification.v1", "original_sha256": original_sha,
        "native_probe_sha256": source["native_probe_sha256"], "graph_pins": source["graph_pins"],
        "win32_source_report_sha256": digest(source_raw),
        "compatibility_cases_sha256": digest(input_raw),
        "compatibility_report_sha256": digest(compat_report_raw),
        "hybrid_report_sha256": digest(hybrid_raw) if hybrid_raw is not None else None,
        "vector_count": len(source_cases), "all_three_lanes_match": True,
        "native_win32_behavior": "return identity, stack cleanup, preserved registers, object bytes",
        "compatibility_x64_behavior": compat["compared"],
        "linked_function_comparisons": [
            {"entry": row["entry"], "original_size": row["bytes"]["original_size"],
             "rebuilt_size": row["bytes"]["rebuilt_size"], "byte_exact": row["bytes"]["byte_exact"],
             "relocations": row["relocations"]} for row in source["linked_body_comparisons"]],
        "whole_pe_identity": source["whole_pe_identity"],
    }
    (args.out / "three-way-report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"All three lanes matched on {len(source_cases)} cases.")


if __name__ == "__main__":
    main()
