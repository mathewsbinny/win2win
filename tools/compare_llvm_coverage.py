"""Compare two LLVM-enabled exports of the same Win2Win instruction map."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from compile_trace_profile import file_sha256, write_json_atomic
from measure_warm_compilers import generated_inputs


CATEGORIES = ("llvm_sites", "cpp_only_sites", "unsupported_sites")
LAYOUT_FIELDS = ("sha256", "fixed_image_base", "entry", "instructions",
                 "instruction_map_sha256", "modules", "generated_runtime_abi")
SUFFIXES = (".cpp", ".hpp", ".h", ".ll")


def read_export(project: Path) -> tuple[dict, dict, dict, dict]:
    manifest = json.loads((project / "manifest.json").read_bytes())
    coverage = json.loads((project / "llvm-backend-coverage.json").read_bytes())
    if coverage.get("schema") != "win2win.llvm-backend-coverage.v1":
        raise ValueError(f"unsupported LLVM coverage schema in {project}")
    rows = {}
    for row in coverage["mnemonics"]:
        mnemonic = row["mnemonic"]
        if mnemonic in rows or any(type(row.get(key)) is not int or row[key] < 0 for key in CATEGORIES):
            raise ValueError(f"invalid or duplicate mnemonic {mnemonic!r} in {project}")
        rows[mnemonic] = row
    totals = {key: sum(row[key] for row in rows.values()) for key in CATEGORIES}
    if (sum(totals.values()) != coverage["admitted_sites"] or
            coverage["admitted_sites"] != manifest["instructions"] or
            totals["llvm_sites"] != manifest["llvm_register_runs"]["instruction_sites"]):
        raise ValueError(f"LLVM coverage counts do not reconcile in {project}")
    return manifest, coverage, rows, totals


def compare(baseline: Path, candidate: Path) -> dict:
    old, old_report, old_rows, old_totals = read_export(baseline)
    new, new_report, new_rows, new_totals = read_export(candidate)
    different_layout = [field for field in LAYOUT_FIELDS if old[field] != new[field]]
    if different_layout:
        raise ValueError(f"exports differ in {', '.join(different_layout)}")
    if old_rows.keys() != new_rows.keys() or any(
        sum(old_rows[name][key] for key in CATEGORIES) != sum(new_rows[name][key] for key in CATEGORIES)
        for name in old_rows
    ):
        raise ValueError("exports disagree on admitted mnemonic counts")
    old_files, new_files = generated_inputs(baseline), generated_inputs(candidate)
    if "dispatch.cpp" not in old_files or old_files["dispatch.cpp"] != new_files.get("dispatch.cpp"):
        raise ValueError("exports do not share the same dispatcher")
    changed = sorted(name for name in old_files.keys() & new_files.keys() if old_files[name] != new_files[name])
    return {
        "schema": "win2win.llvm-backend-comparison.v1",
        "baseline": str(baseline),
        "candidate": str(candidate),
        "image_sha256": old["sha256"],
        "modules": old["modules"],
        "instruction_map_sha256": old["instruction_map_sha256"],
        "dispatch_sha256": old_files["dispatch.cpp"],
        "admitted_sites": old["instructions"],
        "baseline_llvm_site_sha256": old_report["llvm_site_sha256"],
        "candidate_llvm_site_sha256": new_report["llvm_site_sha256"],
        "baseline_coverage_sha256": file_sha256(baseline / "llvm-backend-coverage.json"),
        "candidate_coverage_sha256": file_sha256(candidate / "llvm-backend-coverage.json"),
        "baseline_totals": old_totals,
        "candidate_totals": new_totals,
        "site_count_changes": {key: new_totals[key] - old_totals[key] for key in CATEGORIES},
        "changed_mnemonics": {name: {"baseline": old_rows[name], "candidate": new_rows[name]}
                              for name in sorted(old_rows) if old_rows[name] != new_rows[name]},
        "baseline_llvm_groups": old["llvm_register_runs"],
        "candidate_llvm_groups": new["llvm_register_runs"],
        "emitted_inputs": {
            "added": sorted(new_files.keys() - old_files.keys()),
            "removed": sorted(old_files.keys() - new_files.keys()),
            "changed": changed,
            "unchanged_count": len(old_files.keys() & new_files.keys()) - len(changed),
            "byte_changes_by_suffix": {
                suffix: sum((candidate / name).stat().st_size for name in new_files if name.endswith(suffix))
                - sum((baseline / name).stat().st_size for name in old_files if name.endswith(suffix))
                for suffix in SUFFIXES
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "candidate", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = compare(args.baseline.resolve(strict=True), args.candidate.resolve(strict=True))
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    write_json_atomic(args.out, report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
