#!/usr/bin/env python3
"""Clean-room synthetic unit tests for tools/source-reconstruction/dedupe_profiles.py.

Does NOT require BFBC2Game.exe or any real game profiles.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
DEDUPE_SCRIPT = SRC_RECON_DIR / "dedupe_profiles.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import dedupe_profiles as dp  # noqa: E402


def _write_synthetic_profile(
    root: Path,
    profile_name: str,
    regions: dict[str, dict[str, object]],
) -> Path:
    pdir = root / profile_name
    pdir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "win2win.profile.v1",
        "name": profile_name,
        "regions": regions,
    }
    (pdir / "profile.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return pdir


class TestDedupeProfiles(unittest.TestCase):
    def test_fidelity_tier_ordering(self) -> None:
        self.assertGreater(
            dp.profile_fidelity_tier("engine_ghidra_giant_0"),
            dp.profile_fidelity_tier("engine_bulk_cfg_0"),
        )
        self.assertGreater(
            dp.profile_fidelity_tier("frostbite_dx11_and_lighting"),
            dp.profile_fidelity_tier("engine_bulk_cfg_0"),
        )
        self.assertGreater(
            dp.profile_fidelity_tier("engine_ghidra_medium_3"),
            dp.profile_fidelity_tier("engine_bulk_cfg_0"),
        )
        self.assertGreater(
            dp.profile_fidelity_tier("engine_bulk_cfg_0"),
            dp.profile_fidelity_tier("engine_bulk_callgraph_0"),
        )
        self.assertGreater(
            dp.profile_fidelity_tier("engine_bulk_callgraph_0"),
            dp.profile_fidelity_tier("engine_bulk_leaves_0"),
        )

    def test_disjoint_and_adjacent_have_zero_overlaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_0",
                {
                    "fn_a": {"start": "0x00401000", "end": "0x00401020", "sha256": "aaa"},
                    "fn_b": {"start": "0x00401020", "end": "0x00401040", "sha256": "bbb"},
                },
            )
            _write_synthetic_profile(
                root,
                "engine_bulk_leaves_0",
                {
                    "fn_c": {"start": "0x00401040", "end": "0x00401050", "sha256": "ccc"},
                },
            )
            dirs = dp.discover_profile_dirs(root)
            audit, manifest = dp.analyze_corpus(dirs, profiles_root=root)

            summary = audit["summary"]
            self.assertEqual(summary["profiles_scanned"], 2)
            self.assertEqual(summary["total_regions"], 3)
            self.assertEqual(summary["overlap_groups"], 0)
            self.assertEqual(summary["pairwise_overlaps"]["total"], 0)
            self.assertEqual(summary["canonical_kept_regions"], 3)
            self.assertEqual(summary["suppressed_regions"], 0)
            self.assertTrue(manifest["verification"]["zero_overlap_verified"])
            self.assertEqual(len(manifest["kept_symbols"]), 3)

    def test_exact_duplicate_prefers_higher_fidelity_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_profile(
                root,
                "engine_bulk_leaves_0",
                {"leaf_fn": {"start": "0x00402000", "end": "0x00402040", "sha256": "111"}},
            )
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_0",
                {"cfg_fn": {"start": "0x00402000", "end": "0x00402040", "sha256": "111"}},
            )
            _write_synthetic_profile(
                root,
                "frostbite_world_and_fx",
                {"fb_fn": {"start": "0x00402000", "end": "0x00402040", "sha256": "111"}},
            )

            dirs = dp.discover_profile_dirs(root)
            audit, manifest = dp.analyze_corpus(dirs, profiles_root=root)
            summary = audit["summary"]

            self.assertEqual(summary["overlap_groups"], 1)
            self.assertEqual(summary["group_classifications"]["exact_duplicate"], 1)
            self.assertEqual(summary["duplicate_start_va_groups"], 1)
            self.assertEqual(summary["duplicate_start_va_extra_regions"], 2)
            self.assertEqual(summary["canonical_kept_regions"], 1)
            self.assertEqual(summary["suppressed_regions"], 2)
            self.assertEqual(summary["suppressed_by_reason"]["exact_duplicate"], 2)

            kept = manifest["kept_symbols"]
            self.assertEqual(len(kept), 1)
            self.assertEqual(kept[0]["profile"], "frostbite_world_and_fx")
            self.assertEqual(kept[0]["region"], "fb_fn")
            self.assertEqual(
                sorted(manifest["fully_suppressed_profiles"]),
                ["engine_bulk_cfg_0", "engine_bulk_leaves_0"],
            )
            self.assertTrue(manifest["verification"]["zero_overlap_verified"])

    def test_containment_prefers_larger_outer_function(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Outer giant function [0x403000, 0x403200) contains:
            #  - same-start smaller function [0x403000, 0x403040)
            #  - inner tail-block [0x403100, 0x403140) even in a high-fidelity profile
            _write_synthetic_profile(
                root,
                "engine_ghidra_giant_0",
                {"outer_giant": {"start": "0x00403000", "end": "0x00403200"}},
            )
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_1",
                {"same_start_short": {"start": "0x00403000", "end": "0x00403040"}},
            )
            _write_synthetic_profile(
                root,
                "frostbite_math_and_io",
                {"inner_slice": {"start": "0x00403100", "end": "0x00403140"}},
            )

            dirs = dp.discover_profile_dirs(root)
            audit, manifest = dp.analyze_corpus(dirs, profiles_root=root)
            summary = audit["summary"]

            self.assertEqual(summary["overlap_groups"], 1)
            self.assertEqual(summary["group_classifications"]["containment"], 1)
            self.assertEqual(summary["pairwise_overlaps"]["containment"], 2)
            self.assertEqual(summary["pairwise_overlaps"]["same_start_va_pairs"], 1)
            self.assertEqual(summary["canonical_kept_regions"], 1)
            self.assertEqual(summary["suppressed_by_reason"]["containment"], 2)
            self.assertEqual(manifest["kept_symbols"][0]["profile"], "engine_ghidra_giant_0")
            self.assertTrue(manifest["verification"]["zero_overlap_verified"])

    def test_partial_overlap_and_bridged_chain_independent_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # A = [0x5000, 0x5100) (256B), B = [0x5080, 0x5140) (192B), C = [0x5120, 0x5200) (224B)
            # A and C are disjoint; B bridges them. Greedy independent set keeps A and C, suppresses B.
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_0",
                {"fn_a": {"start": "0x00405000", "end": "0x00405100"}},
            )
            _write_synthetic_profile(
                root,
                "engine_bulk_leaves_0",
                {"fn_b_bridge": {"start": "0x00405080", "end": "0x00405140"}},
            )
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_1",
                {"fn_c": {"start": "0x00405120", "end": "0x00405200"}},
            )

            dirs = dp.discover_profile_dirs(root)
            audit, manifest = dp.analyze_corpus(dirs, profiles_root=root)
            summary = audit["summary"]

            self.assertEqual(summary["overlap_groups"], 1)
            self.assertEqual(summary["group_classifications"]["partial_overlap"], 1)
            self.assertEqual(summary["pairwise_overlaps"]["partial_overlap"], 2)
            self.assertEqual(summary["canonical_kept_regions"], 2)
            self.assertEqual(summary["suppressed_regions"], 1)
            self.assertEqual(summary["suppressed_by_reason"]["partial_overlap"], 1)
            kept_regions = [s["region"] for s in manifest["kept_symbols"]]
            self.assertEqual(kept_regions, ["fn_a", "fn_c"])
            self.assertTrue(manifest["verification"]["zero_overlap_verified"])

    def test_intra_profile_overlap_and_invalid_regions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_9",
                {
                    "outer": {"start": "0x00406000", "end": "0x00406080"},
                    "inner_same_profile": {"start": "0x00406010", "end": "0x00406030"},
                    "zero_len": {"start": "0x00407000", "end": "0x00407000"},
                },
            )
            dirs = dp.discover_profile_dirs(root)
            audit, manifest = dp.analyze_corpus(dirs, profiles_root=root)
            summary = audit["summary"]

            self.assertEqual(summary["total_regions"], 2)
            self.assertEqual(summary["skipped_invalid_regions"], 1)
            self.assertEqual(summary["pairwise_overlaps"]["intra_profile_pairs"], 1)
            self.assertEqual(summary["pairwise_overlaps"]["cross_profile_pairs"], 0)
            self.assertEqual(summary["canonical_kept_regions"], 1)
            self.assertTrue(manifest["verification"]["zero_overlap_verified"])

    def test_exclude_glob_and_regex_and_read_only_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "profiles"
            out_dir = Path(tmp) / "out"
            p1 = _write_synthetic_profile(
                root,
                "engine_ghidra_medium_7",
                {"fn_kept": {"start": "0x00408000", "end": "0x00408050"}},
            )
            _write_synthetic_profile(
                root,
                "engine_ghidra_medium_8",
                {"fn_ignored_8": {"start": "0x00408000", "end": "0x00408050"}},
            )
            _write_synthetic_profile(
                root,
                "engine_bulk_cfg_ltcg_giant_0",
                {"fn_ignored_ltcg": {"start": "0x00408000", "end": "0x00408050"}},
            )
            p1_json = p1 / "profile.json"
            before_hash = hashlib.sha256(p1_json.read_bytes()).hexdigest()

            audit_path = out_dir / "audit.json"
            manifest_path = out_dir / "manifest.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DEDUPE_SCRIPT),
                    "--profiles-dir",
                    str(root),
                    "--exclude-glob",
                    "engine_bulk_cfg_ltcg_giant_*",
                    "--exclude-regex",
                    r"^engine_ghidra_medium_([89]|[1-9]\d+)$",
                    "--audit-json",
                    str(audit_path),
                    "--emit-clean-manifest",
                    str(manifest_path),
                    "--fail-on-overlaps",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertEqual(before_hash, hashlib.sha256(p1_json.read_bytes()).hexdigest())

            audit = json.loads(audit_path.read_text(encoding="utf-8"))
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(audit["schema"], dp.AUDIT_SCHEMA_VERSION)
            self.assertEqual(manifest["schema"], dp.MANIFEST_SCHEMA_VERSION)
            self.assertEqual(audit["summary"]["profiles_scanned"], 1)
            self.assertEqual(audit["summary"]["overlap_groups"], 0)
            self.assertTrue(manifest["verification"]["zero_overlap_verified"])
            self.assertEqual(manifest["active_profile_names"], ["engine_ghidra_medium_7"])


if __name__ == "__main__":
    unittest.main()
