"""CI-portable unit tests for tools/source-reconstruction/verify_provenance.py.

Does not require BFBC2Game.exe or any copyrighted game files.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
SCRIPT_PATH = TOOLS_DIR / "verify_provenance.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_provenance  # noqa: E402

SAMPLE_SHA256_A = "a" * 64
SAMPLE_SHA256_B = "b" * 64
SAMPLE_REGION_SHA = "1234567890abcdef" * 4


def _make_minimal_pe_bytes() -> bytes:
    """Build a minimal synthetic DOS + PE header (MZ + e_lfanew -> PE\\0\\0)."""
    buf = bytearray(0x90)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    return bytes(buf)


def _write_valid_profile(
    root: Path,
    name: str = "sample_module",
    image_sha256: str = SAMPLE_SHA256_A,
) -> Path:
    profile_path = (
        root / "tools" / "source-reconstruction" / "profiles" / name / "profile.json"
    )
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "win2win.source-reconstruction.v1",
        "name": name,
        "image_sha256": image_sha256,
        "regions": {
            "fn_entry": {
                "start": "0x00401000",
                "end": "0x00401040",
                "sha256": SAMPLE_REGION_SHA,
            }
        },
    }
    profile_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return profile_path


class TestVerifyProvenance(unittest.TestCase):
    def test_live_repository_audit_passes(self) -> None:
        """Live audit of the Win2Win repo must pass with 0 violations."""
        with tempfile.TemporaryDirectory(prefix="win2win_prov_live_") as tmp:
            out_path = Path(tmp) / "provenance-report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPT_PATH),
                    "--repo-root",
                    str(REPO_ROOT),
                    "--out",
                    str(out_path),
                    "--quiet",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Expected exit code 0 on live repo; stderr={proc.stderr!r}",
            )
            self.assertTrue(out_path.is_file())
            report = json.loads(out_path.read_text(encoding="utf-8"))

            self.assertEqual(report["schema"], verify_provenance.REPORT_SCHEMA)
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["scan_mode"], "git")
            self.assertGreaterEqual(report["tracked_files_checked"], 200)
            self.assertEqual(report["forbidden_files_found"], 0)
            self.assertEqual(report["forbidden_files"], [])
            self.assertGreaterEqual(report["profiles_audited"], 0)
            self.assertGreaterEqual(report["regions_audited"], 0)
            if report["profiles_audited"] > 0:
                self.assertGreaterEqual(len(report["unique_image_sha256"]), 1)
            self.assertEqual(report["profile_violations"], [])
            self.assertGreaterEqual(report["hook_manifests_audited"], 0)
            self.assertGreaterEqual(report["hooks_audited"], 0)
            self.assertEqual(report["hook_violations"], [])
            self.assertEqual(report["total_violations"], 0)

    def test_clean_synthetic_target_agnostic_repo_passes(self) -> None:
        """A clean non-BFBC2 synthetic repository passes with exit code 0."""
        with tempfile.TemporaryDirectory(prefix="win2win_prov_clean_") as tmp:
            root = Path(tmp)
            _write_valid_profile(root, name="generic_math", image_sha256=SAMPLE_SHA256_A)
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / "src" / "math_ops.cpp").write_text(
                "int add(int a, int b) { return a + b; }\n",
                encoding="utf-8",
            )
            hooks_path = root / "hybrid_loader" / "generic_hooks.json"
            hooks_path.parent.mkdir(parents=True, exist_ok=True)
            hooks_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.hybrid-hook-manifest.v1",
                        "target": "GenericGame2007.exe",
                        "image_sha256": SAMPLE_SHA256_A,
                        "hooks": [
                            {
                                "name": "math_add",
                                "target_va": "0x00401000",
                                "expected_prefix_hex": "558bec8b45",
                            }
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            report = verify_provenance.audit_repository(root)
            self.assertEqual(report["schema"], verify_provenance.REPORT_SCHEMA)
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["scan_mode"], "walk")
            self.assertEqual(report["forbidden_files_found"], 0)
            self.assertEqual(report["profiles_audited"], 1)
            self.assertEqual(report["regions_audited"], 1)
            self.assertEqual(report["unique_image_sha256"], [SAMPLE_SHA256_A])
            self.assertEqual(report["hook_manifests_audited"], 1)
            self.assertEqual(report["hooks_audited"], 1)
            self.assertEqual(report["total_violations"], 0)
            self.assertEqual(
                verify_provenance.main(["--repo-root", str(root), "--quiet"]),
                0,
            )

    def test_rejects_exe_and_disguised_pe_and_elf_magic(self) -> None:
        """Fake .exe, disguised PE (MZ+PE\\0\\0), and ELF files are rejected."""
        with tempfile.TemporaryDirectory(prefix="win2win_prov_pe_") as tmp:
            root = Path(tmp)
            _write_valid_profile(root)

            # 1. Forbidden .exe extension
            (root / "fake_game.exe").write_bytes(_make_minimal_pe_bytes())
            # 2. Disguised PE binary with harmless .txt extension
            (root / "disguised_pe.txt").write_bytes(_make_minimal_pe_bytes())
            # 3. Disguised ELF binary with harmless .dat extension
            (root / "disguised_elf.dat").write_bytes(b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 32)

            report = verify_provenance.audit_repository(root)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["verdict"], "FAIL")
            self.assertEqual(report["forbidden_files_found"], 3)

            by_path = {entry["path"]: entry["reason"] for entry in report["forbidden_files"]}
            self.assertEqual(by_path.get("fake_game.exe"), "forbidden_extension")
            self.assertEqual(by_path.get("disguised_pe.txt"), "forbidden_binary_magic")
            self.assertEqual(by_path.get("disguised_elf.dat"), "forbidden_binary_magic")
            self.assertEqual(
                verify_provenance.main(["--repo-root", str(root), "--quiet"]),
                1,
            )

    def test_rejects_game_asset_extensions(self) -> None:
        """Copyrighted game archive/media assets (.fbrb, .bik, .dds, .pak) are rejected."""
        with tempfile.TemporaryDirectory(prefix="win2win_prov_assets_") as tmp:
            root = Path(tmp)
            _write_valid_profile(root)

            assets_dir = root / "assets"
            assets_dir.mkdir(parents=True, exist_ok=True)
            (assets_dir / "level_01.fbrb").write_bytes(b"FBRB_FAKE_ARCHIVE")
            (assets_dir / "intro.bik").write_bytes(b"BIKi_FAKE_VIDEO")
            (assets_dir / "terrain.dds").write_bytes(b"DDS _FAKE_TEX")
            (assets_dir / "data0.pak").write_bytes(b"PACK_FAKE")

            report = verify_provenance.audit_repository(root)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["forbidden_files_found"], 4)
            flagged = {entry["path"] for entry in report["forbidden_files"]}
            self.assertEqual(
                flagged,
                {
                    "assets/level_01.fbrb",
                    "assets/intro.bik",
                    "assets/terrain.dds",
                    "assets/data0.pak",
                },
            )
            self.assertEqual(
                verify_provenance.main(["--repo-root", str(root), "--quiet"]),
                1,
            )

    def test_rejects_missing_or_invalid_profile_sha256_and_bounds(self) -> None:
        """Profiles with missing/invalid image_sha256 or bad region bounds are rejected."""
        with tempfile.TemporaryDirectory(prefix="win2win_prov_prof_") as tmp:
            root = Path(tmp)
            profiles_root = root / "tools" / "source-reconstruction" / "profiles"

            # 1. Missing image_sha256
            p1 = profiles_root / "missing_sha" / "profile.json"
            p1.parent.mkdir(parents=True, exist_ok=True)
            p1.write_text(
                json.dumps(
                    {
                        "name": "missing_sha",
                        "regions": {
                            "fn0": {
                                "start": "0x00401000",
                                "end": "0x00401020",
                                "sha256": SAMPLE_REGION_SHA,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # 2. Placeholder all-zero image_sha256
            p2 = profiles_root / "zero_sha" / "profile.json"
            p2.parent.mkdir(parents=True, exist_ok=True)
            p2.write_text(
                json.dumps(
                    {
                        "name": "zero_sha",
                        "image_sha256": "0" * 64,
                        "regions": {
                            "fn0": {
                                "start": "0x00401000",
                                "end": "0x00401020",
                                "sha256": SAMPLE_REGION_SHA,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # 3. Bad region sha256 + inverted start/end bounds
            p3 = profiles_root / "bad_region" / "profile.json"
            p3.parent.mkdir(parents=True, exist_ok=True)
            p3.write_text(
                json.dumps(
                    {
                        "name": "bad_region",
                        "image_sha256": SAMPLE_SHA256_A,
                        "regions": {
                            "fn_bad": {
                                "start": "0x00402000",
                                "end": "0x00401000",
                                "sha256": "not-a-sha256",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            report = verify_provenance.audit_repository(root)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["profiles_audited"], 3)
            reasons = [v["reason"] for v in report["profile_violations"]]
            self.assertEqual(reasons.count("invalid_image_sha256"), 2)
            self.assertIn("invalid_region_sha256", reasons)
            self.assertIn("invalid_region_bounds", reasons)
            self.assertEqual(
                verify_provenance.main(["--repo-root", str(root), "--quiet"]),
                1,
            )

    def test_rejects_mismatched_or_malformed_hook_manifest(self) -> None:
        """Hook manifests with mismatched SHA-256, bad VA, or bad prefix are rejected."""
        with tempfile.TemporaryDirectory(prefix="win2win_prov_hooks_") as tmp:
            root = Path(tmp)
            _write_valid_profile(root, name="mod_a", image_sha256=SAMPLE_SHA256_A)

            hooks_path = root / "hybrid_loader" / "bad_hooks.json"
            hooks_path.parent.mkdir(parents=True, exist_ok=True)
            hooks_path.write_text(
                json.dumps(
                    {
                        "image_sha256": SAMPLE_SHA256_B,
                        "hooks": [
                            {
                                "name": "bad_va_hook",
                                "target_va": "401000",
                                "expected_prefix_hex": "deadbeef",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            report = verify_provenance.audit_repository(root)
            self.assertEqual(report["status"], "failed")
            reasons = {v["reason"] for v in report["hook_violations"]}
            self.assertIn("image_sha256_mismatch", reasons)
            self.assertIn("invalid_hook_va", reasons)
            self.assertIn("invalid_expected_prefix", reasons)
            self.assertEqual(
                verify_provenance.main(["--repo-root", str(root), "--quiet"]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
