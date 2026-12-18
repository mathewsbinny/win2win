#!/usr/bin/env python3
"""CI-portable unit tests for DMCA-safe clean-room recipes & audit tooling.

Does NOT require BFBC2Game.exe or any proprietary game binaries. Uses an
in-memory synthetic PE32 image built with Python's ``struct`` module.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
WIN2WIN_CLI = REPO_ROOT / "win2win.py"
CLEANROOM_TOOL = REPO_ROOT / "tools" / "source-reconstruction" / "cleanroom_recipes.py"
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import cleanroom_recipes  # noqa: E402


def _build_synthetic_pe32(
    text_bytes: bytes,
    *,
    image_base: int = 0x00400000,
    text_rva: int = 0x00001000,
) -> bytes:
    """Build a minimal valid PE32 executable with a single .text section."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)  # e_lfanew = 0x80

    pe_sig = b"PE\x00\x00"
    # COFF header (20 bytes): Machine=i386(0x14c), NumberOfSections=1, SizeOfOptionalHeader=0xE0
    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)

    # PE32 Optional Header (0xE0 bytes): Magic=0x10B, ImageBase at offset +28
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 28, image_base)
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)   # FileAlignment

    raw_size = max(0x200, ((len(text_bytes) + 0x1FF) // 0x200) * 0x200)
    raw_ptr = 0x200
    # Section header (40 bytes): Name=".text", VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData
    sec = bytearray(40)
    sec[0:8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", sec, 8, len(text_bytes), text_rva, raw_size, raw_ptr)
    struct.pack_into("<I", sec, 36, 0x60000020)  # CODE | EXECUTE | READ

    headers = bytes(dos_header) + pe_sig + coff + bytes(opt) + bytes(sec)
    assert len(headers) <= raw_ptr
    padded_headers = headers + b"\x00" * (raw_ptr - len(headers))
    padded_text = text_bytes + b"\x00" * (raw_size - len(text_bytes))
    return padded_headers + padded_text


def _run_win2win(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(WIN2WIN_CLI), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def _run_tool(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CLEANROOM_TOOL), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestCleanroomRecipes(unittest.TestCase):
    """End-to-end tests for clean-room audit, recipe export, materialization, and private pack."""

    def setUp(self) -> None:
        # Two synthetic x86 functions placed at 0x00401000 and 0x00401020
        self.fn_a_bytes = bytes.fromhex("558bec83ec088b450803450c8be55dc3")  # 16 bytes
        self.fn_b_bytes = bytes.fromhex("8bc133c08901894104c20400")          # 12 bytes
        text = bytearray(0x100)
        text[0x00 : 0x00 + len(self.fn_a_bytes)] = self.fn_a_bytes
        text[0x20 : 0x20 + len(self.fn_b_bytes)] = self.fn_b_bytes
        self.pe_bytes = _build_synthetic_pe32(bytes(text))
        self.pe_sha256 = hashlib.sha256(self.pe_bytes).hexdigest()

    def _populate_synthetic_flagged_repo(self, root: Path) -> tuple[Path, Path, Path]:
        pe_path = root / "synthetic_game.exe"
        pe_path.write_bytes(self.pe_bytes)

        prof_dir = root / "tools" / "source-reconstruction" / "profiles" / "synth_subsystem"
        prof_dir.mkdir(parents=True)
        prof_path = prof_dir / "profile.json"
        prof_data = {
            "schema": "win2win.reconstruction-profile.v1",
            "name": "synth_subsystem",
            "image_sha256": self.pe_sha256,
            "regions": {
                "synth_add": {
                    "start": "0x00401000",
                    "end": f"0x{0x00401000 + len(self.fn_a_bytes):08x}",
                    "sha256": hashlib.sha256(self.fn_a_bytes).hexdigest(),
                    "code_hex": self.fn_a_bytes.hex(),
                    "calling_convention": "cdecl",
                    "symbol_name": "Synth::Add",
                    "struct_hints": {"arg0": "int32_t", "arg1": "int32_t"},
                },
                "synth_reset": {
                    "start": "0x00401020",
                    "end": f"0x{0x00401020 + len(self.fn_b_bytes):08x}",
                    "sha256": hashlib.sha256(self.fn_b_bytes).hexdigest(),
                    "code_hex": self.fn_b_bytes.hex(),
                    "calling_convention": "thiscall",
                    "symbol_name": "SynthObj::Reset",
                },
            },
            "stubs": {
                "callee_00409999": {
                    "address": "0x00409999",
                    "code_hex": "e911223344",
                    "preserve_eax": True,
                }
            },
            "scenarios": [
                {
                    "name": "basic_seed",
                    "calls": [{"entry": "0x00401000", "args": ["0x2", "0x3"]}],
                }
            ],
            "build": {
                "sources": ["synth_subsystem.cpp", "fixture_entry.cpp"],
                "entry_symbol": "fixture_start",
            },
        }
        prof_path.write_text(json.dumps(prof_data, indent=2), encoding="utf-8")
        (prof_dir / "synth_subsystem.cpp").write_text(
            "// Game-derived reconstructed C++\nint synth_add(int a, int b) { return a + b; }\n",
            encoding="utf-8",
        )
        (prof_dir / "fixture_entry.cpp").write_text(
            "extern \"C\" int fixture_start() { return 0; }\n",
            encoding="utf-8",
        )

        hl_dir = root / "tools" / "source-reconstruction" / "hybrid_loader"
        hl_dir.mkdir(parents=True)
        hooks_path = hl_dir / "bfbc2_hooks.json"
        hooks_data = {
            "schema": "win2win.hybrid-hook-manifest.v1",
            "target": "synthetic_game.exe",
            "image_sha256": self.pe_sha256,
            "preferred_image_base": "0x00400000",
            "hooks": [
                {
                    "name": "synth_add",
                    "module": "profiles/synth_subsystem",
                    "target_va": "0x00401000",
                    "expected_prefix_hex": self.fn_a_bytes[:5].hex(),
                    "calling_convention": "cdecl",
                    "verified_profile": "profiles/synth_subsystem/profile.json",
                },
                {
                    "name": "synth_reset",
                    "module": "profiles/synth_subsystem",
                    "target_va": "0x00401020",
                    "expected_prefix_hex": self.fn_b_bytes[:5].hex(),
                    "calling_convention": "thiscall",
                    "verified_profile": "profiles/synth_subsystem/profile.json",
                },
            ],
        }
        hooks_path.write_text(json.dumps(hooks_data, indent=2), encoding="utf-8")

        inc_path = hl_dir / "bfbc2_synth_hooks.inc"
        inc_path.write_text(
            "// Auto-generated hook descriptors\n"
            '{"synth_add", 0x00401000u, nullptr, {0x55u, 0x8bu, 0xecu, 0x83u, 0xecu}, nullptr},\n'
            '{"synth_reset", 0x00401020u, nullptr, {0x8bu, 0xc1u, 0x33u, 0xc0u, 0x89u}, nullptr},\n',
            encoding="utf-8",
        )
        return pe_path, prof_path, hooks_path

    def test_audit_flags_profiles_and_hybrid_loader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._populate_synthetic_flagged_repo(root)

            proc = _run_win2win("cleanroom", "audit", "--root", str(root), "--json", "--strict")
            self.assertEqual(proc.returncode, 1, msg=proc.stderr)
            report = json.loads(proc.stdout)

            self.assertEqual(report["schema"], "win2win.cleanroom-audit.v1")
            self.assertFalse(report["clean"])

            s = report["summary"]
            # 3 in profiles (profile.json + 2 cpp) + 2 in hybrid_loader (hooks.json + hooks.inc) = 5
            self.assertEqual(s["total_flagged_files"], 5)
            # code_hex bytes: 16 (fn_a) + 12 (fn_b) + 5 (stub) = 33 bytes (3 entries)
            self.assertEqual(s["code_hex_entries"], 3)
            self.assertEqual(s["code_hex_bytes"], 33)
            # 5-byte prefixes: 2 in hooks.json + 2 in hooks.inc = 4 entries (20 bytes)
            self.assertEqual(s["prefix_entries"], 4)
            self.assertEqual(s["prefix_bytes"], 20)
            # Reconstructed sources: 2 .cpp in profiles + 1 _hooks.inc in hybrid_loader = 3
            self.assertEqual(s["reconstructed_source_files"], 3)

            bd = report["breakdown"]
            self.assertEqual(bd["profiles"]["flagged_files"], 3)
            self.assertEqual(bd["profiles"]["code_hex_bytes"], 33)
            self.assertEqual(bd["profiles"]["reconstructed_source_files"], 2)
            self.assertEqual(bd["hybrid_loader"]["flagged_files"], 2)
            self.assertEqual(bd["hybrid_loader"]["prefix_entries"], 4)
            self.assertEqual(bd["hybrid_loader"]["reconstructed_source_files"], 1)
            self.assertEqual(bd["other"]["flagged_files"], 0)

    def test_audit_clean_synthetic_tree_returns_zero_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "decoder.cpp").write_text(
                "int decode_nop() { return 0x90; }\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            # Unrelated synthetic x86 instruction array in tests/ must NOT false-positive.
            (root / "tests" / "core.cpp").write_text(
                "const unsigned char insn[] = {0xf3, 0x0f, 0x5e, 0xc1, 0xc3};\n",
                encoding="utf-8",
            )
            (root / "recipes").mkdir()
            (root / "recipes" / "sample.recipe.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.target-recipe.v1",
                        "target_name": "synthetic_game.exe",
                        "target_pe_sha256": self.pe_sha256,
                        "regions": {
                            "fn_a": {
                                "va": "0x00401000",
                                "end_va": "0x00401010",
                                "size": 16,
                                "sha256": hashlib.sha256(self.fn_a_bytes).hexdigest(),
                            }
                        },
                        "hooks": [
                            {
                                "name": "fn_a",
                                "target_va": "0x00401000",
                                "prefix_len": 5,
                            }
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            proc = _run_win2win("cleanroom", "audit", "--root", str(root), "--json", "--strict")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["clean"])
            self.assertEqual(report["summary"]["total_flagged_files"], 0)
            self.assertEqual(report["summary"]["code_hex_bytes"], 0)
            self.assertEqual(report["summary"]["prefix_entries"], 0)

    def test_export_recipe_strips_100_percent_of_binary_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _pe_path, prof_path, hooks_path = self._populate_synthetic_flagged_repo(root)
            recipe_path = root / "clean_recipe.json"

            proc = _run_win2win(
                "cleanroom",
                "export-recipe",
                "--profile",
                str(prof_path),
                "--hooks",
                str(hooks_path),
                "--output",
                str(recipe_path),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            raw_text = recipe_path.read_text(encoding="utf-8")

            # Assert zero binary byte keys or raw machine-code byte strings remain.
            for forbidden in (
                "code_hex",
                "expected_prefix_hex",
                "prefix_hex",
                self.fn_a_bytes.hex(),
                self.fn_b_bytes.hex(),
                self.fn_a_bytes[:5].hex(),
                self.fn_b_bytes[:5].hex(),
                "e911223344",
                "synth_subsystem.cpp",
            ):
                self.assertNotIn(forbidden, raw_text, msg=f"Forbidden token leaked: {forbidden}")

            recipe = json.loads(raw_text)
            self.assertEqual(recipe["schema"], "win2win.target-recipe.v1")
            self.assertEqual(recipe["target_pe_sha256"], self.pe_sha256)
            self.assertEqual(recipe["regions"]["synth_add"]["symbol_name"], "Synth::Add")
            self.assertEqual(recipe["regions"]["synth_add"]["calling_convention"], "cdecl")
            self.assertEqual(recipe["regions"]["synth_add"]["size"], len(self.fn_a_bytes))
            self.assertEqual(len(recipe["hooks"]), 2)
            self.assertEqual(recipe["hooks"][0]["prefix_len"], 5)
            self.assertEqual(recipe["scenarios"][0]["name"], "basic_seed")

    def test_materialize_bit_exact_and_fails_closed_on_wrong_sha(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pe_path, prof_path, hooks_path = self._populate_synthetic_flagged_repo(root)
            recipe_path = root / "clean_recipe.json"

            exp = _run_win2win(
                "cleanroom",
                "export-recipe",
                "--profile",
                str(prof_path),
                "--hooks",
                str(hooks_path),
                "--output",
                str(recipe_path),
            )
            self.assertEqual(exp.returncode, 0, msg=exp.stderr)

            # 1. Materialize against the exact matching synthetic PE
            out_prof = root / "mat_profile.json"
            out_hooks = root / "mat_hooks.json"
            mat = _run_win2win(
                "cleanroom",
                "materialize",
                "--recipe",
                str(recipe_path),
                "--pe",
                str(pe_path),
                "--out-profile",
                str(out_prof),
                "--out-hooks",
                str(out_hooks),
            )
            self.assertEqual(mat.returncode, 0, msg=mat.stderr)

            mat_prof = json.loads(out_prof.read_text(encoding="utf-8"))
            self.assertEqual(mat_prof["image_sha256"], self.pe_sha256)
            self.assertEqual(mat_prof["regions"]["synth_add"]["code_hex"], self.fn_a_bytes.hex())
            self.assertEqual(mat_prof["regions"]["synth_reset"]["code_hex"], self.fn_b_bytes.hex())
            self.assertEqual(
                mat_prof["regions"]["synth_add"]["sha256"],
                hashlib.sha256(self.fn_a_bytes).hexdigest(),
            )

            mat_hooks = json.loads(out_hooks.read_text(encoding="utf-8"))
            self.assertEqual(mat_hooks["image_sha256"], self.pe_sha256)
            self.assertEqual(mat_hooks["hooks"][0]["expected_prefix_hex"], self.fn_a_bytes[:5].hex())
            self.assertEqual(mat_hooks["hooks"][1]["expected_prefix_hex"], self.fn_b_bytes[:5].hex())

            # 2. Fail-closed on wrong-SHA PE (mutate 1 byte in .text)
            wrong_pe = root / "wrong_game.exe"
            mutated = bytearray(self.pe_bytes)
            mutated[-1] ^= 0xFF
            wrong_pe.write_bytes(bytes(mutated))

            bad_prof = root / "should_not_exist_profile.json"
            bad_hooks = root / "should_not_exist_hooks.json"
            bad = _run_win2win(
                "cleanroom",
                "materialize",
                "--recipe",
                str(recipe_path),
                "--pe",
                str(wrong_pe),
                "--out-profile",
                str(bad_prof),
                "--out-hooks",
                str(bad_hooks),
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("SHA-256 mismatch", bad.stderr)
            self.assertFalse(bad_prof.exists())
            self.assertFalse(bad_hooks.exists())

    def test_export_private_pack_verifies_sha256_and_preserves_source_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo_dir = root / "repo"
            repo_dir.mkdir()
            _pe_path, prof_path, hooks_path = self._populate_synthetic_flagged_repo(repo_dir)

            # Snapshot source SHA-256s before export
            before_hashes = {
                p.relative_to(repo_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in repo_dir.rglob("*")
                if p.is_file()
            }

            pack_dir = root / "private_backup_pack"
            proc = _run_win2win(
                "cleanroom",
                "export-private-pack",
                str(pack_dir),
                "--root",
                str(repo_dir),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("git filter-repo --invert-paths", proc.stdout)

            manifest_path = pack_dir / "pack_manifest.json"
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "win2win.private-pack-manifest.v1")
            self.assertTrue(manifest["verified_all_sha256"])
            self.assertEqual(manifest["file_count"], 5)
            self.assertIn("git filter-repo --invert-paths", manifest["git_filter_repo_command"])

            for entry in manifest["files"]:
                copied = pack_dir / "files" / entry["relative_path"]
                self.assertTrue(copied.is_file(), msg=f"Missing copied file: {copied}")
                actual_sha = hashlib.sha256(copied.read_bytes()).hexdigest()
                self.assertEqual(actual_sha, entry["sha256"])

            # Verify source tree is 100% unmodified (strictly read-only)
            after_hashes = {
                p.relative_to(repo_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in repo_dir.rglob("*")
                if p.is_file()
            }
            self.assertEqual(before_hashes, after_hashes)

    def test_flag_style_invocation_and_help_listing(self) -> None:
        help_proc = _run_win2win("--help")
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("cleanroom", help_proc.stdout)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flag_proc = _run_tool("--audit", "--root", str(root), "--json")
            self.assertEqual(flag_proc.returncode, 0, msg=flag_proc.stderr)
            payload = json.loads(flag_proc.stdout)
            self.assertTrue(payload["clean"])
            self.assertEqual(payload["schema"], "win2win.cleanroom-audit.v1")


if __name__ == "__main__":
    unittest.main()
