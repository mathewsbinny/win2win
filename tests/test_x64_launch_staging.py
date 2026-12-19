#!/usr/bin/env python3
"""Clean-room synthetic unit tests for tools/source-reconstruction/x64_launch_staging.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
STAGING_SCRIPT = SRC_RECON_DIR / "x64_launch_staging.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import x64_launch_staging as x64s  # noqa: E402


def _make_synthetic_pe(
    path: Path,
    *,
    machine: int,
    magic: int,
    dll_characteristics: int = 0x0060,
) -> Path:
    """Write a minimal valid PE32 (x86) or PE32+ (AMD64) binary header."""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    opt_size = 0xF0 if magic == x64s.PE32_PLUS_OPT_MAGIC else 0xE0
    struct.pack_into("<HHIIIHH", buf, 0x84, machine, 1, 0, 0, 0, opt_size, 0x0102)
    struct.pack_into("<H", buf, 0x98, magic)
    struct.pack_into("<H", buf, 0x98 + 70, dll_characteristics)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    return path


def _make_x86_pe(path: Path) -> Path:
    return _make_synthetic_pe(path, machine=x64s.PE_MACHINE_I386, magic=x64s.PE32_OPT_MAGIC)


def _make_x64_pe(path: Path) -> Path:
    return _make_synthetic_pe(path, machine=x64s.PE_MACHINE_AMD64, magic=x64s.PE32_PLUS_OPT_MAGIC)


def _create_fake_32bit_game_dir(game_dir: Path) -> list[str]:
    """Populate a synthetic 32-bit game install dir with legacy x86 DLLs/EXEs, assets, and configs."""
    game_dir.mkdir(parents=True, exist_ok=True)

    x86_binaries = [
        "BFBC2Game.exe",
        "BFBC2Updater.exe",
        "dinput8.dll",
        "D3DX9_42.dll",
        "d3dx10_42.dll",
        "d3dx11_42.dll",
        "D3DCompiler_42.dll",
        "xinput1_3.dll",
        "binkw32.dll",
        "Nexus.dll",
        "winui.dll",
    ]
    for name in x86_binaries:
        _make_x86_pe(game_dir / name)

    # Architecture-independent asset directories
    dist_file = game_dir / "Dist" / "win32" / "levels" / "mp_001.fbrb"
    dist_file.parent.mkdir(parents=True, exist_ok=True)
    dist_file.write_bytes(b"FBRB_SYNTHETIC_DIST_ASSET_DATA")

    pkg_file = game_dir / "Package" / "levels" / "sp_001.fbrb"
    pkg_file.parent.mkdir(parents=True, exist_ok=True)
    pkg_file.write_bytes(b"FBRB_SYNTHETIC_PACKAGE_ASSET_DATA")

    # Root non-PE config / metadata files
    (game_dir / "version.json").write_text('{"build": 795745}\n', encoding="utf-8")
    (game_dir / "GameSettings.ini").write_text("[Graphics]\nDxVersion=11\n", encoding="utf-8")

    return x86_binaries


class TestX64LaunchStaging(unittest.TestCase):
    def test_inspect_pe_binary_distinguishes_x86_x64_and_non_pe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_pe_inspect_") as tmp:
            tmp_path = Path(tmp)
            p32 = _make_x86_pe(tmp_path / "legacy.dll")
            p64 = _make_x64_pe(tmp_path / "native64.exe")
            txt = tmp_path / "readme.txt"
            txt.write_text("not a PE binary", encoding="utf-8")

            i32 = x64s.inspect_pe_binary(p32)
            self.assertTrue(i32["is_pe"])
            self.assertEqual(i32["arch"], "x86")
            self.assertEqual(i32["machine_hex"], "0x014c")
            self.assertEqual(i32["magic_hex"], "0x10b")

            i64 = x64s.inspect_pe_binary(p64)
            self.assertTrue(i64["is_pe"])
            self.assertEqual(i64["arch"], "x64")
            self.assertEqual(i64["machine_hex"], "0x8664")
            self.assertEqual(i64["magic_hex"], "0x20b")

            itxt = x64s.inspect_pe_binary(txt)
            self.assertFalse(itxt["is_pe"])
            self.assertEqual(itxt["arch"], "non_pe")

    def test_cli_stages_x64_exe_excludes_all_32bit_dlls_and_links_assets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_x64_stage_") as tmp:
            tmp_path = Path(tmp)
            game_dir = tmp_path / "fake_game_32bit"
            expected_x86 = _create_fake_32bit_game_dir(game_dir)

            build_dir = tmp_path / "x64_build"
            exe_src = _make_x64_pe(build_dir / "BFBC2Game_x64.exe")
            pdb_src = build_dir / "BFBC2Game_x64.pdb"
            pdb_src.write_bytes(b"SYNTHETIC_PDB_SYMBOLS")
            bink64_src = _make_x64_pe(build_dir / "binkw64.dll")

            out_dir = tmp_path / "clean_x64_staging"
            json_copy = tmp_path / "staging_receipt_copy.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(STAGING_SCRIPT),
                    "--exe",
                    str(exe_src),
                    "--game-dir",
                    str(game_dir),
                    "--out-dir",
                    str(out_dir),
                    "--binkw64",
                    str(bink64_src),
                    "--json-out",
                    str(json_copy),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"x64_launch_staging.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            receipt = json.loads(proc.stdout)
            self.assertEqual(receipt["schema"], "win2win.x64-launch-staging.v1")
            self.assertTrue(receipt["zero_x86_dlls_in_staging_root"])
            self.assertTrue(receipt["audit"]["zero_x86_dlls_in_staging_root"])
            self.assertEqual(receipt["audit"]["x86_binaries_in_staging_root"], [])

            # Receipt files written to both <out-dir>/x64_launch_staging.json and --json-out
            self.assertTrue((out_dir / "x64_launch_staging.json").is_file())
            self.assertTrue(json_copy.is_file())

            # Staged native AMD64 exe, sibling PDB, and binkw64.dll present and verified 0x8664
            self.assertTrue((out_dir / "BFBC2Game_x64.exe").is_file())
            self.assertTrue((out_dir / "BFBC2Game_x64.pdb").is_file())
            self.assertTrue((out_dir / "binkw64.dll").is_file())
            self.assertEqual(receipt["staged_exe_pe"]["machine"], "0x8664")
            self.assertEqual(len(receipt["staged_x64_dlls"]), 1)
            self.assertEqual(receipt["staged_x64_dlls"][0]["name"], "binkw64.dll")
            self.assertEqual(receipt["staged_x64_dlls"][0]["pe_machine"], "0x8664")

            # 100% exclusion of every 32-bit x86 DLL & EXE
            excluded_names = {entry["name"] for entry in receipt["excluded_x86_binaries"]}
            self.assertEqual(excluded_names, set(expected_x86))
            for entry in receipt["excluded_x86_binaries"]:
                self.assertEqual(entry["pe_machine"], "0x014c")
                self.assertFalse(
                    (out_dir / entry["name"]).exists(),
                    f"32-bit binary {entry['name']} leaked into staging root!",
                )

            # Asset directories linked/junctioned and nested assets accessible
            linked_map = {d["name"]: d for d in receipt["linked_asset_dirs"]}
            self.assertEqual(set(linked_map.keys()), {"Dist", "Package"})
            for name, info in linked_map.items():
                self.assertTrue(info["accessible"], f"Linked dir {name} not accessible")
                if os.name == "nt":
                    self.assertIn(info["link_method"], ("junction", "symlink", "copy"))

            self.assertEqual(
                (out_dir / "Dist" / "win32" / "levels" / "mp_001.fbrb").read_bytes(),
                b"FBRB_SYNTHETIC_DIST_ASSET_DATA",
            )
            self.assertEqual(
                (out_dir / "Package" / "levels" / "sp_001.fbrb").read_bytes(),
                b"FBRB_SYNTHETIC_PACKAGE_ASSET_DATA",
            )

            # Root non-PE data/config files copied cleanly
            self.assertEqual(
                (out_dir / "version.json").read_text(encoding="utf-8"),
                '{"build": 795745}\n',
            )
            self.assertEqual(
                (out_dir / "GameSettings.ini").read_text(encoding="utf-8"),
                "[Graphics]\nDxVersion=11\n",
            )

            # Cleanup junctions safely before TemporaryDirectory teardown
            for name in ("Dist", "Package"):
                x64s._remove_existing_staging_entry(out_dir / name)

    def test_restaging_purges_stale_x86_dll_and_preserves_game_dir_assets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_x64_restage_") as tmp:
            tmp_path = Path(tmp)
            game_dir = tmp_path / "game32"
            _create_fake_32bit_game_dir(game_dir)
            exe_src = _make_x64_pe(tmp_path / "native_x64.exe")
            out_dir = tmp_path / "staging"

            # First stage
            x64s.stage_x64_launch_dir(exe_path=exe_src, game_dir=game_dir, out_dir=out_dir)

            # Simulate a stray 32-bit DLL dropped into staging root
            stray_dll = _make_x86_pe(out_dir / "dinput8.dll")
            self.assertTrue(stray_dll.is_file())

            # Re-stage: must purge stale 32-bit DLL and NEVER delete game_dir files when replacing junctions
            receipt = x64s.stage_x64_launch_dir(
                exe_path=exe_src, game_dir=game_dir, out_dir=out_dir
            )
            self.assertTrue(receipt["zero_x86_dlls_in_staging_root"])
            self.assertFalse(stray_dll.exists())
            self.assertTrue((game_dir / "Dist" / "win32" / "levels" / "mp_001.fbrb").is_file())
            self.assertTrue((game_dir / "Package" / "levels" / "sp_001.fbrb").is_file())

            for name in ("Dist", "Package"):
                x64s._remove_existing_staging_entry(out_dir / name)

    def test_fail_closed_on_32bit_exe_32bit_bink_and_same_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_x64_failclosed_") as tmp:
            tmp_path = Path(tmp)
            game_dir = tmp_path / "game32"
            _create_fake_32bit_game_dir(game_dir)
            bad_x86_exe = _make_x86_pe(tmp_path / "bad_x86.exe")
            good_x64_exe = _make_x64_pe(tmp_path / "good_x64.exe")
            bad_x86_bink = _make_x86_pe(tmp_path / "binkw32_disguised.dll")
            out_dir = tmp_path / "staging"

            with self.assertRaises(ValueError):
                x64s.stage_x64_launch_dir(exe_path=bad_x86_exe, game_dir=game_dir, out_dir=out_dir)

            with self.assertRaises(ValueError):
                x64s.stage_x64_launch_dir(
                    exe_path=good_x64_exe,
                    game_dir=game_dir,
                    out_dir=out_dir,
                    binkw64_path=bad_x86_bink,
                )

            with self.assertRaises(ValueError):
                x64s.stage_x64_launch_dir(
                    exe_path=good_x64_exe, game_dir=game_dir, out_dir=game_dir
                )


if __name__ == "__main__":
    unittest.main()
