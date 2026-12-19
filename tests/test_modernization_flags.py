#!/usr/bin/env python3
"""Clean-room unit & MSVC x64 PE32+ tests for Wave 61 opt-in modernization flags.

Verifies:
1. All Wave 61 flags (`--harden`, `--modernize-y2038`, `--modernize-large-files`,
   `--modernize-unicode`, `--modernize-all`) default strictly to `False` in both
   `project_exporter.py` and `build_standalone_x64.py`, preserving 100% strict 1:1
   default behavior when omitted.
2. `project_exporter.py` default (no hardening flags in `CMakeLists.txt`,
   `modernization_flags.strict_1to1_default == True`) vs. `--harden` and
   `--modernize-all` (`export_manifest.json` flags + `WIN2WIN_ENABLE_HARDENING`
   + `/guard:cf`).
3. `build_standalone_x64.py` default (strict 1:1, PE32+ `GUARD_CF` NOT forced)
   vs. `--harden` and `--modernize-all` (real MSVC x64 `/W4 /WX` build verifying
   PE32+ `DllCharacteristics & 0x4000` `IMAGE_DLLCHARACTERISTICS_GUARD_CF` bit IS
   set and deterministic native Win64 launches pass).

Does NOT require BFBC2Game.exe or any proprietary binaries.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
EXPORTER_SCRIPT = SRC_RECON_DIR / "project_exporter.py"
BUILDER_SCRIPT = SRC_RECON_DIR / "build_standalone_x64.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_x64 as bs64  # noqa: E402
import project_exporter  # noqa: E402

IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000


def _read_pe32_plus_dll_characteristics(exe_path: Path) -> int:
    """Read PE32+ OptionalHeader.DllCharacteristics directly from raw executable bytes."""
    data = exe_path.read_bytes()
    assert data[:2] == b"MZ", f"Not an MZ executable: {exe_path}"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00", f"Missing PE signature: {exe_path}"
    opt_off = e_lfanew + 4 + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    assert magic == 0x020B, f"Expected PE32+ magic 0x020B, got 0x{magic:04x}"
    return struct.unpack_from("<H", data, opt_off + 70)[0]


def _create_synthetic_export_profiles(root: Path) -> Path:
    """Create a minimal clean-room profile corpus for `project_exporter.py` tests."""
    profiles_dir = root / "profiles"

    mod_dir = profiles_dir / "engine_math_kernel"
    mod_dir.mkdir(parents=True, exist_ok=True)
    (mod_dir / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "engine_math_kernel",
                "image_sha256": "0" * 64,
                "regions": {
                    "math_add_u32": {
                        "start": "0x00401000",
                        "end": "0x00401030",
                        "sha256": "a" * 64,
                    }
                },
                "stubs": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_dir / "engine_math_kernel.hpp").write_text(
        "#pragma once\n"
        "#include <cstdint>\n\n"
        "namespace engine_math {\n"
        "std::uint32_t add_u32(std::uint32_t a, std::uint32_t b) noexcept;\n"
        "} // namespace engine_math\n",
        encoding="utf-8",
        newline="\n",
    )
    (mod_dir / "engine_math_kernel.cpp").write_text(
        '#include "engine_math_kernel.hpp"\n\n'
        "namespace engine_math {\n"
        "std::uint32_t add_u32(std::uint32_t a, std::uint32_t b) noexcept {\n"
        "    return a + b;\n"
        "}\n"
        "} // namespace engine_math\n",
        encoding="utf-8",
        newline="\n",
    )
    return profiles_dir


def _create_synthetic_standalone_profiles(root: Path) -> list[Path]:
    """Create a clean-room 2-module Win32 profile pair for `build_standalone_x64.py`."""
    mod_b = root / "mod_leaf"
    mod_a = root / "mod_entry"
    mod_b.mkdir(parents=True, exist_ok=True)
    mod_a.mkdir(parents=True, exist_ok=True)

    (mod_b / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "mod_leaf",
                "regions": {
                    "leaf_mix_00402000": {"start": "0x00402000", "end": "0x0040201f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_b / "mod_leaf.hpp").write_text(
        "#pragma once\n"
        "#include <cstdint>\n\n"
        "namespace win2win::recovered {\n"
        "struct Scratch32 {\n"
        "    std::uint32_t words[8];\n"
        "};\n"
        'extern "C" std::uint32_t __cdecl leaf_mix_00402000(\n'
        "    const Scratch32* self, std::uint32_t a, std::uint32_t b);\n"
        "} // namespace win2win::recovered\n",
        encoding="utf-8",
        newline="\n",
    )
    (mod_b / "mod_leaf.cpp").write_text(
        '#include "mod_leaf.hpp"\n\n'
        "namespace win2win::recovered {\n"
        'extern "C" std::uint32_t __cdecl leaf_mix_00402000(\n'
        "    const Scratch32* self, std::uint32_t a, std::uint32_t b) {\n"
        "    return self->words[0] + (a * 3u) + (b * 5u);\n"
        "}\n"
        "} // namespace win2win::recovered\n",
        encoding="utf-8",
        newline="\n",
    )

    (mod_a / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "mod_entry",
                "regions": {
                    "entry_run_00401000": {"start": "0x00401000", "end": "0x0040102f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_a / "mod_entry.hpp").write_text(
        "#pragma once\n"
        "#include <cstdint>\n\n"
        "namespace win2win::recovered {\n"
        "struct EntryOps {\n"
        "    std::uint32_t (*invoke_callee)(\n"
        "        std::uint32_t callee_va, std::uint32_t this_va, std::uint32_t arg_count,\n"
        "        std::uint32_t a0, std::uint32_t a1, std::uint32_t a2, std::uint32_t a3);\n"
        "};\n"
        'extern "C" std::uint32_t __cdecl entry_run_00401000(\n'
        "    std::uint32_t seed, const EntryOps* ops);\n"
        "} // namespace win2win::recovered\n",
        encoding="utf-8",
        newline="\n",
    )
    (mod_a / "mod_entry.cpp").write_text(
        '#include "mod_entry.hpp"\n\n'
        "namespace win2win::recovered {\n"
        'extern "C" std::uint32_t __cdecl entry_run_00401000(\n'
        "    std::uint32_t seed, const EntryOps* ops) {\n"
        "    const std::uint32_t r = ops->invoke_callee(\n"
        "        0x00402000u, 0x10000000u, 2u, seed, seed + 1u, 0u, 0u);\n"
        "    return r ^ 0x5A5Au;\n"
        "}\n"
        "} // namespace win2win::recovered\n",
        encoding="utf-8",
        newline="\n",
    )
    return [mod_a, mod_b]


class TestModernizationFlags(unittest.TestCase):
    """Tests for Wave 61 opt-in modernization & hardening flags."""

    def test_flag_resolution_and_cli_defaults_strict_opt_in(self) -> None:
        """All Wave 61 flags must default to False in both API resolvers and CLI parsers."""
        for resolver in (
            bs64.resolve_modernization_flags,
            project_exporter.resolve_modernization_flags,
        ):
            self.assertEqual(
                resolver(),
                {
                    "harden": False,
                    "y2038": False,
                    "large_files": False,
                    "unicode": False,
                    "strict_1to1_default": True,
                },
            )
            self.assertEqual(
                resolver(harden=True),
                {
                    "harden": True,
                    "y2038": False,
                    "large_files": False,
                    "unicode": False,
                    "strict_1to1_default": False,
                },
            )
            self.assertEqual(
                resolver(modernize_y2038=True, modernize_unicode=True),
                {
                    "harden": False,
                    "y2038": True,
                    "large_files": False,
                    "unicode": True,
                    "strict_1to1_default": False,
                },
            )
            self.assertEqual(
                resolver(modernize_all=True),
                {
                    "harden": True,
                    "y2038": True,
                    "large_files": True,
                    "unicode": True,
                    "strict_1to1_default": False,
                },
            )

        # CLI defaults
        bs_args = bs64._build_arg_parser().parse_args(["--out-dir", "out"])
        for attr in (
            "harden",
            "modernize_y2038",
            "modernize_large_files",
            "modernize_unicode",
            "modernize_all",
        ):
            self.assertFalse(getattr(bs_args, attr), msg=f"build_standalone_x64 --{attr} must default False")

        pe_args = project_exporter.build_arg_parser().parse_args(["--out-dir", "out"])
        for attr in (
            "harden",
            "modernize_y2038",
            "modernize_large_files",
            "modernize_unicode",
            "modernize_all",
        ):
            self.assertFalse(getattr(pe_args, attr), msg=f"project_exporter --{attr} must default False")

    def test_project_exporter_default_strict_1to1_no_hardening(self) -> None:
        """Default `project_exporter.py` preserves 100% strict 1:1 behavior without hardening flags."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir = _create_synthetic_export_profiles(root)
            out_dir = root / "export_default"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(EXPORTER_SCRIPT),
                    "--profiles-dir",
                    str(profiles_dir),
                    "--out-dir",
                    str(out_dir),
                    "--target-name",
                    "strict_default_proj",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")

            manifest = json.loads((out_dir / "export_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(
                manifest["modernization_flags"],
                {
                    "harden": False,
                    "y2038": False,
                    "large_files": False,
                    "unicode": False,
                    "strict_1to1_default": True,
                },
            )
            self.assertFalse(manifest["modernization"]["requested"])

            cmake_text = (out_dir / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertNotIn("WIN2WIN_ENABLE_HARDENING", cmake_text)
            self.assertNotIn("/guard:cf", cmake_text)
            self.assertNotIn("/GUARD:CF", cmake_text)
            self.assertNotIn("/CETCOMPAT", cmake_text)
            self.assertFalse((out_dir / "include" / "runtime" / "win2win_modern_shims.hpp").exists())

    def test_project_exporter_harden_and_modernize_all(self) -> None:
        """`project_exporter.py` with `--harden` and `--modernize-all` records flags & emits `/guard:cf`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir = _create_synthetic_export_profiles(root)

            # 1. --harden only
            out_harden = root / "export_harden"
            proc_h = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(EXPORTER_SCRIPT),
                    "--profiles-dir",
                    str(profiles_dir),
                    "--out-dir",
                    str(out_harden),
                    "--target-name",
                    "hardened_proj",
                    "--harden",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc_h.returncode, 0, msg=f"stderr={proc_h.stderr}\nstdout={proc_h.stdout}")
            manifest_h = json.loads((out_harden / "export_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(
                manifest_h["modernization_flags"],
                {
                    "harden": True,
                    "y2038": False,
                    "large_files": False,
                    "unicode": False,
                    "strict_1to1_default": False,
                },
            )
            self.assertTrue(manifest_h["modernization"]["requested"])

            cmake_h = (out_harden / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn("WIN2WIN_ENABLE_HARDENING", cmake_h)
            self.assertIn("/guard:cf", cmake_h)
            self.assertIn("/GS", cmake_h)
            self.assertIn("/GUARD:CF", cmake_h)
            self.assertIn("/CETCOMPAT", cmake_h)
            self.assertIn("/NXCOMPAT", cmake_h)

            # 2. --modernize-all
            out_all = root / "export_all"
            proc_a = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(EXPORTER_SCRIPT),
                    "--profiles-dir",
                    str(profiles_dir),
                    "--out-dir",
                    str(out_all),
                    "--target-name",
                    "modern_all_proj",
                    "--modernize-all",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc_a.returncode, 0, msg=f"stderr={proc_a.stderr}\nstdout={proc_a.stdout}")
            manifest_a = json.loads((out_all / "export_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(
                manifest_a["modernization_flags"],
                {
                    "harden": True,
                    "y2038": True,
                    "large_files": True,
                    "unicode": True,
                    "strict_1to1_default": False,
                },
            )
            cmake_a = (out_all / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn("WIN2WIN_ENABLE_HARDENING", cmake_a)
            self.assertIn("/guard:cf", cmake_a)

            if (REPO_ROOT / "src" / "runtime" / "win2win_modern_shims.hpp").is_file():
                self.assertTrue(
                    (out_all / "include" / "runtime" / "win2win_modern_shims.hpp").is_file()
                )

    def test_build_standalone_x64_default_vs_harden_pe_guard_cf(self) -> None:
        """Real MSVC x64 /W4 /WX build: default has GUARD_CF unset; --harden sets DllCharacteristics & 0x4000."""
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            self.skipTest("Requires MSVC x64 toolchain (vcvars64.bat / cl.exe)")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_dirs = _create_synthetic_standalone_profiles(root / "profiles")

            # 1. Default strict 1:1 build (no modernization flags)
            out_default = root / "build_default"
            rep_default = bs64.build_standalone_x64(
                module_dirs=mod_dirs,
                out_dir=out_default,
                exe_name="strict_default_x64.exe",
                launches=2,
            )
            self.assertEqual(
                rep_default["modernization_flags"],
                {
                    "harden": False,
                    "y2038": False,
                    "large_files": False,
                    "unicode": False,
                    "strict_1to1_default": True,
                },
            )
            self.assertNotIn("/guard:cf", rep_default["compiler_flags"])
            self.assertNotIn("/GUARD:CF", rep_default["compiler_flags"])
            self.assertNotIn("/CETCOMPAT", rep_default["compiler_flags"])

            cmake_def = (out_default / "widened_src" / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertNotIn("/guard:cf", cmake_def)
            self.assertNotIn("/CETCOMPAT", cmake_def)

            exe_default = Path(str(rep_default["exe_path"]))
            dll_chars_default = _read_pe32_plus_dll_characteristics(exe_default)
            self.assertEqual(
                dll_chars_default & IMAGE_DLLCHARACTERISTICS_GUARD_CF,
                0,
                msg=f"Default build must NOT force GUARD_CF (DllCharacteristics=0x{dll_chars_default:04x})",
            )
            self.assertFalse(rep_default["pe32_plus"]["guard_cf"])  # type: ignore[index]

            # 2. Opt-in --harden build via CLI (real MSVC x64 /W4 /WX + /guard:cf /GS + /GUARD:CF /CETCOMPAT /NXCOMPAT)
            out_harden = root / "build_harden"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BUILDER_SCRIPT),
                    "--profiles",
                    *(str(d) for d in mod_dirs),
                    "--out-dir",
                    str(out_harden),
                    "--exe-name",
                    "hardened_x64.exe",
                    "--launches",
                    "2",
                    "--harden",
                ],
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")

            rep_harden = json.loads(
                (out_harden / "standalone_x64_build.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                rep_harden["modernization_flags"],
                {
                    "harden": True,
                    "y2038": False,
                    "large_files": False,
                    "unicode": False,
                    "strict_1to1_default": False,
                },
            )
            self.assertIn("/guard:cf", rep_harden["compiler_flags"])
            self.assertIn("/GS", rep_harden["compiler_flags"])
            self.assertIn("/GUARD:CF", rep_harden["compiler_flags"])
            self.assertIn("/CETCOMPAT", rep_harden["compiler_flags"])
            self.assertIn("/NXCOMPAT", rep_harden["compiler_flags"])
            self.assertEqual(rep_harden["compiler_warnings"], 0)
            self.assertTrue(rep_harden["verification"]["deterministic"])

            cmake_h = (out_harden / "widened_src" / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn("/guard:cf", cmake_h)
            self.assertIn("/GUARD:CF", cmake_h)
            self.assertIn("/CETCOMPAT", cmake_h)
            self.assertIn("/NXCOMPAT", cmake_h)

            exe_harden = Path(str(rep_harden["exe_path"]))
            dll_chars_harden = _read_pe32_plus_dll_characteristics(exe_harden)
            self.assertNotEqual(
                dll_chars_harden & IMAGE_DLLCHARACTERISTICS_GUARD_CF,
                0,
                msg=f"--harden build MUST set PE32+ GUARD_CF bit 0x4000 (DllCharacteristics=0x{dll_chars_harden:04x})",
            )
            self.assertTrue(rep_harden["pe32_plus"]["guard_cf"])

    def test_build_standalone_x64_modernize_all_sets_guard_cf_and_all_flags(self) -> None:
        """Real MSVC x64 /W4 /WX build with `--modernize-all` sets all 4 flags + PE32+ GUARD_CF."""
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            self.skipTest("Requires MSVC x64 toolchain (vcvars64.bat / cl.exe)")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_dirs = _create_synthetic_standalone_profiles(root / "profiles")
            out_all = root / "build_modernize_all"

            rep_all = bs64.build_standalone_x64(
                module_dirs=mod_dirs,
                out_dir=out_all,
                exe_name="modern_all_x64.exe",
                launches=2,
                modernize_all=True,
            )
            self.assertEqual(
                rep_all["modernization_flags"],
                {
                    "harden": True,
                    "y2038": True,
                    "large_files": True,
                    "unicode": True,
                    "strict_1to1_default": False,
                },
            )
            exe_all = Path(str(rep_all["exe_path"]))
            dll_chars = _read_pe32_plus_dll_characteristics(exe_all)
            self.assertNotEqual(dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF, 0)
            self.assertTrue(rep_all["pe32_plus"]["guard_cf"])  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
