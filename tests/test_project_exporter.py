#!/usr/bin/env python3
"""Clean-room unit & dual-arch MSVC build tests for `win2win export-project`.

Creates synthetic multi-subsystem profiles (`frostbite_*`, `havok_*`,
`eastl_*`, `engine_*`, header-RTTI `scaleform`, `program_db.sqlite`-tagged
`crt`, plus an overlapping duplicate profile), exercises `overrides/`
precedence and non-destructive re-export, and compiles + links the exported
CMake project with real MSVC `/W4 /WX /std:c++20` on BOTH Win32 x86 AND
Native AMD64 x64 (0 warnings).

Does NOT require BFBC2Game.exe or any proprietary game binaries.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "win2win.py"
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"

for _p in (REPO_ROOT, SRC_RECON_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_standalone_win32 as bs32  # noqa: E402
import build_standalone_x64 as bs64  # noqa: E402
import project_exporter  # noqa: E402


def _run_cli(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CLI_PATH), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _write_profile(
    profiles_dir: Path,
    name: str,
    *,
    regions: dict[str, dict[str, str]],
    hpp_text: str,
    cpp_text: str,
    include_fixture_entry: bool = True,
) -> Path:
    pdir = profiles_dir / name
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": name,
                "image_sha256": "0" * 64,
                "regions": regions,
                "stubs": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (pdir / f"{name}.hpp").write_text(hpp_text, encoding="utf-8", newline="\n")
    (pdir / f"{name}.cpp").write_text(cpp_text, encoding="utf-8", newline="\n")
    if include_fixture_entry:
        (pdir / "fixture_entry.cpp").write_text(
            "// Verification harness that must NOT be exported into library sources.\n"
            "int main() { return 0; }\n",
            encoding="utf-8",
            newline="\n",
        )
    return pdir


def _create_synthetic_corpus(root: Path) -> tuple[Path, Path, Path]:
    """Create synthetic profiles/, overrides/, and program_db.sqlite under `root`."""
    profiles_dir = root / "profiles"

    # 1. EASTL subsystem (referenced by frostbite_math.cpp to test #include rewriting)
    _write_profile(
        profiles_dir,
        "eastl_vector",
        regions={
            "eastl_vec_size": {"start": "0x00401000", "end": "0x00401040", "sha256": "a" * 64},
        },
        hpp_text=(
            "#pragma once\n"
            "#include <cstddef>\n"
            "#include <cstdint>\n\n"
            "namespace eastl {\n"
            "struct SmallVecHeader {\n"
            "    std::uint32_t count;\n"
            "    std::uint32_t capacity;\n"
            "};\n"
            "std::uint32_t vec_remaining(const SmallVecHeader& hdr) noexcept;\n"
            "} // namespace eastl\n"
        ),
        cpp_text=(
            '#include "eastl_vector.hpp"\n\n'
            "namespace eastl {\n"
            "std::uint32_t vec_remaining(const SmallVecHeader& hdr) noexcept {\n"
            "    return (hdr.capacity >= hdr.count) ? (hdr.capacity - hdr.count) : 0u;\n"
            "}\n"
            "} // namespace eastl\n"
        ),
    )

    # 2. Frostbite subsystem (includes eastl_vector.hpp via local include -> rewritten)
    _write_profile(
        profiles_dir,
        "frostbite_math",
        regions={
            "fb_vec3_dot": {"start": "0x00402000", "end": "0x00402080", "sha256": "b" * 64},
            "fb_vec3_len_sq": {"start": "0x00402080", "end": "0x004020C0", "sha256": "c" * 64},
        },
        hpp_text=(
            "#pragma once\n"
            "#include <cstdint>\n"
            '#include "eastl_vector.hpp"\n\n'
            "namespace fb {\n"
            "struct Vec3 {\n"
            "    float x;\n"
            "    float y;\n"
            "    float z;\n"
            "};\n"
            "float vec3_dot(const Vec3& a, const Vec3& b) noexcept;\n"
            "std::uint32_t frostbite_override_sentinel() noexcept;\n"
            "} // namespace fb\n"
        ),
        cpp_text=(
            '#include "frostbite_math.hpp"\n\n'
            "namespace fb {\n"
            "float vec3_dot(const Vec3& a, const Vec3& b) noexcept {\n"
            "    return a.x * b.x + a.y * b.y + a.z * b.z;\n"
            "}\n"
            "std::uint32_t frostbite_override_sentinel() noexcept {\n"
            "    const eastl::SmallVecHeader hdr{1u, 4u};\n"
            "    return eastl::vec_remaining(hdr);\n"
            "}\n"
            "} // namespace fb\n"
        ),
    )

    # 3. Havok subsystem
    _write_profile(
        profiles_dir,
        "havok_rigidbody",
        regions={
            "hk_integrate_vel": {"start": "0x00403000", "end": "0x00403060", "sha256": "d" * 64},
        },
        hpp_text=(
            "#pragma once\n"
            "#include <cstdint>\n\n"
            "namespace hk {\n"
            "struct RigidBodyState {\n"
            "    float pos_y;\n"
            "    float vel_y;\n"
            "};\n"
            "void integrate_gravity(RigidBodyState& body, float dt) noexcept;\n"
            "} // namespace hk\n"
        ),
        cpp_text=(
            '#include "havok_rigidbody.hpp"\n\n'
            "namespace hk {\n"
            "void integrate_gravity(RigidBodyState& body, float dt) noexcept {\n"
            "    body.vel_y -= 9.81f * dt;\n"
            "    body.pos_y += body.vel_y * dt;\n"
            "}\n"
            "} // namespace hk\n"
        ),
    )

    # 4. Engine subsystem (default fallback)
    _write_profile(
        profiles_dir,
        "engine_core",
        regions={
            "engine_tick_counter": {"start": "0x00404000", "end": "0x00404050", "sha256": "e" * 64},
        },
        hpp_text=(
            "#pragma once\n"
            "#include <cstdint>\n\n"
            "namespace engine {\n"
            "std::uint64_t next_tick(std::uint64_t current) noexcept;\n"
            "} // namespace engine\n"
        ),
        cpp_text=(
            '#include "engine_core.hpp"\n\n'
            "namespace engine {\n"
            "std::uint64_t next_tick(std::uint64_t current) noexcept {\n"
            "    return current + 1ull;\n"
            "}\n"
            "} // namespace engine\n"
        ),
    )

    # 5. Header-RTTI classified Scaleform module (generic profile name, GFx namespace in header)
    _write_profile(
        profiles_dir,
        "ui_widget_panel",
        regions={
            "gfx_panel_alpha": {"start": "0x00405000", "end": "0x00405040", "sha256": "f" * 64},
        },
        hpp_text=(
            "#pragma once\n"
            "#include <cstdint>\n\n"
            "namespace GFx {\n"
            "std::uint32_t clamp_alpha(std::uint32_t alpha) noexcept;\n"
            "} // namespace GFx\n"
        ),
        cpp_text=(
            '#include "ui_widget_panel.hpp"\n\n'
            "namespace GFx {\n"
            "std::uint32_t clamp_alpha(std::uint32_t alpha) noexcept {\n"
            "    return (alpha > 255u) ? 255u : alpha;\n"
            "}\n"
            "} // namespace GFx\n"
        ),
    )

    # 6. Program-DB classified CRT module (generic profile name, tagged via program_db.sqlite)
    _write_profile(
        profiles_dir,
        "generic_alloc_helpers",
        regions={
            "aligned_size": {"start": "0x00406000", "end": "0x00406030", "sha256": "1" * 64},
        },
        hpp_text=(
            "#pragma once\n"
            "#include <cstddef>\n\n"
            "namespace alloc_helpers {\n"
            "std::size_t align_up_16(std::size_t n) noexcept;\n"
            "} // namespace alloc_helpers\n"
        ),
        cpp_text=(
            '#include "generic_alloc_helpers.hpp"\n\n'
            "namespace alloc_helpers {\n"
            "std::size_t align_up_16(std::size_t n) noexcept {\n"
            "    return (n + 15u) & ~static_cast<std::size_t>(15u);\n"
            "}\n"
            "} // namespace alloc_helpers\n"
        ),
    )

    # 7. Overlapping lower-fidelity duplicate profile (must be suppressed by dedupe_profiles.py!)
    _write_profile(
        profiles_dir,
        "engine_bulk_leaves_dup",
        regions={
            "dup_fb_vec3_dot": {"start": "0x00402000", "end": "0x00402080", "sha256": "b" * 64},
        },
        hpp_text="#pragma once\n",
        cpp_text="// Duplicate profile that must be suppressed by dedupe_profiles.py\n",
    )

    # External overrides/ seed with a custom override for frostbite_math.cpp
    overrides_dir = root / "seed_overrides"
    (overrides_dir / "frostbite").mkdir(parents=True)
    (overrides_dir / "frostbite" / "frostbite_math.cpp").write_text(
        '#include "frostbite/frostbite_math.hpp"\n\n'
        "namespace fb {\n"
        "float vec3_dot(const Vec3& a, const Vec3& b) noexcept {\n"
        "    return a.x * b.x + a.y * b.y + a.z * b.z;\n"
        "}\n"
        "std::uint32_t frostbite_override_sentinel() noexcept {\n"
        "    return 0x52A00001u; // Hand-edited override sentinel\n"
        "}\n"
        "} // namespace fb\n",
        encoding="utf-8",
        newline="\n",
    )

    # Synthetic program_db.sqlite tagging `generic_alloc_helpers` as `crt`
    db_path = root / "program_db.sqlite"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE functions ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "va INTEGER NOT NULL, "
            "profile TEXT NOT NULL, "
            "region_name TEXT NOT NULL, "
            "symbol TEXT, "
            "family TEXT)"
        )
        conn.execute(
            "INSERT INTO functions (va, profile, region_name, symbol, family) "
            "VALUES (?, ?, ?, ?, ?)",
            (0x00406000, "generic_alloc_helpers", "aligned_size", "_crt_align_up_16", "crt"),
        )
        conn.commit()
    finally:
        conn.close()

    return profiles_dir, overrides_dir, db_path


def _read_pe_machine_and_magic(exe_path: Path) -> tuple[int, int]:
    data = exe_path.read_bytes()
    assert data[:2] == b"MZ", f"Not MZ: {exe_path}"
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off : pe_off + 4] == b"PE\x00\x00", f"Not PE: {exe_path}"
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    return machine, opt_magic


class TestProjectExporter(unittest.TestCase):
    """Tests for `project_exporter.py` and `win2win.py export-project`."""

    def test_export_layout_dedupe_classification_and_override_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir, seed_overrides, db_path = _create_synthetic_corpus(root)
            out_dir = root / "exported_repo"

            # First export via unified CLI `win2win.py export-project`
            proc = _run_cli(
                "export-project",
                "--profiles-dir",
                str(profiles_dir),
                "--out-dir",
                str(out_dir),
                "--overrides-dir",
                str(seed_overrides),
                "--program-db",
                str(db_path),
                "--target-name",
                "bfbc2_cleanroom",
                "--include-boot-bridge",
                "--include-bink-shim",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
            manifest = json.loads(proc.stdout)

            # Verify manifest schema & zero-overlap deduplication
            self.assertEqual(manifest["schema"], "win2win.project-export.v1")
            self.assertEqual(manifest["target_name"], "bfbc2_cleanroom")
            self.assertTrue(manifest["provenance"]["clean_room"])
            self.assertEqual(len(manifest["provenance"]["manifest_sha256"]), 64)

            dedupe = manifest["deduplication"]
            self.assertTrue(dedupe["zero_overlap_verified"])
            self.assertEqual(dedupe["overlap_count"], 0)
            self.assertEqual(dedupe["profiles_scanned"], 7)
            self.assertEqual(dedupe["profiles_exported"], 6)
            self.assertEqual(dedupe["suppressed_regions"], 1)
            self.assertIn("engine_bulk_leaves_dup", dedupe["profiles_fully_suppressed"])

            # Verify tes4decomp-public folder layout
            for rel in (
                "CMakeLists.txt",
                "README.md",
                "export_manifest.json",
                "include/frostbite/frostbite_math.hpp",
                "src/frostbite/frostbite_math.cpp",
                "include/havok/havok_rigidbody.hpp",
                "src/havok/havok_rigidbody.cpp",
                "include/eastl/eastl_vector.hpp",
                "src/eastl/eastl_vector.cpp",
                "include/engine/engine_core.hpp",
                "src/engine/engine_core.cpp",
                "include/scaleform/ui_widget_panel.hpp",
                "src/scaleform/ui_widget_panel.cpp",
                "include/crt/generic_alloc_helpers.hpp",
                "src/crt/generic_alloc_helpers.cpp",
                "include/runtime/win2win_boot_bridge.hpp",
                "src/runtime/win2win_boot_bridge.cpp",
                "include/runtime/binkw64_shim.hpp",
                "src/runtime/binkw64_shim.cpp",
                "overrides/frostbite/frostbite_math.cpp",
            ):
                self.assertTrue((out_dir / rel).is_file(), msg=f"Missing exported file: {rel}")

            # Verify fixture_entry.cpp was NOT exported and suppressed duplicate was NOT exported
            self.assertFalse(list((out_dir / "src").rglob("fixture_entry.cpp")))
            self.assertFalse(list((out_dir / "src").rglob("*engine_bulk_leaves_dup*")))

            # Verify #include rewriting
            fb_hpp = (out_dir / "include/frostbite/frostbite_math.hpp").read_text(encoding="utf-8")
            fb_cpp = (out_dir / "src/frostbite/frostbite_math.cpp").read_text(encoding="utf-8")
            self.assertIn('#include "eastl/eastl_vector.hpp"', fb_hpp)
            self.assertIn('#include "frostbite/frostbite_math.hpp"', fb_cpp)

            # Verify classification sources
            by_prof = {m["profile"]: m for m in manifest["modules"]}
            self.assertEqual(by_prof["frostbite_math"]["subsystem"], "frostbite")
            self.assertEqual(by_prof["frostbite_math"]["classification_source"], "profile_name")
            self.assertEqual(by_prof["havok_rigidbody"]["subsystem"], "havok")
            self.assertEqual(by_prof["eastl_vector"]["subsystem"], "eastl")
            self.assertEqual(by_prof["engine_core"]["subsystem"], "engine")
            self.assertEqual(by_prof["engine_core"]["classification_source"], "default")
            self.assertEqual(by_prof["ui_widget_panel"]["subsystem"], "scaleform")
            self.assertEqual(by_prof["ui_widget_panel"]["classification_source"], "header_rtti")
            self.assertEqual(by_prof["generic_alloc_helpers"]["subsystem"], "crt")
            self.assertEqual(by_prof["generic_alloc_helpers"]["classification_source"], "program_db")

            # Verify overrides/ preservation on re-export!
            ovr_existing = out_dir / "overrides" / "frostbite" / "frostbite_math.cpp"
            custom_edit = ovr_existing.read_text(encoding="utf-8") + "// USER_EDIT_PRESERVED\n"
            ovr_existing.write_text(custom_edit, encoding="utf-8", newline="\n")

            user_extra = out_dir / "overrides" / "havok" / "custom_notes.hpp"
            user_extra.parent.mkdir(parents=True, exist_ok=True)
            user_extra.write_text("#pragma once\n// USER_EXTRA_FILE\n", encoding="utf-8")

            proc2 = _run_cli(
                "export-project",
                "--profiles-dir",
                str(profiles_dir),
                "--out-dir",
                str(out_dir),
                "--overrides-dir",
                str(seed_overrides),
                "--program-db",
                str(db_path),
                "--target-name",
                "bfbc2_cleanroom",
                "--include-boot-bridge",
                "--include-bink-shim",
                "--json",
            )
            self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
            manifest2 = json.loads(proc2.stdout)

            # Neither user-edited override nor user-added override was clobbered!
            self.assertEqual(ovr_existing.read_text(encoding="utf-8"), custom_edit)
            self.assertTrue(user_extra.is_file())
            self.assertIn("frostbite/frostbite_math.cpp", manifest2["overrides"]["preserved_existing_files"])
            self.assertIn("havok/custom_notes.hpp", manifest2["overrides"]["preserved_existing_files"])
            self.assertIn("overrides/frostbite/frostbite_math.cpp", manifest2["overrides"]["active_override_files"])

    def test_dual_arch_msvc_build_win32_and_x64_zero_warnings(self) -> None:
        """Real MSVC compile & link on BOTH Win32 x86 AND Native AMD64 x64 with 0 /W4 /WX warnings."""
        cmake_exe = shutil.which("cmake")
        ninja_exe = shutil.which("ninja")
        vcvars_x86 = bs32.find_vcvars_x86()
        vcvars_x64 = bs64.find_vcvars64()
        if not (cmake_exe and ninja_exe and vcvars_x86 and vcvars_x64):
            self.skipTest("Requires cmake, ninja, and MSVC x86+x64 vcvars on PATH/VS install")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir, seed_overrides, db_path = _create_synthetic_corpus(root)
            out_dir = root / "exported_dual_arch"

            manifest = project_exporter.export_project(
                profiles_dir=profiles_dir,
                out_dir=out_dir,
                target_name="win2win_dual_arch",
                overrides_dir=seed_overrides,
                program_db=db_path,
                include_boot_bridge=True,
                include_bink_shim=True,
            )
            self.assertEqual(manifest["deduplication"]["overlap_count"], 0)

            for arch, vcvars, expected_machine, expected_magic in (
                ("x86", vcvars_x86, 0x014C, 0x010B),
                ("x64", vcvars_x64, 0x8664, 0x020B),
            ):
                with self.subTest(arch=arch):
                    build_dir = root / f"build_{arch}"
                    bat_path = root / f"build_{arch}.bat"
                    bat_path.write_text(
                        "@echo off\n"
                        f'call "{vcvars}" >nul || exit /b 1\n'
                        f'"{cmake_exe}" -S "{out_dir}" -B "{build_dir}" -G Ninja '
                        f"-DCMAKE_BUILD_TYPE=Release "
                        f"-DCMAKE_CXX_COMPILER=cl "
                        f"-DWIN2WIN_BUILD_SMOKE_EXE=ON || exit /b 1\n"
                        f'"{cmake_exe}" --build "{build_dir}" -v || exit /b 1\n',
                        encoding="utf-8",
                        newline="\r\n",
                    )
                    proc = subprocess.run(
                        ["cmd.exe", "/d", "/c", str(bat_path)],
                        capture_output=True,
                        text=True,
                        timeout=180,
                    )
                    combined = proc.stdout + "\n" + proc.stderr
                    self.assertEqual(
                        proc.returncode,
                        0,
                        msg=f"MSVC {arch} build failed:\n{combined}",
                    )
                    # Verify 0 warnings under /W4 /WX
                    self.assertNotIn("warning C", combined, msg=f"MSVC {arch} C warnings:\n{combined}")
                    self.assertNotIn("warning D", combined, msg=f"MSVC {arch} D warnings:\n{combined}")
                    self.assertNotIn("warning LNK", combined, msg=f"MSVC {arch} LNK warnings:\n{combined}")

                    # Verify overrides/frostbite/frostbite_math.cpp was compiled instead of src/frostbite/frostbite_math.cpp
                    self.assertIn("overrides", combined)

                    # Verify produced libraries & smoke executable PE headers + execution
                    for lib_name in (
                        "win2win_dual_arch_frostbite.lib",
                        "win2win_dual_arch_havok.lib",
                        "win2win_dual_arch_eastl.lib",
                        "win2win_dual_arch_engine.lib",
                        "win2win_dual_arch_scaleform.lib",
                        "win2win_dual_arch_crt.lib",
                        "win2win_dual_arch_bink_shim.lib",
                        "win2win_dual_arch_boot_bridge.lib",
                    ):
                        self.assertTrue(
                            (build_dir / lib_name).is_file(),
                            msg=f"Missing built {arch} library: {lib_name}",
                        )

                    smoke_exe = build_dir / "win2win_dual_arch_smoke.exe"
                    self.assertTrue(smoke_exe.is_file(), msg=f"Missing {arch} smoke exe")
                    machine, magic = _read_pe_machine_and_magic(smoke_exe)
                    self.assertEqual(machine, expected_machine)
                    self.assertEqual(magic, expected_magic)

                    run_res = subprocess.run([str(smoke_exe)], capture_output=True, timeout=30)
                    self.assertEqual(run_res.returncode, 0)

    def test_cross_platform_targets_all_emits_presets_toolchains_and_manifest(self) -> None:
        """Verify `--targets all` emits all 4 platform presets, toolchain files, SIMD header, and manifest."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir, seed_overrides, db_path = _create_synthetic_corpus(root)
            out_dir = root / "exported_cross_platform"

            proc = _run_cli(
                "export-project",
                "--profiles-dir",
                str(profiles_dir),
                "--out-dir",
                str(out_dir),
                "--overrides-dir",
                str(seed_overrides),
                "--program-db",
                str(db_path),
                "--target-name",
                "bfbc2_portable",
                "--targets",
                "all",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
            manifest = json.loads(proc.stdout)

            # Verify target_platforms in both stdout JSON and persisted export_manifest.json
            expected_targets = ["windows-x64", "windows-arm64", "linux-x64", "macos-arm64"]
            self.assertEqual(manifest["target_platforms"], expected_targets)
            persisted = json.loads((out_dir / "export_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted["target_platforms"], expected_targets)
            self.assertTrue(persisted["cross_platform"]["enabled"])
            self.assertEqual(
                persisted["cross_platform"]["targets"],
                ["windows-arm64", "linux-x64", "macos-arm64"],
            )

            # Verify toolchain files and portable SIMD header
            for rel in (
                "cmake/toolchains/windows-arm64.cmake",
                "cmake/toolchains/linux-x64.cmake",
                "cmake/toolchains/macos-arm64.cmake",
                "include/runtime/win2win_simd_portable.hpp",
            ):
                self.assertTrue((out_dir / rel).is_file(), msg=f"Missing cross-platform file: {rel}")

            # Verify portable_platform.{hpp,cpp} copied if present in repo
            if (REPO_ROOT / "src" / "runtime" / "portable_platform.hpp").is_file():
                self.assertTrue((out_dir / "include" / "runtime" / "portable_platform.hpp").is_file())
            if (REPO_ROOT / "src" / "runtime" / "portable_platform.cpp").is_file():
                self.assertTrue((out_dir / "src" / "runtime" / "portable_platform.cpp").is_file())

            # Verify CMakePresets.json contains all 4 platform presets + existing dual-arch presets
            presets = json.loads((out_dir / "CMakePresets.json").read_text(encoding="utf-8"))
            cfg_by_name = {p["name"]: p for p in presets["configurePresets"]}
            bld_by_name = {p["name"]: p for p in presets["buildPresets"]}

            for preset_name in (
                "x86-release",
                "x64-release",
                "x64-hybrid",
                "x64-native64",
                "windows-arm64-release",
                "linux-x64-release",
                "macos-arm64-release",
            ):
                self.assertIn(preset_name, cfg_by_name, msg=f"Missing configurePreset: {preset_name}")
                self.assertIn(preset_name, bld_by_name, msg=f"Missing buildPreset: {preset_name}")

            for xp_target in ("windows-arm64", "linux-x64", "macos-arm64"):
                cfg = cfg_by_name[f"{xp_target}-release"]
                self.assertIn(f"cmake/toolchains/{xp_target}.cmake", cfg["toolchainFile"])

            # Verify README.md documents cross-platform build commands
            readme = (out_dir / "README.md").read_text(encoding="utf-8")
            self.assertIn("## Cross-Platform Builds", readme)
            for xp_target in ("windows-arm64", "linux-x64", "macos-arm64"):
                self.assertIn(f"{xp_target}-release", readme)
                self.assertIn(f"cmake/toolchains/{xp_target}.cmake", readme)

    def test_cross_platform_targets_default_subset_and_invalid(self) -> None:
        """Verify default windows-x64 backward compatibility, subset selection, and invalid target rejection."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir, _seed_overrides, _db_path = _create_synthetic_corpus(root)

            # 1. Default (omitted targets) -> windows-x64 only, no cross-platform toolchains or presets
            out_default = root / "out_default"
            m_default = project_exporter.export_project(
                profiles_dir=profiles_dir,
                out_dir=out_default,
                target_name="win2win_default",
            )
            self.assertEqual(m_default["target_platforms"], ["windows-x64"])
            self.assertFalse(m_default["cross_platform"]["enabled"])
            self.assertFalse((out_default / "cmake" / "toolchains").exists())
            default_presets = json.loads((out_default / "CMakePresets.json").read_text(encoding="utf-8"))
            self.assertEqual(
                [p["name"] for p in default_presets["configurePresets"]],
                ["x86-release", "x64-release", "x64-hybrid", "x64-native64"],
            )

            # 2. Subset: windows-x64,linux-x64
            out_subset = root / "out_subset"
            m_subset = project_exporter.export_project(
                profiles_dir=profiles_dir,
                out_dir=out_subset,
                target_name="win2win_linux",
                targets="windows-x64,linux-x64",
            )
            self.assertEqual(m_subset["target_platforms"], ["windows-x64", "linux-x64"])
            self.assertTrue((out_subset / "cmake/toolchains/linux-x64.cmake").is_file())
            self.assertFalse((out_subset / "cmake/toolchains/windows-arm64.cmake").exists())
            self.assertFalse((out_subset / "cmake/toolchains/macos-arm64.cmake").exists())
            subset_presets = json.loads((out_subset / "CMakePresets.json").read_text(encoding="utf-8"))
            subset_names = {p["name"] for p in subset_presets["configurePresets"]}
            self.assertIn("linux-x64-release", subset_names)
            self.assertNotIn("windows-arm64-release", subset_names)
            self.assertNotIn("macos-arm64-release", subset_names)

            # 3. Invalid target raises ValueError via API and exits 2 via CLI
            with self.assertRaises(ValueError):
                project_exporter.parse_target_platforms("invalid-os")
            bad = _run_cli(
                "export-project",
                "--profiles-dir",
                str(profiles_dir),
                "--out-dir",
                str(root / "out_bad"),
                "--targets",
                "invalid-os",
            )
            self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
