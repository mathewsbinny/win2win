#!/usr/bin/env python3
"""Clean-room unit tests for `--widen-mode {guest32,hybrid,native64}` across
widen_x64.py, build_standalone_x64.py, and project_exporter.py.

Does NOT require BFBC2Game.exe or any proprietary game binaries.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"

for _p in (REPO_ROOT, SRC_RECON_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import build_standalone_x64 as bs64  # noqa: E402
import project_exporter  # noqa: E402
import widen_x64  # noqa: E402


CLEAN_NATIVE64_HPP = """#pragma once
#include <cstdint>

namespace win2win::recovered {

struct Vec2 {
    float x;
    float y;
};

inline float dot2(const Vec2* a, const Vec2* b) noexcept {
    return (a && b) ? (a->x * b->x + a->y * b->y) : 0.0f;
}

inline std::uint32_t add_u32(std::uint32_t a, std::uint32_t b) noexcept {
    return a + b;
}

}  // namespace win2win::recovered
"""

BIT_TAGGED_GUEST32_HPP = """#pragma once
#include <cstdint>

namespace win2win::recovered {

// Bit-tagged 32-bit guest VA (low 2 bits carry tag flags; cannot be blindly promoted)
inline std::uint32_t untag_guest_va(std::uint32_t node_va) noexcept {
    const std::uint32_t tag = node_va & 0x3u;
    const std::uint32_t aligned = node_va & ~0x3u;
    return aligned ^ tag;
}

}  // namespace win2win::recovered
"""

ANNOTATED_GUEST32_HPP = """#pragma once
#include <cstdint>

namespace win2win::recovered {

[[clang::annotate("w2w.guest32-required")]]
inline std::uint32_t legacy_guest_dispatch(std::uint32_t raw_addr) noexcept {
    return raw_addr + 4u;
}

}  // namespace win2win::recovered
"""


def _write_manifest(directory: Path, payload: dict) -> Path:
    manifest_path = directory / "manifest.json"
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def _write_synthetic_profile(
    profiles_dir: Path,
    name: str,
    *,
    va_start: str,
    va_end: str,
    hpp_text: str,
    cpp_text: str,
) -> Path:
    pdir = profiles_dir / name
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": name,
                "image_sha256": "0" * 64,
                "regions": {
                    f"{name}_fn": {
                        "start": va_start,
                        "end": va_end,
                        "sha256": "1" * 64,
                    }
                },
                "stubs": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (pdir / f"{name}.hpp").write_text(hpp_text, encoding="utf-8", newline="\n")
    (pdir / f"{name}.cpp").write_text(cpp_text, encoding="utf-8", newline="\n")
    return pdir


class TestWidenModesWidenX64(unittest.TestCase):
    """Tests for `--widen-mode {guest32,hybrid,native64}` in widen_x64.py."""

    def test_guest32_mode_allows_bit_tagged_guest_va(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tagged.hpp").write_text(BIT_TAGGED_GUEST32_HPP, encoding="utf-8")
            manifest = _write_manifest(
                root,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "tagged_mod",
                    "sources": ["tagged.hpp"],
                },
            )
            out_dir = root / "out_guest32"
            rc = widen_x64.main(
                ["--manifest", str(manifest), "--out", str(out_dir), "--widen-mode", "guest32"]
            )
            self.assertEqual(rc, 0)
            report = json.loads((out_dir / "widening-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["widen_mode"], "guest32")
            self.assertEqual(report["widen_mode_summary"]["compile_definition"], "WIN2WIN_WIDEN_MODE_GUEST32")
            self.assertEqual(report["widen_mode_summary"]["guest32_files"], 1)
            self.assertEqual(report["widen_mode_summary"]["native64_files"], 0)
            self.assertIsNone(report["widen_mode_summary"]["hybrid_bridge_header"])
            self.assertTrue((out_dir / "x64" / "tagged.hpp").is_file())

    def test_native64_fails_closed_on_bit_tagged_guest32_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tagged.hpp").write_text(BIT_TAGGED_GUEST32_HPP, encoding="utf-8")
            manifest = _write_manifest(
                root,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "tagged_mod",
                    "sources": ["tagged.hpp"],
                },
            )
            out_dir = root / "out_native64"
            rc = widen_x64.main(
                ["--manifest", str(manifest), "--out", str(out_dir), "--widen-mode", "native64"]
            )
            self.assertEqual(rc, 1)
            report = json.loads((out_dir / "widening-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "rejected")
            self.assertEqual(report["widen_mode"], "native64")
            rules = {v["rule"] for v in report["rejected_violations"]}
            self.assertIn("native64_guest32_required", rules)
            # Fail-closed: no x64/ directory emitted
            self.assertFalse((out_dir / "x64").exists())

    def test_native64_fails_closed_on_annotated_guest32_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "annotated.hpp").write_text(ANNOTATED_GUEST32_HPP, encoding="utf-8")
            manifest = _write_manifest(
                root,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "annotated_mod",
                    "sources": ["annotated.hpp"],
                },
            )
            out_dir = root / "out_native64_ann"
            report = widen_x64.run_widening(manifest, out_dir, widen_mode="native64")
            self.assertEqual(report["status"], "rejected")
            rules = {v["rule"] for v in report["rejected_violations"]}
            self.assertIn("native64_guest32_required", rules)
            self.assertFalse((out_dir / "x64").exists())

    def test_native64_passes_on_clean_promotable_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.hpp").write_text(CLEAN_NATIVE64_HPP, encoding="utf-8")
            manifest = _write_manifest(
                root,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "clean_mod",
                    "sources": ["clean.hpp"],
                },
            )
            out_dir = root / "out_native64_clean"
            rc = widen_x64.main(
                ["--manifest", str(manifest), "--out", str(out_dir), "--widen-mode", "native64"]
            )
            self.assertEqual(rc, 0)
            report = json.loads((out_dir / "widening-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["widen_mode"], "native64")
            summary = report["widen_mode_summary"]
            self.assertEqual(summary["native64_files"], 1)
            self.assertEqual(summary["guest32_files"], 0)
            self.assertEqual(summary["native64_modules"], 1)
            self.assertEqual(summary["guest32_modules"], 0)
            self.assertTrue((out_dir / "x64" / "clean.hpp").is_file())

    def test_hybrid_mode_auto_partitions_and_emits_hybrid_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.hpp").write_text(CLEAN_NATIVE64_HPP, encoding="utf-8")
            (root / "tagged.hpp").write_text(BIT_TAGGED_GUEST32_HPP, encoding="utf-8")
            manifest = _write_manifest(
                root,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "mixed_mod",
                    "sources": ["clean.hpp", "tagged.hpp"],
                },
            )
            out_dir = root / "out_hybrid"
            rc = widen_x64.main(
                ["--manifest", str(manifest), "--out", str(out_dir), "--widen-mode", "hybrid"]
            )
            self.assertEqual(rc, 0)
            report = json.loads((out_dir / "widening-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["widen_mode"], "hybrid")

            summary = report["widen_mode_summary"]
            self.assertEqual(summary["compile_definition"], "WIN2WIN_WIDEN_MODE_HYBRID")
            self.assertEqual(summary["total_files"], 2)
            self.assertEqual(summary["native64_files"], 1)
            self.assertEqual(summary["guest32_files"], 1)
            self.assertEqual(summary["native64_file_names"], ["clean.hpp"])
            self.assertEqual(summary["guest32_file_names"], ["tagged.hpp"])
            self.assertIsNotNone(summary["hybrid_bridge_header"])

            hb_path = Path(summary["hybrid_bridge_header"])
            self.assertTrue(hb_path.is_file())
            hb_text = hb_path.read_text(encoding="utf-8")
            self.assertIn("namespace win2win::hybrid_bridge", hb_text)
            self.assertIn("kNative64UnitCount = 1u;", hb_text)
            self.assertIn("kGuest32UnitCount = 1u;", hb_text)

            by_name = {Path(fr["source"]).name: fr for fr in report["files"]}
            self.assertEqual(by_name["clean.hpp"]["widen_classification"], "native64")
            self.assertFalse(by_name["clean.hpp"]["isolated_via_hybrid_bridge"])
            self.assertEqual(by_name["tagged.hpp"]["widen_classification"], "guest32")
            self.assertTrue(by_name["tagged.hpp"]["isolated_via_hybrid_bridge"])

    def test_comments_and_strings_do_not_trigger_guest32_required(self) -> None:
        src = (
            "#pragma once\n"
            "#include <cstdint>\n"
            "// Comment mentioning node_va & 0x3u and ops->read_u32(ctx, va)\n"
            'inline const char* kDoc = "node_va & 0x3u safe_ptr_cast<int>(va)";\n'
            "inline std::uint32_t clean_add(std::uint32_t a, std::uint32_t b) noexcept { return a + b; }\n"
        )
        elig = widen_x64.classify_widen_eligibility(src, file_name="doc_only.hpp")
        self.assertFalse(elig["guest32_required"])
        self.assertEqual(elig["classification"], "native64")


class TestWidenModesBuildStandaloneX64(unittest.TestCase):
    """Tests for `--widen-mode {guest32,hybrid,native64}` in build_standalone_x64.py."""

    def test_cli_parser_and_cmake_compile_definitions(self) -> None:
        parser = bs64._build_arg_parser()
        default_args = parser.parse_args(["--out-dir", "out"])
        self.assertEqual(default_args.widen_mode, "guest32")

        for mode, expected_def in (
            ("guest32", "WIN2WIN_WIDEN_MODE_GUEST32=1"),
            ("hybrid", "WIN2WIN_WIDEN_MODE_HYBRID=1"),
            ("native64", "WIN2WIN_WIDEN_MODE_NATIVE64=1"),
        ):
            parsed = parser.parse_args(["--out-dir", "out", "--widen-mode", mode])
            self.assertEqual(parsed.widen_mode, mode)
            cmake_text = bs64._emit_widened_cmake(
                "demo_x64",
                ["standalone_x64_main.cpp"],
                widen_mode=mode,
            )
            self.assertIn(expected_def, cmake_text)

    def test_module_classification_native64_fail_closed_and_hybrid_partition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            clean_dir = _write_synthetic_profile(
                profiles,
                "clean_math",
                va_start="0x00401000",
                va_end="0x00401040",
                hpp_text=CLEAN_NATIVE64_HPP,
                cpp_text='#include "clean_math.hpp"\n',
            )
            tagged_dir = _write_synthetic_profile(
                profiles,
                "tagged_legacy",
                va_start="0x00402000",
                va_end="0x00402040",
                hpp_text=BIT_TAGGED_GUEST32_HPP,
                cpp_text='#include "tagged_legacy.hpp"\n',
            )

            # guest32 allows both
            g32 = bs64._classify_modules_for_widen_mode([clean_dir, tagged_dir], "guest32")
            self.assertEqual(g32["mode"], "guest32")
            self.assertEqual(g32["guest32_modules"], 2)
            self.assertEqual(g32["native64_modules"], 0)

            # native64 fails closed on mixed corpus
            with self.assertRaises(RuntimeError) as ctx:
                bs64._classify_modules_for_widen_mode([clean_dir, tagged_dir], "native64")
            self.assertIn("tagged_legacy", str(ctx.exception))

            # native64 succeeds on clean-only corpus
            n64 = bs64._classify_modules_for_widen_mode([clean_dir], "native64")
            self.assertEqual(n64["native64_modules"], 1)
            self.assertEqual(n64["guest32_modules"], 0)

            # hybrid auto-partitions clean_math -> native64, tagged_legacy -> guest32
            hyb = bs64._classify_modules_for_widen_mode([clean_dir, tagged_dir], "hybrid")
            self.assertEqual(hyb["mode"], "hybrid")
            self.assertEqual(hyb["native64_modules"], 1)
            self.assertEqual(hyb["guest32_modules"], 1)
            self.assertEqual(hyb["native64_module_names"], ["clean_math"])
            self.assertEqual(hyb["guest32_module_names"], ["tagged_legacy"])
            self.assertEqual(hyb["hybrid_bridge_header"], "win2win_hybrid_bridge.hpp")

    @unittest.skipUnless(
        bs64.find_vcvars64() is not None,
        "MSVC x64 toolchain (vcvars64.bat) not installed",
    )
    def test_end_to_end_standalone_x64_hybrid_and_native64_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            clean_dir = _write_synthetic_profile(
                profiles,
                "clean_math",
                va_start="0x00401000",
                va_end="0x00401040",
                hpp_text=CLEAN_NATIVE64_HPP,
                cpp_text='#include "clean_math.hpp"\n',
            )
            tagged_dir = _write_synthetic_profile(
                profiles,
                "tagged_legacy",
                va_start="0x00402000",
                va_end="0x00402040",
                hpp_text=BIT_TAGGED_GUEST32_HPP,
                cpp_text='#include "tagged_legacy.hpp"\n',
            )

            # 1. native64 must fail closed before compile when tagged_legacy is included
            with self.assertRaises(RuntimeError):
                bs64.build_standalone_x64(
                    module_dirs=[clean_dir, tagged_dir],
                    out_dir=root / "build_n64_fail",
                    launches=1,
                    widen_mode="native64",
                )

            # 2. hybrid must compile cleanly with /W4 /WX, emit win2win_hybrid_bridge.hpp,
            #    and record exact widen_mode_summary in win2win.standalone-x64-build.v1
            hyb_out = root / "build_hybrid"
            report = bs64.build_standalone_x64(
                module_dirs=[clean_dir, tagged_dir],
                out_dir=hyb_out,
                exe_name="hybrid_smoke_x64.exe",
                launches=2,
                widen_mode="hybrid",
            )
            self.assertEqual(report["schema"], bs64.SCHEMA_VERSION)
            self.assertEqual(report["widen_mode"], "hybrid")
            summary = report["widen_mode_summary"]
            self.assertIsInstance(summary, dict)
            self.assertEqual(summary["native64_modules"], 1)  # type: ignore[index]
            self.assertEqual(summary["guest32_modules"], 1)  # type: ignore[index]
            self.assertEqual(summary["hybrid_bridge_header"], "win2win_hybrid_bridge.hpp")  # type: ignore[index]

            hb_file = hyb_out / "widened_src" / "win2win_hybrid_bridge.hpp"
            self.assertTrue(hb_file.is_file())
            self.assertIn("namespace win2win::hybrid_bridge", hb_file.read_text(encoding="utf-8"))

            cmake_text = (hyb_out / "widened_src" / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn("WIN2WIN_WIDEN_MODE_HYBRID=1", cmake_text)


class TestWidenModesProjectExporter(unittest.TestCase):
    """Tests for `--widen-mode {guest32,hybrid,native64}` in project_exporter.py."""

    def test_project_exporter_emits_widen_mode_into_cmake_presets_and_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            _write_synthetic_profile(
                profiles,
                "frostbite_clean",
                va_start="0x00401000",
                va_end="0x00401040",
                hpp_text=CLEAN_NATIVE64_HPP,
                cpp_text='#include "frostbite_clean.hpp"\n',
            )
            _write_synthetic_profile(
                profiles,
                "engine_tagged",
                va_start="0x00402000",
                va_end="0x00402040",
                hpp_text=BIT_TAGGED_GUEST32_HPP,
                cpp_text='#include "engine_tagged.hpp"\n',
            )

            # 1. Default guest32 mode
            out_g32 = root / "export_guest32"
            m_g32 = project_exporter.export_project(
                profiles_dir=profiles,
                out_dir=out_g32,
                target_name="demo_proj",
            )
            self.assertEqual(m_g32["widen_mode"], "guest32")
            cmake_g32 = (out_g32 / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn('set(WIN2WIN_WIDEN_MODE "guest32"', cmake_g32)
            self.assertIn("WIN2WIN_WIDEN_MODE_GUEST32=1", cmake_g32)
            self.assertIn("WIN2WIN_WIDEN_MODE_HYBRID=1", cmake_g32)
            self.assertIn("WIN2WIN_WIDEN_MODE_NATIVE64=1", cmake_g32)

            presets_g32 = json.loads((out_g32 / "CMakePresets.json").read_text(encoding="utf-8"))
            cfg_by_name = {p["name"]: p for p in presets_g32["configurePresets"]}
            self.assertIn("x86-release", cfg_by_name)
            self.assertIn("x64-release", cfg_by_name)
            self.assertIn("x64-hybrid", cfg_by_name)
            self.assertIn("x64-native64", cfg_by_name)
            self.assertEqual(cfg_by_name["x64-release"]["cacheVariables"]["WIN2WIN_WIDEN_MODE"], "guest32")
            self.assertEqual(cfg_by_name["x64-hybrid"]["cacheVariables"]["WIN2WIN_WIDEN_MODE"], "hybrid")
            self.assertEqual(cfg_by_name["x64-native64"]["cacheVariables"]["WIN2WIN_WIDEN_MODE"], "native64")

            readme_g32 = (out_g32 / "README.md").read_text(encoding="utf-8")
            self.assertIn("`guest32`", readme_g32)
            self.assertIn("x64-hybrid", readme_g32)
            self.assertIn("x64-native64", readme_g32)

            # 2. Hybrid mode partitions mixed corpus & emits win2win_hybrid_bridge.hpp
            out_hyb = root / "export_hybrid"
            rc_hyb = project_exporter.main(
                [
                    "--profiles-dir",
                    str(profiles),
                    "--out-dir",
                    str(out_hyb),
                    "--target-name",
                    "demo_proj",
                    "--widen-mode",
                    "hybrid",
                ]
            )
            self.assertEqual(rc_hyb, 0)
            m_hyb = json.loads((out_hyb / "export_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m_hyb["widen_mode"], "hybrid")
            self.assertEqual(m_hyb["widen_mode_summary"]["native64_modules"], 1)
            self.assertEqual(m_hyb["widen_mode_summary"]["guest32_modules"], 1)
            self.assertEqual(
                m_hyb["widen_mode_summary"]["hybrid_bridge_header"],
                "include/runtime/win2win_hybrid_bridge.hpp",
            )
            self.assertTrue((out_hyb / "include" / "runtime" / "win2win_hybrid_bridge.hpp").is_file())
            cmake_hyb = (out_hyb / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn('set(WIN2WIN_WIDEN_MODE "hybrid"', cmake_hyb)
            presets_hyb = json.loads((out_hyb / "CMakePresets.json").read_text(encoding="utf-8"))
            cfg_hyb = {p["name"]: p for p in presets_hyb["configurePresets"]}
            self.assertEqual(cfg_hyb["x64-release"]["cacheVariables"]["WIN2WIN_WIDEN_MODE"], "hybrid")

            # 3. native64 fails closed on mixed corpus (containing engine_tagged)
            out_n64_fail = root / "export_n64_fail"
            rc_fail = project_exporter.main(
                [
                    "--profiles-dir",
                    str(profiles),
                    "--out-dir",
                    str(out_n64_fail),
                    "--target-name",
                    "demo_proj",
                    "--widen-mode",
                    "native64",
                ]
            )
            self.assertEqual(rc_fail, 2)

            # 4. native64 succeeds on clean-only subset
            out_n64_ok = root / "export_n64_ok"
            m_n64 = project_exporter.export_project(
                profiles_dir=profiles,
                out_dir=out_n64_ok,
                target_name="demo_proj",
                explicit_profiles=["frostbite_clean"],
                widen_mode="native64",
            )
            self.assertEqual(m_n64["widen_mode"], "native64")
            self.assertEqual(m_n64["widen_mode_summary"]["native64_modules"], 1)
            self.assertEqual(m_n64["widen_mode_summary"]["guest32_modules"], 0)
            cmake_n64 = (out_n64_ok / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn('set(WIN2WIN_WIDEN_MODE "native64"', cmake_n64)
            readme_n64 = (out_n64_ok / "README.md").read_text(encoding="utf-8")
            self.assertIn("`native64`", readme_n64)


if __name__ == "__main__":
    unittest.main()
