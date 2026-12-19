#!/usr/bin/env python3
"""Clean-room unit & MSVC x64 compile/execute tests for `sdk_exporter.py`.

Covers:
  1. Synthetic SDK export from test reconstruction profiles + RTTI/vtable/struct
     metadata (`win2win.sdk-export.v1`).
  2. SHA-256 provenance verification of `sdk_manifest.json` against every emitted
     file (`w2w_sdk.hpp`, `rtti_vtables.hpp`, `structs.hpp`, `hook_registry.json`,
     `sample_extension.cpp`, `CMakeLists.txt`).
  3. Canonical `hook_registry.json` mapping (VA -> symbol, subsystem, calling
     convention, signature, safety tier), `rtti_vtables.hpp` constexpr metadata,
     and `structs.hpp` dual-arch `static_assert` layout guards.
  4. Fail-closed fixed-wire pointer rejection, empty-metadata edge case, and CLI
     (`--help`, `--project-name`, `--profiles-dir`, `--metadata-json`,
     `--out-dir`, `--report-out`).
  5. Real MSVC x64 (`/W4 /WX /O2 /std:c++20`) compile & execute of
     `examples/sample_extension.cpp` against the generated SDK headers, proving:
       - Pre-hook & post-hook fire cleanly in order around the original function,
       - Replace/override hook cleanly overrides return value without hex-patching,
       - Unregister restores original behavior 100%,
       - Plus a secondary MSVC x64 harness testing void-returning `dispatch`,
         pre-hook `OverrideReturn` short-circuiting, and struct layout invariants.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
EXPORTER_SCRIPT = SRC_RECON_DIR / "sdk_exporter.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import sdk_exporter as se  # noqa: E402


def _find_vcvars64() -> Path | None:
    """Locate MSVC `vcvars64.bat` via `vswhere.exe` or standard Visual Studio paths."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.is_file():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        inst = proc.stdout.strip()
        if inst:
            cand = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if cand.is_file():
                return cand

    for root in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio",
    ):
        if root.is_dir():
            for cand in root.rglob("vcvars64.bat"):
                return cand
    return None


def _create_synthetic_inputs(root: Path) -> tuple[Path, Path]:
    """Create clean-room synthetic profiles/ and metadata.json under `root`."""
    profiles_dir = root / "profiles"

    # Profile 1: Frostbite math/combat subsystem
    p1 = profiles_dir / "frostbite_combat"
    p1.mkdir(parents=True, exist_ok=True)
    (p1 / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "frostbite_combat",
                "image_sha256": "a" * 64,
                "regions": {
                    "fb_compute_damage": {
                        "start": "0x00401000",
                        "end": "0x00401060",
                        "sha256": "1" * 64,
                        "calling_convention": "cdecl",
                        "safety_tier": "verified",
                    },
                    "fb_apply_knockback": {
                        "start": "0x00401100",
                        "end": "0x00401148",
                        "sha256": "2" * 64,
                        "calling_convention": "thiscall",
                        "safety_tier": "safe",
                    },
                },
                "stubs": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (p1 / "frostbite_combat.hpp").write_text(
        "#pragma once\n"
        "#include <cstdint>\n"
        "std::int64_t fb_compute_damage(std::int64_t base_dmg, std::int64_t bonus) noexcept;\n"
        "void fb_apply_knockback(void* entity, float impulse) noexcept;\n",
        encoding="utf-8",
    )

    # Profile 2: Havok physics subsystem
    p2 = profiles_dir / "havok_step"
    p2.mkdir(parents=True, exist_ok=True)
    (p2 / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "havok_step",
                "image_sha256": "b" * 64,
                "regions": {
                    "hk_step_world": {
                        "start": "0x00502000",
                        "end": "0x00502100",
                        "sha256": "3" * 64,
                        "calling_convention": "thiscall",
                    }
                },
                "stubs": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Metadata JSON: RTTI classes/vtables + dual-arch structs + extra hook
    metadata_path = root / "sdk_metadata.json"
    metadata_path.write_text(
        json.dumps(
            {
                "hooks": [
                    {
                        "va": "0x00603000",
                        "symbol": "render_submit_frame",
                        "subsystem": "render",
                        "calling_convention": "stdcall",
                        "signature": "std::int32_t render_submit_frame(void* device, std::uint32_t flags)",
                        "safety_tier": "guarded",
                    }
                ],
                "rtti_classes": [
                    {
                        "name": "EntityBase",
                        "base_name": "",
                        "vtable_va": "0x01004000",
                        "instance_size_x86": 16,
                        "instance_size_x64": 24,
                        "slots": [
                            {
                                "index": 0,
                                "name": "dtor",
                                "va": "0x00410000",
                                "signature": "void dtor(EntityBase*)",
                            },
                            {
                                "index": 1,
                                "name": "tick",
                                "va": "0x00410040",
                                "signature": "void tick(EntityBase*, float dt)",
                            },
                        ],
                    },
                    {
                        "name": "SoldierEntity",
                        "base_name": "EntityBase",
                        "vtable_va": "0x01004100",
                        "instance_size_x86": 32,
                        "instance_size_x64": 48,
                        "slots": [
                            {
                                "index": 0,
                                "name": "dtor",
                                "va": "0x00420000",
                                "signature": "void dtor(SoldierEntity*)",
                            },
                            {
                                "index": 1,
                                "name": "tick",
                                "va": "0x00420040",
                                "signature": "void tick(SoldierEntity*, float dt)",
                            },
                            {
                                "index": 2,
                                "name": "take_damage",
                                "va": "0x00420080",
                                "signature": "std::int32_t take_damage(SoldierEntity*, std::int32_t amount)",
                            },
                        ],
                    },
                ],
                "structs": [
                    {
                        "name": "PlayerEntity",
                        "fixed_wire": False,
                        "fields": [
                            {"name": "vtable", "kind": "vtable_ptr"},
                            {"name": "entity_id", "kind": "u32"},
                            {"name": "health", "kind": "f32"},
                            {"name": "next", "kind": "ptr"},
                        ],
                    },
                    {
                        "name": "GpuConstantHeader",
                        "fixed_wire": True,
                        "fields": [
                            {"name": "magic", "kind": "u32"},
                            {"name": "frame_index", "kind": "u32"},
                            {"name": "mvp_row0", "kind": "f32", "count": 4},
                        ],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return profiles_dir, metadata_path


EXTRA_HARNESS_CPP = r"""
#include <cstdint>
#include <cstdio>
#include "sdk/rtti_vtables.hpp"
#include "sdk/structs.hpp"
#include "sdk/w2w_sdk.hpp"

int main() {
    // 1. Verify constexpr RTTI metadata
    static_assert(w2w::sdk::rtti::SoldierEntity::kVtableVa == 0x01004100ull);
    static_assert(w2w::sdk::rtti::SoldierEntity::kSlot_take_damage == 2u);
    static_assert(w2w::sdk::rtti::SoldierEntity::kSlotCount == 3u);
    static_assert(w2w::sdk::rtti::find_class("SoldierEntity") != nullptr);
    static_assert(w2w::sdk::rtti::find_class("MissingClass") == nullptr);

    // 2. Verify struct instantiation & fields
    w2w::sdk::structs::PlayerEntity player{};
    player.entity_id = 42u;
    player.health = 100.0f;
    w2w::sdk::structs::GpuConstantHeader gpu{};
    gpu.magic = 0x57325731u;
    gpu.frame_index = 7u;
    if (player.entity_id != 42u || gpu.frame_index != 7u) {
        return 1;
    }

    // 3. Verify void-returning dispatch & pre-hook OverrideReturn short-circuit
    w2w::sdk::HookRegistry reg;
    int orig_calls = 0;
    int post_calls = 0;
    constexpr w2w::sdk::GuestVa kVoidVa = 0x00401100ull;

    const auto pre_id = reg.register_pre_hook(
        kVoidVa,
        [](w2w::sdk::HookContext& ctx) -> w2w::sdk::HookDecision {
            if (ctx.args[0] == 1u) {
                return w2w::sdk::HookDecision::OverrideReturn;
            }
            return w2w::sdk::HookDecision::Continue;
        }
    );
    const auto post_id = reg.register_post_hook(
        kVoidVa,
        [&post_calls](w2w::sdk::HookContext&) { ++post_calls; }
    );

    w2w::sdk::HookContext ctx{};
    ctx.args[0] = 1u;
    reg.dispatch(kVoidVa, ctx, [&orig_calls](w2w::sdk::HookContext&) { ++orig_calls; });
    if (orig_calls != 0 || post_calls != 1 || !ctx.return_overridden) {
        return 2;
    }

    ctx.args[0] = 0u;
    reg.dispatch(kVoidVa, ctx, [&orig_calls](w2w::sdk::HookContext&) { ++orig_calls; });
    if (orig_calls != 1 || post_calls != 2 || ctx.return_overridden) {
        return 3;
    }

    if (!reg.unregister_hook(pre_id) || !reg.unregister_hook(post_id)) {
        return 4;
    }
    if (reg.hook_count() != 0u) {
        return 5;
    }
    std::printf("EXTRA_HARNESS_OK\n");
    return 0;
}
"""


class SdkExporterTests(unittest.TestCase):
    def test_export_sdk_layout_manifest_and_sha256_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir, metadata_path = _create_synthetic_inputs(root)
            out_dir = root / "sdk_out"

            manifest = se.export_sdk(
                out_dir=out_dir,
                project_name="bfbc2_demo",
                profiles_dir=profiles_dir,
                metadata_json=metadata_path,
            )

            self.assertEqual(manifest["schema_version"], "win2win.sdk-export.v1")
            self.assertEqual(manifest["project_name"], "bfbc2_demo")
            self.assertEqual(manifest["counts"]["rtti_classes"], 2)
            self.assertEqual(manifest["counts"]["vtable_slots"], 5)
            self.assertEqual(manifest["counts"]["structs"], 2)
            # 3 profile regions + 1 explicit hook + 5 RTTI slot VAs = 9 hookable VAs
            self.assertEqual(manifest["counts"]["hookable_functions"], 9)
            self.assertEqual(manifest["counts"]["emitted_files"], 6)

            expected_files = {
                "CMakeLists.txt",
                "examples/sample_extension.cpp",
                "include/sdk/rtti_vtables.hpp",
                "include/sdk/structs.hpp",
                "include/sdk/w2w_sdk.hpp",
                "registry/hook_registry.json",
            }
            emitted_paths = {f["path"] for f in manifest["files"]}
            self.assertEqual(emitted_paths, expected_files)

            # Verify every SHA-256 and byte size matches disk
            for rec in manifest["files"]:
                fpath = out_dir / rec["path"]
                self.assertTrue(fpath.is_file(), f"Missing emitted file: {rec['path']}")
                raw = fpath.read_bytes()
                self.assertEqual(len(raw), rec["size_bytes"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), rec["sha256"])

            # Verify sdk_manifest.json on disk matches returned dict
            manifest_disk = json.loads((out_dir / "sdk_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest_disk, manifest)

    def test_hook_registry_json_and_headers_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir, metadata_path = _create_synthetic_inputs(root)
            out_dir = root / "sdk_out"

            se.export_sdk(
                out_dir=out_dir,
                project_name="bfbc2_demo",
                profiles_dir=profiles_dir,
                metadata_json=metadata_path,
            )

            reg = json.loads(
                (out_dir / "registry" / "hook_registry.json").read_text(encoding="utf-8")
            )
            self.assertEqual(reg["schema_version"], "win2win.sdk-hook-registry.v1")
            self.assertEqual(reg["sdk_schema_version"], "win2win.sdk-export.v1")
            self.assertEqual(reg["entry_count"], 9)

            dmg = reg["by_va"]["0x00401000"]
            self.assertEqual(dmg["symbol"], "fb_compute_damage")
            self.assertEqual(dmg["subsystem"], "frostbite")
            self.assertEqual(dmg["calling_convention"], "cdecl")
            self.assertEqual(dmg["safety_tier"], "verified")
            self.assertIn("fb_compute_damage", dmg["signature"])

            submit = reg["by_va"]["0x00603000"]
            self.assertEqual(submit["symbol"], "render_submit_frame")
            self.assertEqual(submit["subsystem"], "render")
            self.assertEqual(submit["calling_convention"], "stdcall")
            self.assertEqual(submit["safety_tier"], "guarded")

            w2w_hpp = (out_dir / "include" / "sdk" / "w2w_sdk.hpp").read_text(encoding="utf-8")
            for token in (
                "W2W_SDK_API_VERSION",
                "struct PluginInfo",
                "enum class HookDecision",
                "OverrideReturn",
                "class HookRegistry",
                "register_pre_hook",
                "register_post_hook",
                "register_replace_hook",
                "unregister_hook",
                "dispatch(",
            ):
                self.assertIn(token, w2w_hpp)

            rtti_hpp = (out_dir / "include" / "sdk" / "rtti_vtables.hpp").read_text(encoding="utf-8")
            self.assertIn("namespace SoldierEntity", rtti_hpp)
            self.assertIn("kSlot_take_damage = 2u;", rtti_hpp)
            self.assertIn("kVtableVa = 0x01004100ull;", rtti_hpp)

            structs_hpp = (out_dir / "include" / "sdk" / "structs.hpp").read_text(encoding="utf-8")
            self.assertIn("struct PlayerEntity", structs_hpp)
            self.assertIn("sizeof(PlayerEntity) == 24u", structs_hpp)
            self.assertIn("sizeof(PlayerEntity) == 16u", structs_hpp)
            self.assertIn("struct GpuConstantHeader", structs_hpp)
            self.assertIn("sizeof(GpuConstantHeader) == 24u", structs_hpp)

    def test_fixed_wire_pointer_rejected_and_empty_metadata_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                se.export_sdk(
                    out_dir=root / "bad_sdk",
                    metadata={
                        "structs": [
                            {
                                "name": "BadGpuStruct",
                                "fixed_wire": True,
                                "fields": [{"name": "bad_ptr", "kind": "ptr"}],
                            }
                        ]
                    },
                )

            # Empty metadata should still export cleanly
            empty_manifest = se.export_sdk(out_dir=root / "empty_sdk", project_name="empty_proj")
            self.assertEqual(empty_manifest["counts"]["hookable_functions"], 0)
            self.assertEqual(empty_manifest["counts"]["rtti_classes"], 0)
            self.assertEqual(empty_manifest["counts"]["structs"], 0)
            self.assertTrue((root / "empty_sdk" / "sdk_manifest.json").is_file())

    def test_cli_help_and_end_to_end_export(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, "-B", str(EXPORTER_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        for flag in (
            "--project-name",
            "--profiles-dir",
            "--metadata-json",
            "--out-dir",
            "--report-out",
        ):
            self.assertIn(flag, help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir, metadata_path = _create_synthetic_inputs(root)
            out_dir = root / "cli_sdk"
            report_out = root / "reports" / "sdk_report.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(EXPORTER_SCRIPT),
                    "--project-name",
                    "cli_demo",
                    "--profiles-dir",
                    str(profiles_dir),
                    "--metadata-json",
                    str(metadata_path),
                    "--out-dir",
                    str(out_dir),
                    "--report-out",
                    str(report_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertTrue(report_out.is_file())
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema_version"], "win2win.sdk-export.v1")
            self.assertEqual(report["project_name"], "cli_demo")
            self.assertEqual(report["counts"]["hookable_functions"], 9)

    def test_msvc_x64_sample_extension_compile_and_execute(self) -> None:
        vcvars64 = _find_vcvars64()
        if vcvars64 is None:
            self.skipTest("MSVC vcvars64.bat not found on this host")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir, metadata_path = _create_synthetic_inputs(root)
            out_dir = root / "sdk_bundle"
            se.export_sdk(
                out_dir=out_dir,
                project_name="msvc_x64_demo",
                profiles_dir=profiles_dir,
                metadata_json=metadata_path,
            )

            inc_dir = out_dir / "include"
            sample_cpp = out_dir / "examples" / "sample_extension.cpp"
            sample_exe = root / "sample_extension.exe"
            build_cmd = root / "build_sample.cmd"
            build_cmd.write_text(
                "@echo off\r\n"
                f'call "{vcvars64}" >nul\r\n'
                "if errorlevel 1 exit /b %errorlevel%\r\n"
                f'cl /nologo /W4 /WX /O2 /std:c++20 /EHsc /I"{inc_dir}" '
                f'"{sample_cpp}" /Fe:"{sample_exe}"\r\n',
                encoding="utf-8",
            )
            build = subprocess.run(
                ["cmd", "/d", "/c", str(build_cmd)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build.returncode,
                0,
                f"MSVC x64 build failed:\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
            )

            run = subprocess.run(
                [str(sample_exe)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run.returncode,
                0,
                f"sample_extension.exe failed:\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}",
            )
            self.assertIn("PHASE_A_OK ret=35 order=pre->orig->post", run.stdout)
            self.assertIn("PHASE_B_OK ret=999 order=pre->replace->post", run.stdout)
            self.assertIn("PHASE_C_OK ret=35 order=orig", run.stdout)
            self.assertIn("ALL_SDK_CHECKS_PASSED", run.stdout)

            # Secondary MSVC x64 harness: void dispatch, pre-hook OverrideReturn, constexpr RTTI
            extra_cpp = root / "extra_harness.cpp"
            extra_cpp.write_text(EXTRA_HARNESS_CPP, encoding="utf-8")
            extra_exe = root / "extra_harness.exe"
            extra_cmd = root / "build_extra.cmd"
            extra_cmd.write_text(
                "@echo off\r\n"
                f'call "{vcvars64}" >nul\r\n'
                "if errorlevel 1 exit /b %errorlevel%\r\n"
                f'cl /nologo /W4 /WX /O2 /std:c++20 /EHsc /I"{inc_dir}" '
                f'"{extra_cpp}" /Fe:"{extra_exe}"\r\n',
                encoding="utf-8",
            )
            build2 = subprocess.run(
                ["cmd", "/d", "/c", str(extra_cmd)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build2.returncode,
                0,
                f"MSVC x64 extra harness build failed:\nSTDOUT:\n{build2.stdout}\nSTDERR:\n{build2.stderr}",
            )
            run2 = subprocess.run(
                [str(extra_exe)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run2.returncode,
                0,
                f"extra_harness.exe failed:\nSTDOUT:\n{run2.stdout}\nSTDERR:\n{run2.stderr}",
            )
            self.assertIn("EXTRA_HARNESS_OK", run2.stdout)


if __name__ == "__main__":
    unittest.main()
