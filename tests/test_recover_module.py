"""Unit and end-to-end tests for tools/source-reconstruction/recover_module.py."""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(SOURCE_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_RECON_DIR))

import recover_module  # noqa: E402


SAMPLE_IMAGE_BYTES = b"MZ" + b"\x00" * 126 + b"WIN2WIN_TEST_PE_IMAGE"
SAMPLE_SHA256 = sha256(SAMPLE_IMAGE_BYTES).hexdigest()


def make_sample_plan(image_sha256: str = SAMPLE_SHA256) -> dict:
    return {
        "schema": "win2win.module-recovery-plan.v1",
        "module": "render_core",
        "namespace": "win2win::recovered",
        "image_sha256": image_sha256,
        "structs": [
            {
                "name": "SurfaceBase32",
                "size": 12,
                "align": 4,
                "fields": [
                    {"name": "vtable_address", "offset": 0, "size": 4, "kind": "vtable"},
                    {"name": "width", "offset": 4, "size": 2, "kind": "u16"},
                    {"name": "height", "offset": 6, "size": 2, "kind": "u16"},
                    {"name": "flags", "offset": 8, "size": 4, "kind": "u32"},
                ],
            },
            {
                "name": "RenderSurface32",
                "size": 24,
                "align": 4,
                "fields": [
                    {"name": "base", "offset": 0, "size": 12, "kind": "struct", "type": "SurfaceBase32"},
                    {"name": "format", "offset": 12, "size": 1, "kind": "u8"},
                    {"name": "next", "offset": 16, "size": 4, "kind": "pointer", "type": "RenderSurface32*"},
                    {"name": "opaque_tail", "offset": 20, "size": 4, "kind": "opaque"},
                ],
            },
        ],
        "vtable_symbols": {
            "SurfaceBase32::guest_vtable": {"address": "0x01411330", "class": "SurfaceBase32"},
            "RenderSurface32::guest_vtable": {"address": 0x01412D20, "class": "RenderSurface32"},
            "OrphanHelper32::guest_vtable": {"address": 0x01419000, "class": "OrphanHelper32"},
        },
        "globals": [
            {"name": "g_surface_count", "address": "0x01500100", "type": "uint32_t"},
            {"name": "g_active_surface", "address": 0x01500104, "type": "RenderSurface32*"},
        ],
        "functions": [
            {
                "entry": "0x00401000",
                "bytes": 64,
                "name": "surface_init",
                "calling_convention": "__thiscall",
                "return_type": "RenderSurface32*",
                "params": [
                    {"name": "self", "type": "RenderSurface32*"},
                    {"name": "width", "type": "uint16_t"},
                    {"name": "height", "type": "uint16_t"},
                ],
                "direct_calls": [
                    {"source": "0x00401010", "target": "0x00401100"},
                ],
            },
            {
                "entry": 0x00401100,
                "bytes": 48,
                "name": "surface_dispatch",
                "calling_convention": "__stdcall",
                "return_type": "int32_t",
                "params": [
                    {"name": "surface", "type": "SurfaceBase32*"},
                    {"name": "mode", "type": "uint32_t"},
                ],
            },
            {
                "entry": 0x00401200,
                "bytes": 32,
                "name": "surface_hash_fast",
                "calling_convention": "__fastcall",
                "return_type": "uint32_t",
                "params": [
                    {"name": "seed", "type": "uint32_t"},
                    {"name": "count", "type": "uint32_t"},
                ],
            },
            {
                "entry": 0x00401300,
                "bytes": 24,
                "name": "surface_reset_all",
                "calling_convention": "__cdecl",
                "return_type": "void",
                "params": [],
            },
        ],
    }


MOCK_HEADLESS_RUNNER = r'''
import json
from pathlib import Path
import sys

args = sys.argv[1:]
project_dir = Path(args[0])
project_name = args[1]
mode_flag = args[2]
target_arg = args[3]

post_idx = args.index("-postScript")
script_name = args[post_idx + 1]
plan_path = Path(args[post_idx + 2])
report_path = Path(args[post_idx + 3])

# Record invocation history in the project directory for assertions.
log_path = project_dir / "mock_invocations.jsonl"
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "project_name": project_name,
        "mode_flag": mode_flag,
        "target_arg": target_arg,
        "script_name": script_name,
    }) + "\n")

if mode_flag == "-import":
    (project_dir / f"{project_name}.gpr").write_text("mock gpr\n", encoding="utf-8")

plan = json.loads(plan_path.read_text(encoding="utf-8"))

candidates = []
for idx, fn in enumerate(plan["functions"]):
    entry = int(fn["entry"], 0) if isinstance(fn["entry"], str) else int(fn["entry"])
    name = fn["name"]
    if name == "surface_reset_all":
        candidates.append({
            "entry": entry,
            "name": name,
            "signature": "void __cdecl surface_reset_all(void)",
            "decompiled": False,
            "candidate_c": None,
            "reason": "simulated decompiler timeout",
        })
    elif name == "surface_dispatch":
        body = """int32_t __stdcall surface_dispatch(SurfaceBase32 *surface, uint32_t mode) {
    int32_t acc = 0;
    if (surface == nullptr) {
        return -1;
    }
    switch (mode) {
    case 0:
        for (uint32_t i = 0; i < surface->flags; ++i) {
            acc += (int32_t)(surface->width + i);
        }
        break;
    case 1:
        acc = (int32_t)surface_hash_fast(surface->flags, surface->height);
        break;
    default:
        acc = -2;
        break;
    }
    return acc;
}"""
        candidates.append({
            "entry": entry,
            "name": name,
            "signature": "int32_t __stdcall surface_dispatch(SurfaceBase32 *surface, uint32_t mode)",
            "decompiled": True,
            "candidate_c": body,
            "reason": None,
        })
    else:
        candidates.append({
            "entry": entry,
            "name": name,
            "signature": f"{fn['return_type']} {fn['calling_convention']} {name}(...)",
            "decompiled": True,
            "candidate_c": f"{fn['return_type']} {name}(void) {{\n    return 0;\n}}",
            "reason": None,
        })

report = {
    "tool_version": "11.2.1-mock",
    "image_sha256": plan["image_sha256"].lower(),
    "module": plan["module"],
    "candidates": candidates,
}
report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
'''


def create_mock_headless(directory: Path) -> Path:
    runner_py = directory / "mock_headless_runner.py"
    runner_py.write_text(MOCK_HEADLESS_RUNNER, encoding="utf-8")
    if os.name == "nt":
        wrapper = directory / "analyzeHeadless.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" -B "{runner_py}" %*\r\n',
            encoding="utf-8",
        )
        return wrapper
    wrapper = directory / "analyzeHeadless"
    wrapper.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" -B "{runner_py}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
    return wrapper


class TestRecoverModule(unittest.TestCase):
    def test_validate_plan_accepts_valid_multi_struct_plan(self) -> None:
        plan = make_sample_plan()
        recover_module.validate_plan(plan)

        # Also accept list-style vtable_symbols and dict-style globals.
        plan["vtable_symbols"] = [{"class": "SurfaceBase32", "address": 0x01411330}]
        plan["globals"] = {"g_flag": {"address": "0x01500200", "type": "uint8_t"}}
        recover_module.validate_plan(plan)

    def test_validate_plan_rejects_invalid_plans(self) -> None:
        bad_schema = make_sample_plan()
        bad_schema["schema"] = "win2win.wrong.v1"
        with self.assertRaisesRegex(ValueError, "expected plan schema"):
            recover_module.validate_plan(bad_schema)

        bad_hash = make_sample_plan()
        bad_hash["image_sha256"] = "not-a-sha256"
        with self.assertRaisesRegex(ValueError, "64-character hex"):
            recover_module.validate_plan(bad_hash)

        overlapping = make_sample_plan()
        overlapping["structs"][0]["fields"].append(
            {"name": "overlap", "offset": 5, "size": 4, "kind": "u32"}
        )
        with self.assertRaisesRegex(ValueError, "overlapping fields"):
            recover_module.validate_plan(overlapping)

        out_of_bounds = make_sample_plan()
        out_of_bounds["structs"][0]["fields"].append(
            {"name": "too_far", "offset": 10, "size": 4, "kind": "u32"}
        )
        with self.assertRaisesRegex(ValueError, "exceeds struct size"):
            recover_module.validate_plan(out_of_bounds)

        bad_cc = make_sample_plan()
        bad_cc["functions"][0]["calling_convention"] = "__vectorcall"
        with self.assertRaisesRegex(ValueError, "calling_convention"):
            recover_module.validate_plan(bad_cc)

        bad_call = make_sample_plan()
        bad_call["functions"][0]["direct_calls"] = [{"source": "0x00409999", "target": "0x00401100"}]
        with self.assertRaisesRegex(ValueError, "direct_call source"):
            recover_module.validate_plan(bad_call)

        empty_fns = make_sample_plan()
        empty_fns["functions"] = []
        with self.assertRaisesRegex(ValueError, "non-empty list"):
            recover_module.validate_plan(empty_fns)

    def test_generate_header_layout_asserts_and_signatures(self) -> None:
        plan = make_sample_plan()
        header = recover_module.generate_header(plan)

        self.assertIn("#pragma once", header)
        self.assertIn("namespace win2win::recovered {", header)
        self.assertIn("} // namespace win2win::recovered", header)

        # Forward declarations and struct bodies.
        self.assertIn("struct SurfaceBase32;", header)
        self.assertIn("struct RenderSurface32;", header)
        self.assertIn("static constexpr std::uint32_t guest_vtable = 0x01411330;", header)
        self.assertIn("static constexpr std::uint32_t guest_vtable = 0x01412d20;", header)
        self.assertIn("inline constexpr std::uint32_t guest_vtable_OrphanHelper32 = 0x01419000;", header)
        self.assertIn("inline constexpr std::uint32_t guest_global_g_surface_count = 0x01500100;", header)

        # Automatic padding between format (offset 12, size 1) and next (offset 16).
        self.assertIn("std::uint8_t _pad_d[3];", header)
        self.assertIn("RenderSurface32* next;", header)
        self.assertIn("std::uint8_t opaque_tail[4];", header)

        # i386 layout static_asserts.
        self.assertIn("#if defined(_M_IX86) || defined(__i386__)", header)
        self.assertIn("static_assert(sizeof(SurfaceBase32) == 12 && alignof(SurfaceBase32) == 4);", header)
        self.assertIn("static_assert(offsetof(SurfaceBase32, width) == 4);", header)
        self.assertIn("static_assert(sizeof(RenderSurface32) == 24 && alignof(RenderSurface32) == 4);", header)
        self.assertIn("static_assert(offsetof(RenderSurface32, next) == 16);", header)
        self.assertIn("static_assert(offsetof(RenderSurface32, opaque_tail) == 20);", header)

        # Multi-convention function declarations.
        self.assertIn(
            "RenderSurface32* WIN2WIN_CC_THISCALL surface_init(RenderSurface32* self, std::uint16_t width, std::uint16_t height);",
            header,
        )
        self.assertIn(
            "std::int32_t WIN2WIN_CC_STDCALL surface_dispatch(SurfaceBase32* surface, std::uint32_t mode);",
            header,
        )
        self.assertIn(
            "std::uint32_t WIN2WIN_CC_FASTCALL surface_hash_fast(std::uint32_t seed, std::uint32_t count);",
            header,
        )
        self.assertIn("void WIN2WIN_CC_CDECL surface_reset_all();", header)

    def test_build_headless_command_import_vs_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project_dir = root / "ghidra_proj"
            project_dir.mkdir()
            headless = root / "analyzeHeadless.bat"
            original = root / "BFBC2Game.exe"
            plan_path = root / "plan.json"
            report_path = root / "decompiler.json"
            proj_name = "BFBC2Game-abcdef012345"

            cmd_import, mode_import = recover_module.build_headless_command(
                headless=headless,
                project_dir=project_dir,
                project_name=proj_name,
                original=original,
                plan_path=plan_path,
                report_path=report_path,
            )
            self.assertEqual(mode_import, "import")
            self.assertIn("-import", cmd_import)
            self.assertNotIn("-process", cmd_import)
            self.assertIn("RecoverModule.java", cmd_import)

            # Once the .gpr exists, subsequent runs must reuse via -process <original.name>.
            (project_dir / f"{proj_name}.gpr").write_text("gpr", encoding="utf-8")
            cmd_process, mode_process = recover_module.build_headless_command(
                headless=headless,
                project_dir=project_dir,
                project_name=proj_name,
                original=original,
                plan_path=plan_path,
                report_path=report_path,
            )
            self.assertEqual(mode_process, "process")
            self.assertIn("-process", cmd_process)
            self.assertEqual(cmd_process[cmd_process.index("-process") + 1], "BFBC2Game.exe")
            self.assertNotIn("-import", cmd_process)

    def test_end_to_end_fresh_import_and_persistent_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mock_headless = create_mock_headless(root)
            original = root / "target_game.exe"
            original.write_bytes(SAMPLE_IMAGE_BYTES)
            plan_path = root / "render_core.plan.json"
            plan_path.write_text(json.dumps(make_sample_plan(), indent=2), encoding="utf-8")
            project_dir = root / "persistent_project"

            # First run: fresh import.
            out1 = root / "out1"
            rc1 = recover_module.main([
                "--plan", str(plan_path),
                "--original", str(original),
                "--out", str(out1),
                "--headless", str(mock_headless),
                "--project-dir", str(project_dir),
            ])
            self.assertEqual(rc1, 0)

            report1 = json.loads((out1 / "recovery-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report1["schema"], "win2win.module-recovery-report.v1")
            self.assertEqual(report1["project_mode"], "import")
            self.assertEqual(report1["function_count"], 4)
            self.assertEqual(report1["decompiled_count"], 3)
            self.assertEqual(report1["failed_count"], 1)
            self.assertEqual(report1["tool_version"], "11.2.1-mock")

            header_text = (out1 / "render_core.hpp").read_text(encoding="utf-8")
            self.assertIn("static_assert(sizeof(RenderSurface32) == 24", header_text)

            candidates_text = (out1 / "render_core_candidates.cpp").read_text(encoding="utf-8")
            self.assertIn('#include "render_core.hpp"', candidates_text)
            # Verify multi-block control flow is preserved intact.
            self.assertIn("switch (mode)", candidates_text)
            self.assertIn("for (uint32_t i = 0; i < surface->flags; ++i)", candidates_text)
            self.assertIn("surface_hash_fast(surface->flags, surface->height)", candidates_text)
            # Verify failed function is recorded cleanly under #if 0.
            self.assertIn("simulated decompiler timeout", candidates_text)

            # Second run against the same --project-dir: must reuse via -process.
            out2 = root / "out2"
            rc2 = recover_module.main([
                "--plan", str(plan_path),
                "--original", str(original),
                "--out", str(out2),
                "--headless", str(mock_headless),
                "--project-dir", str(project_dir),
            ])
            self.assertEqual(rc2, 0)
            report2 = json.loads((out2 / "recovery-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report2["project_mode"], "process")

            invocations = [
                json.loads(line)
                for line in (project_dir / "mock_invocations.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(invocations), 2)
            self.assertEqual(invocations[0]["mode_flag"], "-import")
            self.assertEqual(invocations[1]["mode_flag"], "-process")
            self.assertEqual(invocations[1]["target_arg"], "target_game.exe")

    def test_end_to_end_sha256_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mock_headless = create_mock_headless(root)
            original = root / "wrong.exe"
            original.write_bytes(b"different bytes")
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps(make_sample_plan()), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "target PE SHA-256 mismatch"):
                recover_module.recover_module(
                    plan_path=plan_path,
                    original_path=original,
                    out_dir=root / "out",
                    headless_path=mock_headless,
                )

    def test_verify_profile_gate_propagates_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mock_headless = create_mock_headless(root)
            original = root / "target_game.exe"
            original.write_bytes(SAMPLE_IMAGE_BYTES)
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps(make_sample_plan()), encoding="utf-8")
            profile_path = root / "profile.json"
            profile_path.write_text("{}", encoding="utf-8")

            with mock.patch.object(
                recover_module,
                "run_verify_profile",
                return_value={"profile": str(profile_path), "exit_code": 0, "status": "passed", "behavior_matches": True},
            ):
                report_ok, rc_ok = recover_module.recover_module(
                    plan_path=plan_path,
                    original_path=original,
                    out_dir=root / "out_ok",
                    headless_path=mock_headless,
                    verify_profile=profile_path,
                )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(report_ok["verification"]["status"], "passed")

            with mock.patch.object(
                recover_module,
                "run_verify_profile",
                return_value={"profile": str(profile_path), "exit_code": 1, "status": "failed", "behavior_matches": False},
            ):
                report_fail, rc_fail = recover_module.recover_module(
                    plan_path=plan_path,
                    original_path=original,
                    out_dir=root / "out_fail",
                    headless_path=mock_headless,
                    verify_profile=profile_path,
                )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(report_fail["verification"]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
