#!/usr/bin/env python3
"""Clean-room unit & dual-arch MSVC integration tests for struct_reoffset.py.

Covers:
  1. Linked-list / node struct ({uint32_t tag; ptr next; uint32_t value;}:
     x86 offsets 0, 4, 8 size 12 -> x64 offsets 0, 8, 16 size 24) compiled and
     executed with BOTH MSVC x86 AND MSVC x64 (/W4 /WX /std:c++20).
  2. Nested 2-hop (and 3-hop) pointer dereference rewriting:
     `ops->read_u32(ops->read_u32(this_va + 4) + 8)` -> `self->next->value`,
     plus nested writes and raw offset reads (u8, u32, f32) with gap padding.
  3. Fail-closed `fixed_wire_struct` / `WIN2WIN_GPU_CBUFFER` /
     `WIN2WIN_GPU_VERTEX` / `WIN2WIN_GPU_DESCRIPTOR` protection (identical
     16-byte aligned layout on x86 & x64, and `FixedWireReoffsetError` on
     illegal pointer widening).
  4. CLI `--help`, `--input`, `--out-dir`, `--fixed-wire`, `--report-out`,
     and JSON report schema `win2win.struct-reoffset.v1`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
TOOL_SCRIPT = SRC_RECON_DIR / "struct_reoffset.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import struct_reoffset as sr  # noqa: E402


def _find_vcvars(bat_name: str) -> Path | None:
    """Locate MSVC `vcvars32.bat` or `vcvars64.bat` via vswhere or standard paths."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.exists():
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
            cand = Path(inst) / "VC" / "Auxiliary" / "Build" / bat_name
            if cand.is_file():
                return cand

    for base in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not base.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            year_dir = base / year
            if not year_dir.is_dir():
                continue
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                cand = year_dir / edition / "VC" / "Auxiliary" / "Build" / bat_name
                if cand.is_file():
                    return cand
    return None


def _compile_and_run_msvc(
    vcvars_bat: Path,
    cpp_path: Path,
    exe_path: Path,
    include_dir: Path,
) -> subprocess.CompletedProcess[str]:
    """Compile `cpp_path` with MSVC `/W4 /WX /std:c++20 /EHsc` and execute it."""
    build_bat = exe_path.parent / f"build_{exe_path.stem}.cmd"
    build_bat.write_text(
        "@echo off\r\n"
        f'call "{vcvars_bat}" >nul\r\n'
        "if errorlevel 1 exit /b 1\r\n"
        f'cl.exe /nologo /W4 /WX /EHsc /std:c++20 /I"{include_dir}" "{cpp_path}" /Fe:"{exe_path}"\r\n',
        encoding="utf-8",
    )
    comp = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_bat)],
        cwd=str(exe_path.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if comp.returncode != 0:
        raise AssertionError(
            f"MSVC compilation failed ({vcvars_bat.name}):\n"
            f"STDOUT:\n{comp.stdout}\nSTDERR:\n{comp.stderr}"
        )
    run = subprocess.run(
        [str(exe_path)],
        cwd=str(exe_path.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if run.returncode != 0:
        raise AssertionError(
            f"Compiled executable failed ({exe_path.name}, rc={run.returncode}):\n"
            f"STDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}"
        )
    return run


class TestStructReoffset(unittest.TestCase):
    """Unit and dual-arch MSVC verification tests for struct_reoffset.py."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.vcvars32 = _find_vcvars("vcvars32.bat")
        cls.vcvars64 = _find_vcvars("vcvars64.bat")

    def test_node_struct_layout_math_and_dual_arch_msvc(self) -> None:
        """Node {u32 tag; Node* next; u32 value;} compiles & runs identically on MSVC x86 and x64."""
        node_spec = sr.StructSpec(
            name="Node",
            fields=(
                sr.FieldSpec(offset=0, kind="u32", name="tag"),
                sr.FieldSpec(offset=4, kind="struct_ptr", name="next", target_struct="Node"),
                sr.FieldSpec(offset=8, kind="u32", name="value"),
            ),
            base_vars=("this_va",),
        )
        synth = sr.synthesize_structs([node_spec], namespace="w2w_test")
        layout = synth.layouts["Node"]

        # Exact x86 guest layout: offsets 0, 4, 8; size 12, align 4
        self.assertEqual(layout.x86_size, 12)
        self.assertEqual(layout.x86_align, 4)
        self.assertEqual(layout.fields_by_guest_offset[0].x86_offset, 0)
        self.assertEqual(layout.fields_by_guest_offset[4].x86_offset, 4)
        self.assertEqual(layout.fields_by_guest_offset[8].x86_offset, 8)

        # Exact x64 widened layout: offsets 0, 8, 16; size 24, align 8
        self.assertEqual(layout.x64_size, 24)
        self.assertEqual(layout.x64_align, 8)
        self.assertEqual(layout.fields_by_guest_offset[0].x64_offset, 0)
        self.assertEqual(layout.fields_by_guest_offset[4].x64_offset, 8)
        self.assertEqual(layout.fields_by_guest_offset[8].x64_offset, 16)

        # Rewrite a recovered function body that reads tag, walks next->value, and updates value
        raw_body = (
            "std::uint32_t sum = ops->read_u32(this_va + 0x00u) + "
            "ops->read_u32(ops->read_u32(this_va + 4) + 8);\n"
            "ops->write_u32(this_va + 0x08u, sum);\n"
            "return ops->read_u32(this_va + 0x08u);"
        )
        rw = sr.rewrite_symbolic_accesses(raw_body, synth, var_bindings={"this_va": ("self", "Node")})
        self.assertEqual(len(rw.unmatched_accesses), 0)
        self.assertIn("self->tag", rw.rewritten_code)
        self.assertIn("self->next->value", rw.rewritten_code)
        self.assertIn("self->value = sum;", rw.rewritten_code)

        if self.vcvars32 is None or self.vcvars64 is None:
            self.skipTest("MSVC vcvars32.bat / vcvars64.bat not found")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "w2w_structs.hpp").write_text(synth.structs_header, encoding="utf-8")
            (tmp_dir / "w2w_layout_asserts.hpp").write_text(
                synth.layout_asserts_header, encoding="utf-8"
            )

            harness_cpp = tmp_dir / "verify_node.cpp"
            harness_cpp.write_text(
                f"""#include <cstdint>
#include <cstdio>
#include "w2w_structs.hpp"
#include "w2w_layout_asserts.hpp"

using w2w_test::W2W_Struct_Node;

static std::uint32_t accumulate_node(W2W_Struct_Node* self) {{
    {rw.rewritten_code}
}}

int main() {{
    W2W_Struct_Node tail{{ 0xAAu, nullptr, 42u }};
    W2W_Struct_Node head{{ 100u, &tail, 0u }};
    const std::uint32_t res = accumulate_node(&head);
    if (res != 142u || head.value != 142u) {{
        return 1;
    }}
    std::printf("NODE_OK sizeof=%zu ptr=%zu res=%u\\n",
                sizeof(W2W_Struct_Node), sizeof(void*), res);
    return 0;
}}
""",
                encoding="utf-8",
            )

            run_x86 = _compile_and_run_msvc(
                self.vcvars32, harness_cpp, tmp_dir / "verify_node_x86.exe", tmp_dir
            )
            run_x64 = _compile_and_run_msvc(
                self.vcvars64, harness_cpp, tmp_dir / "verify_node_x64.exe", tmp_dir
            )

            self.assertIn("NODE_OK sizeof=12 ptr=4 res=142", run_x86.stdout)
            self.assertIn("NODE_OK sizeof=24 ptr=8 res=142", run_x64.stdout)

    def test_nested_2hop_and_3hop_pointer_dereference_rewrite(self) -> None:
        """Raw 2-hop `ops->read_u32(ops->read_u32(this_va + 4) + 8)` rewrites to `self->next->value`."""
        node_spec = sr.StructSpec(
            name="Node",
            fields=(
                sr.FieldSpec(offset=0, kind="u32", name="tag"),
                sr.FieldSpec(offset=4, kind="struct_ptr", name="next", target_struct="Node"),
                sr.FieldSpec(offset=8, kind="u32", name="value"),
            ),
        )
        synth = sr.synthesize_structs([node_spec])

        src = """
uint32_t read_2hop(uint32_t this_va) {
    return ops->read_u32(ops->read_u32(this_va + 4) + 8);
}
uint32_t read_3hop(uint32_t this_va) {
    return ops->read_u32(ops->read_u32(ops->read_u32(this_va + 4) + 4) + 8);
}
void write_2hop(uint32_t node, uint32_t val) {
    ops->write_u32(ops->read_u32(node + 0x04u) + 0x08u, val);
}
"""
        rw = sr.rewrite_symbolic_accesses(
            src,
            synth,
            var_bindings={"this_va": ("self", "Node"), "node": ("node", "Node")},
        )
        self.assertEqual(len(rw.unmatched_accesses), 0)
        self.assertEqual(len(rw.rewrites), 3)
        self.assertIn("return self->next->value;", rw.rewritten_code)
        self.assertIn("return self->next->next->value;", rw.rewritten_code)
        self.assertIn("node->next->value = val;", rw.rewritten_code)

    def test_unaccessed_gaps_padding_and_scalar_types(self) -> None:
        """Unaccessed gaps become explicit `std::uint8_t _pad_0xNN[K]` and rewrite u8/u32/f32."""
        spec = sr.StructSpec(
            name="Entity",
            fields=(
                sr.FieldSpec(offset=0x00, kind="u32"),
                sr.FieldSpec(offset=0x08, kind="u8"),
                sr.FieldSpec(offset=0x10, kind="f32"),
                sr.FieldSpec(offset=0x14, kind="ptr"),
            ),
        )
        synth = sr.synthesize_structs([spec])
        layout = synth.layouts["Entity"]

        # Verify explicit padding members were synthesized for 0x04..0x07 and 0x09..0x0f
        pad_names = {m.name: m.array_len for m in layout.members if m.is_padding}
        self.assertEqual(pad_names, {"_pad_0x04": 4, "_pad_0x09": 7})
        self.assertIn("std::uint8_t _pad_0x04[4];", synth.structs_header)
        self.assertIn("std::uint8_t _pad_0x09[7];", synth.structs_header)

        # Verify x86 vs x64 offsets
        self.assertEqual(layout.fields_by_guest_offset[0x14].x86_offset, 0x14)
        self.assertEqual(layout.fields_by_guest_offset[0x14].x64_offset, 0x18)

        raw = (
            "auto a = ops->read_u8(this_va + 0x08u);\n"
            "auto b = ops->read_f32(this_va + 0x10u);\n"
            "ops->write_u32(this_va + 0x00u, 7u);\n"
        )
        rw = sr.rewrite_symbolic_accesses(raw, synth)
        self.assertIn("auto a = self->field_0x08;", rw.rewritten_code)
        self.assertIn("auto b = self->field_0x10;", rw.rewritten_code)
        self.assertIn("self->field_0x00 = 7u;", rw.rewritten_code)

    def test_fixed_wire_gpu_cbuffer_protection_and_dual_arch_msvc(self) -> None:
        """WIN2WIN_GPU_CBUFFER keeps alignas(16) and identical size on x86/x64; pointer widening raises."""
        cbuf_spec = sr.StructSpec(
            name="CameraCBuffer",
            wire_annotation="WIN2WIN_GPU_CBUFFER",
            fields=(
                sr.FieldSpec(offset=0, kind="f32", name="view_proj", array_len=16),
                sr.FieldSpec(offset=64, kind="f32", name="eye_pos", array_len=4),
            ),
        )
        synth = sr.synthesize_structs([cbuf_spec])
        layout = synth.layouts["CameraCBuffer"]
        self.assertTrue(layout.fixed_wire)
        self.assertEqual(layout.x86_align, 16)
        self.assertEqual(layout.x64_align, 16)
        self.assertEqual(layout.x86_size, 80)
        self.assertEqual(layout.x64_size, 80)
        self.assertIn("struct alignas(16) W2W_Struct_CameraCBuffer", synth.structs_header)
        self.assertIn("static_assert(sizeof(W2W_Struct_CameraCBuffer) == 80u", synth.layout_asserts_header)
        self.assertIn("static_assert(alignof(W2W_Struct_CameraCBuffer) == 16u", synth.layout_asserts_header)

        # Fail-closed: pointer inside WIN2WIN_GPU_CBUFFER / VERTEX / DESCRIPTOR / fixed_wire_structs
        for wire_tag in ("WIN2WIN_GPU_CBUFFER", "WIN2WIN_GPU_VERTEX", "WIN2WIN_GPU_DESCRIPTOR"):
            bad_spec = sr.StructSpec(
                name=f"Bad_{wire_tag}",
                wire_annotation=wire_tag,
                fields=(
                    sr.FieldSpec(offset=0, kind="u32", name="id"),
                    sr.FieldSpec(offset=4, kind="ptr", name="illegal_ptr"),
                ),
            )
            with self.assertRaises(sr.FixedWireReoffsetError):
                sr.synthesize_structs([bad_spec])

        # Also fail-closed when pinned via `fixed_wire_structs` parameter
        pinned_bad = sr.StructSpec(
            name="WirePacket",
            fields=(sr.FieldSpec(offset=0, kind="uintptr", name="ptr_field"),),
        )
        with self.assertRaises(sr.FixedWireReoffsetError):
            sr.synthesize_structs([pinned_bad], fixed_wire_structs=["WirePacket"])

        if self.vcvars32 is None or self.vcvars64 is None:
            self.skipTest("MSVC vcvars32.bat / vcvars64.bat not found")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "w2w_structs.hpp").write_text(synth.structs_header, encoding="utf-8")
            (tmp_dir / "w2w_layout_asserts.hpp").write_text(
                synth.layout_asserts_header, encoding="utf-8"
            )
            harness_cpp = tmp_dir / "verify_cbuf.cpp"
            harness_cpp.write_text(
                """#include <cstdio>
#include "w2w_structs.hpp"
#include "w2w_layout_asserts.hpp"

int main() {
    W2W_Struct_CameraCBuffer cb{};
    cb.eye_pos[0] = 1.5f;
    std::printf("CBUF_OK sizeof=%zu alignof=%zu\\n",
                sizeof(W2W_Struct_CameraCBuffer),
                alignof(W2W_Struct_CameraCBuffer));
    return (cb.eye_pos[0] == 1.5f) ? 0 : 1;
}
""",
                encoding="utf-8",
            )
            r32 = _compile_and_run_msvc(
                self.vcvars32, harness_cpp, tmp_dir / "verify_cbuf_x86.exe", tmp_dir
            )
            r64 = _compile_and_run_msvc(
                self.vcvars64, harness_cpp, tmp_dir / "verify_cbuf_x64.exe", tmp_dir
            )
            self.assertIn("CBUF_OK sizeof=80 alignof=16", r32.stdout)
            self.assertIn("CBUF_OK sizeof=80 alignof=16", r64.stdout)

    def test_cli_help_and_json_report_schema(self) -> None:
        """CLI `--help` works and end-to-end CLI run emits `win2win.struct-reoffset.v1` JSON report."""
        help_proc = subprocess.run(
            [sys.executable, "-B", str(TOOL_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
        for flag in ("--input", "--out-dir", "--fixed-wire", "--report-out"):
            self.assertIn(flag, help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            spec_path = tmp_dir / "input_spec.json"
            out_dir = tmp_dir / "out"
            report_path = tmp_dir / "report.json"

            spec_payload = {
                "module": "linked_scene",
                "structs": [
                    {
                        "name": "Node",
                        "base_vars": ["this_va"],
                        "fields": [
                            {"offset": "0x00", "kind": "u32", "name": "tag"},
                            {"offset": "0x04", "kind": "struct_ptr", "name": "next", "target_struct": "Node"},
                            {"offset": "0x08", "kind": "u32", "name": "value"},
                        ],
                    },
                    {
                        "name": "ShaderParams",
                        "wire_annotation": "WIN2WIN_GPU_CBUFFER",
                        "fields": [
                            {"offset": 0, "kind": "f32", "name": "color", "array_len": 4},
                        ],
                    },
                ],
                "sources": [
                    {
                        "name": "node_ops.cpp",
                        "code": (
                            "uint32_t f(uint32_t this_va) {\n"
                            "    return ops->read_u32(ops->read_u32(this_va + 4) + 8);\n"
                            "}\n"
                        ),
                    }
                ],
            }
            spec_path.write_text(json.dumps(spec_payload, indent=2), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--input",
                    str(spec_path),
                    "--out-dir",
                    str(out_dir),
                    "--fixed-wire",
                    "ShaderParams",
                    "--report-out",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertTrue(report_path.is_file())
            self.assertTrue((out_dir / "w2w_structs.hpp").is_file())
            self.assertTrue((out_dir / "w2w_layout_asserts.hpp").is_file())
            self.assertTrue((out_dir / "node_ops.cpp").is_file())

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.struct-reoffset.v1")
            self.assertEqual(report["status"], "passed")
            self.assertEqual(report["module"], "linked_scene")
            self.assertEqual(report["fixed_wire_structs"], ["ShaderParams"])
            self.assertEqual(report["summary"]["struct_count"], 2)
            self.assertEqual(report["summary"]["widened_struct_count"], 1)
            self.assertEqual(report["summary"]["fixed_wire_count"], 1)
            self.assertEqual(report["summary"]["total_rewrites"], 1)
            self.assertEqual(report["structs"]["Node"]["x86_size"], 12)
            self.assertEqual(report["structs"]["Node"]["x64_size"], 24)
            self.assertEqual(report["structs"]["ShaderParams"]["x86_size"], 16)
            self.assertEqual(report["structs"]["ShaderParams"]["x64_size"], 16)

            rewritten_cpp = (out_dir / "node_ops.cpp").read_text(encoding="utf-8")
            self.assertIn("return self->next->value;", rewritten_cpp)

            # Verify CLI fails closed (rc == 2) if Node (which has a pointer) is pinned via --fixed-wire
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--input",
                    str(spec_path),
                    "--fixed-wire",
                    "Node",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 2)
            self.assertIn("FixedWireReoffsetError", fail_proc.stderr)

    def test_raw_cpp_auto_extract_and_reoffset_module(self) -> None:
        """`reoffset_module` on a raw .cpp file extracts fields, gaps, and rewrites accesses."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            raw_cpp = tmp_dir / "actor_tick.cpp"
            raw_cpp.write_text(
                """#include <cstdint>
float tick_actor(uint32_t this_va) {
    uint8_t flags = ops->read_u8(this_va + 0x08u);
    float hp = ops->read_f32(this_va + 0x10u);
    if (flags != 0) {
        ops->write_u32(this_va + 0x00u, 1u);
    }
    return hp;
}
""",
                encoding="utf-8",
            )
            out_dir = tmp_dir / "out_raw"
            report = sr.reoffset_module(raw_cpp, out_dir=out_dir)
            self.assertEqual(report["schema"], sr.SCHEMA_VERSION)
            self.assertEqual(report["summary"]["struct_count"], 1)
            self.assertEqual(report["summary"]["total_rewrites"], 3)
            self.assertEqual(report["summary"]["total_unmatched"], 0)
            rewritten = (out_dir / "actor_tick.cpp").read_text(encoding="utf-8")
            self.assertIn("self->field_0x08", rewritten)
            self.assertIn("self->field_0x10", rewritten)
            self.assertIn("self->field_0x00 = 1u", rewritten)


if __name__ == "__main__":
    unittest.main()
