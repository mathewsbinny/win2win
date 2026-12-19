"""CI-portable unit tests for the Headless Ghidra 12.1.4 Batch Bridge (`ghidra_batch_giant.py`).

Does NOT require BFBC2Game.exe or Ghidra installed. Tests:
  1. Giant-function selection & exclusion on a synthetic PE32/i386 image.
  2. Ghidra C type & intrinsic normalization (`undefined4`, `CONCAT44`, `SUB41`,
     `ZEXT14`, `SEXT14`, `CARRY4`, `SCARRY4`, `SBORROW4`, etc.).
  3. Single-JVM `-import` vs persistent `-process` command construction and
     dot-segment project-dir validation.
  4. Profile emission from mocked Ghidra JSON + `classify_widths.py` (0 unknown)
     + real MSVC `/W4 /WX` compile & `run_profile.py --launches 3` when MSVC
     is available (falling back to `--emulate-only` on non-MSVC hosts).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import classify_widths  # noqa: E402
import ghidra_batch_giant as gbg  # noqa: E402
import widen_x64  # noqa: E402


def _build_synthetic_giant_leaf_x86() -> bytes:
    """Build a >520-byte deterministic x86-32 cdecl leaf function:
        uint32_t f(uint32_t a, uint32_t b)
    Computes:
        acc = a ^ 0x13579BDFu
        Repeat 60 times (60 * 9 = 540 bytes):
            acc = (acc + b) ^ 0x01020304u   (add eax, edx; xor eax, 0x01020304 -> 2 + 5 = 7 bytes)
            rol eax, 3                      (c1 c0 03 -> 3 bytes)
        return acc
    Total size: ~615 bytes (> 500B giant threshold!).
    """
    code = bytearray()
    # mov eax, [esp+4]  (8b 44 24 04)
    # mov edx, [esp+8]  (8b 54 24 08)
    # xor eax, 0x13579BDF (35 df 9b 57 13)
    code += b"\x8b\x44\x24\x04"
    code += b"\x8b\x54\x24\x08"
    code += b"\x35\xdf\x9b\x57\x13"
    for _ in range(60):
        # add eax, edx (01 d0)
        # xor eax, 0x01020304 (35 04 03 02 01)
        # rol eax, 3 (c1 c0 03)
        code += b"\x01\xd0\x35\x04\x03\x02\x01\xc1\xc0\x03"
    # ret (c3)
    code += b"\xc3"
    return bytes(code)


def _build_synthetic_pe32() -> tuple[bytes, dict[str, int]]:
    """Build a minimal valid PE32/i386 binary with:
      - `giant_leaf` (~614 bytes, 3 callers)
      - `giant_caller` (~560 bytes, calls `small_helper`, 1 caller)
      - `small_helper` (16 bytes, <500B)
      - `excluded_giant` (~540 bytes, to be excluded via profile/json)
    """
    image_base = 0x00400000
    sec_align = 0x1000
    file_align = 0x200
    text_size = 0x2000
    data_size = 0x0200

    text = bytearray(b"\xcc" * text_size)

    giant_leaf_code = _build_synthetic_giant_leaf_x86()
    small_helper_code = b"\x8b\x44\x24\x04\x83\xc0\x07\xc3"  # mov eax,[esp+4]; add eax,7; ret

    off_small = 0x100
    off_leaf = 0x200
    off_caller = 0x600
    off_excluded = 0xA00

    va_small = image_base + 0x1000 + off_small
    va_leaf = image_base + 0x1000 + off_leaf
    va_caller = image_base + 0x1000 + off_caller
    va_excluded = image_base + 0x1000 + off_excluded

    # Place small_helper
    text[off_small : off_small + len(small_helper_code)] = small_helper_code

    # Place giant_leaf
    text[off_leaf : off_leaf + len(giant_leaf_code)] = giant_leaf_code

    # Place giant_caller: 555 bytes with one direct call to small_helper
    caller_code = bytearray(b"\x55\x8b\xec")  # push ebp; mov ebp, esp
    call_site_va = va_caller + len(caller_code)
    rel_to_small = va_small - (call_site_va + 5)
    caller_code += b"\xe8" + struct.pack("<i", rel_to_small)
    for _ in range(54):
        caller_code += b"\x01\xc0\x35\x05\x06\x07\x08\xc1\xc0\x01"
    caller_code += b"\x5d\xc3"
    text[off_caller : off_caller + len(caller_code)] = caller_code

    # Place excluded_giant (~540 bytes)
    excl_code = bytearray(b"\x31\xc0")
    for _ in range(54):
        excl_code += b"\x05\x11\x22\x33\x44\x35\x55\x66\x77\x88"
    excl_code += b"\xc3"
    text[off_excluded : off_excluded + len(excl_code)] = excl_code

    # Emit call sites at offset 0x00 so call_counts sees them:
    # 3 calls to giant_leaf, 1 call to giant_caller, 1 call to excluded_giant, 1 call to small_helper
    cursor = 0
    for target_va in (va_leaf, va_leaf, va_leaf, va_caller, va_excluded, va_small):
        next_va = image_base + 0x1000 + cursor + 5
        text[cursor] = 0xE8
        struct.pack_into("<i", text, cursor + 1, target_va - next_va)
        cursor += 5
    text[cursor] = 0xC3

    data_sec = bytearray(data_size)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x010B, 14, 0, text_size, data_size, 0,
        0x1000, 0x1000, 0x3000, image_base, sec_align, file_align,
        6, 0, 0, 0, 6, 0, 0, 0x4000, file_align, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + (b"\x00" * (16 * 8))

    def _sec(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
        return struct.pack(
            "<8sIIIIIIHHI",
            name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars,
        )

    sec_headers = (
        _sec(b".text", text_size, 0x1000, text_size, 0x200, 0x60000020)
        + _sec(b".data", data_size, 0x3000, data_size, 0x200 + text_size, 0xC0000040)
    )
    headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
    headers.extend(b"\x00" * (file_align - len(headers)))
    pe_bytes = bytes(headers + text + data_sec)

    vas = {
        "small_helper": va_small,
        "giant_leaf": va_leaf,
        "giant_leaf_size": len(giant_leaf_code),
        "giant_caller": va_caller,
        "excluded_giant": va_excluded,
    }
    return pe_bytes, vas


def _find_msvc_x86_env() -> dict[str, str] | None:
    """Return an environment dict with x86 MSVC `cl.exe` on PATH, or None if unavailable."""
    if os.name != "nt":
        return None
    if shutil.which("cl.exe"):
        return dict(os.environ)
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        r"Microsoft Visual Studio\Installer\vswhere.exe"
    )
    if not vswhere.is_file():
        return None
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
    if not inst:
        return None
    vcvars = Path(inst) / r"VC\Auxiliary\Build\vcvars32.bat"
    if not vcvars.is_file():
        return None
    env_proc = subprocess.run(
        ["cmd", "/c", f'call "{vcvars}" >nul && set'],
        capture_output=True,
        text=True,
        check=False,
    )
    if env_proc.returncode != 0:
        return None
    env: dict[str, str] = {}
    for line in env_proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env if "PATH" in env or "Path" in env else None


def _find_msvc_x64_env() -> tuple[str, dict[str, str]] | None:
    """Return `(cl_exe_path, env)` for x64 MSVC `cl.exe`, or None if unavailable."""
    if os.name != "nt":
        return None
    vcvars_candidates: list[Path] = []
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        r"Microsoft Visual Studio\Installer\vswhere.exe"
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
            vcvars_candidates.append(Path(inst) / r"VC\Auxiliary\Build\vcvars64.bat")
    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if root.is_dir():
            for year_dir in sorted(root.iterdir(), reverse=True):
                for edition in ("Enterprise", "Professional", "Community", "BuildTools"):
                    vcvars_candidates.append(year_dir / edition / r"VC\Auxiliary\Build\vcvars64.bat")
    vcvars = next((p for p in vcvars_candidates if p.is_file()), None)
    if vcvars is None:
        return None
    env_proc = subprocess.run(
        ["cmd", "/c", f'call "{vcvars}" >nul && set'],
        capture_output=True,
        text=True,
        check=False,
    )
    if env_proc.returncode != 0:
        return None
    env: dict[str, str] = {}
    for line in env_proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    cl_path = shutil.which("cl.exe", path=env.get("Path") or env.get("PATH"))
    if not cl_path:
        return None
    return cl_path, env


class TestGhidraBatchGiant(unittest.TestCase):
    def test_select_giants_on_synthetic_pe(self) -> None:
        pe_bytes, vas = _build_synthetic_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_giants.exe"
            pe_path.write_bytes(pe_bytes)

            # Exclude `excluded_giant` via an exclude-vas JSON file.
            excl_json = tmp_path / "exclude.json"
            excl_json.write_text(
                json.dumps({"functions": [{"va": f"0x{vas['excluded_giant']:08x}"}]}),
                encoding="utf-8",
            )

            manifest = gbg.select_giant_functions(
                pe_path,
                profiles_dir=None,
                exclude_vas_paths=[excl_json],
                min_size=500,
                max_size=10240,
            )
            self.assertEqual(manifest["schema"], gbg.MANIFEST_SCHEMA)
            self.assertEqual(manifest["giant_count"], 2)
            self.assertEqual(manifest["leaf_giant_count"], 1)
            self.assertEqual(manifest["bounded_call_giant_count"], 2)
            self.assertEqual(manifest["excluded_extra_vas"], 1)

            # `giant_leaf` should rank #1 ahead of `giant_caller`.
            self.assertEqual(manifest["functions"][0]["va"], f"0x{vas['giant_leaf']:08x}")
            self.assertTrue(manifest["functions"][0]["is_leaf"])
            self.assertEqual(manifest["functions"][0]["in_degree"], 3)
            self.assertEqual(manifest["functions"][1]["va"], f"0x{vas['giant_caller']:08x}")
            self.assertFalse(manifest["functions"][1]["is_leaf"])
            self.assertEqual(manifest["functions"][1]["direct_callee_count"], 1)

            # `--leaf-only` should return only `giant_leaf`.
            leaf_manifest = gbg.select_giant_functions(
                pe_path,
                profiles_dir=None,
                exclude_vas_paths=[excl_json],
                min_size=500,
                max_size=10240,
                leaf_only=True,
            )
            self.assertEqual(len(leaf_manifest["functions"]), 1)
            self.assertEqual(leaf_manifest["functions"][0]["va"], f"0x{vas['giant_leaf']:08x}")

    def test_ghidra_type_and_intrinsic_normalization(self) -> None:
        self.assertEqual(gbg.normalize_ghidra_type("undefined4"), "std::uint32_t")
        self.assertEqual(gbg.normalize_ghidra_type("undefined2"), "std::uint16_t")
        self.assertEqual(gbg.normalize_ghidra_type("undefined1"), "std::uint8_t")
        self.assertEqual(gbg.normalize_ghidra_type("undefined"), "std::uint8_t")
        self.assertEqual(gbg.normalize_ghidra_type("byte *"), "std::uint8_t*")
        self.assertEqual(gbg.normalize_ghidra_type("uint"), "std::uint32_t")
        self.assertEqual(gbg.normalize_ghidra_type("int4"), "std::int32_t")
        self.assertEqual(gbg.normalize_ghidra_type("ulonglong"), "std::uint64_t")

        raw_c = """
/* WARNING: Removing unreachable block (ram,0x00401234) */
undefined4 __thiscall FUN_00401200(uint param_1, byte param_2, undefined2 param_3)
{
    undefined8 uVar1 = CONCAT44(param_1, ZEXT14(param_2));
    undefined1 bVar2 = SUB41(param_1, 1);
    int4 iVar3 = SEXT14((sbyte)bVar2);
    bool c = CARRY4(param_1, (uint)param_3) || SCARRY4(iVar3, 1) || SBORROW4(iVar3, 2);
    return SUB84(uVar1, 0) + (c ? 1u : 0u);
}
"""
        norm = gbg.normalize_ghidra_c(raw_c)
        self.assertNotIn("WARNING:", norm)
        self.assertNotIn("__thiscall", norm)
        self.assertNotIn("undefined4", norm)
        self.assertNotIn("undefined8", norm)
        self.assertNotIn("undefined2", norm)
        self.assertNotIn("undefined1", norm)
        self.assertIn("std::uint32_t", norm)
        self.assertIn("std::uint64_t", norm)
        self.assertIn("std::uint16_t", norm)
        self.assertIn("std::uint8_t", norm)
        self.assertIn("std::int32_t", norm)
        self.assertIn("win2win::ghidra_intrinsics::CONCAT44(", norm)
        self.assertIn("win2win::ghidra_intrinsics::ZEXT14(", norm)
        self.assertIn("win2win::ghidra_intrinsics::SUB41(", norm)
        self.assertIn("win2win::ghidra_intrinsics::SEXT14(", norm)
        self.assertIn("win2win::ghidra_intrinsics::CARRY4(", norm)
        self.assertIn("win2win::ghidra_intrinsics::SCARRY4(", norm)
        self.assertIn("win2win::ghidra_intrinsics::SBORROW4(", norm)
        self.assertIn("win2win::ghidra_intrinsics::SUB84(", norm)

    def test_new_normalizer_idioms_subpiece_extraout_int3_and_reg_promotion(self) -> None:
        # 1. Odd-width Ghidra integer types (int3, uint3, undefined3, undefined6, etc.)
        self.assertEqual(gbg.normalize_ghidra_type("int3"), "std::int32_t")
        self.assertEqual(gbg.normalize_ghidra_type("uint3"), "std::uint32_t")
        self.assertEqual(gbg.normalize_ghidra_type("undefined3"), "std::uint32_t")
        self.assertEqual(gbg.normalize_ghidra_type("undefined6"), "std::uint64_t")

        # 2. Sub-piece rvalue field accesses (._0_1_, ._2_2_) and extraout_* zero-init
        raw_c = """
void __thiscall FUN_00501000(uint param_1)
{
    int3 iVar1;
    undefined4 extraout_EAX;
    float *in_ECX;
    byte b = param_1._1_1_;
    ushort s = param_1._2_2_;
    iVar1 = (int3)b + (int3)s + (int3)extraout_EAX + (int3)*in_ECX;
    (void)iVar1;
}
"""
        norm = gbg.normalize_ghidra_c(raw_c)
        self.assertIn("std::int32_t iVar1;", norm)
        self.assertIn("std::uint32_t extraout_EAX = {};", norm)
        self.assertIn("win2win::ghidra_intrinsics::SUB41(param_1, 1u)", norm)
        self.assertIn("win2win::ghidra_intrinsics::SUB42(param_1, 2u)", norm)

        # 3. Implicit register local promotion (`float *in_ECX;` -> explicit param)
        body = gbg._extract_body_from_decompiled_c(norm)
        new_body, promoted = gbg.promote_implicit_reg_params(body, {"param_1"})
        self.assertEqual(promoted, [("float*", "in_ECX", True)])
        self.assertNotIn("float *in_ECX;", new_body)

        # 4. Pointer-return wrapping to uint32_t
        ptr_body = "    char* p = param_1 + 4;\n    return p;\n"
        wrapped = gbg.wrap_pointer_returns_to_u32(ptr_body)
        self.assertIn(
            "return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));",
            wrapped,
        )

    def test_build_ghidra_command_import_and_process_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            proj_dir = tmp_path / "proj"
            proj_dir.mkdir()
            headless = tmp_path / "analyzeHeadless.bat"
            image = tmp_path / "target.exe"
            va_list = tmp_path / "manifest.json"
            out_json = tmp_path / "decomp.json"

            cmd_import, mode_import = gbg.build_ghidra_command(
                headless=headless,
                project_dir=proj_dir,
                project_name="target-giant-abc123",
                image_path=image,
                va_list_path=va_list,
                output_json_path=out_json,
                per_func_timeout=25,
            )
            self.assertEqual(mode_import, "import")
            self.assertIn("-import", cmd_import)
            self.assertIn("-noanalysis", cmd_import)
            self.assertIn("ExportGiantDecomp.java", cmd_import)

            # Create .gpr marker to simulate persistent project reuse.
            (proj_dir / "target-giant-abc123.gpr").write_text("", encoding="utf-8")
            cmd_proc, mode_proc = gbg.build_ghidra_command(
                headless=headless,
                project_dir=proj_dir,
                project_name="target-giant-abc123",
                image_path=image,
                va_list_path=va_list,
                output_json_path=out_json,
                per_func_timeout=25,
            )
            self.assertEqual(mode_proc, "process")
            self.assertIn("-process", cmd_proc)
            self.assertIn("target.exe", cmd_proc)
            self.assertIn("-noanalysis", cmd_proc)

            # Dot-prefixed project dir path must be rejected before invoking Ghidra.
            dot_dir = tmp_path / ".hidden" / "proj"
            image.write_bytes(b"MZ" + b"\x00" * 64)
            va_list.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                gbg.run_ghidra_batch(
                    image,
                    va_list,
                    out_json,
                    project_dir=dot_dir,
                    headless=headless,
                )

    def test_emit_profile_compile_and_verify_synthetic_giant(self) -> None:
        pe_bytes, vas = _build_synthetic_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_giant_verify.exe"
            pe_path.write_bytes(pe_bytes)

            # Mock Ghidra 12.1.4 JSON output for `giant_leaf` using Ghidra types & intrinsics.
            mock_c = """
/* WARNING: Synthetic Ghidra decompilation test */
undefined4 FUN_00401200(uint param_1, undefined4 param_2)
{
    uint uVar1;
    int4 iVar2;
    undefined8 uVar3;
    uVar1 = param_1 ^ 0x13579bdfu;
    for (iVar2 = 0; iVar2 < 60; iVar2 = iVar2 + 1) {
        uVar3 = CONCAT44(0u, (uVar1 + param_2) ^ 0x01020304u);
        uVar1 = ROL4(SUB84(uVar3, 0), 3u);
    }
    return uVar1;
}
"""
            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "program_name": pe_path.name,
                "image_sha256": gbg.sha256_hex(pe_bytes),
                "count": 1,
                "decompiled_count": 1,
                "failed_count": 0,
                "functions": [
                    {
                        "va": f"0x{vas['giant_leaf']:08x}",
                        "name": "FUN_00401200",
                        "signature": "undefined4 FUN_00401200(uint param_1, undefined4 param_2)",
                        "calling_convention": "__cdecl",
                        "return_type": "undefined4",
                        "decompiled_c": mock_c,
                        "callees": [],
                        "params": [
                            {"name": "param_1", "type": "uint", "storage": "Stack[0x4]:4"},
                            {"name": "param_2", "type": "undefined4", "storage": "Stack[0x8]:4"},
                        ],
                        "local_vars": [],
                        "size": vas["giant_leaf_size"],
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            prof_dir = tmp_path / "synth_ghidra_giant_0"
            summary = gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_ghidra_giant_0",
            )
            self.assertEqual(summary["function_count"], 1)
            self.assertTrue((prof_dir / "profile.json").is_file())
            self.assertTrue((prof_dir / "synth_ghidra_giant_0.hpp").is_file())
            self.assertTrue((prof_dir / "synth_ghidra_giant_0.cpp").is_file())
            self.assertTrue((prof_dir / "fixture_entry.cpp").is_file())

            # Gate 1: classify_widths.py must report 0 unknown types!
            width_report = classify_widths.classify_files([prof_dir / "synth_ghidra_giant_0.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: Real MSVC /W4 /WX compile + run_profile.py --launches 3 (or --emulate-only if no MSVC).
            msvc_env = _find_msvc_x86_env()
            run_profile_script = SRC_RECON_DIR / "run_profile.py"
            if msvc_env is not None:
                obj_out = tmp_path / "synth_giant.obj"
                cl_proc = subprocess.run(
                    [
                        "cl.exe",
                        "/nologo",
                        "/c",
                        "/W4",
                        "/WX",
                        "/std:c++20",
                        "/EHsc",
                        f"/Fo{obj_out}",
                        str(prof_dir / "synth_ghidra_giant_0.cpp"),
                    ],
                    env=msvc_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    cl_proc.returncode,
                    0,
                    msg=f"MSVC /W4 /WX failed:\nSTDOUT:\n{cl_proc.stdout}\nSTDERR:\n{cl_proc.stderr}",
                )

                rp_proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(run_profile_script),
                        "--profile",
                        str(prof_dir / "profile.json"),
                        "--image",
                        str(pe_path),
                        "--out",
                        str(tmp_path / "run_out"),
                        "--launches",
                        "3",
                    ],
                    env=msvc_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    rp_proc.returncode,
                    0,
                    msg=f"run_profile.py --launches 3 failed:\nSTDOUT:\n{rp_proc.stdout}\nSTDERR:\n{rp_proc.stderr}",
                )
            else:
                rp_proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(run_profile_script),
                        "--profile",
                        str(prof_dir / "profile.json"),
                        "--image",
                        str(pe_path),
                        "--out",
                        str(tmp_path / "run_out"),
                        "--emulate-only",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    rp_proc.returncode,
                    0,
                    msg=f"run_profile.py --emulate-only failed:\nSTDOUT:\n{rp_proc.stdout}\nSTDERR:\n{rp_proc.stderr}",
                )

    def test_pointer_cast_normalization_and_x64_widening(self) -> None:
        """Ghidra pointer-int casts, int-pointer casts, and `int in_ECX;` widen cleanly to x64."""
        pe_bytes, vas = _build_synthetic_pe32()
        raw_ptr_c = """
/* WARNING: Synthetic Ghidra pointer-cast test */
int __stdcall FUN_00401200(ushort *param_1, int param_2, byte *param_3, int *param_4)
{
    int in_ECX;
    ushort *puVar1;
    byte *pbVar2;
    byte *pbVar3;
    uint uVar4;
    puVar1 = (ushort *)((int)param_1 + param_2);
    pbVar2 = (byte *)*param_4;
    pbVar3 = (byte *)((byte)param_1[0] & 3);
    uVar4 = *(uint *)(in_ECX + 0x10);
    if (pbVar3 < (byte *)0x4) {
        *param_4 = (int)pbVar2 - (int)param_3;
        return (int)((uint)puVar1 - (uint)param_1) + (int)uVar4;
    }
    return (int)param_3[0];
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_ptr_giant.exe"
            pe_path.write_bytes(pe_bytes)

            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "program_name": pe_path.name,
                "image_sha256": gbg.sha256_hex(pe_bytes),
                "count": 1,
                "decompiled_count": 1,
                "failed_count": 0,
                "functions": [
                    {
                        "va": f"0x{vas['giant_leaf']:08x}",
                        "name": "FUN_00401200",
                        "signature": "int FUN_00401200(ushort *param_1, int param_2, byte *param_3, int *param_4)",
                        "calling_convention": "__stdcall",
                        "return_type": "int",
                        "decompiled_c": raw_ptr_c,
                        "callees": [],
                        "params": [
                            {"name": "param_1", "type": "ushort *", "storage": "Stack[0x4]:4"},
                            {"name": "param_2", "type": "int", "storage": "Stack[0x8]:4"},
                            {"name": "param_3", "type": "byte *", "storage": "Stack[0xc]:4"},
                            {"name": "param_4", "type": "int *", "storage": "Stack[0x10]:4"},
                        ],
                        "local_vars": [],
                        "size": vas["giant_leaf_size"],
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            prof_dir = tmp_path / "synth_ptr_giant_0"
            gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_ptr_giant_0",
            )
            hpp_path = prof_dir / "synth_ptr_giant_0.hpp"
            cpp_path = prof_dir / "synth_ptr_giant_0.cpp"

            hpp_text = hpp_path.read_text(encoding="utf-8")
            cpp_text = cpp_path.read_text(encoding="utf-8")
            # Implicit `int in_ECX;` must promote to pointer-sized `std::intptr_t`.
            self.assertIn("std::intptr_t in_ECX", hpp_text)
            # Pointer-to-int casts must widen to `std::intptr_t` / `std::uintptr_t`.
            self.assertIn("reinterpret_cast<std::intptr_t>(param_1)", cpp_text)
            self.assertIn("reinterpret_cast<std::uintptr_t>(puVar1)", cpp_text)
            # C-style pointer casts must use portable `ptr_cast<...>`.
            self.assertIn("win2win::ghidra_intrinsics::ptr_cast<std::uint16_t*>", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::ptr_cast<std::uint8_t*>(0x4)", cpp_text)

            # Gate 1: classify_widths.py must report 0 unknown types.
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: widen_x64.py must pass with 0 violations.
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": widen_x64.MANIFEST_SCHEMA,
                        "module": "synth_ptr_giant_0",
                        "sources": [str(hpp_path), str(cpp_path)],
                        "fixed_wire_structs": [],
                    }
                ),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))
            if widen_report["clang"]["available"]:
                self.assertTrue(widen_report["x64_syntax_check_passed"])

            # Gate 3: MSVC x64 /W4 /WX /O2 /std:c++20 compilation on widened output (when MSVC x64 available).
            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl_exe, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_ptr_giant_0.cpp"))
                obj_out = tmp_path / "synth_ptr_giant_0_x64.obj"
                cl_proc = subprocess.run(
                    [
                        cl_exe,
                        "/nologo",
                        "/c",
                        "/W4",
                        "/WX",
                        "/O2",
                        "/std:c++20",
                        "/EHsc",
                        f"/I{widened_cpp.parent}",
                        f"/Fo{obj_out}",
                        str(widened_cpp),
                    ],
                    env=env64,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    cl_proc.returncode,
                    0,
                    msg=f"MSVC x64 /W4 /WX failed:\nSTDOUT:\n{cl_proc.stdout}\nSTDERR:\n{cl_proc.stderr}",
                )
                self.assertTrue(obj_out.is_file())

    def test_ptr_like_int_param_float_bit_cast_and_ext_callee_stubs(self) -> None:
        """Integer-typed pointer params, float bit-casts, and bounded-call `func_0x...` stubs emit cleanly."""
        pe_bytes, vas = _build_synthetic_pe32()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_bc.exe"
            pe_path.write_bytes(pe_bytes)

            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [
                    {
                        "va": f"0x{vas['giant_caller']:08x}",
                        "size": 555,
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [
                            {"name": "param_1", "type": "int"},
                            {"name": "param_2", "type": "float"},
                        ],
                        "decompiled_c": (
                            f"uint FUN_{vas['giant_caller']:08x}(int param_1, float param_2) {{\n"
                            "  float fVar1;\n"
                            "  uint uVar2;\n"
                            "  fVar1 = *(float *)(param_1 + 0x10);\n"
                            "  uVar2 = (uint)(fVar1 + param_2) >> 0x1f;\n"
                            f"  uVar2 = uVar2 + func_0x{vas['small_helper']:08x}(param_1, uVar2);\n"
                            "  return uVar2;\n"
                            "}\n"
                        ),
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            prof_dir = tmp_path / "synth_bc_giant_0"
            gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_bc_giant_0",
                scratch_words=4096,
                zero_seed_scratch=True,
            )
            hpp_path = prof_dir / "synth_bc_giant_0.hpp"
            cpp_path = prof_dir / "synth_bc_giant_0.cpp"
            prof_json = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))

            hpp_text = hpp_path.read_text(encoding="utf-8")
            cpp_text = cpp_path.read_text(encoding="utf-8")

            # Integer param used as base of `ptr_cast` promotes to `std::intptr_t` & binds `scratch_buf`.
            self.assertIn("std::intptr_t param_1", hpp_text)
            self.assertEqual(prof_json["scenarios"][0]["calls"][0]["args"][0], "0x30000000")
            # Float bit-reinterpretation cast uses `f32_bits` (avoiding MSVC x86 ftol3/__except1).
            self.assertIn("win2win::ghidra_intrinsics::f32_bits(fVar1 + param_2)", cpp_text)
            # Bounded-call `func_0x...` emits deterministic stub + profile.json stub entry.
            stub_name = f"func_0x{vas['small_helper']:08x}"
            self.assertIn(f"inline std::uint32_t {stub_name}(...)", cpp_text)
            self.assertIn(stub_name, prof_json.get("stubs", {}))
            self.assertEqual(prof_json["stubs"][stub_name]["address"], f"0x{vas['small_helper']:08x}")
            self.assertEqual(prof_json["stubs"][stub_name]["stdcall_bytes"], 0)
            # 16KB zero-seeded scratch buffer.
            self.assertEqual(prof_json["buffers"]["scratch_buf"]["size"], "0x4000")
            self.assertEqual(prof_json["scenarios"][0]["memory_writes"], [])

            # classify_widths gate passes with 0 unknown on the emitted header.
            width_report = classify_widths.classify_files([hpp_path], include_dirs=[prof_dir])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

    def test_wave40b_pe_globals_float10_code_fn_multi_callee_and_x64_widening(self) -> None:
        """PE .data/.rdata globals, float10, SUB84/ABS/ROUND, code_fn_t, FUN_ stubs, ECX storage,
        1-hop ptr-alias promotion, array-ptr widening, and per-function scratch isolation."""
        pe_bytes_mut = bytearray(_build_synthetic_pe32()[0])
        _, vas = _build_synthetic_pe32()
        # Seed known constants into the .data section (file offset 0x200 + 0x2000 = 0x2200, VA 0x00403000):
        # 0x00403000: uint32_t 0xCAFEBABE
        # 0x00403004: float    2.5f (0x40200000)
        # 0x00403008: uint32_t 0x12345678
        data_file_off = 0x2200
        struct.pack_into("<I", pe_bytes_mut, data_file_off + 0, 0xCAFEBABE)
        struct.pack_into("<f", pe_bytes_mut, data_file_off + 4, 2.5)
        struct.pack_into("<I", pe_bytes_mut, data_file_off + 8, 0x12345678)
        pe_bytes = bytes(pe_bytes_mut)

        raw_c_fn1 = f"""
uint __thiscall FUN_{vas['giant_leaf']:08x}(int this_ptr, int param_1)
{{
    int iVar1;
    uint uVar2;
    float10 fVar3;
    float fVar4;
    ulonglong uVar5;
    int aiStack_10 [4];
    float *pfVar6;
    code *pcVar7;
    iVar1 = param_1;
    pfVar6 = (float *)(this_ptr + 0x10);
    fVar4 = fRam00403004 + (float)ABS(pfVar6[0]);
    fVar3 = (float10)ROUND(fVar4) + (float10)SQRT(fVar4);
    uVar5 = CONCAT44(uRam00403000, DAT_00403008);
    uVar2 = uVar5._4_4_ + uVar5._0_4_ + *(uint *)(iVar1 + 8);
    uVar2 = uVar2 + FUN_{vas['small_helper']:08x}(iVar1, uVar2);
    pcVar7 = *(code **)(this_ptr + 0x20);
    if (pcVar7 != (code *)0x0) {{
        uVar2 = uVar2 + (*pcVar7)(uVar2);
    }}
    if ((int)aiStack_10 < (int)(pfVar6 + -4)) {{
        return uVar2 + (uint)(int)fVar3;
    }}
    return uVar2;
}}
"""
        raw_c_fn2 = f"""
uint FUN_{vas['giant_caller']:08x}(uint *param_1)
{{
    uint uVar1;
    uVar1 = *param_1 + func_0x{vas['small_helper']:08x}(param_1);
    return uVar1;
}}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w40b.exe"
            pe_path.write_bytes(pe_bytes)

            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [
                    {
                        "va": f"0x{vas['giant_leaf']:08x}",
                        "size": vas["giant_leaf_size"],
                        "calling_convention": "__thiscall",
                        "return_type": "uint",
                        "params": [
                            {"name": "this_ptr", "type": "int", "storage": "ECX:4"},
                            {"name": "param_1", "type": "int", "storage": "Stack[0x4]:4"},
                        ],
                        "decompiled_c": raw_c_fn1,
                        "status": "ok",
                        "error": None,
                    },
                    {
                        "va": f"0x{vas['giant_caller']:08x}",
                        "size": 555,
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [
                            {"name": "param_1", "type": "uint *", "storage": "Stack[0x4]:4"},
                        ],
                        "decompiled_c": raw_c_fn2,
                        "status": "ok",
                        "error": None,
                    },
                ],
            }

            prof_dir = tmp_path / "synth_w40b_giant"
            summary = gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w40b_giant",
                scratch_words=4096,
                zero_seed_scratch=True,
            )
            self.assertEqual(summary["function_count"], 2)

            hpp_path = prof_dir / "synth_w40b_giant.hpp"
            cpp_path = prof_dir / "synth_w40b_giant.cpp"
            prof_json = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            hpp_text = hpp_path.read_text(encoding="utf-8")
            cpp_text = cpp_path.read_text(encoding="utf-8")

            # 1. PE global constants resolved cleanly from .data
            self.assertIn("static const std::uint32_t uRam00403000 = 0xcafebabeu;", cpp_text)
            self.assertIn("static const float fRam00403004 = win2win::ghidra_intrinsics::u32_to_f32(0x40200000u);", cpp_text)
            self.assertIn("static const std::uint32_t DAT_00403008 = 0x12345678u;", cpp_text)

            # 2. float10 -> double, ._4_4_ -> SUB84, ABS/ROUND/SQRT, code_fn_t, FUN_ & func_0x stubs
            self.assertNotIn("float10", cpp_text)
            self.assertIn("double fVar3 = {};", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::SUB84(uVar5, 4u)", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::ROUND(fVar4)", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::SQRT(fVar4)", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::code_fn_t pcVar7 = {};", cpp_text)
            self.assertIn(f"FUN_{vas['small_helper']:08x}", prof_json.get("stubs", {}))
            self.assertIn(f"func_0x{vas['small_helper']:08x}", prof_json.get("stubs", {}))

            # 3. ECX:4 register param recovery & 1-hop pointer-alias promotion
            self.assertIn("std::intptr_t this_ptr", hpp_text)
            self.assertIn("std::intptr_t param_1", hpp_text)
            call0 = prof_json["scenarios"][0]["calls"][0]
            call1 = prof_json["scenarios"][0]["calls"][1]
            # ECX param is passed via call_obj["ecx"], NOT pushed onto stack args; param_1 gets scratch_buf.
            self.assertEqual(call0["ecx"], "0x30000000")
            self.assertEqual(call0["args"], ["0x30000000"])
            # Per-function scratch isolation: second function gets 0x30004000, buffer is 2 * 0x4000 = 0x8000.
            self.assertEqual(call1["args"], ["0x30004000"])
            self.assertEqual(prof_json["buffers"]["scratch_buf"]["size"], "0x8000")

            # 4. Local-array pointer-to-int and pointer-arithmetic widening
            self.assertIn("reinterpret_cast<std::intptr_t>(aiStack_10)", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::to_intptr(pfVar6 + -4)", cpp_text)

            # 5. Gate: classify_widths 0 unknown
            width_report = classify_widths.classify_files([hpp_path], include_dirs=[prof_dir])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # 6. Gate: widen_x64 passes with 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w40b_giant",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))
            if widen_report["clang"]["available"]:
                self.assertTrue(widen_report["x64_syntax_check_passed"])

            # 7. Gate: MSVC x64 /W4 /WX /O2 compiles cleanly (when available)
            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl_exe, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w40b_giant.cpp"))
                obj_out = tmp_path / "synth_w40b_giant_x64.obj"
                cl_proc = subprocess.run(
                    [
                        cl_exe, "/nologo", "/c", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc",
                        f"/I{widened_cpp.parent}", f"/Fo{obj_out}", str(widened_cpp),
                    ],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(
                    cl_proc.returncode, 0,
                    msg=f"MSVC x64 /W4 /WX /O2 failed:\nSTDOUT:\n{cl_proc.stdout}\nSTDERR:\n{cl_proc.stderr}",
                )

    def test_multithreaded_ghidra_command_args_and_dat_global_resolution(self) -> None:
        """Verify --threads arg passing, ExportGiantDecomp.java thread pool, and DAT_ global resolution."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            proj_dir = tmp_path / "proj"
            proj_dir.mkdir()
            headless = tmp_path / "analyzeHeadless.bat"
            image = tmp_path / "target.exe"
            va_list = tmp_path / "manifest.json"
            out_json = tmp_path / "decomp.json"

            # Default threads=8 is passed as args[3] after per_func_timeout.
            cmd_default, _ = gbg.build_ghidra_command(
                headless=headless,
                project_dir=proj_dir,
                project_name="target-giant-mt",
                image_path=image,
                va_list_path=va_list,
                output_json_path=out_json,
                per_func_timeout=20,
            )
            script_idx = cmd_default.index("ExportGiantDecomp.java")
            self.assertEqual(cmd_default[script_idx + 3], "20")
            self.assertEqual(cmd_default[script_idx + 4], "8")

            # Explicit threads=6 overrides default.
            cmd_six, _ = gbg.build_ghidra_command(
                headless=headless,
                project_dir=proj_dir,
                project_name="target-giant-mt",
                image_path=image,
                va_list_path=va_list,
                output_json_path=out_json,
                per_func_timeout=15,
                threads=6,
            )
            script_idx6 = cmd_six.index("ExportGiantDecomp.java")
            self.assertEqual(cmd_six[script_idx6 + 3], "15")
            self.assertEqual(cmd_six[script_idx6 + 4], "6")

        # Verify ExportGiantDecomp.java implements ThreadLocal<DecompInterface> pool & cleanup.
        java_src = (gbg.GHIDRA_SCRIPTS_DIR / "ExportGiantDecomp.java").read_text(encoding="utf-8")
        self.assertIn("Executors.newFixedThreadPool", java_src)
        self.assertIn("ThreadLocal<DecompInterface>", java_src)
        self.assertIn("WIN2WIN_GHIDRA_THREADS", java_src)
        self.assertIn("d.dispose()", java_src)

        # Verify DAT_ / _DAT_ / UNK_ global resolution:
        # read-only float & uint32_t resolve, pure address-taken UNK_/&DAT_ materialize 64B PE buffers,
        # and written DAT_ globals are skipped.
        pe_bytes_mut = bytearray(_build_synthetic_pe32()[0])
        data_file_off = 0x2200
        struct.pack_into("<I", pe_bytes_mut, data_file_off + 0, 0xDEADBEEF)
        struct.pack_into("<f", pe_bytes_mut, data_file_off + 4, 3.5)
        struct.pack_into("<I", pe_bytes_mut, data_file_off + 8, 0x11112222)
        struct.pack_into("<I", pe_bytes_mut, data_file_off + 12, 0x33334444)
        pe = gbg.pefile.PE(data=bytes(pe_bytes_mut), fast_load=True)
        try:
            body = (
                "    std::uint32_t u = DAT_00403000;\n"
                "    float fVar1 = _DAT_00403004 + 1.0f;\n"
                "    DAT_00403008 = u;\n"
                "    void* p = &DAT_0040300c;\n"
                "    void* q = &UNK_00403000;\n"
            )
            globals_map: dict[str, str] = {}
            mutable_map: dict[str, tuple[str, str]] = {}
            gbg.resolve_pe_data_globals(body, pe, pe.OPTIONAL_HEADER.ImageBase, globals_map, mutable_map)
            self.assertIn("DAT_00403000", globals_map)
            self.assertIn("0xdeadbeefu", globals_map["DAT_00403000"])
            self.assertIn("_DAT_00403004", globals_map)
            self.assertIn("static const float _DAT_00403004", globals_map["_DAT_00403004"])
            # Written DAT_00403008 is now emitted as a mutable static global + tracked for per-scenario reset.
            self.assertIn("DAT_00403008", globals_map)
            self.assertIn("static std::uint32_t DAT_00403008 = 0x11112222u;", globals_map["DAT_00403008"])
            self.assertNotIn("static const", globals_map["DAT_00403008"])
            self.assertIn("DAT_00403008", mutable_map)
            self.assertIn("DAT_0040300c", globals_map)
            self.assertIn("static std::uint8_t DAT_0040300c_buf[64]", globals_map["DAT_0040300c"])
            self.assertIn("static std::uint8_t& DAT_0040300c = DAT_0040300c_buf[0];", globals_map["DAT_0040300c"])
            self.assertIn("UNK_00403000", globals_map)
            self.assertIn("static std::uint8_t UNK_00403000_buf[64] = {0xefu, 0xbeu, 0xadu, 0xdeu", globals_map["UNK_00403000"])
        finally:
            pe.close()

    def test_raised_defaults_and_offline_from_cache_emission_without_ghidra(self) -> None:
        """Verify raised caps (1 MiB, 120s, 4096 words) and offline --decomp-cache / --from-cache without invoking Ghidra."""
        self.assertEqual(gbg.DEFAULT_MAX_SIZE, 1048576)
        self.assertEqual(gbg.DEFAULT_PER_FUNC_TIMEOUT, 120)
        self.assertEqual(gbg.DEFAULT_SCRATCH_WORDS, 4096)

        pe_bytes, vas = _build_synthetic_pe32()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_cache.exe"
            pe_path.write_bytes(pe_bytes)
            cache_path = tmp_path / "giant_cache.json"

            # 1. Verify default per_func_timeout=120 in build_ghidra_command.
            proj_dir = tmp_path / "proj"
            proj_dir.mkdir()
            cmd_def, _ = gbg.build_ghidra_command(
                headless=tmp_path / "analyzeHeadless.bat",
                project_dir=proj_dir,
                project_name="synth-giant",
                image_path=pe_path,
                va_list_path=tmp_path / "vas.json",
                output_json_path=tmp_path / "out.json",
            )
            script_idx = cmd_def.index("ExportGiantDecomp.java")
            self.assertEqual(cmd_def[script_idx + 3], "120")

            # 2. Persist & merge a VA-keyed cache on disk, ensuring failed re-merge never clobbers ok.
            va_hex = f"0x{vas['giant_leaf']:08x}"
            batch_ok = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-cache-test",
                "program_name": pe_path.name,
                "image_sha256": gbg.sha256_hex(pe_bytes),
                "functions": [
                    {
                        "va": va_hex,
                        "name": f"FUN_{vas['giant_leaf']:08x}",
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [
                            {"name": "param_1", "type": "uint", "storage": "Stack[0x4]:4"},
                            {"name": "param_2", "type": "uint", "storage": "Stack[0x8]:4"},
                        ],
                        "decompiled_c": (
                            f"uint FUN_{vas['giant_leaf']:08x}(uint param_1, uint param_2) {{\n"
                            "    return (param_1 ^ 0x13579bdfu) + param_2;\n"
                            "}\n"
                        ),
                        "size": vas["giant_leaf_size"],
                        "status": "ok",
                        "error": None,
                    }
                ],
            }
            merged1 = gbg.merge_decomp_cache(cache_path, batch_ok)
            self.assertEqual(merged1["schema"], gbg.CACHE_SCHEMA)
            self.assertEqual(merged1["decompiled_count"], 1)
            self.assertIn(va_hex, merged1["functions"])

            batch_fail = {
                "schema": gbg.DECOMP_SCHEMA,
                "functions": [
                    {"va": va_hex, "status": "error", "decompiled_c": "", "error": "timeout"},
                ],
            }
            merged2 = gbg.merge_decomp_cache(cache_path, batch_fail)
            self.assertEqual(merged2["decompiled_count"], 1)
            self.assertEqual(merged2["functions"][va_hex]["status"], "ok")

            # 3. Offline CLI `--emit-from-decomp --from-cache` and `--run-ghidra --from-cache`
            #    must NEVER invoke Java/Ghidra (`subprocess.run`).
            orig_subproc_run = gbg.subprocess.run

            def _forbid_ghidra(*_args: object, **_kwargs: object) -> object:
                raise AssertionError("subprocess.run (Ghidra) must NOT be invoked when using --from-cache!")

            gbg.subprocess.run = _forbid_ghidra  # type: ignore[assignment]
            try:
                out_dir = tmp_path / "offline_prof"
                rc = gbg.main([
                    "--emit-from-decomp",
                    "--image", str(pe_path),
                    "--from-cache", str(cache_path),
                    "--out-dir", str(out_dir),
                    "--profile-name", "offline_cache_giant",
                ])
                self.assertEqual(rc, 0)
                self.assertTrue((out_dir / "profile.json").is_file())
                self.assertTrue((out_dir / "offline_cache_giant.hpp").is_file())
                self.assertTrue((out_dir / "offline_cache_giant.cpp").is_file())
                prof_json = json.loads((out_dir / "profile.json").read_text(encoding="utf-8"))
                self.assertEqual(prof_json["metadata"]["function_count"], 1)
                # Default scratch_words=4096 -> 16 KiB (0x4000) per function.
                self.assertEqual(prof_json["buffers"]["scratch_buf"]["size"], "0x4000")

                # Also verify `run_ghidra_batch` with `--decomp-cache` full hit skips Ghidra completely.
                va_list_path = tmp_path / "req_vas.json"
                va_list_path.write_text(json.dumps([va_hex]), encoding="utf-8")
                out_decomp = tmp_path / "hit_decomp.json"
                rep, mode = gbg.run_ghidra_batch(
                    pe_path,
                    va_list_path,
                    out_decomp,
                    project_dir=proj_dir,
                    decomp_cache_path=cache_path,
                )
                self.assertEqual(mode, "cache")
                self.assertEqual(rep["decompiled_count"], 1)
                self.assertTrue(out_decomp.is_file())

                # Also verify CLI `--run-ghidra --from-cache` skips Ghidra completely.
                out_decomp2 = tmp_path / "from_cache_decomp.json"
                rc2 = gbg.main([
                    "--run-ghidra",
                    "--image", str(pe_path),
                    "--from-cache", str(cache_path),
                    "--va-list", str(va_list_path),
                    "--out", str(out_decomp2),
                ])
                self.assertEqual(rc2, 0)
                self.assertTrue(out_decomp2.is_file())
                rep2 = json.loads(out_decomp2.read_text(encoding="utf-8"))
                self.assertEqual(rep2["decompiled_count"], 1)
            finally:
                gbg.subprocess.run = orig_subproc_run

    def test_wave43c_normalizer_yield_fixes_and_x64_widening(self) -> None:
        """Wave 43C fixes: pointer local zero-init, nested scalar+ptr casts, LOCK/UNLOCK,
        partial-arg memmove, C++20 string literal const_cast, ptr-to-int & mismatched-ptr stores,
        (float)ptr reinterpretation, and stack0x backing buffers."""
        pe_bytes, vas = _build_synthetic_pe32()
        raw_c = f"""
uint FUN_{vas['giant_leaf']:08x}(uint *param_1, float *param_2)
{{
    int *unaff_EDI;
    uint *puVar1;
    char *pcVar2;
    int *piVar3;
    float fVar4;
    uint uVar5;
    puVar1 = param_1;
    piVar3 = (int *)(uint)puVar1;
    pcVar2 = "SYNTH_LITERAL";
    pcVar2 = &stack0x00000010;
    piVar3 = puVar1;
    *puVar1 = puVar1 + 2;
    puVar1[1] = &stack0x00000010;
    fVar4 = (float)param_2;
    LOCK();
    uVar5 = (uint)unaff_EDI + (uint)piVar3 + (uint)pcVar2 + (uint)(int)fVar4;
    UNLOCK();
    memmove();
    memmove(puVar1, piVar3);
    return uVar5;
}}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w43c.exe"
            pe_path.write_bytes(pe_bytes)
            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [
                    {
                        "va": f"0x{vas['giant_leaf']:08x}",
                        "size": vas["giant_leaf_size"],
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [
                            {"name": "param_1", "type": "uint *", "storage": "Stack[0x4]:4"},
                            {"name": "param_2", "type": "float *", "storage": "Stack[0x8]:4"},
                        ],
                        "decompiled_c": raw_c,
                        "status": "ok",
                        "error": None,
                    }
                ],
            }
            prof_dir = tmp_path / "synth_w43c_giant"
            summary = gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w43c_giant",
            )
            self.assertEqual(summary["function_count"], 1)
            hpp_path = prof_dir / "synth_w43c_giant.hpp"
            cpp_path = prof_dir / "synth_w43c_giant.cpp"
            cpp_text = cpp_path.read_text(encoding="utf-8")

            # Verify every Wave 43C normalizer transformation.
            self.assertIn("std::int32_t *unaff_EDI = {};", cpp_text)
            self.assertIn("std::uint8_t stack0x00000010_buf[64] = {};", cpp_text)
            self.assertIn('const_cast<char*>("SYNTH_LITERAL")', cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::LOCK();", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::UNLOCK();", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::to_u32(puVar1 + 2);", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::ptr_cast<char*>(&stack0x00000010);", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::ptr_cast<std::int32_t*>(puVar1);", cpp_text)
            self.assertIn(
                "win2win::ghidra_intrinsics::u32_to_f32(win2win::ghidra_intrinsics::to_u32(param_2))",
                cpp_text,
            )

            # Gate 1: classify_widths 0 unknown
            width_report = classify_widths.classify_files([hpp_path], include_dirs=[prof_dir])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: widen_x64 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w43c_giant",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            # Gate 3: MSVC x86 /W4 /WX and MSVC x64 /W4 /WX /O2
            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                cl32 = shutil.which("cl.exe", path=msvc32.get("Path") or msvc32.get("PATH"))
                if cl32:
                    p32 = subprocess.run(
                        [cl32, "/nologo", "/c", "/W4", "/WX", "/std:c++20", "/EHsc",
                         f"/Fo{tmp_path / 'w43c_x86.obj'}", str(cpp_path)],
                        env=msvc32, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(p32.returncode, 0, msg=f"MSVC x86 failed:\n{p32.stdout}\n{p32.stderr}")

            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl64, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w43c_giant.cpp"))
                p64 = subprocess.run(
                    [cl64, "/nologo", "/c", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc",
                     f"/I{widened_cpp.parent}", f"/Fo{tmp_path / 'w43c_x64.obj'}", str(widened_cpp)],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(p64.returncode, 0, msg=f"MSVC x64 failed:\n{p64.stdout}\n{p64.stderr}")

    def test_wave45a_harness_ptr_chase_vtable_chkstk_float_abi(self) -> None:
        """Wave 45A harness fixes: x86 ptr-chase & vtable stubbing, __chkstk, float/double ABI, headroom, and ptr-ret."""
        pe_bytes, vas = _build_synthetic_pe32()
        # 1. Unit-test _x86_discover_ptr_fields on synthetic x86 code:
        #    mov eax, [ecx + 0x10]     ; 8b 41 10  (hop1 at 0x10)
        #    mov edx, [eax + 0x08]     ; 8b 50 08  (hop2 at 0x08)
        #    mov eax, [edx]            ; 8b 02     (deref hop2)
        #    mov eax, [ecx]            ; 8b 01     (vptr at 0x00)
        #    push 1                    ; 6a 01     (1 arg = 4 bytes)
        #    call dword ptr [eax + 4]  ; ff 50 04  (vtable call at +4, stdcall_bytes=4)
        #    ret                       ; c3
        synth_x86 = (
            b"\x8b\x41\x10"
            b"\x8b\x50\x08"
            b"\x8b\x02"
            b"\x8b\x01"
            b"\x6a\x01"
            b"\xff\x50\x04"
            b"\xc3"
        )
        self.assertTrue(gbg._detect_live_in_ecx(synth_x86, 0x00401000))
        h1, h2, ptr_args, vt_calls = gbg._x86_discover_ptr_fields(
            synth_x86, 0x00401000, has_ecx_ptr=True, ptr_stack_arg_indices=set()
        )
        self.assertIn(0x10, h1)
        self.assertIn(0x0, h1)
        self.assertIn(0x8, h2)
        self.assertEqual(ptr_args, set())
        self.assertEqual(vt_calls, [(0x0, 0x4, 4)])

        # 2. Unit-test _needs_extended_stack on `mov eax, 0x2000; call ...`
        chkstk_caller = b"\xb8\x00\x20\x00\x00\xe8\x00\x00\x00\x00\x8b\xd9\xc3"
        self.assertTrue(gbg._needs_extended_stack(chkstk_caller, 0x00401000))
        self.assertTrue(gbg._detect_live_in_ecx(chkstk_caller, 0x00401000))

        # 3. End-to-end profile emission: float/double args, ptr-ret extraction, headroom, header-only ROUND/ABS,
        #    pointer-returning callee stub, and 1st/2nd-hop ptr seeding.
        raw_c = f"""
float * FUN_{vas['giant_caller']:08x}(float param_1, double param_2)
{{
    int *in_ECX;
    int *piVar1;
    float *pfVar2;
    float fVar3;
    piVar1 = *(int **)((int)in_ECX + 0x10);
    pfVar2 = (float *)FUN_{vas['small_helper']:08x}(piVar1);
    fVar3 = ROUND(ABS(param_1)) + (float)param_2;
    *pfVar2 = fVar3;
    return (float *)in_ECX;
}}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w45a.exe"
            pe_path.write_bytes(pe_bytes)
            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [
                    {
                        "va": f"0x{vas['giant_caller']:08x}",
                        "size": 555,
                        "calling_convention": "__thiscall",
                        "return_type": "float *",
                        "params": [
                            {"name": "param_1", "type": "float", "storage": "Stack[0x4]:4"},
                            {"name": "param_2", "type": "double", "storage": "Stack[0x8]:8"},
                        ],
                        "decompiled_c": raw_c,
                        "status": "ok",
                        "error": None,
                    }
                ],
            }
            prof_dir = tmp_path / "synth_w45a_giant"
            summary = gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w45a_giant",
                zero_seed_scratch=True,
            )
            self.assertEqual(summary["function_count"], 1)
            prof = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            cpp_text = (prof_dir / "synth_w45a_giant.cpp").read_text(encoding="utf-8")
            fix_text = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")

            # Negative headroom buffer mapped at 0x2ffff000
            self.assertIn("scratch_headroom", prof["buffers"])
            self.assertEqual(prof["buffers"]["scratch_headroom"]["va"], "0x2ffff000")
            # Pointer-returning callee stub returns 0x2fffe000 & maps stub_ret_buf
            self.assertIn("stub_ret_buf", prof["buffers"])
            stub_key = f"FUN_{vas['small_helper']:08x}"
            self.assertEqual(prof["stubs"][stub_key]["return"], "0x2fffe000")
            self.assertIn("g_stub_ret_buf", cpp_text)
            # Float/double ABI encoding in scenario_0 args: 1.0f = 0x3f800000, 2.0 = (0x00000000, 0x40000000)
            sc0_args = prof["scenarios"][0]["calls"][0]["args"]
            self.assertEqual(sc0_args[0], "0x3f800000")
            self.assertEqual(sc0_args[1], "0x00000000")
            self.assertEqual(sc0_args[2], "0x40000000")
            # Pointer-returning function uses buffer_u32 extraction instead of raw call_return
            self.assertEqual(prof["extract"][0]["kind"], "buffer_u32")
            # 1st-hop pointer field at +0x10 seeded in both Unicorn and fixture_entry.cpp
            self.assertTrue(
                any(mw["va"] == "0x30000010" and mw["value"] == "0x30001000" for mw in prof["scenarios"][0]["memory_writes"])
            )
            self.assertIn("g_scratch[4u] = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_scratch + 1024u));", fix_text)
            # Header-only ROUND/ABS have no std::nearbyint / std::fabs CRT calls
            self.assertNotIn("std::nearbyint", cpp_text)
            self.assertNotIn("std::fabs", cpp_text)

            # Gate 1 & 2: classify_widths + widen_x64
            hpp_path = prof_dir / "synth_w45a_giant.hpp"
            cpp_path = prof_dir / "synth_w45a_giant.cpp"
            width_report = classify_widths.classify_files([hpp_path], include_dirs=[prof_dir])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w45a_giant",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

    def test_wave46c_hop3_vtable2_stub_ret_acyclic_and_pe_ptr_target(self) -> None:
        """Wave 46C fixes: early-ret CFG continuity, 3-hop & 2nd-hop vtable stubbing, prologue-push
        stdcall exclusion, stub_ret_buf 2-level+vtable seeding, acyclic fallback, and PE ptr-target pages."""
        pe_bytes, vas = _build_synthetic_pe32()

        # 1. Synthetic x86 with:
        #    - prologue callee-saved pushes (`push ebx; push esi`) before a 0-arg vtable call
        #    - early-exit `je +2; ret` followed by 3-hop pointer chase + 2nd-hop vtable call
        #    - pointer-returning direct call whose `eax` is dereferenced at +0x0 and called via vtable +0xC
        synth_x86 = (
            b"\x53"                  # push ebx  (prologue save - must NOT count as stdcall arg!)
            b"\x56"                  # push esi  (prologue save)
            b"\x8b\xf1"              # mov esi, ecx          (save `this` in callee-saved esi!)
            b"\x8b\x11"              # mov edx, [ecx]        (HOP1(0))
            b"\xff\x52\x14"          # call [edx + 0x14]     (0-arg vtable call! stdcall_bytes=0)
            b"\x74\x01"              # je +1 (skip early ret)
            b"\xc3"                  # ret   (early exit - must NOT stop discovery!)
            b"\x8b\x46\x04"          # mov eax, [esi + 4]    (HOP1(4))
            b"\x8b\x50\x00"          # mov edx, [eax]        (HOP2(4, 0))
            b"\x8b\x72\x08"          # mov esi, [edx + 8]    (HOP3(4, 0, 8))
            b"\x8b\x1e"              # mov ebx, [esi]        (deref HOP3 -> hop3_offsets includes 8!)
            b"\xff\x52\x0c"          # call [edx + 0x0c]     (2nd-hop vtable call at +0x0c!)
            b"\xe8\x00\x00\x00\x00"  # call next_va          (direct call whose eax is dereferenced!)
            b"\x8b\x10"              # mov edx, [eax]        (STUB_H1(0))
            b"\xff\x52\x0c"          # call [edx + 0x0c]     (vtable call on stub_ret_buf!)
            b"\x5e\x5b\xc3"          # pop esi; pop ebx; ret
        )
        ext: dict[str, object] = {}
        h1, h2, ptr_args, vt_calls = gbg._x86_discover_ptr_fields(
            synth_x86,
            0x00401000,
            has_ecx_ptr=True,
            ptr_stack_arg_indices=set(),
            out_ext=ext,
        )
        # Prologue `push ebx; push esi` must NOT inflate vtable call stdcall_bytes!
        self.assertEqual(vt_calls, [(0x0, 0x14, 0)])
        self.assertIn(0x4, h1)
        self.assertIn(0x0, h2)
        self.assertIn(0x8, ext["hop3_offsets"])
        self.assertEqual(ext["hop2_vtable_calls"], [(0xC, 0)])
        self.assertIn(0x0, ext["stub_ret_hop1"])
        self.assertEqual(ext["stub_ret_vtable_calls"], [(0xC, 0)])
        self.assertTrue(bool(ext["discovered_ptr_ret_vas"]))

        # 2. End-to-end emission with `acyclic_ptr_seed=True` + stub_ret_buf seeding + all static gates.
        raw_c = f"""
uint FUN_{vas['giant_caller']:08x}(int *param_1)
{{
    int *piVar1;
    piVar1 = (int *)FUN_{vas['small_helper']:08x}(param_1);
    return (uint)(*piVar1 + *param_1);
}}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w46c.exe"
            pe_path.write_bytes(pe_bytes)
            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [
                    {
                        "va": f"0x{vas['giant_caller']:08x}",
                        "size": 555,
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [
                            {"name": "param_1", "type": "int *", "storage": "Stack[0x4]:4"},
                        ],
                        "decompiled_c": raw_c,
                        "status": "ok",
                        "error": None,
                    }
                ],
            }
            prof_dir = tmp_path / "synth_w46c_giant"
            summary = gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w46c_giant",
                zero_seed_scratch=True,
                acyclic_ptr_seed=True,
            )
            self.assertEqual(summary["function_count"], 1)
            prof = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            cpp_text = (prof_dir / "synth_w46c_giant.cpp").read_text(encoding="utf-8")
            fix_text = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")

            # Verify acyclic 2-level L0->L1->L2->NULL seeds in both profile.json and fixture_entry.cpp
            mws = prof["scenarios"][0]["memory_writes"]
            self.assertTrue(any(mw["va"] == "0x30000000" and mw["value"] == "0x30001000" for mw in mws))
            self.assertTrue(any(mw["va"] == "0x30001000" and mw["value"] == "0x30002000" for mw in mws))
            self.assertIn("g_scratch[base_w + w] = l1;", fix_text)
            self.assertIn("g_scratch[base_w + 1024u + w] = l2;", fix_text)
            # Verify stub_ret_buf reset hook in both .cpp and fixture_entry.cpp
            self.assertIn("win2win_reset_stub_ret_buf", cpp_text)
            self.assertIn("win2win_reset_stub_ret_buf();", fix_text)

            # Gate 1: classify_widths 0 unknown
            hpp_path = prof_dir / "synth_w46c_giant.hpp"
            cpp_path = prof_dir / "synth_w46c_giant.cpp"
            width_report = classify_widths.classify_files([hpp_path], include_dirs=[prof_dir])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: widen_x64 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w46c_giant",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            # Gate 3: MSVC x86 /W4 /WX and MSVC x64 /W4 /WX /O2
            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                cl32 = shutil.which("cl.exe", path=msvc32.get("Path") or msvc32.get("PATH"))
                if cl32:
                    p32 = subprocess.run(
                        [cl32, "/nologo", "/c", "/W4", "/WX", "/std:c++20", "/EHsc",
                         f"/Fo{tmp_path / 'w46c_x86.obj'}", str(cpp_path)],
                        env=msvc32, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(p32.returncode, 0, msg=f"MSVC x86 failed:\n{p32.stdout}\n{p32.stderr}")

            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl64, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w46c_giant.cpp"))
                p64 = subprocess.run(
                    [cl64, "/nologo", "/c", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc",
                     f"/I{widened_cpp.parent}", f"/Fo{tmp_path / 'w46c_x64.obj'}", str(widened_cpp)],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(p64.returncode, 0, msg=f"MSVC x64 failed:\n{p64.stdout}\n{p64.stderr}")

    def test_wave47b_lazy_page_discovery_and_mutable_dat_global_parity(self) -> None:
        """Wave 47B: UC_HOOK_MEM_UNMAPPED lazy PE-page/BSS discovery + mutable DAT_ global reset & parity."""
        # Build a synthetic PE32 with a 3-page .data section:
        #   page 0 (VA 0x00403000): raw-backed, holds DAT_00403008 = 0x10000000 (mutable global)
        #   page 1 (VA 0x00404000): raw-backed, holds hidden constant 0x5A5A5A5A at 0x00404000
        #                           (accessed via computed 0x00403000 + 0x1000 so static scan misses it!)
        #   page 2 (VA 0x00405000): .bss virtual tail (beyond SizeOfRawData = 0x1200)
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x1000
        data_raw_size = 0x1200
        data_virt_size = 0x3000

        text = bytearray(b"\xcc" * text_size)
        fn_off = 0x100
        fn_va = image_base + 0x1000 + fn_off

        # x86-32 cdecl function:
        #   mov eax, [esp+4]          ; 8b 44 24 04  (param_1)
        #   add [0x00403008], eax     ; 01 05 08 30 40 00  (mutate DAT_00403008!)
        #   mov ecx, 0x00403000       ; b9 00 30 40 00
        #   add ecx, 0x1000           ; 81 c1 00 10 00 00  (computed VA 0x00404000 - hidden from static scan!)
        #   mov edx, [ecx]            ; 8b 11              (reads 0x5A5A5A5A -> faults without lazy probe!)
        #   add ecx, 0x1000           ; 81 c1 00 10 00 00  (computed VA 0x00405000 - .bss page!)
        #   mov eax, [ecx]            ; 8b 01              (reads 0 from .bss -> faults without lazy probe!)
        #   add eax, edx              ; 01 d0
        #   add eax, [0x00403008]     ; 03 05 08 30 40 00
        #   ret                       ; c3
        fn_code = (
            b"\x8b\x44\x24\x04"
            b"\x01\x05\x08\x30\x40\x00"
            b"\xb9\x00\x30\x40\x00"
            b"\x81\xc1\x00\x10\x00\x00"
            b"\x8b\x11"
            b"\x81\xc1\x00\x10\x00\x00"
            b"\x8b\x01"
            b"\x01\xd0"
            b"\x03\x05\x08\x30\x40\x00"
            b"\xc3"
        )
        text[fn_off : fn_off + len(fn_code)] = fn_code

        data_sec = bytearray(data_raw_size)
        struct.pack_into("<I", data_sec, 0x0008, 0x10000000)  # DAT_00403008 initial value
        struct.pack_into("<I", data_sec, 0x1000, 0x5A5A5A5A)  # hidden page 1 constant at 0x00404000

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, data_raw_size, 0,
            0x1000, 0x1000, 0x2000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x6000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def _sec(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack(
                "<8sIIIIIIHHI",
                name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars,
            )

        sec_headers = (
            _sec(b".text", text_size, 0x1000, text_size, 0x200, 0x60000020)
            + _sec(b".data", data_virt_size, 0x3000, data_raw_size, 0x200 + text_size, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + data_sec)

        raw_c = f"""
uint FUN_{fn_va:08x}(uint param_1)
{{
    DAT_00403008 = DAT_00403008 + param_1;
    return DAT_00403008 + 0x5a5a5a5au;
}}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w47b.exe"
            pe_path.write_bytes(pe_bytes)

            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [
                    {
                        "va": f"0x{fn_va:08x}",
                        "size": len(fn_code),
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [
                            {"name": "param_1", "type": "uint", "storage": "Stack[0x4]:4"},
                        ],
                        "decompiled_c": raw_c,
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            # 1. Without lazy_page_probe, Unicorn emulation fails on the computed 0x00404000 page.
            prof_no_lazy = tmp_path / "synth_w47b_nolazy"
            gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_no_lazy,
                profile_name="synth_w47b_nolazy",
                zero_seed_scratch=True,
                lazy_page_probe=False,
            )
            import run_profile as rp
            pe_obj = gbg.pefile.PE(data=pe_bytes, fast_load=True)
            try:
                prof_raw = json.loads((prof_no_lazy / "profile.json").read_text(encoding="utf-8"))
                with self.assertRaises(Exception) as ctx:
                    rp.emulate_scenario(pe_obj, prof_raw, prof_raw["scenarios"][0])
                self.assertIn("UC_ERR_READ_UNMAPPED", str(ctx.exception))
            finally:
                pe_obj.close()

            # 2. With lazy_page_probe=True, both hidden PE .data page (0x00404000) and .bss page (0x00405000)
            #    are auto-discovered and merged, AND mutable DAT_00403008 resets per scenario!
            prof_dir = tmp_path / "synth_w47b_giant"
            summary = gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w47b_giant",
                zero_seed_scratch=True,
                lazy_page_probe=True,
            )
            self.assertEqual(summary["function_count"], 1)
            self.assertEqual(summary["lazy_pages_discovered"], 2)
            self.assertEqual(summary["mutable_pe_global_count"], 1)

            prof = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            cpp_text = (prof_dir / "synth_w47b_giant.cpp").read_text(encoding="utf-8")
            fix_text = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")

            # Verify mutable DAT_00403008 + per-scenario reset hook
            self.assertIn("static std::uint32_t DAT_00403008 = 0x10000000u;", cpp_text)
            self.assertIn("namespace win2win::recovered::profile_synth_w47b_giant {", cpp_text)
            self.assertIn("void __cdecl win2win_reset_pe_globals() noexcept", cpp_text)
            self.assertNotIn('extern "C" void __cdecl win2win_reset_pe_globals() noexcept', cpp_text)
            self.assertIn("DAT_00403008 = 0x10000000u;", cpp_text)
            self.assertIn("win2win_reset_pe_globals();", fix_text)

            # Verify lazy-discovered PE .data page (0x00404000) and .bss page (0x00405000)
            data_ranges = [
                (gbg.parse_va(s["start"]), gbg.parse_va(s["end"]))
                for s in prof.get("data_regions", {}).values()
            ]
            self.assertTrue(any(lo <= 0x00404000 < hi for lo, hi in data_ranges), msg=str(data_ranges))
            self.assertTrue(
                any(gbg.parse_va(b["va"]) == 0x00405000 for b in prof.get("buffers", {}).values()),
                msg=str(prof.get("buffers")),
            )

            # Gate 1: classify_widths 0 unknown
            hpp_path = prof_dir / "synth_w47b_giant.hpp"
            cpp_path = prof_dir / "synth_w47b_giant.cpp"
            width_report = classify_widths.classify_files([hpp_path], include_dirs=[prof_dir])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: widen_x64 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w47b_giant",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            # Gate 3: Real MSVC x86 /W4 /WX + run_profile.py --launches 3 (full 3-scenario parity!)
            msvc32 = _find_msvc_x86_env()
            run_profile_script = SRC_RECON_DIR / "run_profile.py"
            if msvc32 is not None:
                rp_proc = subprocess.run(
                    [
                        sys.executable, "-B", str(run_profile_script),
                        "--profile", str(prof_dir / "profile.json"),
                        "--image", str(pe_path),
                        "--out", str(tmp_path / "run_out_w47b"),
                        "--launches", "3",
                    ],
                    env=msvc32, capture_output=True, text=True, check=False,
                )
                self.assertEqual(
                    rp_proc.returncode, 0,
                    msg=f"run_profile.py --launches 3 failed:\nSTDOUT:\n{rp_proc.stdout}\nSTDERR:\n{rp_proc.stderr}",
                )
            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl64, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w47b_giant.cpp"))
                p64 = subprocess.run(
                    [cl64, "/nologo", "/c", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc",
                     f"/I{widened_cpp.parent}", f"/Fo{tmp_path / 'w47b_x64.obj'}", str(widened_cpp)],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(p64.returncode, 0, msg=f"MSVC x64 failed:\n{p64.stdout}\n{p64.stderr}")

    def test_wave49c_multi_profile_link_no_duplicate_symbols(self) -> None:
        """Two Ghidra profiles with mutable PE globals & stub_ret helpers link cleanly together (0 LNK2005)."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_bytes, meta = _build_synthetic_pe32()
            pe_path = tmp_path / "synth_w49c_link.exe"
            pe_path.write_bytes(pe_bytes)
            va_a = meta["giant_leaf"]
            va_b = meta["giant_caller"]
            # Pick a valid VA in .text for a synthetic DAT_ global (read/written by C++ normalizer)
            dat_va = 0x00401000

            def _emit_one(name: str, va: int, inc: int) -> Path:
                decomp_json = {
                    "schema": gbg.DECOMP_SCHEMA,
                    "tool_version": "12.1.4-mock",
                    "functions": [{
                        "va": f"0x{va:08x}",
                        "size": 64,
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [{"name": "param_1", "type": "void *", "storage": "Stack[0x4]:4"}],
                        "decompiled_c": (
                            f"uint FUN_{va:08x}(void *param_1) {{\n"
                            f"  int *p = (int *)FUN_00409990();\n"
                            f"  if (p == (int *)0x0) {{ return 0; }}\n"
                            f"  DAT_{dat_va:08x} = DAT_{dat_va:08x} + {inc}u + (uint)*p;\n"
                            f"  return DAT_{dat_va:08x};\n"
                            f"}}\n"
                        ),
                        "status": "ok",
                        "error": None,
                    }],
                }
                prof_dir = tmp_path / name
                gbg.emit_profile_from_decomp(
                    decomp_json,
                    image_path=pe_path,
                    out_dir=prof_dir,
                    profile_name=name,
                    zero_seed_scratch=True,
                )
                return prof_dir

            prof_a = _emit_one("link_prof_a", va_a, 1)
            prof_b = _emit_one("link_prof_b", va_b, 2)

            cpp_a = (prof_a / "link_prof_a.cpp").read_text(encoding="utf-8")
            cpp_b = (prof_b / "link_prof_b.cpp").read_text(encoding="utf-8")
            self.assertIn("namespace win2win::recovered::profile_link_prof_a {", cpp_a)
            self.assertIn("namespace win2win::recovered::profile_link_prof_b {", cpp_b)
            self.assertIn("win2win_reset_pe_globals", cpp_a)
            self.assertIn("win2win_reset_pe_globals", cpp_b)
            self.assertIn("win2win_reset_stub_ret_buf", cpp_a)
            self.assertIn("win2win_reset_stub_ret_buf", cpp_b)

            # Link both profiles together into one standalone x64 executable via MSVC /W4 /WX
            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl64, env64 = msvc64
                driver_cpp = tmp_path / "combined_driver.cpp"
                driver_cpp.write_text(
                    '#include "link_prof_a.hpp"\n'
                    '#include "link_prof_b.hpp"\n'
                    "int main() {\n"
                    f"    std::uint32_t a = win2win::recovered::fn_{va_a:08x}(nullptr);\n"
                    f"    std::uint32_t b = win2win::recovered::fn_{va_b:08x}(nullptr);\n"
                    "    return (a + b) == 0u ? 1 : 0;\n"
                    "}\n",
                    encoding="utf-8",
                )
                out_exe = tmp_path / "combined_profiles.exe"
                p_link = subprocess.run(
                    [
                        cl64, "/nologo", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc",
                        f"/I{prof_a}", f"/I{prof_b}",
                        f"/Fe{out_exe}",
                        str(prof_a / "link_prof_a.cpp"),
                        str(prof_b / "link_prof_b.cpp"),
                        str(driver_cpp),
                    ],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(
                    p_link.returncode, 0,
                    msg=f"Multi-profile link failed (duplicate symbols?):\nSTDOUT:\n{p_link.stdout}\nSTDERR:\n{p_link.stderr}",
                )

    def test_wave51a_deref_globals_ptr_cmp_concat_nan_sub3_and_iat_stubs(self) -> None:
        """Wave 51A: deref PE globals, ptr comparisons, CONCAT44(ptr), NAN, ._0_3_, and x86/x64 clean compile."""
        pe_bytes, vas = _build_synthetic_pe32()
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w51a.exe"
            pe_path.write_bytes(pe_bytes)

            dat_ptr_va = 0x00403010
            dat_fn_va = 0x00403020
            raw_c = f"""
uint FUN_{vas['giant_leaf']:08x}(int *param_1, uint *param_2, float param_3)
{{
    uint uVar1;
    uint *puVar2;
    char *apcStack[2];
    byte *pbVar3;
    ulonglong uVar4;
    uVar1 = 0u;
    pbVar3 = (byte *)param_2;
    puVar2 = uVar1;
    apcStack[0] = pbVar3 + 1;
    uVar1._0_3_ = CONCAT12(1, (ushort)0x200);
    uVar1 = *(uint **)(param_1 + 1);
    uVar4 = CONCAT44(param_1, uVar1);
    if (puVar2 + 1 != (int *)(param_2 + 2)) {{
        uVar1 = uVar1 + ABS(uVar1);
    }}
    if (NAN(param_3)) {{
        uVar1 = uVar1 + (uint)swi(3);
    }}
    if (_DAT_{dat_ptr_va:08x} != (uint *)0x0 && *_DAT_{dat_ptr_va:08x} != 0u) {{
        (*_DAT_{dat_fn_va:08x})(apcStack[0]);
    }}
    return SUB84(uVar4, 0) + uVar1;
}}
"""
            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [{
                    "va": f"0x{vas['giant_leaf']:08x}",
                    "size": vas["giant_leaf_size"],
                    "calling_convention": "__cdecl",
                    "return_type": "uint",
                    "params": [
                        {"name": "param_1", "type": "int *", "storage": "Stack[0x4]:4"},
                        {"name": "param_2", "type": "uint *", "storage": "Stack[0x8]:4"},
                        {"name": "param_3", "type": "float", "storage": "Stack[0xc]:4"},
                    ],
                    "decompiled_c": raw_c,
                    "status": "ok",
                    "error": None,
                }],
            }
            prof_dir = tmp_path / "synth_w51a_prof"
            gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w51a_prof",
                zero_seed_scratch=True,
            )
            hpp_path = prof_dir / "synth_w51a_prof.hpp"
            cpp_path = prof_dir / "synth_w51a_prof.cpp"
            cpp_text = cpp_path.read_text(encoding="utf-8")

            # Verify key Wave 51A normalizer rewrites
            self.assertIn("SET_SUB(uVar1, 0u, 3u,", cpp_text)
            self.assertIn("std::isnan(param_3)", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::swi(3)", cpp_text)
            self.assertIn("win2win::ghidra_intrinsics::to_uintptr(puVar2 + 1) !=", cpp_text)
            self.assertIn(f"static std::uint32_t* _DAT_{dat_ptr_va:08x}", cpp_text)
            self.assertIn(f"static win2win::ghidra_intrinsics::code_fn_t _DAT_{dat_fn_va:08x}", cpp_text)
            self.assertIn("apcStack[0] = win2win::ghidra_intrinsics::ptr_cast<char*>(pbVar3 + 1);", cpp_text)

            # Gate 1: classify_widths.py -> 0 unknown
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: widen_x64.py -> 0 violations
            manifest_path = tmp_path / "widen_w51a.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w51a_prof",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_w51a"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            # Gate 3: MSVC x86 /W4 /WX + MSVC x64 /W4 /WX /O2
            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                cl32 = shutil.which("cl.exe", path=msvc32.get("Path") or msvc32.get("PATH"))
                p32 = subprocess.run(
                    [cl32, "/nologo", "/c", "/W4", "/WX", "/std:c++20", "/EHsc", f"/Fo{tmp_path / 'w51a_x86.obj'}", str(cpp_path)],
                    env=msvc32, capture_output=True, text=True, check=False,
                )
                self.assertEqual(p32.returncode, 0, msg=f"MSVC x86 failed:\n{p32.stdout}\n{p32.stderr}")

            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl64, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w51a_prof.cpp"))
                p64 = subprocess.run(
                    [cl64, "/nologo", "/c", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc", f"/I{widened_cpp.parent}", f"/Fo{tmp_path / 'w51a_x64.obj'}", str(widened_cpp)],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(p64.returncode, 0, msg=f"MSVC x64 failed:\n{p64.stdout}\n{p64.stderr}")

    def test_wave52b_truncated_epilogue_chkstk_tail_thunk_stub_h2_and_narrow_ret(self) -> None:
        """Wave 52B: truncated epilogue repair, MSVC 2005/2008 __chkstk, tail-thunk stdcall, STUB_H2 vtable, narrow ret."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x1000
        text = bytearray(b"\xcc" * text_size)

        # 1. MSVC 2005/2008 __chkstk at 0x00401020:
        #    push ecx; lea ecx, [esp+4]; sub ecx, eax; sbb eax, eax; not eax; and ecx, eax; ret
        chkstk_off = 0x020
        chkstk_va = image_base + 0x1000 + chkstk_off
        chkstk_code = b"\x51\x8d\x4c\x24\x04\x2b\xc8\x1b\xc0\xf7\xd0\x23\xc8\xc3"
        text[chkstk_off : chkstk_off + len(chkstk_code)] = chkstk_code

        # 2. Target stdcall callee at 0x00401080 (`ret 8`) and this-adjuster tail thunk at 0x00401050:
        #    test ecx, ecx; je +5; add ecx, -4; jmp 0x401080; xor ecx, ecx; jmp 0x401080
        target_off = 0x080
        target_va = image_base + 0x1000 + target_off
        text[target_off : target_off + 3] = b"\xc2\x08\x00"  # ret 8

        thunk_off = 0x050
        thunk_va = image_base + 0x1000 + thunk_off
        # 0x401050: 85 c9 (test ecx,ecx)
        # 0x401052: 74 08 (je +8 -> 0x40105c)
        # 0x401054: 83 c1 fc (add ecx, -4)
        # 0x401057: e9 rel32 (jmp 0x401080: rel = 0x401080 - 0x40105c = 0x24)
        # 0x40105c: 31 c9 (xor ecx, ecx)
        # 0x40105e: e9 rel32 (jmp 0x401080: rel = 0x401080 - 0x401063 = 0x1d)
        thunk_code = (
            b"\x85\xc9\x74\x08\x83\xc1\xfc"
            + b"\xe9" + struct.pack("<i", target_va - (thunk_va + 12))
            + b"\x31\xc9"
            + b"\xe9" + struct.pack("<i", target_va - (thunk_va + 19))
        )
        text[thunk_off : thunk_off + len(thunk_code)] = thunk_code

        # 3. Pointer-returning callee stub at 0x004010A0 (`ret`)
        ptr_callee_off = 0x0A0
        ptr_callee_va = image_base + 0x1000 + ptr_callee_off
        text[ptr_callee_off : ptr_callee_off + 1] = b"\xc3"

        # 4. Main function at 0x00401100 (narrow char return with dirty upper EAX bits!):
        #    Calls __chkstk (0x401020) for 0x1000 stack, calls tail thunk (0x401050, stdcall 8),
        #    calls ptr_callee (0x4010A0) -> 2-hop STUB_H2 vtable call `[eax] -> [edi] -> [edx+0x18]`,
        #    stores 0x42 into [param_1], sets eax=0x2fffe000 (dirty upper bits, AL=0), cleans stack, `ret 4`!
        fn_off = 0x100
        fn_va = image_base + 0x1000 + fn_off
        code = bytearray()
        # mov eax, 0x1000; call chkstk_va
        code += b"\xb8\x00\x10\x00\x00"
        code += b"\xe8" + struct.pack("<i", chkstk_va - (fn_va + len(code) + 5))
        # push 0; push 0; call thunk_va (stdcall 8)
        code += b"\x6a\x00\x6a\x00"
        code += b"\xe8" + struct.pack("<i", thunk_va - (fn_va + len(code) + 5))
        # call ptr_callee_va -> eax = stub_ret_buf (0x2fffe000)
        code += b"\xe8" + struct.pack("<i", ptr_callee_va - (fn_va + len(code) + 5))
        # mov edi, [eax]; mov edx, [edi]; mov eax, [edx + 0x18]; call eax (STUB_H2 vtable!)
        code += b"\x8b\x38\x8b\x17\x8b\x42\x18\xff\xd0"
        # mov ecx, [esp + 0x1004]; mov dword ptr [ecx], 0x42
        code += b"\x8b\x8c\x24\x04\x10\x00\x00\xc7\x01\x42\x00\x00\x00"
        # mov eax, 0x2fffe000 (dirty upper 24 bits, AL = 0!)
        code += b"\xb8\x00\xe0\xff\x2f"
        # add esp, 0x1000
        code += b"\x81\xc4\x00\x10\x00\x00"
        trunc_size = len(code)  # Truncate right BEFORE `ret 4`!
        code += b"\xc2\x04\x00"  # ret 4 (3 bytes chopped off by Ghidra getNumAddresses()!)
        full_size = len(code)
        text[fn_off : fn_off + full_size] = code

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, 0, 0,
            0x1000, 0x1000, 0x2000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x2000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))
        sec_hdr = struct.pack(
            "<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, 0x1000, text_size, 0x200, 0, 0, 0, 0, 0x60000020
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_hdr)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text)

        raw_c = f"""
char FUN_{fn_va:08x}(int *param_1)
{{
    int **ppiVar1;
    func_0x{chkstk_va:08x}();
    func_0x{thunk_va:08x}(0, 0);
    ppiVar1 = (int **)func_0x{ptr_callee_va:08x}();
    (**(code **)(*(int *)*ppiVar1 + 0x18))();
    *param_1 = 0x42;
    return '\\0';
}}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w52b.exe"
            pe_path.write_bytes(pe_bytes)

            import pefile
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                self.assertTrue(gbg._is_chkstk_callee(pe, image_base, chkstk_va))
                self.assertEqual(gbg._detect_callee_stdcall_bytes(pe, image_base, thunk_va), 8)
                self.assertEqual(
                    gbg._repair_truncated_function_size(pe, image_base, image_base + 0x2000, fn_va, trunc_size),
                    full_size,
                )
                self.assertEqual(
                    gbg._repair_truncated_function_size(pe, image_base, image_base + 0x2000, fn_va, full_size),
                    full_size,
                )

            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [{
                    "va": f"0x{fn_va:08x}",
                    "size": trunc_size,
                    "calling_convention": "__stdcall",
                    "return_type": "char",
                    "params": [{"name": "param_1", "type": "int *", "storage": "Stack[0x4]:4"}],
                    "decompiled_c": raw_c,
                    "status": "ok",
                    "error": None,
                }],
            }
            prof_dir = tmp_path / "synth_w52b_prof"
            gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w52b_prof",
                zero_seed_scratch=True,
                lazy_page_probe=True,
            )
            prof = json.loads((prof_dir / "profile.json").read_bytes())
            # 1. Truncated epilogue repaired to full_size & stdcall cleanup detected as 8 (4 + 4)
            reg = prof["regions"][f"ghidra_giant_{fn_va:08x}"]
            self.assertEqual(int(reg["end"], 16) - int(reg["start"], 16), full_size)
            self.assertEqual(prof["scenarios"][0]["calls"][0]["expected_cleanup"], 8)
            # 2. MSVC 2005/2008 __chkstk got code_hex stub, tail thunk got stdcall_bytes=8
            self.assertIn("code_hex", prof["stubs"][f"func_0x{chkstk_va:08x}"])
            self.assertEqual(prof["stubs"][f"func_0x{thunk_va:08x}"]["stdcall_bytes"], 8)
            # 3. STUB_H2 vtable slot seeded at 0x2fffec18
            mw_vas = {int(m["va"], 16) for m in prof["scenarios"][0]["memory_writes"]}
            self.assertIn(0x2FFFEC18, mw_vas)
            # 4. Narrow `char` return skipped raw 32-bit `call_return` extraction -> uses `buffer_u32`
            self.assertEqual(prof["extract"][0]["kind"], "buffer_u32")

            # 5. End-to-end Unicorn-vs-Native behavioral verification!
            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                out_dir = tmp_path / "run_out"
                run_res = subprocess.run(
                    [
                        sys.executable,
                        str(SRC_RECON_DIR / "run_profile.py"),
                        "--profile", str(prof_dir / "profile.json"),
                        "--image", str(pe_path),
                        "--out", str(out_dir),
                        "--launches", "2",
                    ],
                    env=msvc32,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(run_res.returncode, 0, msg=f"run_profile failed:\n{run_res.stdout}\n{run_res.stderr}")

    def test_wave53a_vec16_sse_crtfree_math_reg_indirect_iat_and_stub_h3(self) -> None:
        """Wave 53A: Vec16 16-byte sub-pieces & SSE intrinsics, CRT-free SQRT/ceil, reg-indirect IAT, STUB_H3, extraout_ECX."""
        # 1. Normalization of Vec16 (`undefined1 auVar [16]`), `._8_4_`, `._12_4_`, `._0_12_`,
        #    `*(undefined1 (*)[16])`, 2-arg `rsqrtss`, `movmskps`, `maxps`, `minps`, `divps`, `SQRT`, `ceil`, `floor`.
        raw_sse_c = """
uint FUN_00401200(float *param_1)
{
    undefined1 auVar1 [16];
    undefined1 auVar2 [16];
    undefined1 (*pauVar3) [16];
    float fVar4;
    int iVar5;
    auVar1._0_4_ = param_1[0];
    auVar1._4_4_ = param_1[1];
    auVar1._8_4_ = param_1[2];
    auVar1._12_4_ = param_1[3];
    auVar2 = auVar1;
    auVar2 = maxps(auVar1, auVar2);
    auVar2 = minps(auVar2, auVar1);
    auVar2 = rsqrtss(auVar2, auVar1);
    auVar2 = divps(auVar2, auVar1);
    auVar2._0_12_ = 0u;
    pauVar3 = (undefined1 (*) [16])param_1;
    *pauVar3 = auVar2;
    iVar5 = movmskps(param_1, auVar2);
    fVar4 = SQRT(param_1[0]) + (float)ceil((double)param_1[1]) + (float)floor((double)param_1[2]);
    return (uint)iVar5 + auVar1._8_4_ + auVar1._12_4_ + (uint)(fVar4 > 0.0f);
}
"""
        norm = gbg.normalize_ghidra_c(raw_sse_c)
        self.assertIn("win2win::ghidra_intrinsics::Vec16 auVar1 = {};", norm)
        self.assertIn("win2win::ghidra_intrinsics::Vec16 auVar2 = {};", norm)
        self.assertIn("win2win::ghidra_intrinsics::Vec16* pauVar3;", norm)
        self.assertIn("win2win::ghidra_intrinsics::SET_SUB(auVar1, 8u, 4u, param_1[2]);", norm)
        self.assertIn("win2win::ghidra_intrinsics::SET_SUB(auVar1, 12u, 4u, param_1[3]);", norm)
        self.assertIn("win2win::ghidra_intrinsics::SET_SUB(auVar2, 0u, 12u, 0u);", norm)
        self.assertIn("win2win::ghidra_intrinsics::SUB16_4(auVar1, 8u)", norm)
        self.assertIn("win2win::ghidra_intrinsics::SUB16_4(auVar1, 12u)", norm)
        self.assertIn("win2win::ghidra_intrinsics::maxps(", norm)
        self.assertIn("win2win::ghidra_intrinsics::rsqrtss(", norm)
        self.assertIn("win2win::ghidra_intrinsics::movmskps(", norm)
        self.assertIn("win2win::ghidra_intrinsics::ghidra_ceil(", norm)
        self.assertIn("win2win::ghidra_intrinsics::ghidra_floor(", norm)

        # 2. Register-indirect IAT discovery (`mov edi, [iat_va]; push 1; call edi; mov eax, [eax+4]`) + STUB_H3
        iat_va = 0x00403000
        iat_map = {iat_va: "KERNEL32.dll!GetFooPtr"}
        # mov edi, dword ptr [0x00403000] (8b 3d 00 30 40 00)
        # push 1                          (6a 01)
        # call edi                        (ff d7) -> eax = STUB_RET
        # mov eax, [eax + 4]              (8b 40 04) -> STUB_H1(4)
        # mov eax, [eax + 8]              (8b 40 08) -> STUB_H2(4, 8)
        # mov eax, [eax + 0x10]           (8b 40 10) -> STUB_H3(4, 8, 0x10)
        # mov ecx, [eax + 0x20]           (8b 48 20) -> derefs STUB_H3!
        # ret                             (c3)
        code = (
            b"\x8b\x3d" + struct.pack("<I", iat_va)
            + b"\x6a\x01\xff\xd7"
            + b"\x8b\x40\x04\x8b\x40\x08\x8b\x40\x10\x8b\x48\x20\xc3"
        )
        ext: dict[str, object] = {}
        gbg._x86_discover_ptr_fields(
            code, 0x00401200, has_ecx_ptr=False, ptr_stack_arg_indices=set(), iat_map=iat_map, out_ext=ext
        )
        self.assertIn(0x4, ext["stub_ret_hop1"])
        self.assertIn(0x8, ext["stub_ret_hop2"])
        self.assertIn(0x10, ext["stub_ret_hop3"])

        pe_bytes, vas = _build_synthetic_pe32()
        import pefile
        with pefile.PE(data=pe_bytes, fast_load=True) as pe:
            prof_imports: dict[str, dict[str, object]] = {}
            iat_stubs: dict[str, dict[str, object]] = {}
            iat_ptr_syms: set[str] = set()
            iat_ptr_vas: set[int] = set()
            gbg._collect_x86_direct_callees_and_iat(
                pe, 0x00400000, 0x00401000, 0x00403000, code, 0x00401200, len(code),
                iat_map, {}, {}, prof_imports, iat_stubs,
                zero_seed_scratch=True, iat_ptr_ret_syms=iat_ptr_syms, iat_ptr_ret_vas=iat_ptr_vas,
            )
            self.assertIn("iat_00403000", prof_imports)
            self.assertEqual(iat_stubs["stub_iat_00403000"]["stdcall_bytes"], 4)
            self.assertEqual(iat_stubs["stub_iat_00403000"]["return"], "0x2fffe000")
            self.assertIn("GetFooPtr", iat_ptr_syms)
            self.assertIn(iat_va, iat_ptr_vas)

        # 3. End-to-end compile (x86 /W4 /WX + x64 widen + x64 /W4 /WX) of Vec16 + SSE + CRT-free SQRT/ceil/floor
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            pe_path = tmp_path / "synth_w53a.exe"
            pe_path.write_bytes(pe_bytes)
            decomp_json = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "functions": [{
                    "va": f"0x{vas['giant_leaf']:08x}",
                    "size": vas["giant_leaf_size"],
                    "calling_convention": "__cdecl",
                    "return_type": "uint",
                    "params": [{"name": "param_1", "type": "float *", "storage": "Stack[0x4]:4"}],
                    "decompiled_c": raw_sse_c,
                    "status": "ok",
                    "error": None,
                }],
            }
            prof_dir = tmp_path / "synth_w53a_prof"
            gbg.emit_profile_from_decomp(
                decomp_json,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w53a_prof",
                zero_seed_scratch=True,
            )
            hpp_path = prof_dir / "synth_w53a_prof.hpp"
            cpp_path = prof_dir / "synth_w53a_prof.cpp"
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "synth_w53a_prof",
                    "sources": [str(hpp_path), str(cpp_path)],
                    "fixed_wire_structs": [],
                }),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                exe_out = tmp_path / "w53a_fixture.exe"
                cl_proc = subprocess.run(
                    [
                        "cl.exe", "/nologo", "/MD", "/O2", "/W4", "/WX", "/std:c++20", "/EHsc",
                        str(cpp_path), str(prof_dir / "fixture_entry.cpp"),
                        f"/Fe:{exe_out}",
                        "/link", "/MACHINE:X86", "/ENTRY:fixture_start", "/SUBSYSTEM:CONSOLE", "kernel32.lib",
                    ],
                    env=msvc32, cwd=tmp_path, capture_output=True, text=True, check=False,
                )
                self.assertEqual(
                    cl_proc.returncode, 0,
                    msg=f"MSVC x86 /W4 /WX link (CRT-free SQRT/ceil/Vec16) failed:\n{cl_proc.stdout}\n{cl_proc.stderr}",
                )

            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl_exe, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w53a_prof.cpp"))
                obj_out = tmp_path / "w53a_x64.obj"
                cl64 = subprocess.run(
                    [
                        cl_exe, "/nologo", "/c", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc",
                        f"/I{widened_cpp.parent}", f"/Fo{obj_out}", str(widened_cpp),
                    ],
                    env=env64, capture_output=True, text=True, check=False,
                )
                self.assertEqual(
                    cl64.returncode, 0,
                    msg=f"MSVC x64 /W4 /WX failed:\n{cl64.stdout}\n{cl64.stderr}",
                )

    def test_wave54a_four_coverage_accelerators(self) -> None:
        """Wave 54A: Full-PE lazy discovery (>16 pages), FETCH_UNMAPPED auto-stubber,
        per-call state reset between functions in multi-function shards, and --callee-sigs oracle."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x3000
        rdata_size = 0x18000  # 24 pages (96 KiB > old 16-page cap!)
        data_size = 0x1000

        text = bytearray(b"\xcc" * text_size)
        rdata = bytearray(rdata_size)
        data = bytearray(data_size)

        # Populate 21 distinct 4KB pages in .rdata (RVA 0x4000..0x18FFF) with deterministic values.
        rdata_va = image_base + 0x4000
        for p_idx in range(21):
            struct.pack_into("<I", rdata, p_idx * 0x1000, 0x1000 + p_idx)

        # Populate .data (RVA 0x1C000):
        #   +0x000: mutable global DAT_0041c000 = 0xCAFEBABE
        #   +0x004: function pointer DAT_0041c004 = va_indirect_target (0x00403100, unmapped 3rd .text page)
        data_va = image_base + 0x1C000
        va_global = data_va
        va_fnptr_global = data_va + 4
        va_indirect_target = image_base + 0x1000 + 0x2100
        va_oracle_callee = image_base + 0x1000 + 0x1200
        struct.pack_into("<I", data, 0, 0xCAFEBABE)
        struct.pack_into("<I", data, 4, va_indirect_target)

        # Indirect target at 0x00403100 (3rd .text page, unmapped!): `ret 4` (c2 04 00) — stdcall 1-arg callee!
        text[0x2100:0x2103] = b"\xc2\x04\x00"
        # Oracle callee at 0x00402200: left as 0xCC (opaque to Capstone) so ONLY callee_sigs knows `ret 8`!

        # Function 1 (at 0x00401100): reads across 21 distinct .rdata pages via computed pointer loop
        # (20 lazily faulted pages, exceeding old 16-page cap -> tests Accelerator #1!).
        #   xor eax, eax; mov edx, rdata_va; mov ecx, 21;
        #   loop: add eax, [edx]; add edx, 0x1000; dec ecx; jnz loop; ret
        va_fn1 = image_base + 0x1100
        fn1_code = bytearray()
        fn1_code += b"\x31\xc0"  # xor eax, eax
        fn1_code += b"\xba" + struct.pack("<I", rdata_va)  # mov edx, rdata_va
        fn1_code += b"\xb9" + struct.pack("<I", 21)  # mov ecx, 21
        # loop (offset 12): add eax, [edx] (03 02); add edx, 0x1000 (81 c2 00 10 00 00); dec ecx (49); jnz -11 (75 f5)
        fn1_code += b"\x03\x02\x81\xc2\x00\x10\x00\x00\x49\x75\xf5"
        fn1_code += b"\xc3"  # ret
        text[0x100 : 0x100 + len(fn1_code)] = fn1_code

        # Function 2 (at 0x00401200): indirect call through DAT_0041b004 (which points to unmapped
        # 0x00401E00 with `ret 4`) + direct call to oracle callee 0x00401F00 (with `ret 8` via oracle)
        # + mutates DAT_0041b000 = 0xDEADBEEF! (Tests Accelerators #2, #3, #4!)
        va_fn2 = image_base + 0x1200
        fn2_code = bytearray()
        fn2_code += b"\x6a\x01"  # push 1 (arg for indirect stdcall `ret 4`)
        fn2_code += b"\xff\x15" + struct.pack("<I", va_fnptr_global)  # call dword ptr [va_fnptr_global]
        fn2_code += b"\x6a\x02\x6a\x03"  # push 2; push 3 (2 args for oracle callee `ret 8`)
        call_site = va_fn2 + len(fn2_code)
        fn2_code += b"\xe8" + struct.pack("<i", va_oracle_callee - (call_site + 5))
        fn2_code += b"\xc7\x05" + struct.pack("<II", va_global, 0xDEADBEEF)  # mov dword ptr [va_global], 0xDEADBEEF
        fn2_code += b"\x05\x22\x00\x00\x00"  # add eax, 0x22
        fn2_code += b"\xc3"  # ret
        text[0x200 : 0x200 + len(fn2_code)] = fn2_code

        # Function 3 (at 0x00401300): reads DAT_0041b000 and returns it.
        # Because Accelerator #3 resets mutable PE globals between fn2 and fn3,
        # fn3 MUST observe 0xCAFEBABE (NOT 0xDEADBEEF)!
        va_fn3 = image_base + 0x1300
        fn3_code = b"\xa1" + struct.pack("<I", va_global) + b"\xc3"  # mov eax, [va_global]; ret
        text[0x300 : 0x300 + len(fn3_code)] = fn3_code

        # Assemble minimal 3-section PE32 (.text @ 0x1000, .rdata @ 0x3000, .data @ 0x1B000)
        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, rdata_size + data_size, 0,
            0x1000, 0x1000, 0x4000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x1D000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def _sec(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack(
                "<8sIIIIIIHHI",
                name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars,
            )

        raw_text = 0x200
        raw_rdata = raw_text + text_size
        raw_data = raw_rdata + rdata_size
        sec_headers = (
            _sec(b".text", text_size, 0x1000, text_size, raw_text, 0x60000020)
            + _sec(b".rdata", rdata_size, 0x4000, rdata_size, raw_rdata, 0x40000040)
            + _sec(b".data", data_size, 0x1C000, data_size, raw_data, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + rdata + data)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w54a.exe"
            pe_path.write_bytes(pe_bytes)

            # Accelerator #4: Callee-sigs oracle JSON in `win2win.callee-signatures.v1` format.
            callee_sigs_path = tmp_path / "callee_sigs.json"
            callee_sigs_path.write_text(
                json.dumps({
                    "schema": "win2win.callee-signatures.v1",
                    "signatures": {
                        f"0x{va_oracle_callee:08x}": {
                            "va": f"0x{va_oracle_callee:08x}",
                            "stack_cleanup_bytes": 8,
                            "verified": True,
                        },
                    },
                }),
                encoding="utf-8",
            )
            loaded_sigs = gbg.load_callee_sigs(callee_sigs_path)
            self.assertEqual(loaded_sigs.get(va_oracle_callee), 8)

            # Expected sum of 21 pages: sum(0x1000 + i for i in range(21))
            expected_fn1_sum = sum(0x1000 + i for i in range(21))

            decomp_data = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-test",
                "functions": [
                    {
                        "va": f"0x{va_fn1:08x}",
                        "size": len(fn1_code),
                        "status": "ok",
                        "return_type": "uint",
                        "calling_convention": "__cdecl",
                        "params": [],
                        "decompiled_c": f"""
uint FUN_{va_fn1:08x}(void)
{{
    return 0x{expected_fn1_sum:x}u;
}}
""",
                    },
                    {
                        "va": f"0x{va_fn2:08x}",
                        "size": len(fn2_code),
                        "status": "ok",
                        "return_type": "uint",
                        "calling_convention": "__cdecl",
                        "params": [],
                        "decompiled_c": f"""
uint FUN_{va_fn2:08x}(void)
{{
    uint r = (*DAT_{va_fnptr_global:08x})(1);
    r = FUN_{va_oracle_callee:08x}(2, 3);
    DAT_{va_global:08x} = 0xdeadbeef;
    return r + 0x22;
}}
""",
                    },
                    {
                        "va": f"0x{va_fn3:08x}",
                        "size": len(fn3_code),
                        "status": "ok",
                        "return_type": "uint",
                        "calling_convention": "__cdecl",
                        "params": [],
                        "decompiled_c": f"""
uint FUN_{va_fn3:08x}(void)
{{
    return DAT_{va_global:08x};
}}
""",
                    },
                ],
            }

            prof_dir = tmp_path / "w54a_prof"
            summary = gbg.emit_profile_from_decomp(
                decomp_data,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w54a_prof",
                zero_seed_scratch=True,
                lazy_page_probe=True,
                full_pe_image=True,
                callee_sigs=callee_sigs_path,
            )

            # Verify Accelerator #1: >= 20 PE pages discovered cleanly without bloating untouched pages
            self.assertGreaterEqual(summary["lazy_pages_discovered"], 20)
            # Verify Accelerator #2: indirect-call target 0x00401E00 auto-stubbed with ret 4
            self.assertEqual(summary["lazy_fetch_stubs_discovered"], 1)
            # Verify Accelerator #3: per-call reset enabled for multi-function shard
            self.assertTrue(summary["per_call_reset_enabled"])

            profile = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            stubs = profile.get("stubs", {})
            # Accelerator #2 check: lazy_fetch_00401e00 has exact stdcall_bytes == 4
            fetch_stub_key = f"lazy_fetch_{va_indirect_target:08x}"
            self.assertIn(fetch_stub_key, stubs)
            self.assertEqual(stubs[fetch_stub_key]["stdcall_bytes"], 4)
            # Accelerator #4 check: oracle callee stub has exact stdcall_bytes == 8
            self.assertIn(f"FUN_{va_oracle_callee:08x}", stubs)
            self.assertEqual(stubs[f"FUN_{va_oracle_callee:08x}"]["stdcall_bytes"], 8)
            # Accelerator #3 check: win2win_per_call_reset stub + reset_buffers + interleaved calls
            self.assertIn("win2win_per_call_reset", stubs)
            self.assertIn("pe_globals", profile.get("reset_buffers", []))
            self.assertEqual(len(profile["scenarios"][0]["calls"]), 5)  # fn1, reset, fn2, reset, fn3
            self.assertEqual(
                [e["index"] for e in profile["extract"]],
                [0, 2, 4],
            )

            fix_text = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")
            self.assertIn("win2win_lazy_fetch_noop", fix_text)
            # Accelerator #3 check: win2win_reset_pe_globals() called before EVERY function call (3 times)
            self.assertEqual(fix_text.count("win2win_reset_pe_globals();"), 3)

            # Run Unicorn emulation directly and verify exact return values (including 0xCAFEBABE!)
            import pefile as _pefile
            import run_profile as rp

            pe_obj = _pefile.PE(str(pe_path), fast_load=True)
            try:
                emu_out = rp.emulate_profile(pe_obj, profile)
            finally:
                pe_obj.close()
            self.assertEqual(len(emu_out), 3)
            for sc_vals in emu_out:
                self.assertEqual(sc_vals, [expected_fn1_sum, 0x22, 0xCAFEBABE])

            # Gate checks: classify_widths (0 unknown) + widen_x64 (0 violations) + real MSVC run_profile!
            hpp_path = prof_dir / "synth_w54a_prof.hpp"
            cpp_path = prof_dir / "synth_w54a_prof.cpp"
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                rp_proc = subprocess.run(
                    [
                        sys.executable,
                        str(SRC_RECON_DIR / "run_profile.py"),
                        "--image", str(pe_path),
                        "--profile", str(prof_dir / "profile.json"),
                        "--out", str(tmp_path / "rp_out"),
                        "--launches", "3",
                    ],
                    env=msvc32,
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    rp_proc.returncode, 0,
                    msg=f"run_profile.py failed on Wave 54A 4-accelerator profile:\n{rp_proc.stdout}\n{rp_proc.stderr}",
                )

    def test_wave55a_materialize_raw_pe_va_literals_and_x64_widening(self) -> None:
        """Wave 55A: materialize_raw_pe_va_literals rewrites raw guest PE .rdata/.data/.bss VA casts
        into real static C++ buffers (const for .rdata, per-call reset for .data/.bss) with 0 native_crash,
        0 classify_widths unknown, 0 widen_x64 violations, and clean MSVC x86 & x64 /W4 /WX compile.
        """
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x1000
        rdata_size = 0x1000
        data_raw_size = 0x0200
        data_virt_size = 0x2000  # includes .bss tail at RVA 0x3200..0x4FFF

        va_fn = image_base + 0x1000 + 0x100
        va_rdata_val = image_base + 0x2000 + 0x40  # 0x00402040 (.rdata: 0x11223344)
        va_rdata_str = image_base + 0x2000 + 0x80  # 0x00402080 (.rdata: "W55A\0")
        va_data_cnt = image_base + 0x3000 + 0x20   # 0x00403020 (.data: 0x00000005, mutated)
        va_bss_slot = image_base + 0x3000 + 0x1451 # 0x00404451 (.data BSS tail: 0x00)

        # Build x86 function (>= 500B):
        #   uint32_t fn(uint32_t a):
        #     v = *(uint32_t*)0x00402040 + (uint8_t)(*(char*)0x00402080)
        #     cnt = *(uint32_t*)0x00403020; cnt += 1; *(uint32_t*)0x00403020 = cnt;
        #     b = *(uint8_t*)0x00404451;
        #     return a + v + cnt + b;
        code = bytearray()
        # mov eax, [esp+4]             (8b 44 24 04)
        code += b"\x8b\x44\x24\x04"
        # add eax, dword ptr [va_rdata_val] (03 05 imm32)
        code += b"\x03\x05" + struct.pack("<I", va_rdata_val)
        # movzx ecx, byte ptr [va_rdata_str] (0f b6 0d imm32)
        code += b"\x0f\xb6\x0d" + struct.pack("<I", va_rdata_str)
        # add eax, ecx                 (01 c8)
        code += b"\x01\xc8"
        # mov ecx, dword ptr [va_data_cnt] (8b 0d imm32)
        code += b"\x8b\x0d" + struct.pack("<I", va_data_cnt)
        # inc ecx                      (41)
        code += b"\x41"
        # mov dword ptr [va_data_cnt], ecx (89 0d imm32)
        code += b"\x89\x0d" + struct.pack("<I", va_data_cnt)
        # add eax, ecx                 (01 c8)
        code += b"\x01\xc8"
        # movzx edx, byte ptr [va_bss_slot] (0f b6 15 imm32)
        code += b"\x0f\xb6\x15" + struct.pack("<I", va_bss_slot)
        # add eax, edx                 (01 d0)
        code += b"\x01\xd0"
        # Pad with NOPs to >= 512 bytes
        while len(code) < 515:
            code += b"\x90"
        # ret                          (c3)
        code += b"\xc3"

        text = bytearray(b"\xcc" * text_size)
        text[0x100 : 0x100 + len(code)] = code

        rdata = bytearray(rdata_size)
        struct.pack_into("<I", rdata, 0x40, 0x11223344)
        rdata[0x80 : 0x85] = b"W55A\x00"

        data_sec = bytearray(data_raw_size)
        struct.pack_into("<I", data_sec, 0x20, 5)

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, rdata_size + data_raw_size, 0,
            0x1000, 0x1000, 0x2000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x5000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def _sec(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack(
                "<8sIIIIIIHHI",
                name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars,
            )

        sec_headers = (
            _sec(b".text", text_size, 0x1000, text_size, 0x200, 0x60000020)
            + _sec(b".rdata", rdata_size, 0x2000, rdata_size, 0x200 + text_size, 0x40000040)
            + _sec(b".data", data_virt_size, 0x3000, data_raw_size, 0x200 + text_size + rdata_size, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + rdata + data_sec)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w55a_pe_lit.exe"
            pe_path.write_bytes(pe_bytes)

            # Ghidra C containing hardcoded raw guest PE VA casts into .rdata, .data, and .bss!
            raw_c = f"""
uint FUN_{va_fn:08x}(uint param_1)
{{
    uint *puVar1 = (uint *)0x{va_rdata_val:08x};
    char *pcVar2 = (char *)0x{va_rdata_str:08x};
    uint *puVar3 = (uint *)0x{va_data_cnt:08x};
    byte *pbVar4 = (byte *)0x{va_bss_slot:08x};
    uint c = *puVar3 + 1;
    *puVar3 = c;
    return param_1 + *puVar1 + (uint)(byte)*pcVar2 + c + (uint)*pbVar4;
}}
"""
            decomp_data = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "program_name": pe_path.name,
                "image_sha256": gbg.sha256_hex(pe_bytes),
                "count": 1,
                "decompiled_count": 1,
                "failed_count": 0,
                "functions": [
                    {
                        "va": f"0x{va_fn:08x}",
                        "name": f"FUN_{va_fn:08x}",
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [{"name": "param_1", "type": "uint", "storage": "Stack[0x4]:4"}],
                        "decompiled_c": raw_c,
                        "callees": [],
                        "local_vars": [],
                        "size": len(code),
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            prof_dir = tmp_path / "synth_w55a_prof"
            summary = gbg.emit_profile_from_decomp(
                decomp_data,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w55a_prof",
                zero_seed_scratch=True,
                lazy_page_probe=True,
                full_pe_image=True,
            )
            self.assertEqual(summary["function_count"], 1)

            hpp_path = prof_dir / "synth_w55a_prof.hpp"
            cpp_path = prof_dir / "synth_w55a_prof.cpp"
            cpp_text = cpp_path.read_text(encoding="utf-8")

            # Read-only .rdata literals must be materialized as `static const`.
            self.assertIn(f"static const std::uint8_t pe_lit_{va_rdata_val:08x}[256]", cpp_text)
            self.assertIn(f"static const std::uint8_t pe_lit_{va_rdata_str:08x}[256]", cpp_text)
            # Writable .data and .bss literals must be mutable and reset in `win2win_reset_pe_globals()`.
            self.assertIn(f"static std::uint8_t pe_lit_{va_data_cnt:08x}[256]", cpp_text)
            self.assertIn(f"static std::uint8_t pe_lit_{va_bss_slot:08x}[256] = {{}};", cpp_text)
            self.assertIn(f"std::memcpy(pe_lit_{va_data_cnt:08x}, pe_lit_{va_data_cnt:08x}_init, 256u);", cpp_text)
            self.assertIn(f"std::memset(pe_lit_{va_bss_slot:08x}, 0, 256u);", cpp_text)
            # No raw guest PE VA literals should remain inside `ptr_cast<...>(0x0040...)`.
            self.assertNotIn(f"ptr_cast<std::uint32_t*>(0x{va_rdata_val:08x})", cpp_text)
            self.assertNotIn(f"ptr_cast<char*>(0x{va_rdata_str:08x})", cpp_text)
            self.assertNotIn(f"ptr_cast<std::uint32_t*>(0x{va_data_cnt:08x})", cpp_text)
            self.assertNotIn(f"ptr_cast<std::uint8_t*>(0x{va_bss_slot:08x})", cpp_text)

            # Gate 1: classify_widths.py -> 0 unknown
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Gate 2: widen_x64.py -> 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": widen_x64.MANIFEST_SCHEMA,
                        "module": "synth_w55a_prof",
                        "sources": [str(hpp_path), str(cpp_path)],
                        "fixed_wire_structs": [],
                    }
                ),
                encoding="utf-8",
            )
            widened_dir = tmp_path / "widened_out"
            widen_report = widen_x64.run_widening(manifest_path, widened_dir)
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            # Gate 3: MSVC x86 /W4 /WX + run_profile.py --launches 3 (zero native_crash + exact parity!)
            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                rp_proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SRC_RECON_DIR / "run_profile.py"),
                        "--image", str(pe_path),
                        "--profile", str(prof_dir / "profile.json"),
                        "--out", str(tmp_path / "rp_out"),
                        "--launches", "3",
                    ],
                    env=msvc32,
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    rp_proc.returncode, 0,
                    msg=f"run_profile.py failed on Wave 55A pe_lit profile:\n{rp_proc.stdout}\n{rp_proc.stderr}",
                )

            # Gate 4: MSVC x64 /W4 /WX /O2 /std:c++20 on widened output
            msvc64 = _find_msvc_x64_env()
            if msvc64 is not None:
                cl_exe, env64 = msvc64
                widened_cpp = next(widened_dir.rglob("synth_w55a_prof.cpp"))
                obj_out = tmp_path / "synth_w55a_prof_x64.obj"
                cl_proc = subprocess.run(
                    [
                        cl_exe,
                        "/nologo",
                        "/c",
                        "/W4",
                        "/WX",
                        "/O2",
                        "/std:c++20",
                        "/EHsc",
                        f"/I{widened_cpp.parent}",
                        f"/Fo{obj_out}",
                        str(widened_cpp),
                    ],
                    env=env64,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    cl_proc.returncode, 0,
                    msg=f"MSVC x64 /W4 /WX failed:\nSTDOUT:\n{cl_proc.stdout}\nSTDERR:\n{cl_proc.stderr}",
                )
                self.assertTrue(obj_out.is_file())

    def test_wave57a_pe_image_bridge_in_process_mirror_and_reset(self) -> None:
        """Wave 57A #1: Full in-process PeImageBridge native fixture mirror maps real PE
        .rdata/.data/.bss at exact guest VAs via VirtualAlloc (with graceful fallback),
        resets mutable .data/.bss cleanly between calls, and passes x64 widening + run_profile.py.
        """
        image_base = 0x02000000  # High non-colliding base so VirtualAlloc((LPVOID)guest_va, ...) succeeds in-place
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x1000
        rdata_size = 0x1000
        data_raw_size = 0x0200
        data_virt_size = 0x2000  # .data at +0x3000, .bss tail at +0x4000

        va_fn = image_base + 0x1000 + 0x100
        va_rdata_magic = image_base + 0x2000 + 0x40  # 0x02002040 (.rdata: 0x00123456)
        va_data_cnt = image_base + 0x3000 + 0x20     # 0x02003020 (.data: 7, mutated each call)
        va_bss_flag = image_base + 0x3000 + 0x1100   # 0x02004100 (.bss: 0, mutated each call)

        # Build x86 function (>= 500B):
        #   uint32_t fn(uint32_t a):
        #     m = *(uint32_t*)0x02002040;
        #     c = *(uint32_t*)0x02003020 + 1; *(uint32_t*)0x02003020 = c;
        #     b = *(uint8_t*)0x02004100 + 3;  *(uint8_t*)0x02004100 = b;
        #     return a + m + c + b;
        code = bytearray()
        code += b"\x8b\x44\x24\x04"  # mov eax, [esp+4]
        code += b"\x03\x05" + struct.pack("<I", va_rdata_magic)  # add eax, [va_rdata_magic]
        code += b"\x8b\x0d" + struct.pack("<I", va_data_cnt)     # mov ecx, [va_data_cnt]
        code += b"\x41"                                          # inc ecx
        code += b"\x89\x0d" + struct.pack("<I", va_data_cnt)     # mov [va_data_cnt], ecx
        code += b"\x01\xc8"                                      # add eax, ecx
        code += b"\x0f\xb6\x15" + struct.pack("<I", va_bss_flag) # movzx edx, byte ptr [va_bss_flag]
        code += b"\x83\xc2\x03"                                  # add edx, 3
        code += b"\x88\x15" + struct.pack("<I", va_bss_flag)     # mov byte ptr [va_bss_flag], dl
        code += b"\x01\xd0"                                      # add eax, edx
        while len(code) < 515:
            code += b"\x90"
        code += b"\xc3"

        text = bytearray(b"\xcc" * text_size)
        text[0x100 : 0x100 + len(code)] = code

        rdata = bytearray(rdata_size)
        struct.pack_into("<I", rdata, 0x40, 0x00123456)

        data_sec = bytearray(data_raw_size)
        struct.pack_into("<I", data_sec, 0x20, 7)

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, rdata_size + data_raw_size, 0,
            0x1000, 0x1000, 0x2000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x5000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def _sec(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack(
                "<8sIIIIIIHHI",
                name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars,
            )

        sec_headers = (
            _sec(b".text", text_size, 0x1000, text_size, 0x200, 0x60000020)
            + _sec(b".rdata", rdata_size, 0x2000, rdata_size, 0x200 + text_size, 0x40000040)
            + _sec(b".data", data_virt_size, 0x3000, data_raw_size, 0x200 + text_size + rdata_size, 0xC0000040)
        )
        headers = bytearray(dos + b"PE\x00\x00" + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + rdata + data_sec)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w57a_bridge.exe"
            pe_path.write_bytes(pe_bytes)

            # Use runtime-computed base + offset so materialize_raw_pe_va_literals does NOT rewrite
            # them to pe_lit_*; this exercises the real in-process PeImageBridge VirtualAlloc mirror!
            raw_c = f"""
uint FUN_{va_fn:08x}(uint param_1)
{{
    uint base_va = 0x{image_base:08x}u;
    uint *p_magic = (uint *)(uintptr_t)(base_va + 0x2040u);
    uint *p_cnt = (uint *)(uintptr_t)(base_va + 0x3020u);
    byte *p_bss = (byte *)(uintptr_t)(base_va + 0x4100u);
    uint c = *p_cnt + 1u;
    *p_cnt = c;
    byte b = (byte)(*p_bss + 3u);
    *p_bss = b;
    return param_1 + *p_magic + c + (uint)b;
}}
"""
            decomp_data = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "program_name": pe_path.name,
                "image_sha256": gbg.sha256_hex(pe_bytes),
                "count": 1,
                "decompiled_count": 1,
                "failed_count": 0,
                "functions": [
                    {
                        "va": f"0x{va_fn:08x}",
                        "name": f"FUN_{va_fn:08x}",
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [{"name": "param_1", "type": "uint", "storage": "Stack[0x4]:4"}],
                        "decompiled_c": raw_c,
                        "callees": [],
                        "local_vars": [],
                        "size": len(code),
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            prof_dir = tmp_path / "synth_w57a_bridge_prof"
            summary = gbg.emit_profile_from_decomp(
                decomp_data,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w57a_bridge_prof",
                zero_seed_scratch=True,
                lazy_page_probe=True,
                full_pe_image=True,
            )
            self.assertEqual(summary["function_count"], 1)
            self.assertGreaterEqual(summary["pe_image_bridge_slices"], 3)

            fixture_text = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")
            self.assertIn("pe_image_bridge_init()", fixture_text)
            self.assertIn("pe_image_bridge_reset()", fixture_text)
            self.assertIn("pe_image_bridge_teardown()", fixture_text)
            self.assertIn("VirtualAlloc(", fixture_text)
            self.assertIn("Graceful fallback to relocated pe_image_bridge buffer", fixture_text)

            hpp_path = prof_dir / "synth_w57a_bridge_prof.hpp"
            cpp_path = prof_dir / "synth_w57a_bridge_prof.cpp"
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": widen_x64.MANIFEST_SCHEMA,
                        "module": "synth_w57a_bridge_prof",
                        "sources": [str(hpp_path), str(cpp_path)],
                        "fixed_wire_structs": [],
                    }
                ),
                encoding="utf-8",
            )
            widen_report = widen_x64.run_widening(manifest_path, tmp_path / "widened_out")
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                rp_proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SRC_RECON_DIR / "run_profile.py"),
                        "--image", str(pe_path),
                        "--profile", str(prof_dir / "profile.json"),
                        "--out", str(tmp_path / "rp_out"),
                        "--launches", "3",
                    ],
                    env=msvc32,
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    rp_proc.returncode, 0,
                    msg=f"run_profile.py failed on Wave 57A PeImageBridge profile:\n{rp_proc.stdout}\n{rp_proc.stderr}",
                )

    def test_wave57a_symmetrical_veh_and_unicorn_guarded_heap_chain(self) -> None:
        """Wave 57A #4: Symmetrical Windows VEH + Unicorn UC_HOOK_MEM_UNMAPPED deterministic
        guarded-heap pool handles a 5-hop pointer chain across unmapped guarded-heap pages
        with identical deterministic fill, per-call MEM_DECOMMIT reset, and clean x64 widening.
        """
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x1000
        va_fn = image_base + 0x1000 + 0x100

        hop0 = gbg.GUARDED_HEAP_BASE + 0x1000  # 0x38001000
        hop1 = gbg.GUARDED_HEAP_BASE + 0x2000  # 0x38002000
        hop2 = gbg.GUARDED_HEAP_BASE + 0x3000  # 0x38003000
        hop3 = gbg.GUARDED_HEAP_BASE + 0x4000  # 0x38004000
        hop4 = gbg.GUARDED_HEAP_BASE + 0x5000  # 0x38005000
        fill_byte = 0x2A

        # Build x86 function (>= 500B):
        #   Links 5-hop chain in guarded-heap VA space (each hop faults into VEH / UC_HOOK_MEM_UNMAPPED):
        #     *(u32*)hop0 = hop1; *(u32*)hop1 = hop2; *(u32*)hop2 = hop3; *(u32*)hop3 = hop4;
        #     p = *(u32*)(*(u32*)(*(u32*)(*(u32*)hop0)));  // == hop4
        #     b = *(u8*)(p + 0x10);                        // deterministic fill_byte (0x2A)
        #     *(u8*)(p + 0x10) = b + 1;                    // mutate to test per-call reset!
        #     return a + b;
        code = bytearray()
        code += b"\xc7\x05" + struct.pack("<II", hop0, hop1)     # mov dword ptr [hop0], hop1
        code += b"\xc7\x05" + struct.pack("<II", hop1, hop2)     # mov dword ptr [hop1], hop2
        code += b"\xc7\x05" + struct.pack("<II", hop2, hop3)     # mov dword ptr [hop2], hop3
        code += b"\xc7\x05" + struct.pack("<II", hop3, hop4)     # mov dword ptr [hop3], hop4
        code += b"\x8b\x0d" + struct.pack("<I", hop0)            # mov ecx, [hop0] (hop1)
        code += b"\x8b\x09"                                      # mov ecx, [ecx]  (hop2)
        code += b"\x8b\x09"                                      # mov ecx, [ecx]  (hop3)
        code += b"\x8b\x09"                                      # mov ecx, [ecx]  (hop4)
        code += b"\x0f\xb6\x41\x10"                              # movzx eax, byte ptr [ecx+0x10]
        code += b"\x8d\x50\x01"                                  # lea edx, [eax+1]
        code += b"\x88\x51\x10"                                  # mov byte ptr [ecx+0x10], dl
        code += b"\x03\x44\x24\x04"                              # add eax, [esp+4]
        while len(code) < 515:
            code += b"\x90"
        code += b"\xc3"

        text = bytearray(b"\xcc" * text_size)
        text[0x100 : 0x100 + len(code)] = code

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, 0, 0,
            0x1000, 0x1000, 0x2000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x2000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))
        sec_hdr = struct.pack(
            "<8sIIIIIIHHI",
            b".text\x00\x00\x00", text_size, 0x1000, text_size, 0x200, 0, 0, 0, 0, 0x60000020,
        )
        headers = bytearray(dos + b"PE\x00\x00" + coff + opt + sec_hdr)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w57a_veh.exe"
            pe_path.write_bytes(pe_bytes)

            raw_c = f"""
uint FUN_{va_fn:08x}(uint param_1)
{{
    uint *p0 = (uint *)0x{hop0:08x};
    uint *p1 = (uint *)0x{hop1:08x};
    uint *p2 = (uint *)0x{hop2:08x};
    uint *p3 = (uint *)0x{hop3:08x};
    *p0 = 0x{hop1:08x}u;
    *p1 = 0x{hop2:08x}u;
    *p2 = 0x{hop3:08x}u;
    *p3 = 0x{hop4:08x}u;
    uint n1 = *p0;
    uint n2 = *(uint *)n1;
    uint n3 = *(uint *)n2;
    uint n4 = *(uint *)n3;
    byte *leaf = (byte *)(n4 + 0x10u);
    byte v = *leaf;
    *leaf = (byte)(v + 1u);
    return param_1 + (uint)v;
}}
"""
            decomp_data = {
                "schema": gbg.DECOMP_SCHEMA,
                "tool_version": "12.1.4-mock",
                "program_name": pe_path.name,
                "image_sha256": gbg.sha256_hex(pe_bytes),
                "count": 1,
                "decompiled_count": 1,
                "failed_count": 0,
                "functions": [
                    {
                        "va": f"0x{va_fn:08x}",
                        "name": f"FUN_{va_fn:08x}",
                        "calling_convention": "__cdecl",
                        "return_type": "uint",
                        "params": [{"name": "param_1", "type": "uint", "storage": "Stack[0x4]:4"}],
                        "decompiled_c": raw_c,
                        "callees": [],
                        "local_vars": [],
                        "size": len(code),
                        "status": "ok",
                        "error": None,
                    }
                ],
            }

            prof_dir = tmp_path / "synth_w57a_veh_prof"
            summary = gbg.emit_profile_from_decomp(
                decomp_data,
                image_path=pe_path,
                out_dir=prof_dir,
                profile_name="synth_w57a_veh_prof",
                zero_seed_scratch=True,
                lazy_page_probe=True,
                guarded_heap_veh=True,
                guarded_heap_fill=fill_byte,
            )
            self.assertEqual(summary["function_count"], 1)
            self.assertTrue(summary["guarded_heap_veh_enabled"])
            self.assertEqual(summary["guarded_heap_pages_discovered"], 5)

            prof_json = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            gh_bufs = {k: v for k, v in prof_json.get("buffers", {}).items() if k.startswith("guarded_heap_")}
            self.assertTrue(gh_bufs, msg="Expected guarded_heap_* buffers in profile.json")
            for spec in gh_bufs.values():
                self.assertEqual(spec["fill"], fill_byte)

            fixture_text = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")
            self.assertIn("AddVectoredExceptionHandler(1u, &win2win_guarded_heap_veh)", fixture_text)
            self.assertIn("RemoveVectoredExceptionHandler(g_guarded_heap_veh)", fixture_text)
            self.assertIn("guarded_heap_reset()", fixture_text)
            self.assertIn("guarded_heap_teardown()", fixture_text)

            hpp_path = prof_dir / "synth_w57a_veh_prof.hpp"
            cpp_path = prof_dir / "synth_w57a_veh_prof.cpp"
            width_report = classify_widths.classify_files([hpp_path])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": widen_x64.MANIFEST_SCHEMA,
                        "module": "synth_w57a_veh_prof",
                        "sources": [str(hpp_path), str(cpp_path)],
                        "fixed_wire_structs": [],
                    }
                ),
                encoding="utf-8",
            )
            widen_report = widen_x64.run_widening(manifest_path, tmp_path / "widened_out")
            self.assertEqual(widen_report["status"], "passed", msg=json.dumps(widen_report, indent=2))
            for f_rep in widen_report["files"]:
                self.assertEqual(f_rep["violations"], [], msg=json.dumps(f_rep, indent=2))

            msvc32 = _find_msvc_x86_env()
            if msvc32 is not None:
                rp_proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(SRC_RECON_DIR / "run_profile.py"),
                        "--image", str(pe_path),
                        "--profile", str(prof_dir / "profile.json"),
                        "--out", str(tmp_path / "rp_out"),
                        "--launches", "3",
                    ],
                    env=msvc32,
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    rp_proc.returncode, 0,
                    msg=f"run_profile.py failed on Wave 57A VEH guarded-heap profile:\n{rp_proc.stdout}\n{rp_proc.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
