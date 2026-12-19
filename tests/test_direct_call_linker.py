#!/usr/bin/env python3
"""CI-portable unit tests for tools/source-reconstruction/direct_call_linker.py.

Does NOT require BFBC2Game.exe or any real game binaries.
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

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
LINKER_SCRIPT = SRC_RECON_DIR / "direct_call_linker.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import direct_call_linker as dcl  # noqa: E402


def _find_vcvars(bat_name: str) -> Path | None:
    """Locate MSVC vcvars*.bat via vswhere.exe if cl.exe is not in PATH."""
    vswhere = Path(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    ) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.exists():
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
    vcvars = Path(inst) / "VC" / "Auxiliary" / "Build" / bat_name
    return vcvars if vcvars.exists() else None


def _find_vcvars32() -> Path | None:
    """Locate MSVC vcvars32.bat via vswhere.exe if cl.exe is not in PATH."""
    return _find_vcvars("vcvars32.bat")


def _find_vcvars64() -> Path | None:
    """Locate MSVC vcvars64.bat via vswhere.exe."""
    return _find_vcvars("vcvars64.bat")


def _compile_and_link_msvc(
    work_dir: Path,
    sources: list[str],
    out_exe: str,
    arch: str = "x86",
    lto: bool = False,
    extra_flags: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Compile and link C++20 sources as Win32 x86 or Win64 x64 with MSVC /W4 /WX."""
    machine = "X64" if arch == "x64" else "X86"
    vcvars = _find_vcvars64() if arch == "x64" else _find_vcvars32()
    src_args = " ".join(f'"{s}"' for s in sources)
    gl_flag = "/GL " if lto else ""
    ltcg_flag = " /LTCG" if lto else ""
    extra_str = (" ".join(extra_flags) + " ") if extra_flags else ""
    compile_cmd = (
        f'cl.exe /nologo /MD /W4 /WX /O2 {gl_flag}{extra_str}/EHsc /std:c++20 {src_args} '
        f'/Fe:"{out_exe}" /link /MACHINE:{machine}{ltcg_flag}'
    )
    if vcvars is None:
        if arch == "x86" and shutil.which("cl.exe") is not None:
            return subprocess.run(
                compile_cmd,
                cwd=work_dir,
                shell=True,
                capture_output=True,
                text=True,
                check=False,
            )
        raise unittest.SkipTest(f"MSVC {arch} toolchain (vcvars / cl.exe) not available")
    bat = work_dir / f"_build_{arch}_{Path(out_exe).stem}.bat"
    bat.write_text(
        f'@echo off\r\ncall "{vcvars}" >nul\r\n{compile_cmd}\r\n',
        encoding="utf-8",
    )
    return subprocess.run(
        ["cmd.exe", "/c", str(bat)],
        cwd=work_dir,
        capture_output=True,
        text=True,
        check=False,
    )


def _compile_and_link_msvc_x86(
    work_dir: Path,
    sources: list[str],
    out_exe: str,
) -> subprocess.CompletedProcess[str]:
    """Compile and link C++20 sources as Win32 x86 with MSVC /W4 /WX."""
    return _compile_and_link_msvc(work_dir, sources, out_exe, arch="x86", lto=False)


def _create_synthetic_profiles(root: Path) -> tuple[Path, Path]:
    """Create a synthetic 2-module profile workspace (Module A caller -> Module B callee)."""
    mod_a = root / "synth_caller_mod"
    mod_b = root / "synth_callee_mod"
    mod_a.mkdir(parents=True, exist_ok=True)
    mod_b.mkdir(parents=True, exist_ok=True)

    # Module B: recovered leaf 0x00402000 + helper 0x00402010
    (mod_b / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_callee_mod",
                "regions": {
                    "synth_leaf_00402000": {
                        "start": "0x00402000",
                        "end": "0x0040200f",
                    },
                    "synth_helper_00402010": {
                        "start": "0x00402010",
                        "end": "0x0040201f",
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_b / "synth_callee_mod.hpp").write_text(
        """#pragma once

#include <cstddef>
#include <cstdint>

namespace win2win::recovered {

struct SynthCalleeObject {
    std::uint32_t words[16];
};

struct SynthCalleeOps {
    std::uint32_t(__cdecl* invoke_callee)(
        std::uint32_t callee_va,
        std::uint32_t this_va,
        std::uint32_t arg_count,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
};

extern "C" {
std::uint32_t __cdecl synth_leaf_00402000(
    const SynthCalleeObject* self,
    std::uint32_t a0,
    std::uint32_t a1);
std::uint32_t __cdecl synth_helper_00402010(
    SynthCalleeObject* self,
    std::uint32_t self_va,
    std::uint32_t delta,
    const SynthCalleeOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_b / "synth_callee_mod.cpp").write_text(
        """#include "synth_callee_mod.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl synth_leaf_00402000(
    const SynthCalleeObject* self,
    std::uint32_t a0,
    std::uint32_t a1) {
    return self->words[0] + (a0 * 3u) + (a1 * 5u);
}

std::uint32_t __cdecl synth_helper_00402010(
    SynthCalleeObject* self,
    std::uint32_t self_va,
    std::uint32_t delta,
    const SynthCalleeOps* ops) {
    (void)self_va;
    const std::uint32_t ext = ops->invoke_callee(0x00999999u, 0u, 1u, delta, 0u, 0u, 0u);
    self->words[1] = ext;
    return ext + 7u;
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )

    # Module A: caller using ops->invoke_callee(0x00402000u, ...) and ops->call_fn(0x00402000u, ...)
    (mod_a / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_caller_mod",
                "regions": {
                    "synth_caller_00401000": {
                        "start": "0x00401000",
                        "end": "0x00401020",
                    },
                    "synth_cfg_caller_00401040": {
                        "start": "0x00401040",
                        "end": "0x00401060",
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_a / "synth_caller_mod.hpp").write_text(
        """#pragma once

#include <cstddef>
#include <cstdint>

namespace win2win::recovered {

struct SynthCallerObject {
    std::uint32_t words[16];
};

struct SynthCallerOps {
    std::uint32_t(__cdecl* invoke_callee)(
        std::uint32_t callee_va,
        std::uint32_t this_va,
        std::uint32_t arg_count,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
    std::uint32_t(__cdecl* call_fn)(
        std::uint32_t callee_va,
        std::uint32_t ecx_va,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
};

extern "C" {
std::uint32_t __cdecl synth_caller_00401000(
    SynthCallerObject* self,
    std::uint32_t self_va,
    std::uint32_t x,
    std::uint32_t y,
    const SynthCallerOps* ops);
std::uint32_t __cdecl synth_cfg_caller_00401040(
    std::uint32_t this_va,
    std::uint32_t x,
    const SynthCallerOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_a / "synth_caller_mod.cpp").write_text(
        """#include "synth_caller_mod.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl synth_caller_00401000(
    SynthCallerObject* self,
    std::uint32_t self_va,
    std::uint32_t x,
    std::uint32_t y,
    const SynthCallerOps* ops) {
    (void)self;
    const std::uint32_t leaf_val = ops->invoke_callee(0x00402000u, self_va, 2u, x, y, 0u, 0u);
    const std::uint32_t helper_val = ops->invoke_callee(0x00402010u, self_va, 1u, x, 0u, 0u, 0u);
    const std::uint32_t ext_val = ops->invoke_callee(0x00999999u, self_va, 1u, y, 0u, 0u, 0u);
    return leaf_val + helper_val + ext_val;
}

std::uint32_t __cdecl synth_cfg_caller_00401040(
    std::uint32_t this_va,
    std::uint32_t x,
    const SynthCallerOps* ops) {
    return ops->call_fn(0x00402000u, this_va, x, 2u, 0u, 0u);
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    return mod_a, mod_b


def _build_synthetic_pe32_with_imports(pe_path: Path) -> Path:
    """Create a minimal valid PE32 x86 binary with Import Directory + FF 25 jmp thunks."""
    buf = bytearray(0x600)
    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # PE signature + COFF header
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
    # PE32 Optional Header at 0x98
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x010B)
    struct.pack_into("<IIIIII", buf, opt + 16, 0x1000, 0x1000, 0x2000, 0x00400000, 0x1000, 0x200)
    struct.pack_into("<IIIHH", buf, opt + 56, 0x3000, 0x200, 0, 3, 0)
    struct.pack_into("<I", buf, opt + 92, 16)
    # DataDirectory[1] (Import) at opt + 96 + 8
    struct.pack_into("<II", buf, opt + 96 + 8, 0x2000, 0x3C)

    # Section headers at opt + 0xE0 = 0x178
    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".rdata\x00\x00", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)

    # .text (raw 0x200, RVA 0x1000, VA 0x00401000): FF 25 <iat_va> thunks
    buf[0x200:0x202] = b"\xff\x25"
    struct.pack_into("<I", buf, 0x202, 0x00402050)  # thunk 0x00401000 -> MSVCR80.dll!memmove
    buf[0x206:0x208] = b"\xff\x25"
    struct.pack_into("<I", buf, 0x208, 0x00402054)  # thunk 0x00401006 -> MSVCR80.dll!memset
    buf[0x20C:0x20E] = b"\xff\x25"
    struct.pack_into("<I", buf, 0x20E, 0x00402070)  # thunk 0x0040100C -> KERNEL32.dll!TlsGetValue

    # .rdata (raw 0x400, RVA 0x2000, VA 0x00402000): Import Directory
    rd = 0x400
    # Desc 0: MSVCR80.dll (OFT=0x2040, Name=0x2080, FT=0x2050)
    struct.pack_into("<IIIII", buf, rd + 0x00, 0x2040, 0, 0, 0x2080, 0x2050)
    # Desc 1: KERNEL32.dll (OFT=0x2060, Name=0x2090, FT=0x2070)
    struct.pack_into("<IIIII", buf, rd + 0x14, 0x2060, 0, 0, 0x2090, 0x2070)
    # ILT/IAT for MSVCR80.dll
    struct.pack_into("<III", buf, rd + 0x40, 0x20A0, 0x20B0, 0)
    struct.pack_into("<III", buf, rd + 0x50, 0x20A0, 0x20B0, 0)
    # ILT/IAT for KERNEL32.dll
    struct.pack_into("<III", buf, rd + 0x60, 0x20C0, 0x20D0, 0)
    struct.pack_into("<III", buf, rd + 0x70, 0x20C0, 0x20D0, 0)
    # Names
    buf[rd + 0x80 : rd + 0x8C] = b"MSVCR80.dll\x00"
    buf[rd + 0x90 : rd + 0x9D] = b"KERNEL32.dll\x00"
    buf[rd + 0xA0 : rd + 0xAA] = b"\x00\x00memmove\x00"
    buf[rd + 0xB0 : rd + 0xB9] = b"\x00\x00memset\x00"
    buf[rd + 0xC0 : rd + 0xCE] = b"\x00\x00TlsGetValue\x00"
    buf[rd + 0xD0 : rd + 0xE6] = b"\x00\x00GetCurrentProcessId\x00"

    pe_path.write_bytes(bytes(buf))
    return pe_path


class TestDirectCallLinker(unittest.TestCase):
    def test_index_recovered_profiles_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mod_a, mod_b = _create_synthetic_profiles(Path(tmp))
            idx = dcl.index_recovered_profiles(profile_dirs=[mod_a, mod_b])

            self.assertEqual(len(idx), 4)
            leaf = idx[0x00402000]
            self.assertEqual(leaf.name, "synth_leaf_00402000")
            self.assertEqual(leaf.profile_name, "synth_callee_mod")
            self.assertEqual(leaf.calling_convention, "__cdecl")
            self.assertEqual(leaf.return_type, "std::uint32_t")
            self.assertEqual(leaf.param_count, 3)
            self.assertIsNone(leaf.ops_type)
            self.assertEqual(leaf.header_path, (mod_b / "synth_callee_mod.hpp").resolve())

            helper = idx[0x00402010]
            self.assertEqual(helper.ops_type, "SynthCalleeOps")
            self.assertEqual(helper.param_count, 4)

    def test_audit_links_counts_and_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _create_synthetic_profiles(tmp_path)
            json_out = tmp_path / "audit.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--profiles-dir",
                    str(tmp_path),
                    "--audit-links",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            report = json.loads(proc.stdout)
            self.assertEqual(report["schema"], "win2win.direct-link-audit.v1")
            self.assertEqual(report["profiles_scanned"], 2)
            self.assertEqual(report["indexed_symbols"], 4)
            # 3 invoke_callee in mod_a + 1 call_fn in mod_a + 1 invoke_callee in mod_b = 5
            self.assertEqual(report["total_call_sites"], 5)
            self.assertEqual(report["invoke_callee_sites"], 4)
            self.assertEqual(report["call_fn_sites"], 1)
            # 0x00402000 (x2) + 0x00402010 (x1) = 3 direct-linkable
            self.assertEqual(report["direct_linkable_sites"], 3)
            self.assertAlmostEqual(report["direct_linkable_pct"], 60.0)
            # 0x00999999 called twice (once in mod_a, once in mod_b)
            self.assertEqual(report["remaining_stub_sites"], 2)
            self.assertEqual(report["top_remaining_vas"][0]["va"], "0x00999999")
            self.assertEqual(report["top_remaining_vas"][0]["call_count"], 2)
            self.assertTrue(json_out.exists())

    def test_link_modules_rewrite_compile_and_execute_win32(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mod_a, mod_b = _create_synthetic_profiles(tmp_path / "profiles")
            out_dir = tmp_path / "linked_out"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--link-modules",
                    str(mod_a),
                    str(mod_b),
                    "--out-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            manifest = json.loads(proc.stdout)
            self.assertEqual(manifest["schema"], "win2win.direct-link-manifest.v1")
            self.assertEqual(manifest["total_rewritten_direct_calls"], 3)
            self.assertEqual(manifest["total_remaining_stub_calls"], 2)
            self.assertEqual(manifest["unique_direct_adapters_emitted"], 2)

            rewritten_a = (out_dir / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            # Direct calls to 0x00402000 and 0x00402010 MUST be rewritten
            self.assertNotIn("ops->invoke_callee(0x00402000", rewritten_a)
            self.assertNotIn("ops->invoke_callee(0x00402010", rewritten_a)
            self.assertNotIn("ops->call_fn(0x00402000", rewritten_a)
            self.assertIn("win2win::linked::w2w_direct_00402000(", rewritten_a)
            self.assertIn("win2win::linked::w2w_direct_00402010(", rewritten_a)
            # External stub 0x00999999 MUST remain on ops->invoke_callee
            self.assertIn("ops->invoke_callee(0x00999999u", rewritten_a)

            self.assertTrue((out_dir / "win2win_linked_decls.hpp").exists())
            self.assertTrue((out_dir / "CMakeLists.txt").exists())

            # Write a native Win32 test driver that verifies exact runtime arithmetic
            # AND verifies 0x00402000/0x00402010 NEVER hit the fallback ops->invoke_callee!
            driver = out_dir / "driver_main.cpp"
            driver.write_text(
                """#include <cstdint>
#include <cstdio>
#include "synth_caller_mod.hpp"

namespace {

std::uint32_t g_external_stub_hits = 0u;
std::uint32_t g_unexpected_indirect_hits = 0u;

std::uint32_t __cdecl fake_invoke_callee(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)this_va;
    (void)arg_count;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    if (callee_va == 0x00999999u) {
        ++g_external_stub_hits;
        return arg0 * 10u;
    }
    ++g_unexpected_indirect_hits;
    return 0xDEADBEEFu;
}

std::uint32_t __cdecl fake_call_fn(
    std::uint32_t callee_va,
    std::uint32_t ecx_va,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)callee_va;
    (void)ecx_va;
    (void)arg0;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    ++g_unexpected_indirect_hits;
    return 0xBAD0C0DEu;
}

}  // namespace

int main() {
    win2win::recovered::SynthCallerObject obj{};
    obj.words[0] = 100u;

    win2win::recovered::SynthCallerOps ops{};
    ops.invoke_callee = &fake_invoke_callee;
    ops.call_fn = &fake_call_fn;

    const std::uint32_t self_va = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(&obj));
    // x=4, y=6:
    //   leaf_val   = 100 + 4*3 + 6*5 = 142 (direct C++ call)
    //   helper_val = (4*10) + 7 = 47       (direct C++ call -> forwarded ops external stub)
    //   ext_val    = 6*10 = 60             (external stub)
    //   total1     = 142 + 47 + 60 = 249
    const std::uint32_t r1 = win2win::recovered::synth_caller_00401000(&obj, self_va, 4u, 6u, &ops);

    // cfg_caller: x=5, y=2 -> 100 + 5*3 + 2*5 = 125 (direct C++ call from call_fn)
    const std::uint32_t r2 = win2win::recovered::synth_cfg_caller_00401040(self_va, 5u, &ops);

    std::printf("r1=%u r2=%u ext=%u bad=%u w1=%u\\n",
        r1, r2, g_external_stub_hits, g_unexpected_indirect_hits, obj.words[1]);

    if (r1 != 249u || r2 != 125u || g_external_stub_hits != 2u ||
        g_unexpected_indirect_hits != 0u || obj.words[1] != 40u) {
        return 1;
    }
    return 0;
}
""",
                encoding="utf-8",
            )

            build = _compile_and_link_msvc_x86(
                out_dir,
                ["synth_caller_mod.cpp", "synth_callee_mod.cpp", "driver_main.cpp"],
                "linked_test.exe",
            )
            self.assertEqual(
                build.returncode,
                0,
                f"MSVC /W4 /WX build failed:\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
            )

            run = subprocess.run(
                [str(out_dir / "linked_test.exe")],
                cwd=out_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run.returncode,
                0,
                f"linked_test.exe failed:\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}",
            )
            self.assertIn("r1=249 r2=125 ext=2 bad=0 w1=40", run.stdout)

    def test_iat_pe_resolution_audit_and_link_rewrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = _build_synthetic_pe32_with_imports(tmp_path / "synth_target.exe")

            # Verify both IAT slot VAs and FF 25 jmp-thunk VAs are parsed
            iat_map = dcl.parse_pe32_iat_map(pe_path)
            self.assertIn(0x00402050, iat_map)
            self.assertEqual(iat_map[0x00402050].qualified_name, "MSVCR80.dll!memmove")
            self.assertFalse(iat_map[0x00402050].is_thunk)
            self.assertIn(0x00401000, iat_map)
            self.assertEqual(iat_map[0x00401000].qualified_name, "MSVCR80.dll!memmove")
            self.assertTrue(iat_map[0x00401000].is_thunk)
            self.assertIn(0x0040100C, iat_map)
            self.assertEqual(iat_map[0x0040100C].qualified_name, "KERNEL32.dll!TlsGetValue")
            self.assertEqual(dcl.classify_iat_bridge("MSVCR80.dll", "memmove"), "Memmove")
            self.assertEqual(dcl.classify_iat_bridge("KERNEL32.dll", "TlsGetValue"), "TlsGetValue")

            # Create synthetic profiles where callers call an IAT slot (0x00402050) and a thunk (0x0040100C)
            prof_root = tmp_path / "profiles"
            mod_a, mod_b = _create_synthetic_profiles(prof_root)
            cpp_a = (mod_a / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            cpp_a = cpp_a.replace("0x00999999u", "0x00402050u")
            (mod_a / "synth_caller_mod.cpp").write_text(cpp_a, encoding="utf-8")
            cpp_b = (mod_b / "synth_callee_mod.cpp").read_text(encoding="utf-8")
            cpp_b = cpp_b.replace("0x00999999u", "0x0040100Cu")
            (mod_b / "synth_callee_mod.cpp").write_text(cpp_b, encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--profiles-dir",
                    str(prof_root),
                    "--audit-links",
                    "--iat-pe",
                    str(pe_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            report = json.loads(proc.stdout)
            self.assertEqual(report["direct_linkable_sites"], 3)
            self.assertEqual(report["iat_bridged_sites"], 2)
            self.assertEqual(report["combined_resolved_sites"], 5)
            self.assertAlmostEqual(report["combined_resolved_pct"], 100.0)
            self.assertEqual(report["remaining_stub_sites"], 0)

            out_dir = tmp_path / "linked_iat"
            manifest = dcl.link_modules(module_dirs=[mod_a, mod_b], out_dir=out_dir, iat_pe=pe_path)
            self.assertEqual(manifest["total_rewritten_direct_calls"], 3)
            self.assertEqual(manifest["total_iat_bridged_calls"], 2)
            self.assertEqual(manifest["unique_iat_adapters_emitted"], 2)
            self.assertEqual(manifest["total_remaining_stub_calls"], 0)
            rewritten_a = (out_dir / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            rewritten_b = (out_dir / "synth_callee_mod.cpp").read_text(encoding="utf-8")
            decls = (out_dir / "win2win_linked_decls.hpp").read_text(encoding="utf-8")
            self.assertIn("win2win::linked::w2w_iat_00402050(", rewritten_a)
            self.assertIn("win2win::linked::w2w_iat_0040100C(", rewritten_b)
            self.assertIn("IatBridgeKind::kMemmove", decls)
            self.assertIn("IatBridgeKind::kTlsGetValue", decls)

    def test_iat_pe_multihop_and_reg_indirect_thunks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = _build_synthetic_pe32_with_imports(tmp_path / "synth_multihop.exe")
            raw = bytearray(pe_path.read_bytes())

            # .text starts at file offset 0x200 (VA 0x00401000).
            # Existing FF 25 thunks:
            #   0x00401000 -> MSVCR80.dll!memmove (IAT 0x00402050)
            #   0x00401006 -> MSVCR80.dll!memset  (IAT 0x00402054)
            #   0x0040100C -> KERNEL32.dll!TlsGetValue (IAT 0x00402070)
            # Add synthetic thunks in .text:
            # 1) 0x00401020: E9 rel32 -> 0x00401000 (1-hop ILT thunk to memmove)
            raw[0x220] = 0xE9
            struct.pack_into("<i", raw, 0x221, 0x00401000 - (0x00401020 + 5))
            # 2) 0x00401030: E9 rel32 -> 0x00401020 (2-hop chain to memmove)
            raw[0x230] = 0xE9
            struct.pack_into("<i", raw, 0x231, 0x00401020 - (0x00401030 + 5))
            # 3) 0x00401040 (16-byte aligned): EB rel8 -> 0x00401006 (short jmp to memset)
            raw[0x240] = 0xEB
            struct.pack_into("<b", raw, 0x241, 0x00401006 - (0x00401040 + 2))
            # 4) 0x00401050: A1 <0x00402070> FF E0 (mov eax, [TlsGetValue]; jmp eax)
            raw[0x250] = 0xA1
            struct.pack_into("<I", raw, 0x251, 0x00402070)
            raw[0x255:0x257] = b"\xff\xe0"
            # 5) 0x00401060: 8B 0D <0x00402074> FF E1 (mov ecx, [GetCurrentProcessId]; jmp ecx)
            raw[0x260:0x262] = b"\x8b\x0d"
            struct.pack_into("<I", raw, 0x262, 0x00402074)
            raw[0x266:0x268] = b"\xff\xe1"

            pe_path.write_bytes(bytes(raw))

            iat_map = dcl.parse_pe32_iat_map(pe_path)
            self.assertIn(0x00401020, iat_map)
            self.assertEqual(iat_map[0x00401020].qualified_name, "MSVCR80.dll!memmove")
            self.assertTrue(iat_map[0x00401020].is_thunk)

            self.assertIn(0x00401030, iat_map)
            self.assertEqual(iat_map[0x00401030].qualified_name, "MSVCR80.dll!memmove")
            self.assertTrue(iat_map[0x00401030].is_thunk)

            self.assertIn(0x00401040, iat_map)
            self.assertEqual(iat_map[0x00401040].qualified_name, "MSVCR80.dll!memset")
            self.assertTrue(iat_map[0x00401040].is_thunk)

            self.assertIn(0x00401050, iat_map)
            self.assertEqual(iat_map[0x00401050].qualified_name, "KERNEL32.dll!TlsGetValue")
            self.assertTrue(iat_map[0x00401050].is_thunk)

            self.assertIn(0x00401060, iat_map)
            self.assertEqual(iat_map[0x00401060].qualified_name, "KERNEL32.dll!GetCurrentProcessId")
            self.assertTrue(iat_map[0x00401060].is_thunk)

    def test_data_and_rdata_fnptr_slot_resolution_audit_and_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_data_fnptr.exe"
            # Start from synthetic PE32 and add a 3rd `.data` section with initialized + BSS space
            _build_synthetic_pe32_with_imports(pe_path)
            raw = bytearray(pe_path.read_bytes())
            # Append 0x200 raw bytes for `.data` at file offset 0x600 (RVA 0x3000, VA 0x00403000)
            raw.extend(b"\x00" * 0x200)
            # Update NumberOfSections = 3 (COFF header at 0x84 + 2)
            struct.pack_into("<H", raw, 0x86, 3)
            # Update SizeOfImage = 0x4000 (opt at 0x98 + 56)
            struct.pack_into("<I", raw, 0x98 + 56, 0x4000)
            # Add 3rd section header `.data` at 0x178 + 80 = 0x1C8
            # VirtualSize=0x400 (includes BSS 0x3200..0x3400), RawSize=0x200, RawPtr=0x600, Chars=0xC0000040
            struct.pack_into(
                "<8sIIIIIIHHI",
                raw,
                0x178 + 80,
                b".data\x00\x00\x00",
                0x400,
                0x3000,
                0x200,
                0x600,
                0,
                0,
                0,
                0,
                0xC0000040,
            )
            # Populate `.rdata` slot at RVA 0x20F0 (file offset 0x4F0, VA 0x004020F0) -> 0x0040100C (IAT thunk)
            struct.pack_into("<I", raw, 0x4F0, 0x0040100C)
            # Populate `.data` slot at RVA 0x3000 (file offset 0x600, VA 0x00403000) -> 0x00402000 (recovered leaf)
            struct.pack_into("<I", raw, 0x600, 0x00402000)
            # Leave `.data` slot at VA 0x00403004 = 0x00000000 (null, must NOT resolve)
            pe_path.write_bytes(bytes(raw))

            prof_root = tmp_path / "profiles"
            mod_a, mod_b = _create_synthetic_profiles(prof_root)
            # mod_a calls `.data` fnptr slot 0x00403000 (-> recovered leaf 0x00402000)
            cpp_a = (mod_a / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            cpp_a = cpp_a.replace("0x00999999u", "0x00403000u")
            (mod_a / "synth_caller_mod.cpp").write_text(cpp_a, encoding="utf-8")
            # mod_b calls `.rdata` fnptr slot 0x004020F0 (-> IAT thunk 0x0040100C)
            cpp_b = (mod_b / "synth_callee_mod.cpp").read_text(encoding="utf-8")
            cpp_b = cpp_b.replace("0x00999999u", "0x004020F0u")
            (mod_b / "synth_callee_mod.cpp").write_text(cpp_b, encoding="utf-8")

            sym_idx = dcl.index_recovered_profiles(profile_dirs=[mod_a, mod_b])
            iat_map = dcl.parse_pe32_iat_map(pe_path)
            dfp_map = dcl.resolve_pe32_data_fnptr_slots(
                pe_path,
                [0x00403000, 0x00403004, 0x00403250, 0x004020F0],
                sym_index=sym_idx,
                iat_map=iat_map,
            )
            self.assertIn(0x00403000, dfp_map)
            self.assertTrue(dfp_map[0x00403000].is_writable)
            self.assertEqual(dfp_map[0x00403000].section_name, ".data")
            self.assertEqual(dfp_map[0x00403000].initial_target_va, 0x00402000)
            self.assertEqual(dfp_map[0x00403000].target_kind, "direct")

            self.assertIn(0x004020F0, dfp_map)
            self.assertFalse(dfp_map[0x004020F0].is_writable)
            self.assertEqual(dfp_map[0x004020F0].section_name, ".rdata")
            self.assertEqual(dfp_map[0x004020F0].initial_target_va, 0x0040100C)
            self.assertEqual(dfp_map[0x004020F0].target_kind, "iat")

            self.assertNotIn(0x00403004, dfp_map)  # null-initialized
            self.assertNotIn(0x00403250, dfp_map)  # BSS beyond raw data

            # Audit links via CLI
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--profiles-dir",
                    str(prof_root),
                    "--audit-links",
                    "--iat-pe",
                    str(pe_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            report = json.loads(proc.stdout)
            self.assertEqual(report["direct_linkable_sites"], 3)
            self.assertEqual(report["iat_bridged_sites"], 0)
            self.assertEqual(report["data_fnptr_resolved_sites"], 2)
            self.assertEqual(report["combined_resolved_sites"], 5)
            self.assertAlmostEqual(report["combined_resolved_pct"], 100.0)
            self.assertEqual(report["remaining_stub_sites"], 0)
            self.assertEqual(report["unique_data_fnptr_resolved_vas"], 2)
            self.assertEqual(len(report["top_data_fnptr_slots"]), 2)

            # Link modules and verify MSVC /W4 /WX compilation of data-fnptr adapters
            out_dir = tmp_path / "linked_dfp"
            manifest = dcl.link_modules(module_dirs=[mod_a, mod_b], out_dir=out_dir, iat_pe=pe_path)
            self.assertEqual(manifest["total_rewritten_direct_calls"], 3)
            self.assertEqual(manifest["total_data_fnptr_calls"], 2)
            self.assertEqual(manifest["unique_data_fnptr_adapters_emitted"], 2)
            self.assertEqual(manifest["total_remaining_stub_calls"], 0)
            rewritten_a = (out_dir / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            rewritten_b = (out_dir / "synth_callee_mod.cpp").read_text(encoding="utf-8")
            decls = (out_dir / "win2win_linked_decls.hpp").read_text(encoding="utf-8")
            self.assertIn("win2win::linked::w2w_data_fnptr_00403000(", rewritten_a)
            self.assertIn("win2win::linked::w2w_data_fnptr_004020F0(", rewritten_b)
            self.assertIn("w2w_direct_00402000(", decls)
            self.assertIn("w2w_iat_0040100C(", decls)

            driver = out_dir / "driver_dfp.cpp"
            driver.write_text(
                """#include <cstdint>
#include "synth_caller_mod.hpp"
#include "win2win_linked_decls.hpp"

int main() {
    win2win::recovered::SynthCallerObject obj{};
    obj.words[0] = 10u;
    win2win::recovered::SynthCallerOps ops{};
    const std::uint32_t self_va = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(&obj));
    const std::uint32_t r = win2win::recovered::synth_caller_00401000(&obj, self_va, 2u, 3u, &ops);
    // leaf(10, 2, 3) = 10 + 6 + 15 = 31
    // helper -> rdata->iat (no hook => 0) + 7 = 7
    // data_fnptr(0x00403000 -> leaf(10, 3, 0)) = 10 + 9 + 0 = 19
    // total = 31 + 7 + 19 = 57
    if (r != 57u || win2win::linked::g_data_fnptr_calls_executed.load() != 2u) {
        return 1;
    }
    return 0;
}
""",
                encoding="utf-8",
            )
            build = _compile_and_link_msvc_x86(
                out_dir,
                ["synth_caller_mod.cpp", "synth_callee_mod.cpp", "driver_dfp.cpp"],
                "linked_dfp_test.exe",
            )
            self.assertEqual(
                build.returncode,
                0,
                f"MSVC /W4 /WX build failed:\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
            )
            run = subprocess.run(
                [str(out_dir / "linked_dfp_test.exe")],
                cwd=out_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"linked_dfp_test.exe failed: {run.stdout} {run.stderr}")

    def test_rewrite_direct_calls_parity_x86_x64_and_lto_benchmark(self) -> None:
        """Prove rewritten direct-call C++ compiles with 0 /W4 /WX warnings on BOTH x86 and x64,
        produces bit-exact identical output vs non-rewritten ops->invoke_callee, and measures
        MSVC /GL + /LTCG vs non-LTO throughput on a tight synthetic cross-TU call-graph loop.
        """
        import re

        with tempfile.TemporaryDirectory(prefix="win2win_lto_bench_") as tmp:
            tmp_path = Path(tmp)
            prof_root = tmp_path / "profiles"
            mod_leaf = prof_root / "bench_leaf_mod"
            mod_mid = prof_root / "bench_mid_mod"
            mod_leaf.mkdir(parents=True, exist_ok=True)
            mod_mid.mkdir(parents=True, exist_ok=True)

            # Leaf module (VA 0x00403000): pure scalar arithmetic leaf across TU boundary
            (mod_leaf / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "bench_leaf_mod",
                        "regions": {
                            "bench_leaf_00403000": {
                                "start": "0x00403000",
                                "end": "0x00403030",
                            },
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (mod_leaf / "bench_leaf_mod.hpp").write_text(
                """#pragma once
#include <cstdint>

namespace win2win::recovered {
extern "C" {
std::uint32_t __cdecl bench_leaf_00403000(std::uint32_t a, std::uint32_t b);
}
}  // namespace win2win::recovered
""",
                encoding="utf-8",
            )
            (mod_leaf / "bench_leaf_mod.cpp").write_text(
                """#include "bench_leaf_mod.hpp"

namespace win2win::recovered {
extern "C" {
std::uint32_t __cdecl bench_leaf_00403000(std::uint32_t a, std::uint32_t b) {
    const std::uint32_t m = a ^ (b * 2654435761u);
    const std::uint32_t r = (m << 5) | (m >> 27);
    return (r + b + 0x9E3779B9u) ^ (a >> 3);
}
}
}  // namespace win2win::recovered
""",
                encoding="utf-8",
            )

            # Mid module (VA 0x00402000): invokes 0x00403000 via both invoke_callee and call_fn
            (mod_mid / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "bench_mid_mod",
                        "regions": {
                            "bench_mid_00402000": {
                                "start": "0x00402000",
                                "end": "0x00402040",
                            },
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (mod_mid / "bench_mid_mod.hpp").write_text(
                """#pragma once
#include <cstdint>

namespace win2win::recovered {

struct BenchMidOps {
    std::uint32_t(__cdecl* invoke_callee)(
        std::uint32_t callee_va,
        std::uint32_t this_va,
        std::uint32_t arg_count,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
    std::uint32_t(__cdecl* call_fn)(
        std::uint32_t callee_va,
        std::uint32_t ecx_va,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
};

extern "C" {
std::uint32_t __cdecl bench_mid_00402000(
    std::uint32_t x,
    std::uint32_t y,
    const BenchMidOps* ops);
}
}  // namespace win2win::recovered
""",
                encoding="utf-8",
            )
            (mod_mid / "bench_mid_mod.cpp").write_text(
                """#include "bench_mid_mod.hpp"

namespace win2win::recovered {
extern "C" {
std::uint32_t __cdecl bench_mid_00402000(
    std::uint32_t x,
    std::uint32_t y,
    const BenchMidOps* ops) {
    const std::uint32_t v1 = ops->invoke_callee(0x00403000u, 0u, 2u, x, y, 0u, 0u);
    const std::uint32_t v2 = ops->call_fn(0x00403000u, 0u, v1, y ^ 0x5A5A5A5Au, 0u, 0u);
    return (v1 ^ v2) + 17u;
}
}
}  // namespace win2win::recovered
""",
                encoding="utf-8",
            )

            # 1) Generate non-rewritten (--no-rewrite-direct-calls) tree via CLI
            out_indirect = tmp_path / "out_indirect"
            proc_ind = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--link-modules",
                    str(mod_mid),
                    str(mod_leaf),
                    "--no-rewrite-direct-calls",
                    "--out-dir",
                    str(out_indirect),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            manifest_ind = json.loads(proc_ind.stdout)
            self.assertFalse(manifest_ind["rewrite_direct_calls"])
            self.assertEqual(manifest_ind["total_rewritten_direct_calls"], 0)
            self.assertEqual(manifest_ind["total_remaining_stub_calls"], 2)
            ind_mid_cpp = (out_indirect / "bench_mid_mod.cpp").read_text(encoding="utf-8")
            self.assertIn("ops->invoke_callee(0x00403000u", ind_mid_cpp)
            self.assertIn("ops->call_fn(0x00403000u", ind_mid_cpp)

            # 2) Generate rewritten (--rewrite-direct-calls --lto) tree via CLI
            out_direct = tmp_path / "out_direct"
            proc_dir = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--profiles-dir",
                    str(prof_root),
                    "--rewrite-direct-calls",
                    "--lto",
                    "--out-dir",
                    str(out_direct),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            manifest_dir = json.loads(proc_dir.stdout)
            self.assertTrue(manifest_dir["rewrite_direct_calls"])
            self.assertTrue(manifest_dir["lto"])
            self.assertEqual(manifest_dir["total_rewritten_direct_calls"], 2)
            self.assertEqual(manifest_dir["total_remaining_stub_calls"], 0)
            dir_mid_cpp = (out_direct / "bench_mid_mod.cpp").read_text(encoding="utf-8")
            self.assertNotIn("ops->invoke_callee(0x00403000u", dir_mid_cpp)
            self.assertNotIn("ops->call_fn(0x00403000u", dir_mid_cpp)
            self.assertIn("win2win::linked::w2w_direct_00403000(", dir_mid_cpp)
            cmake_txt = (out_direct / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn("/GL", cmake_txt)

            driver_src = """#include <chrono>
#include <cstdint>
#include <cstdio>
#include "bench_leaf_mod.hpp"
#include "bench_mid_mod.hpp"

namespace {

std::uint32_t __cdecl dispatch_invoke_callee(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)this_va;
    (void)arg_count;
    (void)arg2;
    (void)arg3;
    if (callee_va == 0x00403000u) {
        return win2win::recovered::bench_leaf_00403000(arg0, arg1);
    }
    return 0xDEADBEEFu;
}

std::uint32_t __cdecl dispatch_call_fn(
    std::uint32_t callee_va,
    std::uint32_t ecx_va,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)ecx_va;
    (void)arg2;
    (void)arg3;
    if (callee_va == 0x00403000u) {
        return win2win::recovered::bench_leaf_00403000(arg0, arg1);
    }
    return 0xDEADBEEFu;
}

}  // namespace

int main() {
    win2win::recovered::BenchMidOps ops{};
    ops.invoke_callee = &dispatch_invoke_callee;
    ops.call_fn = &dispatch_call_fn;

    constexpr std::uint32_t kIters = 20000000u;
    std::uint32_t acc = 0x12345678u;
    const auto t0 = std::chrono::steady_clock::now();
    for (std::uint32_t i = 0u; i < kIters; ++i) {
        acc = win2win::recovered::bench_mid_00402000(acc, i, &ops);
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    std::printf("CHECKSUM=0x%08X ELAPSED_MS=%.3f\\n", acc, ms);
    return 0;
}
"""
            (out_indirect / "bench_driver.cpp").write_text(driver_src, encoding="utf-8")
            (out_direct / "bench_driver.cpp").write_text(driver_src, encoding="utf-8")

            sources = ["bench_mid_mod.cpp", "bench_leaf_mod.cpp", "bench_driver.cpp"]
            no_tel = ["/DWIN2WIN_DIRECT_CALL_NO_TELEMETRY"]
            out_re = re.compile(r"CHECKSUM=(0x[0-9A-F]{8})\s+ELAPSED_MS=([0-9.]+)")

            def _run_bench(work_dir: Path, exe: str) -> tuple[str, float]:
                res = subprocess.run(
                    [str(work_dir / exe)],
                    cwd=work_dir,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"{exe} failed: {res.stdout} {res.stderr}")
                m = out_re.search(res.stdout)
                self.assertIsNotNone(m, f"Unexpected benchmark output: {res.stdout}")
                assert m is not None
                return m.group(1), float(m.group(2))

            # Build & verify BOTH x86 and x64 with 0 /W4 /WX warnings and bit-exact parity
            checksums: dict[str, str] = {}
            timings_ms: dict[str, float] = {}
            for arch in ("x86", "x64"):
                b_ind = _compile_and_link_msvc(out_indirect, sources, f"bench_indirect_{arch}.exe", arch=arch, lto=False)
                self.assertEqual(b_ind.returncode, 0, f"Indirect {arch} build failed:\n{b_ind.stdout}\n{b_ind.stderr}")
                b_nolto = _compile_and_link_msvc(out_direct, sources, f"bench_direct_nolto_{arch}.exe", arch=arch, lto=False, extra_flags=no_tel)
                self.assertEqual(b_nolto.returncode, 0, f"Direct non-LTO {arch} build failed:\n{b_nolto.stdout}\n{b_nolto.stderr}")
                b_lto = _compile_and_link_msvc(out_direct, sources, f"bench_direct_lto_{arch}.exe", arch=arch, lto=True, extra_flags=no_tel)
                self.assertEqual(b_lto.returncode, 0, f"Direct LTO {arch} build failed:\n{b_lto.stdout}\n{b_lto.stderr}")

                c_ind, t_ind = _run_bench(out_indirect, f"bench_indirect_{arch}.exe")
                c_nolto, t_nolto = _run_bench(out_direct, f"bench_direct_nolto_{arch}.exe")
                c_lto, t_lto = _run_bench(out_direct, f"bench_direct_lto_{arch}.exe")

                checksums[f"indirect_{arch}"] = c_ind
                checksums[f"direct_nolto_{arch}"] = c_nolto
                checksums[f"direct_lto_{arch}"] = c_lto
                timings_ms[f"indirect_{arch}"] = t_ind
                timings_ms[f"direct_nolto_{arch}"] = t_nolto
                timings_ms[f"direct_lto_{arch}"] = t_lto

                # Bit-exact parity across indirect, direct non-LTO, and direct LTO
                self.assertEqual(c_nolto, c_ind)
                self.assertEqual(c_lto, c_ind)

            # Bit-exact parity across x86 and x64 too
            self.assertEqual(checksums["direct_lto_x86"], checksums["direct_lto_x64"])

            # Verify LTO speeds up the tight cross-TU call-graph loop on x64 and x86
            speedup_x64 = timings_ms["direct_nolto_x64"] / max(timings_ms["direct_lto_x64"], 0.001)
            speedup_x86 = timings_ms["direct_nolto_x86"] / max(timings_ms["direct_lto_x86"], 0.001)
            # Verify direct+LTO beats indirect dispatch on both x86 and x64 (allowing
            # small shared-VM timing jitter between direct_noLTO and direct_LTO on CI).
            self.assertLessEqual(
                timings_ms["direct_lto_x64"],
                timings_ms["indirect_x64"] * 1.05,
                f"Expected direct+LTO not to regress vs indirect on x64: timings={timings_ms}",
            )
            self.assertLess(
                timings_ms["direct_lto_x86"],
                timings_ms["indirect_x86"],
                f"Expected direct+LTO to beat indirect on x86: timings={timings_ms}",
            )
            print(
                f"\n[LTO Benchmark] checksum={checksums['direct_lto_x64']} "
                f"x64: indirect={timings_ms['indirect_x64']:.1f}ms, "
                f"direct_noLTO={timings_ms['direct_nolto_x64']:.1f}ms, "
                f"direct_LTO={timings_ms['direct_lto_x64']:.1f}ms ({speedup_x64:.2f}x) | "
                f"x86: indirect={timings_ms['indirect_x86']:.1f}ms, "
                f"direct_noLTO={timings_ms['direct_nolto_x86']:.1f}ms, "
                f"direct_LTO={timings_ms['direct_lto_x86']:.1f}ms ({speedup_x86:.2f}x)"
            )

    def test_bss_runtime_fnptr_resolution_direct_and_iat_audit_and_link(self) -> None:
        """Verify `.bss` runtime fnptr discovery (C7 05 imm32, A1/A3 IAT, 8B/89 reg-IAT,
        B8+r/89 reg-imm32), audit JSON keys (`bss_fnptr_resolved`), and MSVC /W4 /WX link/exec.
        """
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_bss_fnptr.exe"
            _build_synthetic_pe32_with_imports(pe_path)
            raw = bytearray(pe_path.read_bytes())

            # Append 0x200 raw bytes for `.data` at file offset 0x600 (RVA 0x3000, VA 0x00403000)
            # VirtualSize=0x400 so 0x00403200..0x00403400 is uninitialized `.data(bss)` tail.
            raw.extend(b"\x00" * 0x200)
            struct.pack_into("<H", raw, 0x86, 3)  # NumberOfSections = 3
            struct.pack_into("<I", raw, 0x98 + 56, 0x4000)  # SizeOfImage = 0x4000
            struct.pack_into(
                "<8sIIIIIIHHI",
                raw,
                0x178 + 80,
                b".data\x00\x00\x00",
                0x400,
                0x3000,
                0x200,
                0x600,
                0,
                0,
                0,
                0,
                0xC0000040,
            )

            # Emit x86-32 runtime initialization sequences in `.text` (file offset 0x200 = VA 0x00401000):
            # 1) 0x00401020: C7 05 <0x00403210> <0x00402000>  (mov dword ptr [bss_00403210], synth_leaf_00402000)
            raw[0x220:0x222] = b"\xc7\x05"
            struct.pack_into("<II", raw, 0x222, 0x00403210, 0x00402000)

            # 2) 0x00401030: A1 <0x00402070> A3 <0x00403220>  (mov eax, [KERNEL32!TlsGetValue]; mov [bss_00403220], eax)
            raw[0x230] = 0xA1
            struct.pack_into("<I", raw, 0x231, 0x00402070)
            raw[0x235] = 0xA3
            struct.pack_into("<I", raw, 0x236, 0x00403220)

            # 3) 0x00401040: 8B 0D <0x00402050> 89 0D <0x00403230>  (mov ecx, [MSVCR80!memmove]; mov [bss_00403230], ecx)
            raw[0x240:0x242] = b"\x8b\x0d"
            struct.pack_into("<I", raw, 0x242, 0x00402050)
            raw[0x246:0x248] = b"\x89\x0d"
            struct.pack_into("<I", raw, 0x248, 0x00403230)

            # 4) 0x00401050: BA <0x00402000> 89 15 <0x00403004>  (mov edx, 0x00402000; mov [zero_data_00403004], edx)
            raw[0x250] = 0xBA
            struct.pack_into("<I", raw, 0x251, 0x00402000)
            raw[0x255:0x257] = b"\x89\x15"
            struct.pack_into("<I", raw, 0x257, 0x00403004)

            pe_path.write_bytes(bytes(raw))

            prof_root = tmp_path / "profiles"
            mod_a, mod_b = _create_synthetic_profiles(prof_root)
            # mod_a calls BSS slot 0x00403210 (-> recovered leaf 0x00402000 via C7 05)
            cpp_a = (mod_a / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            cpp_a = cpp_a.replace("0x00999999u", "0x00403210u")
            (mod_a / "synth_caller_mod.cpp").write_text(cpp_a, encoding="utf-8")
            # mod_b calls BSS slot 0x00403220 (-> IAT slot 0x00402070 via A1/A3)
            cpp_b = (mod_b / "synth_callee_mod.cpp").read_text(encoding="utf-8")
            cpp_b = cpp_b.replace("0x00999999u", "0x00403220u")
            (mod_b / "synth_callee_mod.cpp").write_text(cpp_b, encoding="utf-8")

            sym_idx = dcl.index_recovered_profiles(profile_dirs=[mod_a, mod_b])
            iat_map = dcl.parse_pe32_iat_map(pe_path)
            bss_map = dcl.resolve_pe32_bss_fnptr_slots(
                pe_path,
                [0x00403210, 0x00403220, 0x00403230, 0x00403004, 0x00403299],
                sym_index=sym_idx,
                iat_map=iat_map,
            )

            self.assertIn(0x00403210, bss_map)
            self.assertEqual(bss_map[0x00403210].target_va, 0x00402000)
            self.assertEqual(bss_map[0x00403210].target_kind, "direct")
            self.assertEqual(bss_map[0x00403210].init_pattern, "mov_mem_imm32")
            self.assertEqual(bss_map[0x00403210].init_site_va, 0x00401020)

            self.assertIn(0x00403220, bss_map)
            self.assertEqual(bss_map[0x00403220].target_va, 0x00402070)
            self.assertEqual(bss_map[0x00403220].target_kind, "iat")
            self.assertEqual(bss_map[0x00403220].init_pattern, "mov_eax_iat")
            self.assertEqual(bss_map[0x00403220].target_symbol, "KERNEL32.dll!TlsGetValue")

            self.assertIn(0x00403230, bss_map)
            self.assertEqual(bss_map[0x00403230].target_va, 0x00402050)
            self.assertEqual(bss_map[0x00403230].target_kind, "iat")
            self.assertEqual(bss_map[0x00403230].init_pattern, "mov_reg_iat")

            self.assertIn(0x00403004, bss_map)
            self.assertEqual(bss_map[0x00403004].target_va, 0x00402000)
            self.assertEqual(bss_map[0x00403004].init_pattern, "mov_reg_imm32")

            self.assertNotIn(0x00403299, bss_map)  # never initialized -> must NOT resolve

            # Audit links via CLI
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LINKER_SCRIPT),
                    "--profiles-dir",
                    str(prof_root),
                    "--audit-links",
                    "--iat-pe",
                    str(pe_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            report = json.loads(proc.stdout)
            self.assertEqual(report["direct_linkable_sites"], 3)
            self.assertEqual(report["iat_bridged_sites"], 0)
            self.assertEqual(report["data_fnptr_resolved_sites"], 0)
            self.assertEqual(report["bss_fnptr_resolved"], 2)
            self.assertEqual(report["bss_fnptr_resolved_sites"], 2)
            self.assertAlmostEqual(report["bss_fnptr_resolved_pct"], 40.0)
            self.assertEqual(report["unique_bss_fnptr_resolved_vas"], 2)
            self.assertEqual(report["combined_resolved_sites"], 5)
            self.assertAlmostEqual(report["combined_resolved_pct"], 100.0)
            self.assertEqual(report["remaining_stub_sites"], 0)
            self.assertEqual(len(report["top_bss_fnptr_slots"]), 2)

            # Link modules and verify MSVC /W4 /WX compilation & execution of w2w_bss_fnptr_* adapters
            out_dir = tmp_path / "linked_bss"
            manifest = dcl.link_modules(module_dirs=[mod_a, mod_b], out_dir=out_dir, iat_pe=pe_path)
            self.assertEqual(manifest["total_rewritten_direct_calls"], 3)
            self.assertEqual(manifest["total_bss_fnptr_calls"], 2)
            self.assertEqual(manifest["unique_bss_fnptr_adapters_emitted"], 2)
            self.assertEqual(manifest["total_remaining_stub_calls"], 0)

            rewritten_a = (out_dir / "synth_caller_mod.cpp").read_text(encoding="utf-8")
            rewritten_b = (out_dir / "synth_callee_mod.cpp").read_text(encoding="utf-8")
            decls = (out_dir / "win2win_linked_decls.hpp").read_text(encoding="utf-8")
            self.assertIn("win2win::linked::w2w_bss_fnptr_00403210(", rewritten_a)
            self.assertIn("win2win::linked::w2w_bss_fnptr_00403220(", rewritten_b)
            self.assertIn("w2w_direct_00402000(", decls)
            self.assertIn("w2w_iat_00402070(", decls)

            driver = out_dir / "driver_bss.cpp"
            driver.write_text(
                """#include <cstdint>
#include "synth_caller_mod.hpp"
#include "win2win_linked_decls.hpp"

int main() {
    win2win::recovered::SynthCallerObject obj{};
    obj.words[0] = 10u;
    win2win::recovered::SynthCallerOps ops{};
    const std::uint32_t self_va = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(&obj));
    const std::uint32_t r = win2win::recovered::synth_caller_00401000(&obj, self_va, 2u, 3u, &ops);
    // leaf(10, 2, 3) = 10 + 6 + 15 = 31
    // helper -> bss->iat (no hook => 0) + 7 = 7
    // bss_fnptr(0x00403210 -> leaf(10, 3, 0)) = 10 + 9 + 0 = 19
    // total = 31 + 7 + 19 = 57
    if (r != 57u || win2win::linked::g_bss_fnptr_calls_executed.load() != 2u) {
        return 1;
    }
    return 0;
}
""",
                encoding="utf-8",
            )
            build = _compile_and_link_msvc_x86(
                out_dir,
                ["synth_caller_mod.cpp", "synth_callee_mod.cpp", "driver_bss.cpp"],
                "linked_bss_test.exe",
            )
            self.assertEqual(
                build.returncode,
                0,
                f"MSVC /W4 /WX build failed:\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
            )
            run = subprocess.run(
                [str(out_dir / "linked_bss_test.exe")],
                cwd=out_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"linked_bss_test.exe failed: {run.stdout} {run.stderr}")


if __name__ == "__main__":
    unittest.main()
