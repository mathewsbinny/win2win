#!/usr/bin/env python3
"""CI-portable unit tests for tools/source-reconstruction/build_standalone_x64.py.

Does NOT require BFBC2Game.exe or any local BFBC2 profiles.
Builds a clean-room synthetic 3-module Win32 C++ application
(Module A entry -> direct-linked Module B -> direct-linked Module C),
widens it via `widen_x64.py`, compiles it into a real standalone AMD64 PE32+
`.exe` with MSVC x64 `/W4 /WX /HIGHENTROPYVA`, verifies PE32+ `0x8664` / `0x20B`,
executes 5/5 fresh native Win64 launches, and verifies >4 GB `MEM_TOP_DOWN` pointers.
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
BUILDER_SCRIPT = SRC_RECON_DIR / "build_standalone_x64.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_x64 as bs64  # noqa: E402


def _create_synthetic_3mod_profiles(root: Path) -> tuple[Path, Path, Path]:
    """Create a synthetic 3-module Win32 profile chain (Mod A -> Mod B -> Mod C)."""
    mod_a = root / "synth_mod_a"
    mod_b = root / "synth_mod_b"
    mod_c = root / "synth_mod_c"
    for d in (mod_a, mod_b, mod_c):
        d.mkdir(parents=True, exist_ok=True)

    # Module C: leaf computations (0x00403000, 0x00403010) + pointer-bearing struct with x86 assert
    (mod_c / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_mod_c",
                "regions": {
                    "mod_c_leaf_mul_00403000": {"start": "0x00403000", "end": "0x0040300f"},
                    "mod_c_leaf_xor_00403010": {"start": "0x00403010", "end": "0x0040301f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_c / "synth_mod_c.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

using HostAddr = std::uint32_t;

struct SharedScratch32 {
    std::uint32_t words[16];
};

struct PtrBearingNode32 {
    void* data;
    std::uint32_t count;
};
static_assert(sizeof(PtrBearingNode32) == 8, "PtrBearingNode32 is 8 bytes on x86");

extern "C" {
std::uint32_t __cdecl mod_c_leaf_mul_00403000(
    const SharedScratch32* self,
    std::uint32_t a,
    std::uint32_t b);
std::uint32_t __cdecl mod_c_leaf_xor_00403010(
    SharedScratch32* self,
    std::uint32_t x,
    std::uint32_t y);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_c / "synth_mod_c.cpp").write_text(
        """#include "synth_mod_c.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl mod_c_leaf_mul_00403000(
    const SharedScratch32* self,
    std::uint32_t a,
    std::uint32_t b) {
    return self->words[0] + (a * 7u) + (b * 11u);
}

std::uint32_t __cdecl mod_c_leaf_xor_00403010(
    SharedScratch32* self,
    std::uint32_t x,
    std::uint32_t y) {
    const std::uint32_t val = (self->words[1] ^ (x * 13u)) + y;
    self->words[2] = val;
    return val;
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )

    # Module B: mid-tier caller (0x00402000) -> direct calls Mod C + 1 external stub 0x00999999
    # Also intentionally redefines SharedScratch32 to verify duplicate-struct guarding!
    (mod_b / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_mod_b",
                "regions": {
                    "mod_b_dispatch_00402000": {"start": "0x00402000", "end": "0x0040202f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_b / "synth_mod_b.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

struct SharedScratch32 {
    std::uint32_t words[16];
};

struct ModBOps {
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
std::uint32_t __cdecl mod_b_dispatch_00402000(
    SharedScratch32* self,
    std::uint32_t self_va,
    std::uint32_t p0,
    std::uint32_t p1,
    const ModBOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_b / "synth_mod_b.cpp").write_text(
        """#include "synth_mod_b.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl mod_b_dispatch_00402000(
    SharedScratch32* self,
    std::uint32_t self_va,
    std::uint32_t p0,
    std::uint32_t p1,
    const ModBOps* ops) {
    (void)self;
    const std::uint32_t c0 = ops->invoke_callee(0x00403000u, self_va, 2u, p0, p1, 0u, 0u);
    const std::uint32_t c1 = ops->call_fn(0x00403010u, self_va, p0, p1, 0u, 0u);
    const std::uint32_t ext = ops->invoke_callee(0x00999999u, self_va, 1u, p0, 0u, 0u, 0u);
    return c0 + c1 + (ext & 0xFFu);
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )

    # Module A: top-level app entry (0x00401000) -> direct calls Mod B + Mod C
    (mod_a / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_mod_a",
                "regions": {
                    "mod_a_entry_00401000": {"start": "0x00401000", "end": "0x0040103f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_a / "synth_mod_a.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

struct ModAObject {
    std::uint32_t words[16];
};

struct ModAOps {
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
std::uint32_t __cdecl mod_a_entry_00401000(
    ModAObject* self,
    std::uint32_t self_va,
    std::uint32_t x,
    std::uint32_t y,
    const ModAOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_a / "synth_mod_a.cpp").write_text(
        """#include "synth_mod_a.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl mod_a_entry_00401000(
    ModAObject* self,
    std::uint32_t self_va,
    std::uint32_t x,
    std::uint32_t y,
    const ModAOps* ops) {
    const std::uint32_t from_b = ops->invoke_callee(0x00402000u, self_va, 2u, x, y, 0u, 0u);
    const std::uint32_t from_c = ops->call_fn(0x00403000u, self_va, y, x, 0u, 0u);
    self->words[1] = from_b ^ from_c;
    return from_b + from_c;
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    return mod_a, mod_b, mod_c


def _build_synthetic_pe32_with_rdata_and_data(pe_path: Path) -> Path:
    """Create a valid PE32 x86 binary with .text, .rdata (PAGE_READONLY), and .data (PAGE_READWRITE)."""
    buf = bytearray(0x800)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x010B)
    struct.pack_into("<IIIIII", buf, opt + 16, 0x1000, 0x1000, 0x2000, 0x00400000, 0x1000, 0x200)
    struct.pack_into("<IIIHH", buf, opt + 56, 0x4000, 0x200, 0, 3, 0)
    struct.pack_into("<I", buf, opt + 92, 16)

    sec = opt + 0xE0
    struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".rdata\x00\x00", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    struct.pack_into("<8sIIIIIIHHI", buf, sec + 80, b".data\x00\x00\x00", 0x400, 0x3000, 0x200, 0x600, 0, 0, 0, 0, 0xC0000040)

    struct.pack_into("<II", buf, 0x400, 0x57325731, 0xCAFEBABE)
    struct.pack_into("<II", buf, 0x600, 0x11223344, 0x00000000)

    pe_path.write_bytes(bytes(buf))
    return pe_path


def _create_synthetic_image_bridge_profile(root: Path) -> Path:
    """Create a synthetic module that reads .rdata/.data via ops->read_u32/write_u32."""
    mod = root / "synth_rdata_reader"
    mod.mkdir(parents=True, exist_ok=True)
    (mod / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_rdata_reader",
                "regions": {
                    "read_pe_sections_00401000": {"start": "0x00401000", "end": "0x0040104f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod / "synth_rdata_reader.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

struct RdataProbeObj {
    std::uint32_t words[16];
};

struct RdataProbeOps {
    void* context;
    std::uint32_t (*read_u32)(void*, std::uint32_t);
    void (*write_u32)(void*, std::uint32_t, std::uint32_t);
};

extern "C" {
std::uint32_t __cdecl read_pe_sections_00401000(
    RdataProbeObj* self,
    std::uint32_t self_va,
    std::uint32_t a0,
    std::uint32_t a1,
    const RdataProbeOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod / "synth_rdata_reader.cpp").write_text(
        """#include "synth_rdata_reader.hpp"
#include <cstdlib>

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl read_pe_sections_00401000(
    RdataProbeObj* self,
    std::uint32_t self_va,
    std::uint32_t a0,
    std::uint32_t a1,
    const RdataProbeOps* ops) {
    (void)self_va;
    (void)a0;
    (void)a1;
    const std::uint32_t r0 = ops->read_u32(ops->context, 0x00402000u);
    const std::uint32_t r1 = ops->read_u32(ops->context, 0x00402004u);
    const std::uint32_t d0 = ops->read_u32(ops->context, 0x00403000u);
    const std::uint32_t bss0 = ops->read_u32(ops->context, 0x00403200u);
    ops->write_u32(ops->context, 0x00402000u, 0xDEADBEEFu);
    const std::uint32_t r0_after = ops->read_u32(ops->context, 0x00402000u);
    ops->write_u32(ops->context, 0x00403004u, 0x99887766u);
    const std::uint32_t d1_after = ops->read_u32(ops->context, 0x00403004u);
    if (r0 != 0x57325731u || r1 != 0xCAFEBABEu || d0 != 0x11223344u ||
        bss0 != 0u || r0_after != 0x57325731u || d1_after != 0x99887766u) {
        std::exit(99);
    }
    self->words[0] = r0 ^ r1;
    self->words[1] = d0 ^ d1_after;
    return r0 + d0;
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    return mod


class TestBuildStandaloneX64(unittest.TestCase):
    def test_verify_pe32_plus_x64_rejects_invalid_pe32_and_missing_highentropyva(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "not_a_pe.exe"
            bad.write_bytes(b"NOT_MZ_HEADER")
            with self.assertRaises(ValueError):
                bs64.verify_pe32_plus_x64(bad)

            # PE32 x86 (0x014C / 0x10B) must be rejected
            pe32 = bytearray(0x200)
            pe32[0:2] = b"MZ"
            struct.pack_into("<I", pe32, 0x3C, 0x80)
            pe32[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", pe32, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
            struct.pack_into("<H", pe32, 0x98, 0x010B)
            p32_path = Path(tmp) / "pe32.exe"
            p32_path.write_bytes(bytes(pe32))
            with self.assertRaises(ValueError):
                bs64.verify_pe32_plus_x64(p32_path)

            # PE32+ without HIGHENTROPYVA must be rejected
            pe64_no_he = bytearray(0x200)
            pe64_no_he[0:2] = b"MZ"
            struct.pack_into("<I", pe64_no_he, 0x3C, 0x80)
            pe64_no_he[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", pe64_no_he, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
            struct.pack_into("<H", pe64_no_he, 0x98, 0x020B)
            struct.pack_into("<H", pe64_no_he, 0x98 + 70, 0x0040)  # DYNAMICBASE only
            p64_no_he = Path(tmp) / "pe64_no_he.exe"
            p64_no_he.write_bytes(bytes(pe64_no_he))
            with self.assertRaises(ValueError):
                bs64.verify_pe32_plus_x64(p64_no_he)

            # PE32+ with HIGHENTROPYVA + DYNAMICBASE must pass
            struct.pack_into("<H", pe64_no_he, 0x98 + 70, 0x0060)
            p64_ok = Path(tmp) / "pe64_ok.exe"
            p64_ok.write_bytes(bytes(pe64_no_he))
            info = bs64.verify_pe32_plus_x64(p64_ok)
            self.assertTrue(info["valid_pe32_plus_x64"])
            self.assertEqual(info["machine"], "0x8664")
            self.assertEqual(info["magic"], "0x20b")
            self.assertTrue(info["high_entropy_va"])
            self.assertTrue(info["dynamic_base"])

    def test_build_3module_standalone_x64_exe_5_launches(self) -> None:
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat / cl.exe) not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mod_a, mod_b, mod_c = _create_synthetic_3mod_profiles(tmp_path / "profiles")
            out_dir = tmp_path / "standalone_x64_out"
            json_out = tmp_path / "receipt_x64.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BUILDER_SCRIPT),
                    "--profiles",
                    str(mod_a),
                    str(mod_b),
                    str(mod_c),
                    "--out-dir",
                    str(out_dir),
                    "--exe-name",
                    "synth_3mod_x64.exe",
                    "--launches",
                    "5",
                    "--entry-va",
                    "0x00401000",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"build_standalone_x64.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            report = json.loads(proc.stdout)
            self.assertEqual(report["schema"], "win2win.standalone-x64-build.v1")
            self.assertEqual(report["module_count"], 3)
            self.assertEqual(report["total_linked_functions"], 4)
            self.assertEqual(report["rewritten_direct_call_sites"], 4)
            self.assertEqual(report["remaining_stub_call_sites"], 1)
            self.assertEqual(report["compiler_warnings"], 0)
            self.assertTrue(json_out.is_file())

            # Verify widened_src tree contents
            widened_dir = Path(report["widened_src_dir"])
            self.assertTrue((widened_dir / "CMakeLists.txt").is_file())
            self.assertTrue((widened_dir / "win2win_win64_runtime.hpp").is_file())
            self.assertTrue((widened_dir / "standalone_x64_main.cpp").is_file())
            widened_c_hpp = (widened_dir / "synth_mod_c.hpp").read_text(encoding="utf-8")
            self.assertNotIn("__cdecl", widened_c_hpp)
            self.assertIn("using HostAddr = std::uintptr_t;", widened_c_hpp)
            self.assertIn("#if defined(_M_IX86) || defined(__i386__)", widened_c_hpp)

            widening = report["widening"]
            self.assertGreaterEqual(widening["files_widened"], 7)
            self.assertGreater(widening["calling_conventions_stripped"], 0)
            self.assertEqual(widening["host_address_typedefs_widened"], 1)
            self.assertEqual(widening["x86_static_asserts_guarded"], 1)

            # Verify PE32+ headers
            pe64 = report["pe32_plus"]
            self.assertTrue(pe64["valid_pe32_plus_x64"])
            self.assertEqual(pe64["machine"], "0x8664")
            self.assertEqual(pe64["magic"], "0x20b")
            self.assertTrue(pe64["high_entropy_va"])
            self.assertTrue(pe64["dynamic_base"])
            self.assertGreater(pe64["file_size_bytes"], 4096)

            # Verify 5/5 identical fresh native Win64 launches + >4 GB pointer check
            ver = report["verification"]
            self.assertEqual(ver["launches_requested"], 5)
            self.assertEqual(ver["launches_passed"], 5)
            self.assertTrue(ver["deterministic"])
            self.assertEqual(len(ver["output_sha256"]), 64)

            tel = ver["telemetry"]
            self.assertEqual(tel["ptr_size"], 8)
            self.assertTrue(tel["above_4gb_verified"])
            # Entry (1) + ModA->ModB (1) + ModB->ModC x2 (2) + ModA->ModC (1) = 5 direct calls!
            self.assertEqual(tel["direct_calls_executed"], 5)
            self.assertEqual(tel["external_stub_calls_executed"], 1)
            self.assertGreater(tel["win64_api_calls_executed"], 0)

    def test_profiles_dir_auto_discovery_chunked_mp_and_skip_unwidenable(self) -> None:
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat / cl.exe) not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            profiles_root = tmp_path / "profiles"
            _create_synthetic_3mod_profiles(profiles_root)

            # Add a 4th module with an intentional x64 pointer-to-int32 narrowing cast
            # that must fail closed under MSVC x64 /W4 /WX and be cleanly skipped.
            bad_mod = profiles_root / "synth_unwidenable"
            bad_mod.mkdir(parents=True, exist_ok=True)
            (bad_mod / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "synth_unwidenable",
                        "regions": {
                            "bad_narrow_00409000": {"start": "0x00409000", "end": "0x0040901f"},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (bad_mod / "synth_unwidenable.hpp").write_text(
                """#pragma once
#include <cstdint>
namespace win2win::recovered {
extern "C" {
std::int32_t __cdecl bad_narrow_00409000(void* p);
}
}
""",
                encoding="utf-8",
            )
            (bad_mod / "synth_unwidenable.cpp").write_text(
                """#include "synth_unwidenable.hpp"
namespace win2win::recovered {
extern "C" {
std::int32_t __cdecl bad_narrow_00409000(void* p) {
    return (std::int32_t)p;
}
}
}
""",
                encoding="utf-8",
            )

            out_dir = tmp_path / "auto_chunked_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BUILDER_SCRIPT),
                    "--profiles-dir",
                    str(profiles_root),
                    "--skip-unwidenable",
                    "--compile-batch-size",
                    "2",
                    "--out-dir",
                    str(out_dir),
                    "--exe-name",
                    "synth_auto_chunked_x64.exe",
                    "--launches",
                    "3",
                    "--entry-va",
                    "0x00401000",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Auto-discovery + chunked /MP build failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            report = json.loads(proc.stdout)
            self.assertEqual(report["schema"], "win2win.standalone-x64-build.v1")
            self.assertEqual(report["module_count"], 3)
            self.assertEqual(sorted(report["modules"]), ["synth_mod_a", "synth_mod_b", "synth_mod_c"])
            self.assertEqual(len(report["skipped_modules"]), 1)
            self.assertEqual(report["skipped_modules"][0]["module"], "synth_unwidenable")
            self.assertEqual(report["compile_batch_size"], 2)
            # 3 module CPPs + standalone_x64_main.cpp = 4 TUs -> 2 batches of 2
            self.assertEqual(report["compile_batches"], 2)
            self.assertTrue((out_dir / "msvc_x64_compile_batch_000.rsp").is_file())
            self.assertTrue((out_dir / "msvc_x64_compile_batch_001.rsp").is_file())
            self.assertEqual(report["compiler_warnings"], 0)
            self.assertTrue(report["pe32_plus"]["valid_pe32_plus_x64"])
            self.assertEqual(report["verification"]["launches_passed"], 3)
            self.assertTrue(report["verification"]["deterministic"])
            self.assertEqual(report["verification"]["telemetry"]["ptr_size"], 8)
            self.assertTrue(report["verification"]["telemetry"]["above_4gb_verified"])

    def test_build_standalone_x64_with_image_bridge_pe_rdata_and_fail_closed_sha256(self) -> None:
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat / cl.exe) not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = _build_synthetic_pe32_with_rdata_and_data(tmp_path / "synth_image.exe")
            mod_dir = _create_synthetic_image_bridge_profile(tmp_path / "profiles")
            out_dir = tmp_path / "standalone_x64_img_out"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BUILDER_SCRIPT),
                    "--profiles",
                    str(mod_dir),
                    "--image-bridge-pe",
                    str(pe_path),
                    "--out-dir",
                    str(out_dir),
                    "--exe-name",
                    "synth_img_win64.exe",
                    "--launches",
                    "3",
                    "--entry-va",
                    "0x00401000",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"build_standalone_x64.py --image-bridge-pe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            report = json.loads(proc.stdout)
            self.assertEqual(report["compiler_warnings"], 0)
            self.assertTrue(report["pe32_plus"]["valid_pe32_plus_x64"])
            self.assertTrue(report["pe_image_bridge_loaded"])
            self.assertEqual(report["pe_image_sections_mapped"], 2)
            self.assertIsNotNone(report["pe_image_bridge"])

            ver = report["verification"]
            self.assertEqual(ver["launches_passed"], 3)
            self.assertTrue(ver["deterministic"])
            tel = ver["telemetry"]
            self.assertEqual(tel["ptr_size"], 8)
            self.assertTrue(tel["above_4gb_verified"])
            self.assertTrue(tel["pe_image_bridge_loaded"])
            self.assertEqual(tel["pe_image_sections_mapped"], 2)

            # Verify clean-room header exists in widened_src and contains zero embedded .rdata constants
            widened_dir = Path(report["widened_src_dir"])
            bridge_hpp = (widened_dir / "win2win_pe_image_bridge.hpp").read_text(encoding="utf-8")
            self.assertIn("kExpectedPeSha256", bridge_hpp)
            self.assertNotIn("57325731", bridge_hpp.upper())
            self.assertNotIn("CAFEBABE", bridge_hpp.upper())

            # Verify fail-closed SHA-256 rejection on tampered PE via WIN2WIN_PE_IMAGE_PATH
            tampered_pe = tmp_path / "tampered.exe"
            tampered_bytes = bytearray(pe_path.read_bytes())
            tampered_bytes[0x400] ^= 0xFF
            tampered_pe.write_bytes(bytes(tampered_bytes))
            env = dict(os.environ)
            env["WIN2WIN_PE_IMAGE_PATH"] = str(tampered_pe)
            bad_proc = subprocess.run(
                [str(out_dir / "synth_img_win64.exe")],
                cwd=out_dir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 3)
            self.assertIn("PeImageBridge load failed", bad_proc.stderr)

    def test_use_lld_link_option_and_fallback(self) -> None:
        from unittest import mock

        parser = bs64._build_arg_parser()
        default_args = parser.parse_args(["--out-dir", "out"])
        self.assertFalse(default_args.use_lld_link)
        lld_args = parser.parse_args(["--out-dir", "out", "--use-lld-link"])
        self.assertTrue(lld_args.use_lld_link)

        with tempfile.TemporaryDirectory(prefix="win2win_lld_x64_") as tmp:
            tmp_path = Path(tmp)
            mod_a, mod_b, mod_c = _create_synthetic_3mod_profiles(tmp_path / "profiles")

            # Fallback path when lld-link is not installed
            out_fb = tmp_path / "out_fallback"
            with mock.patch.object(bs64, "find_lld_link", return_value=None):
                rep_fb = bs64.build_standalone_x64(
                    module_dirs=[mod_a, mod_b, mod_c],
                    out_dir=out_fb,
                    exe_name="synth_fb_x64.exe",
                    launches=2,
                    entry_vas=[0x00401000],
                    use_lld_link=True,
                )
            self.assertEqual(rep_fb["linker"], "link.exe")
            self.assertTrue(rep_fb["pe32_plus"]["valid_pe32_plus_x64"])
            self.assertTrue(rep_fb["verification"]["deterministic"])

            # Real lld-link path when installed
            if bs64.find_lld_link() is not None:
                out_lld = tmp_path / "out_lld"
                rep_lld = bs64.build_standalone_x64(
                    module_dirs=[mod_a, mod_b, mod_c],
                    out_dir=out_lld,
                    exe_name="synth_lld_x64.exe",
                    launches=2,
                    entry_vas=[0x00401000],
                    use_lld_link=True,
                )
                self.assertEqual(rep_lld["linker"], "lld-link")
                self.assertTrue(rep_lld["pe32_plus"]["valid_pe32_plus_x64"])
                self.assertTrue(rep_lld["verification"]["deterministic"])
                self.assertEqual(
                    rep_lld["verification"]["output_sha256"],
                    rep_fb["verification"]["output_sha256"],
                )

    def test_use_pch_lto_and_rewrite_direct_calls_x64(self) -> None:
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat / cl.exe) not available")

        parser = bs64._build_arg_parser()
        default_args = parser.parse_args(["--out-dir", "out"])
        self.assertFalse(default_args.use_pch)
        self.assertFalse(default_args.lto)
        self.assertTrue(default_args.rewrite_direct_calls)
        opt_args = parser.parse_args(
            ["--out-dir", "out", "--use-pch", "--lto", "--no-rewrite-direct-calls"]
        )
        self.assertTrue(opt_args.use_pch)
        self.assertTrue(opt_args.lto)
        self.assertFalse(opt_args.rewrite_direct_calls)

        with tempfile.TemporaryDirectory(prefix="win2win_pch_lto_x64_") as tmp:
            tmp_path = Path(tmp)
            mod_a, mod_b, mod_c = _create_synthetic_3mod_profiles(tmp_path / "profiles")

            out_baseline = tmp_path / "out_baseline"
            rep_base = bs64.build_standalone_x64(
                module_dirs=[mod_a, mod_b, mod_c],
                out_dir=out_baseline,
                exe_name="synth_base_x64.exe",
                launches=2,
                entry_vas=[0x00401000],
            )

            out_pch_lto = tmp_path / "out_pch_lto"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BUILDER_SCRIPT),
                    "--profiles",
                    str(mod_a),
                    str(mod_b),
                    str(mod_c),
                    "--out-dir",
                    str(out_pch_lto),
                    "--exe-name",
                    "synth_pch_lto_x64.exe",
                    "--launches",
                    "3",
                    "--entry-va",
                    "0x00401000",
                    "--use-pch",
                    "--lto",
                    "--rewrite-direct-calls",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"build_standalone_x64 --use-pch --lto failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            rep_pch = json.loads(proc.stdout)
            self.assertTrue(rep_pch["use_pch"])
            self.assertTrue(rep_pch["lto"])
            self.assertTrue(rep_pch["rewrite_direct_calls"])
            self.assertEqual(rep_pch["compiler_warnings"], 0)
            self.assertTrue(rep_pch["pe32_plus"]["valid_pe32_plus_x64"])
            self.assertTrue(rep_pch["verification"]["deterministic"])
            self.assertEqual(
                rep_pch["verification"]["output_sha256"],
                rep_base["verification"]["output_sha256"],
            )

            # Verify PCH + LTO response files and artifacts
            pch_rsp = (out_pch_lto / "msvc_x64_pch.rsp").read_text(encoding="utf-8")
            compile_rsp = (out_pch_lto / "msvc_x64_compile.rsp").read_text(encoding="utf-8")
            link_rsp = (out_pch_lto / "msvc_x64_link.rsp").read_text(encoding="utf-8")
            self.assertIn('/Yc"win2win_linked_decls.hpp"', pch_rsp)
            self.assertIn("/GL", pch_rsp)
            self.assertIn('/Yu"win2win_linked_decls.hpp"', compile_rsp)
            self.assertIn('/FI"win2win_linked_decls.hpp"', compile_rsp)
            self.assertIn("/GL", compile_rsp)
            self.assertIn("/LTCG", link_rsp)
            self.assertIn("win2win_pch.obj", link_rsp)
            self.assertTrue((out_pch_lto / "obj" / "win2win_linked_decls.pch").is_file())

    def test_omitted_entry_va_preserves_data_fnptr_adapters_x64(self) -> None:
        """Wave 48C regression test: omitting --entry-va must NOT drop w2w_data_fnptr_* adapters
        when re-emitting win2win_linked_decls.hpp on x64.
        """
        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat / cl.exe) not available")

        with tempfile.TemporaryDirectory(prefix="win2win_dfp_auto_x64_") as tmp:
            tmp_path = Path(tmp)
            # Build minimal PE32 with `.data` fnptr slot 0x00404000 -> 0x00403010 (recovered helper)
            pe_path = tmp_path / "synth_dfp_x64.exe"
            buf = bytearray(0x800)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x80)
            buf[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
            opt = 0x98
            struct.pack_into("<H", buf, opt, 0x010B)
            struct.pack_into("<IIIIII", buf, opt + 16, 0x1000, 0x1000, 0x2000, 0x00400000, 0x1000, 0x200)
            struct.pack_into("<IIIHH", buf, opt + 56, 0x5000, 0x200, 0, 3, 0)
            struct.pack_into("<I", buf, opt + 92, 16)
            sec = opt + 0xE0
            struct.pack_into("<8sIIIIIIHHI", buf, sec, b".text\x00\x00\x00", 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
            struct.pack_into("<8sIIIIIIHHI", buf, sec + 40, b".rdata\x00\x00", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
            struct.pack_into("<8sIIIIIIHHI", buf, sec + 80, b".data\x00\x00\x00", 0x200, 0x4000, 0x200, 0x600, 0, 0, 0, 0, 0xC0000040)
            # `.data` slot at VA 0x00404000 (file offset 0x600) -> 0x00403010 (mod_c helper)
            struct.pack_into("<I", buf, 0x600, 0x00403010)
            pe_path.write_bytes(bytes(buf))

            mod_a, mod_b, mod_c = _create_synthetic_3mod_profiles(tmp_path / "profiles")
            cpp_b = (mod_b / "synth_mod_b.cpp").read_text(encoding="utf-8")
            cpp_b = cpp_b.replace("0x00999999u", "0x00404000u")
            (mod_b / "synth_mod_b.cpp").write_text(cpp_b, encoding="utf-8")

            out_dir = tmp_path / "out_dfp_auto_x64"
            # Explicitly OMIT --entry-va so build_standalone_x64 takes the auto-probe re-emit path!
            rep = bs64.build_standalone_x64(
                module_dirs=[mod_a, mod_b, mod_c],
                out_dir=out_dir,
                exe_name="synth_dfp_auto_x64.exe",
                launches=2,
                entry_vas=None,
                iat_pe=pe_path,
                use_pch=True,
            )
            self.assertEqual(rep["compiler_warnings"], 0)
            self.assertEqual(rep["data_fnptr_call_sites"], 1)
            self.assertEqual(rep["unique_data_fnptr_adapters_emitted"], 1)
            self.assertTrue(rep["pe32_plus"]["valid_pe32_plus_x64"])
            self.assertTrue(rep["verification"]["deterministic"])
            decls_txt = (Path(rep["widened_src_dir"]) / "win2win_linked_decls.hpp").read_text(encoding="utf-8")
            self.assertIn("w2w_data_fnptr_00404000(", decls_txt)

    def test_boot_bridge_flag_emits_compiles_links_and_launches_x64(self) -> None:
        """Wave 50B regression test: --boot-bridge wires standalone_boot_bridge + src/runtime/
        into build_standalone_x64.py with 0 /W4 /WX warnings and clean headless AMD64 launches.
        """
        parser = bs64._build_arg_parser()
        default_args = parser.parse_args(["--out-dir", "out"])
        self.assertFalse(default_args.boot_bridge)
        bb_args = parser.parse_args(["--out-dir", "out", "--boot-bridge"])
        self.assertTrue(bb_args.boot_bridge)

        if bs64.find_vcvars64() is None and shutil.which("cl.exe") is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat / cl.exe) not available")

        with tempfile.TemporaryDirectory(prefix="win2win_boot_bridge_x64_") as tmp:
            tmp_path = Path(tmp)
            mod_a, mod_b, mod_c = _create_synthetic_3mod_profiles(tmp_path / "profiles")
            out_dir = tmp_path / "out_boot_bridge_x64"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BUILDER_SCRIPT),
                    "--profiles",
                    str(mod_a),
                    str(mod_b),
                    str(mod_c),
                    "--out-dir",
                    str(out_dir),
                    "--exe-name",
                    "synth_boot_bridge_x64.exe",
                    "--launches",
                    "3",
                    "--entry-va",
                    "0x00401000",
                    "--boot-bridge",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"build_standalone_x64.py --boot-bridge failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            report = json.loads(proc.stdout)
            self.assertEqual(report["schema"], "win2win.standalone-x64-build.v1")
            self.assertTrue(report["boot_bridge"])
            self.assertIsNotNone(report["boot_bridge_manifest"])
            self.assertEqual(report["boot_bridge_manifest"]["arch"], "x64")
            self.assertTrue(report["boot_bridge_manifest"]["default_headless"])
            self.assertEqual(report["compiler_warnings"], 0)
            self.assertIn("/SUBSYSTEM:WINDOWS", report["compiler_flags"])
            self.assertIsNotNone(report["runtime_include_dir"])
            self.assertTrue(Path(report["runtime_include_dir"]).is_dir())

            # Verify boot bridge files & src/runtime include path wiring
            widened_dir = Path(report["widened_src_dir"])
            self.assertTrue((widened_dir / "win2win_boot_bridge.hpp").is_file())
            self.assertTrue((widened_dir / "win2win_boot_bridge.cpp").is_file())
            self.assertTrue((widened_dir / "win2win_boot_bridge_manifest.json").is_file())

            compile_rsp = (out_dir / "msvc_x64_compile.rsp").read_text(encoding="utf-8")
            link_rsp = (out_dir / "msvc_x64_link.rsp").read_text(encoding="utf-8")
            cmake_txt = (widened_dir / "CMakeLists.txt").read_text(encoding="utf-8")
            self.assertIn(str(REPO_ROOT / "src" / "runtime"), compile_rsp)
            self.assertIn("win2win_boot_bridge.cpp", compile_rsp)
            self.assertIn("/SUBSYSTEM:WINDOWS", link_rsp)
            self.assertIn("user32.lib", link_rsp)
            self.assertIn("winmm.lib", link_rsp)
            self.assertIn("win2win_boot_bridge.cpp", cmake_txt)
            self.assertIn("user32", cmake_txt)
            self.assertIn("winmm", cmake_txt)

            # Verify PE32+ headers & 3/3 deterministic headless Win64 launches
            pe64 = report["pe32_plus"]
            self.assertTrue(pe64["valid_pe32_plus_x64"])
            self.assertEqual(pe64["machine"], "0x8664")
            self.assertEqual(pe64["magic"], "0x20b")
            self.assertTrue(pe64["high_entropy_va"])

            ver = report["verification"]
            self.assertEqual(ver["launches_passed"], 3)
            self.assertTrue(ver["deterministic"])
            tel = ver["telemetry"]
            self.assertEqual(tel["ptr_size"], 8)
            self.assertTrue(tel["above_4gb_verified"])
            self.assertTrue(tel["boot_bridge"])
            self.assertEqual(tel["direct_calls_executed"], 5)
            self.assertEqual(tel["external_stub_calls_executed"], 1)


if __name__ == "__main__":
    unittest.main()
