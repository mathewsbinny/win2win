#!/usr/bin/env python3
"""CI-portable unit & native x86/x64 E2E tests for pe_image_bridge.py.

Does NOT require BFBC2Game.exe or any external game files.
Builds a synthetic PE32 executable containing `.text`, `.rdata` (magic string,
constant table, and CRT `__xi`/`__xc` initializer tables), `.data` (initialized
globals + uninitialized tail), and `.bss`, generates `win2win_pe_image_bridge.hpp`,
compiles a native C++20 verification harness under BOTH MSVC x86 and MSVC x64
(`/std:c++20 /W4 /WX`), and executes both binaries to verify:
  - Fail-closed SHA-256 verification rejects tampered / resized PE files.
  - `.rdata` constants read identically at exact guest VAs.
  - `.data` is initialized & writable; `.bss` is zero-initialized & writable.
  - `.rdata` OS page protection is `PAGE_READONLY` via `VirtualQuery`.
  - `run_crt_initializers()` dispatches 3 registered initializers in exact VA order.
  - Win64 >4 GB (`MEM_TOP_DOWN`) arenas translate guest VAs cleanly without truncation.
"""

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
BRIDGE_SCRIPT = SRC_RECON_DIR / "pe_image_bridge.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import pe_image_bridge as pib  # noqa: E402
from safe_pe_parser import SafePEError  # noqa: E402

IMAGE_BASE = 0x00400000
TEXT_RVA = 0x00001000
RDATA_RVA = 0x00002000
DATA_RVA = 0x00004000
BSS_RVA = 0x00006000

MAGIC_STRING = b"WIN2WIN_CLEAN_ROOM_RDATA_MAGIC\x00"
MAGIC_STRING_VA = IMAGE_BASE + RDATA_RVA + 0x000
CONST_TABLE_VA = IMAGE_BASE + RDATA_RVA + 0x040
CONST_TABLE_VALUES = (0x11223344, 0x55667788, 0xCAFEBABE, 0xDEADBEEF)

XI_TABLE_START_VA = IMAGE_BASE + RDATA_RVA + 0x080
XI_TABLE_END_VA = XI_TABLE_START_VA + 12  # [0, 0x00401100, 0]
XC_TABLE_START_VA = IMAGE_BASE + RDATA_RVA + 0x0A0
XC_TABLE_END_VA = XC_TABLE_START_VA + 16  # [0, 0x00401200, 0x00401300, 0]

INIT_VA_1 = 0x00401100  # C initializer (__xi)
INIT_VA_2 = 0x00401200  # C++ initializer 1 (__xc)
INIT_VA_3 = 0x00401300  # C++ initializer 2 (__xc)

DATA_GLOBAL0_VA = IMAGE_BASE + DATA_RVA + 0x000
DATA_GLOBAL1_VA = IMAGE_BASE + DATA_RVA + 0x004
DATA_TAIL_ZERO_VA = IMAGE_BASE + DATA_RVA + 0x0400  # beyond 0x200 raw size
BSS_START_VA = IMAGE_BASE + BSS_RVA + 0x000
BSS_MID_VA = IMAGE_BASE + BSS_RVA + 0x0800


def _build_synthetic_pe32(*, pe32_plus: bool = False) -> bytes:
    """Build a valid synthetic PE32 (or PE32+) binary with .text/.rdata/.data/.bss."""
    text_raw = b"\xC3" + b"\x90" * 0x1FF

    rdata_buf = bytearray(0x400)
    rdata_buf[0x000 : len(MAGIC_STRING)] = MAGIC_STRING
    for idx, val in enumerate(CONST_TABLE_VALUES):
        struct.pack_into("<I", rdata_buf, 0x040 + idx * 4, val)
    # __xi table: [0, INIT_VA_1, 0]
    struct.pack_into("<III", rdata_buf, 0x080, 0, INIT_VA_1, 0)
    # __xc table: [0, INIT_VA_2, INIT_VA_3, 0]
    struct.pack_into("<IIII", rdata_buf, 0x0A0, 0, INIT_VA_2, INIT_VA_3, 0)

    data_buf = bytearray(0x200)
    struct.pack_into("<II", data_buf, 0x000, 0xA1B2C3D4, 0x00001337)

    # (name8, vaddr, vsize, raw_bytes, characteristics)
    sections = [
        (b".text\x00\x00\x00", TEXT_RVA, 0x0200, text_raw, 0x60000020),
        (b".rdata\x00\x00", RDATA_RVA, 0x1000, bytes(rdata_buf), 0x40000040),
        (b".data\x00\x00\x00", DATA_RVA, 0x1200, bytes(data_buf), 0xC0000040),
        (b".bss\x00\x00\x00\x00", BSS_RVA, 0x2000, b"", 0xC0000080),
    ]

    e_lfanew = 0x80
    opt_size = 240 if pe32_plus else 224
    headers_raw_end = e_lfanew + 4 + 20 + opt_size + len(sections) * 40
    size_of_headers = ((headers_raw_end + 0x1FF) // 0x200) * 0x200

    file_cursor = size_of_headers
    sec_entries: list[tuple[bytes, int, int, int, int, int]] = []
    sec_payloads: list[tuple[int, bytes]] = []
    max_v_end = 0x1000

    for name8, vaddr, vsize, raw_bytes, chars in sections:
        padded_len = ((len(raw_bytes) + 0x1FF) // 0x200) * 0x200 if raw_bytes else 0
        raw_padded = raw_bytes.ljust(padded_len, b"\x00")
        raw_ptr = file_cursor if padded_len > 0 else 0
        file_cursor += padded_len
        sec_entries.append((name8, vsize, vaddr, padded_len, raw_ptr, chars))
        if padded_len > 0:
            sec_payloads.append((raw_ptr, raw_padded))
        max_v_end = max(max_v_end, vaddr + max(vsize, padded_len))

    size_of_image = ((max_v_end + 0xFFF) // 0x1000) * 0x1000
    buf = bytearray(file_cursor)

    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature + COFF header
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    machine = 0x8664 if pe32_plus else 0x014C
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        len(sec_entries),
        0x66000000,
        0,
        0,
        opt_size,
        0x0102,
    )

    # Optional Header
    opt_off = e_lfanew + 24
    if not pe32_plus:
        struct.pack_into("<H", buf, opt_off, 0x10B)
        struct.pack_into(
            "<IIIIII",
            buf,
            opt_off + 16,
            TEXT_RVA,      # AddressOfEntryPoint
            TEXT_RVA,      # BaseOfCode
            RDATA_RVA,     # BaseOfData
            IMAGE_BASE,    # ImageBase
            0x1000,        # SectionAlignment
            0x200,         # FileAlignment
        )
        struct.pack_into("<IIIHH", buf, opt_off + 56, size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<I", buf, opt_off + 92, 16)
    else:
        struct.pack_into("<H", buf, opt_off, 0x20B)
        struct.pack_into(
            "<IIQII",
            buf,
            opt_off + 16,
            TEXT_RVA,
            TEXT_RVA,
            0x140000000,
            0x1000,
            0x200,
        )
        struct.pack_into("<IIIHH", buf, opt_off + 56, size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<I", buf, opt_off + 108, 16)

    # Section table
    sec_off = opt_off + opt_size
    for idx, (name8, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate(sec_entries):
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            sec_off + idx * 40,
            name8,
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
            0,
            0,
            0,
            0,
            chars,
        )

    for raw_ptr, payload in sec_payloads:
        buf[raw_ptr : raw_ptr + len(payload)] = payload

    return bytes(buf)


def _find_msvc_vcvars(arch: str) -> Path | None:
    """Locate MSVC vcvars batch script for `x86` or `x64` via `vswhere.exe`."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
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
    build_dir = Path(inst) / "VC" / "Auxiliary" / "Build"
    if arch == "x86":
        for name in ("vcvarsamd64_x86.bat", "vcvars32.bat"):
            cand = build_dir / name
            if cand.exists():
                return cand
    elif arch == "x64":
        cand = build_dir / "vcvars64.bat"
        if cand.exists():
            return cand
    return None


def _build_cpp_test_harness() -> str:
    return f"""#include "win2win_pe_image_bridge.hpp"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {{

std::vector<std::uint32_t> g_init_order;

std::int32_t __cdecl init_c_first() {{
    g_init_order.push_back(0x{INIT_VA_1:08X}u);
    return 0;
}}

void __cdecl init_cpp_second() {{
    g_init_order.push_back(0x{INIT_VA_2:08X}u);
}}

void __cdecl init_cpp_third() {{
    g_init_order.push_back(0x{INIT_VA_3:08X}u);
}}

bool verify_mapped_bridge(const win2win::pe_bridge::PeImageBridge& bridge_const,
                          win2win::pe_bridge::PeImageBridge& bridge,
                          bool expect_above_4gb) {{
    if (!bridge.is_loaded()) {{
        std::fprintf(stderr, "FAIL: bridge not loaded\\n");
        return false;
    }}

#if defined(_WIN64)
    if (expect_above_4gb) {{
        const std::uintptr_t base_addr = reinterpret_cast<std::uintptr_t>(bridge.arena_base());
        if (base_addr <= 0xFFFFFFFFull) {{
            std::fprintf(stderr, "FAIL: expected >4GB arena, got 0x%llX\\n",
                         static_cast<unsigned long long>(base_addr));
            return false;
        }}
    }}
#else
    (void)expect_above_4gb;
#endif

    // 1. Verify .rdata magic string via guest_va_to_host_ptr
    const char* magic_ptr = static_cast<const char*>(
        bridge_const.guest_va_to_const_host_ptr(0x{MAGIC_STRING_VA:08X}u, 31u));
    if (magic_ptr == nullptr || std::strcmp(magic_ptr, "WIN2WIN_CLEAN_ROOM_RDATA_MAGIC") != 0) {{
        std::fprintf(stderr, "FAIL: .rdata magic string mismatch\\n");
        return false;
    }}

    // 2. Verify .rdata constant table via guest_read_u32 / u16 / u8
    const std::uint32_t expected_tbl[4] = {{
        0x{CONST_TABLE_VALUES[0]:08X}u,
        0x{CONST_TABLE_VALUES[1]:08X}u,
        0x{CONST_TABLE_VALUES[2]:08X}u,
        0x{CONST_TABLE_VALUES[3]:08X}u,
    }};
    for (std::uint32_t i = 0; i < 4u; ++i) {{
        std::uint32_t actual = 0u;
        if (!bridge.guest_read_u32(0x{CONST_TABLE_VA:08X}u + i * 4u, actual) || actual != expected_tbl[i]) {{
            std::fprintf(stderr, "FAIL: .rdata table[%u] mismatch: got 0x%08X\\n", i, actual);
            return false;
        }}
    }}
    std::uint16_t lo16 = 0u;
    std::uint8_t lo8 = 0u;
    if (!bridge.guest_read_u16(0x{CONST_TABLE_VA:08X}u, lo16) || lo16 != 0x3344u ||
        !bridge.guest_read_u8(0x{CONST_TABLE_VA:08X}u, lo8) || lo8 != 0x44u) {{
        std::fprintf(stderr, "FAIL: .rdata u16/u8 read mismatch\\n");
        return false;
    }}

    // 3. Confirm .rdata OS page protection is PAGE_READONLY via VirtualQuery
    MEMORY_BASIC_INFORMATION mbi = {{}};
    if (::VirtualQuery(magic_ptr, &mbi, sizeof(mbi)) == 0 || mbi.Protect != PAGE_READONLY) {{
        std::fprintf(stderr, "FAIL: .rdata VirtualQuery Protect=0x%lX (expected PAGE_READONLY=0x%X)\\n",
                     static_cast<unsigned long>(mbi.Protect),
                     static_cast<unsigned>(PAGE_READONLY));
        return false;
    }}

    // Also verify guest_write_u32 refuses to write to .rdata cleanly
    if (bridge.guest_write_u32(0x{CONST_TABLE_VA:08X}u, 0x99999999u)) {{
        std::fprintf(stderr, "FAIL: guest_write_u32 unexpectedly succeeded on .rdata\\n");
        return false;
    }}

    // 4. Verify .data initialized globals + writability + uninitialized tail
    std::uint32_t g0 = 0u;
    std::uint32_t g1 = 0u;
    std::uint32_t data_tail = 0xFFFFFFFFu;
    if (!bridge.guest_read_u32(0x{DATA_GLOBAL0_VA:08X}u, g0) || g0 != 0xA1B2C3D4u ||
        !bridge.guest_read_u32(0x{DATA_GLOBAL1_VA:08X}u, g1) || g1 != 0x00001337u ||
        !bridge.guest_read_u32(0x{DATA_TAIL_ZERO_VA:08X}u, data_tail) || data_tail != 0u) {{
        std::fprintf(stderr, "FAIL: .data initial values mismatch\\n");
        return false;
    }}
    if (!bridge.guest_write_u32(0x{DATA_GLOBAL0_VA:08X}u, 0x778899AAu) ||
        !bridge.guest_write_u16(0x{DATA_GLOBAL1_VA:08X}u, 0x4242u) ||
        !bridge.guest_write_u8(0x{DATA_TAIL_ZERO_VA:08X}u, 0x5Au)) {{
        std::fprintf(stderr, "FAIL: .data write failed\\n");
        return false;
    }}
    std::uint32_t g0_after = 0u;
    std::uint16_t g1_after = 0u;
    std::uint8_t tail_after = 0u;
    if (!bridge.guest_read_u32(0x{DATA_GLOBAL0_VA:08X}u, g0_after) || g0_after != 0x778899AAu ||
        !bridge.guest_read_u16(0x{DATA_GLOBAL1_VA:08X}u, g1_after) || g1_after != 0x4242u ||
        !bridge.guest_read_u8(0x{DATA_TAIL_ZERO_VA:08X}u, tail_after) || tail_after != 0x5Au) {{
        std::fprintf(stderr, "FAIL: .data read-back mismatch\\n");
        return false;
    }}

    // 5. Verify .bss is zero-initialized and writable
    std::uint32_t bss0 = 0xFFFFFFFFu;
    std::uint32_t bss_mid = 0xFFFFFFFFu;
    if (!bridge.guest_read_u32(0x{BSS_START_VA:08X}u, bss0) || bss0 != 0u ||
        !bridge.guest_read_u32(0x{BSS_MID_VA:08X}u, bss_mid) || bss_mid != 0u) {{
        std::fprintf(stderr, "FAIL: .bss not zero-initialized\\n");
        return false;
    }}
    if (!bridge.guest_write_u32(0x{BSS_MID_VA:08X}u, 0x13572468u) ||
        !bridge.guest_read_u32(0x{BSS_MID_VA:08X}u, bss_mid) || bss_mid != 0x13572468u) {{
        std::fprintf(stderr, "FAIL: .bss write/read-back failed\\n");
        return false;
    }}

    // 6. Verify bounds checks reject out-of-range VAs
    std::uint32_t oob = 0u;
    if (bridge.guest_read_u32(0x00000100u, oob) ||
        bridge.guest_read_u32(win2win::pe_bridge::kImageBase + win2win::pe_bridge::kSizeOfImage, oob)) {{
        std::fprintf(stderr, "FAIL: OOB VA read unexpectedly succeeded\\n");
        return false;
    }}

    // 7. Verify CRT static initializer dispatch in exact VA order
    g_init_order.clear();
    bridge.register_crt_c_initializer(0x{INIT_VA_1:08X}u, &init_c_first);
    bridge.register_crt_cpp_initializer(0x{INIT_VA_2:08X}u, &init_cpp_second);
    bridge.register_crt_cpp_initializer(0x{INIT_VA_3:08X}u, &init_cpp_third);

    win2win::pe_bridge::CrtInitSummary crt_summary;
    const auto crt_err = bridge.run_crt_initializers(&crt_summary, true);
    if (crt_err != win2win::pe_bridge::BridgeError::Ok) {{
        std::fprintf(stderr, "FAIL: run_crt_initializers returned %u\\n", static_cast<unsigned>(crt_err));
        return false;
    }}
    if (crt_summary.xi_dispatched != 1u ||
        crt_summary.xc_dispatched != 2u ||
        crt_summary.skipped_null_slots != 4u ||
        g_init_order.size() != 3u ||
        g_init_order[0] != 0x{INIT_VA_1:08X}u ||
        g_init_order[1] != 0x{INIT_VA_2:08X}u ||
        g_init_order[2] != 0x{INIT_VA_3:08X}u) {{
        std::fprintf(stderr, "FAIL: CRT init order/counts mismatch (xi=%u xc=%u nulls=%u len=%zu)\\n",
                     crt_summary.xi_dispatched,
                     crt_summary.xc_dispatched,
                     crt_summary.skipped_null_slots,
                     g_init_order.size());
        return false;
    }}

    return true;
}}

}}  // namespace

int main(int argc, char** argv) {{
    if (argc < 3) {{
        std::fprintf(stderr, "Usage: harness <valid_pe> <tampered_pe>\\n");
        return 2;
    }}
    const char* valid_pe = argv[1];
    const char* tampered_pe = argv[2];

    // Check 1: Fail-closed SHA-256 check rejects tampered PE bytes
    {{
        win2win::pe_bridge::PeImageBridge bad_bridge;
        const auto err = bad_bridge.load_from_file(tampered_pe);
        if (err != win2win::pe_bridge::BridgeError::Sha256Mismatch || bad_bridge.is_loaded()) {{
            std::fprintf(stderr, "FAIL: tampered PE expected Sha256Mismatch, got %u\\n",
                         static_cast<unsigned>(err));
            return 3;
        }}
    }}

    // Check 2: Normal load & full verification
    {{
        win2win::pe_bridge::PeImageBridge bridge;
        const auto err = bridge.load_from_file(valid_pe);
        if (err != win2win::pe_bridge::BridgeError::Ok) {{
            std::fprintf(stderr, "FAIL: valid PE load failed with %u\\n", static_cast<unsigned>(err));
            return 4;
        }}
        if (!verify_mapped_bridge(bridge, bridge, false)) {{
            return 5;
        }}
    }}

#if defined(_WIN64)
    // Check 3 (Win64): >4 GB MEM_TOP_DOWN high-entropy arena verification
    {{
        win2win::pe_bridge::PeImageBridge hi_bridge;
        win2win::pe_bridge::LoadOptions hi_opts;
        hi_opts.prefer_fixed_image_base = false;
        hi_opts.top_down_allocation = true;
        const auto err = hi_bridge.load_from_file(valid_pe, hi_opts);
        if (err != win2win::pe_bridge::BridgeError::Ok) {{
            std::fprintf(stderr, "FAIL: Win64 MEM_TOP_DOWN load failed with %u\\n",
                         static_cast<unsigned>(err));
            return 6;
        }}
        if (!verify_mapped_bridge(hi_bridge, hi_bridge, true)) {{
            return 7;
        }}
        std::printf("WIN2WIN_PE_BRIDGE_PASS arch=x64 hi_arena=0x%llX\\n",
                    static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(hi_bridge.arena_base())));
    }}
#else
    std::printf("WIN2WIN_PE_BRIDGE_PASS arch=x86\\n");
#endif
    return 0;
}}
"""


class TestPeImageBridge(unittest.TestCase):
    def test_metadata_extraction_and_cleanroom_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_pe_bridge_meta_") as td:
            root = Path(td)
            pe_path = root / "synth.exe"
            pe_path.write_bytes(_build_synthetic_pe32())
            out_json = root / "layout.json"
            out_hpp = root / "win2win_pe_image_bridge.hpp"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BRIDGE_SCRIPT),
                    "--pe",
                    str(pe_path),
                    "--out",
                    str(out_json),
                    "--emit-header",
                    str(out_hpp),
                    "--xi-range",
                    f"0x{XI_TABLE_START_VA:08X}:0x{XI_TABLE_END_VA:08X}",
                    "--xc-range",
                    f"0x{XC_TABLE_START_VA:08X}..0x{XC_TABLE_END_VA:08X}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

            json_text = out_json.read_text(encoding="utf-8")
            hpp_text = out_hpp.read_text(encoding="utf-8")
            data = json.loads(json_text)

            self.assertEqual(data["schema"], "win2win.pe-image-layout.v1")
            self.assertEqual(data["image_base"], IMAGE_BASE)
            self.assertEqual(data["address_of_entry_point"], TEXT_RVA)
            self.assertEqual(data["summary"]["rdata_virtual_bytes"], 0x1000)
            self.assertEqual(data["summary"]["data_virtual_bytes"], 0x1200)
            self.assertEqual(data["summary"]["bss_virtual_bytes"], 0x2000)
            self.assertEqual(data["summary"]["data_uninitialized_tail_bytes"], 0x1000)
            self.assertEqual(data["summary"]["xi_range_count"], 1)
            self.assertEqual(data["summary"]["xc_range_count"], 1)

            # DMCA clean-room guarantee: zero PE payload bytes in JSON or C++ header
            self.assertNotIn("WIN2WIN_CLEAN_ROOM_RDATA_MAGIC", json_text)
            self.assertNotIn("WIN2WIN_CLEAN_ROOM_RDATA_MAGIC", hpp_text)

    def test_rejects_pe32_plus_and_invalid_crt_ranges(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_pe_bridge_err_") as td:
            root = Path(td)
            pe64_path = root / "synth64.exe"
            pe64_path.write_bytes(_build_synthetic_pe32(pe32_plus=True))
            with self.assertRaises(SafePEError):
                pib.extract_pe_image_layout(pe64_path)

            pe32_path = root / "synth32.exe"
            pe32_path.write_bytes(_build_synthetic_pe32())
            with self.assertRaises(ValueError):
                pib.extract_pe_image_layout(
                    pe32_path,
                    xi_range_specs=["0x00402000:0x00402003"],  # unaligned
                )
            with self.assertRaises(ValueError):
                pib.extract_pe_image_layout(
                    pe32_path,
                    xc_range_specs=["0x003F0000:0x00402000"],  # below ImageBase
                )

    def _compile_and_run_arch(self, arch: str) -> None:
        vcvars = _find_msvc_vcvars(arch)
        if vcvars is None:
            self.skipTest(f"MSVC {arch} toolchain not found via vswhere.exe")

        with tempfile.TemporaryDirectory(prefix=f"w2w_pe_bridge_{arch}_") as td:
            root = Path(td)
            valid_pe = root / "synth_target.exe"
            pe_bytes = _build_synthetic_pe32()
            valid_pe.write_bytes(pe_bytes)

            # Tamper 1 byte inside .rdata to verify fail-closed SHA-256 check
            tampered_bytes = bytearray(pe_bytes)
            magic_idx = tampered_bytes.find(b"WIN2WIN_CLEAN_ROOM_RDATA_MAGIC")
            self.assertGreater(magic_idx, 0)
            tampered_bytes[magic_idx] ^= 0xFF
            tampered_pe = root / "synth_tampered.exe"
            tampered_pe.write_bytes(bytes(tampered_bytes))

            layout = pib.extract_pe_image_layout(
                valid_pe,
                xi_range_specs=[f"0x{XI_TABLE_START_VA:08X}:0x{XI_TABLE_END_VA:08X}"],
                xc_range_specs=[f"0x{XC_TABLE_START_VA:08X}:0x{XC_TABLE_END_VA:08X}"],
            )
            (root / "win2win_pe_image_bridge.hpp").write_text(
                pib.emit_cpp_header(layout),
                encoding="utf-8",
            )
            harness_cpp = root / "harness.cpp"
            harness_cpp.write_text(_build_cpp_test_harness(), encoding="utf-8")
            harness_exe = root / f"harness_{arch}.exe"

            link_flags = "/HIGHENTROPYVA /DYNAMICBASE" if arch == "x64" else "/DYNAMICBASE"
            build_bat = root / f"build_{arch}.cmd"
            build_bat.write_text(
                "@echo off\r\n"
                f'call "{vcvars}" >nul || exit /b 1\r\n'
                f'cl /nologo /std:c++20 /W4 /WX /EHsc /O2 '
                f'/Fe:"{harness_exe}" "{harness_cpp}" /link {link_flags}\r\n',
                encoding="utf-8",
            )
            build_proc = subprocess.run(
                ["cmd.exe", "/d", "/c", str(build_bat)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build_proc.returncode,
                0,
                msg=(
                    f"MSVC {arch} /W4 /WX compile failed:\n"
                    f"STDOUT:\n{build_proc.stdout}\nSTDERR:\n{build_proc.stderr}"
                ),
            )
            self.assertTrue(harness_exe.is_file())

            run_proc = subprocess.run(
                [str(harness_exe), str(valid_pe), str(tampered_pe)],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run_proc.returncode,
                0,
                msg=(
                    f"Native {arch} harness failed (rc={run_proc.returncode}):\n"
                    f"STDOUT:\n{run_proc.stdout}\nSTDERR:\n{run_proc.stderr}"
                ),
            )
            self.assertIn(f"WIN2WIN_PE_BRIDGE_PASS arch={arch}", run_proc.stdout)

    def test_native_msvc_x86_e2e(self) -> None:
        self._compile_and_run_arch("x86")

    def test_native_msvc_x64_e2e(self) -> None:
        self._compile_and_run_arch("x64")


if __name__ == "__main__":
    unittest.main()
