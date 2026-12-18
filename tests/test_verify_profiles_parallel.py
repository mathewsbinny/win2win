"""CI-portable end-to-end tests for verify_profiles_parallel.py and --auto-bisect.

Builds a minimal valid synthetic PE32 image with 8 real x86 functions in memory
(no BFBC2Game.exe required) and exercises full Unicorn x86 emulation + native
Win32 MSVC compilation + multi-fault bisection and quarantine JSON output.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import verify_profiles_parallel as vpp  # noqa: E402

IMAGE_BASE = 0x00400000
TEXT_RVA = 0x1000
FUNC_STRIDE = 0x10


def build_synthetic_pe32(
    func_bodies: list[bytes],
    *,
    image_base: int = IMAGE_BASE,
    text_rva: int = TEXT_RVA,
    stride: int = FUNC_STRIDE,
) -> bytes:
    """Build a minimal valid PE32 binary with a single .text section containing x86 functions."""
    text_raw = bytearray(0x1000)
    for idx, body in enumerate(func_bodies):
        off = idx * stride
        assert off + len(body) <= len(text_raw)
        text_raw[off : off + len(body)] = body

    # DOS header (0x80 bytes) with e_lfanew = 0x80
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # PE signature + COFF FileHeader (24 bytes)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack(
        "<HHIIIHH",
        0x014C,  # Machine: IMAGE_FILE_MACHINE_I386
        1,       # NumberOfSections
        0,       # TimeDateStamp
        0,       # PointerToSymbolTable
        0,       # NumberOfSymbols
        0xE0,    # SizeOfOptionalHeader (PE32)
        0x0102,  # Characteristics: EXECUTABLE_IMAGE | 32BIT_MACHINE
    )

    # OptionalHeader32 (0xE0 = 224 bytes: 96 standard+windows + 128 data directories)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)          # Magic: PE32
    struct.pack_into("<I", opt, 4, len(text_raw))   # SizeOfCode
    struct.pack_into("<I", opt, 16, text_rva)       # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, text_rva)       # BaseOfCode
    struct.pack_into("<I", opt, 24, text_rva + 0x1000)  # BaseOfData
    struct.pack_into("<I", opt, 28, image_base)     # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)         # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)          # FileAlignment
    struct.pack_into("<H", opt, 40, 5)              # MajorOperatingSystemVersion
    struct.pack_into("<H", opt, 48, 5)              # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, 0x2000)         # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)          # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)              # Subsystem: WINDOWS_CUI
    struct.pack_into("<I", opt, 92, 16)             # NumberOfRvaAndSizes

    # SectionHeader (.text, 40 bytes)
    sec = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(text_raw),  # VirtualSize
        text_rva,       # VirtualAddress
        len(text_raw),  # SizeOfRawData
        0x200,          # PointerToRawData
        0,              # PointerToRelocations
        0,              # PointerToLinenumbers
        0,              # NumberOfRelocations
        0,              # NumberOfLinenumbers
        0x60000020,     # Characteristics: CODE | EXECUTE | READ
    )

    headers = bytes(dos) + pe_sig + coff + bytes(opt) + sec
    assert len(headers) <= 0x200
    headers = headers.ljust(0x200, b"\x00")
    return headers + bytes(text_raw)


def create_synthetic_profile(
    profile_dir: Path,
    image_bytes: bytes,
    *,
    name: str,
    num_funcs: int = 8,
    buggy_indices: set[int] | frozenset[int] = frozenset(),
) -> tuple[Path, list[str]]:
    """Create a synthetic multi-function win2win.reconstruction-profile.v1 directory."""
    profile_dir.mkdir(parents=True, exist_ok=True)
    image_sha = hashlib.sha256(image_bytes).hexdigest()

    regions: dict[str, dict[str, str]] = {}
    va_strs: list[str] = []
    hpp_lines = [
        "#pragma once",
        "#include <cstdint>",
        "",
    ]
    cpp_lines = [
        '#include "synth_funcs.hpp"',
        "",
    ]
    call_lines: list[str] = []

    for idx in range(num_funcs):
        va = IMAGE_BASE + TEXT_RVA + idx * FUNC_STRIDE
        hex8 = f"{va:08x}"
        va_str = f"0x{hex8}"
        va_strs.append(va_str)
        fn_name = f"synth_fn_{hex8}"

        # Each x86 function is: mov eax, [esp+4]; add eax, idx; ret (8 bytes)
        raw_body = bytes([0x8B, 0x44, 0x24, 0x04, 0x83, 0xC0, idx & 0xFF, 0xC3])
        regions[fn_name] = {
            "start": va_str,
            "end": f"0x{va + len(raw_body):08x}",
            "sha256": hashlib.sha256(raw_body).hexdigest(),
        }

        hpp_lines.append(f"std::uint32_t {fn_name}(std::uint32_t x);")
        delta = idx + 1 if idx in buggy_indices else idx
        cpp_lines.append(f"std::uint32_t {fn_name}(std::uint32_t x) {{ return x + {delta}u; }}")
        call_lines.append(
            f"    g_record[out_idx++] = {fn_name}(arg_base + {idx}u * 0x10u);"
        )

    fixture_lines = [
        "#define WIN32_LEAN_AND_MEAN",
        "#include <windows.h>",
        "#include <cstddef>",
        "#include <cstdint>",
        '#include "synth_funcs.hpp"',
        "",
        "namespace {",
        "",
        f"std::uint32_t g_record[{num_funcs}];",
        "",
        "void emit_u32_buffer(HANDLE out, const std::uint32_t* data, std::size_t count) {",
        "    DWORD written = 0;",
        "    const DWORD bytes = static_cast<DWORD>(count * sizeof(std::uint32_t));",
        "    if (!WriteFile(out, data, bytes, &written, nullptr) || written != bytes) {",
        "        ExitProcess(2u);",
        "    }",
        "}",
        "",
        "void run_scenario(HANDLE out, int sc) {",
        "    const std::uint32_t arg_base = (sc == 0) ? 0x1000u : 0x2000u;",
        "    std::size_t out_idx = 0u;",
        *call_lines,
        "    emit_u32_buffer(out, g_record, out_idx);",
        "}",
        "",
        "} // namespace",
        "",
        'extern "C" void __cdecl fixture_start() {',
        "    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);",
        "    for (int sc = 0; sc < 2; ++sc) {",
        "        run_scenario(out, sc);",
        "    }",
        "    ExitProcess(0u);",
        "}",
        "",
    ]

    scenarios = []
    for sc_idx, arg_base in enumerate((0x1000, 0x2000)):
        scenarios.append(
            {
                "name": f"sc_{sc_idx}",
                "calls": [
                    {
                        "entry": va_strs[i],
                        "args": [arg_base + i * 0x10],
                        "expected_cleanup": 4,
                    }
                    for i in range(num_funcs)
                ],
            }
        )

    profile = {
        "schema": "win2win.reconstruction-profile.v1",
        "name": name,
        "image_sha256": image_sha,
        "regions": regions,
        "scenarios": scenarios,
        "extract": [{"kind": "call_return", "index": i} for i in range(num_funcs)],
        "build": {
            "sources": ["synth_funcs.cpp", "fixture_entry.cpp"],
            "entry_symbol": "fixture_start",
        },
    }

    (profile_dir / "synth_funcs.hpp").write_text("\n".join(hpp_lines) + "\n", encoding="utf-8")
    (profile_dir / "synth_funcs.cpp").write_text("\n".join(cpp_lines) + "\n", encoding="utf-8")
    (profile_dir / "fixture_entry.cpp").write_text("\n".join(fixture_lines), encoding="utf-8")
    profile_path = profile_dir / "profile.json"
    profile_path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    return profile_path, va_strs


def snapshot_dir(directory: Path) -> dict[str, str]:
    """Return relative-path -> sha256 map for all files in a directory."""
    snap: dict[str, str] = {}
    for p in sorted(directory.rglob("*")):
        if p.is_file():
            snap[str(p.relative_to(directory))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


class TestVerifyProfilesParallelAutoBisect(unittest.TestCase):
    """End-to-end CI-portable tests for verify_profiles_parallel.py --auto-bisect."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="w2w_test_vpp_")
        cls.root = Path(cls._tmp.name)
        func_bodies = [
            bytes([0x8B, 0x44, 0x24, 0x04, 0x83, 0xC0, i & 0xFF, 0xC3])
            for i in range(8)
        ]
        cls.image_bytes = build_synthetic_pe32(func_bodies)
        cls.image_path = cls.root / "synthetic.exe"
        cls.image_path.write_bytes(cls.image_bytes)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_clean_profile_passes_with_auto_bisect(self) -> None:
        pdir = self.root / "clean_8"
        profile_path, _ = create_synthetic_profile(
            pdir, self.image_bytes, name="clean_8", num_funcs=8
        )
        q_path = self.root / "clean_quarantine.json"

        rc = vpp.main(
            [
                str(profile_path),
                "--image",
                str(self.image_path),
                "--launches",
                "1",
                "--workers",
                "1",
                "--auto-bisect",
                "--quarantine-file",
                str(q_path),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(q_path.is_file())
        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["schema"], vpp.QUARANTINE_SCHEMA)
        self.assertEqual(q_data["quarantined_count"], 0)
        self.assertEqual(q_data["bisect_steps"], 0)
        self.assertEqual(q_data["quarantined_vas"], [])
        self.assertEqual(q_data["entries"], [])

    def test_single_fault_bisect_pinpoints_exact_va_and_leaves_original_untouched(self) -> None:
        pdir = self.root / "single_fault_8"
        profile_path, va_strs = create_synthetic_profile(
            pdir,
            self.image_bytes,
            name="single_fault_8",
            num_funcs=8,
            buggy_indices={5},
        )
        before_snap = snapshot_dir(pdir)
        q_path = self.root / "single_fault_quarantine.json"

        rc = vpp.main(
            [
                str(profile_path),
                "--image",
                str(self.image_path),
                "--launches",
                "1",
                "--bisect-launches",
                "1",
                "--workers",
                "1",
                "--auto-bisect",
                "--quarantine-file",
                str(q_path),
            ]
        )
        # Default without --allow-quarantined must exit non-zero when any VA is quarantined.
        self.assertNotEqual(rc, 0)
        # Original profile directory must not be mutated.
        self.assertEqual(snapshot_dir(pdir), before_snap)

        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["schema"], "win2win.quarantine-vas.v1")
        self.assertEqual(q_data["quarantined_vas"], [va_strs[5]])
        self.assertEqual(q_data["quarantined_count"], 1)
        self.assertEqual(q_data["clean_count"], 7)
        self.assertLessEqual(q_data["bisect_steps"], 5)

        self.assertEqual(len(q_data["entries"]), 1)
        entry = q_data["entries"][0]
        self.assertEqual(entry["profile"], "single_fault_8")
        self.assertEqual(entry["va"], va_strs[5])
        self.assertEqual(entry["name"], f"synth_fn_{va_strs[5][2:]}")
        self.assertTrue(entry["reason"])
        self.assertLessEqual(entry["bisect_steps"], 5)
        self.assertEqual(entry["clean_count"], 7)
        self.assertEqual(entry["quarantined_count"], 1)
        self.assertTrue(entry["timestamp"])

    def test_multi_fault_bisect_isolates_both_vas_and_verifies_clean_remainder(self) -> None:
        pdir = self.root / "multi_fault_8"
        profile_path, va_strs = create_synthetic_profile(
            pdir,
            self.image_bytes,
            name="multi_fault_8",
            num_funcs=8,
            buggy_indices={2, 6},
        )
        q_path = self.root / "multi_fault_quarantine.json"

        rc = vpp.main(
            [
                str(profile_path),
                "--image",
                str(self.image_path),
                "--launches",
                "1",
                "--bisect-launches",
                "1",
                "--workers",
                "1",
                "--auto-bisect",
                "--allow-quarantined",
                "--quarantine-file",
                str(q_path),
            ]
        )
        # With --allow-quarantined and verified clean remainder, exit code must be 0.
        self.assertEqual(rc, 0)

        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["schema"], "win2win.quarantine-vas.v1")
        self.assertEqual(q_data["quarantined_vas"], sorted([va_strs[2], va_strs[6]]))
        self.assertEqual(q_data["quarantined_count"], 2)
        self.assertEqual(q_data["clean_count"], 6)

        self.assertEqual(len(q_data["profiles"]), 1)
        prof_summary = q_data["profiles"][0]
        self.assertTrue(prof_summary["clean_verified"])
        self.assertFalse(prof_summary["cap_reached"])
        expected_clean = [va_strs[i] for i in range(8) if i not in (2, 6)]
        self.assertEqual(prof_summary["clean_vas"], expected_clean)

    def test_max_quarantine_cap_is_honored(self) -> None:
        pdir = self.root / "cap_fault_8"
        profile_path, va_strs = create_synthetic_profile(
            pdir,
            self.image_bytes,
            name="cap_fault_8",
            num_funcs=8,
            buggy_indices={1, 3, 5, 7},
        )
        q_path = self.root / "cap_quarantine.json"

        rc = vpp.main(
            [
                str(profile_path),
                "--image",
                str(self.image_path),
                "--launches",
                "1",
                "--bisect-launches",
                "1",
                "--workers",
                "1",
                "--auto-bisect",
                "--max-quarantine",
                "2",
                "--allow-quarantined",
                "--quarantine-file",
                str(q_path),
            ]
        )
        # Cap reached with failing remainder -> must exit non-zero even with --allow-quarantined.
        self.assertNotEqual(rc, 0)

        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["quarantined_count"], 2)
        self.assertEqual(q_data["clean_count"], 0)
        self.assertTrue(all(va in {va_strs[1], va_strs[3], va_strs[5], va_strs[7]} for va in q_data["quarantined_vas"]))
        self.assertTrue(q_data["profiles"][0]["cap_reached"])
        self.assertFalse(q_data["profiles"][0]["clean_verified"])

    def test_non_regression_without_auto_bisect(self) -> None:
        pdir = self.root / "no_bisect_8"
        profile_path, _ = create_synthetic_profile(
            pdir,
            self.image_bytes,
            name="no_bisect_8",
            num_funcs=8,
            buggy_indices={4},
        )
        report = vpp.verify_profiles(
            [profile_path],
            image_path=self.image_path,
            launches=1,
            workers=1,
        )
        self.assertFalse(report["all_passed"])
        self.assertNotIn("quarantine", report)
        self.assertNotIn("bisect", report["results"][0])

    def test_in_process_persistent_pool_verifies_multiple_profiles_and_caches_pe(self) -> None:
        paths = []
        for idx in range(4):
            pdir = self.root / f"inproc_clean_{idx}"
            p, _ = create_synthetic_profile(
                pdir, self.image_bytes, name=f"inproc_clean_{idx}", num_funcs=8
            )
            paths.append(p)

        # Single-worker in-process verifies PE cache is populated and reused across all 4 profiles.
        vpp._close_cached_pes()
        report_1w = vpp.verify_profiles(
            paths,
            image_path=self.image_path,
            launches=1,
            workers=1,
            in_process=True,
        )
        self.assertTrue(report_1w["all_passed"])
        self.assertTrue(report_1w["in_process"])
        self.assertEqual(report_1w["passed"], 4)
        self.assertEqual(len(vpp._WORKER_PE_CACHE), 1)
        self.assertIn(str(self.image_path.resolve()), vpp._WORKER_PE_CACHE)

        # Multi-worker ProcessPoolExecutor persistent pool across 4 profiles with 2 workers.
        report_2w = vpp.verify_profiles(
            paths,
            image_path=self.image_path,
            launches=1,
            workers=2,
            in_process=True,
        )
        self.assertTrue(report_2w["all_passed"])
        self.assertTrue(report_2w["in_process"])
        self.assertEqual(report_2w["passed"], 4)
        self.assertEqual(
            [r["profile"] for r in report_2w["results"]],
            [f"inproc_clean_{idx}" for idx in range(4)],
        )

    def test_in_process_cli_with_auto_bisect_isolates_fault(self) -> None:
        pdir = self.root / "inproc_fault_8"
        profile_path, va_strs = create_synthetic_profile(
            pdir,
            self.image_bytes,
            name="inproc_fault_8",
            num_funcs=8,
            buggy_indices={3},
        )
        q_path = self.root / "inproc_fault_quarantine.json"
        rc = vpp.main(
            [
                str(profile_path),
                "--image",
                str(self.image_path),
                "--launches",
                "1",
                "--bisect-launches",
                "1",
                "--workers",
                "1",
                "--in-process",
                "--auto-bisect",
                "--allow-quarantined",
                "--quarantine-file",
                str(q_path),
            ]
        )
        self.assertEqual(rc, 0)
        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["quarantined_vas"], [va_strs[3]])
        self.assertEqual(q_data["clean_count"], 7)


if __name__ == "__main__":
    unittest.main()
