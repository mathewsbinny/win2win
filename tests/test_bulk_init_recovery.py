"""Portable CI unit tests for tools/source-reconstruction/bulk_init_recovery.py.

Synthesizes a minimal PE32/i386 binary in memory/tempdir containing a static C++
initializer table covering all auto-emittable families (`flag_zero`, `dword_zero`,
`pod_copy_dword`, `atexit_only`, `tls_alloc_atexit`) plus non-auto-emittable
families (`cs_init_atexit`, `typeinfo_register`, `thiscall_ctor_atexit`, `other`),
and verifies classification accuracy, `win2win.initializer-census.v1` schema,
and `--emit-profile` output validity + emulation via `run_profile.py`.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import pefile

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "source-reconstruction"
for p in (str(TOOLS), str(ROOT / "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

from bulk_init_recovery import (
    CENSUS_SCHEMA,
    PROFILE_SCHEMA,
    emit_declarative_profile,
    scan_initializer_table,
)
from fixtures import make_pe, put32
from run_profile import emulate_scenario, verify_pe_bindings


def _rel32(insn_va: int, insn_len: int, target_va: int) -> bytes:
    return struct.pack("<i", target_va - (insn_va + insn_len))


def _build_synthetic_init_pe() -> tuple[bytes, int, int]:
    """Build a minimal PE32/i386 with KERNEL32!TlsAlloc/TlsFree IAT and an initializer table."""
    base = 0x00400000
    text_va = base + 0x1000
    data_va = base + 0x2000

    # IAT VAs in .data (0x20a0 = TlsAlloc, 0x20a4 = TlsFree)
    iat_tls_alloc = data_va + 0x00A0
    iat_tls_free = data_va + 0x00A4

    # Synthetic _atexit and ctor addresses in .text
    atexit_va = text_va + 0x0000
    ctor_cs_va = text_va + 0x0004
    ctor_ti_va = text_va + 0x0008
    ctor_gen_va = text_va + 0x000C

    code = bytearray(0x400)
    # Minimal stub functions at 0x00..0x0f
    code[0x00] = 0xC3  # _atexit stub
    code[0x04] = 0xC3  # cs_init stub
    code[0x08] = 0xC3  # typeinfo ctor stub
    code[0x0C] = 0xC3  # generic thiscall ctor stub

    # Cleanup functions at 0x020..0x080
    cleanup_noop_va = text_va + 0x0020
    code[0x20] = 0xC3  # ret

    # Cleanup for tls_alloc_atexit WITH skip_free flag:
    #   cmp byte ptr [0x00402224], 0  (80 3d <addr> 00) [7 bytes]
    #   jne +12 (to ret)              (75 0c)           [2 bytes]
    #   mov eax, dword ptr [0x402220] (a1 <addr>)       [5 bytes]
    #   push eax                      (50)              [1 byte]
    #   call dword ptr [iat_tls_free] (ff 15 <addr>)    [6 bytes]
    #   ret                           (c3)              [1 byte]
    cleanup_tls_flag_va = text_va + 0x0030
    tls1_slot_va = data_va + 0x0220
    tls1_flag_va = data_va + 0x0224
    c1 = (
        b"\x80\x3d" + struct.pack("<I", tls1_flag_va) + b"\x00"
        + b"\x75\x0c"
        + b"\xa1" + struct.pack("<I", tls1_slot_va)
        + b"\x50"
        + b"\xff\x15" + struct.pack("<I", iat_tls_free)
        + b"\xc3"
    )
    code[0x30 : 0x30 + len(c1)] = c1

    # Cleanup for tls_alloc_atexit WITHOUT skip_free flag:
    #   mov eax, dword ptr [0x402228] (a1 <addr>)       [5 bytes]
    #   push eax                      (50)              [1 byte]
    #   call dword ptr [iat_tls_free] (ff 15 <addr>)    [6 bytes]
    #   ret                           (c3)              [1 byte]
    cleanup_tls_noflag_va = text_va + 0x0050
    tls2_slot_va = data_va + 0x0228
    c2 = (
        b"\xa1" + struct.pack("<I", tls2_slot_va)
        + b"\x50"
        + b"\xff\x15" + struct.pack("<I", iat_tls_free)
        + b"\xc3"
    )
    code[0x50 : 0x50 + len(c2)] = c2

    # Non-noop cleanup for atexit_only testing:
    #   mov byte ptr [0x004022f0], 1 ; ret
    cleanup_other_va = text_va + 0x0070
    c3 = b"\xc6\x05" + struct.pack("<I", data_va + 0x02F0) + b"\x01\xc3"
    code[0x70 : 0x70 + len(c3)] = c3

    slots: list[int] = []

    def place_fn(offset: int, body: bytes) -> int:
        va = text_va + offset
        code[offset : offset + len(body)] = body
        return va

    # 1. flag_zero: mov byte ptr [0x402200], 0 ; ret
    fn_flag_zero = place_fn(
        0x080,
        b"\xc6\x05" + struct.pack("<I", data_va + 0x0200) + b"\x00\xc3",
    )
    slots.append(fn_flag_zero)

    # 2. dword_zero (direct imm 0): mov dword ptr [0x402204], 0 ; ret
    fn_dword_zero_imm = place_fn(
        0x090,
        b"\xc7\x05" + struct.pack("<I", data_va + 0x0204) + struct.pack("<I", 0) + b"\xc3",
    )
    slots.append(fn_dword_zero_imm)

    # 3. dword_zero (xor eax, eax ; mov [0x402208], eax ; ret)
    fn_dword_zero_xor = place_fn(
        0x0A0,
        b"\x33\xc0\xa3" + struct.pack("<I", data_va + 0x0208) + b"\xc3",
    )
    slots.append(fn_dword_zero_xor)

    # 4. pod_copy_dword: mov eax, [0x402210] ; mov [0x402214], eax ; ret
    fn_pod_copy = place_fn(
        0x0B0,
        b"\xa1" + struct.pack("<I", data_va + 0x0210)
        + b"\xa3" + struct.pack("<I", data_va + 0x0214)
        + b"\xc3",
    )
    slots.append(fn_pod_copy)

    # Null slot in table (must be skipped)
    slots.append(0)

    # 5. atexit_only (noop cleanup): push cleanup_noop ; call _atexit ; pop ecx ; ret
    off = 0x0C0
    fn_va = text_va + off
    body = (
        b"\x68" + struct.pack("<I", cleanup_noop_va)
        + b"\xe8" + _rel32(fn_va + 5, 5, atexit_va)
        + b"\x59\xc3"
    )
    slots.append(place_fn(off, body))

    # 6. atexit_only (non-noop cleanup): push cleanup_other ; call _atexit ; pop ecx ; ret
    off = 0x0D0
    fn_va = text_va + off
    body = (
        b"\x68" + struct.pack("<I", cleanup_other_va)
        + b"\xe8" + _rel32(fn_va + 5, 5, atexit_va)
        + b"\x59\xc3"
    )
    slots.append(place_fn(off, body))

    # 7. tls_alloc_atexit (with flag):
    #   call [iat_tls_alloc] ; push cleanup_tls_flag ; mov [tls1_slot], eax ;
    #   mov byte ptr [tls1_flag], 0 ; call _atexit ; pop ecx ; ret
    off = 0x0E0
    fn_va = text_va + off
    prefix = (
        b"\xff\x15" + struct.pack("<I", iat_tls_alloc)
        + b"\x68" + struct.pack("<I", cleanup_tls_flag_va)
        + b"\xa3" + struct.pack("<I", tls1_slot_va)
        + b"\xc6\x05" + struct.pack("<I", tls1_flag_va) + b"\x00"
    )
    body = prefix + b"\xe8" + _rel32(fn_va + len(prefix), 5, atexit_va) + b"\x59\xc3"
    slots.append(place_fn(off, body))

    # 8. tls_alloc_atexit (without flag):
    #   call [iat_tls_alloc] ; push cleanup_tls_noflag ; mov [tls2_slot], eax ;
    #   call _atexit ; pop ecx ; ret
    off = 0x110
    fn_va = text_va + off
    prefix = (
        b"\xff\x15" + struct.pack("<I", iat_tls_alloc)
        + b"\x68" + struct.pack("<I", cleanup_tls_noflag_va)
        + b"\xa3" + struct.pack("<I", tls2_slot_va)
    )
    body = prefix + b"\xe8" + _rel32(fn_va + len(prefix), 5, atexit_va) + b"\x59\xc3"
    slots.append(place_fn(off, body))

    # 9. cs_init_atexit:
    #   push 0 ; push name ; mov ecx, obj ; call ctor_cs ; push cleanup_noop ; call _atexit ; pop ecx ; ret
    off = 0x130
    fn_va = text_va + off
    p1 = (
        b"\x6a\x00"
        + b"\x68" + struct.pack("<I", data_va + 0x0280)
        + b"\xb9" + struct.pack("<I", data_va + 0x0290)
    )
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_cs_va) + b"\x68" + struct.pack("<I", cleanup_noop_va)
    body = p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"
    slots.append(place_fn(off, body))

    # 10. typeinfo_register (4-arg + atexit):
    #   push 0 ; push 0 ; push a ; push b ; mov ecx, obj ; call ctor_ti ; push cleanup_noop ; call _atexit ; pop ecx ; ret
    off = 0x160
    fn_va = text_va + off
    p1 = (
        b"\x6a\x00\x6a\x00"
        + b"\x68" + struct.pack("<I", data_va + 0x02A0)
        + b"\x68" + struct.pack("<I", data_va + 0x02A4)
        + b"\xb9" + struct.pack("<I", data_va + 0x02A8)
    )
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_ti_va) + b"\x68" + struct.pack("<I", cleanup_noop_va)
    body = p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"
    slots.append(place_fn(off, body))

    # 11. thiscall_ctor_atexit (1-arg + atexit):
    #   push 0 ; mov ecx, obj ; call ctor_gen ; push cleanup_noop ; call _atexit ; pop ecx ; ret
    off = 0x190
    fn_va = text_va + off
    p1 = b"\x6a\x00\xb9" + struct.pack("<I", data_va + 0x02B0)
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_gen_va) + b"\x68" + struct.pack("<I", cleanup_noop_va)
    body = p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"
    slots.append(place_fn(off, body))

    # 12. other: nop ; ret
    fn_other = place_fn(0x1C0, b"\x90\xc3")
    slots.append(fn_other)

    # Build .data section:
    #   0x000..0x027: IMAGE_IMPORT_DESCRIPTOR (1 entry + null terminator)
    #   0x060..0x07f: "KERNEL32.dll\0"
    #   0x080..0x08b: OriginalFirstThunk -> [0x20c0, 0x20d0, 0]
    #   0x0a0..0x0ab: FirstThunk (IAT)   -> [0x20c0, 0x20d0, 0]
    #   0x0c0..0x0cf: "\0\0TlsAlloc\0"
    #   0x0d0..0x0df: "\0\0TlsFree\0"
    #   0x100..0x1ff: Initializer pointer table
    data = bytearray(0x400)
    struct.pack_into("<IIIII", data, 0x00, 0x2080, 0, 0, 0x2060, 0x20A0)
    data[0x60 : 0x6D] = b"KERNEL32.dll\0"
    for pos in (0x80, 0xA0):
        struct.pack_into("<III", data, pos, 0x20C0, 0x20D0, 0)
    data[0xC0 : 0xCB] = b"\x00\x00TlsAlloc\x00"
    data[0xD0 : 0xDA] = b"\x00\x00TlsFree\x00"

    table_off = 0x100
    for i, target in enumerate(slots):
        struct.pack_into("<I", data, table_off + i * 4, target)

    pe_bytes = make_pe(bytes(code), bytes(data), base=base)
    # Point IMAGE_DIRECTORY_ENTRY_IMPORT (index 1, offset 0x98 + 96 + 8) to RVA 0x2000, size 40
    put32(pe_bytes, 0x98 + 96 + 8, 0x2000)
    put32(pe_bytes, 0x98 + 100 + 8, 40)

    table_start = data_va + table_off
    table_end = table_start + len(slots) * 4
    return bytes(pe_bytes), table_start, table_end


class TestBulkInitRecovery(unittest.TestCase):
    def test_classification_and_census_schema(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-init-test-") as tmp:
            pe_path = Path(tmp) / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            census = scan_initializer_table(pe_path, table_start=table_start, table_end=table_end)

        self.assertEqual(census["schema"], CENSUS_SCHEMA)
        self.assertEqual(census["total_table_entries"], 13)
        self.assertEqual(census["non_null_slots"], 12)
        self.assertEqual(census["classified_slots"], 11)
        self.assertEqual(census["auto_emittable_slots"], 8)

        expected_counts = {
            "flag_zero": 1,
            "dword_zero": 2,
            "pod_copy_dword": 1,
            "atexit_only": 2,
            "tls_alloc_atexit": 2,
            "cs_init_atexit": 1,
            "typeinfo_register": 1,
            "thiscall_ctor_atexit": 1,
            "other": 1,
        }
        self.assertEqual(census["family_counts"], expected_counts)
        self.assertEqual(len(census["top_other_signatures"]), 1)
        self.assertEqual(census["top_other_signatures"][0]["signature"], "nop ; ret")

        # Verify TLS cleanup details for both flag and no-flag variants.
        tls_slots = [s for s in census["slots"] if s["family"] == "tls_alloc_atexit"]
        self.assertEqual(len(tls_slots), 2)
        self.assertIsNotNone(tls_slots[0]["details"]["flag_va"])
        self.assertIsNone(tls_slots[1]["details"]["flag_va"])
        self.assertEqual(tls_slots[0]["details"]["tls_alloc_symbol"], "KERNEL32.dll!TlsAlloc")
        self.assertEqual(tls_slots[0]["details"]["tls_free_symbol"], "KERNEL32.dll!TlsFree")

    def test_emit_profile_and_emulate_all_auto_families(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-emit-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            census_path = tmp_dir / "census.json"
            prof_dir = tmp_dir / "synth_bulk_auto"

            # Exercise CLI end-to-end.
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOLS / "bulk_init_recovery.py"),
                    "--pe",
                    str(pe_path),
                    "--table-start",
                    hex(table_start),
                    "--table-end",
                    hex(table_end),
                    "--census",
                    str(census_path),
                    "--emit-profile",
                    str(prof_dir),
                    "--family",
                    "all",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            census_disk = json.loads(census_path.read_bytes())
            self.assertEqual(census_disk["schema"], CENSUS_SCHEMA)

            # Verify all 4 generated files exist and have expected contents.
            hpp = (prof_dir / "synth_bulk_auto.hpp").read_text(encoding="utf-8")
            cpp = (prof_dir / "synth_bulk_auto.cpp").read_text(encoding="utf-8")
            fix = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")
            profile = json.loads((prof_dir / "profile.json").read_bytes())

            self.assertEqual(profile["schema"], PROFILE_SCHEMA)
            self.assertEqual(profile["name"], "synth_bulk_auto")
            # 1 flag_zero + 2 dword_zero + 1 pod_copy_dword + 1 atexit_only(noop) + 2 tls_alloc_atexit = 7 slots
            self.assertEqual(len(profile["ordered_slots"]), 7)
            self.assertIn("volatile std::uint8_t*", fix)
            self.assertIn("namespace win2win::recovered", hpp)
            self.assertIn("__declspec(noinline)", cpp)

            # Verify emitted profile against run_profile.py PE bindings + Unicorn emulation!
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                verify_pe_bindings(pe, profile, None)
                outputs = [emulate_scenario(pe, profile, sc) for sc in profile["scenarios"]]

            self.assertEqual(len(outputs), 3)
            # In scenario 0:
            #   flag_zero -> 0, dword_zero x2 -> 0, 0
            #   pod_copy_dword dst == initial src
            #   tls1_slot == 41, tls1_flag == 0, tls2_slot == 42
            #   tls_alloc_count == 2, tls_free_count == 2, cleanup_count == 3
            sc0 = outputs[0]
            self.assertEqual(sc0[0], 0)  # flag_zero
            self.assertEqual(sc0[1], 0)  # dword_zero (imm)
            self.assertEqual(sc0[2], 0)  # dword_zero (xor)
            expected_src = int(profile["scenarios"][0]["globals"]["g_u32_00402210"], 0)
            self.assertEqual(sc0[3], expected_src)  # pod_copy_dword dst
            self.assertEqual(sc0[4], 41)  # tls1_slot
            self.assertEqual(sc0[5], 0)   # tls1_flag
            self.assertEqual(sc0[6], 42)  # tls2_slot
            self.assertEqual(sc0[7], 2)   # tls_alloc_count
            self.assertEqual(sc0[8], 2)   # tls_free_count
            self.assertEqual(sc0[9], 3)   # cleanup_count (1 noop + 2 tls)

            # Scenario 2 has run_registered_cleanups=False -> tls_free_count == 0
            self.assertEqual(outputs[2][8], 0)

    def test_emit_profile_limit_and_single_family(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-limit-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            census = scan_initializer_table(pe_path, table_start=table_start, table_end=table_end)

            out_dir = tmp_dir / "atexit_only_prof"
            summary = emit_declarative_profile(
                census,
                out_dir=out_dir,
                profile_name="atexit_only_prof",
                families=["atexit_only"],
                limit=1,
            )
            self.assertEqual(summary["slot_count"], 1)
            profile = json.loads((out_dir / "profile.json").read_bytes())
            self.assertEqual(len(profile["ordered_slots"]), 1)


if __name__ == "__main__":
    unittest.main()
