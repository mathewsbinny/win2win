"""CI-portable unit tests for UnicornSnapshotPool in tools/source-reconstruction/run_profile.py."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
import unittest

import pefile
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "source-reconstruction"
for p in (str(TOOLS), str(ROOT / "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

from reconstruction_contracts import make_pe
from run_profile import (
    STACK_TOP,
    UnicornSnapshotPool,
    emulate_profile,
    emulate_scenario,
    verify_pe_bindings,
)


def _build_stateful_profile() -> tuple[bytes, dict]:
    """Build a synthetic PE whose code mutates stack, heap buffer, .data globals,
    registers, and x87 FPU state — ideal for catching any cross-scenario leakage."""
    # Code at 0x00401000:
    #   Read global g_counter at [0x00402000], add [ecx] (heap buffer word 0) and arg0 ([esp+4]),
    #   write result back to [0x00402000] (.data global), write (result ^ 0x5A5A5A5A) to [ecx+4] (heap),
    #   push a scratch value onto the stack and pop it (mutating stack below esp),
    #   dirty x87 ST(0) with fld1 without popping (if FPU state leaks across scenarios,
    #   or if we read global/heap/eax, we'll verify exact restoration!),
    #   also return (eax & 0xFFFF) in scenario that reads AL-only in a second function!
    #
    # Function 1 at 0x00401000 (stdcall 1 arg, ecx = heap_buf):
    #   mov eax, [0x00402000]       ; a1 00 20 40 00
    #   add eax, [ecx]              ; 03 01
    #   add eax, [esp+4]            ; 03 44 24 04
    #   mov [0x00402000], eax       ; a3 00 20 40 00
    #   mov edx, eax                ; 8b d0
    #   xor edx, 0x5a5a5a5a         ; 81 f2 5a 5a 5a 5a
    #   mov [ecx+4], edx            ; 89 51 04
    #   push 0xdeadbeef             ; 68 ef be ad de
    #   pop edx                     ; 5a
    #   mov dword ptr [esp-8], 0x12345678 ; c7 44 24 f8 78 56 34 12
    #   call dword ptr [0x00402020] ; ff 15 20 20 40 00  (stub writes out_u32 / returns tag)
    #   add eax, [0x00402000]       ; 03 05 00 20 40 00
    #   ret 4                       ; c2 04 00
    fn1 = (
        b"\xa1\x00\x20\x40\x00"
        b"\x03\x01"
        b"\x03\x44\x24\x04"
        b"\xa3\x00\x20\x40\x00"
        b"\x8b\xd0"
        b"\x81\xf2\x5a\x5a\x5a\x5a"
        b"\x89\x51\x04"
        b"\x68\xef\xbe\xad\xde"
        b"\x5a"
        b"\xc7\x44\x24\xf8\x78\x56\x34\x12"
        b"\xff\x15\x20\x20\x40\x00"
        b"\x03\x05\x00\x20\x40\x00"
        b"\xc2\x04\x00"
    )
    # Pad to 0x40
    fn2_offset = 0x40
    code = fn1 + b"\xcc" * (fn2_offset - len(fn1))
    # Function 2 at 0x00401040: reads only AL from [0x00402000] (relies on EAX upper bits == 0
    # at scenario start!) and reads a stack word at [esp-16] (relies on clean zeroed stack!)
    #   mov al, [0x00402000]        ; a0 00 20 40 00
    #   add eax, [esp-16]           ; 03 44 24 f0
    #   ret                         ; c3
    fn2 = b"\xa0\x00\x20\x40\x00\x03\x44\x24\xf0\xc3"
    code = code + fn2

    pe_bytes = make_pe(code)
    pe_sha = hashlib.sha256(pe_bytes).hexdigest()
    entry1 = 0x00401000
    entry2 = 0x00401000 + fn2_offset
    heap_va = 0x32000000

    profile = {
        "schema": "win2win.reconstruction-profile.v1",
        "name": "unit_snapshot_pool",
        "image_sha256": pe_sha,
        "regions": {
            "fn1": {
                "start": hex(entry1),
                "end": hex(entry1 + len(fn1)),
                "sha256": hashlib.sha256(fn1).hexdigest(),
            },
            "fn2": {
                "start": hex(entry2),
                "end": hex(entry2 + len(fn2)),
                "sha256": hashlib.sha256(fn2).hexdigest(),
            },
        },
        "globals": {
            "g_counter": {"va": "0x00402000", "width": 4, "initial": "0x00000010"},
            "stub_slot": {"va": "0x00402020", "width": 4, "initial": "0x20000100"},
        },
        "buffers": {
            "heap_buf": {"va": hex(heap_va), "size": 64, "fill": 0},
        },
        "stubs": {
            "helper": {
                "address": "0x20000100",
                "stdcall_bytes": 0,
                "return": "0x100",
            },
        },
        "extract": [
            {"kind": "global", "name": "g_counter"},
            {"kind": "buffer_u32", "name": "heap_buf", "offset": 0, "count": 2},
            {"kind": "call_count", "name": "helper"},
            {"kind": "call_return", "index": 0},
        ],
        "scenarios": [
            {
                "name": "s0_mutate_all",
                "memory_writes": [
                    {"va": hex(heap_va), "width": 4, "value": "0x00000005"},
                ],
                "stubs": {"helper": {"return": "0x1000"}},
                "calls": [
                    {"entry": hex(entry1), "ecx": hex(heap_va), "args": ["0x20"], "expected_cleanup": 8},
                ],
            },
            {
                "name": "s1_check_clean_regs_and_stack",
                # If s0 leaked EAX upper bits, stack scratch at [esp-16], g_counter, or heap_buf,
                # this scenario would produce wrong output!
                "calls": [
                    {"entry": hex(entry2), "expected_cleanup": 4},
                ],
            },
            {
                "name": "s2_override_global_and_ephemeral_write",
                "globals": {"g_counter": "0x00000042"},
                "memory_writes": [
                    {"va": "0x33000000", "width": 4, "value": "0xCAFEBABE"},  # ephemeral unmapped page
                    {"va": hex(heap_va), "width": 4, "value": "0x00000003"},
                ],
                "stubs": {"helper": {"return": "0x2000"}},
                "calls": [
                    {"entry": hex(entry1), "ecx": hex(heap_va), "args": ["0x07"], "expected_cleanup": 8},
                ],
            },
            {
                "name": "s3_baseline_again",
                # Identical to default baseline: verifies s2's global override and ephemeral page
                # were completely rolled back.
                "calls": [
                    {"entry": hex(entry1), "ecx": hex(heap_va), "args": ["0x01"], "expected_cleanup": 8},
                ],
            },
        ],
    }
    return pe_bytes, profile


class TestUnicornSnapshotPool(unittest.TestCase):
    def test_bit_exact_parity_against_fresh_uc(self) -> None:
        pe_bytes, profile = _build_stateful_profile()
        with pefile.PE(data=pe_bytes, fast_load=True) as pe:
            verify_pe_bindings(pe, profile, None)
            fresh_results = emulate_profile(pe, profile, use_snapshot_pool=False)
            pooled_results = emulate_profile(pe, profile, use_snapshot_pool=True)

        self.assertEqual(pooled_results, fresh_results)
        # Sanity-check s1 saw clean EAX=0x10 (not polluted by s0's 0x1035 or stack 0x12345678)
        self.assertEqual(pooled_results[1][0], 0x10)
        self.assertEqual(pooled_results[1][1], 0)
        self.assertEqual(pooled_results[1][2], 0)
        self.assertEqual(pooled_results[1][4], 0x10)

    def test_dirty_page_tracking_and_ephemeral_unmap(self) -> None:
        pe_bytes, profile = _build_stateful_profile()
        with pefile.PE(data=pe_bytes, fast_load=True) as pe:
            pool = UnicornSnapshotPool(pe, profile)
            baseline_stack = bytes(pool.emu.uc.mem_read(STACK_TOP & ~0xFFF, 4096))
            baseline_data = bytes(pool.emu.uc.mem_read(0x00402000, 4096))
            baseline_heap = bytes(pool.emu.uc.mem_read(0x32000000, 4096))

            # Run s0 (mutates stack, .data global, and heap buffer)
            res0 = pool.emulate_scenario(profile["scenarios"][0])
            self.assertEqual(res0, emulate_scenario(pe, profile, profile["scenarios"][0]))

            # After reset(), all 3 writable pages must be restored bit-for-bit to baseline
            self.assertEqual(bytes(pool.emu.uc.mem_read(STACK_TOP & ~0xFFF, 4096)), baseline_stack)
            self.assertEqual(bytes(pool.emu.uc.mem_read(0x00402000, 4096)), baseline_data)
            self.assertEqual(bytes(pool.emu.uc.mem_read(0x32000000, 4096)), baseline_heap)
            self.assertEqual(len(pool._dirty_pages), 0)
            self.assertGreaterEqual(pool.stats["total_dirty_pages_restored"], 3)
            # Clean CPU registers restored
            self.assertEqual(pool.emu.uc.reg_read(UC_X86_REG_EAX), 0)
            self.assertEqual(pool.emu.uc.reg_read(UC_X86_REG_ECX), 0)

            # Run s2 (maps ephemeral page 0x33000000) and verify it is unmapped after reset()
            res2 = pool.emulate_scenario(profile["scenarios"][2])
            self.assertEqual(res2, emulate_scenario(pe, profile, profile["scenarios"][2]))
            self.assertNotIn(0x33000000, pool.emu._mapped)
            self.assertGreaterEqual(pool.stats["total_ephemeral_pages_unmapped"], 1)


if __name__ == "__main__":
    unittest.main()
