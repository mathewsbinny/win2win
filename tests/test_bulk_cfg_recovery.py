"""CI-portable unit tests for the O(N) Basic-Block General CFG Lifter (`bulk_cfg_recovery.py`).

Synthesizes a self-contained Win32 PE32/i386 image (no BFBC2Game.exe required)
covering:
  1. Nested loops (outer + inner loop with back-edges)
  2. Multi-branch diamond CFG (10 chained diamonds = 1024 paths, O(N) basic blocks)
  3. Local stack frame & `&local` struct (`lea eax, [ebp - 0x20]` + callee pass)
  4. Jump-table `switch` (`cmp eax, 3; ja default; jmp dword ptr [eax*4 + table_va]`)
  5. SSE scalar float math (`cvtsi2ss`, `addss`, `mulss`, `ucomiss`, `cvttss2si`, `.rdata` float)
  6. Direct `call rel32` (both `__cdecl` and `__stdcall` `ret 4` callees)

Verifies end-to-end:
  - Census + O(N) CFG construction
  - Profile emission (`win2win.reconstruction-profile.v1`)
  - `run_profile.py --launches 3` (100% Unicorn vs native Win32 match)
  - `classify_widths.py` (0 unknown fields)
  - MSVC `/W4 /WX /O2 /EHsc /std:c++20` (0 warnings, 0 errors)
"""

from __future__ import annotations

import json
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

import bulk_cfg_recovery  # noqa: E402
import classify_widths  # noqa: E402
import verify_profiles_parallel  # noqa: E402


def _rel32(from_va: int, to_va: int) -> bytes:
    return struct.pack("<i", to_va - (from_va + 5))


def build_synthetic_cfg_pe32() -> tuple[bytes, dict[str, int]]:
    """Build a minimal valid Win32 PE32/i386 image with `.text`, `.rdata`, and `.data`."""
    image_base = 0x00400000
    sec_align = 0x1000
    file_align = 0x200

    text_rva = 0x1000
    text_va = image_base + text_rva  # 0x00401000
    text_size = 0x2000

    rdata_rva = 0x3000
    rdata_va = image_base + rdata_rva  # 0x00403000
    rdata_size = 0x1000

    data_rva = 0x4000
    data_va = image_base + data_rva  # 0x00404000
    data_size = 0x1000

    text = bytearray(b"\xcc" * text_size)
    rdata = bytearray(b"\x00" * rdata_size)
    data = bytearray(b"\x00" * data_size)

    # External callees at high .text offsets
    callee_cdecl_va = text_va + 0x1800
    callee_stdcall4_va = text_va + 0x1840
    callee_big_stdcall8_va = text_va + 0x1880  # >512 bytes of NOPs before ret 8 (needs callee_sigs!)
    text[0x1800 : 0x1802] = b"\xc3\xcc"  # ret
    text[0x1840 : 0x1844] = b"\xc2\x04\x00\xcc"  # ret 4
    text[0x1880 : 0x1880 + 540] = b"\x90" * 540
    text[0x1880 + 540 : 0x1880 + 544] = b"\xc2\x08\x00\xcc"  # ret 8 beyond 512-byte scan window

    # .rdata constants
    flt_const_va = rdata_va + 0x10  # 2.5f
    struct.pack_into("<f", rdata, 0x10, 2.5)
    flt_thresh_va = rdata_va + 0x14  # 10.0f
    struct.pack_into("<f", rdata, 0x14, 10.0)
    switch_table_va = rdata_va + 0x40  # 4 u32 case targets

    # .data global
    g_accum_va = data_va + 0x10

    funcs: dict[str, int] = {}

    def place(name: str, slot: int, code: bytes) -> int:
        off = 0x200 + slot * 0x180
        va = text_va + off
        text[off : off + len(code)] = code
        funcs[name] = va
        return va

    # 1. Nested loops: sum_{i=0..arg0} sum_{j=0..arg1} (i + j + 1)
    #   push ebp; mov ebp, esp; push ebx; push esi;
    #   xor eax, eax; xor ecx, ecx;
    # outer:
    #   cmp ecx, [ebp+8]; jge done_outer;
    #   xor edx, edx;
    # inner:
    #   cmp edx, [ebp+12]; jge done_inner;
    #   lea ebx, [ecx + edx + 1]; add eax, ebx; inc edx; jmp inner;
    # done_inner:
    #   inc ecx; jmp outer;
    # done_outer:
    #   pop esi; pop ebx; pop ebp; ret
    c = bytearray()
    c += b"\x55\x8b\xec\x53\x56"  # push ebp; mov ebp,esp; push ebx; push esi
    c += b"\x33\xc0\x33\xc9"  # xor eax,eax; xor ecx,ecx
    outer_pos = len(c)
    c += b"\x3b\x4d\x08"  # cmp ecx, [ebp+8]
    jge_outer = len(c)
    c += b"\x7d\x00"  # jge done_outer
    c += b"\x33\xd2"  # xor edx, edx
    inner_pos = len(c)
    c += b"\x3b\x55\x0c"  # cmp edx, [ebp+12]
    jge_inner = len(c)
    c += b"\x7d\x00"  # jge done_inner
    c += b"\x8d\x5c\x11\x01"  # lea ebx, [ecx+edx+1]
    c += b"\x03\xc3"  # add eax, ebx
    c += b"\x42"  # inc edx
    c += b"\xeb" + struct.pack("<b", inner_pos - (len(c) + 2))  # jmp inner
    done_inner = len(c)
    c[jge_inner + 1] = done_inner - (jge_inner + 2)
    c += b"\x41"  # inc ecx
    c += b"\xeb" + struct.pack("<b", outer_pos - (len(c) + 2))  # jmp outer
    done_outer = len(c)
    c[jge_outer + 1] = done_outer - (jge_outer + 2)
    c += b"\x5e\x5b\x5d\xc3"  # pop esi; pop ebx; pop ebp; ret
    place("nested_loops", 0, bytes(c))

    # 2. Multi-branch diamond CFG (10 chained diamonds = 1024 paths, O(N) basic blocks!)
    #   mov edx, [esp+4]; xor eax, eax;
    #   for k in 0..9: test edx, (1<<k); je +3; add eax, (k+1);
    #   ret
    c = bytearray()
    c += b"\x8b\x54\x24\x04\x33\xc0"  # mov edx, [esp+4]; xor eax, eax
    for k in range(10):
        c += b"\xf7\xc2" + struct.pack("<I", 1 << k)  # test edx, (1<<k)
        c += b"\x74\x03"  # je +3
        c += b"\x83\xc0" + bytes([k + 1])  # add eax, k+1
    c += b"\xc3"
    place("diamond_cfg_10", 1, bytes(c))

    # 3. Local stack frame & `&local` struct (`lea eax, [ebp - 0x20]`) + direct call rel32
    #   push ebp; mov ebp, esp; sub esp, 0x24;
    #   mov eax, [ebp+8]; mov [ebp-0x20], eax; add eax, 7; mov [ebp-0x1c], eax;
    #   lea eax, [ebp-0x20]; push eax; call callee_cdecl_va; add esp, 4;
    #   add eax, [ebp-0x1c]; add eax, [ebp-0x20];
    #   mov esp, ebp; pop ebp; ret
    va_local = text_va + 0x200 + 2 * 0x180
    c = bytearray()
    c += b"\x55\x8b\xec\x83\xec\x24"  # push ebp; mov ebp,esp; sub esp, 0x24
    c += b"\x8b\x45\x08"  # mov eax, [ebp+8]
    c += b"\x89\x45\xe0"  # mov [ebp-0x20], eax
    c += b"\x83\xc0\x07"  # add eax, 7
    c += b"\x89\x45\xe4"  # mov [ebp-0x1c], eax
    c += b"\x8d\x45\xe0"  # lea eax, [ebp-0x20]
    c += b"\x50"  # push eax
    c += b"\xe8" + _rel32(va_local + len(c), callee_cdecl_va)
    c += b"\x83\xc4\x04"  # add esp, 4
    c += b"\x03\x45\xe4"  # add eax, [ebp-0x1c]
    c += b"\x03\x45\xe0"  # add eax, [ebp-0x20]
    c += b"\x8b\xe5\x5d\xc3"  # mov esp, ebp; pop ebp; ret
    place("local_frame_struct", 2, bytes(c))

    # 4. Switch jump table (`cmp eax, 3; ja default; jmp dword ptr [eax*4 + switch_table_va]`)
    va_sw = text_va + 0x200 + 3 * 0x180
    c = bytearray()
    c += b"\x8b\x44\x24\x04"  # mov eax, [esp+4]
    c += b"\x83\xf8\x03"  # cmp eax, 3
    ja_pos = len(c)
    c += b"\x77\x00"  # ja default
    c += b"\xff\x24\x85" + struct.pack("<I", switch_table_va)  # jmp dword ptr [eax*4 + switch_table_va]
    case_vas: list[int] = []
    for val in (0x111, 0x222, 0x333, 0x444):
        case_vas.append(va_sw + len(c))
        c += b"\xb8" + struct.pack("<I", val) + b"\xc3"
    def_pos = len(c)
    c[ja_pos + 1] = def_pos - (ja_pos + 2)
    c += b"\xb8" + struct.pack("<I", 0x999) + b"\xc3"
    for i, cva in enumerate(case_vas):
        struct.pack_into("<I", rdata, 0x40 + i * 4, cva)
    place("switch_jump_table", 3, bytes(c))

    # 5. SSE scalar float math reading .rdata + branch on ucomiss
    #   cvtsi2ss xmm0, dword ptr [esp+4]
    #   mulss xmm0, dword ptr [flt_const_va]
    #   addss xmm0, dword ptr [flt_const_va]
    #   ucomiss xmm0, dword ptr [flt_thresh_va]
    #   jb below
    #   cvttss2si eax, xmm0
    #   add eax, 100
    #   ret
    # below:
    #   cvttss2si eax, xmm0
    #   ret
    c = bytearray()
    c += b"\xf3\x0f\x2a\x44\x24\x04"  # cvtsi2ss xmm0, [esp+4]
    c += b"\xf3\x0f\x59\x05" + struct.pack("<I", flt_const_va)  # mulss xmm0, [flt_const_va]
    c += b"\xf3\x0f\x58\x05" + struct.pack("<I", flt_const_va)  # addss xmm0, [flt_const_va]
    c += b"\x0f\x2e\x05" + struct.pack("<I", flt_thresh_va)  # ucomiss xmm0, [flt_thresh_va]
    jb_pos = len(c)
    c += b"\x72\x00"  # jb below
    c += b"\xf3\x0f\x2c\xc0"  # cvttss2si eax, xmm0
    c += b"\x83\xc0\x64\xc3"  # add eax, 100; ret
    below_pos = len(c)
    c[jb_pos + 1] = below_pos - (jb_pos + 2)
    c += b"\xf3\x0f\x2c\xc0\xc3"  # cvttss2si eax, xmm0; ret
    place("sse_float_math", 4, bytes(c))

    # 6. Direct call rel32 (both cdecl + stdcall4) + global write + object mutation
    #   push esi; mov esi, ecx; push dword ptr [esp+8]; call callee_stdcall4_va;
    #   mov [esi+4], eax; add [g_accum_va], eax;
    #   push eax; call callee_cdecl_va; add esp, 4;
    #   add eax, [esi+4]; pop esi; ret 4
    va_call = text_va + 0x200 + 5 * 0x180
    c = bytearray()
    c += b"\x56\x8b\xf1"  # push esi; mov esi, ecx
    c += b"\xff\x74\x24\x08"  # push dword ptr [esp+8]
    c += b"\xe8" + _rel32(va_call + len(c), callee_stdcall4_va)
    c += b"\x89\x46\x04"  # mov [esi+4], eax
    c += b"\x01\x05" + struct.pack("<I", g_accum_va)  # add [g_accum_va], eax
    c += b"\x50"  # push eax
    c += b"\xe8" + _rel32(va_call + len(c), callee_cdecl_va)
    c += b"\x83\xc4\x04"  # add esp, 4
    c += b"\x03\x46\x04"  # add eax, [esi+4]
    c += b"\x5e\xc2\x04\x00"  # pop esi; ret 4
    place("direct_calls_and_state", 5, bytes(c))

    # 7. Callee requiring external callee_sigs (ret 8 beyond 512-byte scan window)
    #   push dword ptr [esp+8]; push dword ptr [esp+8]; call callee_big_stdcall8_va; add eax, 5; ret 8
    va_sig = text_va + 0x200 + 6 * 0x180
    c = bytearray()
    c += b"\xff\x74\x24\x08"  # push [esp+8]
    c += b"\xff\x74\x24\x08"  # push [esp+8]
    c += b"\xe8" + _rel32(va_sig + len(c), callee_big_stdcall8_va)
    c += b"\x83\xc0\x05"  # add eax, 5
    c += b"\xc2\x08\x00"  # ret 8
    place("callee_sigs_stdcall8", 6, bytes(c))

    # 8. Guarded indirect call (`call eax` / `call dword ptr [ecx+8]`)
    #   mov eax, [ecx+8]; test eax, eax; je skip; push dword ptr [esp+4]; call eax; add esp, 4; ret 4
    #   skip: mov eax, [esp+4]; add eax, 0x2a; ret 4
    c = bytearray()
    c += b"\x8b\x41\x08"  # mov eax, [ecx+8]
    c += b"\x85\xc0"  # test eax, eax
    je_pos = len(c)
    c += b"\x74\x00"  # je skip
    c += b"\xff\x74\x24\x04"  # push [esp+4]
    c += b"\xff\xd0"  # call eax
    c += b"\x83\xc4\x04"  # add esp, 4
    c += b"\xc2\x04\x00"  # ret 4
    skip_pos = len(c)
    c[je_pos + 1] = skip_pos - (je_pos + 2)
    c += b"\x8b\x44\x24\x04"  # mov eax, [esp+4]
    c += b"\x83\xc0\x2a"  # add eax, 0x2a
    c += b"\xc2\x04\x00"  # ret 4
    place("indirect_call_guarded", 7, bytes(c))

    # 9. SEH4 fs:[0] prologue/epilogue
    #   push ebp; mov ebp, esp; push -1; push 0x00403000;
    #   mov eax, fs:[0]; push eax; mov fs:[0], esp;
    #   mov eax, [ebp+8]; imul eax, eax, 3; add eax, 1;
    #   mov ecx, [ebp-0x0c]; mov fs:[0], ecx;
    #   mov esp, ebp; pop ebp; ret
    c = bytearray()
    c += b"\x55\x8b\xec"  # push ebp; mov ebp, esp
    c += b"\x6a\xff"  # push -1
    c += b"\x68" + struct.pack("<I", rdata_va)  # push rdata_va
    c += b"\x64\xa1\x00\x00\x00\x00"  # mov eax, fs:[0]
    c += b"\x50"  # push eax
    c += b"\x64\x89\x25\x00\x00\x00\x00"  # mov fs:[0], esp
    c += b"\x8b\x45\x08"  # mov eax, [ebp+8]
    c += b"\x6b\xc0\x03"  # imul eax, eax, 3
    c += b"\x83\xc0\x01"  # add eax, 1
    c += b"\x8b\x4d\xf4"  # mov ecx, [ebp-0x0c]
    c += b"\x64\x89\x0d\x00\x00\x00\x00"  # mov fs:[0], ecx
    c += b"\x8b\xe5\x5d\xc3"  # mov esp, ebp; pop ebp; ret
    place("seh4_fs0_frame", 8, bytes(c))

    # 10. Bounded direct self-recursion: sum(n) = (n == 0) ? 0 : n + sum(n - 1)
    #   push ebp; mov ebp, esp; mov eax, [ebp+8]; test eax, eax; jle base;
    #   dec eax; push eax; call self; add esp, 4; add eax, [ebp+8]; pop ebp; ret
    #   base: xor eax, eax; pop ebp; ret
    va_rec = text_va + 0x200 + 9 * 0x180
    c = bytearray()
    c += b"\x55\x8b\xec"  # push ebp; mov ebp, esp
    c += b"\x8b\x45\x08"  # mov eax, [ebp+8]
    c += b"\x85\xc0"  # test eax, eax
    jle_pos = len(c)
    c += b"\x7e\x00"  # jle base
    c += b"\x48"  # dec eax
    c += b"\x50"  # push eax
    c += b"\xe8" + _rel32(va_rec + len(c), va_rec)  # call self
    c += b"\x83\xc4\x04"  # add esp, 4
    c += b"\x03\x45\x08"  # add eax, [ebp+8]
    c += b"\x5d\xc3"  # pop ebp; ret
    base_pos = len(c)
    c[jle_pos + 1] = base_pos - (jle_pos + 2)
    c += b"\x33\xc0\x5d\xc3"  # xor eax, eax; pop ebp; ret
    place("direct_self_recursion", 9, bytes(c))

    # Top-level dispatcher at text_va + 0x20 calling all 10 functions so `call rel32` discovery finds them
    disp = bytearray()
    for name in (
        "nested_loops",
        "diamond_cfg_10",
        "local_frame_struct",
        "switch_jump_table",
        "sse_float_math",
        "direct_calls_and_state",
        "callee_sigs_stdcall8",
        "indirect_call_guarded",
        "seh4_fs0_frame",
        "direct_self_recursion",
    ):
        disp += b"\xe8" + _rel32(text_va + 0x20 + len(disp), funcs[name])
    disp += b"\xc3"
    text[0x20 : 0x20 + len(disp)] = disp

    funcs["_callee_big_stdcall8_va"] = callee_big_stdcall8_va

    # Assemble minimal valid PE32 header + 3 sections (.text, .rdata, .data)
    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)  # PE32
    struct.pack_into("<I", opt, 16, text_rva + 0x20)  # EntryPoint
    struct.pack_into("<I", opt, 28, image_base)
    struct.pack_into("<I", opt, 32, sec_align)
    struct.pack_into("<I", opt, 36, file_align)
    struct.pack_into("<HH", opt, 40, 5, 1)
    struct.pack_into("<HH", opt, 48, 5, 1)
    struct.pack_into("<I", opt, 56, 0x5000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)  # CONSOLE
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    def sec_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
        return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00"), vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

    raw_text_ptr = 0x200
    raw_rdata_ptr = raw_text_ptr + text_size
    raw_data_ptr = raw_rdata_ptr + rdata_size

    sec_table = (
        sec_hdr(b".text", text_size, text_rva, text_size, raw_text_ptr, 0x60000020)
        + sec_hdr(b".rdata", rdata_size, rdata_rva, rdata_size, raw_rdata_ptr, 0x40000040)
        + sec_hdr(b".data", data_size, data_rva, data_size, raw_data_ptr, 0xC0000040)
    )

    headers = bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec_table
    headers = headers.ljust(0x200, b"\x00")
    image = headers + bytes(text) + bytes(rdata) + bytes(data)
    return image, funcs


class TestLengauerTarjanAnalysis(unittest.TestCase):
    """Unit tests for Lengauer-Tarjan dominators, post-dominators, and natural loops."""

    def test_diamond_dominators_and_post_dominators(self) -> None:
        # 1 -> {2, 3}, 2 -> 4, 3 -> 4, 4 -> exit
        succs = {1: [2, 3], 2: [4], 3: [4], 4: []}
        idom = bulk_cfg_recovery.compute_dominators(1, succs)
        self.assertEqual(idom, {1: 1, 2: 1, 3: 1, 4: 1})
        self.assertTrue(bulk_cfg_recovery.dominates(1, 4, idom))
        self.assertFalse(bulk_cfg_recovery.dominates(2, 4, idom))

        ipdom = bulk_cfg_recovery.compute_post_dominators([4], succs)
        self.assertEqual(ipdom, {1: 4, 2: 4, 3: 4, 4: None})
        self.assertEqual(bulk_cfg_recovery.detect_natural_loops(1, succs, idom), {})

    def test_nested_loops_dominators_and_natural_loops(self) -> None:
        # 0 (entry) -> 1 (outer hdr)
        # 1 -> {2 (inner hdr), 5 (exit)}
        # 2 -> {3 (inner body), 4 (outer latch)}
        # 3 -> 2 (inner backedge)
        # 4 -> 1 (outer backedge)
        succs = {0: [1], 1: [2, 5], 2: [3, 4], 3: [2], 4: [1], 5: []}
        idom = bulk_cfg_recovery.compute_dominators(0, succs)
        self.assertEqual(idom, {0: 0, 1: 0, 2: 1, 3: 2, 4: 2, 5: 1})

        ipdom = bulk_cfg_recovery.compute_post_dominators([5], succs)
        self.assertEqual(ipdom[0], 1)
        self.assertEqual(ipdom[1], 5)
        self.assertEqual(ipdom[4], 1)
        self.assertIsNone(ipdom[5])

        loops = bulk_cfg_recovery.detect_natural_loops(0, succs, idom)
        self.assertEqual(set(loops.keys()), {1, 2})
        self.assertEqual(loops[1], {1, 2, 3, 4})
        self.assertEqual(loops[2], {2, 3})

    def test_irreducible_graph_dominators_and_loops(self) -> None:
        # Classic two-entry irreducible loop:
        # 0 -> {1, 2}, 1 -> {2, 3}, 2 -> {1, 3}, 3 (exit)
        succs = {0: [1, 2], 1: [2, 3], 2: [1, 3], 3: []}
        idom = bulk_cfg_recovery.compute_dominators(0, succs)
        self.assertEqual(idom, {0: 0, 1: 0, 2: 0, 3: 0})
        self.assertFalse(bulk_cfg_recovery.dominates(1, 2, idom))
        self.assertFalse(bulk_cfg_recovery.dominates(2, 1, idom))

        ipdom = bulk_cfg_recovery.compute_post_dominators([3], succs)
        self.assertEqual(ipdom, {0: 3, 1: 3, 2: 3, 3: None})

        # Neither edge 1->2 nor 2->1 is a dominator back-edge
        loops = bulk_cfg_recovery.detect_natural_loops(0, succs, idom)
        self.assertEqual(loops, {})


class TestBulkCfgRecovery(unittest.TestCase):
    def test_structured_vs_flat_goto_reduction(self) -> None:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        pe_bytes, funcs = build_synthetic_cfg_pe32()
        with tempfile.TemporaryDirectory(prefix="w2w_cfg_struct_") as tmp:
            pe_path = Path(tmp) / "synthetic_cfg.exe"
            pe_path.write_bytes(pe_bytes)
            view = bulk_cfg_recovery.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True

            total_flat_gotos = 0
            total_struct_gotos = 0
            saw_if = False
            saw_else = False
            saw_while = False
            saw_switch = False

            callee_sigs = {funcs["_callee_big_stdcall8_va"]: 8}
            test_funcs = {k: v for k, v in funcs.items() if not k.startswith("_")}
            for name, va in test_funcs.items():
                fn = bulk_cfg_recovery.build_cfg_function(view, va, md, callee_sigs=callee_sigs)
                self.assertTrue(fn.emittable, f"{name}: {fn.reject_reason}")
                _, flat_cpp = bulk_cfg_recovery.lift_cfg_to_cpp(fn, name, "Ops", callee_sigs, {}, structured=False)
                _, struct_cpp = bulk_cfg_recovery.lift_cfg_to_cpp(fn, name, "Ops", callee_sigs, {}, structured=True)
                fg = flat_cpp.count("goto ")
                sg = struct_cpp.count("goto ")
                total_flat_gotos += fg
                total_struct_gotos += sg
                self.assertLessEqual(sg, fg, f"structured mode increased gotos on {name}")
                if "if (" in struct_cpp:
                    saw_if = True
                if "else {" in struct_cpp:
                    saw_else = True
                if "while (" in struct_cpp:
                    saw_while = True
                if "switch (" in struct_cpp:
                    saw_switch = True

            self.assertTrue(saw_if, "expected structured `if (` emission")
            self.assertTrue(saw_else, "expected structured `else {` emission")
            self.assertTrue(saw_while, "expected structured `while (` emission")
            self.assertTrue(saw_switch, "expected structured `switch (` emission")
            self.assertLess(
                total_struct_gotos,
                total_flat_gotos,
                f"expected strictly fewer gotos: struct={total_struct_gotos} vs flat={total_flat_gotos}",
            )
            # All 6 synthetic functions are reducible -> 0 gotos in structured mode!
            self.assertEqual(total_struct_gotos, 0, f"expected 0 gotos on reducible synthetic CFGs, got {total_struct_gotos}")

    def test_wave40_feature_gates(self) -> None:
        """Verify each of the 4 Wave 40 patterns rejects when disabled and unlocks when enabled."""
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        pe_bytes, funcs = build_synthetic_cfg_pe32()
        callee_sigs = {funcs["_callee_big_stdcall8_va"]: 8}
        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w40_") as tmp:
            pe_path = Path(tmp) / "synthetic_cfg.exe"
            pe_path.write_bytes(pe_bytes)
            view = bulk_cfg_recovery.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True

            # 1. callee_sigs stdcall resolution
            f_no_sig = bulk_cfg_recovery.build_cfg_function(view, funcs["callee_sigs_stdcall8"], md, callee_sigs=None)
            self.assertFalse(f_no_sig.emittable)
            self.assertTrue(f_no_sig.reject_reason.startswith("unknown_callee_stdcall"))
            f_with_sig = bulk_cfg_recovery.build_cfg_function(view, funcs["callee_sigs_stdcall8"], md, callee_sigs=callee_sigs)
            self.assertTrue(f_with_sig.emittable, f_with_sig.reject_reason)

            # 2. indirect_call
            f_no_ind = bulk_cfg_recovery.build_cfg_function(
                view, funcs["indirect_call_guarded"], md, allow_indirect_calls=False
            )
            self.assertFalse(f_no_ind.emittable)
            self.assertEqual(f_no_ind.reject_reason, "indirect_call")
            f_ind = bulk_cfg_recovery.build_cfg_function(
                view, funcs["indirect_call_guarded"], md, allow_indirect_calls=True
            )
            self.assertTrue(f_ind.emittable, f_ind.reject_reason)
            self.assertEqual(f_ind.indirect_calls, 1)

            # 3. fs:[0] SEH4 prologue/epilogue
            f_no_seh = bulk_cfg_recovery.build_cfg_function(view, funcs["seh4_fs0_frame"], md, allow_seh=False)
            self.assertFalse(f_no_seh.emittable)
            self.assertEqual(f_no_seh.reject_reason, "segment_override")
            f_seh = bulk_cfg_recovery.build_cfg_function(view, funcs["seh4_fs0_frame"], md, allow_seh=True)
            self.assertTrue(f_seh.emittable, f_seh.reject_reason)
            self.assertTrue(f_seh.has_seh)

            # 4. direct_self_recursion
            f_no_rec = bulk_cfg_recovery.build_cfg_function(
                view, funcs["direct_self_recursion"], md, allow_self_recursion=False
            )
            self.assertFalse(f_no_rec.emittable)
            self.assertEqual(f_no_rec.reject_reason, "direct_self_recursion")
            f_rec = bulk_cfg_recovery.build_cfg_function(
                view, funcs["direct_self_recursion"], md, allow_self_recursion=True
            )
            self.assertTrue(f_rec.emittable, f_rec.reject_reason)
            self.assertTrue(f_rec.has_self_recursion)
            _, rec_cpp = bulk_cfg_recovery.lift_cfg_to_cpp(f_rec, "rec_test", "Ops", {}, {})
            self.assertIn("if (depth >= 8u)", rec_cpp)

    def test_synthetic_cfg_end_to_end(self) -> None:
        pe_bytes, funcs = build_synthetic_cfg_pe32()
        test_funcs = {k: v for k, v in funcs.items() if not k.startswith("_")}
        callee_sigs_obj = {
            "schema": "win2win.callee-signatures.v1",
            "signatures": {
                f"{funcs['_callee_big_stdcall8_va']:#010x}": {
                    "va": f"{funcs['_callee_big_stdcall8_va']:#010x}",
                    "stack_cleanup_bytes": 8,
                    "verified": True,
                }
            },
        }
        with tempfile.TemporaryDirectory(prefix="w2w_cfg_test_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_cfg.exe"
            pe_path.write_bytes(pe_bytes)
            sigs_path = tmp_path / "callee_sigs.json"
            sigs_path.write_text(json.dumps(callee_sigs_obj), encoding="utf-8")

            # 1. Census
            census = bulk_cfg_recovery.scan_cfg_functions(
                pe_path, scan_mode="calls", workers=1, callee_sigs_path=sigs_path
            )
            self.assertEqual(census["schema"], bulk_cfg_recovery.CENSUS_SCHEMA)
            found_by_va = {int(f["va"], 16): f for f in census["functions"]}
            for name, va in test_funcs.items():
                self.assertIn(va, found_by_va, f"expected synthetic function {name} ({va:#x}) to be emittable")

            # Verify structural properties detected
            self.assertTrue(found_by_va[test_funcs["nested_loops"]]["has_loops"])
            self.assertGreaterEqual(found_by_va[test_funcs["diamond_cfg_10"]]["blocks"], 12)
            self.assertTrue(found_by_va[test_funcs["local_frame_struct"]]["has_local_frame"])
            self.assertTrue(found_by_va[test_funcs["switch_jump_table"]]["has_switches"])
            self.assertTrue(found_by_va[test_funcs["sse_float_math"]]["has_sse"])
            self.assertEqual(found_by_va[test_funcs["direct_calls_and_state"]]["direct_callees"], 2)
            self.assertEqual(found_by_va[test_funcs["indirect_call_guarded"]]["indirect_calls"], 1)
            self.assertTrue(found_by_va[test_funcs["seh4_fs0_frame"]]["has_seh"])
            self.assertTrue(found_by_va[test_funcs["direct_self_recursion"]]["has_self_recursion"])

            # 2. Emit declarative profile
            prof_dir = tmp_path / "synth_cfg_profile"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_cfg_profile",
                prof_dir,
                census_data=census,
                offset=0,
                limit=20,
                callee_sigs_path=sigs_path,
            )
            self.assertGreaterEqual(emit_res["emitted_functions"], len(test_funcs))
            emitted_vas = {int(v, 16) for v in emit_res["vas"]}
            for name, va in test_funcs.items():
                self.assertIn(va, emitted_vas, f"expected {name} to pass Unicorn pre-validation and emit")

            # 3. Classify widths -> 0 unknown fields & 0 unknown params/returns
            width_report = classify_widths.classify_files([prof_dir / "synth_cfg_profile.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # 4. Run end-to-end verification (Unicorn vs native Win32 3 launches) + MSVC /W4 /WX
            env = verify_profiles_parallel.capture_vcvars32_env()
            run_out = tmp_path / "run_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(run_out),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, f"run_profile failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

            # 5. Strict MSVC /W4 /WX check on emitted C++ sources
            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe, "cl.exe not found in vcvars32 PATH")
            w4_proc = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/c",
                    "/W4",
                    "/WX",
                    "/O2",
                    "/EHsc",
                    "/std:c++20",
                    str(prof_dir / "synth_cfg_profile.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                w4_proc.returncode,
                0,
                f"MSVC /W4 /WX failed:\nSTDOUT:\n{w4_proc.stdout}\nSTDERR:\n{w4_proc.stderr}",
            )


    def test_wave41_giant_function_64kb_cap(self) -> None:
        """Verify >2 KB multi-block function (>400 insns) lifts cleanly under 64 KB cap and rejects under legacy 2 KB cap."""
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        image_base = 0x00400000
        text_rva = 0x1000
        text_va = image_base + text_rva
        text_size = 0x4000  # 16 KiB .text
        text = bytearray(b"\xcc" * text_size)

        # Synthesize a ~5.2 KB multi-block function (450 chained conditional diamonds = 1,353 insns, ~901 basic blocks)
        # Each diamond (11 bytes, 3 insns):
        #   test edx, imm32  (6 bytes: f7 c2 <imm32>)
        #   je +3            (2 bytes: 74 03)
        #   add eax, imm8    (3 bytes: 83 c0 <imm8>)
        giant_off = 0x200
        giant_va = text_va + giant_off
        c = bytearray()
        c += b"\x55\x8b\xec"  # push ebp; mov ebp, esp
        c += b"\x81\xec\x00\x14\x00\x00"  # sub esp, 0x1400 (5 KiB local stack frame > legacy 4 KiB!)
        c += b"\x8b\x55\x08"  # mov edx, [ebp+8]
        c += b"\x33\xc0"  # xor eax, eax
        c += b"\x89\x95\x00\xec\xff\xff"  # mov [ebp-0x1400], edx
        for k in range(450):
            mask = 1 << (k % 31)
            c += b"\xf7\xc2" + struct.pack("<I", mask)  # test edx, mask
            c += b"\x74\x03"  # je +3
            c += b"\x83\xc0" + bytes([(k % 127) + 1])  # add eax, (k%127)+1
        c += b"\x03\x85\x00\xec\xff\xff"  # add eax, [ebp-0x1400]
        c += b"\x8b\xe5\x5d\xc3"  # mov esp, ebp; pop ebp; ret
        self.assertGreater(len(c), 4096, "synthetic giant must exceed 4 KB")
        text[giant_off : giant_off + len(c)] = c

        # Dispatcher calling giant_va
        disp = b"\xe8" + _rel32(text_va + 0x20, giant_va) + b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x5000)
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)
        sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_giant_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_giant.exe"
            pe_path.write_bytes(pe_bytes)
            view = bulk_cfg_recovery.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True

            # Default raised Wave 42A caps: 1 MiB / 262144 insns / 65536 blocks / 64 KiB stack / 32 args
            self.assertEqual(bulk_cfg_recovery.MAX_FUNC_BYTES, 1048576)
            self.assertEqual(bulk_cfg_recovery.MAX_FUNC_INSNS, 262144)
            self.assertEqual(bulk_cfg_recovery.MAX_FUNC_BLOCKS, 65536)
            self.assertEqual(bulk_cfg_recovery.STACK_FRAME_SIZE, 0x10000)
            self.assertEqual(bulk_cfg_recovery.STACK_FRAME_BASE_VA, 0x30FF4000)
            self.assertEqual(bulk_cfg_recovery.STACK_TOP_VA, 0x31003F00)
            self.assertEqual(bulk_cfg_recovery.STACK_FRAME_BASE_VA + bulk_cfg_recovery.STACK_FRAME_SIZE, 0x31004000)
            self.assertEqual(bulk_cfg_recovery.MAX_EMU_INSNS, 262144)
            self.assertEqual(bulk_cfg_recovery.MAX_STEP_BUDGET, 65536)
            self.assertEqual(bulk_cfg_recovery.MAX_FUNC_ARGS, 32)
            self.assertEqual(bulk_cfg_recovery.MAX_STRUCTURED_NESTING, 56)

            # Rejects under legacy caps
            f_old_bytes = bulk_cfg_recovery.build_cfg_function(view, giant_va, md, max_func_bytes=2048)
            self.assertFalse(f_old_bytes.emittable)
            f_old_insns = bulk_cfg_recovery.build_cfg_function(view, giant_va, md, max_insns=400)
            self.assertFalse(f_old_insns.emittable)
            self.assertEqual(f_old_insns.reject_reason, "too_many_insns")
            f_old_blocks = bulk_cfg_recovery.build_cfg_function(view, giant_va, md, max_blocks=64)
            self.assertFalse(f_old_blocks.emittable)
            self.assertEqual(f_old_blocks.reject_reason, "too_many_blocks")

            # Lifts cleanly under default 64 KB cap
            f_giant = bulk_cfg_recovery.build_cfg_function(view, giant_va, md)
            self.assertTrue(f_giant.emittable, f_giant.reject_reason)
            self.assertEqual(f_giant.size, len(c))
            self.assertGreater(len(f_giant.blocks), 500)

            # Emit profile + verify Unicorn vs native Win32 + MSVC /W4 /WX
            prof_dir = tmp_path / "synth_giant_profile"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_giant_profile",
                prof_dir,
                scan_mode="calls",
                limit=5,
            )
            self.assertIn(f"{giant_va:#010x}", emit_res["vas"])

            env = verify_profiles_parallel.capture_vcvars32_env()
            run_out = tmp_path / "run_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(run_out),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, f"run_profile failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/c",
                    "/W4",
                    "/WX",
                    "/O2",
                    "/EHsc",
                    "/std:c++20",
                    str(prof_dir / "synth_giant_profile.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")

    def test_wave45c_ptr_seed_and_large_struct_offset(self) -> None:
        """Verify Wave 45C acyclic 2-level pointer-seeded pool and OBJ_MUT_TAIL_PAD end-to-end."""
        image_base = 0x00400000
        text_rva = 0x1000
        text_va = image_base + text_rva
        text_size = 0x2000
        text = bytearray(b"\xcc" * text_size)

        # 1. Nested pointer deref: this->child->field + negative offset + acyclic linked-list walk
        #   mov eax, [ecx]            ; 0x40404040 (obj_mut_ptr)
        #   mov edx, [eax + 8]        ; 0x60606060 (ptr_pool_l1)
        #   mov eax, [edx - 4]        ; 0x00000000 (ptr_pool_l2, terminates)
        #   add eax, 0x1234
        #   mov [ecx + 4], eax
        #   ret
        nested_va = text_va + 0x200
        c1 = bytearray()
        c1 += b"\x8b\x01"  # mov eax, [ecx]
        c1 += b"\x8b\x50\x08"  # mov edx, [eax + 8]
        c1 += b"\x8b\x42\xfc"  # mov eax, [edx - 4]
        c1 += b"\x05\x34\x12\x00\x00"  # add eax, 0x1234
        c1 += b"\x89\x41\x04"  # mov [ecx + 4], eax
        c1 += b"\xc3"  # ret
        text[0x200 : 0x200 + len(c1)] = c1

        # 2. Acyclic linked-list walk: while (p != NULL) { count++; p = p->next; }
        #   mov edx, [ecx]            ; 0x40404040
        #   xor eax, eax
        # loop:
        #   test edx, edx; je done
        #   inc eax
        #   mov edx, [edx + 4]        ; 0x40404040 -> 0x60606060 -> 0x00000000
        #   jmp loop
        # done:
        #   ret
        walk_va = text_va + 0x300
        c2 = bytearray()
        c2 += b"\x8b\x11"  # mov edx, [ecx]
        c2 += b"\x33\xc0"  # xor eax, eax
        loop_pos = len(c2)
        c2 += b"\x85\xd2"  # test edx, edx
        je_pos = len(c2)
        c2 += b"\x74\x00"  # je done
        c2 += b"\x40"  # inc eax
        c2 += b"\x8b\x52\x04"  # mov edx, [edx + 4]
        c2 += b"\xeb" + struct.pack("<b", loop_pos - (len(c2) + 2))
        done_pos = len(c2)
        c2[je_pos + 1] = done_pos - (je_pos + 2)
        c2 += b"\xc3"
        text[0x300 : 0x300 + len(c2)] = c2

        # 3. Large Frostbite struct offset (> OBJ_MUT_STRIDE = 0x400):
        #   mov eax, [ecx + 0x1804]
        #   add eax, 0x55
        #   mov [ecx + 0x1808], eax
        #   ret
        large_va = text_va + 0x400
        c3 = bytearray()
        c3 += b"\x8b\x81\x04\x18\x00\x00"  # mov eax, [ecx + 0x1804]
        c3 += b"\x83\xc0\x55"  # add eax, 0x55
        c3 += b"\x89\x81\x08\x18\x00\x00"  # mov [ecx + 0x1808], eax
        c3 += b"\xc3"  # ret
        text[0x400 : 0x400 + len(c3)] = c3

        disp = bytearray()
        for target in (nested_va, walk_va, large_va):
            disp += b"\xe8" + _rel32(text_va + 0x20 + len(disp), target)
        disp += b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x3000)
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)
        sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w45c_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_w45c.exe"
            pe_path.write_bytes(pe_bytes)
            prof_dir = tmp_path / "synth_w45c_profile"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_w45c_profile",
                prof_dir,
                scan_mode="calls",
                limit=10,
            )
            emitted_vas = {int(v, 16) for v in emit_res["vas"]}
            self.assertIn(nested_va, emitted_vas, "nested pointer deref should be unlocked by ptr-seed pool")
            self.assertIn(walk_va, emitted_vas, "acyclic linked-list walk should terminate cleanly")
            self.assertIn(large_va, emitted_vas, "large struct offset should be unlocked by OBJ_MUT_TAIL_PAD")

            # Verify profile.json contains ptr_pool_l1 and ptr_pool_l2
            prof_json = json.loads((prof_dir / "profile.json").read_bytes())
            self.assertIn("obj_mut_ptr", prof_json["buffers"])
            self.assertIn("ptr_pool_l1", prof_json["buffers"])
            self.assertIn("ptr_pool_l2", prof_json["buffers"])

            # Verify classify_widths -> 0 unknown
            width_report = classify_widths.classify_files([prof_dir / "synth_w45c_profile.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # Verify Unicorn vs native Win32 3 launches + MSVC /W4 /WX
            env = verify_profiles_parallel.capture_vcvars32_env()
            run_out = tmp_path / "run_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(run_out),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, f"run_profile failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/c",
                    "/W4",
                    "/WX",
                    "/O2",
                    "/EHsc",
                    "/std:c++20",
                    str(prof_dir / "synth_w45c_profile.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")

    def test_wave47a_ltcg_live_in_regs_end_to_end(self) -> None:
        """Verify Wave 47A LTCG live-in GPRs (eax/ebx/edx/esi/edi) & scalar xmm0 end-to-end."""
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        import raise_cfg_to_typed_cpp
        import widen_x64

        image_base = 0x00400000
        text_rva = 0x1000
        text_va = image_base + text_rva
        text_size = 0x2000
        text = bytearray(b"\xcc" * text_size)

        # 1. LTCG function with live-in esi (pointer), edi (int), edx (int), xmm0 (scalar float):
        #   mov eax, [esi + 4]
        #   add eax, edi
        #   imul eax, edx
        #   cvttss2si ecx, xmm0
        #   add eax, ecx
        #   mov [esi + 8], eax
        #   ret
        ltcg1_va = text_va + 0x200
        c1 = bytearray()
        c1 += b"\x8b\x46\x04"  # mov eax, [esi + 4]
        c1 += b"\x03\xc7"  # add eax, edi
        c1 += b"\x0f\xaf\xc2"  # imul eax, edx
        c1 += b"\xf3\x0f\x2c\xc8"  # cvttss2si ecx, xmm0
        c1 += b"\x03\xc1"  # add eax, ecx
        c1 += b"\x89\x46\x08"  # mov [esi + 8], eax
        c1 += b"\xc3"  # ret
        text[0x200 : 0x200 + len(c1)] = c1

        # 2. Multi-block LTCG function with live-in eax + ebx (ebx read only in non-entry blocks!):
        #   test eax, eax
        #   jz L_zero
        #   add eax, ebx
        #   add eax, 7
        #   ret
        # L_zero:
        #   lea eax, [ebx + 0x10]
        #   ret
        ltcg2_va = text_va + 0x300
        c2 = bytearray()
        c2 += b"\x85\xc0"  # test eax, eax
        c2 += b"\x74\x06"  # jz +6 (past 2+3+1 bytes)
        c2 += b"\x03\xc3"  # add eax, ebx
        c2 += b"\x83\xc0\x07"  # add eax, 7
        c2 += b"\xc3"  # ret
        c2 += b"\x8d\x43\x10"  # lea eax, [ebx + 0x10]
        c2 += b"\xc3"  # ret
        text[0x300 : 0x300 + len(c2)] = c2

        disp = bytearray()
        for target in (ltcg1_va, ltcg2_va):
            disp += b"\xe8" + _rel32(text_va + 0x20 + len(disp), target)
        disp += b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x3000)
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)
        sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w47a_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_ltcg.exe"
            pe_path.write_bytes(pe_bytes)
            view = bulk_cfg_recovery.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True

            # 1. Feature gate check
            f1_off = bulk_cfg_recovery.build_cfg_function(view, ltcg1_va, md, allow_ltcg_regs=False)
            self.assertFalse(f1_off.emittable)
            self.assertIn(f1_off.reject_reason, ("live_in_callee_saved", "live_in_edx", "live_in_xmm"))

            f1_on = bulk_cfg_recovery.build_cfg_function(view, ltcg1_va, md, allow_ltcg_regs=True)
            self.assertTrue(f1_on.emittable, f1_on.reject_reason)
            self.assertEqual(f1_on.calling_conv, "ltcg")
            self.assertEqual(f1_on.live_in_gprs, ["edx", "esi", "edi"])
            self.assertEqual(f1_on.live_in_xmms, ["xmm0"])
            self.assertIn("esi", f1_on.ptr_gprs)

            f2_on = bulk_cfg_recovery.build_cfg_function(view, ltcg2_va, md, allow_ltcg_regs=True)
            self.assertTrue(f2_on.emittable, f2_on.reject_reason)
            self.assertEqual(f2_on.calling_conv, "ltcg")
            self.assertEqual(f2_on.live_in_gprs, ["eax", "ebx"])
            self.assertEqual(f2_on.live_in_xmms, [])

            # 2. Emit declarative profile
            prof_dir = tmp_path / "synth_ltcg_profile"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_ltcg_profile",
                prof_dir,
                scan_mode="calls",
                limit=10,
            )
            emitted_vas = {int(v, 16) for v in emit_res["vas"]}
            self.assertIn(ltcg1_va, emitted_vas)
            self.assertIn(ltcg2_va, emitted_vas)

            # 3. Verify run_profile.py --launches 3 BEFORE raising
            env = verify_profiles_parallel.capture_vcvars32_env()
            proc_pre = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(tmp_path / "run_pre"),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                proc_pre.returncode,
                0,
                f"run_profile (pre-raise) failed:\nSTDOUT:\n{proc_pre.stdout}\nSTDERR:\n{proc_pre.stderr}",
            )

            # 4. Run raise_cfg_to_typed_cpp.py --in-place and verify raised parity!
            raise_rep = raise_cfg_to_typed_cpp.raise_profile_dir(prof_dir, prof_dir)
            self.assertEqual(raise_rep["raised_functions"], 2)
            self.assertEqual(raise_rep["fallback_functions"], 0)

            proc_post = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(tmp_path / "run_post"),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                proc_post.returncode,
                0,
                f"run_profile (post-raise) failed:\nSTDOUT:\n{proc_post.stdout}\nSTDERR:\n{proc_post.stderr}",
            )

            # 5. classify_widths -> 0 unknown
            width_report = classify_widths.classify_files([prof_dir / "synth_ltcg_profile.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # 6. widen_x64 --check-only -> 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.x64-widening-manifest.v1",
                        "module": "synth_ltcg_profile",
                        "sources": [
                            str(prof_dir / "synth_ltcg_profile.hpp"),
                            str(prof_dir / "synth_ltcg_profile.cpp"),
                        ],
                    }
                ),
                encoding="utf-8",
            )
            widen_rep = widen_x64.run_widening(manifest_path, tmp_path / "widen_out", check_only=True)
            self.assertEqual(len(widen_rep["rejected_violations"]), 0, json.dumps(widen_rep, indent=2))
            self.assertTrue(widen_rep.get("x64_syntax_check_passed", False), json.dumps(widen_rep, indent=2))

            # 7. MSVC /W4 /WX
            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/c",
                    "/W4",
                    "/WX",
                    "/O2",
                    "/EHsc",
                    "/std:c++20",
                    str(prof_dir / "synth_ltcg_profile.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")

    def test_wave48a_lazy_pe_page_discovery_end_to_end(self) -> None:
        """Verify Wave 48A UC_HOOK_MEM_UNMAPPED lazy PE page discovery (.rdata, initialized .data, pure .bss)."""
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        import pefile
        import raise_cfg_to_typed_cpp
        import widen_x64

        image_base = 0x00400000
        text_rva = 0x1000
        text_va = image_base + text_rva  # 0x00401000
        text_size = 0x2000

        rdata_rva = 0x3000
        rdata_va = image_base + rdata_rva  # 0x00403000 (2 pages: 0x00403000, 0x00404000)
        rdata_size = 0x2000

        data_rva = 0x5000
        data_va = image_base + data_rva  # 0x00405000 (2 raw pages: 0x405000/0x406000 + 1 virtual .bss page: 0x407000)
        data_raw_size = 0x2000
        data_virt_size = 0x3000

        text = bytearray(b"\xcc" * text_size)
        rdata = bytearray(b"\x00" * rdata_size)
        data = bytearray(b"\x00" * data_raw_size)

        # Populate page 2 of .rdata (0x00404004) and page 2 of .data (0x00406008)
        struct.pack_into("<I", rdata, 0x1004, 0xCAFEBABE)
        struct.pack_into("<I", data, 0x1008, 0x12345678)

        # 1. Dynamic .rdata page 2 read (0x00404004 — not statically visible as direct memory operand):
        #   mov edx, rdata_va; add edx, 0x1000; mov eax, [edx + 4]; add eax, [esp + 4]; ret
        f_rdata_va = text_va + 0x200
        c1 = bytearray()
        c1 += b"\xba" + struct.pack("<I", rdata_va)  # mov edx, 0x00403000
        c1 += b"\x81\xc2\x00\x10\x00\x00"  # add edx, 0x1000
        c1 += b"\x8b\x42\x04"  # mov eax, [edx + 4]
        c1 += b"\x03\x44\x24\x04"  # add eax, [esp + 4]
        c1 += b"\xc3"  # ret
        text[0x200 : 0x200 + len(c1)] = c1

        # 2. Dynamic initialized .data page 2 read+write (0x00406008):
        #   mov edx, data_va; add edx, 0x1000; mov eax, [edx + 8]; add eax, [esp + 4];
        #   mov [edx + 8], eax; add eax, [edx + 8]; ret
        f_data_va = text_va + 0x300
        c2 = bytearray()
        c2 += b"\xba" + struct.pack("<I", data_va)  # mov edx, 0x00405000
        c2 += b"\x81\xc2\x00\x10\x00\x00"  # add edx, 0x1000
        c2 += b"\x8b\x42\x08"  # mov eax, [edx + 8]
        c2 += b"\x03\x44\x24\x04"  # add eax, [esp + 4]
        c2 += b"\x89\x42\x08"  # mov [edx + 8], eax
        c2 += b"\x03\x42\x08"  # add eax, [edx + 8]
        c2 += b"\xc3"  # ret
        text[0x300 : 0x300 + len(c2)] = c2

        # 3. Dynamic pure virtual .bss page 3 read+write (0x0040700C):
        #   mov edx, data_va; add edx, 0x2000; mov eax, [edx + 12]; add eax, 0x77;
        #   mov [edx + 12], eax; add eax, [esp + 4]; ret
        f_bss_va = text_va + 0x400
        c3 = bytearray()
        c3 += b"\xba" + struct.pack("<I", data_va)  # mov edx, 0x00405000
        c3 += b"\x81\xc2\x00\x20\x00\x00"  # add edx, 0x2000
        c3 += b"\x8b\x42\x0c"  # mov eax, [edx + 12]
        c3 += b"\x83\xc0\x77"  # add eax, 0x77
        c3 += b"\x89\x42\x0c"  # mov [edx + 12], eax
        c3 += b"\x03\x44\x24\x04"  # add eax, [esp + 4]
        c3 += b"\xc3"  # ret
        text[0x400 : 0x400 + len(c3)] = c3

        disp = bytearray()
        for target in (f_rdata_va, f_data_va, f_bss_va):
            disp += b"\xe8" + _rel32(text_va + 0x20 + len(disp), target)
        disp += b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x8000)  # SizeOfImage
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)

        def sec_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00"), vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

        raw_text_ptr = 0x200
        raw_rdata_ptr = raw_text_ptr + text_size
        raw_data_ptr = raw_rdata_ptr + rdata_size
        sec_table = (
            sec_hdr(b".text", text_size, text_rva, text_size, raw_text_ptr, 0x60000020)
            + sec_hdr(b".rdata", rdata_size, rdata_rva, rdata_size, raw_rdata_ptr, 0x40000040)
            + sec_hdr(b".data", data_virt_size, data_rva, data_raw_size, raw_data_ptr, 0xC0000040)
        )
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec_table).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text) + bytes(rdata) + bytes(data)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w48a_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_lazy_pages.exe"
            pe_path.write_bytes(pe_bytes)
            view = bulk_cfg_recovery.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True

            # 1. Confirm all 3 functions FAIL prevalidation when lazy pages are disabled, and PASS when enabled!
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                for va, expected_page in (
                    (f_rdata_va, rdata_va + 0x1000),
                    (f_data_va, data_va + 0x1000),
                    (f_bss_va, data_va + 0x2000),
                ):
                    fn = bulk_cfg_recovery.build_cfg_function(view, va, md)
                    self.assertTrue(fn.emittable, fn.reject_reason)
                    local_rd = bulk_cfg_recovery._coalesce_rdata_slices(view, fn.rdata_reads)
                    self.assertFalse(
                        bulk_cfg_recovery._prevalidate_func_unicorn(pe, view, fn, {}, local_rd, allow_lazy_pages=False),
                        f"{va:#x} should fail without lazy PE page discovery",
                    )
                    self.assertTrue(
                        bulk_cfg_recovery._prevalidate_func_unicorn(pe, view, fn, {}, local_rd, allow_lazy_pages=True),
                        f"{va:#x} should pass with lazy PE page discovery",
                    )
                    self.assertIn(expected_page, fn.lazy_pe_pages)

            # 2. Emit declarative profile
            prof_dir = tmp_path / "synth_lazy_profile"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_lazy_profile",
                prof_dir,
                scan_mode="calls",
                limit=10,
            )
            emitted_vas = {int(v, 16) for v in emit_res["vas"]}
            self.assertIn(f_rdata_va, emitted_vas)
            self.assertIn(f_data_va, emitted_vas)
            self.assertIn(f_bss_va, emitted_vas)
            self.assertGreaterEqual(emit_res["lazy_pe_pages"], 3)

            prof_json = json.loads((prof_dir / "profile.json").read_bytes())
            self.assertTrue(any(k.startswith("lazy_data_") for k in prof_json["data_regions"]))
            self.assertTrue(any(k.startswith("lazy_bss_") for k in prof_json["buffers"]))

            # 3. Verify run_profile.py --launches 3 BEFORE raising
            env = verify_profiles_parallel.capture_vcvars32_env()
            proc_pre = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(tmp_path / "run_pre"),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                proc_pre.returncode,
                0,
                f"run_profile (pre-raise) failed:\nSTDOUT:\n{proc_pre.stdout}\nSTDERR:\n{proc_pre.stderr}",
            )

            # 4. Raise to typed C++ and re-verify parity!
            raise_rep = raise_cfg_to_typed_cpp.raise_profile_dir(prof_dir, prof_dir)
            self.assertEqual(raise_rep["raised_functions"], 3)
            self.assertEqual(raise_rep["fallback_functions"], 0)

            proc_post = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(tmp_path / "run_post"),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                proc_post.returncode,
                0,
                f"run_profile (post-raise) failed:\nSTDOUT:\n{proc_post.stdout}\nSTDERR:\n{proc_post.stderr}",
            )

            # 5. classify_widths -> 0 unknown
            width_report = classify_widths.classify_files([prof_dir / "synth_lazy_profile.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # 6. widen_x64 --check-only -> 0 violations
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.x64-widening-manifest.v1",
                        "module": "synth_lazy_profile",
                        "sources": [
                            str(prof_dir / "synth_lazy_profile.hpp"),
                            str(prof_dir / "synth_lazy_profile.cpp"),
                        ],
                    }
                ),
                encoding="utf-8",
            )
            widen_rep = widen_x64.run_widening(manifest_path, tmp_path / "widen_out", check_only=True)
            self.assertEqual(len(widen_rep["rejected_violations"]), 0, json.dumps(widen_rep, indent=2))
            self.assertTrue(widen_rep.get("x64_syntax_check_passed", False), json.dumps(widen_rep, indent=2))

            # 7. MSVC /W4 /WX
            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/c",
                    "/W4",
                    "/WX",
                    "/O2",
                    "/EHsc",
                    "/std:c++20",
                    str(prof_dir / "synth_lazy_profile.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")

    def test_wave49c_simd_intrinsics_and_x87_precision_guard(self) -> None:
        """Verify portable <xmmintrin.h>/<emmintrin.h> SIMD intrinsic lifting + x87 precision guard end-to-end."""
        image_base = 0x00400000
        text_rva = 0x1000
        rdata_rva = 0x2000
        text_size = 0x1000
        rdata_size = 0x1000
        text_va = image_base + text_rva
        rdata_va = image_base + rdata_rva
        text = bytearray(b"\xCC" * text_size)
        rdata = bytearray(rdata_size)

        # .rdata constants:
        # [0x00..0x0F]: 4 floats (1.0, 4.0, 9.0, 16.0)
        # [0x10..0x1F]: 4 floats (2.0, 2.0, 3.0, 4.0)
        # [0x20..0x2F]: 4 uint32 (10, 20, 30, 40)
        # [0x30..0x3F]: 4 uint32 (1, 2, 3, 4)
        # [0x40..0x4F]: 2 doubles (1.5, 2.5)
        # [0x50..0x53]: 1 float (3.25)
        struct.pack_into("<ffff", rdata, 0x00, 1.0, 4.0, 9.0, 16.0)
        struct.pack_into("<ffff", rdata, 0x10, 2.0, 2.0, 3.0, 4.0)
        struct.pack_into("<IIII", rdata, 0x20, 10, 20, 30, 40)
        struct.pack_into("<IIII", rdata, 0x30, 1, 2, 3, 4)
        struct.pack_into("<dd", rdata, 0x40, 1.5, 2.5)
        struct.pack_into("<f", rdata, 0x50, 3.25)

        # Function 1: packed SSE float32 vector math (no x87)
        simd_f32_va = text_va + 0x100
        f1 = bytearray()
        f1 += b"\x0f\x10\x05" + struct.pack("<I", rdata_va + 0x00)  # movups xmm0, [rdata+0x00]
        f1 += b"\x0f\x10\x0d" + struct.pack("<I", rdata_va + 0x10)  # movups xmm1, [rdata+0x10]
        f1 += b"\x0f\x58\xc1"  # addps xmm0, xmm1
        f1 += b"\x0f\x59\xc1"  # mulps xmm0, xmm1
        f1 += b"\x0f\x5d\xc1"  # minps xmm0, xmm1
        f1 += b"\x0f\x5f\xc1"  # maxps xmm0, xmm1
        f1 += b"\x0f\x51\xc0"  # sqrtps xmm0, xmm0
        f1 += b"\x0f\x53\xd1"  # rcpps xmm2, xmm1
        f1 += b"\x0f\x52\xd9"  # rsqrtps xmm3, xmm1
        f1 += b"\x0f\x58\xc2"  # addps xmm0, xmm2
        f1 += b"\x0f\x58\xc3"  # addps xmm0, xmm3
        f1 += b"\x0f\xc6\xc1\x4e"  # shufps xmm0, xmm1, 0x4e
        f1 += b"\x0f\x14\xc1"  # unpcklps xmm0, xmm1
        f1 += b"\x0f\xc2\xd2\x00"  # cmpeqps xmm2, xmm2
        f1 += b"\x0f\x54\xc2"  # andps xmm0, xmm2
        f1 += b"\x66\x0f\x7e\xc0"  # movd eax, xmm0
        f1 += b"\xc3"  # ret
        text[0x100 : 0x100 + len(f1)] = f1

        # Function 2: packed SSE2 int32 + float64 math (no x87)
        simd_i32_pd_va = text_va + 0x200
        f2 = bytearray()
        f2 += b"\xf3\x0f\x6f\x05" + struct.pack("<I", rdata_va + 0x20)  # movdqu xmm0, [rdata+0x20]
        f2 += b"\xf3\x0f\x6f\x0d" + struct.pack("<I", rdata_va + 0x30)  # movdqu xmm1, [rdata+0x30]
        f2 += b"\x66\x0f\xfe\xc1"  # paddd xmm0, xmm1
        f2 += b"\x66\x0f\x76\xd2"  # pcmpeqd xmm2, xmm2
        f2 += b"\x66\x0f\xef\xc2"  # pxor xmm0, xmm2
        f2 += b"\x66\x0f\x70\xc0\x1b"  # pshufd xmm0, xmm0, 0x1b
        f2 += b"\x66\x0f\x72\xf0\x01"  # pslld xmm0, 1
        f2 += b"\x66\x0f\x10\x1d" + struct.pack("<I", rdata_va + 0x40)  # movupd xmm3, [rdata+0x40]
        f2 += b"\x66\x0f\x58\xdb"  # addpd xmm3, xmm3
        f2 += b"\x66\x0f\x59\xdb"  # mulpd xmm3, xmm3
        f2 += b"\x66\x0f\x7e\xda"  # movd edx, xmm3
        f2 += b"\x66\x0f\x7e\xc0"  # movd eax, xmm0
        f2 += b"\x33\xc2"  # xor eax, edx
        f2 += b"\xc3"  # ret
        text[0x200 : 0x200 + len(f2)] = f2

        # Function 3: x87 FPU function (must receive uses_x87_precision=true + #pragma float_control)
        x87_va = text_va + 0x300
        f3 = bytearray()
        f3 += b"\xd9\x05" + struct.pack("<I", rdata_va + 0x50)  # fld dword ptr [rdata+0x50]
        f3 += b"\xd9\xe8"  # fld1
        f3 += b"\xde\xc1"  # faddp st(1), st(0)
        f3 += b"\xd9\x19"  # fstp dword ptr [ecx]
        f3 += b"\x8b\x01"  # mov eax, [ecx]
        f3 += b"\xc3"  # ret
        text[0x300 : 0x300 + len(f3)] = f3

        # Entry dispatcher calling all 3 functions
        disp = bytearray()
        for target in (simd_f32_va, simd_i32_pd_va, x87_va):
            disp += b"\xe8" + _rel32(text_va + 0x20 + len(disp), target)
        disp += b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x3000)
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)
        sec_text = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
        sec_rdata = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", rdata_size, rdata_rva, rdata_size, 0x200 + text_size, 0, 0, 0, 0, 0x40000040)
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec_text + sec_rdata).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text) + bytes(rdata)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w49c_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_w49c_simd.exe"
            pe_path.write_bytes(pe_bytes)
            prof_dir = tmp_path / "synth_simd_profile"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_simd_profile",
                prof_dir,
                scan_mode="calls",
                limit=10,
                emit_simd_intrinsics=True,
            )
            emitted_vas = {int(v, 16) for v in emit_res["vas"]}
            self.assertIn(simd_f32_va, emitted_vas)
            self.assertIn(simd_i32_pd_va, emitted_vas)
            self.assertIn(x87_va, emitted_vas)
            self.assertEqual(emit_res["packed_sse_functions"], 2)
            self.assertEqual(emit_res["x87_precision_guard_count"], 1)

            # 1. Verify portable <xmmintrin.h>/<emmintrin.h> SIMD intrinsics & x87 pragma in emitted .cpp
            cpp_text = (prof_dir / "synth_simd_profile.cpp").read_text(encoding="utf-8")
            self.assertIn("#include <xmmintrin.h>", cpp_text)
            self.assertIn("#include <emmintrin.h>", cpp_text)
            for intr in (
                "_mm_add_ps",
                "_mm_mul_ps",
                "_mm_min_ps",
                "_mm_max_ps",
                "_mm_sqrt_ps",
                "_mm_shuffle_ps",
                "_mm_unpacklo_ps",
                "_mm_cmpeq_ps",
                "_mm_and_ps",
                "_mm_add_epi32",
                "_mm_cmpeq_epi32",
                "_mm_xor_si128",
                "_mm_shuffle_epi32",
                "_mm_slli_epi32",
                "_mm_add_pd",
                "_mm_mul_pd",
            ):
                self.assertIn(intr, cpp_text, f"Missing expected SIMD intrinsic {intr}")
            self.assertIn("// win2win: uses_x87_precision=true", cpp_text)
            self.assertIn("#pragma float_control(precise, on, push)", cpp_text)
            self.assertEqual(cpp_text.count("#pragma float_control(precise, on, push)"), 1)

            # 2. Verify profile.json metadata (uses_x87_precision: true/false)
            prof_json = json.loads((prof_dir / "profile.json").read_text(encoding="utf-8"))
            self.assertTrue(prof_json.get("simd_intrinsics"))
            self.assertEqual(prof_json.get("x87_precision_guard_count"), 1)
            by_start = {int(v["start"], 16): v for v in prof_json["regions"].values()}
            self.assertFalse(by_start[simd_f32_va]["uses_x87_precision"])
            self.assertFalse(by_start[simd_i32_pd_va]["uses_x87_precision"])
            self.assertTrue(by_start[x87_va]["uses_x87_precision"])

            # 3. Gate: run_profile.py --launches 3 (pre-raise bit-exact parity!)
            env = verify_profiles_parallel.capture_vcvars32_env()
            proc_pre = subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(tmp_path / "run_pre"),
                    "--launches", "3",
                ],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(proc_pre.returncode, 0, f"run_profile (pre-raise) failed:\n{proc_pre.stdout}\n{proc_pre.stderr}")

            # 4. Gate: raise_cfg_to_typed_cpp.py + post-raise run_profile.py --launches 3
            raise_proc = subprocess.run(
                [sys.executable, "-B", str(SRC_RECON_DIR / "raise_cfg_to_typed_cpp.py"), "--profile-dir", str(prof_dir), "--in-place"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(raise_proc.returncode, 0, f"raise_cfg_to_typed_cpp failed:\n{raise_proc.stdout}\n{raise_proc.stderr}")

            proc_post = subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(tmp_path / "run_post"),
                    "--launches", "3",
                ],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(proc_post.returncode, 0, f"run_profile (post-raise) failed:\n{proc_post.stdout}\n{proc_post.stderr}")

            # 5. Gate: classify_widths -> 0 unknown
            width_report = classify_widths.classify_files([prof_dir / "synth_simd_profile.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # 6. Gate: widen_x64 --check-only -> 0 violations + x64 syntax pass
            import widen_x64
            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.x64-widening-manifest.v1",
                        "module": "synth_simd_profile",
                        "sources": [
                            str(prof_dir / "synth_simd_profile.hpp"),
                            str(prof_dir / "synth_simd_profile.cpp"),
                        ],
                    }
                ),
                encoding="utf-8",
            )
            widen_rep = widen_x64.run_widening(manifest_path, tmp_path / "widen_out", check_only=True)
            self.assertEqual(len(widen_rep["rejected_violations"]), 0, json.dumps(widen_rep, indent=2))
            self.assertTrue(widen_rep.get("x64_syntax_check_passed", False), json.dumps(widen_rep, indent=2))

            # 7. Gate: MSVC x86 /W4 /WX -> 0 warnings
            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe, "/nologo", "/c", "/W4", "/WX", "/O2", "/EHsc", "/std:c++20",
                    str(prof_dir / "synth_simd_profile.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path), capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC x86 /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")

    def test_wave57b_extended_x86_instructions_end_to_end(self) -> None:
        """Verify Wave 57B #2A extended x86 instructions (string+DF, cmovcc, bswap, lock xadd/cmpxchg, bt/bsf/bsr, shld/shrd, fcmov*, fcompi, rdtsc) end-to-end."""
        import widen_x64

        image_base = 0x00400000
        text_rva = 0x1000
        rdata_rva = 0x2000
        data_rva = 0x3000
        text_size = 0x1000
        rdata_size = 0x1000
        data_size = 0x1000
        text_va = image_base + text_rva
        rdata_va = image_base + rdata_rva
        data_va = image_base + data_rva

        text = bytearray(b"\xCC" * text_size)
        rdata = bytearray(rdata_size)
        data = bytearray(data_size)

        g_atomic_va = data_va + 0x10
        flt_a_va = rdata_va + 0x10
        flt_b_va = rdata_va + 0x14
        int_add_va = rdata_va + 0x18
        struct.pack_into("<f", rdata, 0x10, 1.5)
        struct.pack_into("<f", rdata, 0x14, 2.5)
        struct.pack_into("<i", rdata, 0x18, 7)

        # Function 1: String ops respecting DF flag (rep stosd, rep movsd, std + rep movsb + cld, repe cmpsb, repne scasb)
        str_va = text_va + 0x100
        f1 = bytearray()
        f1 += b"\x55\x8b\xec\x56\x57"  # push ebp; mov ebp,esp; push esi; push edi
        f1 += b"\x83\xec\x40"  # sub esp, 0x40
        f1 += b"\xfc"  # cld
        # rep stosd: fill 4 dwords at [ebp-0x40] with 0x11223344
        f1 += b"\x8d\x7d\xc0"  # lea edi, [ebp-0x40]
        f1 += b"\xb8\x44\x33\x22\x11"  # mov eax, 0x11223344
        f1 += b"\xb9\x04\x00\x00\x00"  # mov ecx, 4
        f1 += b"\xf3\xab"  # rep stosd
        # rep movsd: copy 4 dwords from [ebp-0x40] to [ebp-0x20]
        f1 += b"\x8d\x75\xc0"  # lea esi, [ebp-0x40]
        f1 += b"\x8d\x7d\xe0"  # lea edi, [ebp-0x20]
        f1 += b"\xb9\x04\x00\x00\x00"  # mov ecx, 4
        f1 += b"\xf3\xa5"  # rep movsd
        # std + rep movsb (backward copy 4 bytes from [ebp-0x3d] to [ebp-0x1d]) + cld
        f1 += b"\xfd"  # std
        f1 += b"\x8d\x75\xc3"  # lea esi, [ebp-0x3d]
        f1 += b"\x8d\x7d\xe3"  # lea edi, [ebp-0x1d]
        f1 += b"\xb9\x04\x00\x00\x00"  # mov ecx, 4
        f1 += b"\xf3\xa4"  # rep movsb
        f1 += b"\xfc"  # cld
        # repe cmpsb: compare 4 bytes [ebp-0x40] vs [ebp-0x20] -> equal -> zf=1, ecx=0
        f1 += b"\x8d\x75\xc0"  # lea esi, [ebp-0x40]
        f1 += b"\x8d\x7d\xe0"  # lea edi, [ebp-0x20]
        f1 += b"\xb9\x04\x00\x00\x00"  # mov ecx, 4
        f1 += b"\xf3\xa6"  # repe cmpsb
        f1 += b"\x0f\x94\xc2"  # sete dl
        f1 += b"\x0f\xb6\xd2"  # movzx edx, dl
        # repne scasb: find byte 0x22 in [ebp-0x20..+4]
        f1 += b"\x8d\x7d\xe0"  # lea edi, [ebp-0x20]
        f1 += b"\xb0\x22"  # mov al, 0x22
        f1 += b"\xb9\x04\x00\x00\x00"  # mov ecx, 4
        f1 += b"\xf2\xae"  # repne scasb
        f1 += b"\x8b\x45\xe0"  # mov eax, [ebp-0x20]
        f1 += b"\x03\xc1"  # add eax, ecx
        f1 += b"\x03\xc2"  # add eax, edx
        f1 += b"\x83\xc4\x40\x5f\x5e\x5d\xc3"  # add esp,0x40; pop edi; pop esi; pop ebp; ret
        text[0x100 : 0x100 + len(f1)] = f1

        # Function 2: cmovcc, bswap, xchg, lock xadd, lock cmpxchg, bt/bts/btr/btc, bsf/bsr, shld/shrd, rcl/rcr
        bit_va = text_va + 0x200
        f2 = bytearray()
        f2 += b"\x55\x8b\xec\x53"  # push ebp; mov ebp,esp; push ebx
        f2 += b"\x8b\x45\x08"  # mov eax, [ebp+8]
        f2 += b"\x05\x78\x56\x34\x12"  # add eax, 0x12345678
        f2 += b"\x0f\xc8"  # bswap eax
        f2 += b"\xbb\x01\x00\x00\x00"  # mov ebx, 1
        f2 += b"\x87\xc3"  # xchg ebx, eax
        # cmovcc: cmp eax, ebx; cmovl eax, ebx; cmovg ebx, eax
        f2 += b"\x3b\xc3"  # cmp eax, ebx
        f2 += b"\x0f\x4c\xc3"  # cmovl eax, ebx
        f2 += b"\x0f\x4f\xd8"  # cmovg ebx, eax
        # lock xadd [g_atomic_va], edx
        f2 += b"\xba\x05\x00\x00\x00"  # mov edx, 5
        f2 += b"\xf0\x0f\xc1\x15" + struct.pack("<I", g_atomic_va)  # lock xadd [g_atomic_va], edx
        f2 += b"\x03\xc2"  # add eax, edx
        # lock cmpxchg [g_atomic_va], ecx
        f2 += b"\x50"  # push eax
        f2 += b"\xa1" + struct.pack("<I", g_atomic_va)  # mov eax, [g_atomic_va]
        f2 += b"\xb9\x0a\x00\x00\x00"  # mov ecx, 10
        f2 += b"\xf0\x0f\xb1\x0d" + struct.pack("<I", g_atomic_va)  # lock cmpxchg [g_atomic_va], ecx
        f2 += b"\x5a"  # pop edx
        f2 += b"\x03\xc2"  # add eax, edx
        # bt / bts / btr / btc
        f2 += b"\x0f\xba\xe0\x03"  # bt eax, 3
        f2 += b"\x11\xc0"  # adc eax, eax (uses CF from bt)
        f2 += b"\x0f\xba\xe8\x05"  # bts eax, 5
        f2 += b"\x0f\xba\xf0\x02"  # btr eax, 2
        f2 += b"\x0f\xba\xf8\x07"  # btc eax, 7
        # bsf / bsr
        f2 += b"\x0f\xbc\xc8"  # bsf ecx, eax
        f2 += b"\x0f\xbd\xd0"  # bsr edx, eax
        f2 += b"\x03\xc1\x03\xc2"  # add eax, ecx; add eax, edx
        # shld / shrd (verify CF from shld/shrd via adc!)
        f2 += b"\x0f\xa4\xd8\x05"  # shld eax, ebx, 5
        f2 += b"\x11\xd8"  # adc eax, ebx
        f2 += b"\x0f\xac\xd8\x03"  # shrd eax, ebx, 3
        f2 += b"\x11\xd8"  # adc eax, ebx
        # stc / rcl / rcr / clc / cmc
        f2 += b"\xf9"  # stc
        f2 += b"\xc1\xd0\x02"  # rcl eax, 2
        f2 += b"\xc1\xd8\x01"  # rcr eax, 1
        f2 += b"\xf8\xf5"  # clc; cmc
        f2 += b"\x83\xd0\x00"  # adc eax, 0
        f2 += b"\x5b\x5d\xc3"  # pop ebx; pop ebp; ret
        text[0x200 : 0x200 + len(f2)] = f2

        # Function 3: x87 fcompi/fucompi + fcmov* + fldln2 + fiadd + rdtsc
        x87_va = text_va + 0x300
        f3 = bytearray()
        f3 += b"\x55\x8b\xec\x83\xec\x08"  # push ebp; mov ebp,esp; sub esp,8
        f3 += b"\xd9\x05" + struct.pack("<I", flt_a_va)  # fld dword ptr [flt_a_va] (1.5)
        f3 += b"\xd9\x05" + struct.pack("<I", flt_b_va)  # fld dword ptr [flt_b_va] (2.5)
        f3 += b"\xd9\xed"  # fldln2 (0.693...)
        f3 += b"\xdf\xf1"  # fcompi st(0), st(1) -> pops fldln2, sets CF=1 (0.693 < 2.5)
        f3 += b"\xda\xc1"  # fcmovb st(0), st(1) -> CF=1, so st(0) becomes 1.5
        f3 += b"\xda\x05" + struct.pack("<I", int_add_va)  # fiadd dword ptr [int_add_va] (+7 -> 8.5)
        f3 += b"\xd9\x5d\xfc"  # fstp dword ptr [ebp-4]
        f3 += b"\xdf\xe9"  # fucompi st(0), st(1) -> pops remaining
        f3 += b"\x0f\x31"  # rdtsc -> deterministic RDTSC_CONST_VAL
        f3 += b"\x33\xc2"  # xor eax, edx
        f3 += b"\x03\x45\xfc"  # add eax, [ebp-4]
        f3 += b"\x8b\xe5\x5d\xc3"  # mov esp,ebp; pop ebp; ret
        text[0x300 : 0x300 + len(f3)] = f3

        disp = bytearray()
        for target in (str_va, bit_va, x87_va):
            disp += b"\xe8" + _rel32(text_va + 0x20 + len(disp), target)
        disp += b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x4000)
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)
        sec_text = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
        sec_rdata = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", rdata_size, rdata_rva, rdata_size, 0x200 + text_size, 0, 0, 0, 0, 0x40000040)
        sec_data = struct.pack("<8sIIIIIIHHI", b".data\x00\x00\x00", data_size, data_rva, data_size, 0x200 + text_size + rdata_size, 0, 0, 0, 0, 0xC0000040)
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec_text + sec_rdata + sec_data).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text) + bytes(rdata) + bytes(data)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w57b_2a_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_w57b_2a.exe"
            pe_path.write_bytes(pe_bytes)
            prof_dir = tmp_path / "synth_w57b_2a"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_w57b_2a",
                prof_dir,
                scan_mode="calls",
                limit=10,
            )
            emitted_vas = {int(v, 16) for v in emit_res["vas"]}
            self.assertIn(str_va, emitted_vas, "string+DF function must emit")
            self.assertIn(bit_va, emitted_vas, "cmov/bswap/lock/bt/bsf/shld function must emit")
            self.assertIn(x87_va, emitted_vas, "x87 fcompi/fcmov/rdtsc function must emit")
            self.assertEqual(emit_res["rdtsc_sites"], 1)

            env = verify_profiles_parallel.capture_vcvars32_env()
            proc_pre = subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(tmp_path / "run_pre"),
                    "--launches", "3",
                ],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(proc_pre.returncode, 0, f"run_profile (pre-raise) failed:\n{proc_pre.stdout}\n{proc_pre.stderr}")

            raise_proc = subprocess.run(
                [sys.executable, "-B", str(SRC_RECON_DIR / "raise_cfg_to_typed_cpp.py"), "--profile-dir", str(prof_dir), "--in-place"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(raise_proc.returncode, 0, f"raise_cfg_to_typed_cpp failed:\n{raise_proc.stdout}\n{raise_proc.stderr}")

            proc_post = subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(tmp_path / "run_post"),
                    "--launches", "3",
                ],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(proc_post.returncode, 0, f"run_profile (post-raise) failed:\n{proc_post.stdout}\n{proc_post.stderr}")

            width_report = classify_widths.classify_files([prof_dir / "synth_w57b_2a.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.x64-widening-manifest.v1",
                        "module": "synth_w57b_2a",
                        "sources": [
                            str(prof_dir / "synth_w57b_2a.hpp"),
                            str(prof_dir / "synth_w57b_2a.cpp"),
                        ],
                    }
                ),
                encoding="utf-8",
            )
            widen_rep = widen_x64.run_widening(manifest_path, tmp_path / "widen_out", check_only=True)
            self.assertEqual(len(widen_rep["rejected_violations"]), 0, json.dumps(widen_rep, indent=2))
            self.assertTrue(widen_rep.get("x64_syntax_check_passed", False), json.dumps(widen_rep, indent=2))

            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe, "/nologo", "/c", "/W4", "/WX", "/O2", "/EHsc", "/std:c++20",
                    str(prof_dir / "synth_w57b_2a.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path), capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")

    def test_wave57b_dynamic_fetch_unmapped_auto_stubbing_end_to_end(self) -> None:
        """Verify Wave 57B #2B dynamic UC_HOOK_MEM_FETCH_UNMAPPED vtable/indirect-call auto-stubbing end-to-end."""
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        import pefile
        import widen_x64

        image_base = 0x00400000
        text_rva = 0x1000
        rdata_rva = 0x2000
        text_size = 0x1000
        rdata_size = 0x1000
        text_va = image_base + text_rva
        rdata_va = image_base + rdata_rva
        text = bytearray(b"\xCC" * text_size)
        rdata = bytearray(rdata_size)

        # Synthetic vtable in .rdata pointing to 2 unmapped virtual methods (0x00409100, 0x00409200)
        vtable_va = rdata_va + 0x40
        vfn0_va = 0x00409100
        vfn1_va = 0x00409200
        struct.pack_into("<II", rdata, 0x40, vfn0_va, vfn1_va)

        # OOP function that installs vtable into [ecx], calls vtable[0] and vtable[1] via indirect call,
        # dereferences returned scratch pointer [eax], and combines results:
        #   push ebp; mov ebp, esp; push esi; mov esi, ecx;
        #   mov dword ptr [esi], vtable_va
        #   mov eax, [esi]; mov ecx, esi; call dword ptr [eax]
        #   mov edx, [eax]          ; deref returned scratch pointer (INDIRECT_RET_BUF_VA)
        #   push edx
        #   mov eax, [esi]; mov ecx, esi; call dword ptr [eax + 4]
        #   pop edx
        #   add eax, edx; add eax, [ebp + 8]
        #   mov [esi + 4], eax
        #   pop esi; pop ebp; ret
        oop_va = text_va + 0x100
        c = bytearray()
        c += b"\x55\x8b\xec\x56\x8b\xf1"  # push ebp; mov ebp,esp; push esi; mov esi,ecx
        c += b"\xc7\x06" + struct.pack("<I", vtable_va)  # mov dword ptr [esi], vtable_va
        c += b"\x8b\x06\x8b\xce\xff\x10"  # mov eax, [esi]; mov ecx, esi; call dword ptr [eax]
        c += b"\x8b\x10\x52"  # mov edx, [eax]; push edx
        c += b"\x8b\x06\x8b\xce\xff\x50\x04"  # mov eax, [esi]; mov ecx, esi; call dword ptr [eax + 4]
        c += b"\x5a\x03\xc2\x03\x45\x08"  # pop edx; add eax, edx; add eax, [ebp + 8]
        c += b"\x89\x46\x04"  # mov [esi + 4], eax
        c += b"\x5e\x5d\xc3"  # pop esi; pop ebp; ret
        text[0x100 : 0x100 + len(c)] = c

        disp = b"\xe8" + _rel32(text_va + 0x20, oop_va) + b"\xc3"
        text[0x20 : 0x20 + len(disp)] = disp

        dos_hdr = bytearray(0x80)
        dos_hdr[0:2] = b"MZ"
        struct.pack_into("<I", dos_hdr, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = bytearray(0xE0)
        struct.pack_into("<H", opt, 0, 0x010B)
        struct.pack_into("<I", opt, 16, text_rva + 0x20)
        struct.pack_into("<I", opt, 28, image_base)
        struct.pack_into("<I", opt, 32, 0x1000)
        struct.pack_into("<I", opt, 36, 0x200)
        struct.pack_into("<HH", opt, 40, 5, 1)
        struct.pack_into("<HH", opt, 48, 5, 1)
        struct.pack_into("<I", opt, 56, 0x3000)
        struct.pack_into("<I", opt, 60, 0x200)
        struct.pack_into("<H", opt, 68, 3)
        struct.pack_into("<I", opt, 92, 16)
        sec_text = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
        sec_rdata = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", rdata_size, rdata_rva, rdata_size, 0x200 + text_size, 0, 0, 0, 0, 0x40000040)
        headers = (bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec_text + sec_rdata).ljust(0x200, b"\x00")
        pe_bytes = headers + bytes(text) + bytes(rdata)

        with tempfile.TemporaryDirectory(prefix="w2w_cfg_w57b_2b_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_w57b_2b.exe"
            pe_path.write_bytes(pe_bytes)
            view = bulk_cfg_recovery.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True

            # 1. Confirm FAILS when dynamic indirect auto-stubbing is disabled, PASSES when enabled!
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                fn = bulk_cfg_recovery.build_cfg_function(view, oop_va, md)
                self.assertTrue(fn.emittable, fn.reject_reason)
                self.assertEqual(fn.indirect_calls, 2)
                local_rd = bulk_cfg_recovery._coalesce_rdata_slices(view, fn.rdata_reads)
                self.assertFalse(
                    bulk_cfg_recovery._prevalidate_func_unicorn(
                        pe, view, fn, {}, local_rd, allow_dynamic_indirect=False
                    ),
                    "vtable indirect calls should fail without UC_HOOK_MEM_FETCH_UNMAPPED auto-stubbing",
                )
                self.assertTrue(
                    bulk_cfg_recovery._prevalidate_func_unicorn(
                        pe, view, fn, {}, local_rd, allow_dynamic_indirect=True
                    ),
                    "vtable indirect calls should pass with UC_HOOK_MEM_FETCH_UNMAPPED auto-stubbing",
                )
                self.assertEqual(fn.dynamic_indirect_callees, {vfn0_va, vfn1_va})

            # 2. Emit profile & verify profile.json + fixture_entry.cpp mirror dynamic stubs
            prof_dir = tmp_path / "synth_w57b_2b"
            emit_res = bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_w57b_2b",
                prof_dir,
                scan_mode="calls",
                limit=10,
            )
            self.assertIn(f"{oop_va:#010x}", emit_res["vas"])
            self.assertEqual(emit_res["dynamic_indirect_callees"], 2)
            prof_json = json.loads((prof_dir / "profile.json").read_bytes())
            self.assertIn(f"ind_jmp_{vfn0_va:08x}", prof_json["stubs"])
            self.assertIn(f"ind_jmp_{vfn1_va:08x}", prof_json["stubs"])
            self.assertIn("indirect_ret_buf", prof_json["buffers"])

            # 3. Full 6-gate verification: run_profile pre-raise, raise, run_profile post-raise, widths, x64, /W4 /WX
            env = verify_profiles_parallel.capture_vcvars32_env()
            proc_pre = subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(tmp_path / "run_pre"),
                    "--launches", "3",
                ],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(proc_pre.returncode, 0, f"run_profile (pre-raise) failed:\n{proc_pre.stdout}\n{proc_pre.stderr}")

            raise_proc = subprocess.run(
                [sys.executable, "-B", str(SRC_RECON_DIR / "raise_cfg_to_typed_cpp.py"), "--profile-dir", str(prof_dir), "--in-place"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(raise_proc.returncode, 0, f"raise_cfg_to_typed_cpp failed:\n{raise_proc.stdout}\n{raise_proc.stderr}")

            proc_post = subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(tmp_path / "run_post"),
                    "--launches", "3",
                ],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(proc_post.returncode, 0, f"run_profile (post-raise) failed:\n{proc_post.stdout}\n{proc_post.stderr}")

            width_report = classify_widths.classify_files([prof_dir / "synth_w57b_2b.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            manifest_path = tmp_path / "widen_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.x64-widening-manifest.v1",
                        "module": "synth_w57b_2b",
                        "sources": [
                            str(prof_dir / "synth_w57b_2b.hpp"),
                            str(prof_dir / "synth_w57b_2b.cpp"),
                        ],
                    }
                ),
                encoding="utf-8",
            )
            widen_rep = widen_x64.run_widening(manifest_path, tmp_path / "widen_out", check_only=True)
            self.assertEqual(len(widen_rep["rejected_violations"]), 0, json.dumps(widen_rep, indent=2))
            self.assertTrue(widen_rep.get("x64_syntax_check_passed", False), json.dumps(widen_rep, indent=2))

            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe)
            w4_proc = subprocess.run(
                [
                    cl_exe, "/nologo", "/c", "/W4", "/WX", "/O2", "/EHsc", "/std:c++20",
                    str(prof_dir / "synth_w57b_2b.cpp"),
                    str(prof_dir / "fixture_entry.cpp"),
                ],
                cwd=str(tmp_path), capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(w4_proc.returncode, 0, f"MSVC /W4 /WX failed:\n{w4_proc.stdout}\n{w4_proc.stderr}")


if __name__ == "__main__":
    unittest.main()
