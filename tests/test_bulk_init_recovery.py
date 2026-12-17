"""Portable CI unit tests for tools/source-reconstruction/bulk_init_recovery.py.

Synthesizes a minimal PE32/i386 binary in memory/tempdir containing a static C++
initializer table covering all auto-emittable families (`flag_zero`, `dword_zero`,
`pod_copy_dword`, `atexit_only`, `tls_alloc_atexit`, `cs_init_atexit`,
`typeinfo_register` both `12arg_static` and `4arg_atexit`) plus non-auto-emittable
families (`thiscall_ctor_atexit`, `other`), and verifies classification accuracy,
`win2win.initializer-census.v1` schema, and `--emit-profile` output validity +
emulation via `run_profile.py`.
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
    """Build a minimal PE32/i386 with KERNEL32 TLS/CS IATs and an initializer table."""
    base = 0x00400000
    text_va = base + 0x1000
    data_va = base + 0x2000

    # IAT VAs in .data (0x20a0..0x20b0)
    iat_tls_alloc = data_va + 0x00A0
    iat_tls_free = data_va + 0x00A4
    iat_init_cs = data_va + 0x00A8
    iat_init_cs_spin = data_va + 0x00AC
    iat_delete_cs = data_va + 0x00B0

    # Synthetic runtime stubs in .text
    atexit_va = text_va + 0x0000
    free_mem_va = text_va + 0x0004
    ti_base_ctor_va = text_va + 0x0008
    ctor_gen_va = text_va + 0x000C

    code = bytearray(0x800)
    code[0x00] = 0xC3  # _atexit stub
    code[0x04] = 0xC3  # free_memory stub
    code[0x08 : 0x0B] = b"\xc2\x04\x00"  # type_info_base_ctor stub (ret 4)
    code[0x0C] = 0xC3  # generic thiscall ctor stub

    def place_fn(offset: int, body: bytes) -> int:
        va = text_va + offset
        code[offset : offset + len(body)] = body
        return va

    # --- Shared CRITICAL_SECTION helpers ---
    # cs_init (0x0050ecf0 shape):
    #   mov eax, [esp+8] ; test eax, eax ; push esi ; mov esi, ecx ; je +16 ;
    #   push eax ; push esi ; call [iat_init_cs_spin] ; mov eax, esi ; pop esi ; ret 8 ;
    #   push esi ; call [iat_init_cs] ; mov eax, esi ; pop esi ; ret 8
    cs_init_body = (
        b"\x8b\x44\x24\x08"  # mov eax, [esp+8]
        + b"\x85\xc0"  # test eax, eax
        + b"\x56"  # push esi
        + b"\x8b\xf1"  # mov esi, ecx
        + b"\x74\x0e"  # je +14 (over 1+1+6+2+1+3 = 14 bytes)
        + b"\x50"  # push eax
        + b"\x56"  # push esi
        + b"\xff\x15" + struct.pack("<I", iat_init_cs_spin)
        + b"\x8b\xc6"  # mov eax, esi
        + b"\x5e"  # pop esi
        + b"\xc2\x08\x00"  # ret 8
        + b"\x56"  # push esi
        + b"\xff\x15" + struct.pack("<I", iat_init_cs)
        + b"\x8b\xc6"  # mov eax, esi
        + b"\x5e"  # pop esi
        + b"\xc2\x08\x00"  # ret 8
    )
    ctor_cs_va = place_fn(0x200, cs_init_body)

    # cs_delete (0x00508f40 shape): push ecx ; call [iat_delete_cs] ; ret
    dtor_cs_va = place_fn(
        0x230,
        b"\x51\xff\x15" + struct.pack("<I", iat_delete_cs) + b"\xc3",
    )

    # --- Shared TypeInfo 12-arg leaf ctor (0x00c5a700 shape) ---
    ti12_ctor_body = (
        b"\x8b\x54\x24\x08"  # mov edx, [esp+8]
        + b"\x8b\xc1"  # mov eax, ecx
        + b"\x8b\x4c\x24\x04"  # mov ecx, [esp+4]
        + b"\x89\x08"  # mov [eax], ecx
        + b"\x8b\x4c\x24\x0c"  # mov ecx, [esp+0xc]
        + b"\x89\x50\x04"  # mov [eax+4], edx
        + b"\x8b\x54\x24\x14"  # mov edx, [esp+0x14] (skips [esp+0x10])
        + b"\x89\x48\x08"  # mov [eax+8], ecx
        + b"\x8b\x4c\x24\x18"  # mov ecx, [esp+0x18]
        + b"\x89\x50\x0c"  # mov [eax+0xc], edx
        + b"\x8b\x54\x24\x1c"  # mov edx, [esp+0x1c]
        + b"\x89\x48\x10"  # mov [eax+0x10], ecx
        + b"\x8b\x4c\x24\x20"  # mov ecx, [esp+0x20]
        + b"\x89\x50\x14"  # mov [eax+0x14], edx
        + b"\x8b\x54\x24\x24"  # mov edx, [esp+0x24]
        + b"\x89\x48\x18"  # mov [eax+0x18], ecx
        + b"\x8b\x4c\x24\x28"  # mov ecx, [esp+0x28]
        + b"\x89\x50\x1c"  # mov [eax+0x1c], edx
        + b"\x8b\x54\x24\x2c"  # mov edx, [esp+0x2c]
        + b"\x89\x48\x20"  # mov [eax+0x20], ecx
        + b"\x8b\x4c\x24\x30"  # mov ecx, [esp+0x30]
        + b"\x89\x50\x24"  # mov [eax+0x24], edx
        + b"\x89\x48\x28"  # mov [eax+0x28], ecx
        + b"\xc7\x40\x2c\x00\x00\x00\x00"  # mov dword ptr [eax+0x2c], 0
        + b"\xc2\x30\x00"  # ret 0x30
    )
    ctor_ti12_va = place_fn(0x250, ti12_ctor_body)

    # --- Shared TypeInfo 4-arg ClassInfo helpers (0x004293f0, 0x00429410, 0x00500660, 0x00500880, 0x004eb070) ---
    ti4_init_flag_va = data_va + 0x0380
    ti4_list_head_va = data_va + 0x0384
    ti4_base_vtable = 0x01411758
    ti4_sub_vtable = 0x01411E08
    ti4_dtor_vtable = 0x0140C5F4

    # prepend: mov eax, [esp+4] ; mov ecx, [head] ; mov [eax+8], ecx ; mov [head], eax ; ret
    ti4_prepend_va = place_fn(
        0x2C0,
        b"\x8b\x44\x24\x04"
        + b"\x8b\x0d" + struct.pack("<I", ti4_list_head_va)
        + b"\x89\x48\x08"
        + b"\xa3" + struct.pack("<I", ti4_list_head_va)
        + b"\xc3",
    )

    # unlink (0x00429410 shape):
    ti4_unlink_va = place_fn(
        0x2E0,
        b"\xa1" + struct.pack("<I", ti4_list_head_va)  # +00: mov eax, [head] (5)
        + b"\x33\xc9"  # +05: xor ecx, ecx (2)
        + b"\x85\xc0"  # +07: test eax, eax (2)
        + b"\x74\x26"  # +09: je +0x26 -> +0x31 (2)
        + b"\x8b\x54\x24\x04"  # +0b: mov edx, [esp+4] (4)
        + b"\x90"  # +0f: nop (1)
        + b"\x3b\xc2"  # +10: cmp eax, edx (2)
        + b"\x74\x0a"  # +12: je +0x0a -> +0x1e (2)
        + b"\x8b\xc8"  # +14: mov ecx, eax (2)
        + b"\x8b\x40\x08"  # +16: mov eax, [eax+8] (3)
        + b"\x85\xc0"  # +19: test eax, eax (2)
        + b"\x75\xf3"  # +1b: jne -13 -> +0x10 (2)
        + b"\xc3"  # +1d: ret (1)
        + b"\x85\xc9"  # +1e: test ecx, ecx (2)
        + b"\x75\x09"  # +20: jne +9 -> +0x2b (2)
        + b"\x8b\x42\x08"  # +22: mov eax, [edx+8] (3)
        + b"\xa3" + struct.pack("<I", ti4_list_head_va)  # +25: mov [head], eax (5)
        + b"\xc3"  # +2a: ret (1)
        + b"\x8b\x52\x08"  # +2b: mov edx, [edx+8] (3)
        + b"\x89\x51\x08"  # +2e: mov [ecx+8], edx (3)
        + b"\xc3",  # +31: ret (1)
    )

    # class_info_ctor (0x00500660 shape):
    ti4_ctor_off = 0x320
    ti4_ctor_va = text_va + ti4_ctor_off
    ti4_p1 = (
        b"\x8b\x44\x24\x04"  # +00: mov eax, [esp+4]
        + b"\x56"  # +04: push esi
        + b"\x50"  # +05: push eax
        + b"\x8b\xf1"  # +06: mov esi, ecx
    )
    ti4_p2 = (
        ti4_p1
        + b"\xe8" + _rel32(ti4_ctor_va + len(ti4_p1), 5, ti_base_ctor_va)  # +08: call base_ctor
        + b"\x8b\x4c\x24\x10"  # +0d: mov ecx, [esp+0x10]
        + b"\x8b\x44\x24\x0c"  # +11: mov eax, [esp+0xc]
        + b"\x8b\x54\x24\x14"  # +15: mov edx, [esp+0x14]
        + b"\x89\x4e\x10"  # +19: mov [esi+0x10], ecx
        + b"\x33\xc9"  # +1c: xor ecx, ecx
        + b"\x38\x0d" + struct.pack("<I", ti4_init_flag_va)  # +1e: cmp [init_flag], cl
        + b"\xc7\x06" + struct.pack("<I", ti4_base_vtable)  # +24: mov [esi], base_vtable
        + b"\x89\x46\x14"  # +2a: mov [esi+0x14], eax
        + b"\x89\x4e\x18"  # +2d: mov [esi+0x18], ecx
        + b"\x66\x89\x4e\x1c"  # +30: mov word [esi+0x1c], cx
        + b"\x66\x89\x4e\x1e"  # +34: mov word [esi+0x1e], cx
        + b"\x89\x4e\x20"  # +38: mov [esi+0x20], ecx
        + b"\x89\x56\x24"  # +3b: mov [esi+0x24], edx
        + b"\x89\x4e\x2c"  # +3e: mov [esi+0x2c], ecx
        + b"\x89\x4e\x30"  # +41: mov [esi+0x30], ecx
        + b"\x89\x4e\x34"  # +44: mov [esi+0x34], ecx
        + b"\x75\x07"  # +47: jne +7
        + b"\xc6\x05" + struct.pack("<I", ti4_init_flag_va) + b"\x01"  # +49: mov byte [init_flag], 1
        + b"\x3b\xc6"  # +50: cmp eax, esi
        + b"\x74\x0d"  # +52: je +13
        + b"\x8b\x50\x28"  # +54: mov edx, [eax+0x28]
        + b"\x3b\xd1"  # +57: cmp edx, ecx
        + b"\x74\x03"  # +59: je +3
        + b"\x89\x56\x2c"  # +5b: mov [esi+0x2c], edx
        + b"\x89\x70\x28"  # +5e: mov [eax+0x28], esi
        + b"\x56"  # +61: push esi
    )
    ti4_ctor_body = (
        ti4_p2
        + b"\xe8" + _rel32(ti4_ctor_va + len(ti4_p2), 5, ti4_prepend_va)
        + b"\x83\xc4\x04"  # add esp, 4
        + b"\x8b\xc6"  # mov eax, esi
        + b"\x5e"  # pop esi
        + b"\xc2\x10\x00"  # ret 0x10
    )
    ctor_ti4_base_va = place_fn(ti4_ctor_off, ti4_ctor_body)

    # subclass ctor (0x00500880 shape):
    ti4_sub_off = 0x3A0
    ti4_sub_va = text_va + ti4_sub_off
    sub_p1 = (
        b"\x8b\x44\x24\x10"  # mov eax, [esp+0x10]
        + b"\x8b\x54\x24\x08"  # mov edx, [esp+8]
        + b"\x56"  # push esi
        + b"\x50"  # push eax
        + b"\x8b\x44\x24\x0c"  # mov eax, [esp+0xc]
        + b"\x8b\xf1"  # mov esi, ecx
        + b"\x8b\x4c\x24\x14"  # mov ecx, [esp+0x14]
        + b"\x51"  # push ecx
        + b"\x52"  # push edx
        + b"\x50"  # push eax
        + b"\x8b\xce"  # mov ecx, esi
    )
    ti4_sub_body = (
        sub_p1
        + b"\xe8" + _rel32(ti4_sub_va + len(sub_p1), 5, ctor_ti4_base_va)
        + b"\xc7\x06" + struct.pack("<I", ti4_sub_vtable)
        + b"\x8b\xc6"
        + b"\x5e"
        + b"\xc2\x10\x00"
    )
    ctor_ti4_sub_va = place_fn(ti4_sub_off, ti4_sub_body)

    # class_info_dtor (0x004eb070 shape):
    ti4_dtor_off = 0x3E0
    ti4_dtor_va = text_va + ti4_dtor_off
    dt_p1 = (
        b"\x56"  # push esi
        + b"\x8b\xf1"  # mov esi, ecx
        + b"\x56"  # push esi
        + b"\xc7\x06" + struct.pack("<I", ti4_base_vtable)
    )
    ti4_dtor_body = (
        dt_p1
        + b"\xe8" + _rel32(ti4_dtor_va + len(dt_p1), 5, ti4_unlink_va)
        + b"\x83\xc4\x04"
        + b"\xc7\x06" + struct.pack("<I", ti4_dtor_vtable)
        + b"\x5e\xc3"
    )
    dtor_ti4_va = place_fn(ti4_dtor_off, ti4_dtor_body)

    # --- Cleanup functions ---
    cleanup_noop_va = place_fn(0x020, b"\xc3")

    # Cleanup for tls_alloc_atexit WITH skip_free flag:
    tls1_slot_va = data_va + 0x0220
    tls1_flag_va = data_va + 0x0224
    cleanup_tls_flag_va = place_fn(
        0x030,
        b"\x80\x3d" + struct.pack("<I", tls1_flag_va) + b"\x00"
        + b"\x75\x0c"
        + b"\xa1" + struct.pack("<I", tls1_slot_va)
        + b"\x50"
        + b"\xff\x15" + struct.pack("<I", iat_tls_free)
        + b"\xc3",
    )

    # Cleanup for tls_alloc_atexit WITHOUT skip_free flag:
    tls2_slot_va = data_va + 0x0228
    cleanup_tls_noflag_va = place_fn(
        0x050,
        b"\xa1" + struct.pack("<I", tls2_slot_va)
        + b"\x50"
        + b"\xff\x15" + struct.pack("<I", iat_tls_free)
        + b"\xc3",
    )

    # Non-noop cleanup for atexit_only testing:
    cleanup_other_va = place_fn(0x070, b"\xc6\x05" + struct.pack("<I", data_va + 0x02F0) + b"\x01\xc3")

    # CS cleanups:
    cs1_obj_va = data_va + 0x0240
    cs2_obj_va = data_va + 0x0260
    cs2_free_ptr_va = data_va + 0x0278
    cs2_free_cmp_va = data_va + 0x027C

    # cs1 cleanup: mov ecx, cs1_obj_va ; jmp dtor_cs_va
    c_cs1_off = 0x410
    cleanup_cs1_va = place_fn(
        c_cs1_off,
        b"\xb9" + struct.pack("<I", cs1_obj_va)
        + b"\xe9" + _rel32(text_va + c_cs1_off + 5, 5, dtor_cs_va),
    )

    # cs2 cleanup (delete_and_free_if_ne):
    c_cs2_off = 0x420
    c_cs2_va = text_va + c_cs2_off
    cs2_p1 = b"\xb9" + struct.pack("<I", cs2_obj_va)
    cs2_p2 = (
        cs2_p1
        + b"\xe8" + _rel32(c_cs2_va + len(cs2_p1), 5, dtor_cs_va)
        + b"\xa1" + struct.pack("<I", cs2_free_ptr_va)  # mov eax, [ptr]
        + b"\x85\xc0"  # test eax, eax
        + b"\x74\x0f"  # je +15 (6+2+1+5+1 = 15) -> ret
        + b"\x3b\x05" + struct.pack("<I", cs2_free_cmp_va)  # cmp eax, [cmp] (6)
        + b"\x74\x07"  # je +7 (1+5+1 = 7) -> ret (2)
        + b"\x50"  # push eax (1)
    )
    cleanup_cs2_va = place_fn(
        c_cs2_off,
        cs2_p2 + b"\xe8" + _rel32(c_cs2_va + len(cs2_p2), 5, free_mem_va) + b"\x59\xc3",
    )

    # TypeInfo 4-arg cleanups:
    ti4_node1_va = data_va + 0x0300
    ti4_node2_va = data_va + 0x0340
    c_ti4_1_off = 0x450
    cleanup_ti4_1_va = place_fn(
        c_ti4_1_off,
        b"\xb9" + struct.pack("<I", ti4_node1_va)
        + b"\xe9" + _rel32(text_va + c_ti4_1_off + 5, 5, dtor_ti4_va),
    )
    c_ti4_2_off = 0x460
    cleanup_ti4_2_va = place_fn(
        c_ti4_2_off,
        b"\xb9" + struct.pack("<I", ti4_node2_va)
        + b"\xe9" + _rel32(text_va + c_ti4_2_off + 5, 5, dtor_ti4_va),
    )

    slots: list[int] = []

    # 1. flag_zero: mov byte ptr [0x402200], 0 ; ret
    slots.append(place_fn(0x080, b"\xc6\x05" + struct.pack("<I", data_va + 0x0200) + b"\x00\xc3"))

    # 2. dword_zero (direct imm 0): mov dword ptr [0x402204], 0 ; ret
    slots.append(place_fn(0x090, b"\xc7\x05" + struct.pack("<I", data_va + 0x0204) + struct.pack("<I", 0) + b"\xc3"))

    # 3. dword_zero (xor eax, eax ; mov [0x402208], eax ; ret)
    slots.append(place_fn(0x0A0, b"\x33\xc0\xa3" + struct.pack("<I", data_va + 0x0208) + b"\xc3"))

    # 4. pod_copy_dword: mov eax, [0x402210] ; mov [0x402214], eax ; ret
    slots.append(
        place_fn(
            0x0B0,
            b"\xa1" + struct.pack("<I", data_va + 0x0210)
            + b"\xa3" + struct.pack("<I", data_va + 0x0214)
            + b"\xc3",
        )
    )

    # Null slot in table (must be skipped)
    slots.append(0)

    # 5. atexit_only (noop cleanup)
    off = 0x0C0
    fn_va = text_va + off
    slots.append(
        place_fn(
            off,
            b"\x68" + struct.pack("<I", cleanup_noop_va)
            + b"\xe8" + _rel32(fn_va + 5, 5, atexit_va)
            + b"\x59\xc3",
        )
    )

    # 6. atexit_only (non-noop cleanup)
    off = 0x0D0
    fn_va = text_va + off
    slots.append(
        place_fn(
            off,
            b"\x68" + struct.pack("<I", cleanup_other_va)
            + b"\xe8" + _rel32(fn_va + 5, 5, atexit_va)
            + b"\x59\xc3",
        )
    )

    # 7. tls_alloc_atexit (with flag)
    off = 0x0E0
    fn_va = text_va + off
    prefix = (
        b"\xff\x15" + struct.pack("<I", iat_tls_alloc)
        + b"\x68" + struct.pack("<I", cleanup_tls_flag_va)
        + b"\xa3" + struct.pack("<I", tls1_slot_va)
        + b"\xc6\x05" + struct.pack("<I", tls1_flag_va) + b"\x00"
    )
    slots.append(place_fn(off, prefix + b"\xe8" + _rel32(fn_va + len(prefix), 5, atexit_va) + b"\x59\xc3"))

    # 8. tls_alloc_atexit (without flag)
    off = 0x110
    fn_va = text_va + off
    prefix = (
        b"\xff\x15" + struct.pack("<I", iat_tls_alloc)
        + b"\x68" + struct.pack("<I", cleanup_tls_noflag_va)
        + b"\xa3" + struct.pack("<I", tls2_slot_va)
    )
    slots.append(place_fn(off, prefix + b"\xe8" + _rel32(fn_va + len(prefix), 5, atexit_va) + b"\x59\xc3"))

    # 9. cs_init_atexit (spin=0, simple_delete)
    off = 0x130
    fn_va = text_va + off
    p1 = b"\x6a\x00\x68" + struct.pack("<I", data_va + 0x0280) + b"\xb9" + struct.pack("<I", cs1_obj_va)
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_cs_va) + b"\x68" + struct.pack("<I", cleanup_cs1_va)
    slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

    # 10. cs_init_atexit (spin=0xfa0, delete_and_free_if_ne)
    off = 0x160
    fn_va = text_va + off
    p1 = (
        b"\x68" + struct.pack("<I", 0xFA0)
        + b"\x68" + struct.pack("<I", data_va + 0x0284)
        + b"\xb9" + struct.pack("<I", cs2_obj_va)
    )
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_cs_va) + b"\x68" + struct.pack("<I", cleanup_cs2_va)
    slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

    # 11. typeinfo_register (4arg_atexit, base ctor, self-parent)
    off = 0x480
    fn_va = text_va + off
    p1 = (
        b"\x6a\x00\x6a\x00"
        + b"\x68" + struct.pack("<I", ti4_node1_va)
        + b"\x68" + struct.pack("<I", 0x01BF0050)
        + b"\xb9" + struct.pack("<I", ti4_node1_va)
    )
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_ti4_base_va) + b"\x68" + struct.pack("<I", cleanup_ti4_1_va)
    slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

    # 12. typeinfo_register (4arg_atexit, subclass ctor, parent = ti4_node1_va)
    off = 0x4C0
    fn_va = text_va + off
    p1 = (
        b"\x68" + struct.pack("<I", 0x01C132A0)
        + b"\x68" + struct.pack("<I", 0x0042A8B0)
        + b"\x68" + struct.pack("<I", ti4_node1_va)
        + b"\x68" + struct.pack("<I", 0x01BF059C)
        + b"\xb9" + struct.pack("<I", ti4_node2_va)
    )
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_ti4_sub_va) + b"\x68" + struct.pack("<I", cleanup_ti4_2_va)
    slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

    # 13. typeinfo_register (12arg_static)
    ti12_obj_va = data_va + 0x03A0
    off = 0x510
    fn_va = text_va + off
    # push a11..a0 (right-to-left)
    ti12_args_a0_to_a11 = [
        0x11110001, 0x22220002, 0x33330003, 0xDEAD0004,
        0x55550005, 0x66660006, 0x77770007, 0x88880008,
        0x99990009, 0xAAAA000A, 0xBBBB000B, 0xCCCC000C,
    ]
    p1 = b"".join(b"\x68" + struct.pack("<I", v) for v in reversed(ti12_args_a0_to_a11))
    p1 += b"\xb9" + struct.pack("<I", ti12_obj_va)
    slots.append(place_fn(off, p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_ti12_va) + b"\xc3"))

    # 14. thiscall_ctor_atexit (1-arg + atexit, non-auto-emittable)
    off = 0x190
    fn_va = text_va + off
    p1 = b"\x6a\x00\xb9" + struct.pack("<I", data_va + 0x02B0)
    p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, ctor_gen_va) + b"\x68" + struct.pack("<I", cleanup_noop_va)
    slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

    # 15. other: nop ; ret
    slots.append(place_fn(0x1C0, b"\x90\xc3"))

    # Build .data section:
    #   0x000..0x027: IMAGE_IMPORT_DESCRIPTOR (1 entry + null terminator)
    #   0x060..0x06f: "KERNEL32.dll\0"
    #   0x080..0x097: OriginalFirstThunk -> 5 imports + null
    #   0x0a0..0x0b7: FirstThunk (IAT)   -> 5 imports + null
    #   0x0c0..0x17f: Hint/Name entries
    #   0x180..0x1ff: Initializer pointer table
    data = bytearray(0x500)
    struct.pack_into("<IIIII", data, 0x00, 0x2080, 0, 0, 0x2060, 0x20A0)
    data[0x60 : 0x6D] = b"KERNEL32.dll\0"
    imp_names = [
        (0x0C0, b"\x00\x00TlsAlloc\x00"),
        (0x0D0, b"\x00\x00TlsFree\x00"),
        (0x0E0, b"\x00\x00InitializeCriticalSection\x00"),
        (0x100, b"\x00\x00InitializeCriticalSectionAndSpinCount\x00"),
        (0x130, b"\x00\x00DeleteCriticalSection\x00"),
    ]
    for off_hn, blob in imp_names:
        data[off_hn : off_hn + len(blob)] = blob
    rvas = [0x2000 + off_hn for off_hn, _ in imp_names] + [0]
    for pos in (0x80, 0xA0):
        struct.pack_into("<6I", data, pos, *rvas)

    table_off = 0x180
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
        self.assertEqual(census["total_table_entries"], 16)
        self.assertEqual(census["non_null_slots"], 15)
        self.assertEqual(census["classified_slots"], 14)
        # 1 flag_zero + 2 dword_zero + 1 pod_copy_dword + 2 atexit_only + 2 tls_alloc_atexit
        # + 2 cs_init_atexit + 3 typeinfo_register = 13 auto-emittable
        self.assertEqual(census["auto_emittable_slots"], 13)

        expected_counts = {
            "flag_zero": 1,
            "dword_zero": 2,
            "pod_copy_dword": 1,
            "atexit_only": 2,
            "tls_alloc_atexit": 2,
            "cs_init_atexit": 2,
            "typeinfo_register": 3,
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

        # Verify CS cleanup details for both simple_delete and delete_and_free_if_ne.
        cs_slots = [s for s in census["slots"] if s["family"] == "cs_init_atexit"]
        self.assertEqual(len(cs_slots), 2)
        self.assertTrue(all(s["auto_emittable"] for s in cs_slots))
        self.assertEqual(cs_slots[0]["details"]["cleanup_kind"], "simple_delete")
        self.assertEqual(cs_slots[0]["details"]["spin_count"], 0)
        self.assertEqual(cs_slots[1]["details"]["cleanup_kind"], "delete_and_free_if_ne")
        self.assertEqual(cs_slots[1]["details"]["spin_count"], 0xFA0)

        # Verify TypeInfo details for both 4arg_atexit and 12arg_static.
        ti_slots = [s for s in census["slots"] if s["family"] == "typeinfo_register"]
        self.assertEqual(len(ti_slots), 3)
        self.assertTrue(all(s["auto_emittable"] for s in ti_slots))
        self.assertEqual([s["details"]["variant"] for s in ti_slots], ["4arg_atexit", "4arg_atexit", "12arg_static"])
        self.assertEqual(ti_slots[0]["details"]["ctor_kind"], "base")
        self.assertEqual(ti_slots[1]["details"]["ctor_kind"], "subclass")

    def test_emit_profile_and_emulate_classic_auto_families(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-emit-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            census_path = tmp_dir / "census.json"
            prof_dir = tmp_dir / "synth_bulk_auto"

            # Exercise CLI end-to-end for the original 5 families.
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
                    "flag_zero,dword_zero,pod_copy_dword,tls_alloc_atexit,atexit_only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            census_disk = json.loads(census_path.read_bytes())
            self.assertEqual(census_disk["schema"], CENSUS_SCHEMA)

            hpp = (prof_dir / "synth_bulk_auto.hpp").read_text(encoding="utf-8")
            cpp = (prof_dir / "synth_bulk_auto.cpp").read_text(encoding="utf-8")
            fix = (prof_dir / "fixture_entry.cpp").read_text(encoding="utf-8")
            profile = json.loads((prof_dir / "profile.json").read_bytes())

            self.assertEqual(profile["schema"], PROFILE_SCHEMA)
            self.assertEqual(profile["name"], "synth_bulk_auto")
            self.assertEqual(len(profile["ordered_slots"]), 7)
            self.assertIn("volatile std::uint8_t*", fix)
            self.assertIn("namespace win2win::recovered", hpp)
            self.assertIn("__declspec(noinline)", cpp)

            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                verify_pe_bindings(pe, profile, None)
                outputs = [emulate_scenario(pe, profile, sc) for sc in profile["scenarios"]]

            self.assertEqual(len(outputs), 3)
            sc0 = outputs[0]
            self.assertEqual(sc0[0], 0)
            self.assertEqual(sc0[1], 0)
            self.assertEqual(sc0[2], 0)
            expected_src = int(profile["scenarios"][0]["globals"]["g_u32_00402210"], 0)
            self.assertEqual(sc0[3], expected_src)
            self.assertEqual(sc0[4], 41)
            self.assertEqual(sc0[5], 0)
            self.assertEqual(sc0[6], 42)
            self.assertEqual(sc0[7], 2)  # tls_alloc_count
            self.assertEqual(sc0[8], 2)  # tls_free_count
            self.assertEqual(sc0[9], 3)  # cleanup_count
            self.assertEqual(outputs[2][8], 0)  # scenario 2 skips cleanups

    def test_emit_cs_init_atexit_profile_and_emulate(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-cs-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            prof_dir = tmp_dir / "synth_bulk_cs"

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
                    "--emit-profile",
                    str(prof_dir),
                    "--family",
                    "cs_init_atexit",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            profile = json.loads((prof_dir / "profile.json").read_bytes())
            self.assertEqual(len(profile["ordered_slots"]), 2)
            self.assertIn("init_cs", profile["imports"])
            self.assertIn("init_cs_spin", profile["imports"])
            self.assertIn("delete_cs", profile["imports"])
            self.assertIn("free_memory", profile["stubs"])

            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                verify_pe_bindings(pe, profile, None)
                outputs = [emulate_scenario(pe, profile, sc) for sc in profile["scenarios"]]

            # Extract order: init_cs_count, init_cs_spin_count, delete_cs_count, free_mem_count, cleanup_count, trace...
            self.assertEqual(outputs[0][:5], [1, 1, 2, 1, 2])  # scenario 0 frees (ptr != cmp)
            self.assertEqual(outputs[1][:5], [1, 1, 2, 0, 2])  # scenario 1 skips free (ptr == cmp)
            self.assertEqual(outputs[2][:5], [1, 1, 0, 0, 2])  # scenario 2 skips cleanups

    def test_emit_typeinfo_12arg_static_and_4arg_atexit_profiles(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-ti-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            census = scan_initializer_table(pe_path, table_start=table_start, table_end=table_end)

            # 1) 12arg_static sub-variant
            ti12_dir = tmp_dir / "synth_ti12"
            summary12 = emit_declarative_profile(
                census,
                out_dir=ti12_dir,
                profile_name="synth_ti12",
                families=["typeinfo_register"],
                typeinfo_variant="12arg_static",
            )
            self.assertEqual(summary12["slot_count"], 1)
            prof12 = json.loads((ti12_dir / "profile.json").read_bytes())
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                verify_pe_bindings(pe, prof12, None)
                out12 = [emulate_scenario(pe, prof12, sc) for sc in prof12["scenarios"]]

            expected_words = [
                0x11110001, 0x22220002, 0x33330003,
                0x55550005, 0x66660006, 0x77770007, 0x88880008,
                0x99990009, 0xAAAA000A, 0xBBBB000B, 0xCCCC000C,
                0,
            ]
            for sc_out in out12:
                self.assertEqual(sc_out, expected_words)

            # 2) 4arg_atexit sub-variant (base + subclass with parent link + LIFO unlink)
            ti4_dir = tmp_dir / "synth_ti4"
            summary4 = emit_declarative_profile(
                census,
                out_dir=ti4_dir,
                profile_name="synth_ti4",
                families=["typeinfo_register"],
                typeinfo_variant="4arg_atexit",
            )
            self.assertEqual(summary4["slot_count"], 2)
            prof4 = json.loads((ti4_dir / "profile.json").read_bytes())
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                verify_pe_bindings(pe, prof4, None)
                out4 = [emulate_scenario(pe, prof4, sc) for sc in prof4["scenarios"]]

            # Extract order: init_flag, list_head,
            #   node1(vtable, parent, first_child, next_sibling),
            #   node2(vtable, parent, first_child, next_sibling),
            #   base_ctor_count, cleanup_count, trace...
            # Scenario 0 & 1 run cleanups -> list_head == 0, both vtables == dtor_vtable (0x0140c5f4)
            self.assertEqual(out4[0][0], 1)  # init_flag set to 1
            self.assertEqual(out4[0][1], 0)  # list_head empty after LIFO unlink
            self.assertEqual(out4[0][2], 0x0140C5F4)  # node1 dtor vtable
            self.assertEqual(out4[0][6], 0x0140C5F4)  # node2 dtor vtable
            self.assertEqual(out4[0][10], 2)  # base_ctor_count
            self.assertEqual(out4[0][11], 2)  # cleanup_count

            # Scenario 2 skips cleanups -> list_head == node2_va (0x00402340),
            #   node1.vtable == 0x01411758, node1.first_child == node2_va,
            #   node2.vtable == 0x01411e08, node2.parent == node1_va (0x00402300)
            self.assertEqual(out4[2][1], 0x00402340)
            self.assertEqual(out4[2][2], 0x01411758)
            self.assertEqual(out4[2][4], 0x00402340)  # node1.first_child
            self.assertEqual(out4[2][6], 0x01411E08)
            self.assertEqual(out4[2][7], 0x00402300)  # node2.parent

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

    def test_emit_profile_offset_sharding_and_header_isolation(self) -> None:
        pe_bytes, table_start, table_end = _build_synthetic_init_pe()
        with TemporaryDirectory(prefix="w2w-bulk-offset-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic.exe"
            pe_path.write_bytes(pe_bytes)
            census = scan_initializer_table(pe_path, table_start=table_start, table_end=table_end)

            full_dir = tmp_dir / "synth_ti4_full"
            emit_declarative_profile(
                census,
                out_dir=full_dir,
                profile_name="synth_ti4_full",
                families=["typeinfo_register"],
                typeinfo_variant="4arg_atexit",
            )
            full_prof = json.loads((full_dir / "profile.json").read_bytes())
            self.assertEqual(len(full_prof["ordered_slots"]), 2)

            shard0_dir = tmp_dir / "synth_ti4_shard_0"
            shard1_dir = tmp_dir / "synth_ti4_shard_1"
            for idx, (sdir, off) in enumerate(((shard0_dir, 0), (shard1_dir, 1))):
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
                        "--emit-profile",
                        str(sdir),
                        "--family",
                        "typeinfo_register",
                        "--typeinfo-variant",
                        "4arg_atexit",
                        "--offset",
                        str(off),
                        "--limit",
                        "1",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )

            p0 = json.loads((shard0_dir / "profile.json").read_bytes())
            p1 = json.loads((shard1_dir / "profile.json").read_bytes())
            self.assertEqual(len(p0["ordered_slots"]), 1)
            self.assertEqual(len(p1["ordered_slots"]), 1)
            self.assertEqual(
                [s["target_va"] for s in p0["ordered_slots"]] + [s["target_va"] for s in p1["ordered_slots"]],
                [s["target_va"] for s in full_prof["ordered_slots"]],
            )

            # Verify unique struct and helper names across shard headers.
            hpp0 = (shard0_dir / "synth_ti4_shard_0.hpp").read_text(encoding="utf-8")
            hpp1 = (shard1_dir / "synth_ti4_shard_1.hpp").read_text(encoding="utf-8")
            self.assertIn("struct SynthTi4Shard0ClassInfoNode32", hpp0)
            self.assertIn("struct SynthTi4Shard0Ops", hpp0)
            self.assertIn("struct SynthTi4Shard1ClassInfoNode32", hpp1)
            self.assertIn("struct SynthTi4Shard1Ops", hpp1)
            self.assertNotIn("SynthTi4Shard1", hpp0)
            self.assertNotIn("SynthTi4Shard0", hpp1)

            # Both shards must pass PE binding and scenario emulation independently.
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                for prof in (p0, p1):
                    verify_pe_bindings(pe, prof, None)
                    outputs = [emulate_scenario(pe, prof, sc) for sc in prof["scenarios"]]
                    self.assertEqual(len(outputs), 3)

            # Negative or out-of-range offset must fail clearly.
            with self.assertRaises(ValueError):
                emit_declarative_profile(
                    census,
                    out_dir=tmp_dir / "bad_neg",
                    profile_name="bad_neg",
                    families=["typeinfo_register"],
                    typeinfo_variant="4arg_atexit",
                    offset=-1,
                )
            with self.assertRaises(ValueError):
                emit_declarative_profile(
                    census,
                    out_dir=tmp_dir / "bad_oob",
                    profile_name="bad_oob",
                    families=["typeinfo_register"],
                    typeinfo_variant="4arg_atexit",
                    offset=99,
                )

    def test_typeinfo_1arg_atexit_and_descriptor_quad_init(self) -> None:
        base = 0x00400000
        text_va = base + 0x1000
        data_va = base + 0x2000

        code = bytearray(0x600)

        def place_fn(offset: int, body: bytes) -> int:
            va = text_va + offset
            code[offset : offset + len(body)] = body
            return va

        atexit_va = place_fn(0x000, b"\xc3")
        ti_base_ctor_va = place_fn(0x008, b"\xc2\x04\x00")

        list_head_va = data_va + 0x0100
        node20_va = data_va + 0x0120
        node24_va = data_va + 0x0140
        quad_dst_va = data_va + 0x0180

        inline_vtable = 0x0140B700
        helper_vtable = 0x01411878
        dtor_vtable = 0x0140C5F4

        # Base dtor (0x004e5f70 shape): mov dword ptr [ecx], dtor_vtable ; ret
        base_dtor_va = place_fn(0x020, b"\xc7\x01" + struct.pack("<I", dtor_vtable) + b"\xc3")

        # Inline dtor (0x00429ba0 shape)
        idtor_off = 0x040
        idtor_va = text_va + idtor_off
        id_p1 = (
            b"\xc7\x01" + struct.pack("<I", inline_vtable)  # +00 (6)
            + b"\xa1" + struct.pack("<I", list_head_va)  # +06 (5)
            + b"\x33\xd2"  # +0b (2) xor edx, edx
            + b"\x85\xc0"  # +0d (2) test eax, eax
            + b"\x74\x26"  # +0f (2) je +0x26 -> +0x37 (55)
            + b"\x3b\xc1"  # +11 (2) cmp eax, ecx
            + b"\x74\x0e"  # +13 (2) je +0x0e -> +0x23 (35)
            + b"\x8b\xd0"  # +15 (2) mov edx, eax
            + b"\x8b\x40\x08"  # +17 (3) mov eax, [eax+8]
            + b"\x85\xc0"  # +1a (2) test eax, eax
            + b"\x75\xf3"  # +1c (2) jne -13 -> +0x11 (17)
        )
        id_p2 = (
            id_p1
            + b"\xe9" + _rel32(idtor_va + len(id_p1), 5, base_dtor_va)  # +1e (5)
            + b"\x85\xd2"  # +23 (2) test edx, edx
            + b"\x8b\x41\x08"  # +25 (3) mov eax, [ecx+8]
            + b"\x75\x0a"  # +28 (2) jne +0x0a -> +0x34 (52)
            + b"\xa3" + struct.pack("<I", list_head_va)  # +2a (5)
        )
        id_p3 = (
            id_p2
            + b"\xe9" + _rel32(idtor_va + len(id_p2), 5, base_dtor_va)  # +2f (5)
            + b"\x89\x42\x08"  # +34 (3) mov [edx+8], eax
        )
        inline_dtor_va = place_fn(
            idtor_off,
            id_p3 + b"\xe9" + _rel32(idtor_va + len(id_p3), 5, base_dtor_va),
        )

        # Inline ctor (0x0043c390 shape)
        ictor_off = 0x0A0
        ictor_va = text_va + ictor_off
        ic_p1 = b"\x8b\x44\x24\x04\x56\x50\x8b\xf1"
        inline_ctor_va = place_fn(
            ictor_off,
            ic_p1
            + b"\xe8" + _rel32(ictor_va + len(ic_p1), 5, ti_base_ctor_va)
            + b"\xc7\x06" + struct.pack("<I", inline_vtable)
            + b"\xc7\x46\x10\x00\x00\x00\x00"
            + b"\x8b\x0d" + struct.pack("<I", list_head_va)
            + b"\x89\x4e\x08"
            + b"\x89\x35" + struct.pack("<I", list_head_va)
            + b"\x8b\xc6\x5e\xc2\x04\x00",
        )

        # Helper prepend (0x004293f0 shape) & unlink (0x00429410 shape)
        prepend_va = place_fn(
            0x0F0,
            b"\x8b\x44\x24\x04"
            + b"\x8b\x0d" + struct.pack("<I", list_head_va)
            + b"\x89\x48\x08"
            + b"\xa3" + struct.pack("<I", list_head_va)
            + b"\xc3",
        )
        unlink_va = place_fn(
            0x110,
            b"\xa1" + struct.pack("<I", list_head_va)
            + b"\x33\xc9\x85\xc0\x74\x26\x8b\x54\x24\x04\x90"
            + b"\x3b\xc2\x74\x0a\x8b\xc8\x8b\x40\x08\x85\xc0\x75\xf3\xc3"
            + b"\x85\xc9\x75\x09\x8b\x42\x08"
            + b"\xa3" + struct.pack("<I", list_head_va)
            + b"\xc3\x8b\x52\x08\x89\x51\x08\xc3",
        )

        # Helper ctor (0x005008e0 shape)
        hctor_off = 0x160
        hctor_va = text_va + hctor_off
        hc_p1 = b"\x8b\x44\x24\x04\x56\x50\x8b\xf1"
        hc_p2 = (
            hc_p1
            + b"\xe8" + _rel32(hctor_va + len(hc_p1), 5, ti_base_ctor_va)
            + b"\x33\xc0\x56"
            + b"\xc7\x06" + struct.pack("<I", helper_vtable)
            + b"\x89\x46\x10\x89\x46\x14"
        )
        helper_ctor_va = place_fn(
            hctor_off,
            hc_p2
            + b"\xe8" + _rel32(hctor_va + len(hc_p2), 5, prepend_va)
            + b"\x83\xc4\x04\x8b\xc6\x5e\xc2\x04\x00",
        )

        # Helper dtor (0x004ebda0 shape)
        hdtor_off = 0x1B0
        hdtor_va = text_va + hdtor_off
        hd_p1 = b"\x56\x8b\xf1\x56\xc7\x06" + struct.pack("<I", helper_vtable)
        helper_dtor_va = place_fn(
            hdtor_off,
            hd_p1
            + b"\xe8" + _rel32(hdtor_va + len(hd_p1), 5, unlink_va)
            + b"\x83\xc4\x04\xc7\x06" + struct.pack("<I", dtor_vtable)
            + b"\x5e\xc3",
        )

        # Cleanups
        c1_off = 0x1E0
        cleanup1_va = place_fn(
            c1_off,
            b"\xb9" + struct.pack("<I", node20_va)
            + b"\xe9" + _rel32(text_va + c1_off + 5, 5, inline_dtor_va),
        )
        c2_off = 0x1F0
        cleanup2_va = place_fn(
            c2_off,
            b"\xb9" + struct.pack("<I", node24_va)
            + b"\xe9" + _rel32(text_va + c2_off + 5, 5, helper_dtor_va),
        )

        # Pure-leaf imm32 getter (0x00c5b790 shape)
        getter_va = place_fn(0x200, b"\xb8" + struct.pack("<I", 0x0148EBA4) + b"\xc3")

        slots: list[int] = []

        # Slot 1: typeinfo_1arg_atexit (1arg_inline)
        off = 0x220
        fn_va = text_va + off
        p1 = b"\x68" + struct.pack("<I", 0x01BF0638) + b"\xb9" + struct.pack("<I", node20_va)
        p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, inline_ctor_va) + b"\x68" + struct.pack("<I", cleanup1_va)
        slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

        # Slot 2: typeinfo_1arg_atexit (1arg_helper)
        off = 0x250
        fn_va = text_va + off
        p1 = b"\x68" + struct.pack("<I", 0x01BF05EC) + b"\xb9" + struct.pack("<I", node24_va)
        p2 = p1 + b"\xe8" + _rel32(fn_va + len(p1), 5, helper_ctor_va) + b"\x68" + struct.pack("<I", cleanup2_va)
        slots.append(place_fn(off, p2 + b"\xe8" + _rel32(fn_va + len(p2), 5, atexit_va) + b"\x59\xc3"))

        # Slot 3: descriptor_quad_init
        off = 0x280
        fn_va = text_va + off
        slots.append(
            place_fn(
                off,
                b"\xe8" + _rel32(fn_va, 5, getter_va)
                + b"\xc7\x05" + struct.pack("<II", quad_dst_va + 0, 0x01480FC0)
                + b"\xc7\x05" + struct.pack("<II", quad_dst_va + 4, 0x00C5B760)
                + b"\xc7\x05" + struct.pack("<II", quad_dst_va + 8, 0x00C5B780)
                + b"\xa3" + struct.pack("<I", quad_dst_va + 12)
                + b"\xc3",
            )
        )

        data = bytearray(0x300)
        table_off = 0x020
        for i, target in enumerate(slots):
            struct.pack_into("<I", data, table_off + i * 4, target)

        pe_bytes = bytes(make_pe(bytes(code), bytes(data), base=base))
        table_start = data_va + table_off
        table_end = table_start + len(slots) * 4

        with TemporaryDirectory(prefix="w2w-bulk-ctors-test-") as tmp:
            tmp_dir = Path(tmp)
            pe_path = tmp_dir / "synthetic_ctors.exe"
            pe_path.write_bytes(pe_bytes)
            census = scan_initializer_table(pe_path, table_start=table_start, table_end=table_end)

            self.assertEqual(census["non_null_slots"], 3)
            self.assertEqual(census["auto_emittable_slots"], 3)
            self.assertEqual(
                census["family_counts"],
                {"typeinfo_1arg_atexit": 2, "descriptor_quad_init": 1},
            )
            ti1_slots = [s for s in census["slots"] if s["family"] == "typeinfo_1arg_atexit"]
            self.assertEqual([s["details"]["variant"] for s in ti1_slots], ["1arg_inline", "1arg_helper"])

            prof_dir = tmp_dir / "synth_bulk_ctors"
            summary = emit_declarative_profile(
                census,
                out_dir=prof_dir,
                profile_name="synth_bulk_ctors",
                families=["typeinfo_1arg_atexit", "descriptor_quad_init"],
            )
            self.assertEqual(summary["slot_count"], 3)
            self.assertEqual(summary["region_count"], 13)

            hpp = (prof_dir / "synth_bulk_ctors.hpp").read_text(encoding="utf-8")
            self.assertIn("struct SynthBulkCtorsTypeInfo1ArgNode32", hpp)
            self.assertIn("struct SynthBulkCtorsTypeInfo1ArgNode24_32", hpp)
            self.assertIn("struct SynthBulkCtorsDescriptorQuad32", hpp)

            profile = json.loads((prof_dir / "profile.json").read_bytes())
            with pefile.PE(data=pe_bytes, fast_load=True) as pe:
                verify_pe_bindings(pe, profile, None)
                outputs = [emulate_scenario(pe, profile, sc) for sc in profile["scenarios"]]

            # Extract order:
            #   [0] list_head
            #   [1..3] node20 (vtable, next_registered, field_10)
            #   [4..7] node24 (vtable, next_registered, field_10, field_14)
            #   [8..11] quad (words[0..3])
            #   [12] base_ctor_count, [13] cleanup_count, ...
            # Scenario 0 & 1 run LIFO cleanups -> list_head == 0, both vtables == dtor_vtable
            self.assertEqual(outputs[0][0], 0)
            self.assertEqual(outputs[0][1], dtor_vtable)
            self.assertEqual(outputs[0][4], dtor_vtable)
            self.assertEqual(outputs[0][8:12], [0x01480FC0, 0x00C5B760, 0x00C5B780, 0x0148EBA4])
            self.assertEqual(outputs[0][12:14], [2, 2])

            # Scenario 2 skips cleanups -> list_head == node24_va, node24.next == node20_va, node20.next == 0
            self.assertEqual(outputs[2][0], node24_va)
            self.assertEqual(outputs[2][1:4], [inline_vtable, 0, 0])
            self.assertEqual(outputs[2][4:8], [helper_vtable, node20_va, 0, 0])
            self.assertEqual(outputs[2][8:12], [0x01480FC0, 0x00C5B760, 0x00C5B780, 0x0148EBA4])


if __name__ == "__main__":
    unittest.main()
