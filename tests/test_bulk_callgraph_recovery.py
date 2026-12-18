"""Portable CI unit tests for bottom-up call-graph & tail-call bulk recovery (`bulk_callgraph_recovery.py`)."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import bulk_callgraph_recovery  # noqa: E402
import classify_widths  # noqa: E402


def _rel32(from_va: int, to_va: int) -> bytes:
    return struct.pack("<i", to_va - (from_va + 5))


def build_synthetic_callgraph_pe32() -> tuple[bytes, dict[str, int]]:
    """Synthesize a minimal Win32 PE32/i386 image covering all call-graph families + `other`."""
    image_base = 0x00400000
    sec_align = 0x1000
    file_align = 0x200
    text_rva = 0x1000
    text_va = image_base + text_rva  # 0x00401000
    data_rva = 0x4000
    data_va = image_base + data_rva  # 0x00404000
    text_size = 0x3000

    text = bytearray(b"\x90" * text_size)

    # Place external callee targets at high offsets in .text (0x2800+) so they are
    # never called as candidates from the top-level dispatcher (only called/jumped
    # from the candidate wrapper functions — wait: our scanner scans all E8 in .text,
    # so external callees reached by E8 will also be discovered as leaf `other`!).
    # Each callee is `ret` (0xC3) or `ret 4` (0xC2 04 00) padded with 0xCC.
    callee0_va = text_va + 0x2800  # 0-arg cdecl/thiscall (ret)
    callee1_va = text_va + 0x2840  # 1-arg cdecl (ret)
    callee2_va = text_va + 0x2880  # 1-arg stdcall/thiscall (ret 4)
    callee3_va = text_va + 0x28C0  # second 0-arg callee (ret)
    callee4_va = text_va + 0x2900  # free(ptr) 1-arg cdecl (ret)
    callee5_va = text_va + 0x2940  # 6-arg cdecl allocator (ret)

    for cva, body in (
        (callee0_va, b"\xc3"),
        (callee1_va, b"\xc3"),
        (callee2_va, b"\xc2\x04\x00"),
        (callee3_va, b"\xc3"),
        (callee4_va, b"\xc3"),
        (callee5_va, b"\xc3"),
    ):
        off = cva - text_va
        text[off : off + len(body)] = body
        text[off + len(body)] = 0xCC

    g_ptr_va = data_va + 0x10
    g_guard_va = data_va + 0x20
    g_singleton_va = data_va + 0x40
    g_iat0_va = data_va + 0x60
    g_iat1_va = data_va + 0x64
    g_flt_src_va = data_va + 0x70
    g_flt_dst_va = data_va + 0x74

    # Helper to place a candidate function at slot `idx` (0x200 + idx * 0x80)
    def slot_va(idx: int) -> int:
        return text_va + 0x200 + idx * 0x80

    func_specs: list[tuple[str, bytes]] = []

    # 00: tail_jmp_direct: jmp callee0
    va = slot_va(0)
    func_specs.append(("tail_jmp_direct", b"\xe9" + _rel32(va, callee0_va)))

    # 01: tail_jmp_this_adjust (add ecx, 0x10 ; jmp callee0)
    va = slot_va(1)
    func_specs.append(("tail_jmp_this_adjust_add", b"\x83\xc1\x10\xe9" + _rel32(va + 3, callee0_va)))

    # 02: tail_jmp_this_adjust (mov ecx, [ecx+4] ; jmp callee0)
    va = slot_va(2)
    func_specs.append(("tail_jmp_this_adjust_deref", b"\x8b\x49\x04\xe9" + _rel32(va + 3, callee0_va)))

    # 03: tail_jmp_this_adjust (mov dword ptr [ecx], 0x1412564 ; jmp callee0)
    va = slot_va(3)
    code = b"\xc7\x01" + struct.pack("<I", 0x01412564)
    func_specs.append(("tail_jmp_this_adjust_vtable", code + b"\xe9" + _rel32(va + len(code), callee0_va)))

    # 04: tail_jmp_global_this (mov ecx, [g_ptr_va] ; jmp callee0)
    va = slot_va(4)
    code = b"\x8b\x0d" + struct.pack("<I", g_ptr_va)
    func_specs.append(("tail_jmp_global_this", code + b"\xe9" + _rel32(va + len(code), callee0_va)))

    # 05: tail_jmp_with_const_arg (mov ecx, [esp+4] ; jmp callee0)
    va = slot_va(5)
    code = b"\x8b\x4c\x24\x04"
    func_specs.append(("tail_jmp_with_const_arg", code + b"\xe9" + _rel32(va + len(code), callee0_va)))

    # 06: guarded_null_tail_jmp (mov ecx, [ecx+8] ; test ecx, ecx ; je +5 ; jmp callee0 ; ret)
    va = slot_va(6)
    code = b"\x8b\x49\x08\x85\xc9\x74\x05"
    code += b"\xe9" + _rel32(va + len(code), callee0_va)
    code += b"\xc3"
    func_specs.append(("guarded_null_tail_jmp", code))

    # 07: scalar_deleting_dtor:
    #   push esi ; mov esi, ecx ; call callee0 ; test byte ptr [esp+8], 1 ; je +9 ;
    #   push esi ; call callee4 ; add esp, 4 ; mov eax, esi ; pop esi ; ret 4
    va = slot_va(7)
    code = bytearray(b"\x56\x8b\xf1")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xf6\x44\x24\x08\x01\x74\x09"
    code += b"\x56"
    code += b"\xe8" + _rel32(va + len(code), callee4_va)
    code += b"\x83\xc4\x04"
    code += b"\x8b\xc6\x5e\xc2\x04\x00"
    func_specs.append(("scalar_deleting_dtor", bytes(code)))

    # 08: call_single_forward (mov eax, [esp+4] ; push eax ; call callee1 ; add esp, 4 ; ret 4)
    va = slot_va(8)
    code = bytearray(b"\x8b\x44\x24\x04\x50")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\xc2\x04\x00"
    func_specs.append(("call_single_forward", bytes(code)))

    # 09: call_with_const_arg (push 0x42 ; call callee1 ; add esp, 4 ; ret)
    va = slot_va(9)
    code = bytearray(b"\x6a\x42")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\xc3"
    func_specs.append(("call_with_const_arg", bytes(code)))

    # 10: call_global_this (mov ecx, [g_ptr_va] ; call callee0 ; ret)
    va = slot_va(10)
    code = bytearray(b"\x8b\x0d" + struct.pack("<I", g_ptr_va))
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xc3"
    func_specs.append(("call_global_this", bytes(code)))

    # 11: call_ctor_set_vtable (push esi ; mov esi, ecx ; call callee0 ; mov [esi], 0x140f1b8 ; mov eax, esi ; pop esi ; ret)
    va = slot_va(11)
    code = bytearray(b"\x56\x8b\xf1")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xc7\x06" + struct.pack("<I", 0x0140F1B8)
    code += b"\x8b\xc6\x5e\xc3"
    func_specs.append(("call_ctor_set_vtable", bytes(code)))

    # 12: call_and_return_const (call callee0 ; mov eax, 0x1234 ; ret)
    va = slot_va(12)
    code = bytearray()
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xb8" + struct.pack("<I", 0x1234) + b"\xc3"
    func_specs.append(("call_and_return_const", bytes(code)))

    # 13: guarded_null_call (test ecx, ecx ; je +5 ; call callee0 ; ret)
    va = slot_va(13)
    code = bytearray(b"\x85\xc9\x74\x05")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xc3"
    func_specs.append(("guarded_null_call", bytes(code)))

    # 14: call_pair_sequence (push esi ; mov esi, ecx ; call callee0 ; mov ecx, esi ; call callee3 ; pop esi ; ret)
    va = slot_va(14)
    code = bytearray(b"\x56\x8b\xf1")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x8b\xce"
    code += b"\xe8" + _rel32(va + len(code), callee3_va)
    code += b"\x5e\xc3"
    func_specs.append(("call_pair_sequence", bytes(code)))

    # 15: call_pair_sequence with WAR aliasing (reset smart ptr: mov edi, [esi]; test edi, edi; mov [esi], eax; je done; ...)
    va = slot_va(15)
    code = bytearray(b"\x8b\x44\x24\x04\x56\x8b\xf1\x57\x8b\x3e\x85\xff\x89\x06\x74\x10\x8b\xcf")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x57"
    code += b"\xe8" + _rel32(va + len(code), callee4_va)
    code += b"\x83\xc4\x04\x5f\x8b\xc6\x5e\xc2\x04\x00"
    func_specs.append(("call_pair_war_alias", bytes(code)))

    # 16: static_singleton_init (test byte [g_guard_va], al; jne done; or [g_guard_va], eax; mov ecx, g_singleton_va; call callee0; push 0x401234; call callee1; add esp, 4; done: mov eax, g_singleton_va; ret)
    va = slot_va(16)
    code = bytearray(b"\xb8\x01\x00\x00\x00")  # mov eax, 1
    code += b"\x84\x05" + struct.pack("<I", g_guard_va)  # test byte ptr [g_guard_va], al
    jne_pos = len(code)
    code += b"\x75\x00"  # jne done (patched below)
    code += b"\x09\x05" + struct.pack("<I", g_guard_va)  # or dword ptr [g_guard_va], eax
    code += b"\xb9" + struct.pack("<I", g_singleton_va)  # mov ecx, g_singleton_va
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x68" + struct.pack("<I", 0x00401234)  # push 0x401234
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04"  # add esp, 4
    done_pos = len(code)
    code[jne_pos + 1] = done_pos - (jne_pos + 2)
    code += b"\xb8" + struct.pack("<I", g_singleton_va) + b"\xc3"  # mov eax, g_singleton_va ; ret
    func_specs.append(("static_singleton_init", bytes(code)))

    # 17: guarded_array_dtor (mov eax, [ecx]; mov ecx, [ecx+8]; sub ecx, eax; cmp ecx, 1; jle done; test eax, eax; je done; push eax; call callee4; pop ecx; done: ret)
    va = slot_va(17)
    code = bytearray(b"\x8b\x01\x8b\x49\x08\x2b\xc8\x83\xf9\x01")
    jle_pos = len(code)
    code += b"\x7e\x00"  # jle done
    code += b"\x85\xc0"  # test eax, eax
    je_pos = len(code)
    code += b"\x74\x00"  # je done
    code += b"\x50"  # push eax
    code += b"\xe8" + _rel32(va + len(code), callee4_va)
    code += b"\x59"  # pop ecx
    done_pos = len(code)
    code[jle_pos + 1] = done_pos - (jle_pos + 2)
    code[je_pos + 1] = done_pos - (je_pos + 2)
    code += b"\xc3"
    func_specs.append(("guarded_array_dtor", bytes(code)))

    # 18: call_ctor_init_fields (push esi; mov esi, ecx; call callee0; mov [esi], 0x140f1b8; mov [esi+4], 0; mov byte [esi+8], 1; mov eax, esi; pop esi; ret)
    va = slot_va(18)
    code = bytearray(b"\x56\x8b\xf1")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xc7\x06" + struct.pack("<I", 0x0140F1B8)
    code += b"\xc7\x46\x04\x00\x00\x00\x00"
    code += b"\xc6\x46\x08\x01"
    code += b"\x8b\xc6\x5e\xc3"
    func_specs.append(("call_ctor_init_fields", bytes(code)))

    # 19: call_multi_sequence (3 calls with MSVC deferred `add esp, 8`: push esi; mov esi, ecx; push 1; call callee1; push eax; call callee4; add esp, 8; mov ecx, esi; call callee3; pop esi; ret)
    va = slot_va(19)
    code = bytearray(b"\x56\x8b\xf1\x6a\x01")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x50"
    code += b"\xe8" + _rel32(va + len(code), callee4_va)
    code += b"\x83\xc4\x08\x8b\xce"
    code += b"\xe8" + _rel32(va + len(code), callee3_va)
    code += b"\x5e\xc3"
    func_specs.append(("call_multi_sequence", bytes(code)))

    # 20: guarded_multi_call (EBP frame + nested branches + 6-arg call)
    va = slot_va(20)
    code = bytearray(b"\x55\x8b\xec\x56\x8b\x75\x08\x85\xf6")  # push ebp; mov ebp, esp; push esi; mov esi, [ebp+8]; test esi, esi
    je1_pos = len(code)
    code += b"\x74\x00"  # je done
    code += b"\x56"  # push esi
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x85\xc0"  # add esp, 4; test eax, eax
    jne_pos = len(code)
    code += b"\x75\x00"  # jne done
    code += b"\x6a\x06\x6a\x05\x6a\x04\x6a\x03\x6a\x02\x6a\x01"  # push 6..1
    code += b"\xe8" + _rel32(va + len(code), callee5_va)
    code += b"\x83\xc4\x18"  # add esp, 0x18
    code += b"\xe8" + _rel32(va + len(code), callee3_va)
    done_pos = len(code)
    code[je1_pos + 1] = done_pos - (je1_pos + 2)
    code[jne_pos + 1] = done_pos - (jne_pos + 2)
    code += b"\x5e\x8b\xe5\x5d\xc2\x04\x00"  # pop esi; mov esp, ebp; pop ebp; ret 4
    func_specs.append(("guarded_multi_call", bytes(code)))

    # 21: iat_tail_jmp (jmp dword ptr [g_iat0_va])
    func_specs.append(("iat_tail_jmp", b"\xff\x25" + struct.pack("<I", g_iat0_va)))

    # 22: iat_call_wrapper (push 0x10 ; call dword ptr [g_iat1_va] ; add esp, 4 ; ret)
    code = b"\x6a\x10\xff\x15" + struct.pack("<I", g_iat1_va) + b"\x83\xc4\x04\xc3"
    func_specs.append(("iat_call_wrapper", code))

    # 23: vcall_forward (mov eax, [ecx] ; mov edx, [eax+4] ; call edx ; ret)
    func_specs.append(("vcall_forward", b"\x8b\x01\x8b\x50\x04\xff\xd2\xc3"))

    # 24: vcall_member_forward (mov ecx, [ecx+8] ; mov eax, [ecx] ; mov edx, [eax+0x10] ; call edx ; ret)
    func_specs.append(("vcall_member_forward", b"\x8b\x49\x08\x8b\x01\x8b\x50\x10\xff\xd2\xc3"))

    # 25: call_vcall_sequence (push esi ; mov esi, ecx ; call callee0 ; mov eax, [esi] ; mov edx, [eax+4] ; mov ecx, esi ; call edx ; pop esi ; ret)
    va = slot_va(25)
    code = bytearray(b"\x56\x8b\xf1")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x8b\x06\x8b\x50\x04\x8b\xce\xff\xd2\x5e\xc3"
    func_specs.append(("call_vcall_sequence", bytes(code)))

    # 26: call_single_forward with SSE movss + xorps pass-through
    #   movss xmm0, dword ptr [g_flt_src_va] ; movss dword ptr [g_flt_dst_va], xmm0 ;
    #   xorps xmm1, xmm1 ; movss dword ptr [ecx+0x10], xmm1 ; call callee0 ; ret
    va = slot_va(26)
    code = bytearray()
    code += b"\xf3\x0f\x10\x05" + struct.pack("<I", g_flt_src_va)
    code += b"\xf3\x0f\x11\x05" + struct.pack("<I", g_flt_dst_va)
    code += b"\x0f\x57\xc9"
    code += b"\xf3\x0f\x11\x49\x10"
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xc3"
    func_specs.append(("call_ctor_sse_passthrough", bytes(code)))

    # 27: atomic_refcount_release (Frostbite smart-pointer Release: lock xadd [eax+0x20], -1)
    #   mov eax, [ecx] ; test eax, eax ; je done ; lea ecx, [eax+0x20] ; or edx, -1 ;
    #   lock xadd [ecx], edx ; jne done ; push eax ; call callee4 ; add esp, 4 ; done: ret
    va = slot_va(27)
    code = bytearray(b"\x8b\x01\x85\xc0")
    je_pos = len(code)
    code += b"\x74\x00"
    code += b"\x8d\x48\x20\x83\xca\xff\xf0\x0f\xc1\x11"
    jne_pos = len(code)
    code += b"\x75\x00"
    code += b"\x50"
    code += b"\xe8" + _rel32(va + len(code), callee4_va)
    code += b"\x83\xc4\x04"
    done_pos = len(code)
    code[je_pos + 1] = done_pos - (je_pos + 2)
    code[jne_pos + 1] = done_pos - (jne_pos + 2)
    code += b"\xc3"
    func_specs.append(("atomic_refcount_release", bytes(code)))

    # 28: ptr_deref_call (arg0 pointer read/write + neg dl; sbb edx, edx + fld1 + call)
    #   mov eax, [esp+4] ; mov dl, byte ptr [eax+4] ; neg dl ; sbb edx, edx ;
    #   mov dword ptr [eax+8], edx ; fld1 ; push ecx ; fstp dword ptr [esp] ;
    #   call callee1 ; add esp, 4 ; ret 4
    va = slot_va(28)
    code = bytearray(b"\x8b\x44\x24\x04\x8a\x50\x04\xf6\xda\x1b\xd2\x89\x50\x08\xd9\xe8\x51\xd9\x1c\x24")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\xc2\x04\x00"
    func_specs.append(("ptr_deref_call", bytes(code)))

    # 29: call_ctor_init_fields with rep stosd + movaps zero-init
    #   push edi ; mov edi, ecx ; xor eax, eax ; mov ecx, 4 ; rep stosd ;
    #   xorps xmm0, xmm0 ; movups [edi], xmm0 ; call callee0 ; pop edi ; ret
    va = slot_va(29)
    code = bytearray(b"\x57\x8b\xf9\x31\xc0\xb9\x04\x00\x00\x00\xf3\xab\x0f\x57\xc0\x0f\x11\x07")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x5f\xc3"
    func_specs.append(("call_ctor_rep_stosd_movups", bytes(code)))

    # 30: sp_ref via `lea eax, [esp + 4]` passed to callee1
    #   sub esp, 8 ; lea eax, [esp + 4] ; push eax ; call callee1 ; add esp, 4 ; add esp, 8 ; ret
    va = slot_va(30)
    code = bytearray(b"\x83\xec\x08\x8d\x44\x24\x04\x50")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x83\xc4\x08\xc3"
    func_specs.append(("call_sp_ref_lea", bytes(code)))

    # 31: aligned-stack prologue (`and esp, 0xfffffff0`) + dead-slot `fld [g_flt_src_va]` -> `fstp [esp+4]` + `lea eax, [esp+4]`
    #   push ebp ; mov ebp, esp ; and esp, 0xfffffff0 ; sub esp, 0x10 ;
    #   fld dword ptr [g_flt_src_va] ; fstp dword ptr [esp + 4] ; lea eax, [esp + 4] ;
    #   push eax ; call callee1 ; add esp, 4 ; mov esp, ebp ; pop ebp ; ret
    va = slot_va(31)
    code = bytearray(b"\x55\x8b\xec\x83\xe4\xf0\x83\xec\x10")
    code += b"\xd9\x05" + struct.pack("<I", g_flt_src_va)
    code += b"\xd9\x5c\x24\x04\x8d\x44\x24\x04\x50"
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x8b\xe5\x5d\xc3"
    func_specs.append(("call_aligned_stack_and_dead_global", bytes(code)))

    # 32: `mov eax, esp` + `add eax, 4` -> sp_ref passed to callee1
    #   mov eax, esp ; add eax, 4 ; push eax ; call callee1 ; add esp, 4 ; ret
    va = slot_va(32)
    code = bytearray(b"\x8b\xc4\x83\xc0\x04\x50")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\xc3"
    func_specs.append(("call_mov_esp_sp_ref", bytes(code)))

    # 33: ptr2_deref_call (2-level pointer read/write through arg0->field4->field8 + call)
    #   mov eax, [esp+4] ; mov edx, [eax+4] ; mov ecx, [edx+8] ; add ecx, 1 ;
    #   mov [edx+8], ecx ; push ecx ; call callee1 ; add esp, 4 ; ret 4
    va = slot_va(33)
    code = bytearray(b"\x8b\x44\x24\x04\x8b\x50\x04\x8b\x4a\x08\x83\xc1\x01\x89\x4a\x08\x51")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\xc2\x04\x00"
    func_specs.append(("ptr2_deref_call", bytes(code)))

    # 34: atomic_refcount_release through 2-level pointer (Frostbite RefPtr<T> pattern)
    #   push esi ; mov esi, [esp+8] ; mov eax, [esi] ; test eax, eax ; je done ;
    #   add eax, 4 ; mov ecx, 1 ; lock xadd [eax], ecx ; push eax ; call callee1 ; add esp, 4 ;
    # done: pop esi ; ret 4
    va = slot_va(34)
    code = bytearray(b"\x56\x8b\x74\x24\x08\x8b\x06\x85\xc0")
    je_pos = len(code)
    code += b"\x74\x00"  # patched below
    code += b"\x83\xc0\x04\xb9\x01\x00\x00\x00\xf0\x0f\xc1\x08\x50"
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04"
    code[je_pos + 1] = len(code) - (je_pos + 2)
    code += b"\x5e\xc2\x04\x00"
    func_specs.append(("atomic_refcount_ptr2", bytes(code)))

    # 35: loop_call_unrolled (constant-count 3x loop with indexed `[ebx+esi*4]` + `lea esp, [esp]` NOP)
    #   push ebx ; push esi ; mov ebx, [esp+0xc] ; xor esi, esi ; lea esp, [esp] ;
    # loop: mov eax, [ebx+esi*4] ; push eax ; call callee1 ; add esp, 4 ; add esi, 1 ; cmp esi, 3 ; jb loop ;
    #   pop esi ; pop ebx ; ret 4
    va = slot_va(35)
    code = bytearray(b"\x53\x56\x8b\x5c\x24\x0c\x31\xf6\x8d\x24\x24")
    loop_pos = len(code)
    code += b"\x8b\x04\xb3\x50"
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x83\xc6\x01\x83\xfe\x03"
    jb_rel = loop_pos - (len(code) + 2)
    code += bytes([0x72, jb_rel & 0xFF])
    code += b"\x5e\x5b\xc2\x04\x00"
    func_specs.append(("loop_call_unrolled", bytes(code)))

    # 36: vcall_member_forward through 2-level pointer (`mov eax, [esp+4]; mov ecx, [eax]; mov edx, [ecx]; mov eax, [edx+4]; call eax; ret 4`)
    va = slot_va(36)
    code = bytearray(b"\x8b\x44\x24\x04\x8b\x08\x8b\x11\x8b\x42\x04\xff\xd0\xc2\x04\x00")
    func_specs.append(("vcall_member_ptr2", bytes(code)))

    # 37: guarded_null_tail_jmp with cmovcc + bswap + sub-flags jbe + tail-jmp/ret4 reconciliation
    #   mov eax, [esp+4] ; bswap eax ; mov edx, [ecx] ; sub edx, 1 ; cmovne eax, edx ;
    #   jbe done ; jmp callee2 (ret 4) ; done: ret 4
    va = slot_va(37)
    code = bytearray(b"\x8b\x44\x24\x04\x0f\xc8\x8b\x11\x83\xea\x01\x0f\x45\xc2\x76\x05")
    code += b"\xe9" + _rel32(va + len(code), callee2_va)
    code += b"\xc2\x04\x00"
    func_specs.append(("tail_jmp_ret4_cmov_bswap", bytes(code)))

    # 38: sse_float_call (`movss` + `addss` + `comiss` + `cvttss2si` + `call callee1`)
    #   movss xmm0, [ecx] ; addss xmm0, [ecx+4] ; comiss xmm0, [ecx+8] ; jbe skip ;
    #   cvttss2si eax, xmm0 ; push eax ; call callee1 ; add esp, 4 ; skip: ret
    va = slot_va(38)
    code = bytearray(b"\xf3\x0f\x10\x01\xf3\x0f\x58\x41\x04\x0f\x2f\x41\x08")
    jbe_pos = len(code)
    code += b"\x76\x00"  # jbe skip
    code += b"\xf3\x0f\x2c\xc0\x50"  # cvttss2si eax, xmm0 ; push eax
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04"  # add esp, 4
    code[jbe_pos + 1] = len(code) - (jbe_pos + 2)
    code += b"\xc3"
    func_specs.append(("sse_float_call", bytes(code)))

    # 39: seh_wrapper_call (MSVC 8.0 SEH `fs:[0]` prologue & epilogue around `call callee0`)
    #   push ebp ; mov ebp, esp ; push -1 ; mov eax, fs:[0] ; push eax ; mov fs:[0], esp ;
    #   call callee0 ; mov ecx, [ebp-8] ; mov fs:[0], ecx ; mov esp, ebp ; pop ebp ; ret
    va = slot_va(39)
    code = bytearray(b"\x55\x8b\xec\x6a\xff\x64\xa1\x00\x00\x00\x00\x50\x64\x89\x25\x00\x00\x00\x00")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x8b\x4d\xf8\x64\x89\x0d\x00\x00\x00\x00\x8b\xe5\x5d\xc3"
    func_specs.append(("seh_wrapper_call", bytes(code)))

    # 40: fnptr_call (indirect function pointer loaded from `[ecx+0x14]`)
    #   mov eax, [ecx+0x14] ; test eax, eax ; je done ; push 7 ; call eax ; add esp, 4 ; done: ret
    va = slot_va(40)
    code = bytearray(b"\x8b\x41\x14\x85\xc0\x74\x07\x6a\x07\xff\xd0\x83\xc4\x04\xc3")
    func_specs.append(("fnptr_call", bytes(code)))

    # 41: imul_hi + mul + seto (EASTL vector division + operator new[] overflow check)
    #   mov eax, 0x2aaaaaab ; imul dword ptr [ecx] ; sar edx, 2 ; mov eax, edx ;
    #   mov edx, 4 ; mul edx ; seto cl ; movzx ecx, cl ; push ecx ; call callee1 ; add esp, 4 ; ret
    va = slot_va(41)
    code = bytearray(b"\xb8\xab\xaa\xaa\x2a\xf7\x29\xc1\xfa\x02\x8b\xc2\xba\x04\x00\x00\x00\xf7\xe2\x0f\x90\xc1\x0f\xb6\xc9\x51")
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\xc3"
    func_specs.append(("imul_hi_mul_seto", bytes(code)))

    # 42: bit ops (`bsr` + `rol` + `bt` + `jc`)
    #   mov eax, [esp+4] ; bsr edx, eax ; rol edx, 3 ; bt eax, 1 ; jc skip ;
    #   push edx ; call callee1 ; add esp, 4 ; skip: ret 4
    va = slot_va(42)
    code = bytearray(b"\x8b\x44\x24\x04\x0f\xbd\xd0\xc1\xc2\x03\x0f\xba\xe0\x01")
    jc_pos = len(code)
    code += b"\x72\x00"  # jc skip
    code += b"\x52"  # push edx
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04"  # add esp, 4
    code[jc_pos + 1] = len(code) - (jc_pos + 2)
    code += b"\xc2\x04\x00"
    func_specs.append(("bit_ops_bsr_rol_bt", bytes(code)))

    # 43: ptr3_deref_call (mov eax, [ecx+4]; mov eax, [eax+8]; mov eax, [eax+0xc]; mov ecx, [eax+4]; call callee0; ret)
    va = slot_va(43)
    code = bytearray(b"\x8b\x41\x04\x8b\x40\x08\x8b\x40\x0c\x8b\x48\x04")
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\xc3"
    func_specs.append(("ptr3_deref_call", bytes(code)))

    # 44: loop_call_structured (linked-list: while (p) { callee1(p); p = p->next; })
    va = slot_va(44)
    code = bytearray(b"\x56\x8b\x71\x0c\x85\xf6")  # push esi; mov esi, [ecx+0xc]; test esi, esi
    je_pos = len(code)
    code += b"\x74\x00"  # je done
    loop_pos = len(code)
    code += b"\x33\xc9\x56"  # xor ecx, ecx; push esi
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x8b\x36\x85\xf6"  # add esp, 4; mov esi, [esi]; test esi, esi
    jne_rel = loop_pos - (len(code) + 2)
    code += struct.pack("<Bb", 0x75, jne_rel)  # jne loop
    code[je_pos + 1] = len(code) - (je_pos + 2)
    code += b"\x5e\xc3"  # pop esi; ret
    func_specs.append(("loop_structured_linked_list", bytes(code)))

    # 45: loop_call_structured (ptr_range: for (p = this->begin; p != this->end; p += 4) callee0(p))
    va = slot_va(45)
    code = bytearray(b"\x56\x57\x8b\x71\x10\x8b\x79\x14\x3b\xf7")  # push esi; push edi; mov esi,[ecx+0x10]; mov edi,[ecx+0x14]; cmp esi,edi
    je_pos = len(code)
    code += b"\x74\x00"  # je done
    loop_pos = len(code)
    code += b"\x8b\xce"  # mov ecx, esi
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x83\xc6\x04\x3b\xf7"  # add esi, 4; cmp esi, edi
    jne_rel = loop_pos - (len(code) + 2)
    code += struct.pack("<Bb", 0x75, jne_rel)  # jne loop
    code[je_pos + 1] = len(code) - (je_pos + 2)
    code += b"\x5f\x5e\xc3"  # pop edi; pop esi; ret
    func_specs.append(("loop_structured_ptr_range", bytes(code)))

    # 46: loop_call_structured (counted + `test edi, edi; jbe done`)
    va = slot_va(46)
    code = bytearray(b"\x56\x57\x8b\x79\x18\x85\xff")  # push esi; push edi; mov edi,[ecx+0x18]; test edi, edi
    jbe_pos = len(code)
    code += b"\x76\x00"  # jbe done
    code += b"\x33\xf6"  # xor esi, esi
    loop_pos = len(code)
    code += b"\x33\xc9\x56"  # xor ecx, ecx; push esi
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x83\xc6\x01\x3b\xf7"  # add esp, 4; add esi, 1; cmp esi, edi
    jb_rel = loop_pos - (len(code) + 2)
    code += struct.pack("<Bb", 0x72, jb_rel)  # jb loop
    code[jbe_pos + 1] = len(code) - (jbe_pos + 2)
    code += b"\x5f\x5e\xc3"  # pop edi; pop esi; ret
    func_specs.append(("loop_structured_counted", bytes(code)))

    # 47: sse_float_call (x87 fld + fchs + fstp qword [esp] + call callee0 + add esp, 8 + ret)
    va = slot_va(47)
    code = bytearray(b"\x83\xec\x08\xd9\x41\x04\xd9\xe0\xdd\x1c\x24")  # sub esp, 8; fld dword [ecx+4]; fchs; fstp qword [esp]
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x83\xc4\x08\xc3"  # add esp, 8; ret
    func_specs.append(("x87_fchs_fstp_qword", bytes(code)))

    # 48: other (leaf function: xor eax, eax ; ret)
    func_specs.append(("other_leaf", b"\x31\xc0\xc3"))

    # 49: other (rdtsc ; ret)
    func_specs.append(("other_rdtsc", b"\x0f\x31\xc3"))

    # 50: loop_call_structured (early-break `if (arg0 == 1) break;` jumping to latch+1)
    va = slot_va(50)
    code = bytearray(b"\x56\x57\x8b\x79\x18\x85\xff")  # push esi; push edi; mov edi,[ecx+0x18]; test edi, edi
    jbe_pos = len(code)
    code += b"\x76\x00"  # jbe done
    code += b"\x33\xf6"  # xor esi, esi
    loop_pos = len(code)
    code += b"\x83\x7c\x24\x0c\x01"  # cmp dword ptr [esp+0xc], 1
    brk_pos = len(code)
    code += b"\x74\x00"  # je done (break!)
    code += b"\x33\xc9\x56"  # xor ecx, ecx; push esi
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x83\xc6\x01\x3b\xf7"  # add esp, 4; add esi, 1; cmp esi, edi
    jb_rel = loop_pos - (len(code) + 2)
    code += struct.pack("<Bb", 0x72, jb_rel)  # jb loop
    done_pos = len(code)
    code[jbe_pos + 1] = done_pos - (jbe_pos + 2)
    code[brk_pos + 1] = done_pos - (brk_pos + 2)
    code += b"\x5f\x5e\xc2\x04\x00"  # pop edi; pop esi; ret 4
    func_specs.append(("loop_structured_early_break", bytes(code)))

    # 51: loop_call_structured (top-tested `while` loop with unconditional `jmp` back-edge)
    va = slot_va(51)
    code = bytearray(b"\x56\x57\x8b\x79\x18\x33\xf6")  # push esi; push edi; mov edi,[ecx+0x18]; xor esi, esi
    loop_pos = len(code)
    code += b"\x3b\xf7"  # cmp esi, edi
    jae_pos = len(code)
    code += b"\x73\x00"  # jae done (break!)
    code += b"\x33\xc9\x56"  # xor ecx, ecx; push esi
    code += b"\xe8" + _rel32(va + len(code), callee1_va)
    code += b"\x83\xc4\x04\x83\xc6\x01"  # add esp, 4; add esi, 1
    jmp_rel = loop_pos - (len(code) + 2)
    code += struct.pack("<Bb", 0xEB, jmp_rel)  # jmp loop_pos
    code[jae_pos + 1] = len(code) - (jae_pos + 2)
    code += b"\x5f\x5e\xc3"  # pop edi; pop esi; ret
    func_specs.append(("loop_structured_while_jmp", bytes(code)))

    # 52: switch_call_dispatch (3-case inline jump table right after ret)
    va = slot_va(52)
    code = bytearray(b"\x8b\x44\x24\x04\x83\xf8\x02")  # mov eax, [esp+4]; cmp eax, 2
    ja_pos = len(code)
    code += b"\x77\x00"  # ja def
    jmp_tbl_ins_pos = len(code)
    code += b"\xff\x24\x85" + b"\x00\x00\x00\x00"  # jmp dword ptr [eax*4 + tbl_va]
    c0_va = va + len(code)
    code += b"\xe8" + _rel32(va + len(code), callee0_va) + b"\xc2\x04\x00"
    c1_va = va + len(code)
    code += b"\xe8" + _rel32(va + len(code), callee3_va) + b"\xc2\x04\x00"
    c2_va = va + len(code)
    code += b"\xe8" + _rel32(va + len(code), callee0_va) + b"\xc2\x04\x00"
    def_pos = len(code)
    code[ja_pos + 1] = def_pos - (ja_pos + 2)
    code += b"\x33\xc0\xc2\x04\x00"  # xor eax, eax; ret 4
    tbl_va = va + len(code)
    struct.pack_into("<I", code, jmp_tbl_ins_pos + 3, tbl_va)
    code += struct.pack("<III", c0_va, c1_va, c2_va)
    func_specs.append(("switch_call_dispatch", bytes(code)))

    # 53: call_ctor_init_fields via `rep stosd` + call
    va = slot_va(53)
    code = bytearray(b"\x57\x56\x8b\xf1\x8d\x7e\x10\x33\xc0\xb9\x02\x00\x00\x00\xf3\xab\x8b\xce")
    # push edi; push esi; mov esi, ecx; lea edi, [esi+0x10]; xor eax, eax; mov ecx, 2; rep stosd; mov ecx, esi
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x5e\x5f\xc3"  # pop esi; pop edi; ret
    func_specs.append(("rep_stosd_ctor_call", bytes(code)))

    # 54: sse_float_call with 2-operand `fxch st(1)` + `fstp`
    va = slot_va(54)
    code = bytearray(b"\x83\xec\x08\xd9\x41\x04\xd9\x41\x08\xd9\xc9\xd9\x1c\x24\xd9\x5c\x24\x04")
    # sub esp, 8; fld [ecx+4]; fld [ecx+8]; fxch st(1); fstp [esp]; fstp [esp+4]
    code += b"\xe8" + _rel32(va + len(code), callee0_va)
    code += b"\x83\xc4\x08\xc3"
    func_specs.append(("x87_fxch_2op_call", bytes(code)))

    func_vas: dict[str, int] = {}
    for idx, (label, fbytes) in enumerate(func_specs):
        fva = slot_va(idx)
        off = fva - text_va
        text[off : off + len(fbytes)] = fbytes
        text[off + len(fbytes)] = 0xCC
        func_vas[label] = fva

    # Emit direct `call rel32` dispatcher at offset 0x000 in .text targeting every candidate
    cursor = 0
    for _label, fva in func_vas.items():
        text[cursor] = 0xE8
        struct.pack_into("<i", text, cursor + 1, fva - (text_va + cursor + 5))
        cursor += 5
    text[cursor] = 0xC3

    data = bytearray(file_align)
    struct.pack_into("<I", data, 0x10, 0x30020000)

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x010B,
        14, 0,
        text_size,
        file_align,
        0,
        text_rva,
        text_rva,
        data_rva,
        image_base,
        sec_align,
        file_align,
        6, 0,
        0, 0,
        6, 0,
        0,
        0x5000,
        file_align,
        0,
        3,
        0,
        0x100000, 0x1000,
        0x100000, 0x1000,
        0,
        16,
    ) + (b"\x00" * (16 * 8))

    def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
        return struct.pack(
            "<8sIIIIIIHHI",
            name.ljust(8, b"\x00")[:8],
            vsize,
            rva,
            raw_size,
            raw_ptr,
            0, 0, 0, 0,
            chars,
        )

    sec_headers = (
        section_hdr(b".text", text_size, text_rva, text_size, 0x200, 0x60000020)
        + section_hdr(b".data", file_align, data_rva, file_align, 0x200 + text_size, 0xC0000040)
    )

    headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
    headers.extend(b"\x00" * (file_align - len(headers)))
    return bytes(headers + text + data), func_vas


class TestBulkCallgraphRecovery(unittest.TestCase):
    def test_scan_classifies_all_callgraph_families_and_exclusions(self) -> None:
        pe_bytes, func_vas = build_synthetic_callgraph_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            pe_path = Path(tmp) / "synthetic_cg.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_callgraph_recovery.scan_callgraph_functions(pe_path)
            self.assertEqual(census["schema"], "win2win.callgraph-census.v1")
            self.assertEqual(census["image_sha256"], sha256(pe_bytes).hexdigest())
            self.assertEqual(census["already_recovered"], 0)
            self.assertEqual(census["auto_emittable_functions"], 53)

            fc = census["family_counts"]
            self.assertEqual(fc["tail_jmp_direct"], 1)
            self.assertEqual(fc["tail_jmp_this_adjust"], 3)
            self.assertEqual(fc["tail_jmp_global_this"], 1)
            self.assertEqual(fc["tail_jmp_with_const_arg"], 1)
            self.assertEqual(fc["guarded_null_tail_jmp"], 1)
            self.assertEqual(fc["iat_tail_jmp"], 1)
            self.assertEqual(fc["iat_call_wrapper"], 1)
            self.assertEqual(fc["vcall_forward"], 1)
            self.assertEqual(fc["vcall_member_forward"], 2)
            self.assertEqual(fc["call_vcall_sequence"], 1)
            self.assertEqual(fc["atomic_refcount_release"], 2)
            self.assertEqual(fc["ptr_deref_call"], 1)
            self.assertEqual(fc["ptr2_deref_call"], 1)
            self.assertEqual(fc["ptr3_deref_call"], 1)
            self.assertEqual(fc["loop_call_unrolled"], 1)
            self.assertEqual(fc["loop_call_structured"], 5)
            self.assertEqual(fc["switch_call_dispatch"], 1)
            self.assertEqual(fc["sse_float_call"], 2)
            self.assertEqual(fc["seh_wrapper_call"], 1)
            self.assertEqual(fc["fnptr_call"], 1)
            self.assertEqual(fc["scalar_deleting_dtor"], 1)
            self.assertEqual(fc["static_singleton_init"], 1)
            self.assertEqual(fc["guarded_array_dtor"], 2)
            self.assertEqual(fc["call_single_forward"], 6)
            self.assertEqual(fc["call_with_const_arg"], 1)
            self.assertEqual(fc["call_global_this"], 1)
            self.assertEqual(fc["call_ctor_set_vtable"], 2)
            self.assertEqual(fc["call_ctor_init_fields"], 3)
            self.assertEqual(fc["call_and_return_const"], 1)
            self.assertEqual(fc["guarded_null_call"], 2)
            self.assertEqual(fc["call_pair_sequence"], 2)
            self.assertEqual(fc["call_multi_sequence"], 1)
            self.assertEqual(fc["guarded_multi_call"], 1)

            # Verify --exclude-profiles-dir & --exclude-range exclude already recovered VAs
            profiles_dir = Path(tmp) / "profiles"
            existing_dir = profiles_dir / "existing_prof"
            existing_dir.mkdir(parents=True)
            (existing_dir / "profile.json").write_text(
                json.dumps(
                    {
                        "regions": {
                            "r0": {"start": f"0x{func_vas['tail_jmp_direct']:08x}", "end": f"0x{func_vas['tail_jmp_direct'] + 5:08x}"}
                        }
                    }
                ),
                encoding="utf-8",
            )
            ex_vas = bulk_callgraph_recovery.load_profiles_dir_vas(profiles_dir)
            census_ex = bulk_callgraph_recovery.scan_callgraph_functions(
                pe_path,
                exclude_vas=ex_vas,
                exclude_ranges=[(func_vas["call_single_forward"], func_vas["call_single_forward"] + 1)],
            )
            self.assertEqual(census_ex["already_recovered"], 2)
            self.assertEqual(census_ex["auto_emittable_functions"], 51)

    def test_sharding_emit_emulate_and_classify_widths(self) -> None:
        pe_bytes, _func_vas = build_synthetic_callgraph_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_cg.exe"
            pe_path.write_bytes(pe_bytes)
            census_path = tmp_path / "census.json"
            prof_full = tmp_path / "synth_cg_full"
            prof_shard = tmp_path / "synth_cg_shard"

            # Run CLI end-to-end for full profile
            rc = bulk_callgraph_recovery.main(
                [
                    "--pe", str(pe_path),
                    "--census", str(census_path),
                    "--emit-profile", str(prof_full),
                    "--name", "synth_cg_full",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(census_path.exists())
            for fname in ("synth_cg_full.hpp", "synth_cg_full.cpp", "fixture_entry.cpp", "profile.json"):
                self.assertTrue((prof_full / fname).exists(), f"missing {fname}")

            # Verify sharding with --offset and --limit
            rc_shard = bulk_callgraph_recovery.main(
                [
                    "--pe", str(pe_path),
                    "--emit-profile", str(prof_shard),
                    "--offset", "4",
                    "--limit", "5",
                ]
            )
            self.assertEqual(rc_shard, 0)
            shard_json = json.loads((prof_shard / "profile.json").read_bytes())
            self.assertEqual(len(shard_json["regions"]), 5)

            # Verify Unicorn emulation via run_profile.py --emulate-only
            emu_out = tmp_path / "emu_out"
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_full / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(emu_out),
                    "--emulate-only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            emu_report = json.loads((emu_out / "emulation.json").read_bytes())
            self.assertEqual(len(emu_report["scenarios"]), 3)
            # Scenario 0 & 2 should record more call_log words than Scenario 1 (which skips guarded null & free)
            self.assertGreater(emu_report["scenarios"][0][0], emu_report["scenarios"][1][0])

            # Verify classify_widths.py reports 0 unknown fields and params/returns
            width_report = classify_widths.classify_files([prof_full / "synth_cg_full.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["function_count"], 53)

    def test_wave14_indexed_ptr_fnptr_ptr3_cached_iat_and_ptr2_range(self) -> None:
        """Verify Wave 14 capabilities: arg-indexed ptr read/write, fnptr:ptr3, cached IAT, ptr2_range, ignore_ecx."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_rva = 0x1000
        text_va = image_base + text_rva
        data_rva = 0x4000
        data_va = image_base + data_rva
        text_size = 0x3000
        text = bytearray(b"\x90" * text_size)

        callee0_va = text_va + 0x2800  # 0-arg cdecl/thiscall (ret)
        callee1_va = text_va + 0x2840  # 1-arg cdecl (ret)
        for cva, body in ((callee0_va, b"\xc3"), (callee1_va, b"\xc3")):
            off = cva - text_va
            text[off : off + len(body)] = body
            text[off + len(body)] = 0xCC

        g_iat0_va = data_va + 0x60

        def slot_va(idx: int) -> int:
            return text_va + 0x200 + idx * 0x80

        func_specs: list[tuple[str, bytes]] = []

        # 0: arg-indexed ptr_read + ptr_write (`mov edx, [ecx+4]; mov eax, [esp+4]; mov eax, [edx+eax*4]; mov [edx+4], 0x55; push eax; call callee1; add esp, 4; ret 4`)
        va = slot_va(0)
        code = bytearray(b"\x8b\x51\x04\x8b\x44\x24\x04\x8b\x04\x82\xc7\x42\x04\x55\x00\x00\x00\x50")
        code += b"\xe8" + _rel32(va + len(code), callee1_va)
        code += b"\x83\xc4\x04\xc2\x04\x00"
        func_specs.append(("arg_indexed_ptr", bytes(code)))

        # 1: fnptr:ptr3 (`mov eax, [ecx+4]; mov eax, [eax+8]; call dword ptr [eax+0x10]; ret`)
        va = slot_va(1)
        code = bytearray(b"\x8b\x41\x04\x8b\x40\x08\xff\x50\x10\xc3")
        func_specs.append(("fnptr_ptr3", bytes(code)))

        # 2: cached IAT load (`push esi; mov esi, [g_iat0_va]; call esi; call esi; pop esi; ret`)
        va = slot_va(2)
        code = bytearray(b"\x56\x8b\x35" + struct.pack("<I", g_iat0_va) + b"\xff\xd6\xff\xd6\x5e\xc3")
        func_specs.append(("cached_iat", bytes(code)))

        # 3: ptr2_range loop (`push esi; push edi; mov eax, [esp+12]; mov esi, [eax+4]; mov edi, [eax+8]; cmp esi, edi; je done; lp: mov ecx, [esi]; call callee0; add esi, 4; cmp esi, edi; jne lp; done: pop edi; pop esi; ret 4`)
        va = slot_va(3)
        code = bytearray(b"\x56\x57\x8b\x44\x24\x0c\x8b\x70\x04\x8b\x78\x08\x3b\xf7")
        je_pos = len(code)
        code += b"\x74\x00"
        lp_pos = len(code)
        code += b"\x8b\x0e"
        code += b"\xe8" + _rel32(va + len(code), callee0_va)
        code += b"\x83\xc6\x04\x3b\xf7"
        jne_rel = lp_pos - (len(code) + 2)
        code += struct.pack("<Bb", 0x75, jne_rel)
        done_pos = len(code)
        code[je_pos + 1] = done_pos - (je_pos + 2)
        code += b"\x5f\x5e\xc2\x04\x00"
        func_specs.append(("ptr2_range_loop", bytes(code)))

        # 4: post-loop clobbered-ECX direct call (`push esi; xor esi, esi; lp: mov ecx, esi; call callee0; add esi, 1; cmp esi, [esp+8]; jb lp; call callee0; pop esi; ret 4`)
        va = slot_va(4)
        code = bytearray(b"\x56\x33\xf6")
        lp_pos = len(code)
        code += b"\x8b\xce"
        code += b"\xe8" + _rel32(va + len(code), callee0_va)
        code += b"\x83\xc6\x01\x3b\x74\x24\x08"
        jb_rel = lp_pos - (len(code) + 2)
        code += struct.pack("<Bb", 0x72, jb_rel)
        code += b"\xe8" + _rel32(va + len(code), callee0_va)
        code += b"\x5e\xc2\x04\x00"
        func_specs.append(("post_loop_ignore_ecx", bytes(code)))

        # Top-level dispatcher calling all 5 functions so scanner discovers them via E8
        disp = bytearray()
        for idx, (_name, body) in enumerate(func_specs):
            fva = slot_va(idx)
            off = fva - text_va
            text[off : off + len(body)] = body
            text[off + len(body)] = 0xCC
            disp += b"\xe8" + _rel32(text_va + len(disp), fva)
        disp += b"\xc3\xcc"
        text[0 : len(disp)] = disp

        data = bytearray(file_align)
        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, file_align, 0, text_rva, text_rva, data_rva,
            image_base, sec_align, file_align, 6, 0, 0, 0, 6, 0, 0, 0x5000, file_align,
            0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

        sec_headers = (
            section_hdr(b".text", text_size, text_rva, text_size, 0x200, 0x60000020)
            + section_hdr(b".data", file_align, data_rva, file_align, 0x200 + text_size, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + data)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w14.exe"
            pe_path.write_bytes(pe_bytes)
            prof_dir = tmp_path / "synth_w14_prof"
            census = bulk_callgraph_recovery.scan_callgraph_functions(pe_path)
            self.assertEqual(census["auto_emittable_functions"], 5)
            res = bulk_callgraph_recovery.emit_declarative_profile(
                census, out_dir=prof_dir, profile_name="synth_w14_prof"
            )
            self.assertEqual(res["function_count"], 5)

            emu_out = tmp_path / "emu_out"
            subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(emu_out),
                    "--emulate-only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            width_report = classify_widths.classify_files([prof_dir / "synth_w14_prof.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["function_count"], 5)

    def test_wave15_full_index_vtable_rdata_and_aligned_prologues(self) -> None:
        """Verify Wave 15A full-index discovery: RTTI vtables, .rdata/.data ptrs, aligned prologues, and strict filtering."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_rva = 0x1000
        text_va = image_base + text_rva
        text_size = 0x3000
        rdata_rva = 0x4000
        rdata_va = image_base + rdata_rva
        data_rva = 0x5000
        data_va = image_base + data_rva

        text = bytearray(b"\xcc" * text_size)
        callee0_va = text_va + 0x2800
        callee1_va = text_va + 0x2840
        text[0x2800 : 0x2802] = b"\xc3\xcc"
        text[0x2840 : 0x2842] = b"\xc3\xcc"

        # 1. Direct call-reachable non-leaf at +0x100
        fn_call_va = text_va + 0x100
        fn_call_code = b"\xe9" + _rel32(fn_call_va, callee0_va)
        text[0x100 : 0x100 + len(fn_call_code)] = fn_call_code

        # Top-level dispatcher at +0x000 calls ONLY fn_call_va (0xE8)
        disp = b"\xe8" + _rel32(text_va, fn_call_va) + b"\xc3\xcc"
        text[0 : len(disp)] = disp

        # 2. Vtable-only RTTI virtual method at +0x205 (unaligned, inside RTTI vtable, never called via E8)
        #    Preceded by a 3-byte leaf function (`xor eax, eax; ret`) + 2x `nop`
        fn_rtti_va = text_va + 0x205
        text[0x200:0x205] = b"\x31\xc0\xc3\x90\x90"
        fn_rtti_code = b"\x83\xc1\x04\xe9" + _rel32(fn_rtti_va + 3, callee0_va)
        text[0x205 : 0x205 + len(fn_rtti_code)] = fn_rtti_code

        # 3. .rdata callback-only non-leaf at +0x300 (preceded by 0xCC, never called via E8)
        fn_rdata_va = text_va + 0x300
        fn_rdata_code = b"\x85\xc9\x74\x05\xe8" + _rel32(fn_rdata_va + 4, callee0_va) + b"\xc3"
        text[0x300 : 0x300 + len(fn_rdata_code)] = fn_rdata_code

        # 4. .data callback-only non-leaf at +0x400 (16-byte aligned, never called via E8)
        fn_data_va = text_va + 0x400
        fn_data_code = b"\x6a\x07\xe8" + _rel32(fn_data_va + 2, callee1_va) + b"\x83\xc4\x04\xc3"
        text[0x400 : 0x400 + len(fn_data_code)] = fn_data_code

        # 5. Unreferenced 16-byte aligned non-leaf after 0xCC 0xCC at +0x500 (only found in 'full' mode)
        fn_aligned_va = text_va + 0x500
        fn_aligned_code = b"\xe8" + _rel32(fn_aligned_va, callee0_va) + b"\xb8\x2a\x00\x00\x00\xc3"
        text[0x500 : 0x500 + len(fn_aligned_code)] = fn_aligned_code

        # 6. Pure leaf function in .rdata at +0x600 (must NOT be emitted — belongs to bulk_leaf_recovery)
        fn_leaf_va = text_va + 0x600
        text[0x600 : 0x603] = b"\x31\xc0\xc3"

        # 7. Mid-function target inside fn_rdata_va (+0x304) — NOT preceded by CC/90/C3/C2 and NOT 16-byte aligned
        mid_func_va = fn_rdata_va + 4

        # Build .rdata:
        #   +0x00: CompleteObjectLocator (sig=0, offset=0, cdOffset=0, pTypeDesc=data_va+0x10, pClassHierarchy=rdata_va+0x40)
        #   +0x40: ClassHierarchyDescriptor placeholder
        #   +0x80: pointer to CompleteObjectLocator (rdata_va + 0x00)
        #   +0x84: RTTI vtable slot 0 -> fn_rtti_va
        #   +0x88: RTTI vtable slot 1 -> fn_leaf_va
        #   +0xC0: standalone .rdata function pointer -> fn_rdata_va
        #   +0xC4: bogus mid-function pointer -> mid_func_va (must be rejected!)
        rdata = bytearray(file_align)
        struct.pack_into("<IIIII", rdata, 0x00, 0, 0, 0, data_va + 0x10, rdata_va + 0x40)
        struct.pack_into("<III", rdata, 0x80, rdata_va + 0x00, fn_rtti_va, fn_leaf_va)
        struct.pack_into("<II", rdata, 0xC0, fn_rdata_va, mid_func_va)

        # Build .data:
        #   +0x20: callback pointer -> fn_data_va
        data = bytearray(file_align)
        struct.pack_into("<I", data, 0x20, fn_data_va)

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, file_align * 2, 0, text_rva, text_rva, rdata_rva,
            image_base, sec_align, file_align, 6, 0, 0, 0, 6, 0, 0, 0x6000, file_align,
            0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

        sec_headers = (
            section_hdr(b".text", text_size, text_rva, text_size, 0x200, 0x60000020)
            + section_hdr(b".rdata", file_align, rdata_rva, file_align, 0x200 + text_size, 0x40000040)
            + section_hdr(b".data", file_align, data_rva, file_align, 0x200 + text_size + file_align, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + rdata + data)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w15_vtable.exe"
            pe_path.write_bytes(pe_bytes)

            # Default 'calls' mode: only direct E8 target fn_call_va
            c_calls = bulk_callgraph_recovery.scan_callgraph_functions(pe_path)
            self.assertEqual(c_calls["scan_mode"], "calls")
            self.assertEqual({f["va"] for f in c_calls["functions"]}, {f"0x{fn_call_va:08x}"})

            # 'vtables' mode: adds RTTI vtable + .rdata/.data callbacks, skips aligned-only, mid-func, and pure leaf
            c_vt = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, scan_mode="vtables")
            self.assertEqual(c_vt["scan_mode"], "vtables")
            self.assertEqual(
                {f["va"] for f in c_vt["functions"]},
                {
                    f"0x{fn_call_va:08x}",
                    f"0x{fn_rtti_va:08x}",
                    f"0x{fn_rdata_va:08x}",
                    f"0x{fn_data_va:08x}",
                },
            )
            self.assertNotIn(f"0x{mid_func_va:08x}", {f["va"] for f in c_vt["functions"]})
            self.assertNotIn(f"0x{fn_leaf_va:08x}", {f["va"] for f in c_vt["functions"]})

            # 'full' mode (via include_vtables=True): also discovers unreferenced 16-byte aligned prologue
            c_full = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, include_vtables=True)
            self.assertEqual(c_full["scan_mode"], "full")
            self.assertEqual(
                {f["va"] for f in c_full["functions"]},
                {
                    f"0x{fn_call_va:08x}",
                    f"0x{fn_rtti_va:08x}",
                    f"0x{fn_rdata_va:08x}",
                    f"0x{fn_data_va:08x}",
                    f"0x{fn_aligned_va:08x}",
                },
            )

            # Emit & emulate via CLI with --include-vtables
            prof_dir = tmp_path / "synth_w15_prof"
            rc = bulk_callgraph_recovery.main(
                [
                    "--pe", str(pe_path),
                    "--include-vtables",
                    "--emit-profile", str(prof_dir),
                    "--name", "synth_w15_prof",
                ]
            )
            self.assertEqual(rc, 0)
            emu_out = tmp_path / "emu_out"
            subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(emu_out),
                    "--emulate-only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            width_report = classify_widths.classify_files([prof_dir / "synth_w15_prof.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["function_count"], 5)

    def test_priority_vas_json_and_txt_ordering(self) -> None:
        """Verify --priority-vas (.json and .txt) sorts priority VAs first before --offset/--limit."""
        pe_bytes, _locs = build_synthetic_callgraph_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_prio.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_callgraph_recovery.scan_callgraph_functions(pe_path)
            all_vas = [bulk_callgraph_recovery.parse_int(f["va"]) for f in census["functions"]]
            self.assertGreaterEqual(len(all_vas), 10)
            # Pick 3 VAs from the back of the list so they would never appear in offset=0, limit=3 without priority
            picked = [all_vas[-1], all_vas[-3], all_vas[-5]]

            # 1) win2win.hot-path-priority.v1 JSON format
            prio_json = tmp_path / "hot_priority.json"
            prio_json.write_text(
                json.dumps(
                    {
                        "schema": "win2win.hot-path-priority.v1",
                        "priority_vas": [
                            {"va": f"0x{picked[0]:08x}", "score": 100},
                            f"0x{picked[1]:08X}",
                            picked[2],
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded_json = bulk_callgraph_recovery.load_priority_vas(prio_json)
            self.assertEqual(loaded_json, picked)

            prof_json_dir = tmp_path / "prio_json_prof"
            rc = bulk_callgraph_recovery.main(
                [
                    "--pe", str(pe_path),
                    "--priority-vas", str(prio_json),
                    "--emit-profile", str(prof_json_dir),
                    "--name", "prio_json_prof",
                    "--offset", "0",
                    "--limit", "3",
                ]
            )
            self.assertEqual(rc, 0)
            emitted_json = bulk_callgraph_recovery.load_profile_region_vas(prof_json_dir / "profile.json")
            self.assertEqual(emitted_json, set(picked))

            # 2) .txt format with comments & bare hex
            prio_txt = tmp_path / "hot_priority.txt"
            prio_txt.write_text(
                f"# Hot path VAs\n0x{picked[2]:08x}  # first\n{picked[0]:08X}\n\n0x{picked[1]:08x}\n",
                encoding="utf-8",
            )
            loaded_txt = bulk_callgraph_recovery.load_priority_vas(prio_txt)
            self.assertEqual(loaded_txt, [picked[2], picked[0], picked[1]])

            prof_txt_dir = tmp_path / "prio_txt_prof"
            summary = bulk_callgraph_recovery.emit_declarative_profile(
                census,
                out_dir=prof_txt_dir,
                profile_name="prio_txt_prof",
                offset=0,
                limit=2,
                priority_vas=loaded_txt,
            )
            self.assertEqual(summary["function_count"], 2)
            self.assertEqual(summary["priority_matched_count"], 2)
            emitted_txt = bulk_callgraph_recovery.load_profile_region_vas(prof_txt_dir / "profile.json")
            self.assertEqual(emitted_txt, {picked[2], picked[0]})

    def test_wave21_multi_exec_section_back_jcc_and_mutated_tail_args(self) -> None:
        """Verify Wave 21A expansions: multi-exec PE sections, backward non-loop jcc, and mutated-arg tail calls."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_rva = 0x1000
        text_va = image_base + text_rva  # 0x00401000
        ctr_rva = 0x2000
        ctr_va = image_base + ctr_rva    # 0x00402000
        data_rva = 0x3000
        data_va = image_base + data_rva  # 0x00403000
        text_size = 0x1000
        ctr_size = 0x1000
        data_size = 0x200

        text = bytearray(b"\xCC" * text_size)
        ctr = bytearray(b"\xCC" * ctr_size)
        data = bytearray(b"\x00" * data_size)

        # Callees: distinct callees per (argc, stdcall_bytes) signature across .text & `ctr`, plus IAT slot in .data
        callee_text0_va = text_va + 0xE00        # 0-arg cdecl (ret)
        callee_text1_cdecl_va = text_va + 0xE40  # 1-arg cdecl (ret)
        callee_text1_std_va = text_va + 0xE80    # 1-arg stdcall (ret 4)
        callee_ctr_va = ctr_va + 0xE00           # 0-arg cdecl in `ctr` (ret)
        iat_va = data_va + 0x20
        text[callee_text0_va - text_va : callee_text0_va - text_va + 1] = b"\xC3"
        text[callee_text1_cdecl_va - text_va : callee_text1_cdecl_va - text_va + 1] = b"\xC3"
        text[callee_text1_std_va - text_va : callee_text1_std_va - text_va + 3] = b"\xC2\x04\x00"
        ctr[callee_ctr_va - ctr_va : callee_ctr_va - ctr_va + 1] = b"\xC3"

        # 1) .text function calling callee inside `ctr` section
        fn_call_ctr_va = text_va + 0x100
        code1 = b"\xE8" + _rel32(fn_call_ctr_va, callee_ctr_va) + b"\xC3"
        text[fn_call_ctr_va - text_va : fn_call_ctr_va - text_va + len(code1)] = code1

        # 2) Function living inside `ctr` section itself (aligned prologue after 0xCC)
        fn_in_ctr_va = ctr_va + 0x100
        code2 = b"\xE9" + _rel32(fn_in_ctr_va, callee_text0_va)
        ctr[fn_in_ctr_va - ctr_va : fn_in_ctr_va - ctr_va + len(code2)] = code2

        # 3) Backward non-loop jcc to shared early-return epilogue block (MSVC pattern):
        #    test ecx, ecx; jne +5 (body); xor eax, eax; ret 4;
        #    body: call callee_text0_va; test eax, eax; je -12 (shared xor eax,eax; ret 4);
        #    mov eax, 1; ret 4
        fn_back_jcc_va = text_va + 0x200
        shared_ret_va = fn_back_jcc_va + 4
        body_va = fn_back_jcc_va + 9
        je_va = body_va + 7
        code3 = (
            b"\x85\xC9"                                      # test ecx, ecx
            + b"\x75\x05"                                    # jne body (+5)
            + b"\x33\xC0\xC2\x04\x00"                        # xor eax, eax; ret 4
            + b"\xE8" + _rel32(body_va, callee_text0_va)     # call callee_text0_va
            + b"\x85\xC0"                                    # test eax, eax
            + struct.pack("<Bb", 0x74, shared_ret_va - (je_va + 2))  # je shared_ret_va (backward!)
            + b"\xB8\x01\x00\x00\x00\xC2\x04\x00"            # mov eax, 1; ret 4
        )
        text[fn_back_jcc_va - text_va : fn_back_jcc_va - text_va + len(code3)] = code3

        # 4) Direct tail-call overwriting incoming stack arg [esp+4]:
        #    mov eax, [esp+8]; mov [esp+4], eax; jmp callee_text1_cdecl_va
        fn_tail_mut_va = text_va + 0x300
        code4 = b"\x8B\x44\x24\x08\x89\x44\x24\x04\xE9" + _rel32(fn_tail_mut_va + 8, callee_text1_cdecl_va)
        text[fn_tail_mut_va - text_va : fn_tail_mut_va - text_va + len(code4)] = code4

        # 5) Guarded tail-call overwriting [esp+4] reconciled with sibling `ret 4`:
        #    cmp byte ptr [esp+4], 0; je +8; call callee_text0_va; ret 4;
        #    mov dword ptr [esp+4], 0; jmp callee_text1_std_va
        fn_tail_reconcile_va = text_va + 0x400
        code5 = (
            b"\x80\x7C\x24\x04\x00"                          # cmp byte ptr [esp+4], 0
            + b"\x74\x08"                                    # je +8
            + b"\xE8" + _rel32(fn_tail_reconcile_va + 7, callee_text0_va)  # call callee_text0_va
            + b"\xC2\x04\x00"                                # ret 4
            + b"\xC7\x44\x24\x04\x00\x00\x00\x00"            # mov dword ptr [esp+4], 0
            + b"\xE9" + _rel32(fn_tail_reconcile_va + 23, callee_text1_std_va)  # jmp callee_text1_std_va
        )
        text[fn_tail_reconcile_va - text_va : fn_tail_reconcile_va - text_va + len(code5)] = code5

        # 6) IAT tail-call overwriting [esp+4]:
        #    movzx eax, byte ptr [esp+4]; mov [esp+4], eax; jmp dword ptr [iat_va]
        fn_iat_tail_mut_va = text_va + 0x500
        code6 = (
            b"\x0F\xB6\x44\x24\x04"                          # movzx eax, byte ptr [esp+4]
            + b"\x89\x44\x24\x04"                            # mov [esp+4], eax
            + b"\xFF\x25" + struct.pack("<I", iat_va)        # jmp dword ptr [iat_va]
        )
        text[fn_iat_tail_mut_va - text_va : fn_iat_tail_mut_va - text_va + len(code6)] = code6

        # Build minimal 3-section PE32 (.text, ctr, .data)
        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size + ctr_size, data_size, 0, text_rva, text_rva, data_rva,
            image_base, sec_align, file_align, 6, 0, 0, 0, 6, 0, 0, 0x4000, file_align,
            0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

        sec_headers = (
            section_hdr(b".text", text_size, text_rva, text_size, 0x200, 0x60000020)
            + section_hdr(b"ctr", ctr_size, ctr_rva, ctr_size, 0x200 + text_size, 0x60000020)
            + section_hdr(b".data", data_size, data_rva, data_size, 0x200 + text_size + ctr_size, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + ctr + data)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w21a.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, scan_mode="full")
            found_vas = {f["va"] for f in census["functions"]}
            expected_vas = {
                f"0x{fn_call_ctr_va:08x}",
                f"0x{fn_in_ctr_va:08x}",
                f"0x{fn_back_jcc_va:08x}",
                f"0x{fn_tail_mut_va:08x}",
                f"0x{fn_tail_reconcile_va:08x}",
                f"0x{fn_iat_tail_mut_va:08x}",
            }
            self.assertEqual(found_vas, expected_vas)

            prof_dir = tmp_path / "synth_w21a_prof"
            summary = bulk_callgraph_recovery.emit_declarative_profile(
                census, out_dir=prof_dir, profile_name="synth_w21a_prof"
            )
            self.assertEqual(summary["function_count"], 6)

            emu_out = tmp_path / "emu_out"
            subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(emu_out),
                    "--emulate-only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            width_report = classify_widths.classify_files([prof_dir / "synth_w21a_prof.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["function_count"], 6)

    def test_wave26_indexed_byte_ptr2_null_branch_byval_and_companion_loop(self) -> None:
        """Verify Wave 26A expansions: byte-indexed ptr, ptr2 indexed + sub-scaled, REG8_HI/not/lea-esp,
        by-value stack-struct arg cleanup, unreachable null-branch raw RMW, and counted-loop companion ptr2."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_rva = 0x1000
        text_size = 0x1000
        data_rva = 0x2000
        data_size = 0x200
        text_va = image_base + text_rva
        text = bytearray(b"\xCC" * text_size)
        data = bytearray(data_size)

        callee_0 = text_va + 0x20
        callee_std4 = text_va + 0x30
        callee_std8 = text_va + 0x40
        text[callee_0 - text_va : callee_0 - text_va + 1] = b"\xC3"
        text[callee_std4 - text_va : callee_std4 - text_va + 3] = b"\xC2\x04\x00"
        text[callee_std8 - text_va : callee_std8 - text_va + 3] = b"\xC2\x08\x00"

        def _rel32(from_va: int, to_va: int) -> bytes:
            return struct.pack("<i", to_va - (from_va + 5))

        # 1) Unaligned byte-indexed array read/write (`idx_scale == 1, size == 1`)
        fn1_va = text_va + 0x100
        code1 = (
            b"\x8B\x41\x04"                                  # mov eax, [ecx + 4]
            + b"\x8B\x54\x24\x04"                            # mov edx, [esp + 4]
            + b"\xC6\x04\x10\x01"                            # mov byte ptr [eax + edx], 1
            + b"\x0F\xB6\x04\x10"                            # movzx eax, byte ptr [eax + edx]
            + b"\x50"                                        # push eax
            + b"\xE8" + _rel32(fn1_va + 16, callee_std4)     # call callee_std4
            + b"\xC2\x04\x00"                                # ret 4
        )
        text[fn1_va - text_va : fn1_va - text_va + len(code1)] = code1

        # 2) ptr2 indexed read + sub of two idx_scaled (`(i << 4) - i = 15*i`, eff_st = 60)
        fn2_va = text_va + 0x180
        code2 = (
            b"\x8B\x41\x08"                                  # mov eax, [ecx + 8]
            + b"\x8B\xD0"                                    # mov edx, eax
            + b"\xC1\xE2\x04"                                # shl edx, 4
            + b"\x2B\xD0"                                    # sub edx, eax
            + b"\x8B\x44\x24\x04"                            # mov eax, [esp + 4]
            + b"\x8B\x00"                                    # mov eax, [eax]
            + b"\x8B\x44\x90\x04"                            # mov eax, [eax + edx*4 + 4]
            + b"\x50"                                        # push eax
            + b"\xE8" + _rel32(fn2_va + 21, callee_std4)     # call callee_std4
            + b"\xC2\x04\x00"                                # ret 4
        )
        text[fn2_va - text_va : fn2_va - text_va + len(code2)] = code2

        # 3) REG8_HI (`dh`), `not al`, and `lea esp, [ebp - 4]` epilogue
        fn3_va = text_va + 0x200
        code3 = (
            b"\x55"                                          # push ebp
            + b"\x8B\xEC"                                    # mov ebp, esp
            + b"\x56"                                        # push esi
            + b"\x83\xEC\x04"                                # sub esp, 4
            + b"\x66\x8B\x51\x04"                            # mov dx, word ptr [ecx + 4]
            + b"\x8A\x41\x08"                                # mov al, byte ptr [ecx + 8]
            + b"\xF6\xD0"                                    # not al
            + b"\x3A\xC6"                                    # cmp al, dh
            + b"\x74\x05"                                    # je +5
            + b"\xE8" + _rel32(fn3_va + 20, callee_0)        # call callee_0
            + b"\x8D\x65\xFC"                                # lea esp, [ebp - 4]
            + b"\x5E"                                        # pop esi
            + b"\x5D"                                        # pop ebp
            + b"\xC3"                                        # ret
        )
        text[fn3_va - text_va : fn3_va - text_va + len(code3)] = code3

        # 4) MSVC by-value stack-struct argument cleanup (`sub esp, 8; mov eax, esp; ...; call callee_std8; pop esi; ret`)
        fn4_va = text_va + 0x280
        code4 = (
            b"\x56"                                          # push esi
            + b"\x8B\xF1"                                    # mov esi, ecx
            + b"\x83\xEC\x08"                                # sub esp, 8
            + b"\x8B\xC4"                                    # mov eax, esp
            + b"\xC7\x00\x01\x00\x00\x00"                    # mov dword ptr [eax], 1
            + b"\xC7\x40\x04\x02\x00\x00\x00"                # mov dword ptr [eax + 4], 2
            + b"\x8B\xCE"                                    # mov ecx, esi
            + b"\xE8" + _rel32(fn4_va + 23, callee_std8)     # call callee_std8
            + b"\x5E"                                        # pop esi
            + b"\xC3"                                        # ret
        )
        text[fn4_va - text_va : fn4_va - text_va + len(code4)] = code4

        # 5) Unreachable null-branch raw RMW (`or word ptr [eax + 0xa], 0x2000` on `arg0 == 0` branch)
        fn5_va = text_va + 0x300
        code5 = (
            b"\x8B\xC1"                                      # mov eax, ecx
            + b"\x8B\x4C\x24\x04"                            # mov ecx, [esp + 4]
            + b"\x85\xC9"                                    # test ecx, ecx
            + b"\x74\x0F"                                    # je +15 (to xor eax, eax)
            + b"\x50"                                        # push eax
            + b"\xE8" + _rel32(fn5_va + 11, callee_std4)     # call callee_std4
            + b"\x66\x81\x48\x0A\x00\x20"                    # or word ptr [eax + 0xa], 0x2000
            + b"\xC2\x04\x00"                                # ret 4
            + b"\x33\xC0"                                    # xor eax, eax
            + b"\x66\x81\x48\x0A\x00\x20"                    # or word ptr [eax + 0xa], 0x2000
            + b"\xC2\x04\x00"                                # ret 4
        )
        text[fn5_va - text_va : fn5_va - text_va + len(code5)] = code5

        # 6) Counted loop with companion pointer (`extra_ptr_strides`) doing ptr2 deref
        fn6_va = text_va + 0x380
        code6 = (
            b"\x56"                                          # push esi
            + b"\x8B\xF1"                                    # mov esi, ecx
            + b"\x33\xC0"                                    # xor eax, eax
            + b"\x39\x46\x08"                                # cmp [esi + 8], eax
            + b"\x76\x16"                                    # jbe done (+22)
            + b"\x8B\x4E\x04"                                # mov ecx, [esi + 4]
            # loop (+13):
            + b"\x8B\x11"                                    # mov edx, [ecx]
            + b"\x8B\x52\x04"                                # mov edx, [edx + 4]
            + b"\x01\x56\x0C"                                # add [esi + 0xc], edx
            + b"\x83\xC0\x01"                                # add eax, 1
            + b"\x83\xC1\x04"                                # add ecx, 4
            + b"\x3B\x46\x08"                                # cmp eax, [esi + 8]
            + b"\x72\xED"                                    # jb loop (-19)
            # done (+32):
            + b"\x8B\xCE"                                    # mov ecx, esi
            + b"\xE8" + _rel32(fn6_va + 34, callee_0)        # call callee_0
            + b"\x5E"                                        # pop esi
            + b"\xC3"                                        # ret
        )
        text[fn6_va - text_va : fn6_va - text_va + len(code6)] = code6

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, data_size, 0, text_rva, text_rva, data_rva,
            image_base, sec_align, file_align, 6, 0, 0, 0, 6, 0, 0, 0x3000, file_align,
            0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

        sec_headers = (
            section_hdr(b".text", text_size, text_rva, text_size, 0x200, 0x60000020)
            + section_hdr(b".data", data_size, data_rva, data_size, 0x200 + text_size, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + data)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w26a.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, scan_mode="full")
            found_vas = {f["va"] for f in census["functions"]}
            expected_vas = {
                f"0x{fn1_va:08x}",
                f"0x{fn2_va:08x}",
                f"0x{fn3_va:08x}",
                f"0x{fn4_va:08x}",
                f"0x{fn5_va:08x}",
                f"0x{fn6_va:08x}",
            }
            self.assertEqual(found_vas, expected_vas)

            prof_dir = tmp_path / "synth_w26a_prof"
            summary = bulk_callgraph_recovery.emit_declarative_profile(
                census, out_dir=prof_dir, profile_name="synth_w26a_prof"
            )
            self.assertEqual(summary["function_count"], 6)

            emu_out = tmp_path / "emu_out"
            subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(emu_out),
                    "--emulate-only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            width_report = classify_widths.classify_files([prof_dir / "synth_w26a_prof.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["function_count"], 6)

    def test_wave27_sentinel_loops_x87_qword_ptr_neg_this_and_wide_aux(self) -> None:
        """Verify Wave 27A expansions: const/arg sentinel linked lists, sub-word counted bound,
        64-bit x87 ptr pass-through, negative this_field read, wide AUX/AUX2 offsets, and
        constant-bound (>4) this_idx counted loop fixture sync.
        """
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_rva = 0x1000
        text_size = 0x1000
        data_rva = 0x2000
        data_size = 0x200
        text_va = image_base + text_rva
        data_va = image_base + data_rva
        text = bytearray(b"\xCC" * text_size)
        data = bytearray(data_size)

        def _rel32(next_va: int, dst_va: int) -> bytes:
            return struct.pack("<i", dst_va - next_va)

        callee_0 = text_va + 0x010
        callee_std4 = text_va + 0x020
        callee_cdecl4 = text_va + 0x030
        callee_cdecl8 = text_va + 0x040
        text[callee_0 - text_va : callee_0 - text_va + 1] = b"\xC3"
        text[callee_std4 - text_va : callee_std4 - text_va + 3] = b"\xC2\x04\x00"
        text[callee_cdecl4 - text_va : callee_cdecl4 - text_va + 1] = b"\xC3"
        text[callee_cdecl8 - text_va : callee_cdecl8 - text_va + 1] = b"\xC3"

        # 1) Constant-bound (>4, 14 iters) counted loop indexing this_idx
        fn1_va = text_va + 0x100
        code1 = (
            b"\x56\x57"                                      # push esi; push edi
            + b"\x8B\xF9"                                    # mov edi, ecx
            + b"\x33\xF6"                                    # xor esi, esi
            # loop (+6):
            + b"\x8B\x04\xB7"                                # mov eax, [edi + esi*4]
            + b"\x85\xC0"                                    # test eax, eax
            + b"\x74\x09"                                    # je +9 (to add esi, 1)
            + b"\x50"                                        # push eax
            + b"\xE8" + _rel32(fn1_va + 19, callee_cdecl4)   # call callee_cdecl4
            + b"\x83\xC4\x04"                                # add esp, 4
            # next (+22):
            + b"\x83\xC6\x01"                                # add esi, 1
            + b"\x83\xFE\x0E"                                # cmp esi, 14
            + b"\x72\xE8"                                    # jb loop (-24 -> +6)
            + b"\x5F\x5E\xC3"                                # pop edi; pop esi; ret
        )
        text[fn1_va - text_va : fn1_va - text_va + len(code1)] = code1

        # 2) Linked-list loop with const global VA sentinel (`cmp esi, data_va; jne loop`)
        fn2_va = text_va + 0x180
        code2 = (
            b"\x56"                                          # push esi
            + b"\x8B\x35" + struct.pack("<I", data_va)       # mov esi, [data_va]
            + b"\x81\xFE" + struct.pack("<I", data_va)       # cmp esi, data_va
            + b"\x74\x12"                                    # je done (+18 -> +33)
            # loop (+15):
            + b"\x8B\x4E\x08"                                # mov ecx, [esi + 8]
            + b"\xE8" + _rel32(fn2_va + 23, callee_0)        # call callee_0
            + b"\x8B\x36"                                    # mov esi, [esi]
            + b"\x81\xFE" + struct.pack("<I", data_va)       # cmp esi, data_va
            + b"\x75\xEE"                                    # jne loop (-18)
            # done (+32):
            + b"\x5E\xC3"                                    # pop esi; ret
        )
        text[fn2_va - text_va : fn2_va - text_va + len(code2)] = code2

        # 3) Linked-list loop with arg sentinel (`cmp esi, ebx; jne loop`, ebx=arg1, esi=arg0)
        fn3_va = text_va + 0x200
        code3 = (
            b"\x53\x56"                                      # push ebx; push esi
            + b"\x8B\x74\x24\x0C"                            # mov esi, [esp + 0xc] (arg0)
            + b"\x8B\x5C\x24\x10"                            # mov ebx, [esp + 0x10] (arg1)
            + b"\x3B\xF3"                                    # cmp esi, ebx
            + b"\x74\x10"                                    # je done (+16 -> +30)
            # loop (+14):
            + b"\x56"                                        # push esi
            + b"\xE8" + _rel32(fn3_va + 20, callee_cdecl4)   # call callee_cdecl4
            + b"\x83\xC4\x04"                                # add esp, 4
            + b"\x8B\x76\x04"                                # mov esi, [esi + 4]
            + b"\x3B\xF3"                                    # cmp esi, ebx
            + b"\x75\xF0"                                    # jne loop (-16 -> +14)
            # done (+29):
            + b"\x5E\x5B\xC3"                                # pop esi; pop ebx; ret
        )
        text[fn3_va - text_va : fn3_va - text_va + len(code3)] = code3

        # 4) Sub-word masked counted loop bound (`movzx edx, byte ptr [esi + 4]; cmp ebx, edx; jb loop`)
        fn4_va = text_va + 0x280
        code4 = (
            b"\x53\x56"                                      # push ebx; push esi
            + b"\x8B\xF1"                                    # mov esi, ecx
            + b"\x33\xDB"                                    # xor ebx, ebx
            + b"\x0F\xB6\x56\x04"                            # movzx edx, byte ptr [esi + 4]
            + b"\x85\xD2"                                    # test edx, edx
            + b"\x74\x13"                                    # je done (+19)
            # loop (+14):
            + b"\x53"                                        # push ebx
            + b"\x8B\xCE"                                    # mov ecx, esi
            + b"\xE8" + _rel32(fn4_va + 22, callee_std4)     # call callee_std4
            + b"\x83\xC3\x01"                                # add ebx, 1
            + b"\x0F\xB6\x56\x04"                            # movzx edx, byte ptr [esi + 4]
            + b"\x3B\xDA"                                    # cmp ebx, edx
            + b"\x72\xED"                                    # jb loop (-19 -> +14)
            # done (+33):
            + b"\x5E\x5B\xC3"                                # pop esi; pop ebx; ret
        )
        text[fn4_va - text_va : fn4_va - text_va + len(code4)] = code4

        # 5) 64-bit x87 `fld qword ptr [edx]` + `fstp qword ptr [esp]` pass-through (`ptr` origin)
        fn5_va = text_va + 0x300
        code5 = (
            b"\x8B\x54\x24\x04"                              # mov edx, [esp + 4]
            + b"\xDD\x02"                                    # fld qword ptr [edx]
            + b"\x83\xEC\x08"                                # sub esp, 8
            + b"\xDD\x1C\x24"                                # fstp qword ptr [esp]
            + b"\xE8" + _rel32(fn5_va + 17, callee_cdecl8)   # call callee_cdecl8
            + b"\x83\xC4\x08"                                # add esp, 8
            + b"\xC2\x04\x00"                                # ret 4
        )
        text[fn5_va - text_va : fn5_va - text_va + len(code5)] = code5

        # 6) Negative `this_field` read (`mov eax, [esi - 0x10]`) + wide AUX/AUX2 offset (`0x1600`)
        fn6_va = text_va + 0x380
        code6 = (
            b"\x56\x8B\xF1"                                  # push esi; mov esi, ecx
            + b"\x8B\x46\xF0"                                # mov eax, [esi - 0x10]
            + b"\x8B\x80\x00\x16\x00\x00"                    # mov eax, [eax + 0x1600]
            + b"\x50"                                        # push eax
            + b"\xE8" + _rel32(fn6_va + 18, callee_std4)     # call callee_std4
            + b"\x5E\xC3"                                    # pop esi; ret
        )
        text[fn6_va - text_va : fn6_va - text_va + len(code6)] = code6

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, data_size, 0, text_rva, text_rva, data_rva,
            image_base, sec_align, file_align, 6, 0, 0, 0, 6, 0, 0, 0x3000, file_align,
            0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars)

        sec_headers = (
            section_hdr(b".text", text_size, text_rva, text_size, 0x200, 0x60000020)
            + section_hdr(b".data", data_size, data_rva, data_size, 0x200 + text_size, 0xC0000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + data)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_w27a.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, scan_mode="full")
            found_vas = {f["va"] for f in census["functions"]}
            expected_vas = {
                f"0x{fn1_va:08x}",
                f"0x{fn2_va:08x}",
                f"0x{fn3_va:08x}",
                f"0x{fn4_va:08x}",
                f"0x{fn5_va:08x}",
                f"0x{fn6_va:08x}",
            }
            self.assertEqual(found_vas, expected_vas)

            prof_dir = tmp_path / "synth_w27a_prof"
            summary = bulk_callgraph_recovery.emit_declarative_profile(
                census, out_dir=prof_dir, profile_name="synth_w27a_prof"
            )
            self.assertEqual(summary["function_count"], 6)

            emu_out = tmp_path / "emu_out"
            subprocess.run(
                [
                    sys.executable, "-B", str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile", str(prof_dir / "profile.json"),
                    "--image", str(pe_path),
                    "--out", str(emu_out),
                    "--emulate-only",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            width_report = classify_widths.classify_files([prof_dir / "synth_w27a_prof.hpp"])
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["function_count"], 6)

    def test_parallel_workers_bit_exact_determinism(self) -> None:
        pe_bytes, _vas = build_synthetic_callgraph_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_parallel_cg.exe"
            pe_path.write_bytes(pe_bytes)

            c1 = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, workers=1)
            c2 = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, workers=2)
            c4 = bulk_callgraph_recovery.scan_callgraph_functions(pe_path, workers=4)

            s1 = json.dumps(c1, indent=2)
            self.assertEqual(s1, json.dumps(c2, indent=2))
            self.assertEqual(s1, json.dumps(c4, indent=2))
            self.assertGreater(c1["auto_emittable_functions"], 0)

            out1 = tmp_path / "census_w1.json"
            out2 = tmp_path / "census_w2.json"
            self.assertEqual(
                bulk_callgraph_recovery.main(["--pe", str(pe_path), "--census", str(out1), "--workers", "1"]),
                0,
            )
            self.assertEqual(
                bulk_callgraph_recovery.main(["--pe", str(pe_path), "--census", str(out2), "--workers", "2"]),
                0,
            )
            self.assertEqual(out1.read_bytes(), out2.read_bytes())


if __name__ == "__main__":
    unittest.main()
