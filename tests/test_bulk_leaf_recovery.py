"""Portable CI unit tests for whole-PE bulk leaf function recovery (`bulk_leaf_recovery.py`)."""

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

import bulk_leaf_recovery  # noqa: E402
import classify_widths  # noqa: E402


def build_synthetic_leaf_pe32() -> tuple[bytes, list[int]]:
    """Synthesize a minimal Win32 PE32/i386 image with `.text` `call rel32` sites to all leaf families."""
    image_base = 0x00400000
    sec_align = 0x1000
    file_align = 0x200
    data_va = image_base + 0x5000  # 0x00405000 (.data)

    # 89 target functions at 0x80-byte intervals starting at RVA 0x1200 (VA 0x00401200):
    # Covers every single auto-emittable family (all 79) + EBP-frame normalization + `other`.
    funcs_code: list[bytes] = [
        b"\xc2\x08\x00",                                      # 00: ret 8 (nop_ret)
        b"\x31\xc0\xc3",                                      # 01: xor eax, eax ; ret (return_zero, 32-bit)
        b"\x30\xc0\xc2\x04\x00",                              # 02: xor al, al ; ret 4 (return_zero, 8-bit)
        b"\xb8\x78\x56\x34\x12\xc3",                          # 03: mov eax, 0x12345678 ; ret (return_const_i32)
        b"\xb0\x01\xc3",                                      # 04: mov al, 1 ; ret (return_bool_const)
        b"\x8b\x41\x0c\xc3",                                  # 05: mov eax, [ecx+0xc] ; ret (return_this_field_u32)
        b"\x8a\x41\x05\xc3",                                  # 06: mov al, [ecx+5] ; ret (return_this_field_u8)
        b"\x0f\xb6\x41\x09\xc3",                              # 07: movzx eax, byte ptr [ecx+9] ; ret (return_this_field_u8)
        b"\x66\x8b\x41\x06\xc3",                              # 08: mov ax, [ecx+6] ; ret (return_this_field_u16)
        b"\x0f\xb7\x41\x0a\xc3",                              # 09: movzx eax, word ptr [ecx+0xa] ; ret (return_this_field_u16)
        b"\x89\xc8\xc2\x04\x00",                              # 10: mov eax, ecx ; ret 4 (return_this_offset, 0)
        b"\x8d\x41\x10\xc3",                                  # 11: lea eax, [ecx+0x10] ; ret (return_this_offset, 0x10)
        b"\x8b\x44\x24\x04\x89\x41\x04\xc2\x04\x00",          # 12: mov eax,[esp+4]; mov [ecx+4],eax; ret 4 (set_this_field_u32)
        b"\xc7\x41\x08\xef\xbe\xad\xde\xc3",                  # 13: mov dword ptr [ecx+8], 0xdeadbeef ; ret (set_this_field_const_u32)
        b"\xc6\x41\x05\x42\xc3",                              # 14: mov byte ptr [ecx+5], 0x42 ; ret (set_this_field_const_u8)
        b"\xff\x41\x04\xc3",                                  # 15: inc dword ptr [ecx+4] ; ret (inc_dec_this_field_u32, +1)
        b"\xff\x49\x08\xc3",                                  # 16: dec dword ptr [ecx+8] ; ret (inc_dec_this_field_u32, -1)
        b"\x83\x41\x0c\x05\xc3",                              # 17: add dword ptr [ecx+0xc], 5 ; ret (inc_dec_this_field_u32, +5)
        b"\x83\x69\x10\x03\xc3",                              # 18: sub dword ptr [ecx+0x10], 3 ; ret (inc_dec_this_field_u32, -3)
        b"\x8b\x44\x24\x04\x8b\x40\x0c\xc3",                  # 19: mov eax,[esp+4]; mov eax,[eax+0xc]; ret (return_arg0_field_u32)
        b"\xa1" + struct.pack("<I", data_va + 0x10) + b"\xc3",# 20: mov eax, [0x00402010] ; ret (return_global_u32)
        # Wave 2A families:
        b"\xa0" + struct.pack("<I", data_va + 0x15) + b"\xc3",# 21: mov al, [0x00402015] ; ret (return_global_u8)
        b"\x8a\x41\x05\xc0\xe8\x02\x24\x03\xc3",              # 22: mov al,[ecx+5]; shr al,2; and al,3; ret (return_this_bitfield_u8)
        b"\x8b\x44\x24\x08\xc2\x08\x00",                      # 23: mov eax,[esp+8]; ret 8 (return_arg_u32)
        b"\x55\x89\xe5\x8b\x45\x08\x5d\xc3",                  # 24: push ebp; mov ebp,esp; mov eax,[ebp+8]; pop ebp; ret (return_arg_u32, EBP frame)
        b"\x8b\x44\x24\x04\x83\xc0\x10\xc2\x04\x00",          # 25: mov eax,[esp+4]; add eax,0x10; ret 4 (return_arg0_add_imm)
        b"\x8b\x41\x08\x2b\x41\x04\xc1\xf8\x02\xc3",          # 26: mov eax,[ecx+8]; sub eax,[ecx+4]; sar eax,2; ret (return_this_field_diff_shr)
        b"\x31\xc0\x39\x41\x04\x0f\x94\xc0\xc3",              # 27: xor eax,eax; cmp [ecx+4],eax; sete al; ret (cmp_this_field_bool)
        b"\x8b\x41\x04\x8b\x40\x08\xc3",                      # 28: mov eax,[ecx+4]; mov eax,[eax+8]; ret (chain_this_ptr_field_u32)
        b"\x8b\x41\x04\x8a\x40\x05\xc3",                      # 29: mov eax,[ecx+4]; mov al,[eax+5]; ret (chain_this_ptr_field_u8, non-zx)
        b"\x8b\x41\x04\x0f\xb6\x40\x09\xc3",                  # 30: mov eax,[ecx+4]; movzx eax,byte ptr [eax+9]; ret (chain_this_ptr_field_u8, zx)
        b"\xf3\x0f\x10\x44\x24\x04\xf3\x0f\x11\x41\x08\xc2\x04\x00",  # 31: movss xmm0,[esp+4]; movss [ecx+8],xmm0; ret 4 (set_this_field_f32)
        b"\x89\xc8\xc7\x00\x01\x00\x00\x00\x8b\x54\x24\x04\x89\x50\x04\xc2\x04\x00",  # 32: init_this_fields_ret_this
        b"\x31\xc0\x89\x01\x88\x41\x04\xc3",                  # 33: xor eax,eax; mov [ecx],eax; mov [ecx+4],al; ret (init_this_fields_void)
        b"\x8b\x44\x24\x04\x8b\x54\x24\x08\x89\x10\xc7\x40\x04\x07\x00\x00\x00\xc3",  # 34: init_arg0_fields
        b"\x8b\x44\x24\x04\xa3" + struct.pack("<I", data_va + 0x20) + b"\xc2\x04\x00",  # 35: set_global_u32
        b"\x8a\x44\x24\x04\xa2" + struct.pack("<I", data_va + 0x25) + b"\xc2\x04\x00",  # 36: set_global_u8
        b"\xc7\x05" + struct.pack("<II", data_va + 0x28, 0x11223344) + b"\xc3",         # 37: set_global_const_u32
        b"\xc6\x05" + struct.pack("<IB", data_va + 0x2D, 0x7F) + b"\xc3",               # 38: set_global_const_u8
        # Wave 3 families:
        b"\x8a\x41\x05\x24\x03\xc3",                          # 39: return_this_field_and_u8
        b"\x8b\x44\x24\x04\x8a\x40\x05\xc3",                  # 40: return_arg0_field_u8
        b"\x8b\x41\x04\x85\xc0\x0f\x95\xc0\xc3",              # 41: test_this_field_bool
        b"\x80\x79\x05\x00\x75\x03\x30\xc0\xc3\xb0\x01\xc3",  # 42: branch_cmp_return_u8
        b"\x8b\x4c\x24\x04\x66\x8b\x41\x06\xc3",              # 43: return_arg0_field_u16
        b"\x8b\x41\x04\x83\xe0\x07\xc3",                      # 44: return_this_field_and_u32
        b"\x8b\x41\x08\x83\xc0\x10\xc3",                      # 45: return_this_field_add_imm
        b"\x8b\x41\x08\x2b\x41\x04\xc3",                      # 46: return_this_field_diff
        b"\x8b\x51\x08\x2b\x51\x04\xb8\xab\xaa\xaa\x2a\xf7\xea\xc1\xfa\x01\x89\xd0\xc1\xe8\x1f\x01\xd0\xc3",  # 47: return_this_field_diff_div
        b"\x8b\x44\x24\x04\x8b\x49\x04\x8d\x04\x81\xc2\x04\x00",  # 48: return_this_indexed_ptr
        b"\x8b\x41\x04\x31\xd2\x3b\x41\x08\x0f\x95\xc2\x88\xd0\xc3",  # 49: cmp_this_two_fields_bool
        b"\x8b\x41\x04\x03\x41\x08\x83\xf0\x55\xc3",          # 50: return_pure_expr_u32
        b"\x83\x79\x04\x00\x74\x04\x8b\x41\x08\xc3\x31\xc0\xc3",  # 51: branch_cmp_return_u32
        b"\x8b\x41\x04\x8b\x48\x08\x8b\x41\x0c\xc3",          # 52: chain2_this_ptr_field_u32
        b"\x8b\x41\x04\x8b\x40\x08\x0f\xb6\x40\x05\xc3",      # 53: chain2_this_ptr_field_u8
        b"\x8b\x41\x04\x85\xc0\x74\x04\x8b\x40\x08\xc3\x31\xc0\xc3",  # 54: null_check_chain_u32
        b"\x8b\x41\x04\x8b\x51\x08\x39\xd0\x8b\x49\x0c\x75\x09\x83\xe9\x04\x8b\x09\x8d\x41\x10\xc3\x83\xc0\xfc\xc3",  # 55: eastl_deque_prev_ptr
        b"\x8a\x44\x24\x04\x88\x41\x05\xc2\x04\x00",          # 56: set_this_field_u8
        b"\x66\x8b\x44\x24\x04\x66\x89\x41\x06\xc2\x04\x00",  # 57: set_this_field_u16
        b"\x83\x49\x04\x08\xc3",                              # 58: bitop_this_field_const
        b"\x8b\x44\x24\x04\x01\x41\x04\xc2\x04\x00",          # 59: add_this_field_u32
        b"\x8b\x41\x04\x8b\x54\x24\x04\x89\x50\x08\xc2\x04\x00",  # 60: chain_this_ptr_set_u32
        b"\x8b\x41\x04\xf3\x0f\x10\x44\x24\x04\xf3\x0f\x11\x40\x08\xc2\x04\x00",  # 61: chain_this_ptr_set_f32
        b"\x8b\x4c\x24\x04\x8b\x11\x8b\x44\x24\x08\x89\x10\xc7\x40\x04\x09\x00\x00\x00\xc2\x08\x00",  # 62: init_arg1_fields
        b"\x8b\x44\x24\x04\x8b\x4c\x24\x08\x39\xc8\x74\x11\x8b\x54\x24\x0c\x56\x8b\x32\x89\x30\x83\xc0\x04\x39\xc8\x75\xf5\x5e\xc3",  # 63: eastl_fill_u32_loop
        b"\x8b\x4c\x24\x04\x8b\x54\x24\x08\x39\xd1\x8b\x44\x24\x0c\x74\x10\x56\x8b\x31\x89\x30\x83\xc1\x04\x83\xc0\x04\x39\xd1\x75\xf2\x5e\xc3",  # 64: eastl_copy_u32_loop
        b"\x8b\x4c\x24\x08\x8b\x54\x24\x04\x39\xd1\x8b\x44\x24\x0c\x74\x11\x56\x8b\x71\xfc\x83\xe9\x04\x83\xe8\x04\x39\xd1\x89\x30\x75\xf1\x5e\xc3",  # 65: eastl_copy_backward_u32_loop
        b"\x80\x79\x05\x00\x75\x07\xc7\x41\x08\x03\x00\x00\x00\xc3",  # 66: branch_guard_mutate_this
        b"\x80\x7c\x24\x08\x00\x8b\x44\x24\x04\x74\x05\x83\x48\x04\x02\xc3\x83\x60\x04\xfd\xc3",  # 67: branch_guard_mutate_arg0
        b"\xf3\x0f\x10\x44\x24\x04\xf3\x0f\x11\x05" + struct.pack("<I", data_va + 0x30) + b"\xc2\x04\x00",  # 68: set_global_f32
        # Wave 4A families (all 19):
        b"\x8b\x44\x24\x04\x8b\x44\x81\x04\xc2\x04\x00",                                                    # 69: return_this_indexed_field_u32
        b"\x8b\x41\x04\x83\xc0\x01\x83\xf8\x0a\x74\x04\x83\xf0\x05\xc3\x8b\x41\x08\xc3",                    # 70: branch_ssa_return_u32
        b"\xd9\x41\x04\xc3",                                                                                # 71: return_this_field_f32
        b"\x8b\x44\x24\x04\xd9\x40\x08\xc2\x04\x00",                                                        # 72: return_arg0_field_f32
        b"\x8b\x41\x04\xd9\x40\x08\xc3",                                                                    # 73: chain_this_ptr_field_f32
        b"\x8b\x41\x04\x8b\x40\x08\xd9\x40\x0c\xc3",                                                        # 74: chain2_this_ptr_field_f32
        b"\x8b\x54\x24\x08\x8b\x44\x24\x04\x2b\xd0\xc1\xfa\x02\x85\xd2\x7e\x2d\x8b\x4c\x24\x0c\x56\x8b\x31\x57\x8d\xa4\x24\x00\x00\x00\x00\x8b\xca\xd1\xf9\x3b\x34\x88\x72\x0d\x83\xcf\xff\x2b\xf9\x8d\x44\x88\x04\x03\xd7\xeb\x02\x8b\xd1\x85\xd2\x7f\xe4\x5f\x5e\xc3",  # 75: eastl_bsearch_u32_loop
        b"\x8b\x41\x0c\x85\xc0\x8d\x51\x04\x57\x8b\x7c\x24\x0c\x8b\xca\x74\x16\x56\x8b\x37\x39\x70\x10\x72\x07\x8b\xc8\x8b\x40\x04\xeb\x02\x8b\x00\x85\xc0\x75\xee\x5e\x3b\xca\x74\x11\x8b\x07\x3b\x41\x10\x72\x0a\x8b\x44\x24\x08\x89\x08\x5f\xc2\x08\x00\x8b\x44\x24\x08\x89\x10\x5f\xc2\x08\x00",  # 76: eastl_rbtree_find_u32
        b"\x8b\x44\x24\x08\x83\xec\x08\x56\x8b\x30\x33\xd2\x57\x8b\x79\x08\x8b\xc6\xf7\xf7\x8b\x49\x04\x8b\x04\x91\x85\xc0\x8d\x14\x91\x74\x0b\x3b\x30\x74\x2e\x8b\x40\x08\x85\xc0\x75\xf5\x8d\x04\xb9\x8b\x08\x89\x4c\x24\x08\x89\x44\x24\x0c\x8b\x44\x24\x14\x8d\x4c\x24\x08\x8b\x11\x8b\x49\x04\x5f\x89\x10\x89\x48\x04\x5e\x83\xc4\x08\xc2\x08\x00\x89\x44\x24\x08\x89\x54\x24\x0c\xeb\xdc",  # 77: eastl_hashtable_find_u32
        b"\x8b\x41\x04\x8a\x54\x24\x04\x88\x50\x05\xc2\x04\x00",                                            # 78: chain_this_ptr_set_u8
        b"\x8b\x41\x04\xc7\x40\x08\x78\x56\x34\x12\xc3",                                                    # 79: chain_this_ptr_set_const
        b"\x8b\x41\x04\x03\x44\x24\x04\x83\xf0\x55\x89\x41\x08\xc2\x04\x00",                                # 80: mutate_this_ssa
        b"\x8b\x44\x24\x04\x8b\x50\x04\x03\x54\x24\x08\x89\x50\x08\xc2\x08\x00",                            # 81: mutate_arg0_ssa
        b"\x8b\x4c\x24\x04\x8b\x54\x24\x08\x3b\xca\x8b\x44\x24\x0c\x74\x17\x2b\xc8\x56\x85\xc0\x74\x05\x8b\x34\x01\x89\x30\x83\xc0\x04\x8d\x34\x01\x3b\xf2\x75\xed\x5e\xc3",  # 82: eastl_uninit_copy_u32_loop
        b"\x8b\x4c\x24\x08\x8b\x54\x24\x10\x8b\x44\x24\x04\x56\x8b\x74\x24\x10\x3b\xce\x89\x10\x74\x1c\x57\x85\xd2\x74\x0a\x8b\x39\x89\x3a\x8b\x79\x04\x89\x7a\x04\x83\xc1\x08\x83\xc2\x08\x3b\xce\x75\xe8\x89\x10\x5f\x5e\xc3",  # 83: eastl_uninit_copy_out_u32_loop
        b"\x8b\x4c\x24\x08\x85\xc9\x8b\x44\x24\x04\x76\x18\x8b\x54\x24\x0c\x56\x85\xc0\x74\x04\x8b\x32\x89\x30\x83\xe9\x01\x83\xc0\x04\x85\xc9\x77\xee\x5e\xc3",  # 84: eastl_uninit_fill_n_u32_loop
        b"\x8b\x54\x24\x04\x8b\x44\x24\x0c\x56\x8b\x74\x24\x0c\x3b\xd6\x74\x18\x57\x8b\x7c\x24\x18\x8b\x0a\x3b\x0f\x74\x05\x89\x08\x83\xc0\x04\x83\xc2\x04\x3b\xd6\x75\xee\x5f\x5e\xc3",  # 85: eastl_remove_copy_u32_loop
        b"\x8b\x44\x24\x04\x53\x8b\x59\x04\x56\x8b\x74\x24\x10\x3b\xf3\x57\x8b\xf8\x8b\xd6\x74\x10\x55\x8b\x2a\x89\x2f\x83\xc2\x04\x83\xc7\x04\x3b\xd3\x75\xf2\x5d\x2b\xf0\xc1\xfe\x02\xf7\xde\x03\xf6\x03\xf6\x01\x71\x04\x5f\x5e\x5b\xc2\x08\x00",  # 86: eastl_vector_erase_u32_loop
        b"\x8b\x44\x24\x04\xa3" + struct.pack("<I", data_va + 0x34) + b"\xc7\x05" + struct.pack("<II", data_va + 0x38, 0x22334455) + b"\xc2\x04\x00",  # 87: set_globals_multi
        b"\x0f\xa2\xc3",                                      # 88: cpuid; ret (other)
    ]

    text_size = 0x4000
    text = bytearray(b"\x90" * text_size)

    # Place functions starting at offset 0x200 in .text (VA 0x00401200), 0x80 bytes apart
    func_vas: list[int] = []
    for idx, code in enumerate(funcs_code):
        off = 0x200 + idx * 0x80
        text[off : off + len(code)] = code
        text[off + len(code)] = 0xCC
        func_vas.append(image_base + 0x1000 + off)

    # Emit direct `call rel32` (`0xE8`) instructions at offset 0x000 in .text
    # targeting every function above, plus one call to padding (0xCC) which must be filtered out.
    text[0x3FF0] = 0xCC
    call_targets = [*func_vas, image_base + 0x1000 + 0x3FF0]
    cursor = 0
    for target_va in call_targets:
        caller_next_va = image_base + 0x1000 + cursor + 5
        rel32 = target_va - caller_next_va
        text[cursor] = 0xE8
        struct.pack_into("<i", text, cursor + 1, rel32)
        cursor += 5
    text[cursor] = 0xC3

    data = bytearray(file_align)
    struct.pack_into("<I", data, 0x10, 0x33445566)
    struct.pack_into("<I", data, 0x14, 0x778899AA)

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
        0x1000,
        0x1000,
        0x5000,
        image_base,
        sec_align,
        file_align,
        6, 0,
        0, 0,
        6, 0,
        0,
        0x6000,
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
        section_hdr(b".text", text_size, 0x1000, text_size, 0x200, 0x60000020)
        + section_hdr(b".data", file_align, 0x5000, file_align, 0x200 + text_size, 0xC0000040)
    )

    headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
    headers.extend(b"\x00" * (file_align - len(headers)))
    return bytes(headers + text + data), func_vas


class TestBulkLeafRecovery(unittest.TestCase):
    def test_scan_classifies_all_leaf_families_and_other(self) -> None:
        pe_bytes, _func_vas = build_synthetic_leaf_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            pe_path = Path(tmp) / "synthetic_leaves.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            self.assertEqual(census["schema"], "win2win.leaf-function-census.v1")
            self.assertEqual(census["image_sha256"], sha256(pe_bytes).hexdigest())
            self.assertEqual(census["total_candidates"], 89)
            self.assertEqual(census["classified_functions"], 88)
            self.assertEqual(census["auto_emittable_functions"], 88)

            expected_counts = {
                "nop_ret": 1,
                "return_zero": 2,
                "return_const_i32": 1,
                "return_bool_const": 1,
                "return_this_field_u32": 1,
                "return_this_field_u8": 2,
                "return_this_field_u16": 2,
                "return_this_offset": 2,
                "set_this_field_u32": 1,
                "set_this_field_const_u32": 1,
                "set_this_field_const_u8": 1,
                "inc_dec_this_field_u32": 4,
                "return_arg0_field_u32": 1,
                "return_global_u32": 1,
                "return_global_u8": 1,
                "return_this_bitfield_u8": 1,
                "return_arg_u32": 2,
                "return_arg0_add_imm": 1,
                "return_this_field_diff_shr": 1,
                "cmp_this_field_bool": 1,
                "chain_this_ptr_field_u32": 1,
                "chain_this_ptr_field_u8": 2,
                "set_this_field_f32": 1,
                "init_this_fields_ret_this": 1,
                "init_this_fields_void": 1,
                "init_arg0_fields": 1,
                "set_global_u32": 1,
                "set_global_u8": 1,
                "set_global_const_u32": 1,
                "set_global_const_u8": 1,
                # Wave 3 families:
                "return_this_field_and_u8": 1,
                "return_arg0_field_u8": 1,
                "test_this_field_bool": 1,
                "branch_cmp_return_u8": 1,
                "return_arg0_field_u16": 1,
                "return_this_field_and_u32": 1,
                "return_this_field_add_imm": 1,
                "return_this_field_diff": 1,
                "return_this_field_diff_div": 1,
                "return_this_indexed_ptr": 1,
                "cmp_this_two_fields_bool": 1,
                "return_pure_expr_u32": 1,
                "branch_cmp_return_u32": 1,
                "chain2_this_ptr_field_u32": 1,
                "chain2_this_ptr_field_u8": 1,
                "null_check_chain_u32": 1,
                "eastl_deque_prev_ptr": 1,
                "set_this_field_u8": 1,
                "set_this_field_u16": 1,
                "bitop_this_field_const": 1,
                "add_this_field_u32": 1,
                "chain_this_ptr_set_u32": 1,
                "chain_this_ptr_set_f32": 1,
                "init_arg1_fields": 1,
                "eastl_fill_u32_loop": 1,
                "eastl_copy_u32_loop": 1,
                "eastl_copy_backward_u32_loop": 1,
                "branch_guard_mutate_this": 1,
                "branch_guard_mutate_arg0": 1,
                "set_global_f32": 1,
                # Wave 4A families:
                "return_this_indexed_field_u32": 1,
                "branch_ssa_return_u32": 1,
                "return_this_field_f32": 1,
                "return_arg0_field_f32": 1,
                "chain_this_ptr_field_f32": 1,
                "chain2_this_ptr_field_f32": 1,
                "eastl_bsearch_u32_loop": 1,
                "eastl_rbtree_find_u32": 1,
                "eastl_hashtable_find_u32": 1,
                "chain_this_ptr_set_u8": 1,
                "chain_this_ptr_set_const": 1,
                "mutate_this_ssa": 1,
                "mutate_arg0_ssa": 1,
                "eastl_uninit_copy_u32_loop": 1,
                "eastl_uninit_copy_out_u32_loop": 1,
                "eastl_uninit_fill_n_u32_loop": 1,
                "eastl_remove_copy_u32_loop": 1,
                "eastl_vector_erase_u32_loop": 1,
                "set_globals_multi": 1,
                "other": 1,
            }
            self.assertEqual(census["family_counts"], expected_counts)
            # Ensure every pre-Wave-18 family in AUTO_EMITTABLE_FAMILIES is exercised here
            # (Wave 18 families are verified in test_wave18_new_leaf_families_classify_emit_and_width_classify).
            wave18_fams = {
                "return_const_f32",
                "atomic_xadd_this_u32",
                "rep_movs_copy_struct",
                "leaf_cfg_read_u32",
                "leaf_cfg_read_u16",
                "leaf_cfg_read_u8",
                "leaf_cfg_read_f32",
                "leaf_cfg_mutate_this",
                "leaf_cfg_mutate_arg0",
                "leaf_cfg_mutate_chain",
                "leaf_cfg_mutate_globals",
            }
            for fam in bulk_leaf_recovery.AUTO_EMITTABLE_FAMILIES:
                if fam in wave18_fams:
                    continue
                self.assertGreaterEqual(census["family_counts"].get(fam, 0), 1, msg=f"missing {fam}")

            other_rows = [f for f in census["functions"] if f["family"] == "other"]
            self.assertEqual(len(other_rows), 1)
            self.assertEqual(other_rows[0]["mnemonic_signature"], "cpuid ; ret")

    def test_exclude_range_exclude_profile_and_offset_limit_sharding(self) -> None:
        pe_bytes, func_vas = build_synthetic_leaf_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_leaves.exe"
            pe_path.write_bytes(pe_bytes)

            # Exclude the first 5 functions [func_vas[0], func_vas[5])
            census_ex = bulk_leaf_recovery.scan_leaf_functions(
                pe_path, exclude_ranges=[(func_vas[0], func_vas[5])]
            )
            self.assertEqual(census_ex["total_candidates"], 84)
            self.assertEqual(census_ex["classified_functions"], 83)
            found_vas = {int(f["va"], 16) for f in census_ex["functions"]}
            for excluded_va in func_vas[:5]:
                self.assertNotIn(excluded_va, found_vas)

            # Sharding with --offset and --limit must yield disjoint regions.
            full_census = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            s0 = bulk_leaf_recovery.emit_declarative_profile(
                full_census,
                out_dir=tmp_path / "shard_0",
                profile_name="shard_0",
                offset=0,
                limit=25,
            )
            s1 = bulk_leaf_recovery.emit_declarative_profile(
                full_census,
                out_dir=tmp_path / "shard_1",
                profile_name="shard_1",
                offset=25,
                limit=25,
            )
            self.assertEqual(s0["function_count"], 25)
            self.assertEqual(s1["function_count"], 25)
            p0_path = tmp_path / "shard_0" / "profile.json"
            p1_path = tmp_path / "shard_1" / "profile.json"
            p0 = json.loads(p0_path.read_text(encoding="utf-8"))
            p1 = json.loads(p1_path.read_text(encoding="utf-8"))
            r0 = {v["start"] for v in p0["regions"].values()}
            r1 = {v["start"] for v in p1["regions"].values()}
            self.assertEqual(len(r0 & r1), 0)

            # Excluding both shard_0 and shard_1 via load_profile_region_vas must yield the remaining 19 functions.
            excluded = (
                bulk_leaf_recovery.load_profile_region_vas(p0_path)
                | bulk_leaf_recovery.load_profile_region_vas(p1_path)
            )
            s2 = bulk_leaf_recovery.emit_declarative_profile(
                full_census,
                out_dir=tmp_path / "shard_2",
                profile_name="shard_2",
                offset=0,
                limit=100,
                exclude_vas=excluded,
            )
            self.assertEqual(s2["function_count"], 38)
            p2 = json.loads((tmp_path / "shard_2" / "profile.json").read_text(encoding="utf-8"))
            r2 = {v["start"] for v in p2["regions"].values()}
            self.assertEqual(len(r2 & r0), 0)
            self.assertEqual(len(r2 & r1), 0)
            self.assertEqual(len(r0 | r1 | r2), 88)

            with self.assertRaises(ValueError):
                bulk_leaf_recovery.emit_declarative_profile(
                    full_census, out_dir=tmp_path / "bad_off", profile_name="bad_off", offset=-1
                )
            with self.assertRaises(ValueError):
                bulk_leaf_recovery.emit_declarative_profile(
                    full_census, out_dir=tmp_path / "bad_lim", profile_name="bad_lim", limit=0
                )
            with self.assertRaises(ValueError):
                bulk_leaf_recovery.parse_range("0x2000:0x1000")

    def test_cli_emit_profile_emulates_and_passes_width_classifier(self) -> None:
        pe_bytes, _func_vas = build_synthetic_leaf_pe32()
        script_path = SRC_RECON_DIR / "bulk_leaf_recovery.py"
        runner_path = SRC_RECON_DIR / "run_profile.py"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_leaves.exe"
            pe_path.write_bytes(pe_bytes)
            census_path = tmp_path / "census.json"
            profile_dir = tmp_path / "synth_leaves_0"
            profile_ex_dir = tmp_path / "synth_leaves_1"
            emu_out = tmp_path / "emu_out"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--pe",
                    str(pe_path),
                    "--census",
                    str(census_path),
                    "--emit-profile",
                    str(profile_dir),
                    "--name",
                    "synth_leaves_0",
                    "--offset",
                    "0",
                    "--limit",
                    "100",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
            self.assertTrue(census_path.is_file())

            hpp_path = profile_dir / "synth_leaves_0.hpp"
            cpp_path = profile_dir / "synth_leaves_0.cpp"
            fix_path = profile_dir / "fixture_entry.cpp"
            prof_path = profile_dir / "profile.json"
            for f in (hpp_path, cpp_path, fix_path, prof_path):
                self.assertTrue(f.is_file(), msg=f"missing {f}")

            hpp_text = hpp_path.read_text(encoding="utf-8")
            fix_text = fix_path.read_text(encoding="utf-8")
            self.assertIn("struct SynthLeaves0Object {", hpp_text)
            self.assertIn("struct SynthLeaves0ChainHost {", hpp_text)
            self.assertIn("volatile std::uint8_t*", fix_text)

            # Test CLI --exclude-profile excludes all VAs from a 10-function seed shard cleanly.
            seed_dir = tmp_path / "seed_shard"
            proc_seed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--pe",
                    str(pe_path),
                    "--emit-profile",
                    str(seed_dir),
                    "--name",
                    "seed_shard",
                    "--offset",
                    "0",
                    "--limit",
                    "10",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_seed.returncode, 0, msg=proc_seed.stderr)
            proc_ex = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--pe",
                    str(pe_path),
                    "--exclude-profile",
                    str(seed_dir / "profile.json"),
                    "--emit-profile",
                    str(profile_ex_dir),
                    "--name",
                    "synth_leaves_1",
                    "--offset",
                    "0",
                    "--limit",
                    "100",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ex.returncode, 0, msg=proc_ex.stderr)
            seed_prof = json.loads((seed_dir / "profile.json").read_text(encoding="utf-8"))
            ex_prof = json.loads((profile_ex_dir / "profile.json").read_text(encoding="utf-8"))
            self.assertEqual(len(seed_prof["regions"]), 10)
            self.assertEqual(len(ex_prof["regions"]), 78)
            self.assertEqual(
                len(
                    {v["start"] for v in seed_prof["regions"].values()}
                    & {v["start"] for v in ex_prof["regions"].values()}
                ),
                0,
            )

            # Width classification must report 0 unknown fields and 0 unknown params/returns.
            report = classify_widths.classify_files([hpp_path])
            self.assertEqual(report["summary"]["field_counts"].get("unknown", 0), 0)
            self.assertEqual(report["summary"]["param_and_return_counts"].get("unknown", 0), 0)
            self.assertEqual(report["summary"]["function_count"], 88)

            # Unicorn emulation via run_profile.py --emulate-only must succeed cleanly.
            emu_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(runner_path),
                    "--profile",
                    str(prof_path),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(emu_out),
                    "--emulate-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                emu_proc.returncode,
                0,
                msg=f"stderr={emu_proc.stderr}\nstdout={emu_proc.stdout}",
            )
            emu_data = json.loads((emu_out / "emulation.json").read_text(encoding="utf-8"))
            self.assertEqual(len(emu_data["scenarios"]), 3)
            prof_data = json.loads(prof_path.read_text(encoding="utf-8"))
            expected_extract_len = sum(int(item.get("count", 1)) for item in prof_data["extract"])
            for sc in emu_data["scenarios"]:
                self.assertEqual(len(sc), expected_extract_len)
            self.assertNotEqual(emu_data["scenarios"][0], emu_data["scenarios"][1])
            # Last 4 extracted global words: set_global_const_u32 (0x11223344), set_global_const_u8 (byte 1 = 0x7f),
            # and set_globals_multi (arg0, 0x22334455).
            for sc in emu_data["scenarios"]:
                self.assertEqual(sc[-4], 0x11223344)
                self.assertEqual((sc[-3] >> 8) & 0xFF, 0x7F)
                self.assertEqual(sc[-1], 0x22334455)

    def test_rdata_vtable_function_pointer_discovery(self) -> None:
        """Full-index scan discovers .rdata vtable-only leaf methods while filtering jump-table/mid-insn pointers."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x1000
        rdata_size = 0x200

        text = bytearray(b"\xCC" * text_size)
        # 1. Direct call target at 0x00401200: xor eax, eax ; ret (return_zero)
        va_call = image_base + 0x1200
        text[0x200:0x203] = b"\x31\xc0\xc3"
        rel32 = va_call - (image_base + 0x1000 + 5)
        text[0] = 0xE8
        struct.pack_into("<i", text, 1, rel32)
        text[5] = 0xC3

        # 2. Three vtable-only functions (no call rel32 targets them):
        #    0x00401280: mov eax, 0x11223344 ; ret (return_const_i32, e.g. RTTI getType)
        va_vt0 = image_base + 0x1280
        text[0x280:0x286] = b"\xb8\x44\x33\x22\x11\xc3"
        #    0x00401300: mov eax, [ecx+0xc] ; ret (return_this_field_u32)
        va_vt1 = image_base + 0x1300
        text[0x300:0x304] = b"\x8b\x41\x0c\xc3"
        #    0x00401380: ret 4 (nop_ret, preceded by 0x90)
        va_vt2 = image_base + 0x1380
        text[0x37F] = 0x90
        text[0x380:0x383] = b"\xc2\x04\x00"

        # 3. False-positive pointers that MUST be rejected:
        #    - Unaligned jump-table label at 0x00401403
        va_jtab = image_base + 0x1403
        text[0x403:0x406] = b"\x31\xc0\xc3"
        #    - 16-byte aligned mid-instruction address at 0x00401480 preceded by non-boundary byte 0x01
        va_mid = image_base + 0x1480
        text[0x47F] = 0x01
        text[0x480:0x483] = b"\x31\xc0\xc3"

        rdata = bytearray(rdata_size)
        for idx, ptr in enumerate((va_vt0, va_vt1, va_vt2, va_vt0, va_jtab, va_mid, 0x00000000)):
            struct.pack_into("<I", rdata, idx * 4, ptr)

        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        pe_sig = b"PE\x00\x00"
        coff = struct.pack("<HHIIIHH", 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B, 14, 0, text_size, rdata_size, 0,
            0x1000, 0x1000, 0x2000, image_base, sec_align, file_align,
            6, 0, 0, 0, 6, 0, 0, 0x3000, file_align, 0, 3, 0,
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack(
                "<8sIIIIIIHHI",
                name.ljust(8, b"\x00")[:8], vsize, rva, raw_size, raw_ptr, 0, 0, 0, 0, chars,
            )

        sec_headers = (
            section_hdr(b".text", text_size, 0x1000, text_size, 0x200, 0x60000020)
            + section_hdr(b".rdata", rdata_size, 0x2000, rdata_size, 0x200 + text_size, 0x40000040)
        )
        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        headers.extend(b"\x00" * (file_align - len(headers)))
        pe_bytes = bytes(headers + text + rdata)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_vtable_leaves.exe"
            pe_path.write_bytes(pe_bytes)

            # Default (calls-only) mode only sees the single `call rel32` target.
            c_calls = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            self.assertEqual(c_calls["total_candidates"], 1)
            self.assertEqual([f["va"] for f in c_calls["functions"]], [bulk_leaf_recovery.hex32(va_call)])

            # Full-index vtable mode sees all 4 valid functions and rejects jump-table / mid-insn labels.
            c_full = bulk_leaf_recovery.scan_leaf_functions(pe_path, include_vtables=True)
            self.assertEqual(c_full["total_candidates"], 4)
            self.assertEqual(c_full["classified_functions"], 4)
            by_va = {int(f["va"], 16): f for f in c_full["functions"]}
            self.assertEqual(set(by_va), {va_call, va_vt0, va_vt1, va_vt2})
            self.assertNotIn(va_jtab, by_va)
            self.assertNotIn(va_mid, by_va)
            self.assertEqual(by_va[va_vt0]["family"], "return_const_i32")
            self.assertEqual(by_va[va_vt0]["vtable_ref_count"], 2)
            self.assertEqual(by_va[va_vt0]["callsite_count"], 0)
            self.assertEqual(by_va[va_vt1]["family"], "return_this_field_u32")
            self.assertEqual(by_va[va_vt2]["family"], "nop_ret")

            # CLI --scan-mode full + --exclude-profiles-dir round-trip.
            script_path = SRC_RECON_DIR / "bulk_leaf_recovery.py"
            profiles_root = tmp_path / "profiles"
            out_prof = profiles_root / "vtable_leaves_0"
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(script_path),
                    "--pe", str(pe_path),
                    "--scan-mode", "full",
                    "--emit-profile", str(out_prof),
                    "--name", "vtable_leaves_0",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            prof_data = json.loads((out_prof / "profile.json").read_text(encoding="utf-8"))
            self.assertEqual(len(prof_data["regions"]), 4)

            # Re-scanning with --exclude-profiles-dir must leave 0 candidates.
            census_after = tmp_path / "after.json"
            proc2 = subprocess.run(
                [
                    sys.executable, "-B", str(script_path),
                    "--pe", str(pe_path),
                    "--scan-mode", "full",
                    "--exclude-profiles-dir", str(profiles_root),
                    "--census", str(census_after),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc2.returncode, 0, msg=proc2.stderr)
            after_data = json.loads(census_after.read_text(encoding="utf-8"))
            self.assertEqual(after_data["total_candidates"], 0)

    def test_priority_vas_json_and_txt_ordering(self) -> None:
        """--priority-vas prioritizes matching VAs at the front of emitted shards (.json and .txt)."""
        pe_bytes, func_vas = build_synthetic_leaf_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_prio.exe"
            pe_path.write_bytes(pe_bytes)
            census = bulk_leaf_recovery.scan_leaf_functions(pe_path)

            # Pick 3 functions near the end of the PE (indices 70, 50, 80) as hot priorities.
            prio_list = [func_vas[70], func_vas[50], func_vas[80]]
            prio_json = tmp_path / "hot_priority.json"
            prio_json.write_text(
                json.dumps(
                    {
                        "schema": "win2win.hot-path-priority.v1",
                        "total_candidate_vas": 3,
                        "emitted_vas": 3,
                        "priority_vas": [
                            {"va": bulk_leaf_recovery.hex32(va), "score": 100 - i}
                            for i, va in enumerate(prio_list)
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            loaded_json = bulk_leaf_recovery.load_priority_vas(prio_json)
            self.assertEqual(loaded_json, prio_list)

            # Also verify .txt format with comments, blank lines, and bare hex.
            prio_txt = tmp_path / "hot_priority.txt"
            prio_txt.write_text(
                "\n".join(
                    [
                        "# Hot VAs from Stalker trace",
                        f"  {bulk_leaf_recovery.hex32(prio_list[0])}  # hottest",
                        "",
                        f"{prio_list[1]:08x}",
                        bulk_leaf_recovery.hex32(prio_list[2]),
                        bulk_leaf_recovery.hex32(prio_list[0]),  # duplicate ignored
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            loaded_txt = bulk_leaf_recovery.load_priority_vas(prio_txt)
            self.assertEqual(loaded_txt, prio_list)

            # Emit a 5-function shard with --priority-vas via CLI: all 3 priority VAs must land in it!
            script_path = SRC_RECON_DIR / "bulk_leaf_recovery.py"
            out_dir = tmp_path / "prio_shard_0"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--pe",
                    str(pe_path),
                    "--priority-vas",
                    str(prio_json),
                    "--emit-profile",
                    str(out_dir),
                    "--name",
                    "prio_shard_0",
                    "--limit",
                    "5",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            prof_data = json.loads((out_dir / "profile.json").read_text(encoding="utf-8"))
            emitted_vas = {int(r["start"], 16) for r in prof_data["regions"].values()}
            self.assertEqual(len(emitted_vas), 5)
            for pva in prio_list:
                self.assertIn(pva, emitted_vas)

            # Direct emit_declarative_profile reports priority_matched_count == 3.
            out_dir2 = tmp_path / "prio_shard_1"
            summary = bulk_leaf_recovery.emit_declarative_profile(
                census,
                out_dir=out_dir2,
                profile_name="prio_shard_1",
                limit=5,
                priority_vas=loaded_txt,
            )
            self.assertEqual(summary["priority_matched_count"], 3)

    def test_wave18_new_leaf_families_classify_emit_and_width_classify(self) -> None:
        """All Wave 18 new pure-leaf families classify, emit clean C++, pass width classifier, and emulate."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        data_va = image_base + 0x3000

        funcs_code: list[tuple[str, bytes]] = [
            # 0: return_const_f32 (fld1 ; ret)
            ("return_const_f32", b"\xd9\xe8\xc3"),
            # 1: return_const_f32 (fldz ; ret 4)
            ("return_const_f32", b"\xd9\xee\xc2\x04\x00"),
            # 2: return_const_i32 (or eax, -1 ; ret)
            ("return_const_i32", b"\x83\xc8\xff\xc3"),
            # 3: atomic_xadd_this_u32 (add ecx, 4; mov eax, 1; lock xadd [ecx], eax; inc eax; ret)
            ("atomic_xadd_this_u32", b"\x83\xc1\x04\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x01\x40\xc3"),
            # 4: rep_movs_copy_struct (push esi; mov esi, [esp+8]; push edi; lea edi, [ecx+8]; mov ecx, 4; rep movsd; pop edi; pop esi; ret 4)
            ("rep_movs_copy_struct", b"\x56\x8b\x74\x24\x08\x57\x8d\x79\x08\xb9\x04\x00\x00\x00\xf3\xa5\x5f\x5e\xc2\x04\x00"),
            # 5: leaf_cfg_read_u32 (push ebx; mov eax, [ecx+4]; mov ebx, [ecx+8]; cmp eax, ebx; cmovg eax, ebx; pop ebx; ret)
            ("leaf_cfg_read_u32", b"\x53\x8b\x41\x04\x8b\x59\x08\x39\xd8\x0f\x4f\xc3\x5b\xc3"),
            # 6: leaf_cfg_read_u8 (cmp dword ptr [ecx+4], 0; setne al; ret)
            ("leaf_cfg_read_u8", b"\x83\x79\x04\x00\x0f\x95\xc0\xc3"),
            # 7: leaf_cfg_read_u16 (mov ax, 0x64; ret)
            ("leaf_cfg_read_u16", b"\x66\xb8\x64\x00\xc3"),
            # 8: leaf_cfg_read_f32 (mov eax, [esp+4]; fld dword ptr [eax]; fld dword ptr [eax+4]; fcompi st(1); fstp st(0); jbe +4; fld dword ptr [eax]; ret; fld dword ptr [eax+4]; ret)
            ("leaf_cfg_read_f32", b"\x8b\x44\x24\x04\xd9\x00\xd9\x40\x04\xdf\xf1\xdd\xd8\x76\x03\xd9\x00\xc3\xd9\x40\x04\xc3"),
            # 9: leaf_cfg_mutate_this (movss xmm0, [esp+4]; xorps xmm1, xmm1; ucomiss xmm0, xmm1; jae +3; movaps xmm0, xmm1; movss [ecx+8], xmm0; ret 4)
            ("leaf_cfg_mutate_this", b"\xf3\x0f\x10\x44\x24\x04\x0f\x57\xc9\x0f\x2e\xc1\x73\x03\x0f\x28\xc1\xf3\x0f\x11\x41\x08\xc2\x04\x00"),
            # 10: leaf_cfg_mutate_arg0 (push esi; mov esi, [esp+8]; mov eax, [ecx+4]; cmp eax, 10; cmovg eax, [ecx+8]; mov [esi+8], eax; mov eax, esi; pop esi; ret 4)
            ("leaf_cfg_mutate_arg0", b"\x56\x8b\x74\x24\x08\x8b\x41\x04\x83\xf8\x0a\x0f\x4f\x41\x08\x89\x46\x08\x89\xf0\x5e\xc2\x04\x00"),
            # 11: leaf_cfg_mutate_chain (push esi; mov esi, [ecx+4]; mov eax, [esp+8]; add [esi+8], eax; pop esi; ret 4)
            ("leaf_cfg_mutate_chain", b"\x56\x8b\x71\x04\x8b\x44\x24\x08\x01\x46\x08\x5e\xc2\x04\x00"),
            # 12: leaf_cfg_mutate_globals (cmp dword ptr [data_va+0x10], 0; jne +10; mov dword ptr [data_va+0x10], 1; mov eax, 1; ret)
            (
                "leaf_cfg_mutate_globals",
                b"\x83\x3d"
                + struct.pack("<I", data_va + 0x10)
                + b"\x00\x75\x0a\xc7\x05"
                + struct.pack("<II", data_va + 0x10, 1)
                + b"\xb8\x01\x00\x00\x00\xc3",
            ),
        ]

        text_size = 0x2000
        data_size = 0x1000
        text = bytearray(b"\x90" * text_size)
        func_vas: list[int] = []
        for idx, (_, code) in enumerate(funcs_code):
            off = 0x200 + idx * 0x80
            text[off : off + len(code)] = code
            text[off + len(code)] = 0xCC
            func_vas.append(image_base + 0x1000 + off)
        cursor = 0
        for target_va in func_vas:
            caller_next_va = image_base + 0x1000 + cursor + 5
            rel32 = (target_va - caller_next_va) & 0xFFFFFFFF
            text[cursor] = 0xE8
            struct.pack_into("<I", text, cursor + 1, rel32)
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

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_wave18_leaves.exe"
            pe_path.write_bytes(pe_bytes)
            census = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            self.assertEqual(census["total_candidates"], len(funcs_code))
            self.assertEqual(census["classified_functions"], len(funcs_code))
            by_va = {int(f["va"], 16): f["family"] for f in census["functions"]}
            for va, (expected_fam, _) in zip(func_vas, funcs_code):
                self.assertEqual(by_va[va], expected_fam, msg=f"VA {hex(va)} mismatch")

            out_dir = tmp_path / "wave18_test_prof"
            summary = bulk_leaf_recovery.emit_declarative_profile(
                census,
                out_dir=out_dir,
                profile_name="wave18_test_prof",
            )
            self.assertEqual(summary["function_count"], len(funcs_code))

            # Verify width classification has 0 unknown fields.
            report = classify_widths.classify_files([out_dir / "wave18_test_prof.hpp"])
            self.assertEqual(report["summary"]["field_counts"]["unknown"], 0)

            # Verify Unicorn emulation of all emitted scenarios succeeds cleanly.
            run_profile_script = SRC_RECON_DIR / "run_profile.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(run_profile_script),
                    "--profile",
                    str(out_dir / "profile.json"),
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
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

    def test_wave21b_loop_fpu_sse2_atomic_leaf_lifting(self) -> None:
        """Wave 21B FPU arith, SSE2 double/vector, integer mul/bsr/lock, multi-out-arg, and bounded/null-term loops."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x2000
        data_size = 0x200

        funcs_code: list[tuple[str, bytes]] = [
            # 0: x87 FPU arithmetic (fld + fmul + fadd + fstp) -> leaf_cfg_read_f32
            (
                "leaf_cfg_read_f32",
                b"\xd9\x41\x04\xd8\x49\x08\xd8\x41\x0c\xc3",  # fld [ecx+4]; fmul [ecx+8]; fadd [ecx+0xc]; ret
            ),
            # 1: SSE2 scalar double (movsd + addsd + mulsd + movsd store) -> leaf_cfg_mutate_this
            (
                "leaf_cfg_mutate_this",
                b"\xf2\x0f\x10\x41\x08\xf2\x0f\x58\x41\x10\xf2\x0f\x59\x41\x18\xf2\x0f\x11\x41\x08\xc3",
            ),
            # 2: SSE vector unpcklps + movmskps -> leaf_cfg_read_u32
            (
                "leaf_cfg_read_u32",
                b"\x0f\x10\x01\x0f\x10\x49\x10\x0f\x14\xc1\x0f\x50\xc0\xc3",  # movups xmm0,[ecx]; movups xmm1,[ecx+16]; unpcklps xmm0,xmm1; movmskps eax,xmm0; ret
            ),
            # 3: Integer mul + bsr -> leaf_cfg_read_u32
            (
                "leaf_cfg_read_u32",
                b"\x8b\x41\x04\xf7\x61\x08\x0f\xbd\xc2\xc3",  # mov eax,[ecx+4]; mul dword ptr [ecx+8]; bsr eax,edx; ret
            ),
            # 4: lock xadd on arg0 -> leaf_cfg_mutate_arg0
            (
                "leaf_cfg_mutate_arg0",
                b"\x8b\x4c\x24\x04\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x41\x04\xc2\x04\x00",  # mov ecx,[esp+4]; mov eax,1; lock xadd [ecx+4],eax; ret 4
            ),
            # 5: Multi-out-arg (writes both arg0 and arg1) -> leaf_cfg_mutate_arg0
            (
                "leaf_cfg_mutate_arg0",
                b"\x8b\x41\x04\x8b\x54\x24\x04\x89\x02\x8b\x41\x08\x8b\x4c\x24\x08\x89\x01\xc2\x08\x00",
            ),
            # 6: Bounded counted loop with sliding pointer + lea ebx,[ebx] alignment NOP -> leaf_cfg_mutate_this
            (
                "leaf_cfg_mutate_this",
                b"\x8d\x41\x04\xb9\x03\x00\x00\x00\x8d\x1b\xc6\x00\x00\x83\xc0\x04\x83\xe9\x01\x75\xf5\xc3",
            ),
            # 7: Null-terminated forward-scanning loop (strlen-like on this) -> leaf_cfg_read_u32
            (
                "leaf_cfg_read_u32",
                b"\x31\xc0\x39\x01\x74\x0b\x83\xc1\x04\x83\xc0\x01\x83\x39\x00\x75\xf5\xc3",
            ),
        ]

        text = bytearray(b"\x90" * text_size)
        func_vas: list[int] = []
        for idx, (_fam, code) in enumerate(funcs_code):
            off = 0x200 + idx * 0x80
            text[off : off + len(code)] = code
            text[off + len(code)] = 0xCC
            func_vas.append(image_base + 0x1000 + off)

        cursor = 0
        for target_va in func_vas:
            caller_next_va = image_base + 0x1000 + cursor + 5
            rel32 = target_va - caller_next_va
            text[cursor] = 0xE8
            struct.pack_into("<i", text, cursor + 1, rel32)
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

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_wave21b_leaves.exe"
            pe_path.write_bytes(pe_bytes)
            census = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            self.assertEqual(census["total_candidates"], len(funcs_code))
            self.assertEqual(census["classified_functions"], len(funcs_code))
            by_va = {int(f["va"], 16): f for f in census["functions"]}
            for va, (expected_fam, _) in zip(func_vas, funcs_code):
                self.assertEqual(by_va[va]["family"], expected_fam, msg=f"VA {hex(va)} mismatch")
            self.assertTrue(by_va[func_vas[6]].get("has_backedge"))
            self.assertTrue(by_va[func_vas[7]].get("has_backedge"))
            self.assertTrue(by_va[func_vas[7]].get("needs_zero_sentinel"))
            self.assertEqual(by_va[func_vas[5]].get("mut_arg_indices"), [0, 1])

            out_dir = tmp_path / "wave21b_test_prof"
            summary = bulk_leaf_recovery.emit_declarative_profile(
                census,
                out_dir=out_dir,
                profile_name="wave21b_test_prof",
            )
            self.assertEqual(summary["function_count"], len(funcs_code))

            report = classify_widths.classify_files([out_dir / "wave21b_test_prof.hpp"])
            self.assertEqual(report["summary"]["field_counts"]["unknown"], 0)

            run_profile_script = SRC_RECON_DIR / "run_profile.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(run_profile_script),
                    "--profile",
                    str(out_dir / "profile.json"),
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
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

    def test_wave26b_chain2_range_loop_rep_neg_ecx_and_bounded_idx(self) -> None:
        """Wave 26B chain2/arg_chain2, arg_chain write, 2-ptr range loop, CFG rep movs/stos, neg ecx, bounded vec3 idx."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x2000
        data_size = 0x200

        funcs_code: list[tuple[str, bytes]] = [
            # 0: 2-level pointer chain with null check in CFG -> leaf_cfg_read_u32 (chain2_ptr1_offset=4, chain2_ptr2_offset=8)
            (
                "leaf_cfg_read_u32",
                b"\x8b\x41\x04\x85\xc0\x74\x0a\x8b\x40\x08\x8b\x40\x0c\x83\xc0\x01\xc3\x31\xc0\xc3",
            ),
            # 1: 2-level pointer chain through arg0 -> leaf_cfg_read_u32 (arg_chain2_ptrs)
            (
                "leaf_cfg_read_u32",
                b"\x8b\x44\x24\x04\x8b\x40\x04\x8b\x40\x08\x8b\x40\x0c\xc2\x04\x00",
            ),
            # 2: Write through arg0 chain pointer -> leaf_cfg_mutate_arg0 (mut_arg_chain_idx=0)
            (
                "leaf_cfg_mutate_arg0",
                b"\x8b\x44\x24\x04\x8b\x48\x08\xc7\x41\x04\x34\x12\x00\x00\xc2\x04\x00",
            ),
            # 3: 2-pointer-range loop `for (p = begin; p != end; p += 4) sum += *p;` -> leaf_cfg_read_u32
            (
                "leaf_cfg_read_u32",
                b"\x8b\x4c\x24\x04\x8b\x54\x24\x08\x31\xc0\x39\xd1\x74\x09\x03\x01\x83\xc1\x04\x39\xd1\x75\xf7\xc2\x08\x00",
            ),
            # 4: `rep movsd` + conditional `rep stosd` inside general CFG -> leaf_cfg_mutate_this
            (
                "leaf_cfg_mutate_this",
                b"\x56\x57\x8b\x74\x24\x0c\x8b\xf9\xb9\x04\x00\x00\x00\xf3\xa5\x83\x7c\x24\x10\x00\x74\x09\xb9\x02\x00\x00\x00\x31\xc0\xf3\xab\x5f\x5e\xc2\x08\x00",
            ),
            # 5: Negative ecx offset getter (`[ecx - 0x48] + [ecx - 0x44]`) -> leaf_cfg_read_u32 (this_base_pad=0x48)
            (
                "leaf_cfg_read_u32",
                b"\x8b\x41\xb8\x03\x41\xbc\xc3",
            ),
            # 6: Bounded scalar vec3 indexing (`lea eax, [eax+eax*2]; mov eax, [ecx+eax*4]`) -> leaf_cfg_read_u32
            (
                "leaf_cfg_read_u32",
                b"\x8b\x44\x24\x04\x8d\x04\x40\x8b\x04\x81\xc2\x04\x00",
            ),
        ]

        text = bytearray(b"\x90" * text_size)
        func_vas: list[int] = []
        for idx, (_fam, code) in enumerate(funcs_code):
            off = 0x200 + idx * 0x80
            text[off : off + len(code)] = code
            text[off + len(code)] = 0xCC
            func_vas.append(image_base + 0x1000 + off)

        cursor = 0
        for target_va in func_vas:
            caller_next_va = image_base + 0x1000 + cursor + 5
            rel32 = target_va - caller_next_va
            text[cursor] = 0xE8
            struct.pack_into("<i", text, cursor + 1, rel32)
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

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_wave26b_leaves.exe"
            pe_path.write_bytes(pe_bytes)
            census = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            self.assertEqual(census["total_candidates"], len(funcs_code))
            self.assertEqual(census["classified_functions"], len(funcs_code))
            by_va = {int(f["va"], 16): f for f in census["functions"]}
            for va, (expected_fam, _) in zip(func_vas, funcs_code):
                self.assertEqual(by_va[va]["family"], expected_fam, msg=f"VA {hex(va)} mismatch")
            self.assertEqual(by_va[func_vas[0]].get("chain2_ptr1_offset"), 4)
            self.assertEqual(by_va[func_vas[0]].get("chain2_ptr2_offset"), 8)
            self.assertEqual(by_va[func_vas[1]].get("arg_chain2_ptrs"), {"0": [4, 8]})
            self.assertEqual(by_va[func_vas[2]].get("mut_arg_chain_idx"), 0)
            self.assertEqual(by_va[func_vas[3]].get("arg_range_ends"), {"1": [0, 12]})
            self.assertEqual(by_va[func_vas[5]].get("this_base_pad"), 0x48)
            self.assertEqual(by_va[func_vas[6]].get("bounded_args"), [0])

            out_dir = tmp_path / "wave26b_test_prof"
            summary = bulk_leaf_recovery.emit_declarative_profile(
                census,
                out_dir=out_dir,
                profile_name="wave26b_test_prof",
            )
            self.assertEqual(summary["function_count"], len(funcs_code))

            report = classify_widths.classify_files([out_dir / "wave26b_test_prof.hpp"])
            self.assertEqual(report["summary"]["field_counts"]["unknown"], 0)

            run_profile_script = SRC_RECON_DIR / "run_profile.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(run_profile_script),
                    "--profile",
                    str(out_dir / "profile.json"),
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
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

    def test_wave27c_custom_cc_neg_arg_sse_math_and_cfg_expansions(self) -> None:
        """Wave 27C custom-CC reg args, negative [arg-k], SSE sqrtss/rsqrtss/rcpss/andnps/movlps, local_ptr, global_ptr, deferred null-check, and acyclic epilogue jump."""
        image_base = 0x00400000
        sec_align = 0x1000
        file_align = 0x200
        text_size = 0x2000
        data_size = 0x200
        data_va = image_base + 0x3000

        funcs_code: list[tuple[str, bytes]] = [
            # 0: Custom-CC fastcall: edx scalar added to [ecx+4] -> leaf_cfg_mutate_this with reg_args
            (
                "leaf_cfg_mutate_this",
                b"\x01\x51\x04\xc3",  # add [ecx+4], edx; ret
            ),
            # 1: Custom-CC LTCG incoming pointer in esi -> leaf_cfg_read_u32 with reg_args
            (
                "leaf_cfg_read_u32",
                b"\x8b\x46\x08\x03\x41\x04\xc3",  # mov eax, [esi+8]; add eax, [ecx+4]; ret
            ),
            # 2: Negative [arg0 - 4] offset -> leaf_cfg_read_u32 with arg_base_pads
            (
                "leaf_cfg_read_u32",
                b"\x8b\x44\x24\x04\x8b\x40\xfc\xc2\x04\x00",  # mov eax, [esp+4]; mov eax, [eax-4]; ret 4
            ),
            # 3: SSE sqrtss + rsqrtss + rcpss + andnps + movlps -> leaf_cfg_mutate_this
            (
                "leaf_cfg_mutate_this",
                (
                    b"\xf3\x0f\x51\x41\x04"      # sqrtss xmm0, [ecx+4]
                    b"\xf3\x0f\x52\x49\x08"      # rsqrtss xmm1, [ecx+8]
                    b"\xf3\x0f\x53\x51\x0c"      # rcpss xmm2, [ecx+0xc]
                    b"\xf3\x0f\x58\xc1"          # addss xmm0, xmm1
                    b"\xf3\x0f\x58\xc2"          # addss xmm0, xmm2
                    b"\x0f\x55\xc1"              # andnps xmm0, xmm1
                    b"\x0f\x12\x49\x10"          # movlps xmm1, [ecx+0x10]
                    b"\x0f\x13\x41\x18"          # movlps [ecx+0x18], xmm0
                    b"\xc3"                      # ret
                ),
            ),
            # 4: lea eax, [esp] local_ptr write+read -> leaf_cfg_read_u32
            (
                "leaf_cfg_read_u32",
                (
                    b"\x83\xec\x08"              # sub esp, 8
                    b"\x8d\x04\x24"              # lea eax, [esp]
                    b"\x8b\x51\x04"              # mov edx, [ecx+4]
                    b"\x89\x10"                  # mov [eax], edx
                    b"\x8b\x00"                  # mov eax, [eax]
                    b"\x83\xc4\x08"              # add esp, 8
                    b"\xc3"                      # ret
                ),
            ),
            # 5: Deferred pointer null-check (`mov eax, [esp+4]; test eax, eax; je +9; mov eax, [eax+4]; add eax, [ecx+8]; ret 4; xor eax, eax; ret 4`)
            (
                "leaf_cfg_read_u32",
                (
                    b"\x8b\x44\x24\x04"          # mov eax, [esp+4]
                    b"\x85\xc0"                  # test eax, eax
                    b"\x74\x09"                  # je +9
                    b"\x8b\x40\x04"              # mov eax, [eax+4]
                    b"\x03\x41\x08"              # add eax, [ecx+8]
                    b"\xc2\x04\x00"              # ret 4
                    b"\x31\xc0"                  # xor eax, eax
                    b"\xc2\x04\x00"              # ret 4
                ),
            ),
            # 6: global_ptr via `mov ecx, data_va; lock xadd [ecx], eax; ret` -> leaf_cfg_mutate_globals
            (
                "leaf_cfg_mutate_globals",
                (
                    b"\x8b\x44\x24\x04"          # mov eax, [esp+4]
                    b"\xb9" + struct.pack("<I", data_va + 0x10)
                    + b"\xf0\x0f\xc1\x01"        # lock xadd [ecx], eax
                    b"\xc3"                      # ret
                ),
            ),
            # 7: Acyclic backward jump to shared epilogue + `lea esp, [esp]` alignment NOP -> leaf_cfg_mutate_this
            (
                "leaf_cfg_mutate_this",
                (
                    b"\x83\x79\x04\x00"          # cmp dword ptr [ecx+4], 0
                    b"\x74\x0b"                  # je +11 (to second branch)
                    b"\x8d\x24\x24"              # lea esp, [esp] (alignment NOP)
                    b"\xc7\x41\x08\x01\x00\x00\x00"  # mov dword ptr [ecx+8], 1
                    b"\xc3"                      # ret
                    b"\x83\x79\x0c\x00"          # cmp dword ptr [ecx+0xc], 0
                    b"\x75\xf2"                  # jne -14 (backward jump to mov [ecx+8], 1; ret)
                    b"\xc7\x41\x08\x02\x00\x00\x00"  # mov dword ptr [ecx+8], 2
                    b"\xc3"                      # ret
                ),
            ),
        ]

        text = bytearray(b"\x90" * text_size)
        func_vas: list[int] = []
        for idx, (_fam, code) in enumerate(funcs_code):
            off = 0x200 + idx * 0x80
            text[off : off + len(code)] = code
            text[off + len(code)] = 0xCC
            func_vas.append(image_base + 0x1000 + off)

        cursor = 0
        for target_va in func_vas:
            caller_next_va = image_base + 0x1000 + cursor + 5
            rel32 = target_va - caller_next_va
            text[cursor] = 0xE8
            struct.pack_into("<i", text, cursor + 1, rel32)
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

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_wave27c_leaves.exe"
            pe_path.write_bytes(pe_bytes)
            census = bulk_leaf_recovery.scan_leaf_functions(pe_path)
            self.assertEqual(census["total_candidates"], len(funcs_code))
            self.assertEqual(census["classified_functions"], len(funcs_code))
            by_va = {int(f["va"], 16): f for f in census["functions"]}
            for va, (expected_fam, _) in zip(func_vas, funcs_code):
                self.assertEqual(by_va[va]["family"], expected_fam, msg=f"VA {hex(va)} mismatch")
            self.assertEqual(by_va[func_vas[0]].get("reg_args"), [["edx", 0]])
            self.assertEqual(by_va[func_vas[1]].get("reg_args"), [["esi", 0]])
            self.assertEqual(by_va[func_vas[2]].get("arg_base_pads"), {"0": 4})

            out_dir = tmp_path / "wave27c_test_prof"
            summary = bulk_leaf_recovery.emit_declarative_profile(
                census,
                out_dir=out_dir,
                profile_name="wave27c_test_prof",
            )
            self.assertEqual(summary["function_count"], len(funcs_code))

            report = classify_widths.classify_files([out_dir / "wave27c_test_prof.hpp"])
            self.assertEqual(report["summary"]["field_counts"]["unknown"], 0)

            run_profile_script = SRC_RECON_DIR / "run_profile.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(run_profile_script),
                    "--profile",
                    str(out_dir / "profile.json"),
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
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

    def test_parallel_workers_bit_exact_determinism(self) -> None:
        pe_bytes, _vas = build_synthetic_leaf_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synth_parallel_leaf.exe"
            pe_path.write_bytes(pe_bytes)

            c1 = bulk_leaf_recovery.scan_leaf_functions(pe_path, workers=1)
            c2 = bulk_leaf_recovery.scan_leaf_functions(pe_path, workers=2)
            c4 = bulk_leaf_recovery.scan_leaf_functions(pe_path, workers=4)

            s1 = json.dumps(c1, indent=2)
            self.assertEqual(s1, json.dumps(c2, indent=2))
            self.assertEqual(s1, json.dumps(c4, indent=2))
            self.assertGreater(c1["classified_functions"], 0)

            cv1 = bulk_leaf_recovery.scan_leaf_functions(pe_path, include_vtables=True, workers=1)
            cv4 = bulk_leaf_recovery.scan_leaf_functions(pe_path, include_vtables=True, workers=4)
            self.assertEqual(json.dumps(cv1, indent=2), json.dumps(cv4, indent=2))

            out1 = tmp_path / "leaf_w1.json"
            out2 = tmp_path / "leaf_w2.json"
            self.assertEqual(
                bulk_leaf_recovery.main(["--pe", str(pe_path), "--census", str(out1), "--workers", "1"]),
                0,
            )
            self.assertEqual(
                bulk_leaf_recovery.main(["--pe", str(pe_path), "--census", str(out2), "--workers", "2"]),
                0,
            )
            self.assertEqual(out1.read_bytes(), out2.read_bytes())


if __name__ == "__main__":
    unittest.main()
