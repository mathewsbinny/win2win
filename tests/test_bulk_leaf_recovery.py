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
    data_va = image_base + 0x2000  # 0x00402000 (.data)

    # 70 target functions at 0x28-byte intervals starting at RVA 0x1200 (VA 0x00401200):
    # Covers every single auto-emittable family (all 59) + EBP-frame normalization + `other`.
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
        b"\x53\x31\xc0\x5b\xc3",                              # 69: push ebx; xor eax,eax; pop ebx; ret (other)
    ]

    text_size = 0x1000
    text = bytearray(b"\x90" * text_size)

    # Place functions starting at offset 0x200 in .text (VA 0x00401200), 0x28 bytes apart
    func_vas: list[int] = []
    for idx, code in enumerate(funcs_code):
        off = 0x200 + idx * 0x28
        text[off : off + len(code)] = code
        func_vas.append(image_base + 0x1000 + off)

    # Emit direct `call rel32` (`0xE8`) instructions at offset 0x000 in .text
    # targeting every function above, plus one call to padding (0xCC) which must be filtered out.
    text[0xFF0] = 0xCC
    call_targets = [*func_vas, image_base + 0x1000 + 0xFF0]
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
        0x2000,
        image_base,
        sec_align,
        file_align,
        6, 0,
        0, 0,
        6, 0,
        0,
        0x3000,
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
        + section_hdr(b".data", file_align, 0x2000, file_align, 0x200 + text_size, 0xC0000040)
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
            self.assertEqual(census["total_candidates"], 70)
            self.assertEqual(census["classified_functions"], 69)
            self.assertEqual(census["auto_emittable_functions"], 69)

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
                "other": 1,
            }
            self.assertEqual(census["family_counts"], expected_counts)
            # Ensure every family in AUTO_EMITTABLE_FAMILIES is exercised
            for fam in bulk_leaf_recovery.AUTO_EMITTABLE_FAMILIES:
                self.assertGreaterEqual(census["family_counts"].get(fam, 0), 1, msg=f"missing {fam}")

            other_rows = [f for f in census["functions"] if f["family"] == "other"]
            self.assertEqual(len(other_rows), 1)
            self.assertEqual(other_rows[0]["mnemonic_signature"], "push ; xor ; pop ; ret")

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
            self.assertEqual(census_ex["total_candidates"], 65)
            self.assertEqual(census_ex["classified_functions"], 64)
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
            self.assertEqual(s2["function_count"], 19)
            p2 = json.loads((tmp_path / "shard_2" / "profile.json").read_text(encoding="utf-8"))
            r2 = {v["start"] for v in p2["regions"].values()}
            self.assertEqual(len(r2 & r0), 0)
            self.assertEqual(len(r2 & r1), 0)
            self.assertEqual(len(r0 | r1 | r2), 69)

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
            self.assertEqual(len(ex_prof["regions"]), 59)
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
            self.assertEqual(report["summary"]["function_count"], 69)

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
            # Last 2 extracted global words are set_global_const_u32 (0x11223344) and set_global_const_u8 (byte 1 = 0x7f).
            for sc in emu_data["scenarios"]:
                self.assertEqual(sc[-2], 0x11223344)
                self.assertEqual((sc[-1] >> 8) & 0xFF, 0x7F)


if __name__ == "__main__":
    unittest.main()
