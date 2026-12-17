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

    # 21 target functions at 0x10-byte intervals starting at RVA 0x1100 (VA 0x00401100):
    # Covers every single auto-emittable family (all 14) + `other`.
    funcs_code: list[bytes] = [
        b"\xc2\x08\x00",                                      # 0x00: ret 8 (nop_ret)
        b"\x31\xc0\xc3",                                      # 0x10: xor eax, eax ; ret (return_zero, 32-bit)
        b"\x30\xc0\xc2\x04\x00",                              # 0x20: xor al, al ; ret 4 (return_zero, 8-bit)
        b"\xb8\x78\x56\x34\x12\xc3",                          # 0x30: mov eax, 0x12345678 ; ret (return_const_i32)
        b"\xb0\x01\xc3",                                      # 0x40: mov al, 1 ; ret (return_bool_const)
        b"\x8b\x41\x0c\xc3",                                  # 0x50: mov eax, [ecx+0xc] ; ret (return_this_field_u32)
        b"\x8a\x41\x05\xc3",                                  # 0x60: mov al, [ecx+5] ; ret (return_this_field_u8)
        b"\x0f\xb6\x41\x09\xc3",                              # 0x70: movzx eax, byte ptr [ecx+9] ; ret (return_this_field_u8)
        b"\x66\x8b\x41\x06\xc3",                              # 0x80: mov ax, [ecx+6] ; ret (return_this_field_u16)
        b"\x0f\xb7\x41\x0a\xc3",                              # 0x90: movzx eax, word ptr [ecx+0xa] ; ret (return_this_field_u16)
        b"\x89\xc8\xc2\x04\x00",                              # 0xa0: mov eax, ecx ; ret 4 (return_this_offset, 0)
        b"\x8d\x41\x10\xc3",                                  # 0xb0: lea eax, [ecx+0x10] ; ret (return_this_offset, 0x10)
        b"\x8b\x44\x24\x04\x89\x41\x04\xc2\x04\x00",          # 0xc0: mov eax,[esp+4]; mov [ecx+4],eax; ret 4 (set_this_field_u32)
        b"\xc7\x41\x08\xef\xbe\xad\xde\xc3",                  # 0xd0: mov dword ptr [ecx+8], 0xdeadbeef ; ret (set_this_field_const_u32)
        b"\xc6\x41\x05\x42\xc3",                              # 0xe0: mov byte ptr [ecx+5], 0x42 ; ret (set_this_field_const_u8)
        b"\xff\x41\x04\xc3",                                  # 0xf0: inc dword ptr [ecx+4] ; ret (inc_dec_this_field_u32, +1)
        b"\xff\x49\x08\xc3",                                  # 0x100: dec dword ptr [ecx+8] ; ret (inc_dec_this_field_u32, -1)
        b"\x83\x41\x0c\x05\xc3",                              # 0x110: add dword ptr [ecx+0xc], 5 ; ret (inc_dec_this_field_u32, +5)
        b"\x83\x69\x10\x03\xc3",                              # 0x120: sub dword ptr [ecx+0x10], 3 ; ret (inc_dec_this_field_u32, -3)
        b"\x8b\x44\x24\x04\x8b\x40\x0c\xc3",                  # 0x130: mov eax,[esp+4]; mov eax,[eax+0xc]; ret (return_arg0_field_u32)
        b"\xa1" + struct.pack("<I", data_va + 0x10) + b"\xc3",# 0x140: mov eax, [0x00402010] ; ret (return_global_u32)
        b"\x55\x89\xe5\x5d\xc3",                              # 0x150: push ebp ; mov ebp, esp ; pop ebp ; ret (other)
    ]

    text_size = 0x400
    text = bytearray(b"\x90" * text_size)

    # Place functions starting at offset 0x100 in .text (VA 0x00401100)
    func_vas: list[int] = []
    for idx, code in enumerate(funcs_code):
        off = 0x100 + idx * 0x10
        text[off : off + len(code)] = code
        func_vas.append(image_base + 0x1000 + off)

    # Emit direct `call rel32` (`0xE8`) instructions at offset 0x000 in .text
    # targeting every function above, plus one call to padding (0xCC) which must be filtered out.
    text[0x3F0] = 0xCC
    call_targets = [*func_vas, image_base + 0x1000 + 0x3F0]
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
            self.assertEqual(census["total_candidates"], 22)
            self.assertEqual(census["classified_functions"], 21)
            self.assertEqual(census["auto_emittable_functions"], 21)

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
                "other": 1,
            }
            self.assertEqual(census["family_counts"], expected_counts)

            other_rows = [f for f in census["functions"] if f["family"] == "other"]
            self.assertEqual(len(other_rows), 1)
            self.assertEqual(other_rows[0]["mnemonic_signature"], "push ; mov ; pop ; ret")

    def test_exclude_range_and_offset_limit_sharding(self) -> None:
        pe_bytes, func_vas = build_synthetic_leaf_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_leaves.exe"
            pe_path.write_bytes(pe_bytes)

            # Exclude the first 5 functions [func_vas[0], func_vas[5])
            census_ex = bulk_leaf_recovery.scan_leaf_functions(
                pe_path, exclude_ranges=[(func_vas[0], func_vas[5])]
            )
            self.assertEqual(census_ex["total_candidates"], 17)
            self.assertEqual(census_ex["classified_functions"], 16)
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
                limit=10,
            )
            s1 = bulk_leaf_recovery.emit_declarative_profile(
                full_census,
                out_dir=tmp_path / "shard_1",
                profile_name="shard_1",
                offset=10,
                limit=10,
            )
            self.assertEqual(s0["function_count"], 10)
            self.assertEqual(s1["function_count"], 10)
            p0 = json.loads((tmp_path / "shard_0" / "profile.json").read_text(encoding="utf-8"))
            p1 = json.loads((tmp_path / "shard_1" / "profile.json").read_text(encoding="utf-8"))
            r0 = {v["start"] for v in p0["regions"].values()}
            r1 = {v["start"] for v in p1["regions"].values()}
            self.assertEqual(len(r0 & r1), 0)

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
                    "50",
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
            self.assertIn("volatile std::uint8_t*", fix_text)

            # Width classification must report 0 unknown fields and 0 unknown params/returns.
            report = classify_widths.classify_files([hpp_path])
            self.assertEqual(report["summary"]["field_counts"].get("unknown", 0), 0)
            self.assertEqual(report["summary"]["param_and_return_counts"].get("unknown", 0), 0)
            self.assertEqual(report["summary"]["function_count"], 21)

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
            # 21 auto-emittable functions minus 1 nop_ret = 20 extracted u32 values per scenario.
            for sc in emu_data["scenarios"]:
                self.assertEqual(len(sc), 20)
            self.assertNotEqual(emu_data["scenarios"][0], emu_data["scenarios"][1])
            # Last 4 extracted values are inc (+1), dec (-1), add (+5), sub (-3) on 0xAAAAAAAA:
            for sc in emu_data["scenarios"]:
                self.assertEqual(sc[-4:], [0xAAAAAAAB, 0xAAAAAAA9, 0xAAAAAAAF, 0xAAAAAAA7])
                # Preceding value is set_this_field_const_u8 (byte offset 5 = 0x42 in 0xAAAAAAAA -> 0xAAAA42AA)
                self.assertEqual(sc[-5], 0xAAAA42AA)
                # Preceding value is set_this_field_const_u32 (0xDEADBEEF)
                self.assertEqual(sc[-6], 0xDEADBEEF)


if __name__ == "__main__":
    unittest.main()
