"""Portable CI unit tests for bulk MSVC RTTI virtual method recovery (`bulk_rtti_recovery.py`)."""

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

import bulk_rtti_recovery  # noqa: E402
import classify_widths  # noqa: E402


def build_synthetic_rtti_pe32() -> bytes:
    """Synthesize a minimal Win32 PE32/i386 image with 2 MSVC RTTI vtables covering all families."""
    image_base = 0x00400000
    sec_align = 0x1000
    file_align = 0x200

    # .text (RVA 0x1000, VA 0x00401000): 14 methods at 0x10-byte intervals
    methods_code: list[bytes] = [
        # Class 1 (fb::SyntheticWidget): slots 0..7
        b"\x31\xc0\xc3",                                  # 0x00: xor eax, eax ; ret (return_zero)
        b"\x31\xc0\xc2\x04\x00",                          # 0x10: xor eax, eax ; ret 4 (return_zero)
        b"\xb8\x78\x56\x34\x12\xc3",                      # 0x20: mov eax, 0x12345678 ; ret (return_const_i32)
        b"\xb0\x01\xc3",                                  # 0x30: mov al, 1 ; ret (return_bool_const)
        b"\x30\xc0\xc2\x04\x00",                          # 0x40: xor al, al ; ret 4 (return_bool_const)
        b"\xc2\x08\x00",                                  # 0x50: ret 8 (nop_ret)
        b"\x8b\x41\x0c\xc3",                              # 0x60: mov eax, [ecx+0xc] ; ret (return_this_field_u32)
        b"\x8a\x41\x05\xc3",                              # 0x70: mov al, [ecx+5] ; ret (return_this_field_u8)
        # Class 2 (Game::SyntheticNode): slots 0..5
        b"\x0f\xb6\x41\x09\xc3",                          # 0x80: movzx eax, byte ptr [ecx+9] ; ret (return_this_field_u8)
        b"\x89\xc8\xc2\x04\x00",                          # 0x90: mov eax, ecx ; ret 4 (return_this_offset, off=0)
        b"\x8d\x41\x10\xc3",                              # 0xa0: lea eax, [ecx+0x10] ; ret (return_this_offset, off=0x10)
        b"\x8b\x44\x24\x04\x89\x41\x04\xc2\x04\x00",      # 0xb0: mov eax,[esp+4]; mov [ecx+4],eax; ret 4 (set_this_field_u32)
        b"\xc7\x01\x04\x21\x40\x00\xc3",                  # 0xc0: mov dword ptr [ecx], 0x00402104 ; ret (vtable_reset_dtor)
        b"\x55\x89\xe5\x5d\xc3",                          # 0xd0: push ebp ; mov ebp, esp ; pop ebp ; ret (other)
    ]

    text = bytearray(file_align)
    method_vas: list[int] = []
    for idx, code in enumerate(methods_code):
        off = idx * 0x10
        text[off : off + len(code)] = code
        method_vas.append(image_base + 0x1000 + off)

    # .data (RVA 0x3000, VA 0x00403000): 2 MSVC RTTI TypeDescriptors
    data = bytearray(file_align)
    td1_name = b".?AVSyntheticWidget@fb@@\x00"
    struct.pack_into("<II", data, 0x00, 0x00402000, 0)
    data[0x08 : 0x08 + len(td1_name)] = td1_name

    td2_name = b".?AUSyntheticNode@Game@@\x00"
    struct.pack_into("<II", data, 0x40, 0x00402000, 0)
    data[0x48 : 0x48 + len(td2_name)] = td2_name

    # .rdata (RVA 0x2000, VA 0x00402000): CHD + 2 COLs + 2 vtables
    rdata = bytearray(file_align)
    chd_va = 0x00402000
    struct.pack_into("<IIIII", rdata, 0x20, 0, 0, 0, 0x00403000, chd_va)  # COL #1 at 0x00402020
    struct.pack_into("<IIIII", rdata, 0x40, 0, 0, 0, 0x00403040, chd_va)  # COL #2 at 0x00402040

    # Vtable #1: COL ptr at 0x00402100, vtable at 0x00402104 (8 methods + null terminator)
    struct.pack_into("<I", rdata, 0x100, 0x00402020)
    for i, va in enumerate(method_vas[:8]):
        struct.pack_into("<I", rdata, 0x104 + i * 4, va)

    # Vtable #2: COL ptr at 0x00402140, vtable at 0x00402144 (6 methods + null terminator)
    struct.pack_into("<I", rdata, 0x140, 0x00402040)
    for i, va in enumerate(method_vas[8:]):
        struct.pack_into("<I", rdata, 0x144 + i * 4, va)

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x010B,
        14, 0,
        file_align,
        file_align * 2,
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
        0x4000,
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
        section_hdr(b".text", file_align, 0x1000, file_align, 0x200, 0x60000020)
        + section_hdr(b".rdata", file_align, 0x2000, file_align, 0x400, 0x40000040)
        + section_hdr(b".data", file_align, 0x3000, file_align, 0x600, 0xC0000040)
    )

    headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
    headers.extend(b"\x00" * (file_align - len(headers)))
    return bytes(headers + text + rdata + data)


class TestBulkRttiRecovery(unittest.TestCase):
    def test_scan_classifies_all_nine_families_and_other(self) -> None:
        pe_bytes = build_synthetic_rtti_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            pe_path = Path(tmp) / "synthetic_rtti.exe"
            pe_path.write_bytes(pe_bytes)

            census = bulk_rtti_recovery.scan_rtti_methods(pe_path)
            self.assertEqual(census["schema"], "win2win.rtti-method-census.v1")
            self.assertEqual(census["image_sha256"], sha256(pe_bytes).hexdigest())
            self.assertEqual(census["total_classes"], 2)
            self.assertEqual(census["total_vtables"], 2)
            self.assertEqual(census["unique_methods"], 14)
            self.assertEqual(census["classified_methods"], 13)
            self.assertEqual(census["auto_emittable_methods"], 13)
            self.assertEqual(census["auto_emittable_classes"], 2)

            expected_counts = {
                "return_zero": 2,
                "return_const_i32": 1,
                "return_bool_const": 2,
                "nop_ret": 1,
                "return_this_field_u32": 1,
                "return_this_field_u8": 2,
                "return_this_offset": 2,
                "set_this_field_u32": 1,
                "vtable_reset_dtor": 1,
                "other": 1,
            }
            self.assertEqual(census["family_counts"], expected_counts)

            other_rows = [m for m in census["methods"] if m["family"] == "other"]
            self.assertEqual(len(other_rows), 1)
            self.assertEqual(other_rows[0]["mnemonic_signature"], "push ; mov ; pop ; ret")

    def test_cli_emit_profile_emulates_and_passes_width_classifier(self) -> None:
        pe_bytes = build_synthetic_rtti_pe32()
        script_path = SRC_RECON_DIR / "bulk_rtti_recovery.py"
        runner_path = SRC_RECON_DIR / "run_profile.py"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_rtti.exe"
            pe_path.write_bytes(pe_bytes)
            census_path = tmp_path / "census.json"
            profile_dir = tmp_path / "synth_rtti_profile"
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
                    "synth_rtti_profile",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
            self.assertTrue(census_path.is_file())

            hpp_path = profile_dir / "synth_rtti_profile.hpp"
            cpp_path = profile_dir / "synth_rtti_profile.cpp"
            fix_path = profile_dir / "fixture_entry.cpp"
            prof_path = profile_dir / "profile.json"
            for f in (hpp_path, cpp_path, fix_path, prof_path):
                self.assertTrue(f.is_file(), msg=f"missing {f}")

            hpp_text = hpp_path.read_text(encoding="utf-8")
            fix_text = fix_path.read_text(encoding="utf-8")
            self.assertIn("struct SynthRttiProfileObject {", hpp_text)
            self.assertIn("volatile std::uint8_t*", fix_text)

            # Verify width classification has 0 unknown fields and 0 unknown params/returns.
            report = classify_widths.classify_files([hpp_path])
            self.assertEqual(report["summary"]["field_counts"].get("unknown", 0), 0)
            self.assertEqual(report["summary"]["param_and_return_counts"].get("unknown", 0), 0)
            self.assertEqual(report["summary"]["function_count"], 13)

            # Verify Unicorn emulation of the emitted profile against the synthetic PE32.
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
            # Every scenario must produce 12 extracted u32s (13 methods minus 1 nop_ret).
            for sc in emu_data["scenarios"]:
                self.assertEqual(len(sc), 12)
            # Distinct scenarios must produce distinct read-field and setter values.
            self.assertNotEqual(emu_data["scenarios"][0], emu_data["scenarios"][1])
            # Last extracted value is vtable_reset_dtor -> 0x00402104 in all 3 scenarios.
            for sc in emu_data["scenarios"]:
                self.assertEqual(sc[-1], 0x00402104)

    def test_limit_bounds_emitted_methods_and_rejects_non_positive(self) -> None:
        pe_bytes = build_synthetic_rtti_pe32()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_rtti.exe"
            pe_path.write_bytes(pe_bytes)
            census = bulk_rtti_recovery.scan_rtti_methods(pe_path)

            summary = bulk_rtti_recovery.emit_declarative_profile(
                census,
                out_dir=tmp_path / "limited",
                profile_name="limited_rtti",
                limit=4,
            )
            self.assertEqual(summary["method_count"], 4)
            self.assertEqual(summary["region_count"], 4)

            with self.assertRaises(ValueError):
                bulk_rtti_recovery.emit_declarative_profile(
                    census,
                    out_dir=tmp_path / "bad_limit",
                    profile_name="bad_limit",
                    limit=0,
                )


if __name__ == "__main__":
    unittest.main()
