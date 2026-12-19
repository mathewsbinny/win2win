#!/usr/bin/env python3
"""Clean-room unit tests for multi_func_verifier.py (Real Callee Linking & Tarjan SCC).

Builds minimal synthetic Win32 PE32 i386 binaries in temporary directories —
does NOT require BFBC2Game.exe or any proprietary game binaries.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import bulk_cfg_recovery as bcr  # noqa: E402
import multi_func_verifier as mfv  # noqa: E402


def _build_synthetic_pe32(code_blobs: dict[int, bytes], *, image_base: int = 0x00400000) -> bytes:
    """Build a minimal valid Win32 PE32 (i386) executable with a single `.text` section.

    `code_blobs` maps guest VA (in `[image_base + 0x1000, image_base + 0x2000)`)
    to raw x86-32 machine code bytes.
    """
    text_rva = 0x1000
    text_size = 0x1000
    headers_size = 0x200
    text_buf = bytearray(b"\xcc" * text_size)
    for va, blob in code_blobs.items():
        off = va - (image_base + text_rva)
        if off < 0 or off + len(blob) > text_size:
            raise ValueError(f"blob at {va:#x} out of synthetic .text bounds")
        text_buf[off : off + len(blob)] = blob

    # DOS Header (64 bytes, e_lfanew = 0x80)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # PE Signature + COFF File Header (4 + 20 = 24 bytes)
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

    # PE32 Optional Header (224 bytes = 0xE0)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)          # Magic: PE32
    struct.pack_into("<I", opt, 4, text_size)       # SizeOfCode
    struct.pack_into("<I", opt, 16, text_rva)       # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, text_rva)       # BaseOfCode
    struct.pack_into("<I", opt, 24, text_rva)       # BaseOfData
    struct.pack_into("<I", opt, 28, image_base)     # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)         # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)          # FileAlignment
    struct.pack_into("<H", opt, 40, 6)              # MajorOperatingSystemVersion
    struct.pack_into("<H", opt, 48, 6)              # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, 0x2000)         # SizeOfImage
    struct.pack_into("<I", opt, 60, headers_size)   # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)              # Subsystem: CONSOLE
    struct.pack_into("<I", opt, 92, 16)             # NumberOfRvaAndSizes

    # Section Header: `.text` (40 bytes)
    sec = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        text_size,     # VirtualSize
        text_rva,      # VirtualAddress
        text_size,     # SizeOfRawData
        headers_size,  # PointerToRawData
        0,             # PointerToRelocations
        0,             # PointerToLinenumbers
        0,             # NumberOfRelocations
        0,             # NumberOfLinenumbers
        0x60000020,    # IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ
    )

    hdr = bytes(dos) + pe_sig + coff + bytes(opt) + sec
    assert len(hdr) <= headers_size
    hdr = hdr + b"\x00" * (headers_size - len(hdr))
    return hdr + bytes(text_buf)


def _rel32(next_va: int, target_va: int) -> bytes:
    return struct.pack("<i", target_va - next_va)


def _create_verified_cfg_callee_profile(
    pe_path: Path,
    profiles_dir: Path,
    profile_name: str,
    callee_va: int,
) -> Path:
    """Lift a callee from `pe_path` and materialize it as a verified profile."""
    view = bcr.load_pe_view(pe_path)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    func = bcr.build_cfg_function(
        view,
        callee_va,
        md,
        allow_indirect_calls=False,
        allow_self_recursion=False,
        allow_seh=False,
        allow_ltcg_regs=False,
    )
    assert func.emittable, f"callee {callee_va:#x} not emittable: {func.reject_reason}"
    out_dir = profiles_dir / profile_name
    mfv.emit_scc_linked_profile(
        pe_path,
        profile_name,
        out_dir,
        selected_funcs=[func],
        linked_callees={},
        callee_stdcall_map={},
        view=view,
        num_scenarios=2,
    )
    return out_dir


class TestMultiFuncVerifier(unittest.TestCase):
    """Comprehensive unit tests for Tarjan SCC & Real Callee Linking."""

    def test_tarjan_scc_topological_and_cycles(self) -> None:
        graph = {
            0x401000: [],                      # leaf A
            0x401010: [0x401000],              # B -> A
            0x401020: [0x401010],              # C -> B
            0x401100: [0x401110, 0x401000],    # X -> Y, A
            0x401110: [0x401100],              # Y -> X (mutual recursion SCC)
            0x401200: [0x401200],              # self-loop S -> S
        }
        sccs = mfv.tarjan_scc(graph)
        # Flatten check: every node appears exactly once
        flat = [v for comp in sccs for v in comp]
        self.assertEqual(sorted(flat), sorted(graph.keys()))
        # Mutual recursion {X, Y} must be grouped into one 2-node SCC
        self.assertIn([0x401100, 0x401110], sccs)
        # Topological order: A before B before C, and A before {X, Y}
        pos = {v: idx for idx, comp in enumerate(sccs) for v in comp}
        self.assertLess(pos[0x401000], pos[0x401010])
        self.assertLess(pos[0x401010], pos[0x401020])
        self.assertLess(pos[0x401000], pos[0x401100])

    def test_synthetic_caller_branches_on_nonzero_callee_return_stub_fails_real_passes(self) -> None:
        """Prove stub-return-0 fails when caller branches on callee's non-zero return,
        while real callee linking passes ALL 6 gates (MSVC /W4 /WX, Unicorn 10/10,
        classify_widths 0 unknown, widen_x64 0 violations, 0 VA overlaps).
        """
        callee_va = 0x00401000
        caller_va = 0x00401100

        # Callee at 0x00401000:
        #   mov eax, [esp+4]   ; 8B 44 24 04
        #   add eax, 7         ; 83 C0 07
        #   imul eax, eax, 3   ; 6B C0 03
        #   ret                ; C3
        callee_code = bytes([
            0x8B, 0x44, 0x24, 0x04,
            0x83, 0xC0, 0x07,
            0x6B, 0xC0, 0x03,
            0xC3,
        ])

        # Caller at 0x00401100:
        #   push [esp+4]       ; FF 74 24 04        (4 bytes, next=0x401104)
        #   call 0x00401000    ; E8 <rel32>         (5 bytes, next=0x401109)
        #   add esp, 4         ; 83 C4 04           (3 bytes, next=0x40110C)
        #   test eax, eax      ; 85 C0              (2 bytes, next=0x40110E)
        #   jz +4              ; 74 04              (2 bytes, next=0x401110 -> jz to 0x401114)
        #   add eax, 100       ; 83 C0 64           (3 bytes, next=0x401113)
        #   ret                ; C3                 (1 byte,  next=0x401114)
        #   mov eax, 0xDEAD    ; B8 AD DE 00 00     (5 bytes, next=0x401119)
        #   ret                ; C3                 (1 byte)
        caller_code = (
            bytes([0xFF, 0x74, 0x24, 0x04])
            + b"\xE8" + _rel32(caller_va + 9, callee_va)
            + bytes([
                0x83, 0xC4, 0x04,
                0x85, 0xC0,
                0x74, 0x04,
                0x83, 0xC0, 0x64,
                0xC3,
                0xB8, 0xAD, 0xDE, 0x00, 0x00,
                0xC3,
            ])
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pe_path = root / "synth.exe"
            pe_path.write_bytes(_build_synthetic_pe32({callee_va: callee_code, caller_va: caller_code}))

            profiles_dir = root / "profiles"
            _create_verified_cfg_callee_profile(pe_path, profiles_dir, "synth_callee", callee_va)

            verified_index, ex_vas, ex_ranges = mfv.index_verified_callees(profiles_dir)
            self.assertIn(callee_va, verified_index)
            self.assertEqual(verified_index[callee_va].abi_kind, "cfg_ops")

            view = bcr.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True
            caller_fn = bcr.build_cfg_function(
                view, caller_va, md,
                allow_indirect_calls=False, allow_self_recursion=False,
                allow_seh=False, allow_ltcg_regs=False,
            )
            self.assertTrue(caller_fn.emittable)
            self.assertEqual(caller_fn.direct_callees, {callee_va})

            # (A) Ablation: stub_mode=True (stub returns 0) MUST FAIL Unicorn parity!
            stub_dir = root / "out_stub"
            mfv.emit_scc_linked_profile(
                pe_path,
                "synth_caller_stub",
                stub_dir,
                selected_funcs=[caller_fn],
                linked_callees={callee_va: verified_index[callee_va]},
                callee_stdcall_map={callee_va: 0},
                view=view,
                stub_mode=True,
            )
            stub_ok, stub_detail = mfv.check_unicorn_parity(stub_dir, pe_path, launches=2)
            self.assertFalse(
                stub_ok,
                msg=f"Expected stub-return-0 to diverge from real callee execution, got {stub_detail}",
            )

            # (B) Real callee linking: MUST PASS ALL 6 GATES (10/10 Unicorn + /W4 /WX + widths + x64 + 0 overlaps)
            real_dir = profiles_dir / "synth_caller_real"
            mfv.emit_scc_linked_profile(
                pe_path,
                "synth_caller_real",
                real_dir,
                selected_funcs=[caller_fn],
                linked_callees={callee_va: verified_index[callee_va]},
                callee_stdcall_map={callee_va: 0},
                view=view,
                stub_mode=False,
            )
            gate_rep = mfv.verify_profile_all_gates(
                real_dir,
                pe_path,
                existing_vas=ex_vas,
                existing_ranges=ex_ranges,
                launches=10,
            )
            self.assertTrue(gate_rep["passed"], msg=json.dumps(gate_rep, indent=2))
            self.assertTrue(gate_rep["gates"]["msvc_w4_wx"]["passed"])
            self.assertTrue(gate_rep["gates"]["unicorn_parity"]["passed"])
            self.assertEqual(gate_rep["gates"]["unicorn_parity"]["native_launches"], 10)
            self.assertTrue(gate_rep["gates"]["classify_widths"]["passed"])
            self.assertEqual(gate_rep["gates"]["classify_widths"]["unknown"], 0)
            self.assertTrue(gate_rep["gates"]["widen_x64"]["passed"])
            self.assertEqual(gate_rep["gates"]["widen_x64"]["violation_count"], 0)
            self.assertTrue(gate_rep["gates"]["zero_va_overlaps"]["passed"])

    def test_callee_memory_side_effect_and_clean_state_reset(self) -> None:
        """Verify callee writes to caller-visible object memory propagate identically
        across Unicorn and C++, with clean per-scenario state reset.
        """
        callee_va = 0x00401000
        caller_va = 0x00401100

        # Callee at 0x00401000 (__thiscall via ECX):
        #   mov eax, [ecx]     ; 8B 01
        #   add eax, 0x11      ; 83 C0 11
        #   mov [ecx], eax     ; 89 01
        #   ret                ; C3
        callee_code = bytes([0x8B, 0x01, 0x83, 0xC0, 0x11, 0x89, 0x01, 0xC3])

        # Caller at 0x00401100:
        #   call 0x00401000    ; E8 <rel32>  (5 bytes, next=0x401105)
        #   mov edx, [ecx]     ; 8B 11
        #   add eax, edx       ; 03 C2
        #   mov [ecx+4], eax   ; 89 41 04
        #   ret                ; C3
        caller_code = (
            b"\xE8" + _rel32(caller_va + 5, callee_va)
            + bytes([0x8B, 0x11, 0x03, 0xC2, 0x89, 0x41, 0x04, 0xC3])
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pe_path = root / "side_effect.exe"
            pe_path.write_bytes(_build_synthetic_pe32({callee_va: callee_code, caller_va: caller_code}))
            profiles_dir = root / "profiles"
            _create_verified_cfg_callee_profile(pe_path, profiles_dir, "se_callee", callee_va)

            verified_index, ex_vas, ex_ranges = mfv.index_verified_callees(profiles_dir)
            view = bcr.load_pe_view(pe_path)
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            md.detail = True
            caller_fn = bcr.build_cfg_function(
                view, caller_va, md,
                allow_indirect_calls=False, allow_self_recursion=False,
                allow_seh=False, allow_ltcg_regs=False,
            )
            out_dir = profiles_dir / "se_caller"
            mfv.emit_scc_linked_profile(
                pe_path,
                "se_caller",
                out_dir,
                selected_funcs=[caller_fn],
                linked_callees={callee_va: verified_index[callee_va]},
                callee_stdcall_map={callee_va: 0},
                view=view,
                num_scenarios=4,
            )
            rep = mfv.verify_profile_all_gates(
                out_dir, pe_path, existing_vas=ex_vas, existing_ranges=ex_ranges, launches=10
            )
            self.assertTrue(rep["passed"], msg=json.dumps(rep, indent=2))

    def test_mutual_recursion_scc_with_depth_guard(self) -> None:
        """Verify a 2-function mutually-recursive SCC (`even <-> odd`) co-lifts and
        passes all 6 gates with bounded recursion depth guard and per-depth stack banking.
        """
        even_va = 0x00401200
        odd_va = 0x00401240

        # even(n):
        #   mov eax, [esp+4]   ; 8B 44 24 04        (4, next=0x204)
        #   test eax, eax      ; 85 C0              (2, next=0x206)
        #   jnz +6             ; 75 06              (2, next=0x208 -> 0x20E)
        #   mov eax, 1         ; B8 01 00 00 00     (5, next=0x20D)
        #   ret                ; C3                 (1, next=0x20E)
        #   dec eax            ; 48                 (1, next=0x20F)
        #   push eax           ; 50                 (1, next=0x210)
        #   call odd_va        ; E8 <rel32>         (5, next=0x215)
        #   add esp, 4         ; 83 C4 04           (3, next=0x218)
        #   ret                ; C3                 (1)
        even_code = (
            bytes([
                0x8B, 0x44, 0x24, 0x04,
                0x85, 0xC0,
                0x75, 0x06,
                0xB8, 0x01, 0x00, 0x00, 0x00,
                0xC3,
                0x48,
                0x50,
            ])
            + b"\xE8" + _rel32(even_va + 0x15, odd_va)
            + bytes([0x83, 0xC4, 0x04, 0xC3])
        )

        # odd(n):
        #   mov eax, [esp+4]   ; 8B 44 24 04        (4, next=0x244)
        #   test eax, eax      ; 85 C0              (2, next=0x246)
        #   jnz +3             ; 75 03              (2, next=0x248 -> 0x24B)
        #   xor eax, eax       ; 33 C0              (2, next=0x24A)
        #   ret                ; C3                 (1, next=0x24B)
        #   dec eax            ; 48                 (1, next=0x24C)
        #   push eax           ; 50                 (1, next=0x24D)
        #   call even_va       ; E8 <rel32>         (5, next=0x252)
        #   add esp, 4         ; 83 C4 04           (3, next=0x255)
        #   ret                ; C3                 (1)
        odd_code = (
            bytes([
                0x8B, 0x44, 0x24, 0x04,
                0x85, 0xC0,
                0x75, 0x03,
                0x33, 0xC0,
                0xC3,
                0x48,
                0x50,
            ])
            + b"\xE8" + _rel32(odd_va + 0x12, even_va)
            + bytes([0x83, 0xC4, 0x04, 0xC3])
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pe_path = root / "mutual_scc.exe"
            pe_path.write_bytes(_build_synthetic_pe32({even_va: even_code, odd_va: odd_code}))
            out_dir = root / "scc_even_odd"

            rc = mfv.main([
                "--image", str(pe_path),
                "--profiles-dir", str(root / "empty_profiles"),
                "--vas", f"{even_va:#x},{odd_va:#x}",
                "--profile-name", "scc_even_odd",
                "--out-dir", str(out_dir),
                "--max-call-depth", "32",
                "--launches", "10",
                "--verify-all-gates",
            ])
            self.assertEqual(rc, 0)

    def test_va_overlap_gate_rejects_duplicate_and_blocker(self) -> None:
        prof = {
            "regions": {
                "fn_dup": {"start": "0x00401000", "end": "0x00401020"},
                "fn_blocker": {"start": "0x00402000", "end": "0x00402010"},
            }
        }
        ok, overlaps = mfv.check_va_overlaps(
            prof,
            existing_vas={0x00401000},
            existing_ranges=[(0x00401000, 0x00401020)],
            excluded_vas={0x00402000},
        )
        self.assertFalse(ok)
        self.assertGreaterEqual(len(overlaps), 2)

    def test_win2win_cli_verify_scc_dispatch(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "win2win.py"), "verify-scc", "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("multi_func_verifier.py", proc.stdout)
        self.assertIn("--verify-all-gates", proc.stdout)


if __name__ == "__main__":
    unittest.main()
