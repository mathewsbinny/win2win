"""CI-portable unit tests for tools/source-reconstruction/cluster_templates.py."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "source-reconstruction"
for p in (str(TOOLS), str(ROOT / "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

from cluster_templates import (
    SCHEMA,
    _normalize_insn_from_detail,
    _normalize_insn_from_lite,
    cluster_pe_templates,
    extract_and_normalize_function,
)
from reconstruction_contracts import make_pe


def _rel32(from_va: int, insn_len: int, target_va: int) -> bytes:
    return struct.pack("<i", target_va - (from_va + insn_len))


def _make_vector_push_back(entry_va: int, stride: int, realloc_va: int) -> bytes:
    """Emit a synthetic MSVC-style vector<T>::push_back(const T* val) __thiscall body.

    Layout of vector<T> at [ecx]:
      +0x00: begin
      +0x04: end
      +0x08: capacity_end

    Instructions (9 insns, 1 internal branch + 1 external call):
      mov eax, [ecx+4]          ; 8b 41 04
      cmp eax, [ecx+8]          ; 3b 41 08
      jae slow_path             ; 73 <disp8>
      mov edx, [esp+4]          ; 8b 54 24 04
      mov [eax], edx            ; 89 10
      add eax, <stride>         ; 83 c0 <imm8>  (or 05 <imm32> if stride >= 128)
      mov [ecx+4], eax          ; 89 41 04
      ret 4                     ; c2 04 00
    slow_path:
      push dword ptr [esp+4]    ; ff 74 24 04
      call <realloc_va>         ; e8 <rel32>
      ret 4                     ; c2 04 00
    """
    fast_prefix = b"\x8b\x41\x04\x3b\x41\x08"
    if stride < 128:
        add_insn = struct.pack("<BBb", 0x83, 0xC0, stride)
    else:
        add_insn = struct.pack("<BI", 0x05, stride)
    fast_body = b"\x8b\x54\x24\x04\x89\x10" + add_insn + b"\x89\x41\x04\xc2\x04\x00"
    jae_insn = struct.pack("<BB", 0x73, len(fast_body))
    slow_prefix = b"\xff\x74\x24\x04"
    call_va = entry_va + len(fast_prefix) + len(jae_insn) + len(fast_body) + len(slow_prefix)
    call_insn = b"\xe8" + _rel32(call_va, 5, realloc_va)
    slow_ret = b"\xc2\x04\x00"
    return fast_prefix + jae_insn + fast_body + slow_prefix + call_insn + slow_ret


def _pad16(buf: bytearray) -> None:
    while len(buf) % 16 != 0:
        buf.append(0xCC)


class TestClusterTemplates(unittest.TestCase):
    def _build_synthetic_pe(self) -> tuple[bytes, dict[str, int]]:
        text_va = 0x00401000
        buf = bytearray()

        # Place a caller stub at 0x00401000 that calls all 3 vector<T>::push_back
        # instances plus a distinct function and 3 dummy realloc helpers so all
        # functions are discovered via direct call rel32 (0xE8).
        # Reserve 0x40 bytes for the caller table, fill after computing VAs.
        buf.extend(b"\x90" * 0x40)

        # 3 distinct realloc helpers (tiny 3-insn functions, below min_insns=6)
        realloc_vas: list[int] = []
        for tag in (1, 2, 3):
            _pad16(buf)
            realloc_vas.append(text_va + len(buf))
            buf.extend(struct.pack("<BI", 0xB8, tag) + b"\xc2\x04\x00")

        # 3 copies of vector<T>::push_back differing in stride (8, 12, 16) and realloc callee VA
        push_back_vas: list[int] = []
        for stride, realloc_va in zip((8, 12, 16), realloc_vas):
            _pad16(buf)
            va = text_va + len(buf)
            push_back_vas.append(va)
            buf.extend(_make_vector_push_back(va, stride, realloc_va))

        # 1 distinct non-matching function (different opcode skeleton)
        _pad16(buf)
        other_va = text_va + len(buf)
        buf.extend(
            b"\x55\x8b\xec\x8b\x45\x08\x03\x45\x0c\x83\xc0\x01\x5d\xc3"
        )

        # Patch direct calls at 0x00401000
        caller_code = bytearray()
        cur = text_va
        for target in (*push_back_vas, other_va):
            caller_code.extend(b"\xe8" + _rel32(cur, 5, target))
            cur += 5
        caller_code.append(0xC3)
        buf[0 : len(caller_code)] = caller_code

        pe_bytes = make_pe(bytes(buf))
        vas = {
            "pb_8": push_back_vas[0],
            "pb_12": push_back_vas[1],
            "pb_16": push_back_vas[2],
            "other": other_va,
        }
        return pe_bytes, vas

    def test_three_vector_push_back_templates_cluster_into_one_hash(self) -> None:
        pe_bytes, vas = self._build_synthetic_pe()
        with TemporaryDirectory() as td:
            pe_path = Path(td) / "synth.exe"
            pe_path.write_bytes(pe_bytes)

            report = cluster_pe_templates(
                pe_path,
                workers=1,
                top=10,
                min_insns=6,
                norm_level="role",
                scan_mode="calls",
            )

        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["unique_clusters_count"], 1)
        self.assertEqual(report["clustered_functions_count"], 3)
        self.assertEqual(len(report["top_clusters"]), 1)

        cluster = report["top_clusters"][0]
        self.assertEqual(cluster["instance_count"], 3)
        self.assertEqual(cluster["insn_count"], 11)
        self.assertEqual(
            cluster["sample_vas"],
            [f"0x{vas['pb_8']:08x}", f"0x{vas['pb_12']:08x}", f"0x{vas['pb_16']:08x}"],
        )
        # Verify internal branch shape & external call normalization appear in skeleton preview
        preview = "\n".join(cluster["skeleton_preview"])
        self.assertIn("rel_internal:+", preview)
        self.assertIn("call rel_call", preview)
        self.assertIn("add reg, imm", preview)

    def test_large_stride_encoding_still_clusters_via_insn_index_branch_shape(self) -> None:
        """Even when stride=256 changes `add eax, imm` from 3 bytes to 5 bytes,
        instruction-index-relative `rel_internal:+N` keeps the skeleton identical."""
        text_va = 0x00401000
        buf = bytearray(b"\x90" * 0x40)
        _pad16(buf)
        realloc_va = text_va + len(buf)
        buf.extend(b"\x33\xc0\xc2\x04\x00")

        vas: list[int] = []
        for stride in (8, 256):
            _pad16(buf)
            va = text_va + len(buf)
            vas.append(va)
            buf.extend(_make_vector_push_back(va, stride, realloc_va))

        caller = bytearray()
        cur = text_va
        for target in vas:
            caller.extend(b"\xe8" + _rel32(cur, 5, target))
            cur += 5
        caller.append(0xC3)
        buf[0 : len(caller)] = caller

        with TemporaryDirectory() as td:
            pe_path = Path(td) / "synth_stride.exe"
            pe_path.write_bytes(make_pe(bytes(buf)))
            report = cluster_pe_templates(pe_path, workers=1, min_insns=6, scan_mode="calls")

        self.assertEqual(report["unique_clusters_count"], 1)
        cluster = report["top_clusters"][0]
        self.assertEqual(cluster["instance_count"], 2)
        self.assertLess(cluster["min_size"], cluster["max_size"])

    def test_exclude_profiles_dir_filters_recovered_instances(self) -> None:
        pe_bytes, vas = self._build_synthetic_pe()
        with TemporaryDirectory() as td:
            pe_path = Path(td) / "synth.exe"
            pe_path.write_bytes(pe_bytes)
            prof_dir = Path(td) / "profiles" / "already_recovered"
            prof_dir.mkdir(parents=True)
            (prof_dir / "profile.json").write_text(
                json.dumps({
                    "regions": {
                        "pb_8": {"start": hex(vas["pb_8"]), "end": hex(vas["pb_8"] + 0x20)},
                    }
                }),
                encoding="utf-8",
            )

            report = cluster_pe_templates(
                pe_path,
                exclude_profiles_dir=Path(td) / "profiles",
                workers=1,
                min_insns=6,
                scan_mode="calls",
            )

        self.assertEqual(report["profiles_excluded"], 1)
        self.assertEqual(report["excluded_count"], 1)
        self.assertEqual(report["top_clusters"][0]["instance_count"], 2)
        self.assertNotIn(f"0x{vas['pb_8']:08x}", report["top_clusters"][0]["sample_vas"])

    def test_min_size_and_max_size_filtering(self) -> None:
        """Verify min_size and max_size restrict clustered functions to the requested byte band."""
        text_va = 0x00401000
        buf = bytearray(b"\x90" * 0x60)
        _pad16(buf)
        realloc_va = text_va + len(buf)
        buf.extend(b"\x33\xc0\xc2\x04\x00")

        # Small cluster: 2 instances of _make_vector_push_back (~33 bytes each)
        small_vas: list[int] = []
        for stride in (8, 12):
            _pad16(buf)
            va = text_va + len(buf)
            small_vas.append(va)
            buf.extend(_make_vector_push_back(va, stride, realloc_va))

        # Large cluster: 2 instances of a ~120-byte function (push ebp; mov ebp, esp; 35x add eax, imm; pop ebp; ret)
        large_vas: list[int] = []
        for imm in (1, 2):
            _pad16(buf)
            va = text_va + len(buf)
            large_vas.append(va)
            body = bytearray(b"\x55\x8b\xec")
            for _ in range(35):
                body.extend(struct.pack("<BBb", 0x83, 0xC0, imm))
            body.extend(b"\x5d\xc3")
            buf.extend(body)

        caller = bytearray()
        cur = text_va
        for target in (*small_vas, *large_vas):
            caller.extend(b"\xe8" + _rel32(cur, 5, target))
            cur += 5
        caller.append(0xC3)
        buf[0 : len(caller)] = caller

        with TemporaryDirectory() as td:
            pe_path = Path(td) / "synth_sizes.exe"
            pe_path.write_bytes(make_pe(bytes(buf)))

            # Unfiltered: both clusters present
            all_rep = cluster_pe_templates(pe_path, workers=1, min_insns=6, scan_mode="calls")
            self.assertEqual(all_rep["unique_clusters_count"], 2)
            self.assertEqual(all_rep["min_size"], 0)
            self.assertIsNone(all_rep["max_size"])

            # min_size=100: only large cluster (~110B)
            big_rep = cluster_pe_templates(
                pe_path, workers=1, min_insns=6, min_size=100, scan_mode="calls"
            )
            self.assertEqual(big_rep["unique_clusters_count"], 1)
            self.assertEqual(big_rep["min_size"], 100)
            self.assertGreaterEqual(big_rep["top_clusters"][0]["min_size"], 100)
            self.assertEqual(
                big_rep["top_clusters"][0]["sample_vas"],
                [f"0x{va:08x}" for va in large_vas],
            )

            # max_size=60: only small cluster (~33B)
            small_rep = cluster_pe_templates(
                pe_path, workers=1, min_insns=6, max_size=60, scan_mode="calls"
            )
            self.assertEqual(small_rep["unique_clusters_count"], 1)
            self.assertEqual(small_rep["max_size"], 60)
            self.assertLessEqual(small_rep["top_clusters"][0]["max_size"], 60)
            self.assertEqual(
                small_rep["top_clusters"][0]["sample_vas"],
                [f"0x{va:08x}" for va in small_vas],
            )

            # Narrow band [50, 90]: neither cluster matches
            empty_rep = cluster_pe_templates(
                pe_path, workers=1, min_insns=6, min_size=50, max_size=90, scan_mode="calls"
            )
            self.assertEqual(empty_rep["unique_clusters_count"], 0)
            self.assertEqual(empty_rep["clustered_functions_count"], 0)

    def test_cli_min_size_and_max_size_flags(self) -> None:
        """Verify --min-size and --max-size CLI flags work end-to-end."""
        import subprocess

        pe_bytes, _vas = self._build_synthetic_pe()
        with TemporaryDirectory() as td:
            pe_path = Path(td) / "synth_cli.exe"
            pe_path.write_bytes(pe_bytes)
            out_path = Path(td) / "out.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOLS / "cluster_templates.py"),
                    "--pe",
                    str(pe_path),
                    "--workers",
                    "1",
                    "--scan-mode",
                    "calls",
                    "--min-size",
                    "20",
                    "--max-size",
                    "100",
                    "--out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["min_size"], 20)
            self.assertEqual(data["max_size"], 100)
            self.assertEqual(data["unique_clusters_count"], 1)
            self.assertEqual(data["top_clusters"][0]["instance_count"], 3)

    def test_disasm_lite_fast_path_matches_detail_normalization_and_chunk_boundary(self) -> None:
        """Verify disasm_lite() normalization matches Capstone detail=True across all norm_levels,
        including SIB addressing, implicit-operand instructions (fxch/shl), and >128B blocks."""
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        text_va = 0x00401000
        # Build a single basic block > 160 bytes covering SIB, disp, abs mem, xmm, fxch st(1), shl eax,1
        code = bytearray()
        code.extend(b"\x55\x8b\xec")                  # push ebp; mov ebp, esp
        code.extend(b"\x8b\x44\x88\x10")              # mov eax, [eax + ecx*4 + 0x10]
        code.extend(b"\x8b\x54\x24\x08")              # mov edx, [esp + 8]
        code.extend(b"\x8b\x4d\xfc")                  # mov ecx, [ebp - 4]
        code.extend(b"\xa1\x78\x56\x34\x12")          # mov eax, [0x12345678]
        code.extend(b"\x0f\x57\xc0")                  # xorps xmm0, xmm0
        code.extend(b"\xd9\xc9")                      # fxch st(1) (implicit st(0))
        code.extend(b"\xd1\xe0")                      # shl eax, 1 (implicit 1)
        # Pad >128 bytes with 3-byte instructions to straddle the 128-byte chunk boundary
        for i in range(45):
            code.extend(struct.pack("<BBb", 0x83, 0xC0, i & 0x7F))  # add eax, imm8
        code.extend(b"\x5d\xc3")                      # pop ebp; ret

        md_det = Cs(CS_ARCH_X86, CS_MODE_32)
        md_det.detail = True
        md_lite = Cs(CS_ARCH_X86, CS_MODE_32)

        det_insns = list(md_det.disasm(bytes(code), text_va))
        self.assertGreater(len(code), 150)
        addr_to_idx = {ins.address: idx for idx, ins in enumerate(det_insns)}

        for level in ("role", "exact", "coarse"):
            res = extract_and_normalize_function(
                md_det, text_va, bytes(code), text_va, min_insns=6, norm_level=level, md_lite=md_lite
            )
            self.assertIsNotNone(res)
            assert res is not None
            _shash, insn_count, byte_size, got_lines = res
            self.assertEqual(insn_count, len(det_insns))
            self.assertEqual(byte_size, len(code))

            expected_lines = [
                _normalize_insn_from_detail(md_det, ins, idx, addr_to_idx, level)
                for idx, ins in enumerate(det_insns)
            ]
            self.assertEqual(got_lines, expected_lines, msg=f"mismatch at norm_level={level}")

            # Confirm implicit-operand instructions return None from fast-path and fall back cleanly
            self.assertIsNone(_normalize_insn_from_lite("fxch", "st(1)", 0, addr_to_idx, level))
            self.assertIsNone(_normalize_insn_from_lite("shl", "eax", 0, addr_to_idx, level))


if __name__ == "__main__":
    unittest.main()
