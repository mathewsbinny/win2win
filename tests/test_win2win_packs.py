"""Clean-room unit tests for Win2Win signature & type packs (win2win_packs.py)."""

from __future__ import annotations

import copy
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

import cleanroom_recipes  # type: ignore[import-not-found]
import win2win_packs  # type: ignore[import-not-found]


def _build_minimal_pe32(extra_strings: list[bytes]) -> bytes:
    """Build a minimal synthetic clean-room PE32 with a single .rdata section."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    # Machine=i386(0x14c), NumSections=1, SizeOfOptionalHeader=0xE0, Characteristics=0x0102
    coff_header = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0x00E0, 0x0102)

    opt_header = bytearray(0xE0)
    struct.pack_into("<H", opt_header, 0, 0x10B)  # PE32 magic
    struct.pack_into("<I", opt_header, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt_header, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt_header, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", opt_header, 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", opt_header, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", opt_header, 92, 16)  # NumberOfRvaAndSizes

    sec_payload = b"\x00".join(extra_strings) + b"\x00"
    raw_size = ((len(sec_payload) + 0x1FF) // 0x200) * 0x200
    if raw_size == 0:
        raw_size = 0x200
    sec_padded = sec_payload.ljust(raw_size, b"\x00")

    # Section header: .rdata, VSize, VAddr=0x1000, RawSize, RawPtr=0x200, Chars=READ|INIT_DATA
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00",
        len(sec_payload),
        0x1000,
        raw_size,
        0x200,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    headers = bytes(dos_header) + pe_sig + coff_header + bytes(opt_header) + sec_hdr
    headers = headers.ljust(0x200, b"\x00")
    return headers + sec_padded


class TestWin2WinPacksValidationAndCleanRoom(unittest.TestCase):
    def test_shipped_packs_exist_and_validate(self) -> None:
        packs = win2win_packs.load_all_packs(validate=True)
        pack_ids = {p["pack_id"] for p in packs}
        self.assertEqual(
            pack_ids,
            {"msvc_crt", "mfc_atl", "borland_watcom", "game_middleware"},
        )
        for p in packs:
            self.assertEqual(p["schema"], win2win_packs.PACK_SCHEMA)
            self.assertTrue(p["clean_room"])
            self.assertEqual(win2win_packs.validate_pack(p), [])

        merged = win2win_packs.merge_packs(packs)
        self.assertEqual(len(merged["source_packs"]), 4)
        self.assertGreaterEqual(len(merged["ecosystems"]), 18)

    def test_cleanroom_audit_strict_zero_flagged(self) -> None:
        report = cleanroom_recipes.audit_repository(REPO_ROOT)
        self.assertTrue(
            report["clean"],
            f"Clean-room audit flagged files: {report['flagged_files']}",
        )
        self.assertEqual(report["summary"]["total_flagged_files"], 0)
        self.assertEqual(report["summary"]["code_hex_entries"], 0)
        self.assertEqual(report["summary"]["prefix_entries"], 0)

        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SRC_RECON_DIR / "cleanroom_recipes.py"),
                "--audit",
                "--strict",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"cleanroom_recipes.py --audit --strict failed:\n{proc.stdout}\n{proc.stderr}",
        )

    def test_validate_pack_rejects_forbidden_binary_keys(self) -> None:
        base_pack = win2win_packs.load_pack(
            win2win_packs.DEFAULT_PACKS_DIR / "msvc_crt.json"
        )
        tainted = copy.deepcopy(base_pack)
        tainted["ecosystems"][0]["code_hex"] = "558bec"
        errs = win2win_packs.validate_pack(tainted, source_name="tainted.json")
        self.assertTrue(any("forbidden binary key" in e for e in errs))

        tainted2 = copy.deepcopy(base_pack)
        tainted2["clean_room"] = False
        errs2 = win2win_packs.validate_pack(tainted2, source_name="tainted2.json")
        self.assertTrue(any("clean_room" in e for e in errs2))


class TestWin2WinPackScanner(unittest.TestCase):
    def test_msvc2008_havok_scaleform_bink_detection(self) -> None:
        report = win2win_packs.scan_artifacts_with_packs(
            imports={
                "MSVCR90.dll": ["_initterm", "atexit", "_except_handler4_common"],
                "MSVCP90.dll": ["??2@YAPAXI@Z"],
                "binkw32.dll": ["_BinkOpen@8", "_BinkDoFrame@4", "_BinkNextFrame@4"],
            },
            rtti_names=[
                ".?AVhkReferencedObject@@",
                ".?AVhkpWorld@@",
                ".?AVGFxMovieView@@",
                ".?AVGMemoryHeap@@",
            ],
            strings=[
                "Microsoft.VC90.CRT",
                "Scaleform GFx",
                "Havok Physics",
                "Bink Video",
            ],
            skeletons=[
                "push ebp; mov ebp, esp; sub esp, imm; mov eax, mem; xor eax, ebp; mov mem, eax",
            ],
        )
        self.assertEqual(report["schema"], win2win_packs.SCAN_SCHEMA)
        eco_map = {e["ecosystem_id"]: e for e in report["ecosystems"]}

        for expected in ("msvc_crt_90", "msvc_crt_common", "havok", "scaleform", "bink"):
            self.assertIn(expected, eco_map)
            self.assertGreater(eco_map[expected]["confidence"], 0.85)

        # Confidence ranking must be strictly non-increasing
        confs = [e["confidence"] for e in report["ecosystems"]]
        self.assertEqual(confs, sorted(confs, reverse=True))

        # Calling conventions inferred
        cc_names = {c["convention"] for c in report["inferred_calling_conventions"]}
        self.assertTrue({"__cdecl", "__stdcall", "__thiscall"}.issubset(cc_names))

        # Public struct hints surfaced for Havok & Scaleform
        struct_names = {s["name"] for s in report["struct_hints"]}
        self.assertIn("hkReferencedObject", struct_names)
        self.assertIn("GRefCountImpl", struct_names)

    def test_borland_delphi_detection_and_register_abi(self) -> None:
        report = win2win_packs.scan_artifacts_with_packs(
            imports={
                "borlndmm.dll": ["GetMemoryManager"],
                "vcl70.bpl": ["@System@TObject@Create$qqrv", "@Classes@TComponent@"],
            },
            rtti_names=["System::TObject", "TComponent", "TForm"],
            strings=["Borland Delphi", "@System@"],
            skeletons=[
                "push ebp; mov ebp, esp; add esp, imm; mov mem, ecx; mov mem, edx; mov mem, eax"
            ],
        )
        self.assertTrue(report["ecosystems"])
        top = report["ecosystems"][0]
        self.assertEqual(top["ecosystem_id"], "borland_delphi")
        self.assertGreater(top["confidence"], 0.95)
        self.assertEqual(
            report["inferred_calling_conventions"][0]["convention"],
            "__borland_fastcall",
        )
        self.assertIn("eax, edx, ecx", top["abi_notes"])

    def test_open_watcom_detection_and_register_abi(self) -> None:
        report = win2win_packs.scan_artifacts_with_packs(
            imports=["clib3r.dll!__CHK", "math3r.dll"],
            strings=["Open Watcom", "WATCOM", "W32RUN"],
            skeletons=[
                "push esi; push edi; mov esi, eax; mov edi, edx; mov mem, ebx; mov mem, ecx"
            ],
        )
        self.assertTrue(report["ecosystems"])
        top = report["ecosystems"][0]
        self.assertEqual(top["ecosystem_id"], "open_watcom")
        self.assertGreater(top["confidence"], 0.95)
        self.assertEqual(
            report["inferred_calling_conventions"][0]["convention"],
            "__watcom_register",
        )
        self.assertIn("eax, edx, ebx, ecx", top["abi_notes"])

    def test_mfc_atl_detection(self) -> None:
        report = win2win_packs.scan_artifacts_with_packs(
            imports={
                "mfc90.dll": ["AfxWinMain"],
                "atl90.dll": ["AtlAxWinInit"],
            },
            rtti_names=[
                ".?AVCObject@@",
                ".?AVCCmdTarget@@",
                ".?AVCWinApp@@",
                ".?AV?$CStringT@D@@",
                "ATL::CComObjectRootBase",
            ],
            strings=["AFX_MSGMAP", "CComObjectRootBase"],
        )
        eco_ids = {e["ecosystem_id"] for e in report["ecosystems"]}
        self.assertIn("mfc", eco_ids)
        self.assertIn("atl", eco_ids)
        struct_names = {s["name"] for s in report["struct_hints"]}
        self.assertIn("AFX_MSGMAP", struct_names)
        self.assertIn("ATL_INTMAP_ENTRY", struct_names)

    def test_unreal_source_fmod_miles_renderware_physx_detection(self) -> None:
        cases = [
            (
                "unreal_engine",
                {
                    "imports": {"Core.dll": ["StaticFindObject"], "Engine.dll": ["GWorld"]},
                    "rtti_names": ["UObject", "FName", "AActor"],
                    "strings": ["UnrealEngine", "GWorld"],
                },
            ),
            (
                "source_engine",
                {
                    "imports": {"tier0.dll": ["ConMsg"], "vstdlib.dll": ["CreateInterface"]},
                    "rtti_names": ["CBaseEntity", "IVEngineClient"],
                    "strings": ["CreateInterface", "VEngineClient"],
                },
            ),
            (
                "fmod",
                {
                    "imports": {"fmodex.dll": ["FMOD_System_Create", "FMOD_System_Init"]},
                    "rtti_names": ["FMOD::System"],
                    "strings": ["FMOD Ex"],
                },
            ),
            (
                "miles_sound",
                {
                    "imports": {"mss32.dll": ["_AIL_startup@0", "_AIL_open_digital_driver@16"]},
                    "rtti_names": [],
                    "strings": ["Miles Sound System"],
                },
            ),
            (
                "renderware",
                {
                    "imports": {"rwcore.dll": ["RwEngineInit", "RpWorldCreate"]},
                    "rtti_names": ["RwFrame", "RpWorld"],
                    "strings": ["RenderWare"],
                },
            ),
            (
                "physx",
                {
                    "imports": {"PhysXLoader.dll": ["NxCreatePhysicsSDK"]},
                    "rtti_names": ["NxScene", "PxPhysics"],
                    "strings": ["PhysXLoader"],
                },
            ),
        ]
        for expected_eco, kwargs in cases:
            with self.subTest(ecosystem=expected_eco):
                report = win2win_packs.scan_artifacts_with_packs(
                    pack_ids=["game_middleware"], **kwargs
                )
                self.assertTrue(report["ecosystems"])
                self.assertEqual(report["ecosystems"][0]["ecosystem_id"], expected_eco)
                self.assertGreater(report["ecosystems"][0]["confidence"], 0.9)

    def test_deduplication_and_linear_scan_with_noise(self) -> None:
        noise = [f"unrelated_string_{i:06d}" for i in range(10000)]
        report = win2win_packs.scan_artifacts_with_packs(
            strings=noise + ["Bink Video"] * 500,
            pack_ids=["game_middleware"],
        )
        self.assertEqual(len(report["ecosystems"]), 1)
        bink = report["ecosystems"][0]
        self.assertEqual(bink["ecosystem_id"], "bink")
        # Repeating one rule 500x must only count once (raw_score == 0.85)
        self.assertAlmostEqual(bink["raw_score"], 0.85, places=4)

    def test_scan_pe_with_synthetic_pe32(self) -> None:
        pe_bytes = _build_minimal_pe32(
            [
                b"Microsoft.VC90.CRT",
                b"Scaleform GFx",
                b"GFxMovieView",
                b"hkReferencedObject",
                b"binkw32.dll",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            pe_path = Path(tmpdir) / "synthetic_target.exe"
            pe_path.write_bytes(pe_bytes)
            report = win2win_packs.scan_pe_with_packs(pe_path)

        self.assertEqual(report["schema"], win2win_packs.SCAN_SCHEMA)
        self.assertEqual(report["pe_info"]["format"], "PE32")
        eco_ids = {e["ecosystem_id"] for e in report["ecosystems"]}
        self.assertTrue({"msvc_crt_90", "scaleform", "havok", "bink"}.issubset(eco_ids))


class TestWin2WinPacksCLI(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(SRC_RECON_DIR / "win2win_packs.py"), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_help(self) -> None:
        proc = self._run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--list", proc.stdout)
        self.assertIn("--validate", proc.stdout)
        self.assertIn("--scan-pe", proc.stdout)
        self.assertIn("--packs", proc.stdout)
        self.assertIn("--report-out", proc.stdout)

    def test_cli_list(self) -> None:
        proc = self._run_cli("--list")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for pid in ("msvc_crt", "mfc_atl", "borland_watcom", "game_middleware"):
            self.assertIn(pid, proc.stdout)

    def test_cli_validate(self) -> None:
        proc = self._run_cli("--validate")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("4/4 signature packs passed", proc.stdout)

    def test_cli_scan_pe_and_report_out(self) -> None:
        pe_bytes = _build_minimal_pe32([b"Miles Sound System", b"mss32.dll", b"WATCOM"])
        with tempfile.TemporaryDirectory() as tmpdir:
            pe_path = Path(tmpdir) / "mini.exe"
            out_path = Path(tmpdir) / "scan_report.json"
            pe_path.write_bytes(pe_bytes)

            proc = self._run_cli(
                "--scan-pe",
                str(pe_path),
                "--packs",
                "borland_watcom,game_middleware",
                "--report-out",
                str(out_path),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_path.is_file())
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], win2win_packs.SCAN_SCHEMA)
            eco_ids = {e["ecosystem_id"] for e in data["ecosystems"]}
            self.assertIn("miles_sound", eco_ids)
            self.assertIn("open_watcom", eco_ids)


if __name__ == "__main__":
    unittest.main()
