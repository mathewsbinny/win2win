"""Comprehensive unit and integration tests for tools/source-reconstruction/widen_x64.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
TOOL_SCRIPT = TOOL_DIR / "widen_x64.py"

sys.path.insert(0, str(TOOL_DIR))
import widen_x64  # noqa: E402


THREAD_HANDLE_TABLE_HPP = (
    TOOL_DIR / "profiles" / "thread_handle_table" / "thread_handle_table.hpp"
)
SINGLE_MGR_HPP = (
    TOOL_DIR / "profiles" / "startup_slots_01405b6c" / "single_mgr.hpp"
)


def _write_manifest(directory: Path, payload: dict) -> Path:
    manifest_path = directory / "manifest.json"
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


class TestWidenX64(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.clang = widen_x64.find_clang()
        if cls.clang is None:
            raise unittest.SkipTest("Clang executable not found on this machine")

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "thread_handle_table").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_real_recovered_headers_dual_arch_widening(self) -> None:
        """Real recovered Win2Win headers widen cleanly and pass dual-arch Clang checks."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest_tht = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "thread_handle_table",
                    "sources": [str(THREAD_HANDLE_TABLE_HPP)],
                    "fixed_wire_structs": ["CriticalSection32", "ThreadHandleTable32"],
                    "rewrite_win32_apis": True,
                    "strip_x86_calling_conventions": True,
                },
            )
            out_tht = tmp_path / "out_tht"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--manifest",
                    str(manifest_tht),
                    "--out",
                    str(out_tht),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            report_path = out_tht / "widening-report.json"
            diag = proc.stdout + proc.stderr
            if report_path.is_file():
                diag += "\n" + report_path.read_text(encoding="utf-8")
            self.assertEqual(proc.returncode, 0, msg=diag)

            report = json.loads(
                (out_tht / "widening-report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["schema"], widen_x64.REPORT_SCHEMA)
            self.assertEqual(report["status"], "passed")
            self.assertTrue(report["clang"]["available"])
            self.assertTrue(report["x64_syntax_check_passed"])
            self.assertEqual(report["rejected_violations"], [])

            # Check fixed_wire_structs layout measurements
            cs_info = report["fixed_wire_structs"]["CriticalSection32"]
            self.assertEqual(cs_info["status"], "passed")
            self.assertEqual(cs_info["i386_size"], 24)
            self.assertEqual(cs_info["amd64_size"], 24)
            self.assertEqual(cs_info["i386_align"], 4)
            self.assertEqual(cs_info["amd64_align"], 4)

            tht_info = report["fixed_wire_structs"]["ThreadHandleTable32"]
            self.assertEqual(tht_info["status"], "passed")
            self.assertEqual(tht_info["i386_size"], 0x218)
            self.assertEqual(tht_info["amd64_size"], 0x218)

            # Verify emitted x64 header stripped all x86 calling conventions
            emitted = Path(report["files"][0]["output"])
            self.assertTrue(emitted.is_file())
            emitted_text = emitted.read_text(encoding="utf-8")
            self.assertNotIn("__stdcall", emitted_text)
            self.assertNotIn("__cdecl", emitted_text)
            self.assertGreater(
                report["files"][0]["applied_rewrites"]["calling_convention"], 0
            )

            # Now verify single_mgr.hpp with --check-only (CriticalSection32 is fixed-wire)
            manifest_sm = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "single_mgr",
                    "sources": [str(SINGLE_MGR_HPP)],
                    "fixed_wire_structs": ["CriticalSection32"],
                    "rewrite_win32_apis": True,
                    "strip_x86_calling_conventions": True,
                },
            )
            out_sm = tmp_path / "out_sm"
            proc_sm = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--manifest",
                    str(manifest_sm),
                    "--out",
                    str(out_sm),
                    "--check-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sm.returncode, 0, msg=proc_sm.stdout + proc_sm.stderr)
            report_sm = json.loads(
                (out_sm / "widening-report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report_sm["status"], "passed")
            self.assertTrue(report_sm["check_only"])
            self.assertTrue(report_sm["x64_syntax_check_passed"])
            self.assertFalse((out_sm / "x64").exists())

    def test_win32_api_calling_convention_and_typedef_rewrites(self) -> None:
        """Win32 APIs, x86 calling conventions, and host_address_typedefs rewrite safely outside strings/comments."""
        src = """#pragma once
#include <cstdint>

using GuestAddr = std::uint32_t;
typedef unsigned int Word32 [[clang::annotate("w2w.host-address")]];
typedef unsigned int RawGuestWord [[clang::annotate("w2w.guest-word")]];

using HWND = void*;
using LONG_PTR = std::intptr_t;

constexpr int GWLP_USERDATA = -21;
constexpr int GWLP_WNDPROC = -4;
constexpr int GWLP_HINSTANCE = -6;

LONG_PTR SetWindowLongPtrA(HWND, int, LONG_PTR);
LONG_PTR SetWindowLongPtrW(HWND, int, LONG_PTR);
LONG_PTR GetWindowLongPtrA(HWND, int);
LONG_PTR GetWindowLongPtrW(HWND, int);

// Comment must stay untouched: SetWindowLongA GWL_USERDATA __stdcall __thiscall
/* Block comment must stay untouched: GetWindowLongW GWL_WNDPROC __fastcall */
inline const char* kLiteral = "SetWindowLongA GWL_USERDATA GWL_HINSTANCE __cdecl";

struct Widget {
    GuestAddr __thiscall capture(void* p) {
        return reinterpret_cast<GuestAddr>(p);
    }
    Word32 __fastcall capture_word(void* p) {
        return reinterpret_cast<Word32>(p);
    }
};

inline LONG_PTR __stdcall hook_window(HWND hwnd, void* ctx) {
    SetWindowLongA(hwnd, GWL_USERDATA, reinterpret_cast<LONG_PTR>(ctx));
    SetWindowLongW(hwnd, GWL_WNDPROC, reinterpret_cast<LONG_PTR>(ctx));
    LONG_PTR inst = GetWindowLongA(hwnd, GWL_HINSTANCE);
    return GetWindowLongW(hwnd, GWL_USERDATA) + inst;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            header = tmp_path / "window_hooks.hpp"
            header.write_text(src, encoding="utf-8")

            manifest = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "window_hooks",
                    "sources": ["window_hooks.hpp"],
                    "host_address_typedefs": ["GuestAddr", "Word32", "RawGuestWord"],
                    "rewrite_win32_apis": True,
                    "strip_x86_calling_conventions": True,
                },
            )
            out_dir = tmp_path / "out"
            report = widen_x64.run_widening(manifest, out_dir)

            self.assertEqual(report["status"], "passed", msg=report["rejected_violations"])
            self.assertTrue(report["x64_syntax_check_passed"])

            emitted = Path(report["files"][0]["output"]).read_text(encoding="utf-8")

            # Typedefs widened (except w2w.guest-word)
            self.assertIn("using GuestAddr = std::uintptr_t;", emitted)
            self.assertIn(
                'typedef std::uintptr_t Word32 [[clang::annotate("w2w.host-address")]];',
                emitted,
            )
            self.assertIn(
                'typedef unsigned int RawGuestWord [[clang::annotate("w2w.guest-word")]];',
                emitted,
            )

            # Win32 APIs rewritten in code
            self.assertIn("SetWindowLongPtrA(hwnd, GWLP_USERDATA,", emitted)
            self.assertIn("SetWindowLongPtrW(hwnd, GWLP_WNDPROC,", emitted)
            self.assertIn("GetWindowLongPtrA(hwnd, GWLP_HINSTANCE)", emitted)
            self.assertIn("GetWindowLongPtrW(hwnd, GWLP_USERDATA)", emitted)

            # Comments and string literals preserved verbatim
            self.assertIn(
                "// Comment must stay untouched: SetWindowLongA GWL_USERDATA __stdcall __thiscall",
                emitted,
            )
            self.assertIn(
                "/* Block comment must stay untouched: GetWindowLongW GWL_WNDPROC __fastcall */",
                emitted,
            )
            self.assertIn(
                'kLiteral = "SetWindowLongA GWL_USERDATA GWL_HINSTANCE __cdecl";',
                emitted,
            )

            # Calling conventions stripped in code
            self.assertIn("GuestAddr capture(void* p)", emitted)
            self.assertIn("Word32 capture_word(void* p)", emitted)
            self.assertIn("inline LONG_PTR hook_window(HWND hwnd, void* ctx)", emitted)

    def test_reject_unsafe_pointer_to_uint32_narrowing(self) -> None:
        """Fail-closed rejection of unsafe pointer -> uint32_t narrowing under x64."""
        bad_src = """#pragma once
#include <cstdint>

inline std::uint32_t narrow_ptr_cpp(void* ptr) {
    return reinterpret_cast<std::uint32_t>(ptr);
}

inline unsigned int narrow_ptr_cstyle(void* ptr) {
    return (unsigned int)ptr;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "bad_narrowing.hpp").write_text(bad_src, encoding="utf-8")
            manifest = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "bad_narrowing",
                    "sources": ["bad_narrowing.hpp"],
                },
            )
            out_dir = tmp_path / "out"
            rc = widen_x64.main(["--manifest", str(manifest), "--out", str(out_dir)])
            self.assertNotEqual(rc, 0)

            report = json.loads(
                (out_dir / "widening-report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["status"], "rejected")
            self.assertFalse(report["x64_syntax_check_passed"])
            rules = {v["rule"] for v in report["rejected_violations"]}
            self.assertIn("pointer_to_int_narrowing", rules)
            # Fail-closed: no x64 output directory emitted
            self.assertFalse((out_dir / "x64").exists())

    def test_reject_fixed_wire_struct_with_pointer_widening(self) -> None:
        """Fail-closed rejection when a fixed_wire_structs struct changes size between i386 and amd64."""
        wire_src = """#pragma once
#include <cstdint>

struct WirePacketWithPtr {
    std::uint32_t tag;
    void* payload_ptr;
};
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "wire_packet.hpp").write_text(wire_src, encoding="utf-8")
            manifest = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "wire_packet",
                    "sources": ["wire_packet.hpp"],
                    "fixed_wire_structs": ["WirePacketWithPtr"],
                },
            )
            out_dir = tmp_path / "out"
            rc = widen_x64.main(["--manifest", str(manifest), "--out", str(out_dir)])
            self.assertNotEqual(rc, 0)

            report = json.loads(
                (out_dir / "widening-report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["status"], "rejected")
            self.assertFalse(report["x64_syntax_check_passed"])
            rules = {v["rule"] for v in report["rejected_violations"]}
            self.assertIn("fixed_wire_struct_layout_changed", rules)

            sinfo = report["fixed_wire_structs"]["WirePacketWithPtr"]
            self.assertEqual(sinfo["status"], "rejected")
            self.assertEqual(sinfo["i386_size"], 8)
            self.assertEqual(sinfo["amd64_size"], 16)
            self.assertFalse((out_dir / "x64").exists())

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "startup_slots_01405b6c").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_reject_bfbc2_single_mgr_marked_fixed_wire(self) -> None:
        """Fail-closed rejection when real SingleMgr32 from single_mgr.hpp is marked fixed_wire."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest_sm = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "single_mgr_bad_wire",
                    "sources": [str(SINGLE_MGR_HPP)],
                    "fixed_wire_structs": ["SingleMgr32"],
                },
            )
            out_sm = tmp_path / "out_sm"
            report_sm = widen_x64.run_widening(manifest_sm, out_sm)
            self.assertEqual(report_sm["status"], "rejected")
            sm_info = report_sm["fixed_wire_structs"]["SingleMgr32"]
            self.assertEqual(sm_info["i386_size"], 0x24)
            self.assertEqual(sm_info["amd64_size"], 0x30)

    def test_reject_unprotected_32bit_static_assert(self) -> None:
        """Fail-closed rejection of unprotected 32-bit-only static_assert under x64."""
        bad_assert = """#pragma once
#include <cstdint>

struct Node {
    Node* next;
    std::uint32_t id;
};

static_assert(sizeof(Node) == 8, "32-bit only assumption");
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "bad_assert.hpp").write_text(bad_assert, encoding="utf-8")
            manifest = _write_manifest(
                tmp_path,
                {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": "bad_assert",
                    "sources": ["bad_assert.hpp"],
                },
            )
            out_dir = tmp_path / "out"
            rc = widen_x64.main(["--manifest", str(manifest), "--out", str(out_dir)])
            self.assertNotEqual(rc, 0)

            report = json.loads(
                (out_dir / "widening-report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["status"], "rejected")
            rules = {v["rule"] for v in report["rejected_violations"]}
            self.assertIn("unprotected_32bit_static_assert", rules)
            self.assertFalse((out_dir / "x64").exists())


if __name__ == "__main__":
    unittest.main()
