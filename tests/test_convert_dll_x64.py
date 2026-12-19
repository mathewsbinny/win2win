#!/usr/bin/env python3
"""Clean-room unit tests for tools/source-reconstruction/convert_dll_x64.py."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import convert_dll_x64 as conv  # noqa: E402


def _find_vcvars32() -> Path | None:
    """Locate MSVC `vcvars32.bat` via `vswhere.exe` or standard VS install paths."""
    vcvars64 = conv.find_vcvars64()
    if vcvars64 is not None:
        cand = vcvars64.parent / "vcvars32.bat"
        if cand.is_file():
            return cand
    for base in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not base.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                cand = (
                    base
                    / year
                    / edition
                    / "VC"
                    / "Auxiliary"
                    / "Build"
                    / "vcvars32.bat"
                )
                if cand.is_file():
                    return cand
    return None


def _build_synthetic_x86_dll(work_dir: Path) -> Path:
    """Build a real 32-bit PE32 Win32 DLL using MSVC x86 (`vcvars32.bat`)."""
    vcvars32 = _find_vcvars32()
    if vcvars32 is None:
        raise unittest.SkipTest("MSVC x86 vcvars32.bat not available")

    work_dir.mkdir(parents=True, exist_ok=True)
    src_cpp = work_dir / "synth_plugin_x86.cpp"
    def_file = work_dir / "synth_plugin_x86.def"
    out_dll = work_dir / "synth_plugin.dll"

    src_cpp.write_text(
        """\
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}

extern "C" std::int32_t __cdecl w2w_plugin_add(std::int32_t a, std::int32_t b) {
    return a + b;
}

extern "C" std::uint32_t __cdecl w2w_plugin_version(void) {
    return 0x00010032u;
}

extern "C" std::int32_t __cdecl w2w_plugin_scale_buf(
    std::int32_t* buf, std::uint32_t count, std::int32_t factor
) {
    if (!buf) return -1;
    std::int32_t sum = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        buf[i] *= factor;
        sum += buf[i];
    }
    return sum;
}

extern "C" std::int32_t __cdecl w2w_secret_ordinal_fn(std::int32_t x) {
    return x * 3 + 1;
}
""",
        encoding="utf-8",
    )

    def_file.write_text(
        """\
LIBRARY synth_plugin
EXPORTS
    w2w_plugin_add @1
    w2w_plugin_version @2
    w2w_plugin_scale_buf @3
    w2w_secret_ordinal_fn @10 NONAME
    w2w_fwd_tick = KERNEL32.GetTickCount @11
""",
        encoding="utf-8",
    )

    build_cmd = work_dir / "build_x86.cmd"
    build_cmd.write_text(
        "@echo off\r\n"
        f'call "{vcvars32}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f'cl.exe /nologo /LD /W4 /WX /O2 /std:c++20 /EHsc "{src_cpp}" '
        f'/Fe:"{out_dll}" /link /MACHINE:X86 /DEF:"{def_file}" /Brepro\r\n'
        "exit /b %errorlevel%\r\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_cmd)],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not out_dll.is_file():
        raise RuntimeError(
            f"Failed to build synthetic 32-bit DLL:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return out_dll


def _write_widened_x64_impl(path: Path) -> Path:
    """Write a widened 64-bit C++20 implementation file for the synthetic plugin."""
    path.write_text(
        """\
#include <cstddef>
#include <cstdint>

extern "C" std::int32_t w2w_plugin_add(std::int32_t a, std::int32_t b) {
    return a + b;
}

extern "C" std::uint32_t w2w_plugin_version(void) {
    return 0x00020064u;
}

extern "C" std::int64_t w2w_plugin_scale_buf(
    std::int32_t* buf, std::size_t count, std::int32_t factor
) {
    if (!buf) {
        return -1;
    }
    std::int64_t sum = 0;
    for (std::size_t i = 0; i < count; ++i) {
        buf[i] *= factor;
        sum += buf[i];
    }
    return sum;
}

extern "C" std::int64_t w2w_export_ord_10(std::int64_t x) {
    return (x * 7) + static_cast<std::int64_t>(sizeof(void*));
}
""",
        encoding="utf-8",
    )
    return path


def _free_windll(dll: ctypes.WinDLL) -> None:
    """Release a loaded WinDLL handle so TemporaryDirectory cleanup succeeds on Windows."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
    kernel32.FreeLibrary.restype = ctypes.c_int
    kernel32.FreeLibrary(ctypes.c_void_p(dll._handle))


class TestConvertDllX64(unittest.TestCase):
    """End-to-end and unit tests for 32-bit DLL -> native 64-bit DLL conversion."""

    _shared_tmp: tempfile.TemporaryDirectory[str]
    _x86_dll: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._shared_tmp = tempfile.TemporaryDirectory(prefix="w2w_dll_x64_test_")
        cls._x86_dll = _build_synthetic_x86_dll(Path(cls._shared_tmp.name) / "x86_src")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._shared_tmp.cleanup()

    def test_01_parse_pe32_exports(self) -> None:
        parsed = conv.parse_pe_exports(
            self._x86_dll, require_pe32=True, require_dll=True
        )
        self.assertTrue(parsed["is_pe32"])
        self.assertFalse(parsed["is_pe32_plus"])
        self.assertTrue(parsed["is_dll"])
        self.assertEqual(parsed["machine_int"], conv.PE_MACHINE_I386)
        self.assertEqual(parsed["magic_int"], conv.PE32_OPT_MAGIC)
        self.assertEqual(parsed["export_count"], 5)
        self.assertEqual(parsed["named_export_count"], 4)
        self.assertEqual(parsed["ordinal_only_export_count"], 1)
        self.assertEqual(parsed["forwarder_export_count"], 1)

        by_ord = {e["ordinal"]: e for e in parsed["exports"]}
        self.assertEqual(set(by_ord.keys()), {1, 2, 3, 10, 11})

        self.assertEqual(by_ord[1]["name"], "w2w_plugin_add")
        self.assertFalse(by_ord[1]["is_forwarder"])
        self.assertIsNone(by_ord[1]["forwarder_target"])
        self.assertGreater(by_ord[1]["rva"], 0)
        self.assertEqual(by_ord[1]["va"], parsed["image_base_int"] + by_ord[1]["rva"])

        self.assertEqual(by_ord[2]["name"], "w2w_plugin_version")
        self.assertEqual(by_ord[3]["name"], "w2w_plugin_scale_buf")

        # Ordinal-only export @10 NONAME
        self.assertIsNone(by_ord[10]["name"])
        self.assertFalse(by_ord[10]["is_forwarder"])
        self.assertIsNone(by_ord[10]["forwarder_target"])

        # Forwarded export @11
        self.assertEqual(by_ord[11]["name"], "w2w_fwd_tick")
        self.assertTrue(by_ord[11]["is_forwarder"])
        self.assertEqual(by_ord[11]["forwarder_target"], "KERNEL32.GetTickCount")

    def test_02_no_build_generates_project_and_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_nobuild_") as td:
            out_dir = Path(td) / "out"
            report_path = Path(td) / "custom_report.json"
            report = conv.convert_dll_to_x64(
                self._x86_dll,
                out_dir,
                build=False,
                disable_thread_library_calls=False,
                report_out=report_path,
            )
            self.assertEqual(report["schema_version"], conv.SCHEMA_VERSION)
            self.assertTrue(report["ok"])
            self.assertIsNone(report["build"])
            self.assertIsNone(report["verification"])
            self.assertTrue(report_path.is_file())

            gen = report["generated_project"]
            cpp_text = Path(gen["dll_cpp"]).read_text(encoding="utf-8")
            def_text = Path(gen["def_file"]).read_text(encoding="utf-8")
            cmake_text = Path(gen["cmake_file"]).read_text(encoding="utf-8")

            self.assertIn("DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)", cpp_text)
            self.assertIn("DLL_PROCESS_ATTACH", cpp_text)
            self.assertIn("DLL_PROCESS_DETACH", cpp_text)
            self.assertIn("DLL_THREAD_ATTACH", cpp_text)
            self.assertIn("DLL_THREAD_DETACH", cpp_text)
            self.assertIn("#define W2W_DISABLE_THREAD_LIBRARY_CALLS 0", cpp_text)
            self.assertIn("w2w_plugin_add @1", def_text)
            self.assertIn("w2w_export_ord_10 @10 NONAME", def_text)
            self.assertIn("w2w_fwd_tick = KERNEL32.GetTickCount @11", def_text)
            self.assertIn("/HIGHENTROPYVA", cmake_text)
            self.assertIn("/MACHINE:X64", cmake_text)

    def test_03_convert_with_impl_cpp_and_live_windll_execution(self) -> None:
        self.assertEqual(
            ctypes.sizeof(ctypes.c_void_p),
            8,
            "Live WinDLL verification requires 64-bit Python",
        )
        with tempfile.TemporaryDirectory(prefix="w2w_live_x64_") as td:
            td_path = Path(td)
            impl_cpp = _write_widened_x64_impl(td_path / "widened_impl.cpp")
            out_dir = td_path / "x64_out"

            report = conv.convert_dll_to_x64(
                self._x86_dll,
                out_dir,
                impl_cpp=impl_cpp,
                build=True,
                disable_thread_library_calls=True,
            )

            self.assertEqual(report["schema_version"], conv.SCHEMA_VERSION)
            self.assertTrue(report["ok"])
            ver = report["verification"]
            self.assertIsNotNone(ver)
            self.assertTrue(ver["ok"])
            self.assertTrue(ver["headers_ok"])
            self.assertTrue(ver["parity_ok"])
            self.assertEqual(ver["parity_pct"], 100.0)
            self.assertEqual(ver["x86_export_count"], 5)
            self.assertEqual(ver["x64_export_count"], 5)
            self.assertEqual(ver["missing_exports"], [])
            self.assertEqual(ver["extra_exports"], [])

            checks = ver["header_checks"]
            self.assertTrue(checks["machine_amd64"])
            self.assertTrue(checks["magic_pe32_plus"])
            self.assertTrue(checks["characteristics_dll"])
            self.assertTrue(checks["high_entropy_va"])
            self.assertTrue(checks["dynamic_base"])

            x64_dll_path = Path(report["build"]["out_dll"])
            self.assertTrue(x64_dll_path.is_file())

            # Direct verification API check
            direct_ver = conv.verify_x64_dll_exports(self._x86_dll, x64_dll_path)
            self.assertTrue(direct_ver["ok"])
            self.assertEqual(direct_ver["parity_pct"], 100.0)

            # Live 64-bit WinDLL execution in 64-bit Python
            dll = ctypes.WinDLL(str(x64_dll_path))
            try:
                # 1. w2w_plugin_add(19, 23) == 42
                fn_add = dll.w2w_plugin_add
                fn_add.argtypes = [ctypes.c_int32, ctypes.c_int32]
                fn_add.restype = ctypes.c_int32
                self.assertEqual(fn_add(19, 23), 42)

                # 2. w2w_plugin_version() == 0x00020064
                fn_ver = dll.w2w_plugin_version
                fn_ver.argtypes = []
                fn_ver.restype = ctypes.c_uint32
                self.assertEqual(fn_ver(), 0x00020064)

                # 3. w2w_plugin_scale_buf(buf, 4, 3) mutates buffer via 64-bit pointer
                fn_scale = dll.w2w_plugin_scale_buf
                fn_scale.argtypes = [
                    ctypes.POINTER(ctypes.c_int32),
                    ctypes.c_size_t,
                    ctypes.c_int32,
                ]
                fn_scale.restype = ctypes.c_int64
                arr = (ctypes.c_int32 * 4)(1, 2, 3, 4)
                total = fn_scale(arr, 4, 3)
                self.assertEqual(total, 30)
                self.assertEqual(list(arr), [3, 6, 9, 12])

                # 4. Ordinal-only export @10 (NONAME) via ctypes ordinal lookup
                fn_ord10 = dll[10]
                fn_ord10.argtypes = [ctypes.c_int64]
                fn_ord10.restype = ctypes.c_int64
                # (10 * 7) + sizeof(void*) == 70 + 8 == 78
                self.assertEqual(fn_ord10(10), 78)

                # 5. Forwarded export w2w_fwd_tick -> KERNEL32.GetTickCount
                fn_tick = dll.w2w_fwd_tick
                fn_tick.argtypes = []
                fn_tick.restype = ctypes.c_uint32
                self.assertGreater(fn_tick(), 0)
            finally:
                _free_windll(dll)

    def test_04_convert_stub_only_builds_and_loads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_stub_x64_") as td:
            out_dir = Path(td) / "x64_stub"
            report = conv.convert_dll_to_x64(self._x86_dll, out_dir, build=True)
            self.assertTrue(report["ok"])
            self.assertTrue(report["verification"]["parity_ok"])
            self.assertEqual(len(report["generated_project"]["stub_exports"]), 4)

            dll = ctypes.WinDLL(report["build"]["out_dll"])
            try:
                fn_add = dll.w2w_plugin_add
                fn_add.argtypes = []
                fn_add.restype = ctypes.c_ssize_t
                self.assertEqual(fn_add(), 0)
            finally:
                _free_windll(dll)

    def test_05_cli_invocation_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_cli_x64_") as td:
            td_path = Path(td)
            impl_cpp = _write_widened_x64_impl(td_path / "cli_impl.cpp")
            out_dir = td_path / "cli_out"
            report_out = td_path / "cli_report.json"

            rc = conv.main(
                [
                    "--input-dll",
                    str(self._x86_dll),
                    "--out-dir",
                    str(out_dir),
                    "--impl-cpp",
                    str(impl_cpp),
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(report_out.is_file())
            payload = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], conv.SCHEMA_VERSION)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["verification"]["parity_pct"], 100.0)

    def test_06_malformed_and_non_pe_inputs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_bad_pe_") as td:
            td_path = Path(td)

            # 1. Empty file
            empty_file = td_path / "empty.dll"
            empty_file.write_bytes(b"")
            with self.assertRaises(ValueError):
                conv.parse_pe_exports(empty_file)

            # 2. Non-MZ garbage
            garbage = td_path / "not_a_pe.dll"
            garbage.write_bytes(b"NOT_A_PE_BINARY_" * 16)
            with self.assertRaises(ValueError):
                conv.parse_pe_exports(garbage)

            # 3. Valid MZ with out-of-bounds e_lfanew
            bad_lfanew = bytearray(0x80)
            bad_lfanew[0:2] = b"MZ"
            struct.pack_into("<I", bad_lfanew, 0x3C, 0xFFFF0000)
            bad_lfanew_path = td_path / "bad_lfanew.dll"
            bad_lfanew_path.write_bytes(bytes(bad_lfanew))
            with self.assertRaises(ValueError):
                conv.parse_pe_exports(bad_lfanew_path)

            # 4. Valid MZ + PE\0\0 with invalid optional header magic
            bad_magic = bytearray(0x140)
            bad_magic[0:2] = b"MZ"
            struct.pack_into("<I", bad_magic, 0x3C, 0x40)
            bad_magic[0x40:0x44] = b"PE\x00\x00"
            # COFF header: Machine=0x014C, NumSections=0, OptSize=0x60, Chars=0x2000
            struct.pack_into("<HHIIIHH", bad_magic, 0x44, 0x014C, 0, 0, 0, 0, 0x60, 0x2000)
            struct.pack_into("<H", bad_magic, 0x58, 0xBEEF)
            bad_magic_path = td_path / "bad_magic.dll"
            bad_magic_path.write_bytes(bytes(bad_magic))
            with self.assertRaises(ValueError):
                conv.parse_pe_exports(bad_magic_path)

            # 5. Missing file fails closed with FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                conv.parse_pe_exports(td_path / "does_not_exist.dll")

            # 6. CLI returns non-zero exit code on malformed input
            rc = conv.main(
                [
                    "--input-dll",
                    str(garbage),
                    "--out-dir",
                    str(td_path / "out_bad"),
                ]
            )
            self.assertNotEqual(rc, 0)

    def test_07_pe32_plus_rejected_as_x86_input_and_parity_mismatch_detected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_reject_x64_") as td:
            td_path = Path(td)
            out_dir = td_path / "x64_built"
            report = conv.convert_dll_to_x64(self._x86_dll, out_dir, build=True)
            x64_dll = Path(report["build"]["out_dll"])

            # Passing a 64-bit DLL as --input-dll must fail closed
            with self.assertRaises(ValueError):
                conv.convert_dll_to_x64(x64_dll, td_path / "reconvert", build=False)

            # Synthetic expected export set with an extra missing symbol must fail parity
            fake_x86 = dict(report["input_dll"])
            fake_x86["exports"] = list(report["input_dll"]["exports"]) + [
                {
                    "name": "w2w_missing_export",
                    "ordinal": 99,
                    "rva": 0x1000,
                    "va": 0x10001000,
                    "is_forwarder": False,
                    "forwarder_target": None,
                }
            ]
            ver = conv.verify_x64_dll_exports(fake_x86, x64_dll)
            self.assertTrue(ver["headers_ok"])
            self.assertFalse(ver["parity_ok"])
            self.assertFalse(ver["ok"])
            self.assertEqual(len(ver["missing_exports"]), 1)
            self.assertEqual(ver["missing_exports"][0]["name"], "w2w_missing_export")


if __name__ == "__main__":
    unittest.main()
