#!/usr/bin/env python3
"""Unit and end-to-end tests for tools/source-reconstruction/dll_target_converter.py."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
sys.path.insert(0, str(TOOLS_DIR))

import dll_target_converter as dtc  # noqa: E402


class TestDllTargetConverter(unittest.TestCase):
    def test_parse_export_calling_convention(self) -> None:
        self.assertEqual(
            dtc.parse_export_calling_convention("_BinkOpen@8", 1),
            ("BinkOpen", "stdcall", 8, 2),
        )
        self.assertEqual(
            dtc.parse_export_calling_convention("@FastAdd@8", 2),
            ("FastAdd", "fastcall", 8, 2),
        )
        self.assertEqual(
            dtc.parse_export_calling_convention("PlainFunc", 3),
            ("PlainFunc", "cdecl", 0, 0),
        )
        self.assertEqual(
            dtc.parse_export_calling_convention(None, 42),
            ("ordinal_42", "cdecl", 0, 0),
        )

    def test_suggest_x64_dll_name(self) -> None:
        self.assertEqual(dtc.suggest_x64_dll_name("binkw32.dll"), "binkw64.dll")
        self.assertEqual(dtc.suggest_x64_dll_name("mss32.dll"), "mss64.dll")
        self.assertEqual(dtc.suggest_x64_dll_name("custom.dll"), "custom_x64.dll")

    def test_emit_def_and_sources_both_link_modes(self) -> None:
        export_info = {
            "schema": dtc.SCHEMA_VERSION,
            "source_name": "binkw32.dll",
            "image_sha256": "0" * 64,
            "exports": [
                {
                    "ordinal": 1,
                    "name": "_BinkOpen@8",
                    "clean_name": "BinkOpen",
                    "rva": 0x1000,
                    "va": 0x10001000,
                    "va_hex": "0x10001000",
                    "is_ordinal_only": False,
                    "forwarder": None,
                    "calling_convention": "stdcall",
                    "stack_arg_bytes": 8,
                    "arg_count_hint": 2,
                },
                {
                    "ordinal": 17,
                    "name": None,
                    "clean_name": "ordinal_17",
                    "rva": 0x1040,
                    "va": 0x10001040,
                    "va_hex": "0x10001040",
                    "is_ordinal_only": True,
                    "forwarder": None,
                    "calling_convention": "cdecl",
                    "stack_arg_bytes": 0,
                    "arg_count_hint": 0,
                },
            ],
        }
        with tempfile.TemporaryDirectory(prefix="w2w_dtc_unit_") as td:
            out_dll = Path(td) / "dll_mode"
            res_dll = dtc.emit_widened_dll_sources(export_info, out_dir=out_dll, link_mode="dll")
            def_text = Path(res_dll["def_x64"]).read_text(encoding="utf-8")
            self.assertIn('LIBRARY "binkw64.dll"', def_text)
            self.assertIn("@1", def_text)
            self.assertIn("@17 NONAME", def_text)
            self.assertTrue(Path(res_dll["hpp"]).is_file())
            self.assertTrue(Path(res_dll["cpp"]).is_file())
            self.assertIn("DllMain", Path(res_dll["cpp"]).read_text(encoding="utf-8"))

            out_static = Path(td) / "static_mode"
            res_static = dtc.emit_widened_dll_sources(export_info, out_dir=out_static, link_mode="static")
            self.assertTrue(Path(res_static["hpp"]).is_file())
            self.assertNotIn("DllMain", Path(res_static["cpp"]).read_text(encoding="utf-8"))

    def test_emit_middleware_shims(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_shim_unit_") as td:
            for kind in ("bink", "audio"):
                out = Path(td) / kind
                res = dtc.emit_middleware_shim(kind, out)
                self.assertTrue(Path(res["hpp"]).is_file())
                self.assertTrue(Path(res["cpp"]).is_file())

    def test_cli_self_test_end_to_end(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOLS_DIR / "dll_target_converter.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], dtc.SCHEMA_VERSION)
        self.assertTrue(payload["self_test_passed"])
        self.assertTrue(payload["export_parity_matched"])


if __name__ == "__main__":
    unittest.main()
