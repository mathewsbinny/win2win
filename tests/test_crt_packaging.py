#!/usr/bin/env python3
"""Unit and end-to-end tests for tools/source-reconstruction/crt_packaging.py."""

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

import crt_packaging as cp  # noqa: E402


class TestCrtPackaging(unittest.TestCase):
    def test_legacy_crt_compat_header_exists(self) -> None:
        hdr = TOOLS_DIR / "runtime" / "legacy_crt_compat.hpp"
        self.assertTrue(hdr.is_file())
        text = hdr.read_text(encoding="utf-8")
        self.assertIn("using time32_t = std::int32_t;", text)
        self.assertIn("struct Tm32", text)
        self.assertIn("struct LegacyFileHandle", text)

    def test_cli_self_test_end_to_end(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOLS_DIR / "crt_packaging.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], cp.SCHEMA_VERSION)
        self.assertTrue(payload["self_test_passed"])
        self.assertEqual(payload["configurations_verified"], 4)
        self.assertEqual(len(payload["results"]), 4)

    def test_static_mode_rejects_dynamic_crt_binary(self) -> None:
        vcvars = cp.find_vcvars("x64")
        if vcvars is None:
            self.skipTest("MSVC vcvars64.bat not installed")

        with tempfile.TemporaryDirectory(prefix="w2w_crt_reject_") as td:
            root = Path(td)
            src = root / "dyn.cpp"
            src.write_text("#include <cstdio>\nint main(){ std::puts(\"hi\"); return 0; }\n", encoding="utf-8")
            exe = root / "dyn.exe"
            cmd = f'call "{vcvars}" >nul && cl /nologo /MD /W4 "{src}" /Fe:"{exe}"'
            res = subprocess.run(cmd, shell=True, cwd=str(root), capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

            info = cp.inspect_pe_crt_imports(exe)
            self.assertFalse(info["is_static_crt"])
            self.assertTrue(len(info["crt_imports"]) > 0)

            with self.assertRaises(RuntimeError):
                cp.package_binary_with_crt(exe, out_dir=root / "out_static", arch="x64", crt_mode="static")


if __name__ == "__main__":
    unittest.main()
