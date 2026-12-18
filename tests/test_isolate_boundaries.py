#!/usr/bin/env python3
"""Unit and end-to-end tests for tools/source-reconstruction/isolate_boundaries.py."""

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

import isolate_boundaries as ib  # noqa: E402


class TestIsolateBoundaries(unittest.TestCase):
    def test_classify_dll_buckets(self) -> None:
        self.assertEqual(ib.classify_dll("WS2_32.dll"), "online")
        self.assertEqual(ib.classify_dll("winhttp.dll"), "online")
        self.assertEqual(ib.classify_dll("binkw32.dll"), "middleware")
        self.assertEqual(ib.classify_dll("dinput8.dll"), "middleware")
        self.assertEqual(ib.classify_dll("xlive.dll"), "platform_services")
        self.assertEqual(ib.classify_dll("steam_api.dll"), "platform_services")
        self.assertEqual(ib.classify_dll("KERNEL32.dll"), "core_os")
        self.assertEqual(ib.classify_dll("d3d11.dll"), "core_os")

    def test_emit_boundary_tree_structure(self) -> None:
        imports = {
            "ws2_32.dll": ["WSAStartup", "socket"],
            "binkw32.dll": ["_BinkOpen@8"],
            "pbcl.dll": ["PbClientInit"],
            "kernel32.dll": ["CreateFileW"],
        }
        with tempfile.TemporaryDirectory(prefix="w2w_bound_unit_") as td:
            out = Path(td)
            manifest = ib.emit_boundary_tree(imports, out, target_name="DemoGame")
            self.assertEqual(manifest["schema"], ib.SCHEMA)
            self.assertEqual(manifest["summary"]["online_dlls"], 1)
            self.assertEqual(manifest["summary"]["middleware_dlls"], 1)
            self.assertEqual(manifest["summary"]["platform_services_dlls"], 1)
            self.assertEqual(manifest["summary"]["core_os_dlls"], 1)
            for rel in (
                "src/boundaries/online/online_boundary.hpp",
                "src/boundaries/online/online_boundary.cpp",
                "src/boundaries/middleware/middleware_boundary.hpp",
                "src/boundaries/middleware/middleware_boundary.cpp",
                "src/boundaries/platform_services/platform_services_boundary.hpp",
                "src/boundaries/platform_services/platform_services_boundary.cpp",
                "src/boundaries/CMakeLists.txt",
                "src/boundaries/README.md",
                "boundary_manifest.json",
            ):
                self.assertTrue((out / rel).is_file(), f"Missing {rel}")

    def test_cli_self_test_end_to_end(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOLS_DIR / "isolate_boundaries.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], ib.SCHEMA)
        self.assertEqual(payload["self_test"], "passed")
        self.assertTrue(payload["architectures"]["x86"]["run_ok"])
        self.assertTrue(payload["architectures"]["x64"]["run_ok"])


if __name__ == "__main__":
    unittest.main()
