"""CI-portable unit & end-to-end tests for demo/quickstart_demo.py."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = REPO_ROOT / "demo"
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
DEMO_SCRIPT = DEMO_DIR / "quickstart_demo.py"

for p in (DEMO_DIR, TOOLS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import quickstart_demo  # noqa: E402
import win2win_doctor  # noqa: E402


def _make_minimal_pe(machine: int, optional_magic: int) -> bytes:
    """Construct a minimal synthetic MZ/PE header buffer for pure unit testing."""
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\0\0"
    struct.pack_into("<H", buf, pe_off + 4, machine)
    struct.pack_into("<H", buf, pe_off + 24, optional_magic)
    return bytes(buf)


class TestQuickstartDemoPure(unittest.TestCase):
    """OS-independent unit tests for PE parsing and output formatting."""

    def test_inspect_pe_header_i386_and_amd64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p32 = Path(tmp) / "sample32.exe"
            p64 = Path(tmp) / "sample64.exe"
            bad = Path(tmp) / "not_a_pe.bin"

            p32.write_bytes(_make_minimal_pe(0x014C, 0x010B))
            p64.write_bytes(_make_minimal_pe(0x8664, 0x020B))
            bad.write_bytes(b"NOT_MZ_DATA")

            info32 = quickstart_demo.inspect_pe_header(p32)
            self.assertEqual(info32["machine"], 0x014C)
            self.assertEqual(info32["machine_hex"], "0x014C")
            self.assertEqual(info32["optional_magic"], 0x010B)
            self.assertEqual(info32["arch"], "i386 (PE32)")

            info64 = quickstart_demo.inspect_pe_header(p64)
            self.assertEqual(info64["machine"], 0x8664)
            self.assertEqual(info64["machine_hex"], "0x8664")
            self.assertEqual(info64["optional_magic"], 0x020B)
            self.assertEqual(info64["arch"], "AMD64 (PE32+)")

            with self.assertRaises(ValueError):
                quickstart_demo.inspect_pe_header(bad)

    def test_parse_demo_output(self) -> None:
        sample = "PTR_BITS=64\nWORLD_CRC=0x282AA9B4\nELAPSED_MS=12.3456\n"
        parsed = quickstart_demo._parse_demo_output(sample)
        self.assertEqual(parsed["PTR_BITS"], "64")
        self.assertEqual(parsed["WORLD_CRC"], "0x282AA9B4")
        self.assertEqual(parsed["ELAPSED_MS"], "12.3456")


class TestQuickstartDemoEndToEnd(unittest.TestCase):
    """Full end-to-end PE32 -> verified C++ -> PE32+ bit-exact parity test (<30s)."""

    @classmethod
    def setUpClass(cls) -> None:
        if win2win_doctor.find_vcvars("x86") is None or win2win_doctor.find_vcvars("x64") is None:
            raise unittest.SkipTest("MSVC x86/x64 (vcvars32.bat & vcvars64.bat) not available")

    def test_full_pe32_to_pe32plus_bit_exact_parity_under_30s(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_out = Path(tmp) / "quickstart-report.json"
            t0 = time.perf_counter()
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DEMO_SCRIPT),
                    "--steps",
                    "2000",
                    "--iterations",
                    "2",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            wall_s = time.perf_counter() - t0
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + "\n" + proc.stderr)
            self.assertLess(wall_s, 30.0, msg=f"Quickstart demo exceeded 30s budget ({wall_s:.2f}s)")
            self.assertIn("PASS: 32-bit PE32 -> verified x64 C++ -> native AMD64 PE32+", proc.stdout)

            self.assertTrue(json_out.is_file())
            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], quickstart_demo.REPORT_SCHEMA)
            self.assertEqual(report["status"], "passed")
            self.assertLess(report["total_elapsed_s"], 30.0)

            # Step 1: 32-bit PE32
            s1 = report["step1_x86_pe32"]
            self.assertEqual(s1["machine"], 0x014C)
            self.assertEqual(s1["optional_magic"], 0x010B)

            # Step 2: classify_widths (0 unknown fields)
            s2 = report["step2_classify_widths"]
            self.assertEqual(s2["unknown_fields"], 0)
            self.assertEqual(s2["fixed_wire_struct_count"], 2)
            self.assertEqual(s2["host_struct_count"], 1)

            # Step 3: widen_x64
            s3 = report["step3_widen_x64"]
            self.assertEqual(s3["status"], "passed")
            self.assertEqual(s3["rejected_violations"], [])
            self.assertGreater(s3["calling_conventions_stripped"], 0)

            # Step 4: Native AMD64 PE32+
            s4 = report["step4_x64_pe32plus"]
            self.assertEqual(s4["machine"], 0x8664)
            self.assertEqual(s4["optional_magic"], 0x020B)

            # Step 5: 1:1 bit-exact parity & speedup measurement
            s5 = report["step5_parity_and_perf"]
            self.assertTrue(s5["bit_exact_parity"])
            self.assertEqual(s5["x86"]["world_crc"], s5["x64"]["world_crc"])
            self.assertEqual(s5["x86"]["energy_hash"], s5["x64"]["energy_hash"])
            self.assertEqual(s5["x86"]["body0_crc"], s5["x64"]["body0_crc"])
            self.assertEqual(s5["x86"]["ptr_bits"], 32)
            self.assertEqual(s5["x64"]["ptr_bits"], 64)
            self.assertEqual(s5["x86"]["sizeof_body"], 48)
            self.assertEqual(s5["x64"]["sizeof_body"], 48)
            self.assertGreater(s5["x64"]["sizeof_ctx"], s5["x86"]["sizeof_ctx"])
            self.assertGreater(s5["x64_speedup_vs_x86"], 0.0)


if __name__ == "__main__":
    unittest.main()
