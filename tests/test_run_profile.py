"""Unit tests for run_profile.py declarative emulation primitives (rdtsc, out_u64, out_bytes, code_hex)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest

import pefile

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "source-reconstruction"
for p in (str(TOOLS), str(ROOT / "tests")):
    if p not in sys.path:
        sys.path.insert(0, p)

from reconstruction_contracts import make_pe
from run_profile import emulate_scenario, verify_pe_bindings


class TestRunProfilePrimitives(unittest.TestCase):
    def test_rdtsc_and_out_u64_and_code_hex_x87(self) -> None:
        # Build a tiny i386 PE whose code at 0x00401000 does:
        #   0x401000: rdtsc                    (0f 31)
        #   0x401002: mov [0x00402000], eax    (a3 00 20 40 00)
        #   0x401007: mov [0x00402004], edx    (89 15 04 20 40 00)
        #   0x40100d: push 0x00402008          (68 08 20 40 00)
        #   0x401012: call 0x20000000 (direct stub via rel32? use indirect [0x00402020])
        #   Instead use call dword ptr [0x00402020] (ff 15 20 20 40 00)
        #   0x401018: fldz                     (d9 ee)
        #   0x40101a: call dword ptr [0x00402024] (ff 15 24 20 40 00) ; fcos -> ST(0) = 1.0
        #   0x401020: fstp dword ptr [0x00402010] (d9 1d 10 20 40 00)
        #   0x401026: ret                      (c3)
        code = (
            b"\x0f\x31"
            b"\xa3\x00\x20\x40\x00"
            b"\x89\x15\x04\x20\x40\x00"
            b"\x68\x08\x20\x40\x00"
            b"\xff\x15\x20\x20\x40\x00"
            b"\xd9\xee"
            b"\xff\x15\x24\x20\x40\x00"
            b"\xd9\x1d\x10\x20\x40\x00"
            b"\xc3"
        )
        pe_bytes = make_pe(code)
        pe_sha = hashlib.sha256(pe_bytes).hexdigest()
        entry = 0x00401000
        end = entry + len(code)

        profile = {
            "schema": "win2win.reconstruction-profile.v1",
            "name": "unit_primitives",
            "image_sha256": pe_sha,
            "regions": {
                "entry": {
                    "start": hex(entry),
                    "end": hex(end),
                    "sha256": hashlib.sha256(code).hexdigest(),
                }
            },
            "globals": {
                "tsc_lo": {"va": "0x00402000", "width": 4, "initial": 0},
                "tsc_hi": {"va": "0x00402004", "width": 4, "initial": 0},
                "qpc_lo": {"va": "0x00402008", "width": 4, "initial": 0},
                "qpc_hi": {"va": "0x0040200c", "width": 4, "initial": 0},
                "cos_zero": {"va": "0x00402010", "width": 4, "initial": 0},
                "qpc_slot": {"va": "0x00402020", "width": 4, "initial": "0x20000100"},
                "cos_slot": {"va": "0x00402024", "width": 4, "initial": "0x20000110"},
            },
            "stubs": {
                "qpc": {
                    "address": "0x20000100",
                    "stdcall_bytes": 4,
                    "out_u64": {"arg_index": 0, "values": ["0x1122334455667788"]},
                    "return": 1,
                },
                "cicos": {
                    "address": "0x20000110",
                    "code_hex": "d9ffc3",
                    "preserve_eax": True,
                },
            },
            "rdtsc": {
                "sites": [hex(entry)],
                "values": ["0xaabbccdd12345678"],
            },
            "extract": [
                {"kind": "global", "name": "tsc_lo"},
                {"kind": "global", "name": "tsc_hi"},
                {"kind": "global", "name": "qpc_lo"},
                {"kind": "global", "name": "qpc_hi"},
                {"kind": "global", "name": "cos_zero"},
            ],
            "scenarios": [
                {
                    "name": "basic",
                    "calls": [{"entry": hex(entry), "expected_cleanup": 4}],
                }
            ],
        }

        with pefile.PE(data=pe_bytes, fast_load=True) as pe:
            verify_pe_bindings(pe, profile, None)
            out = emulate_scenario(pe, profile, profile["scenarios"][0])

        self.assertEqual(
            out,
            [
                0x12345678,
                0xAABBCCDD,
                0x55667788,
                0x11223344,
                struct.unpack("<I", struct.pack("<f", 1.0))[0],
            ],
        )


if __name__ == "__main__":
    unittest.main()
