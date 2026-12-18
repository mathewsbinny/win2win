#!/usr/bin/env python3
"""CI-portable unit tests for tools/source-reconstruction/verify_x86_vs_x64_standalone.py.

Does NOT require BFBC2Game.exe or any local BFBC2 profiles.
Builds a clean-room synthetic 3-module Win32 C++ application (Mod A -> Mod B -> Mod C),
runs `verify_x86_vs_x64_standalone.py --launches 5`, and verifies:
- Win32 PE32 `0x014c` / `0x10b` AND Win64 PE32+ `0x8664` / `0x20b` (`HIGHENTROPYVA=true`)
- `5/5` deterministic launches on BOTH architectures
- Exact `modules`, `functions`, `probes_executed`, `direct_calls_executed`, and
  bit-exact `state_checksum` parity
- `x64_ptr_size == 8` and `above_4gb_verified == True`
- Valid `win2win.x86-vs-x64-standalone-parity.v1` JSON with `p50`/`p95`/`p99` timings.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
ORACLE_SCRIPT = SRC_RECON_DIR / "verify_x86_vs_x64_standalone.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_win32 as bs32  # noqa: E402
import build_standalone_x64 as bs64  # noqa: E402
import verify_x86_vs_x64_standalone as oracle  # noqa: E402


def _create_synthetic_3mod_profiles(root: Path) -> tuple[Path, Path, Path]:
    """Create a clean-room synthetic 3-module Win32 profile chain (Mod A -> Mod B -> Mod C)."""
    mod_a = root / "synth_mod_a"
    mod_b = root / "synth_mod_b"
    mod_c = root / "synth_mod_c"
    for d in (mod_a, mod_b, mod_c):
        d.mkdir(parents=True, exist_ok=True)

    # Module C: leaf computations (0x00403000, 0x00403010) + pointer-bearing struct with x86 assert
    (mod_c / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_mod_c",
                "regions": {
                    "mod_c_leaf_mul_00403000": {"start": "0x00403000", "end": "0x0040300f"},
                    "mod_c_leaf_xor_00403010": {"start": "0x00403010", "end": "0x0040301f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_c / "synth_mod_c.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

using HostAddr = std::uint32_t;

struct SharedScratch32 {
    std::uint32_t words[16];
};

struct PtrBearingNode32 {
    void* data;
    std::uint32_t count;
};
static_assert(sizeof(PtrBearingNode32) == 8, "PtrBearingNode32 is 8 bytes on x86");

extern "C" {
std::uint32_t __cdecl mod_c_leaf_mul_00403000(
    const SharedScratch32* self,
    std::uint32_t a,
    std::uint32_t b);
std::uint32_t __cdecl mod_c_leaf_xor_00403010(
    SharedScratch32* self,
    std::uint32_t x,
    std::uint32_t y);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_c / "synth_mod_c.cpp").write_text(
        """#include "synth_mod_c.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl mod_c_leaf_mul_00403000(
    const SharedScratch32* self,
    std::uint32_t a,
    std::uint32_t b) {
    return self->words[0] + (a * 7u) + (b * 11u);
}

std::uint32_t __cdecl mod_c_leaf_xor_00403010(
    SharedScratch32* self,
    std::uint32_t x,
    std::uint32_t y) {
    const std::uint32_t val = (self->words[1] ^ (x * 13u)) + y;
    self->words[2] = val;
    return val;
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )

    # Module B: mid-tier caller (0x00402000) -> direct calls Mod C + 1 external stub 0x00999999
    (mod_b / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_mod_b",
                "regions": {
                    "mod_b_dispatch_00402000": {"start": "0x00402000", "end": "0x0040202f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_b / "synth_mod_b.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

struct SharedScratch32 {
    std::uint32_t words[16];
};

struct ModBOps {
    std::uint32_t(__cdecl* invoke_callee)(
        std::uint32_t callee_va,
        std::uint32_t this_va,
        std::uint32_t arg_count,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
    std::uint32_t(__cdecl* call_fn)(
        std::uint32_t callee_va,
        std::uint32_t ecx_va,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
};

extern "C" {
std::uint32_t __cdecl mod_b_dispatch_00402000(
    SharedScratch32* self,
    std::uint32_t self_va,
    std::uint32_t p0,
    std::uint32_t p1,
    const ModBOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_b / "synth_mod_b.cpp").write_text(
        """#include "synth_mod_b.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl mod_b_dispatch_00402000(
    SharedScratch32* self,
    std::uint32_t self_va,
    std::uint32_t p0,
    std::uint32_t p1,
    const ModBOps* ops) {
    (void)self;
    const std::uint32_t c0 = ops->invoke_callee(0x00403000u, self_va, 2u, p0, p1, 0u, 0u);
    const std::uint32_t c1 = ops->call_fn(0x00403010u, self_va, p0, p1, 0u, 0u);
    const std::uint32_t ext = ops->invoke_callee(0x00999999u, self_va, 1u, p0, 0u, 0u, 0u);
    return c0 + c1 + (ext & 0xFFu);
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )

    # Module A: top-level entry (0x00401000) -> direct calls Mod B + Mod C
    (mod_a / "profile.json").write_text(
        json.dumps(
            {
                "schema": "win2win.reconstruction-profile.v1",
                "name": "synth_mod_a",
                "regions": {
                    "mod_a_entry_00401000": {"start": "0x00401000", "end": "0x0040103f"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (mod_a / "synth_mod_a.hpp").write_text(
        """#pragma once

#include <cstdint>

namespace win2win::recovered {

struct ModAObject {
    std::uint32_t words[16];
};

struct ModAOps {
    std::uint32_t(__cdecl* invoke_callee)(
        std::uint32_t callee_va,
        std::uint32_t this_va,
        std::uint32_t arg_count,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
    std::uint32_t(__cdecl* call_fn)(
        std::uint32_t callee_va,
        std::uint32_t ecx_va,
        std::uint32_t arg0,
        std::uint32_t arg1,
        std::uint32_t arg2,
        std::uint32_t arg3);
};

extern "C" {
std::uint32_t __cdecl mod_a_entry_00401000(
    ModAObject* self,
    std::uint32_t self_va,
    std::uint32_t a,
    std::uint32_t b,
    const ModAOps* ops);
}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )
    (mod_a / "synth_mod_a.cpp").write_text(
        """#include "synth_mod_a.hpp"

namespace win2win::recovered {

extern "C" {

std::uint32_t __cdecl mod_a_entry_00401000(
    ModAObject* self,
    std::uint32_t self_va,
    std::uint32_t a,
    std::uint32_t b,
    const ModAOps* ops) {
    const std::uint32_t mid = ops->invoke_callee(0x00402000u, self_va, 2u, a, b, 0u, 0u);
    const std::uint32_t leaf = ops->call_fn(0x00403000u, self_va, a + 1u, b + 2u, 0u, 0u);
    self->words[0] = mid ^ leaf;
    return mid + leaf;
}

}

}  // namespace win2win::recovered
""",
        encoding="utf-8",
    )

    return mod_a, mod_b, mod_c


class TestVerifyX86VsX64Standalone(unittest.TestCase):
    def test_latency_percentile_summary(self) -> None:
        summary = oracle.summarize_latencies_ms([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertEqual(summary["count"], 5)
        self.assertEqual(summary["min_ms"], 10.0)
        self.assertEqual(summary["mean_ms"], 30.0)
        self.assertEqual(summary["p50_ms"], 30.0)
        self.assertAlmostEqual(summary["p95_ms"], 48.0, places=3)
        self.assertAlmostEqual(summary["p99_ms"], 49.6, places=3)
        self.assertEqual(summary["max_ms"], 50.0)

        single = oracle.summarize_latencies_ms([12.3456])
        self.assertEqual(single["p50_ms"], 12.346)
        self.assertEqual(single["p95_ms"], 12.346)
        self.assertEqual(single["p99_ms"], 12.346)

    def test_synthetic_3mod_x86_vs_x64_standalone_parity_cli(self) -> None:
        if bs32.find_vcvars_x86() is None or bs64.find_vcvars64() is None:
            self.skipTest("MSVC x86/x64 toolchain (vcvars) not available in this environment")

        tmp_root = Path(tempfile.mkdtemp(prefix="win2win_x86_x64_parity_test_"))
        try:
            profiles_dir = tmp_root / "profiles"
            out_dir = tmp_root / "out"
            json_out = tmp_root / "parity_receipt.json"
            _create_synthetic_3mod_profiles(profiles_dir)

            cmd = [
                sys.executable,
                "-B",
                str(ORACLE_SCRIPT),
                "--profiles-dir",
                str(profiles_dir),
                "--include-modules",
                "synth_mod_a",
                "synth_mod_b",
                "synth_mod_c",
                "--out-dir",
                str(out_dir),
                "--launches",
                "5",
                "--strict-state-checksum",
                "--json-out",
                str(json_out),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Oracle CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            self.assertTrue(json_out.is_file())
            self.assertTrue((out_dir / "x86_vs_x64_standalone_parity.json").is_file())
            self.assertTrue((out_dir / "win32" / "standalone_win32_build.json").is_file())
            self.assertTrue((out_dir / "win64" / "standalone_x64_build.json").is_file())

            report = json.loads(json_out.read_text(encoding="utf-8"))
            stdout_report = json.loads(proc.stdout)
            self.assertEqual(report, stdout_report)

            # Schema & top-level verdict
            self.assertEqual(report["schema"], "win2win.x86-vs-x64-standalone-parity.v1")
            self.assertTrue(report["parity_passed"])
            self.assertEqual(report["launches_requested"], 5)
            self.assertEqual(report["module_count"], 3)
            self.assertEqual(report["modules"], ["synth_mod_a", "synth_mod_b", "synth_mod_c"])
            self.assertEqual(report["functions"], 4)

            # Exact PE Architecture Proof
            win32_pe = report["win32_pe"]
            x64_pe = report["x64_pe"]
            self.assertTrue(win32_pe["valid_pe32_x86"])
            self.assertEqual(win32_pe["machine"], "0x014c")
            self.assertEqual(win32_pe["magic"], "0x10b")
            self.assertEqual(win32_pe["machine_int"], 0x014C)
            self.assertEqual(win32_pe["magic_int"], 0x010B)

            self.assertTrue(x64_pe["valid_pe32_plus_x64"])
            self.assertEqual(x64_pe["machine"], "0x8664")
            self.assertEqual(x64_pe["magic"], "0x20b")
            self.assertEqual(x64_pe["machine_int"], 0x8664)
            self.assertEqual(x64_pe["magic_int"], 0x020B)
            self.assertTrue(x64_pe["high_entropy_va"])
            self.assertEqual(report["x64_ptr_size"], 8)
            self.assertTrue(report["above_4gb_verified"])

            # 5/5 deterministic launches on BOTH
            self.assertTrue(report["deterministic"])
            self.assertEqual(report["win32"]["launches_passed"], 5)
            self.assertEqual(report["x64"]["launches_passed"], 5)
            self.assertTrue(report["win32"]["deterministic"])
            self.assertTrue(report["x64"]["deterministic"])

            # Exact direct-call & state_checksum parity
            parity = report["parity"]
            self.assertTrue(parity["pe_architecture_ok"])
            self.assertTrue(parity["modules_match"])
            self.assertTrue(parity["functions_match"])
            self.assertTrue(parity["probe_entry_vas_match"])
            self.assertTrue(parity["probes_executed_match"])
            self.assertTrue(parity["direct_calls_executed_match"])
            self.assertTrue(parity["external_stub_calls_executed_match"])
            self.assertTrue(parity["state_checksum_match"])
            self.assertEqual(parity["failures"], [])
            self.assertGreaterEqual(report["direct_calls_executed"], 5)

            # Timing & p50/p95/p99 structure
            for arch_key in ("win32_ms", "x64_ms"):
                lat = report["latency_comparison"][arch_key]
                self.assertEqual(lat["count"], 5)
                self.assertEqual(len(lat["samples_ms"]), 5)
                self.assertGreater(lat["min_ms"], 0.0)
                self.assertLessEqual(lat["min_ms"], lat["p50_ms"])
                self.assertLessEqual(lat["p50_ms"], lat["p95_ms"])
                self.assertLessEqual(lat["p95_ms"], lat["p99_ms"])
                self.assertLessEqual(lat["p99_ms"], lat["max_ms"])
            self.assertIsNotNone(report["latency_comparison"]["x64_vs_x86_p50_ratio"])
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
