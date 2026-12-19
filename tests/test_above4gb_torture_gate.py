#!/usr/bin/env python3
"""Clean-room unit tests for tools/source-reconstruction/above4gb_torture_gate.py.

Covers:
  1. End-to-end positive parity test: Real 32-bit x86 Unicorn baseline vs.
     real MSVC Win64 MEM_TOP_DOWN >4 GB executable across 10/10 fresh launches
     on a multi-node linked-list sum + field-mutation workload.
  2. Negative-control pointer-truncation catch test: Deliberate 32-bit pointer
     truncation `(Node*)(uintptr_t)(uint32_t)(uintptr_t)cur->next` fails closed
     deterministically with STATUS_ACCESS_VIOLATION (0xC0000005).
  3. Negative-control semantic drift catch test: Non-crashing scalar mutation
     divergence is caught against the x86 Unicorn baseline.
  4. CLI `--help`, end-to-end `--spec`/`--out-dir`/`--launches`/`--report-out`,
     fail-closed CLI exit code, and `win2win.above4gb-torture.v1` JSON schema.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
GATE_SCRIPT = SRC_RECON_DIR / "above4gb_torture_gate.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import above4gb_torture_gate as gate  # noqa: E402


# Real 32-bit x86 cdecl machine code for:
#   struct Node32 { uint32_t tag; uint32_t next_ptr; uint32_t value; };
#   uint32_t sum_and_mutate_list(Node32* head, uint32_t delta) {
#       uint32_t total = 0;
#       Node32* cur = head;
#       while (cur != nullptr) {
#           cur->value += delta;
#           cur->tag ^= 0xA5U;
#           total += cur->value;
#           cur = cur->next;
#       }
#       return total;
#   }
#
# Assembly:
#   00: 8B 4C 24 04         mov ecx, [esp + 4]      ; cur = head
#   04: 8B 54 24 08         mov edx, [esp + 8]      ; delta
#   08: 31 C0               xor eax, eax            ; total = 0
#   0A: 85 C9               test ecx, ecx           ; cur == nullptr?
#   0C: 74 11               jz +17 (0x1F)
#   0E: 01 51 08            add [ecx + 8], edx      ; cur->value += delta
#   11: 81 31 A5 00 00 00   xor dword [ecx], 0xA5   ; cur->tag ^= 0xA5
#   17: 03 41 08            add eax, [ecx + 8]      ; total += cur->value
#   1A: 8B 49 04            mov ecx, [ecx + 4]      ; cur = cur->next
#   1D: EB EB               jmp -21 (0x0A)
#   1F: C3                  ret
X86_LINKED_LIST_CODE_HEX = (
    "8B4C2404"
    "8B542408"
    "31C0"
    "85C9"
    "7411"
    "015108"
    "8131A5000000"
    "034108"
    "8B4904"
    "EBEB"
    "C3"
)

WIDENED_NATIVE64_GOOD_CPP = """
std::uint32_t sum_and_mutate_list(Node* head, std::uint32_t delta) {
    static_assert(sizeof(Node) == 24, "Widened native64 Node must hold a real 64-bit Node* pointer");
    std::uint32_t total = 0;
    Node* cur = head;
    while (cur != nullptr) {
        cur->value += delta;
        cur->tag ^= 0xA5U;
        total += cur->value;
        cur = cur->next;
    }
    return total;
}
"""

WIDENED_NATIVE64_TRUNCATED_CPP = """
std::uint32_t sum_and_mutate_list(Node* head, std::uint32_t delta) {
    std::uint32_t total = 0;
    Node* cur = head;
    while (cur != nullptr) {
        cur->value += delta;
        cur->tag ^= 0xA5U;
        total += cur->value;
        // Deliberate 32-bit pointer truncation bug!
        cur = reinterpret_cast<Node*>(
            static_cast<std::uintptr_t>(
                static_cast<std::uint32_t>(
                    reinterpret_cast<std::uintptr_t>(cur->next)
                )
            )
        );
    }
    return total;
}
"""

WIDENED_NATIVE64_DRIFT_CPP = """
std::uint32_t sum_and_mutate_list(Node* head, std::uint32_t delta) {
    std::uint32_t total = 0;
    Node* cur = head;
    while (cur != nullptr) {
        // Deliberate semantic drift (+1) to verify x86-vs-native64 diffing
        cur->value += delta + 1U;
        cur->tag ^= 0xA5U;
        total += cur->value;
        cur = cur->next;
    }
    return total;
}
"""


def _make_linked_list_spec(name: str, cpp_code: str) -> dict:
    return {
        "name": name,
        "structs": {
            "Node": [
                {"name": "tag", "type": "u32"},
                {"name": "next", "type": "ptr", "target": "Node"},
                {"name": "value", "type": "u32"},
            ]
        },
        "objects": [
            {"id": "n0", "struct": "Node", "fields": {"tag": 0x10, "next": "@n1", "value": 100}},
            {"id": "n1", "struct": "Node", "fields": {"tag": 0x20, "next": "@n2", "value": 250}},
            {"id": "n2", "struct": "Node", "fields": {"tag": 0x30, "next": "@n3", "value": 400}},
            {"id": "n3", "struct": "Node", "fields": {"tag": 0x40, "next": None, "value": 50}},
        ],
        "call": {
            "entry_symbol": "sum_and_mutate_list",
            "calling_convention": "cdecl",
            "args": [{"ref": "n0"}, {"u32": 7}],
            "return_type": "u32",
        },
        "x86_baseline": {
            "code_hex": X86_LINKED_LIST_CODE_HEX,
            "base_va": 0x00401000,
        },
        "native64_cpp": {
            "code": cpp_code,
        },
    }


class TestAbove4GbTortureGate(unittest.TestCase):
    def test_e2e_positive_parity_10_launches_above_4gb(self) -> None:
        """Real x86 Unicorn vs. real Win64 MEM_TOP_DOWN >4 GB across 10/10 fresh launches."""
        spec = _make_linked_list_spec(
            name="linked_list_sum_and_mutate_positive",
            cpp_code=WIDENED_NATIVE64_GOOD_CPP,
        )
        with tempfile.TemporaryDirectory(prefix="w2w_above4gb_pos_") as tmp:
            out_dir = Path(tmp) / "build"
            report_path = Path(tmp) / "report.json"

            report = gate.verify_x86_vs_native64_parity(
                spec=spec,
                out_dir=out_dir,
                launches=10,
                report_out=report_path,
            )

            self.assertEqual(report["schema"], gate.SCHEMA_VERSION)
            self.assertTrue(report["passed"], msg=f"Gate unexpectedly failed: {report.get('failure_reason')}")
            self.assertEqual(report["launches_requested"], 10)
            self.assertEqual(report["launches_passed"], 10)
            self.assertTrue(report["deterministic"])
            self.assertTrue(report["semantic_parity"])
            self.assertTrue(report["all_allocations_above_4gb"])
            self.assertGreaterEqual(report["min_allocated_address"], 0x1_0000_0000)
            self.assertFalse(report["access_violation_detected"])
            self.assertFalse(report["below_4gb_violation_detected"])
            self.assertEqual(report["parity_diffs"], [])

            # Verify PE32+ AMD64 + HIGHENTROPYVA + DYNAMICBASE
            pe = report["pe_verification"]
            self.assertTrue(pe["valid_pe32_plus_x64"])
            self.assertEqual(pe["machine"], "0x8664")
            self.assertEqual(pe["magic"], "0x020B")
            self.assertTrue(pe["high_entropy_va"])
            self.assertTrue(pe["dynamic_base"])

            # Verify expected semantic result: (100+7) + (250+7) + (400+7) + (50+7) = 828
            baseline = report["x86_baseline"]
            self.assertEqual(baseline["return_value"], 828)
            self.assertEqual(baseline["objects"]["n0"], {"tag": 0x10 ^ 0xA5, "next": "@n1", "value": 107})
            self.assertEqual(baseline["objects"]["n1"], {"tag": 0x20 ^ 0xA5, "next": "@n2", "value": 257})
            self.assertEqual(baseline["objects"]["n2"], {"tag": 0x30 ^ 0xA5, "next": "@n3", "value": 407})
            self.assertEqual(baseline["objects"]["n3"], {"tag": 0x40 ^ 0xA5, "next": None, "value": 57})

            # Verify every single one of the 10 launches had 64-bit pointers, >4 GB allocs, and exact checksum parity
            self.assertEqual(len(report["native64_runs"]), 10)
            for run in report["native64_runs"]:
                self.assertTrue(run["passed"])
                self.assertEqual(run["ptr_size"], 8)
                self.assertTrue(run["all_allocations_above_4gb"])
                self.assertGreaterEqual(run["min_allocated_address"], 0x1_0000_0000)
                self.assertTrue(run["matches_x86_baseline"])
                self.assertEqual(run["state_checksum"], baseline["state_checksum"])

            # Verify JSON report on disk matches schema
            disk_report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(disk_report["schema"], "win2win.above4gb-torture.v1")
            self.assertTrue(disk_report["passed"])

    def test_negative_control_pointer_truncation_caught_deterministically(self) -> None:
        """Deliberate 32-bit pointer truncation fails closed with 0xC0000005 access violation."""
        spec = _make_linked_list_spec(
            name="linked_list_pointer_truncation_negative",
            cpp_code=WIDENED_NATIVE64_TRUNCATED_CPP,
        )
        with tempfile.TemporaryDirectory(prefix="w2w_above4gb_trunc_") as tmp:
            out_dir = Path(tmp) / "build"
            report = gate.run_above4gb_torture_gate(
                spec=spec,
                out_dir=out_dir,
                launches=3,
            )

            self.assertEqual(report["schema"], "win2win.above4gb-torture.v1")
            self.assertFalse(report["passed"])
            self.assertEqual(report["launches_passed"], 0)
            self.assertTrue(report["access_violation_detected"])
            self.assertEqual(report["failure_category"], "pointer_truncation_access_violation")
            self.assertEqual(len(report["native64_runs"]), 3)
            for run in report["native64_runs"]:
                self.assertFalse(run["passed"])
                self.assertTrue(run["access_violation"])
                self.assertEqual(run["exit_code"], 0xC0000005)
                self.assertEqual(run["exit_code_hex"], "0xC0000005")

    def test_negative_control_semantic_drift_caught(self) -> None:
        """Non-crashing scalar mutation drift fails closed against x86 Unicorn baseline."""
        spec = _make_linked_list_spec(
            name="linked_list_semantic_drift_negative",
            cpp_code=WIDENED_NATIVE64_DRIFT_CPP,
        )
        with tempfile.TemporaryDirectory(prefix="w2w_above4gb_drift_") as tmp:
            out_dir = Path(tmp) / "build"
            report = gate.run_above4gb_torture_gate(
                spec=spec,
                out_dir=out_dir,
                launches=2,
            )

            self.assertFalse(report["passed"])
            self.assertFalse(report["semantic_parity"])
            self.assertFalse(report["access_violation_detected"])
            self.assertEqual(report["failure_category"], "semantic_parity_mismatch")
            self.assertGreater(len(report["parity_diffs"]), 0)
            locations = {d["location"] for d in report["parity_diffs"]}
            self.assertIn("return_value", locations)
            self.assertIn("n0.value", locations)

    def test_cli_help_and_report_schema(self) -> None:
        """Verify CLI --help, end-to-end --spec execution, and fail-closed CLI exit code."""
        help_proc = subprocess.run(
            [sys.executable, "-B", str(GATE_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
        for flag in ("--spec", "--out-dir", "--launches", "--report-out"):
            self.assertIn(flag, help_proc.stdout)

        with tempfile.TemporaryDirectory(prefix="w2w_above4gb_cli_") as tmp:
            tmp_path = Path(tmp)
            pos_spec_path = tmp_path / "pos_spec.json"
            pos_report_path = tmp_path / "pos_report.json"
            pos_spec_path.write_text(
                json.dumps(_make_linked_list_spec("cli_positive", WIDENED_NATIVE64_GOOD_CPP)),
                encoding="utf-8",
            )

            pos_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(GATE_SCRIPT),
                    "--spec",
                    str(pos_spec_path),
                    "--out-dir",
                    str(tmp_path / "pos_build"),
                    "--launches",
                    "2",
                    "--report-out",
                    str(pos_report_path),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(pos_proc.returncode, 0, msg=f"STDOUT:\n{pos_proc.stdout}\nSTDERR:\n{pos_proc.stderr}")
            pos_report = json.loads(pos_report_path.read_text(encoding="utf-8"))
            self.assertEqual(pos_report["schema"], "win2win.above4gb-torture.v1")
            self.assertTrue(pos_report["passed"])
            self.assertTrue(pos_report["all_allocations_above_4gb"])
            self.assertGreaterEqual(pos_report["min_allocated_address"], 0x1_0000_0000)

            # Fail-closed CLI check on pointer truncation spec
            neg_spec_path = tmp_path / "neg_spec.json"
            neg_report_path = tmp_path / "neg_report.json"
            neg_spec_path.write_text(
                json.dumps(_make_linked_list_spec("cli_negative_trunc", WIDENED_NATIVE64_TRUNCATED_CPP)),
                encoding="utf-8",
            )

            neg_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(GATE_SCRIPT),
                    "--spec",
                    str(neg_spec_path),
                    "--out-dir",
                    str(tmp_path / "neg_build"),
                    "--launches",
                    "2",
                    "--report-out",
                    str(neg_report_path),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(neg_proc.returncode, 1, msg="CLI must fail closed (exit 1) on pointer truncation")
            neg_report = json.loads(neg_report_path.read_text(encoding="utf-8"))
            self.assertEqual(neg_report["schema"], "win2win.above4gb-torture.v1")
            self.assertFalse(neg_report["passed"])
            self.assertTrue(neg_report["access_violation_detected"])


if __name__ == "__main__":
    unittest.main()
