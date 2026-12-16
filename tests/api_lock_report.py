"""Exercise saved API lock summaries without running any guest programs."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from summarize_api_lock import summarize


def bucket(lower, upper, count):
    return {"lower_ns": lower, "upper_ns": upper, "count": count}


def pair(waiter, holder, count, elapsed):
    return {"waiter_thunk_va": waiter, "waiter_api": f"fixture!{waiter}",
            "initial_holder_thunk_va": holder, "initial_holder_api": f"fixture!{holder}",
            "contended": count, "total_wait_ns": elapsed}


def fixture():
    return {"api_dispatch_lock": {
        "acquisitions": 7, "contended": 6, "total_wait_ns": 17, "max_wait_ns": 7,
        "hold_segments": 8, "total_hold_ns": 113, "max_hold_segment_ns": 32,
        "by_api": [
            {"thunk_va": 1, "api": "fixture!1", "acquisitions": 4, "contended": 3,
             "total_wait_ns": 10, "max_wait_ns": 7, "hold_segments": 4,
             "total_hold_ns": 21, "max_hold_segment_ns": 9},
            {"thunk_va": 2, "api": "fixture!2", "acquisitions": 3, "contended": 3,
             "total_wait_ns": 7, "max_wait_ns": 4, "hold_segments": 4,
             "total_hold_ns": 92, "max_hold_segment_ns": 32},
        ],
        "by_wait_pair": [pair(2, 1, 1, 4), pair(1, 2, 2, 10)],
        "unattributed_contended": 3, "unattributed_wait_ns": 3,
        "contended_wait_ns_histogram": [bucket(0, 0, 1), bucket(1, 1, 1), bucket(2, 3, 2), bucket(4, 7, 2)],
        "hold_segment_ns_histogram": [bucket(1, 1, 1), bucket(2, 3, 1), bucket(8, 15, 2),
                                      bucket(16, 31, 3), bucket(32, 63, 1)],
    }}


class ApiLockReportTests(unittest.TestCase):
    def test_bounds_and_ranked_attribution(self):
        row = summarize({"process": fixture()})
        wait, hold = row["contended_wait"], row["hold_segment"]
        self.assertEqual((wait["sample_count"], hold["sample_count"]), (6, 8))
        self.assertEqual(wait["percentile_bounds_ns"], {
            "p50": {"lower_ns": 2, "upper_ns": 3},
            "p95": {"lower_ns": 4, "upper_ns": 7},
            "p99": {"lower_ns": 4, "upper_ns": 7},
        })
        self.assertEqual(hold["percentile_bounds_ns"]["p95"], {"lower_ns": 32, "upper_ns": 63})
        attribution = row["wait_pair_attribution"]
        self.assertEqual(attribution["ranked"], [pair(1, 2, 2, 10), pair(2, 1, 1, 4)])
        self.assertEqual((attribution["unattributed_contended"], attribution["unattributed_wait_ns"]), (3, 3))

    def test_no_telemetry_or_no_samples(self):
        for legacy in ({}, {"process": None}):
            self.assertEqual(summarize(legacy)["status"], "unavailable")
        zero = {key: 0 for key in ("acquisitions", "contended", "total_wait_ns", "max_wait_ns",
                                  "hold_segments", "total_hold_ns", "max_hold_segment_ns")}
        zero.update(contended_wait_ns_histogram=[], hold_segment_ns_histogram=[])
        summary = summarize({"api_dispatch_lock": zero})
        self.assertEqual(summary["contended_wait"]["status"], "empty")
        self.assertEqual(summary["hold_segment"]["status"], "empty")

    def test_historical_aggregates(self):
        legacy = fixture()
        lock = legacy["api_dispatch_lock"]
        del lock["contended_wait_ns_histogram"], lock["hold_segment_ns_histogram"]
        summary = summarize(legacy)
        self.assertEqual(summary["contended_wait"]["status"], "unavailable")
        self.assertEqual(summary["hold_segment"]["total_ns"], 113)
        self.assertEqual(summary["wait_pair_attribution"]["status"], "available")

        for key in ("hold_segments", "total_hold_ns", "max_hold_segment_ns"):
            del lock[key]
            for api in lock["by_api"]:
                del api[key]
        for key in ("by_wait_pair", "unattributed_contended", "unattributed_wait_ns"):
            del lock[key]
        summary = summarize(legacy)
        self.assertEqual(summary["contended_wait"]["total_ns"], 17)
        self.assertEqual(summary["hold_segment"], {"status": "unavailable"})
        self.assertEqual(summary["wait_pair_attribution"], {"status": "unavailable"})

    def test_invalid_reports(self):
        reference = fixture()["api_dispatch_lock"]
        changes = (
            ("by_api", reference["by_api"][:1], "by_api acquisitions"),
            ("contended_wait_ns_histogram", [bucket(4, 7, 5)], "count differs"),
            ("contended_wait_ns_histogram", [bucket(2, 4, 6)], "invalid or out-of-order"),
            ("contended_wait_ns_histogram", [bucket(2, 3, 6)], "disagrees"),
            ("unattributed_wait_ns", True, "invalid unattributed_wait_ns"),
            ("by_wait_pair", [pair(1, 2, 2, 12)], "does not reconcile"),
            ("by_wait_pair", [pair(1, 2, 2, 14), pair(2, 1, 1, 1)], "does not reconcile"),
            ("by_wait_pair", [pair(1, 2, 2, 11), pair(2, 1, 1, 3)], "exceeds waiter"),
            ("by_wait_pair", [pair(1, 2, 2, 10), pair(3, 1, 1, 4)], "absent from by_api"),
            ("by_wait_pair", [pair(1, 2, 2, 10), pair(1, 2, 2, 10)], "duplicate wait pair"),
        )
        for key, value, diagnostic in changes:
            with self.subTest(key=key, diagnostic=diagnostic):
                lock = deepcopy(reference)
                lock[key] = value
                with self.assertRaisesRegex(ValueError, diagnostic):
                    summarize({"api_dispatch_lock": lock})

    def test_command_reports_unavailable_and_rejects_malformed_telemetry(self):
        with TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            command = [sys.executable, "-B", str(ROOT / "tools/summarize_api_lock.py"), str(report)]
            report.write_text('{"schema": "win2win.process.v1"}', encoding="utf-8")
            result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True)
            self.assertEqual(json.loads(result.stdout)["status"], "unavailable")

            report.write_text('{"api_dispatch_lock": []}', encoding="utf-8")
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertIn("api_dispatch_lock must be a JSON object", result.stderr)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
