"""Portable unit tests for tools/source-reconstruction/hot_path_prioritizer.py.

Does NOT require BFBC2Game.exe; safe for CI environments.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools" / "source-reconstruction"))

import hot_path_prioritizer as hpp  # noqa: E402


class TestHotPathPrioritizer(unittest.TestCase):
    def _make_sample_profiles(self, root: Path) -> Path:
        profiles_dir = root / "profiles"
        p1 = profiles_dir / "sample_callgraph"
        p1.mkdir(parents=True)
        (p1 / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.reconstruction-profile.v1",
                    "name": "sample_callgraph",
                    "regions": {
                        "cg_hot_caller_00401000": {"start": "0x00401000", "end": "0x00401040"},
                        "cg_cold_caller_00401100": {"start": "0x00401100", "end": "0x00401120"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (p1 / "sample_callgraph.cpp").write_text(
            """
std::uint32_t __cdecl recovered_sample_callgraph_hot_caller_00401000(void* self) {
    ops->invoke_callee(0x00501000u, 0u, 0u);
    ops->invoke_callee(0x00401100u, 0u, 0u);
    return 0u;
}
std::uint32_t __cdecl recovered_sample_callgraph_cold_caller_00401100(void* self) {
    ops->invoke_callee(0x00502000u, 0u, 0u);
    return 0u;
}
""",
            encoding="utf-8",
        )
        return profiles_dir

    def _make_sample_telemetry(self, path: Path) -> Path:
        doc = {
            "schema": "win2win.hybrid-telemetry.v1",
            "dll_imports_isolated": True,
            "host_module_base": "0x00400000",
            "detours_installed": 3,
            "recovered_calls_executed": 125,
            "hooks_registered": 3,
            "hooks_active": 3,
            "total_recovered_hits": 125,
            "total_fallback_hits": 25,
            "hooks": [
                {"name": "cg_hot_caller_00401000", "target_va": "0x00401000", "installed": True, "hits": 100},
                {"name": "cg_cold_caller_00401100", "target_va": "0x00401100", "installed": True, "hits": 25},
                {"name": "cg_unused_00401200", "target_va": "0x00401200", "installed": True, "hits": 0},
            ],
        }
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_burn_down_metrics_and_callee_neighbor_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir = self._make_sample_profiles(root)
            tel_path = self._make_sample_telemetry(root / "telemetry.json")

            profile_index = hpp.index_profiles(profiles_dir)
            self.assertEqual(profile_index["profiles_indexed"], 1)
            self.assertIn(0x00501000, profile_index["va_to_callees"][0x00401000])

            tel_doc = hpp.parse_telemetry_file(tel_path)
            report, priority = hpp.compute_burn_down_and_priorities([tel_doc], profile_index=profile_index)

            self.assertEqual(report["schema"], "win2win.burn-down-report.v1")
            self.assertEqual(report["executed_recovered_calls"], 125)
            self.assertEqual(report["executed_fallback_calls"], 25)
            self.assertAlmostEqual(report["live_recovered_ratio"], 125 / 150, places=5)
            self.assertEqual(report["distinct_hooks_fired"], 2)
            self.assertEqual(report["simultaneous_detours_installed"], 3)
            self.assertEqual(len(report["top_25_hottest_live_functions"]), 2)
            self.assertEqual(report["top_25_hottest_live_functions"][0]["name"], "cg_hot_caller_00401000")
            self.assertEqual(report["top_25_hottest_live_functions"][0]["hits"], 100)

            # 0x00401100 is already recovered so it must NOT appear in priority_vas
            p_vas = [e["va"] for e in priority["priority_vas"]]
            self.assertEqual(p_vas, ["0x00501000", "0x00502000"])
            self.assertEqual(priority["priority_vas"][0]["frequency"], 100)
            self.assertEqual(priority["priority_vas"][0]["sources"], ["hot_hook_callee"])

    def test_frida_json_and_csv_trace_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir = self._make_sample_profiles(root)
            tel_path = self._make_sample_telemetry(root / "telemetry.json")

            trace_json = root / "stalker.json"
            trace_json.write_text(
                json.dumps(
                    {
                        "targets": [
                            {"target_va": "0x00600000", "count": 500},
                            {"target_va": "0x00501000", "count": 40},
                            {"target_va": "0x00401000", "count": 999},  # already recovered
                        ]
                    }
                ),
                encoding="utf-8",
            )
            trace_csv = root / "branches.csv"
            trace_csv.write_text(
                "target_va,hits\n0x00600000,100\n0x00700000,250\n",
                encoding="utf-8",
            )

            out_report = root / "report.json"
            out_prio = root / "priority.json"
            rc = hpp.main(
                [
                    "--telemetry",
                    str(tel_path),
                    "--trace",
                    str(trace_json),
                    "--trace",
                    str(trace_csv),
                    "--profiles-dir",
                    str(profiles_dir),
                    "--out-report",
                    str(out_report),
                    "--out-priority-vas",
                    str(out_prio),
                ]
            )
            self.assertEqual(rc, 0)

            report = json.loads(out_report.read_text(encoding="utf-8"))
            prio = json.loads(out_prio.read_text(encoding="utf-8"))

            # fallback = 25 (telemetry) + 500 + 40 + 100 + 250 (unrecovered trace) = 915
            self.assertEqual(report["executed_fallback_calls"], 915)
            self.assertEqual(report["trace_recovered_calls"], 999)
            self.assertAlmostEqual(report["live_recovered_ratio"], 125 / (125 + 915), places=5)

            # Ranking: 0x00600000 (600) > 0x00700000 (250) > 0x00501000 (40+100=140) > 0x00502000 (25)
            vas_and_freq = [(e["va"], e["frequency"]) for e in prio["priority_vas"]]
            self.assertEqual(
                vas_and_freq,
                [
                    ("0x00600000", 600),
                    ("0x00700000", 250),
                    ("0x00501000", 140),
                    ("0x00502000", 25),
                ],
            )
            self.assertEqual(prio["priority_vas"][2]["sources"], ["hot_hook_callee", "trace_fallback"])

    def test_txt_priority_output_and_invalid_schema_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tel_path = self._make_sample_telemetry(root / "telemetry.json")
            out_txt = root / "priority.txt"
            trace_json = root / "trace.json"
            trace_json.write_text(json.dumps({"0x00800010": 15, "0x00800020": 50}), encoding="utf-8")

            rc = hpp.main(
                [
                    "--telemetry",
                    str(tel_path),
                    "--trace",
                    str(trace_json),
                    "--profiles-dir",
                    str(root / "missing_profiles"),
                    "--out-priority-vas",
                    str(out_txt),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out_txt.read_text(encoding="utf-8").splitlines(), ["0x00800020", "0x00800010"])

            bad_tel = root / "bad.json"
            bad_tel.write_text(json.dumps({"schema": "wrong.v1"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                hpp.parse_telemetry_file(bad_tel)


if __name__ == "__main__":
    unittest.main()
