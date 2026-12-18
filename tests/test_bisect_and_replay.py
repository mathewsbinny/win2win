"""CI-portable unit tests for automated live hook bisector and record-and-replay oracle.

Does not require BFBC2Game.exe.
Run with: python -B tests/test_bisect_and_replay.py -v
"""

from __future__ import annotations

import copy
import io
import json
import math
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
HYBRID_LOADER_DIR = REPO_ROOT / "tools" / "source-reconstruction" / "hybrid_loader"
RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"

sys.path.insert(0, str(HYBRID_LOADER_DIR))
sys.path.insert(0, str(RECON_DIR))

import bisect_hooks  # noqa: E402
import record_replay_oracle  # noqa: E402


def _make_manifest(count: int) -> dict:
    return {
        "schema": "win2win.hybrid-hook-manifest.v1",
        "target": "synthetic_target.exe",
        "preferred_image_base": "0x00400000",
        "hooks": [
            {
                "name": f"hook_{i:04d}",
                "module": f"profiles/mod_{i // 100}",
                "target_va": f"0x{0x00401000 + i * 0x10:08x}",
                "expected_prefix_hex": "558bec83ec",
            }
            for i in range(count)
        ],
    }


def _make_replay_frames(count: int) -> list[dict]:
    frames: list[dict] = []
    for i in range(count):
        frames.append(
            {
                "frame_index": i,
                "inputs": {
                    "keys": ["W", "SPACE"] if (i % 3 == 0) else ["W"],
                    "mouse": {"dx": i * 2, "dy": -i, "buttons": 1 if (i % 4 == 0) else 0},
                    "pad": {"lx": 128, "ly": -64, "buttons": 0},
                },
                "qpc_ticks": 166_667 * (i + 1),
                "sim_time_ms": round((i + 1) * (1000.0 / 60.0), 4),
                "rng_seeds": [0xCAFE0000 + i, 0xBEEF0000 ^ i],
                "io_digests": {
                    "file_reads": [
                        {
                            "path": "levels/mp_001/terrain.dbx",
                            "offset": i * 4096,
                            "length": 4096,
                            "sha256": record_replay_oracle.sha256_hex(f"file:{i}"),
                        }
                    ],
                    "network_reads": [
                        {
                            "endpoint": "127.0.0.1:19567",
                            "length": 64,
                            "sha256": record_replay_oracle.sha256_hex(f"net:{i}"),
                        }
                    ],
                },
                "oracle": {
                    "framebuffer_sha256": record_replay_oracle.sha256_hex(f"fb_frame_{i}"),
                    "audio_sha256": record_replay_oracle.sha256_hex(f"audio_frame_{i}"),
                    "memory_sha256": record_replay_oracle.sha256_hex(f"mem_frame_{i}"),
                    "state_words": {
                        "entity_count": 64 + i,
                        "camera_x": 12.5 + float(i) * 0.125,
                        "camera_y": -3.25 + float(i) * 0.0625,
                    },
                },
            }
        )
    return frames


class TestHookBisector(unittest.TestCase):
    def test_bisect_1000_hooks_range_mode_cli_and_endpoints(self) -> None:
        culprit_idx = 731
        n_hooks = 1000
        with tempfile.TemporaryDirectory(prefix="test_bisect_range_") as td:
            tmp = Path(td)
            manifest_path = tmp / "hooks_1000.json"
            manifest_path.write_text(json.dumps(_make_manifest(n_hooks)), encoding="utf-8")

            reproducer_py = tmp / "repro_range.py"
            reproducer_py.write_text(
                "import os, sys\n"
                "lo, hi = map(int, os.environ['WIN2WIN_HYBRID_HOOK_RANGE'].split(':'))\n"
                f"sys.exit(1 if (lo <= {culprit_idx} < hi) else 0)\n",
                encoding="utf-8",
            )
            json_out = tmp / "bisect_report.json"

            cmd = [
                sys.executable,
                "-B",
                str(HYBRID_LOADER_DIR / "bisect_hooks.py"),
                "--manifest",
                str(manifest_path),
                "--reproducer-cmd",
                f'"{sys.executable}" -B "{reproducer_py}"',
                "--verify-endpoints",
                "--json-out",
                str(json_out),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertIn("step 1/10: testing [0..500) ...", proc.stdout)

            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.hook-bisect.v1")
            self.assertEqual(report["status"], "culprit_found")
            self.assertEqual(report["total_hooks"], n_hooks)
            self.assertEqual(report["max_bisect_steps"], math.ceil(math.log2(n_hooks)))
            self.assertLessEqual(report["bisect_steps"], 10)
            self.assertEqual(report["culprit_index"], culprit_idx)
            self.assertEqual(report["culprit_hook"]["name"], f"hook_{culprit_idx:04d}")
            self.assertEqual(
                report["culprit_hook"]["target_va"],
                f"0x{0x00401000 + culprit_idx * 0x10:08x}",
            )
            self.assertTrue(report["endpoint_checks"]["zero_hooks_passed"])
            self.assertFalse(report["endpoint_checks"]["all_hooks_passed"])
            self.assertEqual(report["total_runs"], report["bisect_steps"] + 2)

    def test_bisect_1000_hooks_allowlist_mode(self) -> None:
        culprit_idx = 731
        culprit_va = f"0x{0x00401000 + culprit_idx * 0x10:08x}"
        with tempfile.TemporaryDirectory(prefix="test_bisect_allow_") as td:
            tmp = Path(td)
            manifest_path = tmp / "hooks_1000.json"
            manifest_path.write_text(json.dumps(_make_manifest(1000)), encoding="utf-8")

            reproducer_py = tmp / "repro_allowlist.py"
            reproducer_py.write_text(
                "import os, sys\n"
                "from pathlib import Path\n"
                "assert 'WIN2WIN_HYBRID_HOOK_RANGE' not in os.environ\n"
                "lines = {l.strip().lower() for l in Path(os.environ['WIN2WIN_HYBRID_HOOK_ALLOWLIST']).read_text(encoding='utf-8').splitlines() if l.strip()}\n"
                f"sys.exit(1 if '{culprit_va}' in lines else 0)\n",
                encoding="utf-8",
            )

            hooks = bisect_hooks.load_hooks_manifest(manifest_path)
            buf = io.StringIO()
            report = bisect_hooks.bisect_hooks(
                hooks,
                reproducer_cmd=f'"{sys.executable}" -B "{reproducer_py}"',
                verify_endpoints=True,
                mode="allowlist",
                progress_stream=buf,
            )
            self.assertEqual(report["status"], "culprit_found")
            self.assertEqual(report["culprit_index"], culprit_idx)
            self.assertLessEqual(report["bisect_steps"], 10)
            self.assertIn("culprit pinpointed: index=731", buf.getvalue())

    def test_bisect_endpoint_short_circuits(self) -> None:
        hooks = bisect_hooks.load_hooks_manifest(_make_manifest(32)["hooks"])

        # Baseline (0 hooks) fails -> stops immediately.
        rep_base = bisect_hooks.bisect_hooks(
            hooks,
            evaluator=lambda lo, hi, subset: 1,
            verify_endpoints=True,
        )
        self.assertEqual(rep_base["status"], "baseline_failed")
        self.assertEqual(rep_base["total_runs"], 1)
        self.assertIsNone(rep_base["culprit_index"])

        # All hooks pass -> stops immediately after endpoint checks.
        rep_all = bisect_hooks.bisect_hooks(
            hooks,
            evaluator=lambda lo, hi, subset: 0,
            verify_endpoints=True,
        )
        self.assertEqual(rep_all["status"], "all_hooks_passed")
        self.assertEqual(rep_all["total_runs"], 2)
        self.assertIsNone(rep_all["culprit_index"])


class TestRecordReplayOracle(unittest.TestCase):
    def test_matching_x86_vs_x64_replays_pass(self) -> None:
        frames = _make_replay_frames(16)
        baseline = record_replay_oracle.record_session(
            frames,
            target="BFBC2Game.exe",
            arch="x86",
            qpc_frequency=10_000_000,
            initial_rng_seed=0x1337,
        )
        candidate = record_replay_oracle.record_session(
            copy.deepcopy(frames),
            target="BFBC2Game_x64.exe",
            arch="x64",
            qpc_frequency=10_000_000,
            initial_rng_seed=0x1337,
        )
        self.assertEqual(baseline["schema"], "win2win.replay-session.v1")
        self.assertEqual(candidate["schema"], "win2win.replay-session.v1")

        report = record_replay_oracle.replay_and_compare(baseline, candidate, max_ulp=0)
        self.assertEqual(report["schema"], "win2win.replay-compare.v1")
        self.assertTrue(report["passed"])
        self.assertEqual(report["frames_compared"], 16)
        self.assertEqual(report["baseline_arch"], "x86")
        self.assertEqual(report["candidate_arch"], "x64")
        self.assertIsNone(report["first_divergence"])
        self.assertEqual(report["divergences"], [])

    def test_deliberate_framebuffer_audio_memory_divergences(self) -> None:
        base_frames = _make_replay_frames(16)
        baseline = record_replay_oracle.record_session(base_frames, arch="x86")

        cases = [
            (7, "framebuffer", "framebuffer_sha256", record_replay_oracle.sha256_hex("corrupted_fb")),
            (11, "audio", "audio_sha256", record_replay_oracle.sha256_hex("corrupted_audio")),
            (4, "memory", "memory_sha256", record_replay_oracle.sha256_hex("corrupted_memory")),
        ]
        for target_frame, expected_subsystem, field_name, bad_digest in cases:
            with self.subTest(subsystem=expected_subsystem, frame=target_frame):
                cand_frames = copy.deepcopy(base_frames)
                cand_frames[target_frame]["oracle"][field_name] = bad_digest
                candidate = record_replay_oracle.record_session(cand_frames, arch="x64")

                report = record_replay_oracle.replay_and_compare(baseline, candidate, max_ulp=0)
                self.assertFalse(report["passed"])
                self.assertEqual(report["divergence_count"], 1)
                first = report["first_divergence"]
                self.assertIsNotNone(first)
                self.assertEqual(first["frame_index"], target_frame)
                self.assertEqual(first["subsystem"], expected_subsystem)
                self.assertEqual(first["diff"]["field"], field_name)
                self.assertEqual(first["diff"]["candidate"], bad_digest)

    def test_state_words_ulp_tolerance(self) -> None:
        base_frames = _make_replay_frames(6)
        cand_frames = copy.deepcopy(base_frames)

        # Perturb camera_x on frame 3 by exactly 1 float32 ULP.
        orig = float(base_frames[3]["oracle"]["state_words"]["camera_x"])
        orig_bits = struct.unpack("<I", struct.pack("<f", orig))[0]
        bumped = struct.unpack("<f", struct.pack("<I", orig_bits + 1))[0]
        cand_frames[3]["oracle"]["state_words"]["camera_x"] = bumped

        baseline = record_replay_oracle.record_session(base_frames, arch="x86")
        candidate = record_replay_oracle.record_session(cand_frames, arch="x64")

        strict = record_replay_oracle.replay_and_compare(baseline, candidate, max_ulp=0)
        self.assertFalse(strict["passed"])
        self.assertEqual(strict["first_divergence"]["frame_index"], 3)
        self.assertEqual(strict["first_divergence"]["subsystem"], "state")
        self.assertEqual(strict["first_divergence"]["diff"]["key"], "camera_x")
        self.assertEqual(strict["first_divergence"]["diff"]["ulp_distance"], 1)

        relaxed = record_replay_oracle.replay_and_compare(baseline, candidate, max_ulp=1)
        self.assertTrue(relaxed["passed"])
        self.assertIsNone(relaxed["first_divergence"])

    def test_cli_record_and_compare(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_replay_cli_") as td:
            tmp = Path(td)
            base_json = tmp / "baseline_x86.json"
            cand_json = tmp / "candidate_x64.json"
            cmp_ok_json = tmp / "compare_ok.json"
            cmp_fail_json = tmp / "compare_fail.json"

            # Record baseline x86 and candidate x64 via CLI
            for out_path, arch in ((base_json, "x86"), (cand_json, "x64")):
                res = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(RECON_DIR / "record_replay_oracle.py"),
                        "--record",
                        "--synthetic-frames",
                        "8",
                        "--arch",
                        arch,
                        "--seed",
                        "42",
                        "--json-out",
                        str(out_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)

            # Compare matching sessions -> exit 0
            res_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(RECON_DIR / "record_replay_oracle.py"),
                    "--compare",
                    str(base_json),
                    str(cand_json),
                    "--json-out",
                    str(cmp_ok_json),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stdout + res_ok.stderr)
            self.assertTrue(json.loads(cmp_ok_json.read_text(encoding="utf-8"))["passed"])

            # Mutate frame 5 memory digest -> exit 1
            cand_data = json.loads(cand_json.read_text(encoding="utf-8"))
            cand_data["frames"][5]["oracle"]["memory_sha256"] = "0" * 64
            cand_json.write_text(json.dumps(cand_data, indent=2), encoding="utf-8")

            res_fail = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(RECON_DIR / "record_replay_oracle.py"),
                    "--compare",
                    str(base_json),
                    str(cand_json),
                    "--json-out",
                    str(cmp_fail_json),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_fail.returncode, 1, msg=res_fail.stdout + res_fail.stderr)
            fail_rep = json.loads(cmp_fail_json.read_text(encoding="utf-8"))
            self.assertFalse(fail_rep["passed"])
            self.assertEqual(fail_rep["first_divergence"]["frame_index"], 5)
            self.assertEqual(fail_rep["first_divergence"]["subsystem"], "memory")


if __name__ == "__main__":
    unittest.main()
