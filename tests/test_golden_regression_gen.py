"""Clean-room unit tests for tools/source-reconstruction/golden_regression_gen.py."""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO_ROOT / "tools" / "source-reconstruction" / "golden_regression_gen.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("golden_regression_gen", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_rich_synthetic_trace() -> dict:
    """Build a deterministic rich synthetic trace with I/O, 2 framebuffers, audio PCM, and API calls."""
    # Frame 0: 4x4 RGBA (64 bytes)
    fb0_pixels = bytearray()
    for y in range(4):
        for x in range(4):
            fb0_pixels.extend([40 + x * 10, 80 + y * 10, 120, 255])

    # Frame 1: 4x4 RGB (48 bytes)
    fb1_pixels = bytearray()
    for y in range(4):
        for x in range(4):
            fb1_pixels.extend([10 + x * 15, 20 + y * 15, 200])

    pcm_chunk_0 = bytes([0x00, 0x10, 0xFF, 0x0F] * 16)
    pcm_chunk_1 = bytes([0x12, 0x34, 0x56, 0x78] * 16)

    return {
        "provenance": {
            "source_binary": "synthetic_game.exe",
            "arch": "x86",
            "capture_seed": 1337,
        },
        "io_traces": {
            "stdin": {"text": "start_campaign --deterministic\n"},
            "stdout": {"text": "BOOT OK\nFRAME 0\nFRAME 1\n"},
            "file_reads": [
                {
                    "path": "data/config.ini",
                    "offset": 0,
                    "data": "fullscreen=0\nvsync=1\n",
                },
                {
                    "path": "data/level0.pak",
                    "offset": 512,
                    "data_b64": base64.b64encode(b"\xDE\xAD\xBE\xEF" * 8).decode("ascii"),
                },
            ],
            "file_writes": [
                {
                    "path": "saves/slot0.sav",
                    "offset": 0,
                    "data": "SAVE_V1_CHECKSUM_OK",
                }
            ],
        },
        "framebuffers": [
            {
                "frame_index": 0,
                "width": 4,
                "height": 4,
                "format": "RGBA",
                "pixels_b64": base64.b64encode(bytes(fb0_pixels)).decode("ascii"),
            },
            {
                "frame_index": 1,
                "width": 4,
                "height": 4,
                "format": "RGB",
                "pixels_b64": base64.b64encode(bytes(fb1_pixels)).decode("ascii"),
            },
        ],
        "audio_traces": {
            "sample_rate": 48000,
            "channels": 2,
            "sample_format": "pcm_s16le",
            "underrun_count": 0,
            "buffers": [
                {
                    "index": 0,
                    "pcm_b64": base64.b64encode(pcm_chunk_0).decode("ascii"),
                    "underrun_count": 0,
                },
                {
                    "index": 1,
                    "pcm_b64": base64.b64encode(pcm_chunk_1).decode("ascii"),
                    "underrun_count": 0,
                },
            ],
        },
        "api_calls": [
            {
                "index": 0,
                "subsystem": "Win32",
                "api": "CreateFileW",
                "args": {"path": "data/config.ini", "access": "GENERIC_READ"},
                "return_code": 100,
            },
            {
                "index": 1,
                "subsystem": "D3D11",
                "api": "D3D11CreateDeviceAndSwapChain",
                "args": {"feature_level": "11_0", "width": 4, "height": 4},
                "return_code": 0,
            },
            {
                "index": 2,
                "subsystem": "DirectInput",
                "api": "DirectInput8Create",
                "args": {"version": "0x0800"},
                "return_code": 0,
            },
            {
                "index": 3,
                "subsystem": "XAudio2",
                "api": "XAudio2Create",
                "args": {"flags": 0},
                "return_code": 0,
            },
            {
                "index": 4,
                "subsystem": "D3D11",
                "api": "IDXGISwapChain::Present",
                "args": {"sync_interval": 1, "flags": 0},
                "return_code": 0,
            },
        ],
    }


def _mutate_framebuffer_pixel(
    trace: dict, frame_idx: int, byte_offset: int, delta: int
) -> dict:
    mutated = copy.deepcopy(trace)
    raw = bytearray(base64.b64decode(mutated["framebuffers"][frame_idx]["pixels_b64"]))
    raw[byte_offset] = max(0, min(255, raw[byte_offset] + delta))
    mutated["framebuffers"][frame_idx]["pixels_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
    return mutated


class GoldenRegressionGenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_1_generate_suite_and_matching_replay_passes(self) -> None:
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp) / "synthetic-suite"
            replay_path = Path(tmp) / "matching_replay.json"
            report_path = Path(tmp) / "pass_report.json"

            result = self.mod.generate_golden_suite(
                trace,
                suite_dir,
                project_name="SyntheticGame",
                max_channel_delta=0,
            )

            # All 4 standalone artifacts must exist
            for key in ("manifest", "runner", "unittest", "ci_workflow"):
                self.assertTrue(Path(result["files"][key]).is_file(), f"Missing {key}")

            manifest = json.loads((suite_dir / "golden_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "win2win.golden-regression.v1")
            self.assertEqual(len(manifest["framebuffers"]), 2)
            self.assertEqual(len(manifest["audio_traces"]["buffers"]), 2)
            self.assertEqual(manifest["audio_traces"]["underrun_count"], 0)
            self.assertEqual(len(manifest["api_calls"]), 5)

            workflow_text = (suite_dir / "golden-ci.yml").read_text(encoding="utf-8")
            self.assertIn("Golden Regression Suite (SyntheticGame)", workflow_text)
            self.assertIn("run_golden_regression.py", workflow_text)
            self.assertIn("test_golden_suite.py", workflow_text)

            replay_path.write_text(json.dumps(trace), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(suite_dir / "run_golden_regression.py"),
                    "--replay",
                    str(replay_path),
                    "--report-out",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["passed"])
            self.assertEqual(report["summary"]["io_diff_count"], 0)
            self.assertEqual(report["summary"]["framebuffer_diff_count"], 0)
            self.assertEqual(report["summary"]["audio_diff_count"], 0)
            self.assertEqual(report["summary"]["api_diff_count"], 0)

    def test_2a_corrupted_pixel_beyond_tolerance_fails(self) -> None:
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp) / "suite"
            self.mod.generate_golden_suite(
                trace, suite_dir, project_name="PixelFailTest", max_channel_delta=2
            )
            # Corrupt 1 channel by +5 (> max_channel_delta=2)
            regressed = _mutate_framebuffer_pixel(trace, frame_idx=0, byte_offset=4, delta=5)
            replay_path = Path(tmp) / "regressed_pixel.json"
            replay_path.write_text(json.dumps(regressed), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(suite_dir / "run_golden_regression.py"),
                    str(replay_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertEqual(report["summary"]["framebuffer_diff_count"], 1)
            fb_diff = report["diffs"]["framebuffers"][0]
            self.assertEqual(fb_diff["reason"], "pixel_delta_exceeded")
            self.assertEqual(fb_diff["frame_index"], 0)
            self.assertEqual(fb_diff["max_observed_channel_delta"], 5)
            self.assertEqual(fb_diff["first_mismatch"]["pixel_index"], 1)
            self.assertEqual(fb_diff["first_mismatch"]["delta"], 5)

    def test_2b_audio_underrun_fails_closed(self) -> None:
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp) / "suite"
            self.mod.generate_golden_suite(trace, suite_dir, project_name="AudioUnderrunTest")

            regressed = copy.deepcopy(trace)
            regressed["audio_traces"]["underrun_count"] = 1
            replay_path = Path(tmp) / "regressed_audio.json"
            replay_path.write_text(json.dumps(regressed), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(suite_dir / "run_golden_regression.py"),
                    "--replay",
                    str(replay_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertGreaterEqual(report["summary"]["audio_diff_count"], 1)
            self.assertEqual(report["diffs"]["audio"][0]["reason"], "audio_underrun")
            self.assertEqual(report["diffs"]["audio"][0]["actual_underrun_count"], 1)

    def test_2c_missing_and_reordered_api_calls_fail(self) -> None:
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp) / "suite"
            self.mod.generate_golden_suite(trace, suite_dir, project_name="ApiSequenceTest")

            # Case 1: Reordered API calls (swap index 2 and 3)
            reordered = copy.deepcopy(trace)
            reordered["api_calls"][2], reordered["api_calls"][3] = (
                reordered["api_calls"][3],
                reordered["api_calls"][2],
            )
            reordered_path = Path(tmp) / "reordered_api.json"
            reordered_path.write_text(json.dumps(reordered), encoding="utf-8")

            proc_reorder = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(suite_dir / "run_golden_regression.py"),
                    "--replay",
                    str(reordered_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_reorder.returncode, 1)
            rep_reorder = json.loads(proc_reorder.stdout)
            self.assertFalse(rep_reorder["passed"])
            self.assertGreaterEqual(rep_reorder["summary"]["api_diff_count"], 2)
            self.assertEqual(
                rep_reorder["diffs"]["api_calls"][0]["reason"],
                "api_order_or_call_mismatch",
            )

            # Case 2: Missing API call (drop final Present call)
            missing = copy.deepcopy(trace)
            missing["api_calls"].pop()
            missing_path = Path(tmp) / "missing_api.json"
            missing_path.write_text(json.dumps(missing), encoding="utf-8")

            proc_missing = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(suite_dir / "run_golden_regression.py"),
                    "--replay",
                    str(missing_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_missing.returncode, 1)
            rep_missing = json.loads(proc_missing.stdout)
            self.assertFalse(rep_missing["passed"])
            self.assertEqual(rep_missing["diffs"]["api_calls"][0]["reason"], "api_count_mismatch")

    def test_2d_bounded_channel_delta_within_tolerance_passes(self) -> None:
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp) / "suite"
            self.mod.generate_golden_suite(
                trace, suite_dir, project_name="BoundedToleranceTest", max_channel_delta=2
            )

            # 1-channel delta of +1 (<= max_channel_delta=2) on frame 1
            within_tol = _mutate_framebuffer_pixel(trace, frame_idx=1, byte_offset=3, delta=1)
            replay_path = Path(tmp) / "within_tol.json"
            replay_path.write_text(json.dumps(within_tol), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(suite_dir / "run_golden_regression.py"),
                    "--replay",
                    str(replay_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["summary"]["framebuffer_diff_count"], 0)
            frame1_res = [r for r in report["framebuffer_results"] if r["frame_index"] == 1][0]
            self.assertEqual(frame1_res["match_mode"], "bounded_tolerance")
            self.assertEqual(frame1_res["max_observed_channel_delta"], 1)

    def test_2e_io_digest_mismatch_fails_closed(self) -> None:
        trace = _make_rich_synthetic_trace()
        manifest = self.mod.freeze_golden_trace(trace, project_name="IoMismatchTest")
        regressed = copy.deepcopy(trace)
        regressed["io_traces"]["stdout"] = {"text": "BOOT OK\nFRAME 0\nFRAME CORRUPT\n"}
        report = self.mod.compare_replay_against_golden(manifest, regressed)
        self.assertFalse(report["passed"])
        self.assertEqual(report["summary"]["io_diff_count"], 1)
        self.assertEqual(report["diffs"]["io"][0]["category"], "stdout")

    def test_3_generated_unittest_wrapper_passes(self) -> None:
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp) / "unit-suite"
            replay_path = Path(tmp) / "candidate.json"
            replay_path.write_text(json.dumps(trace), encoding="utf-8")

            self.mod.generate_golden_suite(
                trace, suite_dir, project_name="UnittestDiscoveryTarget"
            )

            # Run python -m unittest on generated test_golden_suite.py (zero-game mode)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    str(suite_dir),
                    "-p",
                    "test_golden_suite.py",
                    "-v",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertIn("OK", proc.stderr)

            # Also run with WIN2WIN_GOLDEN_REPLAY_JSON pointed at matching replay
            env = dict(os.environ)
            env["WIN2WIN_GOLDEN_REPLAY_JSON"] = str(replay_path)
            proc_ext = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    str(suite_dir),
                    "-p",
                    "test_golden_suite.py",
                    "-v",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ext.returncode, 0, msg=proc_ext.stdout + proc_ext.stderr)

    def test_4_cli_help_end_to_end_and_schema_validation(self) -> None:
        # CLI --help
        help_proc = subprocess.run(
            [sys.executable, "-B", str(MODULE_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
        for flag in (
            "--project-name",
            "--trace-json",
            "--out-dir",
            "--max-channel-delta",
            "--verify-replay",
            "--report-out",
        ):
            self.assertIn(flag, help_proc.stdout)

        # CLI end-to-end generation + --verify-replay + --report-out
        trace = _make_rich_synthetic_trace()
        with tempfile.TemporaryDirectory() as tmp:
            trace_path = Path(tmp) / "orig_trace.json"
            out_dir = Path(tmp) / "cli-suite"
            report_path = Path(tmp) / "cli_report.json"
            trace_path.write_text(json.dumps(trace), encoding="utf-8")

            cli_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(MODULE_PATH),
                    "--project-name",
                    "CliEndToEnd",
                    "--trace-json",
                    str(trace_path),
                    "--out-dir",
                    str(out_dir),
                    "--max-channel-delta",
                    "2",
                    "--verify-replay",
                    str(trace_path),
                    "--report-out",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_proc.returncode, 0, msg=cli_proc.stdout + cli_proc.stderr)
            cli_report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(cli_report["passed"])
            self.assertEqual(cli_report["manifest_schema"], "win2win.golden-regression.v1")

        # Schema validation checks
        manifest = self.mod.freeze_golden_trace(trace, project_name="SchemaCheck")
        self.assertEqual(self.mod.validate_golden_manifest(manifest), [])

        bad_schema = copy.deepcopy(manifest)
        bad_schema["schema"] = "wrong.schema.v0"
        self.assertTrue(self.mod.validate_golden_manifest(bad_schema))

        bad_audio_trace = copy.deepcopy(trace)
        bad_audio_trace["audio_traces"]["underrun_count"] = 2
        with self.assertRaises(ValueError):
            self.mod.freeze_golden_trace(bad_audio_trace, project_name="BadGoldenAudio")

        with self.assertRaises(ValueError):
            self.mod.freeze_golden_trace(trace, project_name="BadDelta", max_channel_delta=300)


if __name__ == "__main__":
    unittest.main()
