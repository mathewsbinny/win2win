#!/usr/bin/env python3
"""CI-portable unit tests for the unified Win2Win CLI (win2win.py).

Does NOT require BFBC2Game.exe or any proprietary game binaries.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "win2win.py"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import win2win  # noqa: E402


def _run_cli(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CLI_PATH), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestWin2WinCLI(unittest.TestCase):
    """Tests for top-level CLI UX, status reporting, and subcommand delegation."""

    def test_help_lists_all_subcommands(self) -> None:
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        out = proc.stdout
        self.assertIn("usage: win2win.py", out)
        expected_commands = [
            "status",
            "convert",
            "bisect",
            "doctor",
            "dashboard",
            "provenance",
            "perf",
            "fp-drift",
            "sanitize",
            "high-addr",
            "enrich",
            "replay",
            "dll-convert",
            "crt-package",
            "boundaries",
            "cleanroom",
            "raise-cfg",
            "link-direct",
            "build-win32",
            "build-x64",
            "x86-vs-x64",
            "image-bridge",
            "inspect-exports",
            "inspect-func",
            "trace-chain",
            "export-project",
            "verify-scc",
            "promote-pointers",
            "reoffset-structs",
            "torture-4gb",
            "convert-dll",
            "export-cross-platform",
            "modernize",
            "refactor-semantic",
            "export-sdk",
            "packs",
            "golden-suite",
            "profile",
            "optimize",
        ]
        self.assertEqual(len(win2win.COMMANDS), 39)
        for cmd in expected_commands:
            self.assertIn(cmd, out, msg=f"Missing subcommand '{cmd}' in --help")

    def test_version_and_unknown_command(self) -> None:
        ver = _run_cli("--version")
        self.assertEqual(ver.returncode, 0, msg=ver.stderr)
        self.assertIn("win2win", ver.stdout)

        bad = _run_cli("does-not-exist")
        self.assertEqual(bad.returncode, 2)
        self.assertIn("unknown command", bad.stderr)

    def test_missing_delegated_script_returns_clean_error(self) -> None:
        rc = win2win._delegate_script("tools/source-reconstruction/_nonexistent_tool.py", [])
        self.assertEqual(rc, 2)

    def test_status_synthetic_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            profiles_dir = root / "profiles"

            # Profile 1: Frostbite subsystem with 2 regions and 2 stubs (1 tramp, 2 callees)
            p1 = profiles_dir / "frostbite_render_test"
            p1.mkdir(parents=True)
            (p1 / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "frostbite_render_test",
                        "regions": {
                            "fn_a": {"start": "0x00401000", "end": "0x00401020"},
                            "fn_b": {"start": "0x00401030", "end": "0x00401050"},
                        },
                        "stubs": {
                            "callee_00500000": {"address": "0x00500000"},
                            "tramp_00500000": {"address": "0x00500000"},
                            "callee_00401030": {"address": "0x00401030"},  # already verified
                            "callee_00500010": {"address": "0x00500010"},
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Profile 2: Havok subsystem with 1 unique region + 1 overlapping region
            p2 = profiles_dir / "havok_physics_test"
            p2.mkdir(parents=True)
            (p2 / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "havok_physics_test",
                        "regions": {
                            "fn_b_dup": {"start": "0x00401030", "end": "0x00401050"},
                            "fn_c": {"start": "0x00402000", "end": "0x00402040"},
                        },
                        "stubs": {
                            "callee_00500000": {"address": "0x00500000"},
                        },
                    }
                ),
                encoding="utf-8",
            )

            hooks_path = root / "hooks.json"
            hooks_path.write_text(
                json.dumps(
                    {
                        "schema": "win2win.hybrid-hook-manifest.v1",
                        "hooks": [
                            {"target_va": "0x00401000"},
                            {"target_va": "0x00401030"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Human-readable output
            human = _run_cli(
                "status",
                "--profiles-dir",
                str(profiles_dir),
                "--hooks-manifest",
                str(hooks_path),
                "--total-target",
                "10",
            )
            self.assertEqual(human.returncode, 0, msg=human.stderr)
            first_line = human.stdout.splitlines()[0]
            self.assertIn("Win2Win Status: 30.0% verified (3 / 10)", first_line)
            self.assertIn("2 profiles", first_line)
            self.assertIn("2 hooks", first_line)
            self.assertIn("0x00500000", first_line)
            self.assertNotIn("0x00401030", first_line)

            # JSON output
            js = _run_cli(
                "status",
                "--json",
                "--profiles-dir",
                str(profiles_dir),
                "--hooks-manifest",
                str(hooks_path),
                "--total-target",
                "10",
            )
            self.assertEqual(js.returncode, 0, msg=js.stderr)
            payload = json.loads(js.stdout)
            self.assertEqual(payload["schema"], "win2win.status.v1")
            self.assertEqual(payload["verified_functions"], 3)
            self.assertEqual(payload["total_regions"], 4)
            self.assertEqual(payload["total_target"], 10)
            self.assertAlmostEqual(payload["verified_percent"], 30.0, places=2)
            self.assertEqual(payload["remaining_functions"], 7)
            self.assertEqual(payload["profile_count"], 2)
            self.assertEqual(payload["hooks_total"], 2)
            self.assertEqual(payload["hooks_unique_vas"], 2)
            self.assertEqual(
                payload["top_blockers"],
                [
                    {"va": "0x00500000", "profile_refs": 2},
                    {"va": "0x00500010", "profile_refs": 1},
                ],
            )
            self.assertIn("Frostbite Engine", payload["subsystems"])
            self.assertIn("Havok Physics", payload["subsystems"])

    def test_status_real_repo_human_and_json(self) -> None:
        human = _run_cli("status", "--total-target", "98358")
        self.assertEqual(human.returncode, 0, msg=human.stderr)
        first_line = human.stdout.splitlines()[0]
        self.assertTrue(first_line.startswith("Win2Win Status:"), msg=first_line)
        self.assertIn("verified", first_line)
        self.assertIn("profiles", first_line)
        self.assertIn("hooks", first_line)
        self.assertIn("blockers:", first_line)

        js = _run_cli("status", "--json", "--total-target", "98358")
        self.assertEqual(js.returncode, 0, msg=js.stderr)
        payload = json.loads(js.stdout)
        self.assertEqual(payload["schema"], "win2win.status.v1")
        self.assertGreaterEqual(payload["profile_count"], 0)
        self.assertGreaterEqual(payload["verified_functions"], 0)
        self.assertGreaterEqual(payload["hooks_total"], 0)
        self.assertEqual(payload["total_target"], 98358)
        self.assertIsInstance(payload["hooks_manifest_found"], bool)
        self.assertIsInstance(payload["top_blockers"], list)

    def test_provenance_repo_root(self) -> None:
        proc = _run_cli("provenance", "--repo-root", ".")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], "win2win.provenance-audit.v1")
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["total_violations"], 0)

    def test_wave34_delegated_script_mappings(self) -> None:
        expected = {
            "raise-cfg": "tools/source-reconstruction/raise_cfg_to_typed_cpp.py",
            "link-direct": "tools/source-reconstruction/direct_call_linker.py",
            "build-win32": "tools/source-reconstruction/build_standalone_win32.py",
            "build-x64": "tools/source-reconstruction/build_standalone_x64.py",
        }
        for cmd, rel_path in expected.items():
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)

    def test_wave36_delegated_script_mappings(self) -> None:
        expected = {
            "x86-vs-x64": "tools/source-reconstruction/verify_x86_vs_x64_standalone.py",
            "image-bridge": "tools/source-reconstruction/pe_image_bridge.py",
        }
        for cmd, rel_path in expected.items():
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)

    def test_wave50c_native_inspector_mappings(self) -> None:
        expected = {
            "inspect-exports": "tools/source-reconstruction/native_inspector.py",
            "inspect-func": "tools/source-reconstruction/native_inspector.py",
            "trace-chain": "tools/source-reconstruction/native_inspector.py",
        }
        for cmd, rel_path in expected.items():
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)
            self.assertIn(cmd, win2win.SUBCOMMAND_DELEGATED)

    def test_wave52a_export_project_mapping(self) -> None:
        self.assertEqual(
            win2win.DELEGATED_SCRIPTS.get("export-project"),
            "tools/source-reconstruction/project_exporter.py",
        )
        self.assertNotIn("export-project", win2win.SUBCOMMAND_DELEGATED)

    def test_wave59_delegated_script_mappings(self) -> None:
        expected = {
            "promote-pointers": "tools/source-reconstruction/pointer_promoter.py",
            "reoffset-structs": "tools/source-reconstruction/struct_reoffset.py",
            "torture-4gb": "tools/source-reconstruction/above4gb_torture_gate.py",
        }
        registered_names = {name for name, _rel, _desc in win2win.COMMANDS}
        self.assertEqual(len(win2win.COMMANDS), 39)
        for cmd, rel_path in expected.items():
            self.assertIn(cmd, registered_names)
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)
            self.assertNotIn(cmd, win2win.SUBCOMMAND_DELEGATED)

    def test_wave60_delegated_script_mappings(self) -> None:
        expected = {
            "convert-dll": "tools/source-reconstruction/convert_dll_x64.py",
            "export-cross-platform": "tools/source-reconstruction/cross_platform_emitter.py",
        }
        registered_names = {name for name, _rel, _desc in win2win.COMMANDS}
        self.assertEqual(len(win2win.COMMANDS), 39)
        for cmd, rel_path in expected.items():
            self.assertIn(cmd, registered_names)
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)
            self.assertNotIn(cmd, win2win.SUBCOMMAND_DELEGATED)

    def test_wave61_modernize_mapping(self) -> None:
        registered_names = {name for name, _rel, _desc in win2win.COMMANDS}
        self.assertEqual(len(win2win.COMMANDS), 39)
        self.assertIn("modernize", registered_names)
        self.assertEqual(
            win2win.DELEGATED_SCRIPTS.get("modernize"),
            "tools/source-reconstruction/security_modernizer.py",
        )
        self.assertNotIn("modernize", win2win.SUBCOMMAND_DELEGATED)

    def test_wave62_delegated_script_mappings(self) -> None:
        expected = {
            "refactor-semantic": "tools/source-reconstruction/semantic_refactor.py",
            "export-sdk": "tools/source-reconstruction/sdk_exporter.py",
            "packs": "tools/source-reconstruction/win2win_packs.py",
        }
        registered_names = {name for name, _rel, _desc in win2win.COMMANDS}
        self.assertEqual(len(win2win.COMMANDS), 39)
        for cmd, rel_path in expected.items():
            self.assertIn(cmd, registered_names)
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)
            self.assertNotIn(cmd, win2win.SUBCOMMAND_DELEGATED)
            if (REPO_ROOT / rel_path).is_file():
                with self.subTest(subcommand=cmd):
                    proc = _run_cli(cmd, "--help")
                    self.assertEqual(
                        proc.returncode,
                        0,
                        msg=f"{cmd} --help failed: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )
                    self.assertIn("usage:", proc.stdout.lower())

    def test_wave63_delegated_script_mappings(self) -> None:
        expected = {
            "golden-suite": "tools/source-reconstruction/golden_regression_gen.py",
            "profile": "tools/source-reconstruction/hotspot_profiler.py",
            "optimize": "tools/source-reconstruction/closed_loop_optimizer.py",
        }
        registered_names = {name for name, _rel, _desc in win2win.COMMANDS}
        self.assertEqual(len(win2win.COMMANDS), 39)
        for cmd, rel_path in expected.items():
            self.assertIn(cmd, registered_names)
            self.assertEqual(win2win.DELEGATED_SCRIPTS.get(cmd), rel_path)
            self.assertNotIn(cmd, win2win.SUBCOMMAND_DELEGATED)
            if (REPO_ROOT / rel_path).is_file():
                with self.subTest(subcommand=cmd):
                    proc = _run_cli(cmd, "--help")
                    self.assertEqual(
                        proc.returncode,
                        0,
                        msg=f"{cmd} --help failed: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )
                    self.assertIn("usage:", proc.stdout.lower())

    def test_delegated_subcommand_help(self) -> None:
        subcommands = [
            "convert",
            "bisect",
            "dashboard",
            "perf",
            "fp-drift",
            "sanitize",
            "enrich",
            "replay",
            "raise-cfg",
            "link-direct",
            "build-win32",
            "x86-vs-x64",
            "image-bridge",
            "inspect-exports",
            "inspect-func",
            "trace-chain",
            "export-project",
            "verify-scc",
        ]
        for optional_sub in (
            "build-x64",
            "promote-pointers",
            "reoffset-structs",
            "torture-4gb",
            "convert-dll",
            "export-cross-platform",
            "modernize",
            "refactor-semantic",
            "export-sdk",
            "packs",
            "golden-suite",
            "profile",
            "optimize",
        ):
            if (REPO_ROOT / win2win.DELEGATED_SCRIPTS[optional_sub]).is_file():
                subcommands.append(optional_sub)
        for sub in subcommands:
            with self.subTest(subcommand=sub):
                proc = _run_cli(sub, "--help")
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"{sub} --help failed: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )
                self.assertIn("usage:", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()
