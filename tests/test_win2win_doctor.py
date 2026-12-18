"""CI-portable unit and integration tests for tools/source-reconstruction/win2win_doctor.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
DOCTOR_SCRIPT = TOOLS_DIR / "win2win_doctor.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import win2win_doctor  # noqa: E402


EXPECTED_CHECK_IDS = {
    "python",
    "python_pefile",
    "python_capstone",
    "python_unicorn",
    "msvc_x86",
    "msvc_x64",
    "clang_llvm",
    "cmake",
    "ninja",
    "git",
    "ghidra_headless",
}


def _fake_check(
    check_id: str,
    status: str = "ok",
    *,
    required: bool = True,
    name: str | None = None,
    details: str = "ok",
    hint: str | None = None,
) -> dict:
    return {
        "id": check_id,
        "name": name or check_id,
        "required": required,
        "status": status,
        "version": "1.0.0" if status == "ok" else None,
        "path": "/fake/bin/" + check_id if status == "ok" else None,
        "details": details,
        "hint": hint,
    }


class TestWin2WinDoctorPure(unittest.TestCase):
    """Pure, OS-independent unit tests for report logic & formatting."""

    def test_optional_ghidra_warn_does_not_fail_even_under_strict(self) -> None:
        checks = [
            _fake_check("python", "ok", required=True),
            _fake_check("msvc_x86", "ok", required=True),
            _fake_check("msvc_x64", "ok", required=True),
            _fake_check(
                "ghidra_headless",
                "warn",
                required=False,
                name="Ghidra Headless (optional)",
                details="optional: analyzeHeadless.bat not found",
                hint="Set GHIDRA_INSTALL_DIR",
            ),
        ]
        rep_normal = win2win_doctor.build_report(checks, strict=False)
        self.assertEqual(rep_normal["schema"], win2win_doctor.REPORT_SCHEMA)
        self.assertTrue(rep_normal["all_required_passed"])
        self.assertEqual(rep_normal["overall_status"], "warn")
        self.assertEqual(rep_normal["summary"]["required_passed"], 3)
        self.assertEqual(rep_normal["summary"]["optional_total"], 1)

        rep_strict = win2win_doctor.build_report(checks, strict=True)
        self.assertTrue(rep_strict["all_required_passed"])
        self.assertEqual(rep_strict["overall_status"], "warn")

    def test_required_failure_marks_report_failed(self) -> None:
        checks = [
            _fake_check("python", "ok", required=True),
            _fake_check("msvc_x86", "fail", required=True, details="vcvars32.bat not found"),
            _fake_check("ghidra_headless", "ok", required=False),
        ]
        rep = win2win_doctor.build_report(checks, strict=False)
        self.assertFalse(rep["all_required_passed"])
        self.assertEqual(rep["overall_status"], "fail")
        self.assertEqual(rep["summary"]["required_failed"], 1)

    def test_required_warning_behavior_normal_vs_strict(self) -> None:
        checks = [
            _fake_check("python", "ok", required=True),
            _fake_check("clang_llvm", "warn", required=True, details="libclang missing"),
        ]
        rep_normal = win2win_doctor.build_report(checks, strict=False)
        self.assertTrue(rep_normal["all_required_passed"])
        self.assertEqual(rep_normal["overall_status"], "warn")

        rep_strict = win2win_doctor.build_report(checks, strict=True)
        self.assertFalse(rep_strict["all_required_passed"])
        self.assertEqual(rep_strict["overall_status"], "fail")

    def test_terminal_formatting_badges_and_hints(self) -> None:
        checks = [
            _fake_check("python", "ok", required=True, name="Python", details="Python 3.13"),
            _fake_check(
                "ghidra_headless",
                "warn",
                required=False,
                name="Ghidra Headless (optional)",
                details="optional: missing",
                hint="Set GHIDRA_INSTALL_DIR",
            ),
            _fake_check(
                "cmake",
                "fail",
                required=True,
                name="CMake",
                details="cmake not found",
                hint="Install CMake",
            ),
        ]
        rep = win2win_doctor.build_report(checks, strict=False)
        text = win2win_doctor.format_terminal_report(rep, use_color=False)
        self.assertIn("win2win.toolchain-doctor.v1", text)
        self.assertIn("[OK]", text)
        self.assertIn("[WARN]", text)
        self.assertIn("[FAIL]", text)
        self.assertIn("MISSING REQUIRED TOOLS", text)
        self.assertIn("hint: Install CMake", text)

        color_text = win2win_doctor.format_terminal_report(rep, use_color=True)
        self.assertIn("\033[32m[OK]\033[0m", color_text)
        self.assertIn("\033[33m[WARN]\033[0m", color_text)
        self.assertIn("\033[31m[FAIL]\033[0m", color_text)

    def test_check_python_package_missing(self) -> None:
        with mock.patch("importlib.import_module", side_effect=ModuleNotFoundError("no pkg")):
            chk = win2win_doctor.check_python_package("nonexistent_pkg")
        self.assertEqual(chk["status"], "fail")
        self.assertTrue(chk["required"])
        self.assertIn("pip install nonexistent_pkg", chk["hint"])


class TestWin2WinDoctorCLI(unittest.TestCase):
    """Live CLI integration tests for win2win_doctor.py."""

    def test_cli_json_and_json_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_out = Path(tmp) / "doctor.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DOCTOR_SCRIPT),
                    "--json",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertTrue(json_out.is_file(), msg=proc.stderr)
            report = json.loads(proc.stdout)
            file_report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report, file_report)
            self.assertEqual(report["schema"], "win2win.toolchain-doctor.v1")

            ids = {c["id"] for c in report["checks"]}
            self.assertEqual(ids, EXPECTED_CHECK_IDS)

            # Ghidra must always be optional
            ghidra = next(c for c in report["checks"] if c["id"] == "ghidra_headless")
            self.assertFalse(ghidra["required"])

            # Exit code must match all_required_passed
            expected_rc = 0 if report["all_required_passed"] else 1
            self.assertEqual(proc.returncode, expected_rc)

    def test_cli_terminal_checklist_mode(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(DOCTOR_SCRIPT), "--no-color", "--strict"],
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        self.assertIn("Win2Win Toolchain Doctor (win2win.toolchain-doctor.v1)", proc.stdout)
        self.assertIn("[OK]", proc.stdout)
        self.assertIn("Python", proc.stdout)
        self.assertIn("Ghidra Headless (optional)", proc.stdout)
        if win2win_doctor.find_vcvars("x86") and win2win_doctor.find_vcvars("x64"):
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertIn("READY", proc.stdout)


if __name__ == "__main__":
    unittest.main()
