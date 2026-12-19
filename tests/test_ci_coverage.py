"""Fail-closed CI coverage, workflow trigger, and pyproject.toml contract guard."""

from __future__ import annotations

import fnmatch
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
RECON_WORKFLOW = WORKFLOWS_DIR / "win32-reconstruction.yml"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
TESTS_DIR = REPO_ROOT / "tests"


def _extract_event_paths(workflow_text: str, event_name: str) -> list[str]:
    """Extract `paths:` glob entries under `on.<event_name>:` without PyYAML."""
    lines = workflow_text.splitlines()
    in_on = False
    in_event = False
    in_paths = False
    event_indent = -1
    paths_indent = -1
    paths: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))

        if indent == 0:
            in_on = stripped == "on:"
            in_event = False
            in_paths = False
            continue

        if not in_on:
            continue

        if stripped == f"{event_name}:":
            in_event = True
            event_indent = indent
            in_paths = False
            continue

        if in_event and indent <= event_indent:
            in_event = False
            in_paths = False
            continue

        if in_event and stripped == "paths:":
            in_paths = True
            paths_indent = indent
            continue

        if in_paths:
            if indent <= paths_indent:
                in_paths = False
                continue
            if stripped.startswith("- "):
                raw = stripped[2:].strip()
                if (raw.startswith("'") and raw.endswith("'")) or (
                    raw.startswith('"') and raw.endswith('"')
                ):
                    raw = raw[1:-1]
                paths.append(raw)

    return paths


def _path_covered_by_globs(sample_path: str, globs: list[str]) -> bool:
    """Return True if a repository-relative path matches any GitHub Actions glob."""
    for pattern in globs:
        if pattern == sample_path:
            return True
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if sample_path == prefix or sample_path.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(sample_path, pattern):
            return True
    return False


class TestCiCoverageAndPackaging(unittest.TestCase):
    """Ensure CI never silently drops unit tests, triggers, or clean-room gates."""

    def test_pyproject_toml_valid_and_complete(self) -> None:
        self.assertTrue(PYPROJECT_PATH.is_file(), "pyproject.toml must exist at repository root")
        data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))

        project = data.get("project", {})
        self.assertEqual(project.get("name"), "win2win")
        self.assertIn("3.11", str(project.get("requires-python", "")))

        ruff = data.get("tool", {}).get("ruff", {})
        self.assertEqual(ruff.get("line-length"), 120)
        self.assertEqual(ruff.get("target-version"), "py311")
        self.assertIn("lint", ruff)
        self.assertTrue(ruff["lint"].get("select"), "tool.ruff.lint.select must be non-empty")

        pytest_cfg = data.get("tool", {}).get("pytest", {}).get("ini_options", {})
        self.assertIn("tests", pytest_cfg.get("testpaths", []))

        w2w_tests = data.get("tool", {}).get("win2win", {}).get("tests", {})
        self.assertEqual(w2w_tests.get("start_dir"), "tests")
        self.assertEqual(w2w_tests.get("pattern"), "test_*.py")
        self.assertIsInstance(w2w_tests.get("local_only_exclusions"), list)

    def test_cleanroom_audit_wired_into_ci(self) -> None:
        all_workflows = {
            p.name: p.read_text(encoding="utf-8")
            for p in sorted(WORKFLOWS_DIR.glob("*.yml"))
        }
        self.assertTrue(all_workflows, "Expected GitHub Actions workflows in .github/workflows/")
        combined = "\n".join(all_workflows.values())
        self.assertRegex(
            combined,
            r"cleanroom_recipes\.py\s+[^\n]*--audit[^\n]*--strict",
            "CI must run cleanroom_recipes.py --audit --strict",
        )

    def test_all_cleanroom_unit_tests_covered_in_ci(self) -> None:
        pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
        exclusions = set(
            pyproject.get("tool", {})
            .get("win2win", {})
            .get("tests", {})
            .get("local_only_exclusions", [])
        )

        test_files = sorted(p.name for p in TESTS_DIR.glob("test_*.py"))
        self.assertGreaterEqual(len(test_files), 60, "Expected full unit test suite in tests/")

        cleanroom_tests = [name for name in test_files if name not in exclusions]

        workflow_texts = [
            p.read_text(encoding="utf-8") for p in sorted(WORKFLOWS_DIR.glob("*.yml"))
        ]
        combined = "\n".join(workflow_texts)

        discover_pattern = re.compile(
            r"unittest\s+discover\s+[^\n]*-s\s+tests\b[^\n]*-p\s+['\"]?test_\*\.py['\"]?"
        )
        has_unittest_discover = bool(discover_pattern.search(combined))

        if has_unittest_discover:
            # Verify every clean-room test_*.py file is importable and discoverable
            # by unittest with zero discovery errors.
            loader = unittest.TestLoader()
            suite = loader.discover(str(TESTS_DIR), pattern="test_*.py")
            self.assertEqual(
                loader.errors,
                [],
                f"unittest discovery reported import/load errors: {loader.errors}",
            )

            discovered_modules: set[str] = set()

            def _collect(node: unittest.TestSuite | unittest.TestCase) -> None:
                if isinstance(node, unittest.TestSuite):
                    for child in node:
                        _collect(child)
                else:
                    discovered_modules.add(node.__class__.__module__.split(".")[-1] + ".py")

            _collect(suite)
            orphaned = [name for name in cleanroom_tests if name not in discovered_modules]
            self.assertEqual(
                orphaned,
                [],
                f"Clean-room test files not discovered by unittest: {orphaned}",
            )
        else:
            orphaned = [
                name
                for name in cleanroom_tests
                if f"tests/{name}" not in combined and f"tests.{name[:-3]}" not in combined
            ]
            self.assertEqual(
                orphaned,
                [],
                f"Clean-room test files missing from CI workflows: {orphaned}",
            )

    def test_reconstruction_workflow_path_triggers_complete(self) -> None:
        self.assertTrue(RECON_WORKFLOW.is_file(), "win32-reconstruction.yml must exist")
        wf_text = RECON_WORKFLOW.read_text(encoding="utf-8")

        required_samples = [
            "packs/example/pack.json",
            "win2win.py",
            "src/runtime/win32.cpp",
            "tools/source-reconstruction/widen_x64.py",
            "tests/test_ci_coverage.py",
            "pyproject.toml",
        ]

        for event_name in ("push", "pull_request"):
            globs = _extract_event_paths(wf_text, event_name)
            self.assertTrue(globs, f"Expected paths: trigger under on.{event_name}:")
            for sample in required_samples:
                self.assertTrue(
                    _path_covered_by_globs(sample, globs),
                    f"win32-reconstruction.yml on.{event_name}.paths does not cover {sample!r} (globs={globs})",
                )

    def test_workflows_do_not_depend_on_local_machine_paths(self) -> None:
        for wf in sorted(WORKFLOWS_DIR.glob("*.yml")):
            text = wf.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"C:\\Games|C:\\Tools\\ghidra",
                f"{wf.name} must not hardcode local machine paths",
            )


if __name__ == "__main__":
    unittest.main()
