#!/usr/bin/env python3
"""Automated toolchain hygiene, security, and clean-room compliance gate.

Runs static audits across all tracked repository files:
1. 100% valid Python AST across ``win2win.py``, ``tools/source-reconstruction/``,
   and ``tests/``.
2. Zero unguarded dynamic execution (``eval(``, ``exec(``, ``pickle.loads(``) in
   ``win2win.py`` and ``tools/source-reconstruction/*.py``.
3. Zero hardcoded personal user paths in tracked ``.py``, ``.hpp``, ``.cpp``,
   and ``.md`` files.
4. 100% valid clean-room signature packs under ``packs/*.json``
   (``schema == "win2win.signature-pack.v1"`` and zero forbidden binary keys).
5. Zero clean-room violations via ``cleanroom_recipes.audit_repository(...)``.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import cleanroom_recipes  # noqa: E402
import win2win_packs  # noqa: E402

FORBIDDEN_BINARY_KEYS: frozenset[str] = (
    cleanroom_recipes.FORBIDDEN_RECIPE_KEYS | win2win_packs.FORBIDDEN_PACK_KEYS
)

# Constructed dynamically so this test file never matches its own pattern.
_PERSONAL_USER_TOKEN = "ma" + "the"
_PERSONAL_PATH_RE = re.compile(
    rf"(?:[A-Za-z]:\\Users\\{_PERSONAL_USER_TOKEN}|/Users/{_PERSONAL_USER_TOKEN})",
    re.IGNORECASE,
)


def _git_tracked_files() -> list[str]:
    """Return POSIX-style relative paths of all git-tracked files."""
    try:
        out = subprocess.check_output(
            ["git", "ls-files"],
            cwd=str(REPO_ROOT),
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return [line.strip() for line in out.splitlines() if line.strip()]
    except (OSError, subprocess.CalledProcessError):
        # Fallback for source tarballs without .git metadata.
        skip = {
            ".git",
            "build",
            "generated",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
        }
        tracked: list[str] = []
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(REPO_ROOT).parts
            if any(part in skip for part in rel_parts):
                continue
            tracked.append(path.relative_to(REPO_ROOT).as_posix())
        return sorted(tracked)


def _find_forbidden_keys_recursive(obj: Any, path: str = "$") -> list[str]:
    """Recursively locate any forbidden binary-byte keys inside a JSON object."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            child = f"{path}.{k}"
            if k in FORBIDDEN_BINARY_KEYS:
                hits.append(child)
            hits.extend(_find_forbidden_keys_recursive(v, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys_recursive(item, f"{path}[{idx}]"))
    return hits


class TestToolchainHygiene(unittest.TestCase):
    """Repository-wide static hygiene, security, and clean-room gates."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tracked_files = _git_tracked_files()

    def test_01_all_tracked_python_files_valid_ast(self) -> None:
        """Every tracked .py file in win2win.py, tools/source-reconstruction/, and tests/ parses cleanly."""
        target_files = [
            rel
            for rel in self.tracked_files
            if rel == "win2win.py"
            or (
                rel.endswith(".py")
                and (
                    rel.startswith("tools/source-reconstruction/")
                    or rel.startswith("tests/")
                )
            )
        ]
        self.assertGreater(len(target_files), 0, "Expected tracked Python files to audit")

        errors: list[str] = []
        for rel in target_files:
            path = REPO_ROOT / rel
            if not path.is_file():
                continue
            try:
                source = path.read_text(encoding="utf-8-sig")
                ast.parse(source, filename=rel)
            except (OSError, SyntaxError, ValueError) as exc:
                errors.append(f"{rel}: {exc}")

        self.assertEqual(
            errors,
            [],
            f"Python AST syntax errors found ({len(errors)}):\n" + "\n".join(errors),
        )

    def test_02_zero_unsafe_dynamic_execution(self) -> None:
        """Zero unguarded eval(), exec(), or pickle.loads() calls in win2win.py and tools/source-reconstruction/*.py."""
        target_files = [
            rel
            for rel in self.tracked_files
            if rel == "win2win.py"
            or (
                rel.startswith("tools/source-reconstruction/")
                and rel.endswith(".py")
                and "/" not in rel[len("tools/source-reconstruction/") :]
            )
        ]
        self.assertGreater(
            len(target_files), 0, "Expected top-level reconstruction Python scripts"
        )

        violations: list[str] = []
        for rel in target_files:
            path = REPO_ROOT / rel
            if not path.is_file():
                continue
            source = path.read_text(encoding="utf-8-sig")
            tree = ast.parse(source, filename=rel)

            pickle_aliases: set[str] = {"pickle", "_pickle", "cPickle"}
            pickle_loads_aliases: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in ("pickle", "_pickle", "cPickle"):
                            pickle_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.module in ("pickle", "_pickle", "cPickle"):
                        for alias in node.names:
                            if alias.name == "loads":
                                pickle_loads_aliases.add(alias.asname or alias.name)

            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Name):
                    if func.id in ("eval", "exec"):
                        violations.append(f"{rel}:{node.lineno}: {func.id}()")
                    elif func.id in pickle_loads_aliases:
                        violations.append(f"{rel}:{node.lineno}: pickle.loads() via {func.id}()")
                elif isinstance(func, ast.Attribute):
                    if (
                        func.attr == "loads"
                        and isinstance(func.value, ast.Name)
                        and func.value.id in pickle_aliases
                    ):
                        violations.append(
                            f"{rel}:{node.lineno}: {func.value.id}.loads()"
                        )

        self.assertEqual(
            violations,
            [],
            f"Unsafe dynamic execution calls found ({len(violations)}):\n"
            + "\n".join(violations),
        )

    def test_03_zero_hardcoded_personal_user_paths(self) -> None:
        """Zero tracked .py/.hpp/.cpp/.md files contain hardcoded personal user directory paths."""
        checked_exts = {".py", ".hpp", ".cpp", ".md"}
        hits: list[str] = []
        for rel in self.tracked_files:
            path = REPO_ROOT / rel
            if path.suffix.lower() not in checked_exts or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if _PERSONAL_PATH_RE.search(line):
                    hits.append(f"{rel}:{lineno}: {line.strip()[:120]}")

        self.assertEqual(
            hits,
            [],
            f"Hardcoded personal user paths found ({len(hits)}):\n" + "\n".join(hits),
        )

    def test_04_all_cleanroom_packs_valid(self) -> None:
        """All packs/*.json parse as valid JSON with win2win.signature-pack.v1 schema and zero forbidden keys."""
        packs_dir = REPO_ROOT / "packs"
        pack_files = sorted(packs_dir.glob("*.json"))
        self.assertGreater(len(pack_files), 0, "Expected at least one packs/*.json file")

        for pack_path in pack_files:
            rel = pack_path.relative_to(REPO_ROOT).as_posix()
            raw = pack_path.read_text(encoding="utf-8")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                self.fail(f"{rel}: invalid JSON: {exc}")

            self.assertIsInstance(data, dict, f"{rel}: root must be a JSON object")
            self.assertEqual(
                data.get("schema"),
                "win2win.signature-pack.v1",
                f"{rel}: unexpected schema {data.get('schema')!r}",
            )
            forbidden = _find_forbidden_keys_recursive(data)
            self.assertEqual(
                forbidden,
                [],
                f"{rel}: forbidden binary keys found: {forbidden}",
            )
            # Also verify full schema validation via win2win_packs.validate_pack.
            win2win_packs.validate_pack(data, source_name=rel)

    def test_05_zero_cleanroom_repository_violations(self) -> None:
        """cleanroom_recipes.audit_repository reports zero flagged files."""
        report = cleanroom_recipes.audit_repository(REPO_ROOT)
        self.assertEqual(report.get("schema"), cleanroom_recipes.AUDIT_SCHEMA)
        self.assertTrue(
            report.get("clean"),
            f"Clean-room audit failed: {report.get('flagged_files')}",
        )
        self.assertEqual(
            len(report.get("flagged_files", [])),
            0,
            f"Flagged clean-room files: {report.get('flagged_files')}",
        )
        self.assertEqual(
            report["summary"]["total_flagged_files"],
            0,
            f"Unexpected total_flagged_files: {report['summary']}",
        )


if __name__ == "__main__":
    unittest.main()
