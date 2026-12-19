#!/usr/bin/env python3
"""Clean-room unit tests for tools/source-reconstruction/semantic_refactor.py."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import semantic_refactor as sr  # noqa: E402


VERIFIED_MODULE_CPP = """\
#include <cstdint>

struct EntityState {
    std::uint32_t field_0x10;
    std::uint32_t field_0x14;
};

// Original note: FUN_00401200 uses arg0, arg1, and magic flags 0x01u / 0x02u
/* Block comment mentioning FUN_00401200 and field_0x10 and 0x01u */
static const char* kOrigDebugTag = "FUN_00401200:arg0:0x01u:0x02u";

std::uint32_t FUN_00401200(EntityState* state, std::uint32_t arg0, std::uint32_t arg1) {
    (void)kOrigDebugTag;
    std::uint32_t local_0008 = state->field_0x14 + arg0;
    if ((arg1 & 0x01u) != 0u) {
        local_0008 += 2u;
    }
    if ((arg1 & 0x02u) != 0u) {
        local_0008 += 10u;
    }
    if (local_0008 > state->field_0x10) {
        local_0008 = state->field_0x10;
    }
    state->field_0x14 = local_0008;
    return local_0008;
}
"""

PARITY_HARNESS_CPP = """\
#include <cstdio>

int main() {
    const std::uint32_t deltas[4] = {0u, 3u, 15u, 90u};
    const std::uint32_t flags[4] = {0u, 1u, 2u, 3u};
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 4; ++j) {
            EntityState st{100u, 10u};
            const std::uint32_t res = {{ENTRY_SYMBOL}}(&st, deltas[i], flags[j]);
            std::printf("%d:%d:%u:%u\\n", i, j, res, st.field_0x14);
        }
    }
    return 0;
}
"""

# Harness variant that does not depend on struct field names directly (uses helper constructor order)
PARITY_HARNESS_FIELD_AGNOSTIC_CPP = """\
#include <cstdio>

int main() {
    const std::uint32_t deltas[4] = {0u, 3u, 15u, 90u};
    const std::uint32_t flags[4] = {0u, 1u, 2u, 3u};
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 4; ++j) {
            EntityState st{100u, 10u};
            const std::uint32_t res = {{ENTRY_SYMBOL}}(&st, deltas[i], flags[j]);
            std::printf("%d:%d:%u\\n", i, j, res);
        }
    }
    return 0;
}
"""


class TestSemanticRefactor(unittest.TestCase):
    """End-to-end and unit tests for verification-gated semantic refactoring."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.vcvars64 = sr.find_vcvars64()
        if cls.vcvars64 is None:
            raise unittest.SkipTest("MSVC vcvars64.bat not available on this host")

    def test_1_positive_end_to_end_parity_gate_msvc(self) -> None:
        """Positive E2E: renames + enum class + Doxygen compile under MSVC /W4 /WX with bit-exact parity."""
        with tempfile.TemporaryDirectory(prefix="w2w_test_semref_pos_") as tmp:
            tmp_dir = Path(tmp)
            src_file = tmp_dir / "entity_health.cpp"
            src_file.write_text(VERIFIED_MODULE_CPP, encoding="utf-8")

            plan = sr.RefactorPlan(
                symbol_renames={
                    "FUN_00401200": "Entity::update_health",
                    "arg0": "delta_hp",
                    "arg1": "status_flags",
                    "local_0008": "next_hp",
                    "field_0x10": "max_health",
                    "field_0x14": "current_health",
                },
                enum_recoveries=(
                    sr.EnumRecoverySpec(
                        enum_name="HealthFlags",
                        members={"kRegenBoost": 0x01, "kShieldBonus": 0x02},
                        underlying_type="std::uint32_t",
                        bitflags=True,
                        doc_brief="Recovered entity health modifier flags.",
                    ),
                ),
                docstrings=(
                    sr.DoxygenSpec(
                        symbol="FUN_00401200",
                        brief="Updates entity health clamped to max_health.",
                        va="0x00401200",
                        verified="10/10",
                    ),
                ),
                auto_recover_enums=False,
                auto_doxygen=True,
                plan_source="test_plan",
            )

            report = sr.refactor_with_parity_gate(
                src_file,
                plan,
                harness_source=PARITY_HARNESS_FIELD_AGNOSTIC_CPP,
                entry_symbol_original="FUN_00401200",
                work_dir=tmp_dir / "build",
            )

            self.assertEqual(report.schema, sr.SCHEMA_VERSION)
            self.assertEqual(
                report.status,
                "accepted",
                msg=f"Expected accepted, got {report.status}: {report.parity.compiler_diagnostics}\n{report.parity.output_diff}",
            )
            self.assertTrue(report.accepted)
            self.assertFalse(report.rolled_back)
            self.assertTrue(report.parity.passed)
            self.assertTrue(report.parity.original_compile_ok)
            self.assertTrue(report.parity.candidate_compile_ok)
            self.assertEqual(report.parity.original_exit_code, 0)
            self.assertEqual(report.parity.candidate_exit_code, 0)
            self.assertEqual(
                report.parity.original_output_sha256,
                report.parity.candidate_output_sha256,
            )

            refactored = src_file.read_text(encoding="utf-8")
            # Identifier & namespace recovery verified
            self.assertIn("namespace Entity {", refactored)
            self.assertIn("update_health(", refactored)
            self.assertIn("delta_hp", refactored)
            self.assertIn("status_flags", refactored)
            self.assertIn("next_hp", refactored)
            self.assertIn("max_health", refactored)
            self.assertIn("current_health", refactored)
            # Enum class recovery verified
            self.assertIn("enum class HealthFlags : std::uint32_t", refactored)
            self.assertIn("to_underlying(HealthFlags::kRegenBoost)", refactored)
            self.assertIn("to_underlying(HealthFlags::kShieldBonus)", refactored)
            # Structured Doxygen docstrings verified
            self.assertIn("/// @brief Updates entity health clamped to max_health.", refactored)
            self.assertIn("/// @va 0x00401200", refactored)
            self.assertIn("/// @verified 10/10", refactored)
            # Comments and string literals must NEVER be corrupted
            self.assertIn(
                "// Original note: FUN_00401200 uses arg0, arg1, and magic flags 0x01u / 0x02u",
                refactored,
            )
            self.assertIn(
                "/* Block comment mentioning FUN_00401200 and field_0x10 and 0x01u */",
                refactored,
            )
            self.assertIn(
                '"FUN_00401200:arg0:0x01u:0x02u"',
                refactored,
            )

    def test_2_negative_control_parity_failure_automatic_rollback(self) -> None:
        """Negative control: subtly buggy LLM refactor (+1 instead of +2) triggers byte-exact rollback."""
        with tempfile.TemporaryDirectory(prefix="w2w_test_semref_neg_") as tmp:
            tmp_dir = Path(tmp)
            src_file = tmp_dir / "entity_health.cpp"
            original_bytes = VERIFIED_MODULE_CPP.encode("utf-8")
            src_file.write_bytes(original_bytes)

            buggy_llm_plan = sr.RefactorPlan(
                symbol_renames={
                    "FUN_00401200": "update_health",
                    "arg0": "delta_hp",
                    "arg1": "status_flags",
                    "local_0008": "next_hp",
                },
                code_substitutions=(
                    sr.CodeSubstitution(
                        old="next_hp += 2u;",
                        new="next_hp += 1u;",
                        description="Subtle off-by-one LLM hallucination",
                    ),
                ),
                auto_recover_enums=True,
                auto_doxygen=True,
                plan_source="buggy_llm_plan",
            )

            report = sr.refactor_with_parity_gate(
                src_file,
                buggy_llm_plan,
                harness_source=PARITY_HARNESS_CPP,
                entry_symbol_original="FUN_00401200",
                work_dir=tmp_dir / "build",
            )

            self.assertEqual(report.schema, sr.SCHEMA_VERSION)
            self.assertEqual(report.status, "rolled_back_on_parity_failure")
            self.assertFalse(report.accepted)
            self.assertTrue(report.rolled_back)
            self.assertTrue(report.byte_exact_rollback_verified)
            self.assertTrue(report.parity.original_compile_ok)
            self.assertTrue(report.parity.candidate_compile_ok)
            self.assertFalse(report.parity.passed)
            self.assertNotEqual(
                report.parity.original_output_sha256,
                report.parity.candidate_output_sha256,
            )
            self.assertIn("original_stdout", report.parity.output_diff)
            # File on disk MUST be restored byte-for-byte to verified original
            self.assertEqual(src_file.read_bytes(), original_bytes)
            self.assertEqual(report.final_sha256, report.original_sha256)

    def test_3_compile_error_automatic_rollback(self) -> None:
        """Syntactically broken refactor triggers compile-failure rollback with byte-exact restore."""
        with tempfile.TemporaryDirectory(prefix="w2w_test_semref_cerr_") as tmp:
            tmp_dir = Path(tmp)
            src_file = tmp_dir / "entity_health.cpp"
            original_bytes = VERIFIED_MODULE_CPP.encode("utf-8")
            src_file.write_bytes(original_bytes)

            broken_plan = sr.RefactorPlan(
                code_substitutions=(
                    sr.CodeSubstitution(
                        old="return local_0008;",
                        new="return undeclared_broken_symbol +++ ;",
                        description="Inject syntax error",
                    ),
                ),
                auto_recover_enums=False,
                auto_doxygen=False,
                plan_source="broken_syntax_plan",
            )

            report = sr.refactor_with_parity_gate(
                src_file,
                broken_plan,
                harness_source=PARITY_HARNESS_CPP,
                entry_symbol_original="FUN_00401200",
                work_dir=tmp_dir / "build",
            )

            self.assertEqual(report.schema, sr.SCHEMA_VERSION)
            self.assertEqual(report.status, "rolled_back_on_compile_failure")
            self.assertFalse(report.accepted)
            self.assertTrue(report.rolled_back)
            self.assertTrue(report.byte_exact_rollback_verified)
            self.assertTrue(report.parity.original_compile_ok)
            self.assertFalse(report.parity.candidate_compile_ok)
            self.assertTrue(len(report.parity.compiler_diagnostics) > 0)
            # File on disk MUST be restored byte-for-byte to verified original
            self.assertEqual(src_file.read_bytes(), original_bytes)
            self.assertEqual(report.final_sha256, report.original_sha256)

    def test_4_cli_help_and_json_report_schema(self) -> None:
        """CLI --help documents required flags and end-to-end CLI emits win2win.semantic-refactor.v1 JSON."""
        script_path = TOOLS_DIR / "semantic_refactor.py"

        help_proc = subprocess.run(
            [sys.executable, "-B", str(script_path), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
        for flag in ("--input", "--out-dir", "--plan", "--verify-harness", "--report-out"):
            self.assertIn(flag, help_proc.stdout)

        with tempfile.TemporaryDirectory(prefix="w2w_test_semref_cli_") as tmp:
            tmp_dir = Path(tmp)
            src_file = tmp_dir / "module.cpp"
            harness_file = tmp_dir / "harness.cpp"
            plan_file = tmp_dir / "plan.json"
            out_dir = tmp_dir / "out"
            report_file = tmp_dir / "report.json"

            src_file.write_text(VERIFIED_MODULE_CPP, encoding="utf-8")
            harness_file.write_text(PARITY_HARNESS_FIELD_AGNOSTIC_CPP, encoding="utf-8")
            plan_payload = {
                "schema": sr.PLAN_SCHEMA_VERSION,
                "symbol_renames": {
                    "FUN_00401200": "Entity::update_health",
                    "arg0": "delta_hp",
                    "arg1": "status_flags",
                    "local_0008": "next_hp",
                    "field_0x10": "max_health",
                    "field_0x14": "current_health",
                },
                "auto_recover_enums": True,
                "auto_doxygen": True,
            }
            plan_file.write_text(json.dumps(plan_payload, indent=2), encoding="utf-8")

            cli_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--input",
                    str(src_file),
                    "--out-dir",
                    str(out_dir),
                    "--plan",
                    str(plan_file),
                    "--verify-harness",
                    str(harness_file),
                    "--entry-symbol-original",
                    "FUN_00401200",
                    "--report-out",
                    str(report_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                cli_proc.returncode,
                0,
                msg=f"CLI failed:\nSTDOUT:\n{cli_proc.stdout}\nSTDERR:\n{cli_proc.stderr}",
            )
            self.assertTrue(report_file.is_file())
            report_data = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(report_data["schema"], "win2win.semantic-refactor.v1")
            self.assertEqual(report_data["status"], "accepted")
            self.assertTrue(report_data["accepted"])
            self.assertFalse(report_data["rolled_back"])
            self.assertEqual(
                report_data["parity"]["original_output_sha256"],
                report_data["parity"]["candidate_output_sha256"],
            )
            self.assertTrue((out_dir / "module.cpp").is_file())

    def test_5_deterministic_auto_refactor_and_lexer_preservation(self) -> None:
        """Deterministic mode auto-lifts bitflags & Doxygen while preserving raw strings and comments."""
        sample = (
            '#include <cstdint>\n'
            'static const char* kRaw = R"tag(FUN_00401200 0x01u arg0)tag";\n'
            'std::uint32_t FUN_00401200(std::uint32_t arg0) {\n'
            '    (void)kRaw;\n'
            '    return (arg0 & 0x01u) | (arg0 & 0x02u);\n'
            '}\n'
        )
        # Lexer round-trip must be byte-identical
        tokens = sr.tokenize_cpp(sample)
        self.assertEqual("".join(t.text for t in tokens), sample)

        res = sr.apply_semantic_refactor(sample)
        self.assertIn("enum class RecoveredFlags : std::uint32_t", res.refactored_source)
        self.assertIn("to_underlying(RecoveredFlags::kFlag_0x00000001)", res.refactored_source)
        self.assertIn("to_underlying(RecoveredFlags::kFlag_0x00000002)", res.refactored_source)
        self.assertIn("/// @va 0x00401200", res.refactored_source)
        self.assertIn("/// @verified 10/10", res.refactored_source)
        # Raw string literal must be completely untouched
        self.assertIn('R"tag(FUN_00401200 0x01u arg0)tag"', res.refactored_source)


if __name__ == "__main__":
    unittest.main()
