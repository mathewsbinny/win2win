"""End-to-end native x64 compilation and behavioral parity tests for all 249 BFBC2 profiles."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
VERIFIER_SCRIPT = TOOL_DIR / "verify_native_x64_profile.py"

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import verify_native_x64_profile as verifier  # noqa: E402

EXPECTED_MODULES: tuple[str, ...] = (
    "thread_handle_table",
    "startup_slots_01405b6c",
    "startup_slot_01405b70",
    "startup_slots_01405b74",
    "startup_slots_01405b80",
    "startup_slots_01405b8c",
    "startup_slots_01405b9c",
    "startup_slots_01405bb4",
    "startup_bulk_auto",
    "startup_bulk_cs",
    "startup_bulk_typeinfo",
    "havok_mopp_assembler",
    "startup_bulk_typeinfo_4arg_0",
    "startup_bulk_typeinfo_4arg_1",
    "startup_bulk_typeinfo_4arg_2",
    "startup_bulk_typeinfo_4arg_3",
    "startup_bulk_ctors",
    "rtti_bulk_methods",
    "havok_core_classes",
    "engine_bulk_leaves_0",
    "frostbite_core_rtti",
    "engine_bulk_leaves_1",
    "engine_bulk_leaves_2",
    "frostbite_memory_and_streams",
    "engine_bulk_leaves_3",
    "engine_bulk_leaves_4",
    "frostbite_math_and_io",
    "engine_bulk_leaves_5",
    "engine_bulk_leaves_6",
    "frostbite_vfs_and_platform",
    "frostbite_render_and_input",
    "frostbite_audio_and_net",
    "frostbite_entity_and_gameplay",
    "havok_physics_and_anim",
    "frostbite_ui_and_hud",
    "frostbite_world_and_fx",
    "frostbite_ai_and_pathfinding",
    "frostbite_weapons_and_vehicles",
    "frostbite_mp_and_replication",
    "frostbite_dx11_and_lighting",
    "frostbite_bundles_and_streaming",
    "frostbite_ragdoll_and_collision",
    "frostbite_scripting_and_events",
    "frostbite_sound_and_mixer",
    "frostbite_terrain_and_destruction",
    "frostbite_animation_and_ik",
    "frostbite_rtti_and_reflection",
    "frostbite_hot_path_callees",
    "engine_bulk_leaves_7",
    "engine_bulk_leaves_8",
    "engine_bulk_leaves_9",
    "engine_bulk_leaves_10",
    "engine_bulk_leaves_11",
    "engine_bulk_leaves_12",
    "engine_bulk_leaves_13",
    "engine_bulk_leaves_14",
    "engine_bulk_leaves_15",
    "engine_bulk_leaves_16",
    "engine_bulk_leaves_17",
    "engine_bulk_leaves_18",
    "engine_bulk_leaves_19",
    "engine_bulk_leaves_20",
    "engine_bulk_leaves_21",
    "engine_bulk_leaves_22",
    "engine_bulk_leaves_23",
    "engine_bulk_leaves_24",
    "engine_bulk_leaves_25",
    "engine_bulk_leaves_26",
    *(f"engine_bulk_cfg_{i}" for i in range(0, 32)),
    "frostbite_hot_path_callees_2",
    "engine_ghidra_giant_0",
    "frostbite_top_blockers",
    *(f"engine_bulk_callgraph_{i}" for i in range(0, 85)),
    *(f"engine_bulk_callgraph_{i}" for i in (*range(85, 126), *range(128, 147))),
    "engine_ghidra_giant_1",
)

EXPECTED_CHECKS: tuple[str, ...] = (
    "is_64bit",
    "thread_handle_table",
    "tls_and_atomic",
    "sincos_table",
    "vtable_reset",
    "single_mgr_01405b6c",
    "timer_calibration_01405b70",
    "atl_and_vec4_01405b74",
    "locks_and_hashtable_01405b8c",
    "type_reg_and_classinfo_01405b9c",
    "pod_copies_and_stream_01405bb4",
    "startup_bulk_auto",
    "startup_bulk_cs",
    "startup_bulk_typeinfo",
    "havok_mopp_assembler",
    "startup_bulk_typeinfo_4arg",
    "startup_bulk_ctors",
    "rtti_bulk_methods",
    "havok_core_classes",
    "engine_bulk_leaves_0",
    "frostbite_core_rtti",
    "engine_bulk_leaves_1_and_2",
    "frostbite_memory_and_streams",
    "engine_bulk_leaves_3_and_4",
    "frostbite_math_and_io",
    "engine_bulk_leaves_5_and_6",
    "frostbite_vfs_and_platform",
    "frostbite_render_and_input",
    "frostbite_audio_and_net",
    "frostbite_entity_and_gameplay",
    "havok_physics_and_anim",
    "frostbite_ui_and_hud",
    "frostbite_world_and_fx",
    "frostbite_ai_and_pathfinding",
    "frostbite_weapons_and_vehicles",
    "frostbite_mp_and_replication",
    "frostbite_dx11_and_lighting",
    "frostbite_bundles_and_streaming",
    "frostbite_ragdoll_and_collision",
    "frostbite_scripting_and_events",
    "frostbite_sound_and_mixer",
    "frostbite_terrain_and_destruction",
    "frostbite_animation_and_ik",
    "frostbite_rtti_and_reflection",
    "frostbite_hot_path_callees",
    "engine_bulk_leaves_7_to_16",
    "engine_bulk_leaves_17_to_26",
    "engine_bulk_cfg_0_to_31",
    "frostbite_hot_path_callees_2",
    "engine_ghidra_giant_0",
    "frostbite_top_blockers",
    "engine_bulk_callgraph_0_to_84",
    "engine_bulk_callgraph_85_to_146",
    "engine_ghidra_giant_1",
    "all_passed",
)


class TestVerifyNativeX64Profile(unittest.TestCase):
    def test_registered_modules_and_staging_helpers(self) -> None:
        """All 249 BFBC2 profiles are registered and staging helpers guard/rename cleanly."""
        self.assertEqual(len(verifier.TARGET_MODULES), 249)
        self.assertGreaterEqual(len(verifier.TARGET_MODULES), 249)
        self.assertEqual(
            tuple(m["module"] for m in verifier.TARGET_MODULES),
            EXPECTED_MODULES,
        )

        with tempfile.TemporaryDirectory(prefix="w2w_x64_helpers_") as tmp:
            hpp = Path(tmp) / "sample.hpp"
            hpp.write_text(
                "struct FrostbiteGuid128 { unsigned int words[4]; };\n"
                "struct FrostbiteRttiRuntimeOps { void* ctx; };\n",
                encoding="utf-8",
            )
            dedup = verifier.deduplicate_shared_structs_in_header(hpp)
            self.assertEqual(len(dedup), 1)
            self.assertEqual(dedup[0]["symbol"], "FrostbiteGuid128")

            renames = verifier.apply_symbol_renames_for_staging(
                hpp, {"FrostbiteRttiRuntimeOps": "FrostbiteRttiReflectionRuntimeOps"}
            )
            self.assertEqual(len(renames), 1)
            updated = hpp.read_text(encoding="utf-8")
            self.assertIn("WIN2WIN_RECOVERED_STRUCT_FROSTBITEGUID128_DEFINED", updated)
            self.assertIn("struct FrostbiteRttiReflectionRuntimeOps", updated)
            self.assertNotIn("struct FrostbiteRttiRuntimeOps", updated)

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "thread_handle_table").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_end_to_end_native_x64_widening_build_and_parity(self) -> None:
        """Widen all 249 BFBC2 profiles, compile AMD64 PE32+ with /W4 /WX, and verify 10 launches."""
        with tempfile.TemporaryDirectory(prefix="w2w_native_x64_test_") as tmp:
            out_dir = Path(tmp) / "out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--out",
                    str(out_dir),
                    "--launches",
                    "10",
                    "--compiler",
                    "cl",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=900,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)

            report_path = out_dir / "native-x64-parity-report.json"
            self.assertTrue(report_path.is_file(), msg=f"Missing report at {report_path}")
            self.assertTrue((out_dir / "native_x64_parity.exe").is_file())
            self.assertTrue((out_dir / "widened").is_dir())

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.native-x64-parity.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))
            self.assertEqual(report["machine"], "AMD64")
            self.assertEqual(report["pe"]["machine_raw"], 0x8664)
            self.assertEqual(report["pe"]["magic_raw"], 0x20B)
            self.assertTrue(report["pe"]["is_amd64"])
            self.assertTrue(report["pe"]["is_pe32_plus"])
            self.assertEqual(report["launches"], 10)
            self.assertEqual(len(report["launch_results"]), 10)
            self.assertGreaterEqual(report["median_ms"], 0.0)
            self.assertEqual(len(report["modules"]), 249)
            self.assertGreaterEqual(report["total_widened_functions"], 99800)
            self.assertEqual(tuple(report["modules"]), EXPECTED_MODULES)

            for mod_name in EXPECTED_MODULES:
                self.assertIn(mod_name, report["widening_reports"])
                self.assertEqual(
                    report["widening_reports"][mod_name]["status"],
                    "passed",
                    msg=f"Module {mod_name} failed widening",
                )

            for lr in report["launch_results"]:
                self.assertTrue(lr["passed"], msg=str(lr))
                self.assertEqual(lr["returncode"], 0)
                checks = lr["checks"]
                self.assertIsNotNone(checks)
                for key in EXPECTED_CHECKS:
                    self.assertTrue(checks.get(key), msg=f"Check '{key}' failed: {checks}")
                self.assertEqual(checks["win64_cs_init"], 1)
                self.assertEqual(checks["win64_cs_delete"], 1)
                self.assertEqual(checks["win64_tls_alloc"], 1)
                self.assertEqual(checks["win64_tls_free"], 1)


if __name__ == "__main__":
    unittest.main()
