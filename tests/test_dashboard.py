"""Portable unit tests for tools/source-reconstruction/generate_dashboard.py.

Does NOT require BFBC2Game.exe; 100% CI-portable.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import generate_dashboard  # noqa: E402
import program_db  # noqa: E402

_EMBEDDED_JSON_RE = re.compile(
    r'<script\s+id="win2win-dashboard-data"\s+type="application/json">(.*?)</script>',
    re.S,
)
_EXTERNAL_URL_RE = re.compile(r"(?:https?://|//cdn\.|<script[^>]+src=|<link[^>]+href=)", re.I)


def _extract_embedded_json(html_text: str) -> dict:
    m = _EMBEDDED_JSON_RE.search(html_text)
    if not m:
        raise AssertionError("Embedded win2win-dashboard-data JSON script tag not found")
    return json.loads(m.group(1))


class TestDashboardGenerator(unittest.TestCase):
    def _create_synthetic_corpus(self, root: Path) -> tuple[Path, Path, Path]:
        profiles_dir = root / "profiles"

        # Profile 1: Native x64 widened profile (2 functions)
        p_x64 = profiles_dir / "thread_handle_table"
        p_x64.mkdir(parents=True)
        (p_x64 / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.reconstruction-profile.v1",
                    "name": "thread_handle_table",
                    "image_sha256": "11" * 32,
                    "regions": {
                        "init_thread_table": {"start": "0x00401000", "end": "0x00401030"},
                        "cleanup_thread_table": {"start": "0x00401040", "end": "0x00401080"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (p_x64 / "thread_handle_table.hpp").write_text(
            "#pragma once\nstruct ThreadTable { std::uint32_t words[8]; };\n",
            encoding="utf-8",
        )
        (p_x64 / "thread_handle_table.cpp").write_text(
            """
std::uint32_t __cdecl recovered_init_thread_table(ThreadTable* self, std::uint32_t self_va, const Ops* ops) {
    self->words[0u] = 1u;
    ops->invoke_callee(0x00990001u, self_va, 0u);
    return 0u;
}

std::uint32_t __cdecl recovered_cleanup_thread_table(ThreadTable* self, std::uint32_t self_va, const Ops* ops) {
    self->words[0u] = 0u;
    ops->invoke_callee(0x00990001u, self_va, 0u);
    ops->invoke_callee(0x00990002u, self_va, 0u);
    return 0u;
}
""",
            encoding="utf-8",
        )

        # Profile 2: Live-hooked (not x64 widened) profile (2 functions, both hooked)
        p_hook = profiles_dir / "frostbite_render_and_input"
        p_hook.mkdir(parents=True)
        (p_hook / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.reconstruction-profile.v1",
                    "name": "frostbite_render_and_input",
                    "image_sha256": "11" * 32,
                    "regions": {
                        "fb_render_frame_00501000": {"start": "0x00501000", "end": "0x00501050"},
                        "fb_input_poll_00501100": {"start": "0x00501100", "end": "0x00501140"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (p_hook / "frostbite_render_and_input.cpp").write_text(
            """
std::uint32_t __cdecl fb_render_frame_00501000(void* self, std::uint32_t self_va, const Ops* ops) {
    ops->invoke_callee(0x00990001u, self_va, 0u);
    ops->invoke_callee(0x00990001u, self_va, 0u);
    ops->invoke_callee(0x00990002u, self_va, 0u);
    return 0u;
}

std::uint32_t __cdecl fb_input_poll_00501100(void* self, std::uint32_t self_va, const Ops* ops) {
    ops->invoke_callee(0x00990003u, self_va, 0u);
    return 1u;
}
""",
            encoding="utf-8",
        )

        # Profile 3: Phase 1 verified (neither x64 nor hooked) leaf profile (2 functions)
        p_p1 = profiles_dir / "engine_bulk_leaves_99"
        p_p1.mkdir(parents=True)
        (p_p1 / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.reconstruction-profile.v1",
                    "name": "engine_bulk_leaves_99",
                    "image_sha256": "11" * 32,
                    "regions": {
                        "bulk_leaf_00601000": {"start": "0x00601000", "end": "0x00601008"},
                        "bulk_leaf_00601010": {"start": "0x00601010", "end": "0x00601018"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (p_p1 / "engine_bulk_leaves_99.cpp").write_text(
            """
// 0x00601000 (return_bool_const, callsites=2)
std::uint8_t __cdecl bulk_leaf_00601000(const void* self) {
    (void)self;
    return 1u;
}

// 0x00601010 (return_bool_const, callsites=1)
std::uint8_t __cdecl bulk_leaf_00601010(const void* self) {
    (void)self;
    return 0u;
}
""",
            encoding="utf-8",
        )

        hooks_path = root / "hooks.json"
        hooks_path.write_text(
            json.dumps(
                {
                    "schema": "win2win.hybrid-hook-manifest.v1",
                    "target": "SynthGame.exe",
                    "hooks": [
                        {"name": "init_thread_table", "target_va": "0x00401000"},
                        {"name": "fb_render_frame", "target_va": "0x00501000"},
                        {"name": "fb_input_poll", "target_va": "0x00501100"},
                    ],
                }
            ),
            encoding="utf-8",
        )

        telemetry_path = root / "telemetry.json"
        telemetry_path.write_text(
            json.dumps(
                {
                    "schema": "win2win.hybrid-telemetry.v1",
                    "hooks": [
                        {"name": "init_thread_table", "target_va": "0x00401000", "hits": 12},
                        {"name": "fb_render_frame", "target_va": "0x00501000", "hits": 500},
                    ],
                }
            ),
            encoding="utf-8",
        )

        return profiles_dir, hooks_path, telemetry_path

    def test_synthetic_dashboard_all_five_states_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir, hooks_path, telemetry_path = self._create_synthetic_corpus(root)
            out_html = root / "dash" / "coverage.html"
            out_json = root / "dash" / "coverage.json"

            data = generate_dashboard.generate_dashboard(
                out_html=out_html,
                json_out=out_json,
                profiles_dir=profiles_dir,
                hooks_manifest=hooks_path,
                telemetry_paths=[telemetry_path],
                total_target_functions=100,
                x64_modules={"thread_handle_table"},
                top_blockers=30,
            )

            self.assertTrue(out_html.exists())
            self.assertTrue(out_json.exists())

            html_text = out_html.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", html_text)
            self.assertIn("<svg ", html_text)
            self.assertIn("</svg>", html_text)
            self.assertIn("</html>", html_text)

            # Zero external CDN or remote URLs
            self.assertIsNone(
                _EXTERNAL_URL_RE.search(html_text),
                "Dashboard HTML must not contain external CDN links or remote URLs",
            )

            # Embedded JSON matches schema and --json-out
            embedded = _extract_embedded_json(html_text)
            disk_json = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(embedded["schema"], "win2win.dashboard.v1")
            self.assertEqual(disk_json["schema"], "win2win.dashboard.v1")
            self.assertEqual(embedded["kpis"], data["kpis"])
            self.assertEqual(disk_json["kpis"], data["kpis"])

            # Verify all 5 states and exact color codes
            states_by_id = {s["id"]: s for s in embedded["states"]}
            self.assertEqual(
                list(states_by_id.keys()),
                [
                    "native_x64",
                    "live_hooked",
                    "phase1_verified",
                    "hot_path_blocker",
                    "unrecovered",
                ],
            )
            self.assertEqual(states_by_id["native_x64"]["count"], 2)
            self.assertEqual(states_by_id["native_x64"]["color"], "#10b981")
            self.assertEqual(states_by_id["live_hooked"]["count"], 2)
            self.assertEqual(states_by_id["live_hooked"]["color"], "#06b6d4")
            self.assertEqual(states_by_id["phase1_verified"]["count"], 2)
            self.assertEqual(states_by_id["phase1_verified"]["color"], "#3b82f6")
            self.assertEqual(states_by_id["hot_path_blocker"]["count"], 3)
            self.assertEqual(states_by_id["hot_path_blocker"]["color"], "#f59e0b")
            self.assertEqual(states_by_id["unrecovered"]["count"], 91)
            self.assertEqual(states_by_id["unrecovered"]["color"], "#475569")

            self.assertEqual(
                sum(s["count"] for s in embedded["states"]),
                embedded["kpis"]["effective_total_functions"],
            )
            self.assertEqual(embedded["kpis"]["total_verified_functions"], 6)
            self.assertEqual(embedded["kpis"]["verified_pct"], 6.0)
            self.assertEqual(embedded["kpis"]["total_live_hits"], 512)
            self.assertEqual(embedded["kpis"]["native_x64_modules"], 1)
            self.assertEqual(embedded["kpis"]["manifest_hooks"], 3)

            # All 5 state hex colors present in rendered HTML
            for hex_color in ("#10b981", "#06b6d4", "#3b82f6", "#f59e0b", "#ef4444", "#475569"):
                self.assertIn(hex_color, html_text)

            # Hot-path blockers ranked by caller count descending
            blockers = embedded["hot_path_blockers"]
            self.assertEqual(len(blockers), 3)
            self.assertEqual(blockers[0]["callee_va"], "0x00990001")
            self.assertEqual(blockers[0]["caller_count"], 3)
            self.assertEqual(blockers[0]["total_call_sites"], 4)
            self.assertEqual(blockers[1]["callee_va"], "0x00990002")
            self.assertEqual(blockers[1]["caller_count"], 2)
            self.assertEqual(blockers[2]["callee_va"], "0x00990003")
            self.assertEqual(blockers[2]["caller_count"], 1)

    def test_cli_with_prebuilt_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir, hooks_path, telemetry_path = self._create_synthetic_corpus(root)
            db_path = root / "program_db.sqlite"
            program_db.build_program_db(profiles_dir, db_path)

            out_html = root / "cli_dash.html"
            out_json = root / "cli_dash.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = generate_dashboard.main(
                    [
                        "--db",
                        str(db_path),
                        "--hooks-manifest",
                        str(hooks_path),
                        "--telemetry",
                        str(telemetry_path),
                        "--total-target-functions",
                        "50",
                        "--out",
                        str(out_html),
                        "--json-out",
                        str(out_json),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            stdout_doc = json.loads(buf.getvalue())
            self.assertEqual(stdout_doc["schema"], "win2win.dashboard.v1")
            self.assertEqual(stdout_doc["kpis"]["total_verified_functions"], 6)
            self.assertEqual(stdout_doc["kpis"]["total_live_hits"], 512)
            self.assertTrue(out_html.exists())
            self.assertTrue(out_json.exists())

    def test_discover_native_x64_modules(self) -> None:
        modules = generate_dashboard.discover_native_x64_modules()
        self.assertGreaterEqual(len(modules), 249)
        self.assertIn("thread_handle_table", modules)
        self.assertIn("frostbite_math_and_io", modules)
        self.assertIn("engine_bulk_leaves_6", modules)
        self.assertIn("engine_bulk_leaves_26", modules)
        self.assertIn("engine_bulk_cfg_0", modules)
        self.assertIn("engine_bulk_cfg_31", modules)
        self.assertIn("engine_bulk_callgraph_0", modules)
        self.assertIn("engine_bulk_callgraph_84", modules)
        self.assertIn("engine_ghidra_giant_1", modules)

    def test_discover_native_x64_modules_starred_comprehension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            verifier = Path(tmp) / "synth_verifier.py"
            verifier.write_text(
                (
                    "TARGET_MODULES = (\n"
                    '    {"module": "core_a"},\n'
                    '    *({"module": f"shard_{i}"} for i in range(2, 5)),\n'
                    ")\n"
                ),
                encoding="utf-8",
            )
            found = generate_dashboard.discover_native_x64_modules(verifier)
            self.assertEqual(found, {"core_a", "shard_2", "shard_3", "shard_4"})

    def test_classify_subsystem_buckets(self) -> None:
        self.assertEqual(
            generate_dashboard.classify_subsystem("engine_bulk_cfg_12"),
            "Engine Bulk CFG",
        )
        self.assertEqual(
            generate_dashboard.classify_subsystem("engine_ghidra_giant_0"),
            "Engine Ghidra Giants",
        )

    @unittest.skipUnless(
        (SRC_RECON_DIR / "profiles" / "thread_handle_table").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_live_profiles_corpus_dashboard(self) -> None:
        profiles_dir = SRC_RECON_DIR / "profiles"
        hooks_manifest = SRC_RECON_DIR / "hybrid_loader" / "bfbc2_hooks.json"
        if not profiles_dir.exists():
            self.skipTest("Live profiles directory not present")

        with tempfile.TemporaryDirectory() as tmp:
            out_html = Path(tmp) / "bfbc2_dashboard.html"
            out_json = Path(tmp) / "bfbc2_dashboard.json"
            data = generate_dashboard.generate_dashboard(
                out_html=out_html,
                json_out=out_json,
                profiles_dir=profiles_dir,
                hooks_manifest=hooks_manifest if hooks_manifest.exists() else None,
                total_target_functions=generate_dashboard.DEFAULT_TOTAL_TARGET_FUNCTIONS,
                top_blockers=30,
            )

            html_text = out_html.read_text(encoding="utf-8")
            self.assertIsNone(_EXTERNAL_URL_RE.search(html_text))
            embedded = _extract_embedded_json(html_text)
            self.assertEqual(embedded["schema"], "win2win.dashboard.v1")

            k = data["kpis"]
            self.assertGreater(k["total_profiles"], 0)
            self.assertGreater(k["total_verified_functions"], 0)
            self.assertGreaterEqual(k["native_x64_modules"], 189)
            self.assertEqual(
                sum(s["count"] for s in data["states"]),
                k["effective_total_functions"],
            )

            blockers = data["hot_path_blockers"]
            self.assertGreater(len(blockers), 0)
            self.assertLessEqual(len(blockers), 30)
            # Verify monotonic ranking by (caller_count, total_call_sites) descending
            keys = [(b["caller_count"], b["total_call_sites"]) for b in blockers]
            self.assertEqual(keys, sorted(keys, reverse=True))

            states_str = ", ".join(
                f"{s['id']}={s['count']:,} ({s['pct']:.2f}%)" for s in data["states"]
            )
            print(
                f"\n[LIVE DASHBOARD STATS] "
                f"verified={k['total_verified_functions']:,}/{k['effective_total_functions']:,} "
                f"({k['verified_pct']:.2f}%), profiles={k['total_profiles']}, "
                f"x64_modules={k['native_x64_modules']}, manifest_hooks={k['manifest_hooks']:,}, "
                f"blockers={k['hot_path_blockers_total']:,}, "
                f"top_blocker={blockers[0]['callee_va']} ({blockers[0]['caller_count']} callers), "
                f"overlaps={k['overlap_count']} | {states_str}"
            )


if __name__ == "__main__":
    unittest.main()
