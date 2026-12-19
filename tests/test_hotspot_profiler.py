"""Clean-room unit tests for tools/source-reconstruction/hotspot_profiler.py.

Validates all 4 antipattern classes, real SQLite program_db.sqlite integration,
Top-20 Optimization Briefs, standalone zero-CDN interactive Flame Graph HTML,
and CLI end-to-end execution.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
SCRIPT_PATH = TOOLS_DIR / "hotspot_profiler.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import hotspot_profiler as hp  # noqa: E402


def _create_program_db_fixture(db_path: Path) -> Path:
    """Create a real SQLite program_db.sqlite matching win2win.program-db.v1 schema."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE functions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                va INTEGER NOT NULL,
                end_va INTEGER,
                size INTEGER,
                profile TEXT NOT NULL,
                region_name TEXT NOT NULL,
                symbol TEXT,
                family TEXT,
                is_leaf INTEGER NOT NULL DEFAULT 0,
                live_hits INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE callees (
                caller_va INTEGER NOT NULL,
                callee_va INTEGER NOT NULL,
                call_kind TEXT NOT NULL DEFAULT 'direct',
                self_offset INTEGER,
                count INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (caller_va, callee_va, call_kind)
            );
            CREATE TABLE field_accesses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                func_va INTEGER NOT NULL,
                base_kind TEXT NOT NULL,
                offset INTEGER NOT NULL,
                width INTEGER NOT NULL,
                op TEXT NOT NULL,
                inferred_type TEXT NOT NULL
            );
            CREATE TABLE callee_signatures (
                va INTEGER PRIMARY KEY,
                name TEXT,
                calling_convention TEXT NOT NULL,
                stack_cleanup_bytes INTEGER NOT NULL DEFAULT 0,
                param_count INTEGER NOT NULL DEFAULT 0,
                return_reg TEXT NOT NULL DEFAULT 'eax',
                uses_ecx INTEGER NOT NULL DEFAULT 0,
                source_profile TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('schema', 'win2win.program-db.v1')"
        )
        functions = [
            (0x00401000, 0x00401080, 0x80, "frostbite_engine", "frame_tick", "fb_frame_tick", "engine", 0, 1200),
            (0x00402000, 0x00402140, 0x140, "havok_physics", "broadphase_scan", "hk_broadphase_scan", "physics", 0, 900),
            (0x00403000, 0x00403100, 0x100, "frostbite_math", "skin_vertices_scalar", "fb_skin_vertices_scalar", "math", 1, 850),
            (0x00404000, 0x004040F0, 0xF0, "renderer_bridge", "submit_draw_lifted", "recovered_submit_draw_lifted", "renderer", 0, 700),
            (0x00405000, 0x00405090, 0x90, "audio_mixer", "mix_channels_locked", "snd_mix_channels_locked", "audio", 0, 500),
            (0x00406000, 0x00406060, 0x60, "frostbite_math", "leaf_dot_product", "fb_leaf_dot_product", "math", 1, 400),
        ]
        conn.executemany(
            "INSERT INTO functions(va, end_va, size, profile, region_name, symbol, family, is_leaf, live_hits) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            functions,
        )
        callees = [
            (0x00401000, 0x00402000, "direct", None, 1),
            (0x00401000, 0x00403000, "direct", None, 1),
            (0x00401000, 0x00404000, "direct", None, 1),
            (0x00402000, 0x00406000, "direct", 0x10, 4),
            (0x00404000, 0x00406000, "indirect", None, 2),
        ]
        conn.executemany(
            "INSERT INTO callees(caller_va, callee_va, call_kind, self_offset, count) "
            "VALUES (?, ?, ?, ?, ?)",
            callees,
        )
        fields = [
            (0x00402000, "self_va", 0x08, 4, "read", "uint32_t"),
            (0x00402000, "self_va", 0x48, 4, "read", "float"),
            (0x00403000, "self_va", 0x00, 4, "read", "float"),
            (0x00403000, "self_va", 0x3C, 4, "write", "float"),
        ]
        conn.executemany(
            "INSERT INTO field_accesses(func_va, base_kind, offset, width, op, inferred_type) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            fields,
        )
        sigs = [
            (0x00402000, "hk_broadphase_scan", "thiscall", 8, 3, "eax", 1, "havok_physics", 1),
            (0x00403000, "fb_skin_vertices_scalar", "cdecl", 0, 4, "eax", 0, "frostbite_math", 1),
        ]
        conn.executemany(
            "INSERT INTO callee_signatures(va, name, calling_convention, stack_cleanup_bytes, "
            "param_count, return_reg, uses_ecx, source_profile, verified) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            sigs,
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


class TestAntipatternDetectors(unittest.TestCase):
    """Individual tests for all 4 antipattern classes and their sub-detectors."""

    def test_algorithmic_nested_o_n2_scan_and_alloc_churn(self) -> None:
        src = """
        void hk_broadphase_scan(Body* bodies, int n) {
            for (int i = 0; i < n; ++i) {
                Pair* tmp = (Pair*)malloc(sizeof(Pair) * 8);
                for (int j = i + 1; j < n; ++j) {
                    if (overlap(bodies[i], bodies[j])) {
                        record(tmp, i, j);
                    }
                }
                free(tmp);
            }
        }
        """
        findings = hp.diagnose_antipatterns(
            {"symbol": "hk_broadphase_scan", "self_ms": 12.0},
            source_code=src,
        )
        kinds = {f["kind"] for f in findings}
        cats = {f["category"] for f in findings}
        self.assertIn("algorithmic", cats)
        self.assertIn("nested_o_n2_scan", kinds)
        self.assertIn("tight_loop_alloc_churn", kinds)

    def test_algorithmic_repeated_string_hashing_and_redundant_sorting(self) -> None:
        src = """
        void lookup_and_sort(Entity* ents, int n, const char* target) {
            for (int i = 0; i < n; ++i) {
                uint32_t h = fb_hash_fnv1a_cstr(ents[i].name);
                std::sort(ents[i].items.begin(), ents[i].items.end());
            }
        }
        """
        findings = hp.diagnose_antipatterns(
            {"symbol": "lookup_and_sort", "self_ms": 8.0},
            source_code=src,
        )
        kinds = {f["kind"] for f in findings}
        self.assertIn("repeated_string_hashing", kinds)
        self.assertIn("redundant_sorting", kinds)

    def test_microarchitecture_llc_aos_to_soa_branch_mispred_and_scalar_simd(self) -> None:
        src = """
        void fb_skin_vertices_scalar(Vertex* v, int count, float weight) {
            for (int i = 0; i < count; ++i) {
                float x = v[i].x * weight + v[i].nx;
                v[i].x = sqrtf(x * x + 1.0f);
            }
        }
        """
        hs = {
            "symbol": "fb_skin_vertices_scalar",
            "self_ms": 9.5,
            "memory_stride_bytes": 96,
            "pmu": {
                "instructions": 1_000_000,
                "l1_misses": 45_000,
                "llc_misses": 18_000,
                "branch_misses": 22_000,
                "scalar_fp_ops": 400_000,
                "simd_fp_ops": 0,
            },
        }
        findings = hp.diagnose_antipatterns(hs, source_code=src)
        kinds = {f["kind"] for f in findings}
        self.assertIn("cache_miss_aos_to_soa", kinds)
        self.assertIn("branch_misprediction", kinds)
        self.assertIn("scalarized_float_loop", kinds)
        for f in findings:
            self.assertEqual(f["category"], "microarchitecture")
        aos_finding = next(f for f in findings if f["kind"] == "cache_miss_aos_to_soa")
        self.assertIn("AoS -> SoA", aos_finding["evidence"])
        simd_finding = next(f for f in findings if f["kind"] == "scalarized_float_loop")
        self.assertIn("SSE2/AVX2", simd_finding["recommendation"])

    def test_multithreading_single_core_lock_contention_and_false_sharing(self) -> None:
        src = """
        void snd_mix_channels_locked(Channel* ch, int n) {
            for (int i = 0; i < n; ++i) {
                EnterCriticalSection(&g_mix_cs);
                g_counters[i] += ch[i].samples;
                LeaveCriticalSection(&g_mix_cs);
            }
        }
        """
        hs = {
            "symbol": "snd_mix_channels_locked",
            "self_ms": 4.0,
            "inclusive_ms": 10.0,
            "self_pct": 25.0,
            "inclusive_pct": 40.0,
            "lock_wait_ms": 5.5,
            "core_id": 0,
            "core_utilization": [94.0, 12.0, 8.0, 6.0],
            "memory_stride_bytes": 16,
            "writer_threads": 4,
            "cross_thread_writes": True,
        }
        findings = hp.diagnose_antipatterns(hs, source_code=src)
        kinds = {f["kind"] for f in findings}
        self.assertIn("single_core_saturation", kinds)
        self.assertIn("lock_contention", kinds)
        self.assertIn("cache_line_false_sharing", kinds)
        for f in findings:
            self.assertEqual(f["category"], "multithreading")

    def test_multithreading_negative_cases(self) -> None:
        # Balanced cores + 64B cache-line-aligned stride should NOT trigger MT antipatterns
        hs = {
            "symbol": "balanced_worker",
            "self_ms": 3.0,
            "inclusive_ms": 3.0,
            "lock_wait_ms": 0.0,
            "core_id": 0,
            "core_utilization": [72.0, 68.0, 65.0, 70.0],
            "memory_stride_bytes": 64,
            "writer_threads": 4,
            "cross_thread_writes": True,
        }
        findings = hp.diagnose_antipatterns(hs)
        self.assertEqual(findings, [])

    def test_lifter_bridge_shims_indirect_barrier_and_x87(self) -> None:
        src = """
        uint32_t recovered_submit_draw_lifted(State* self, uint32_t self_va, const Ops* ops) {
            _controlfp(_PC_53, _MCW_PC);
            for (uint32_t i = 0; i < 64; ++i) {
                uint32_t v = ops->read_u32(self_va + i * 4);
                ops->write_u32(self_va + 0x100 + i * 4, v + 1);
                _mm_mfence();
                ops->invoke_callee(0x00406000u, self_va, i);
            }
            return self_va;
        }
        """
        findings = hp.diagnose_antipatterns(
            {"symbol": "recovered_submit_draw_lifted", "self_ms": 7.0},
            source_code=src,
        )
        kinds = {f["kind"] for f in findings}
        self.assertIn("compat_memory_shim", kinds)
        self.assertIn("uninlined_indirect_call", kinds)
        self.assertIn("memory_barrier_overhead", kinds)
        self.assertIn("x87_precision_guard", kinds)
        for f in findings:
            self.assertEqual(f["category"], "lifter_bridge")

    def test_clean_simd_function_has_no_false_positives(self) -> None:
        src = """
        void fb_vec4_add_sse(float* dst, const float* a, const float* b, int n) {
            for (int i = 0; i < n; i += 4) {
                __m128 va = _mm_load_ps(a + i);
                __m128 vb = _mm_load_ps(b + i);
                _mm_store_ps(dst + i, _mm_add_ps(va, vb));
            }
        }
        """
        hs = {
            "symbol": "fb_vec4_add_sse",
            "self_ms": 0.8,
            "inclusive_ms": 0.8,
            "pmu": {
                "instructions": 1_000_000,
                "l1_misses": 1_000,
                "llc_misses": 100,
                "branch_misses": 500,
                "scalar_fp_ops": 0,
                "simd_fp_ops": 500_000,
            },
        }
        findings = hp.diagnose_antipatterns(hs, source_code=src)
        self.assertEqual(findings, [])


class TestEndToEndPipelineAndFlameGraph(unittest.TestCase):
    """Tests full analyze_hotspots + program_db.sqlite + Optimization Briefs + Flame Graph HTML + CLI."""

    def _build_rich_fixture(self, tmp: Path) -> tuple[Path, Path, Path]:
        db_path = _create_program_db_fixture(tmp / "program_db.sqlite")
        src_dir = tmp / "src"
        src_dir.mkdir()

        (src_dir / "hk_broadphase_scan.cpp").write_text(
            """
            void hk_broadphase_scan(Body* b, int n) {
                for (int i = 0; i < n; ++i) {
                    void* scratch = malloc(64);
                    for (int j = 0; j < n; ++j) {
                        uint32_t h = fb_hash_fnv1a_cstr(b[j].tag);
                        (void)h;
                    }
                    free(scratch);
                }
            }
            """,
            encoding="utf-8",
        )
        (src_dir / "fb_skin_vertices_scalar.cpp").write_text(
            """
            void fb_skin_vertices_scalar(float* pos, int n) {
                for (int i = 0; i < n; ++i) {
                    float v = pos[i] * 0.5f + 1.0f;
                    pos[i] = sqrtf(v);
                }
            }
            """,
            encoding="utf-8",
        )
        (src_dir / "recovered_submit_draw_lifted.cpp").write_text(
            """
            void recovered_submit_draw_lifted(void* self, uint32_t self_va, const Ops* ops) {
                for (int i = 0; i < 16; ++i) {
                    uint32_t x = ops->read_u32(self_va + i * 4);
                    ops->write_u32(self_va + i * 4, x);
                    ops->invoke_callee(0x00406000u, self_va, x);
                }
            }
            """,
            encoding="utf-8",
        )
        (src_dir / "snd_mix_channels_locked.cpp").write_text(
            """
            void snd_mix_channels_locked(int* buf, int n) {
                for (int i = 0; i < n; ++i) {
                    EnterCriticalSection(&g_audio_cs);
                    buf[i] += 1;
                    LeaveCriticalSection(&g_audio_cs);
                }
            }
            """,
            encoding="utf-8",
        )

        # Build 22 samples (>20 to test Top-20 ranking & truncation)
        samples = [
            {
                # Note: VA 0x00402010 falls inside [0x00402000, 0x00402140) -> tests range lookup!
                "va": "0x00402010",
                "self_cycles": 30_000_000,
                "inclusive_cycles": 35_000_000,
                "self_ms": 10.0,
                "inclusive_ms": 12.0,
                "call_stack": ["0x00401000", "0x00402000"],
                "pmu": {
                    "instructions": 1_000_000,
                    "l1_misses": 35_000,
                    "llc_misses": 9_000,
                    "branch_misses": 15_000,
                },
                "memory_stride_bytes": 128,
                "core_id": 0,
            },
            {
                "va": "0x00403000",
                "self_cycles": 24_000_000,
                "inclusive_cycles": 24_000_000,
                "self_ms": 8.0,
                "inclusive_ms": 8.0,
                "call_stack": ["0x00401000", "0x00403000"],
                "pmu": {
                    "instructions": 1_000_000,
                    "l1_misses": 25_000,
                    "llc_misses": 7_000,
                    "branch_misses": 2_000,
                    "scalar_fp_ops": 500_000,
                    "simd_fp_ops": 0,
                },
                "memory_stride_bytes": 64,
                "core_id": 0,
            },
            {
                "va": "0x00404000",
                "self_cycles": 18_000_000,
                "inclusive_cycles": 21_000_000,
                "self_ms": 6.0,
                "inclusive_ms": 7.0,
                "call_stack": ["0x00401000", "0x00404000"],
                "core_id": 0,
            },
            {
                "va": "0x00405000",
                "self_cycles": 12_000_000,
                "inclusive_cycles": 15_000_000,
                "self_ms": 4.0,
                "inclusive_ms": 5.0,
                "call_stack": ["0x00401000", "0x00405000"],
                "lock_wait_ms": 3.2,
                "memory_stride_bytes": 8,
                "writer_threads": 4,
                "cross_thread_writes": True,
                "core_id": 0,
            },
        ]
        # Add 18 extra smaller functions to exceed Top-20
        for idx in range(18):
            va = 0x00500000 + idx * 0x100
            samples.append(
                {
                    "va": f"0x{va:08x}",
                    "symbol": f"aux_worker_{idx:02d}",
                    "subsystem": "misc_subsystem",
                    "self_cycles": 1_000_000 - idx * 20_000,
                    "inclusive_cycles": 1_000_000 - idx * 20_000,
                    "self_ms": round(0.5 - idx * 0.02, 4),
                    "inclusive_ms": round(0.5 - idx * 0.02, 4),
                    "call_stack": ["0x00401000", f"aux_worker_{idx:02d}"],
                    "core_id": 1,
                }
            )

        profile = {
            "app": "bfbc2",
            "source": "etw_pmu",
            "core_utilization": [92.5, 11.0, 9.5, 7.0],
            "samples": samples,
        }
        profile_path = tmp / "profile.json"
        profile_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        return profile_path, db_path, src_dir

    def test_analyze_hotspots_with_program_db_and_top20_briefs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            profile_path, db_path, src_dir = self._build_rich_fixture(tmp)
            profile_data = json.loads(profile_path.read_text(encoding="utf-8"))

            report = hp.analyze_hotspots(
                profile_data,
                program_db_path=db_path,
                source_dir=src_dir,
                top_n=20,
            )

            self.assertEqual(report["schema"], "win2win.hotspot-profile.v1")
            self.assertEqual(report["app"], "bfbc2")
            self.assertTrue(report["summary"]["program_db_loaded"])
            self.assertEqual(report["summary"]["unique_functions"], 22)
            self.assertEqual(len(report["hotspots"]), 20)
            self.assertEqual(len(report["optimization_briefs"]), 20)

            # Verify all 4 antipattern categories are present in the aggregate report
            cats = set(report["summary"]["antipatterns_by_category"].keys())
            self.assertEqual(
                cats,
                {"algorithmic", "microarchitecture", "multithreading", "lifter_bridge"},
            )

            # Verify #1 hotspot resolved via program_db VA range lookup (0x00402010 -> hk_broadphase_scan)
            top1 = report["hotspots"][0]
            self.assertEqual(top1["symbol"], "hk_broadphase_scan")
            self.assertEqual(top1["subsystem"], "havok_physics")
            top1_kinds = {ap["kind"] for ap in top1["antipatterns"]}
            self.assertIn("nested_o_n2_scan", top1_kinds)
            self.assertIn("tight_loop_alloc_churn", top1_kinds)
            self.assertIn("repeated_string_hashing", top1_kinds)
            self.assertIn("cache_miss_aos_to_soa", top1_kinds)
            self.assertIn("branch_misprediction", top1_kinds)
            self.assertIn("single_core_saturation", top1_kinds)

            # Verify Optimization Brief structure, overrides/ target path, callers/callees, invariants
            brief1 = report["optimization_briefs"][0]
            self.assertEqual(brief1["rank"], 1)
            self.assertEqual(
                brief1["target_override_path"],
                "targets/bfbc2/overrides/hk_broadphase_scan.cpp",
            )
            caller_syms = {c["symbol"] for c in brief1["callers"]}
            callee_syms = {c["symbol"] for c in brief1["callees"]}
            self.assertIn("fb_frame_tick", caller_syms)
            self.assertIn("fb_leaf_dot_product", callee_syms)
            self.assertEqual(brief1["memory_stride_bytes"], 128)
            self.assertTrue(len(brief1["recommended_strategy"]) > 20)
            self.assertTrue(any("thiscall" in inv for inv in brief1["invariants"]))

            # Verify every Top-20 brief has an overrides/ path and concrete strategy
            for br in report["optimization_briefs"]:
                self.assertTrue(
                    br["target_override_path"].startswith("targets/bfbc2/overrides/")
                )
                self.assertTrue(br["target_override_path"].endswith(".cpp"))
                self.assertTrue(bool(br["recommended_strategy"]))

    def test_flamegraph_html_self_contained_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            profile_path, db_path, src_dir = self._build_rich_fixture(tmp)
            profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
            report = hp.analyze_hotspots(
                profile_data,
                program_db_path=db_path,
                source_dir=src_dir,
                top_n=20,
            )
            html_doc = hp.render_flamegraph_html(report)

            # Valid standalone HTML5 with interactive SVG & search/filter UI
            self.assertIn("<!DOCTYPE html>", html_doc)
            self.assertIn('<svg id="flame-svg"', html_doc)
            self.assertIn('id="search-input"', html_doc)
            self.assertIn('id="tooltip"', html_doc)
            self.assertIn('id="reset-zoom"', html_doc)
            self.assertIn("</html>", html_doc)

            # Zero external CDN URLs or external script/stylesheet links
            self.assertNotIn("https://", html_doc)
            self.assertIsNone(re.search(r"<script[^>]+src=", html_doc, re.I))
            self.assertIsNone(re.search(r"<link[^>]+href=", html_doc, re.I))
            for cdn in ("cdnjs", "jsdelivr", "unpkg", "googleapis", "cloudflare"):
                self.assertNotIn(cdn, html_doc.lower())

            # Contains all top hotspot symbols
            for hs in report["hotspots"]:
                self.assertIn(hs["symbol"], html_doc)

    def test_cli_help_and_end_to_end(self) -> None:
        help_res = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, msg=help_res.stderr)
        for flag in (
            "--profile-json",
            "--program-db",
            "--source-dir",
            "--out-dir",
            "--top-n",
            "--report-out",
        ):
            self.assertIn(flag, help_res.stdout)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            profile_path, db_path, src_dir = self._build_rich_fixture(tmp)
            out_dir = tmp / "out"
            custom_report = tmp / "custom_dir" / "hotspot_report.json"

            run_res = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPT_PATH),
                    "--profile-json",
                    str(profile_path),
                    "--program-db",
                    str(db_path),
                    "--source-dir",
                    str(src_dir),
                    "--out-dir",
                    str(out_dir),
                    "--report-out",
                    str(custom_report),
                    "--top-n",
                    "10",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_res.returncode, 0, msg=run_res.stderr)
            self.assertTrue(custom_report.is_file())
            self.assertTrue((out_dir / "flamegraph.html").is_file())

            loaded = json.loads(custom_report.read_text(encoding="utf-8"))
            self.assertEqual(loaded["schema"], "win2win.hotspot-profile.v1")
            self.assertEqual(len(loaded["hotspots"]), 10)
            self.assertEqual(len(loaded["optimization_briefs"]), 10)


if __name__ == "__main__":
    unittest.main()
