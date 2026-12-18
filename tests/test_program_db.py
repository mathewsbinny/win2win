"""Portable unit tests for program_db.py and propagate_structs.py.

Does NOT require BFBC2Game.exe; 100% CI-portable using synthetic temp profiles.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools" / "source-reconstruction"))

import program_db  # noqa: E402
import propagate_structs  # noqa: E402


class TestProgramDbAndStructPropagation(unittest.TestCase):
    def _create_synthetic_profiles(self, root: Path, *, with_overlap: bool = False) -> Path:
        profiles_dir = root / "profiles"

        # Profile 1: callgraph profile with caller -> callee (same self_va), subobject call (self_va + 0x20),
        # field accesses (read_vptr, read_u32, write_u8, read_f32, ptr_read), and unrecovered callees.
        p1 = profiles_dir / "synth_callgraph"
        p1.mkdir(parents=True)
        (p1 / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.reconstruction-profile.v1",
                    "name": "synth_callgraph",
                    "image_sha256": "deadbeef" * 8,
                    "regions": {
                        "cg_call_ctor_set_vtable_00401000": {
                            "start": "0x00401000",
                            "end": "0x00401040",
                        },
                        "cg_call_update_00401100": {
                            "start": "0x00401100",
                            "end": "0x00401160",
                        },
                        "cg_call_subobj_00401200": {
                            "start": "0x00401200",
                            "end": "0x00401230",
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        (p1 / "synth_callgraph.hpp").write_text(
            "#pragma once\nstruct SynthObject { std::uint32_t words[64]; };\n",
            encoding="utf-8",
        )
        (p1 / "synth_callgraph.cpp").write_text(
            """
#include "synth_callgraph.hpp"

std::uint32_t __cdecl recovered_synth_callgraph_call_ctor_set_vtable_00401000(
    SynthObject* self, std::uint32_t self_va, const SynthOps* ops) {
    self->words[0u] = 0x014C1000u;
    const std::uint32_t p = ops->ptr_read(static_cast<std::uint32_t>(self_va + 0x08u));
    (void)p;
    ops->write_u8(static_cast<std::uint32_t>(self_va + 0x10u), 1u);
    ops->invoke_callee(0x00401100u, self_va, 0u);
    ops->invoke_callee(0x00900010u, self_va, 0u);
    return self_va;
}

std::uint32_t __cdecl recovered_synth_callgraph_call_update_00401100(
    SynthObject* self, std::uint32_t self_va, const SynthOps* ops) {
    const std::uint32_t vt = ops->read_vptr(self_va);
    (void)vt;
    const float speed = ops->read_f32(static_cast<std::uint32_t>(self_va + 0x14u));
    (void)speed;
    const std::uint32_t flags = ops->read_u32(static_cast<std::uint32_t>(self_va + 0x18u));
    (void)flags;
    ops->write_u8(static_cast<std::uint32_t>(self_va + 0x10u), 0u);
    ops->invoke_callee(0x00401200u, static_cast<std::uint32_t>(self_va + 0x20u), 0u);
    ops->invoke_callee(0x00900010u, self_va, 0u);
    ops->invoke_callee(0x00900020u, self_va, 0u);
    return 0u;
}

std::uint32_t __cdecl recovered_synth_callgraph_call_subobj_00401200(
    SynthObject* self, std::uint32_t self_va, const SynthOps* ops) {
    const float sub_val = ops->read_f32(static_cast<std::uint32_t>(self_va + 0x04u));
    (void)sub_val;
    ops->invoke_callee(0x00900010u, self_va, 0u);
    return 0u;
}
""",
            encoding="utf-8",
        )

        # Profile 2: leaf profile
        p2 = profiles_dir / "synth_leaves"
        p2.mkdir(parents=True)
        p2_regions = {
            "bulk_leaf_00501000": {"start": "0x00501000", "end": "0x00501008"},
            "bulk_leaf_00501010": {"start": "0x00501010", "end": "0x00501018"},
        }
        if with_overlap:
            # Exact duplicate start VA with synth_callgraph + partial range overlap
            p2_regions["bulk_leaf_00401000"] = {"start": "0x00401000", "end": "0x00401010"}
            p2_regions["bulk_leaf_00401120"] = {"start": "0x00401120", "end": "0x00401130"}

        (p2 / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.reconstruction-profile.v1",
                    "name": "synth_leaves",
                    "image_sha256": "deadbeef" * 8,
                    "regions": p2_regions,
                }
            ),
            encoding="utf-8",
        )
        (p2 / "synth_leaves.cpp").write_text(
            """
// 0x00501000 (return_this_field_u8, callsites=3): mov al, byte ptr [ecx + 0x11] ; ret
__declspec(noinline) std::uint8_t __cdecl bulk_leaf_00501000(const SynthObject* self) {
    return static_cast<std::uint8_t>((self->words[4u] >> 8u) & 0xFFu);
}

// 0x00501010 (return_bool_const, callsites=1): mov al, 1 ; ret
__declspec(noinline) std::uint8_t __cdecl bulk_leaf_00501010(const SynthObject* self) {
    (void)self;
    return static_cast<std::uint8_t>(1u);
}
""",
            encoding="utf-8",
        )

        return profiles_dir

    def _create_telemetry(self, path: Path) -> Path:
        doc = {
            "schema": "win2win.hybrid-telemetry.v1",
            "detours_installed": 2,
            "hooks": [
                {"name": "cg_call_ctor_set_vtable_00401000", "target_va": "0x00401000", "hits": 42},
                {"name": "bulk_leaf_00501000", "target_va": "0x00501000", "hits": 150},
            ],
        }
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_build_summary_and_hot_unrecovered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir = self._create_synthetic_profiles(root, with_overlap=False)
            tel_path = self._create_telemetry(root / "telemetry.json")
            db_path = root / "program.sqlite"

            # Build via CLI
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = program_db.main(
                    [
                        "--build",
                        "--profiles-dir",
                        str(profiles_dir),
                        "--out",
                        str(db_path),
                        "--telemetry",
                        str(tel_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            build_out = json.loads(buf.getvalue())
            self.assertEqual(build_out["schema"], "win2win.program-db.v1")
            self.assertEqual(build_out["total_profiles"], 2)
            self.assertEqual(build_out["total_functions"], 5)
            self.assertEqual(build_out["unique_vas"], 5)

            # Inspect tables directly
            conn = sqlite3.connect(str(db_path))
            try:
                tables = {
                    r[0]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
                self.assertTrue(
                    {"meta", "profiles", "functions", "callees", "field_accesses"}.issubset(tables)
                )
                hits_row = conn.execute(
                    "SELECT live_hits, is_leaf, family FROM functions WHERE va = ?",
                    (0x00501000,),
                ).fetchone()
                self.assertEqual(hits_row, (150, 1, "return_this_field_u8"))

                ctor_row = conn.execute(
                    "SELECT live_hits, is_leaf, family, symbol FROM functions WHERE va = ?",
                    (0x00401000,),
                ).fetchone()
                self.assertEqual(ctor_row[0], 42)
                self.assertEqual(ctor_row[1], 0)
                self.assertEqual(ctor_row[2], "call_ctor_set_vtable")
                self.assertEqual(
                    ctor_row[3],
                    "recovered_synth_callgraph_call_ctor_set_vtable_00401000",
                )
            finally:
                conn.close()

            # --summary JSON
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = program_db.main(["--summary", "--db", str(db_path), "--json"])
            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["total_profiles"], 2)
            self.assertEqual(summary["total_functions"], 5)
            self.assertEqual(summary["unique_vas"], 5)
            self.assertEqual(summary["overlap_count"], 0)
            self.assertEqual(summary["leaf_functions"], 2)
            self.assertEqual(summary["non_leaf_functions"], 3)
            self.assertEqual(summary["total_live_hits"], 192)

            # --hot-unrecovered JSON
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = program_db.main(
                    ["--hot-unrecovered", "--db", str(db_path), "--limit", "10", "--json"]
                )
            self.assertEqual(rc, 0)
            hot = json.loads(buf.getvalue())
            self.assertEqual(hot["total_unrecovered_callees"], 2)
            # 0x00900010 is called by 3 functions; 0x00900020 by 1; recovered 0x00401100 & 0x00401200 excluded
            self.assertEqual(hot["hot_unrecovered"][0]["callee_va"], "0x00900010")
            self.assertEqual(hot["hot_unrecovered"][0]["caller_count"], 3)
            self.assertEqual(hot["hot_unrecovered"][1]["callee_va"], "0x00900020")
            self.assertEqual(hot["hot_unrecovered"][1]["caller_count"], 1)

    def test_overlap_check_clean_and_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Clean DB -> exit code 0
            clean_dir = self._create_synthetic_profiles(root / "clean", with_overlap=False)
            clean_db = root / "clean.sqlite"
            program_db.build_program_db(clean_dir, clean_db)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_clean = program_db.main(["--overlap-check", "--db", str(clean_db), "--json"])
            self.assertEqual(rc_clean, 0)
            clean_res = json.loads(buf.getvalue())
            self.assertTrue(clean_res["clean"])
            self.assertEqual(clean_res["overlap_count"], 0)

            # Dirty DB with duplicate VA + range overlap -> non-zero exit code
            dirty_dir = self._create_synthetic_profiles(root / "dirty", with_overlap=True)
            dirty_db = root / "dirty.sqlite"
            program_db.build_program_db(dirty_dir, dirty_db)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_dirty = program_db.main(["--overlap-check", "--db", str(dirty_db), "--json"])
            self.assertNotEqual(rc_dirty, 0)
            dirty_res = json.loads(buf.getvalue())
            self.assertFalse(dirty_res["clean"])
            self.assertEqual(dirty_res["overlap_count"], 2)
            kinds = {ov["kind"] for ov in dirty_res["overlaps"]}
            self.assertEqual(kinds, {"duplicate_va", "range_overlap"})

    def test_propagate_structs_from_db_and_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir = self._create_synthetic_profiles(root, with_overlap=False)
            db_path = root / "program.sqlite"
            program_db.build_program_db(profiles_dir, db_path)

            json_out = root / "structs.json"
            cpp_out = root / "structs.hpp"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = propagate_structs.main(
                    [
                        "--db",
                        str(db_path),
                        "--out",
                        str(json_out),
                        "--cpp-out",
                        str(cpp_out),
                    ]
                )
            self.assertEqual(rc, 0)

            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.struct-propagation.v1")
            self.assertGreaterEqual(report["summary"]["total_clusters"], 2)
            self.assertEqual(report["summary"]["subobject_edges_propagated"], 1)

            # Find the merged cluster for 0x00401000 + 0x00401100 (same self_va)
            main_cluster = next(
                s for s in report["structs"] if s["cluster_id"] == "0x00401000"
            )
            self.assertEqual(main_cluster["function_count"], 2)
            self.assertTrue(main_cluster["has_vtable"])

            fields_by_off = {f["offset"]: f for f in main_cluster["fields"]}
            # +0x00: vtable_ptr confirmed by BOTH ctor (0x00401000) and read_vptr (0x00401100)
            self.assertEqual(fields_by_off[0x00]["inferred_type"], "vtable_ptr")
            self.assertEqual(fields_by_off[0x00]["evidence_count"], 2)
            self.assertGreater(fields_by_off[0x00]["confidence"], 0.90)

            # +0x08: void* from ptr_read
            self.assertEqual(fields_by_off[0x08]["inferred_type"], "void*")
            self.assertEqual(fields_by_off[0x08]["size"], 4)

            # +0x10: uint8_t confirmed across both functions (evidence_count == 2)
            self.assertEqual(fields_by_off[0x10]["inferred_type"], "uint8_t")
            self.assertEqual(fields_by_off[0x10]["size"], 1)
            self.assertEqual(fields_by_off[0x10]["evidence_count"], 2)

            # +0x14: float from read_f32
            self.assertEqual(fields_by_off[0x14]["inferred_type"], "float")
            self.assertEqual(fields_by_off[0x14]["size"], 4)

            # +0x18: uint32_t from read_u32
            self.assertEqual(fields_by_off[0x18]["inferred_type"], "uint32_t")
            self.assertEqual(fields_by_off[0x18]["size"], 4)

            # +0x24: float propagated from sub-object callee 0x00401200 (self_va + 0x20, field +0x04)
            self.assertIn(0x24, fields_by_off)
            self.assertEqual(fields_by_off[0x24]["inferred_type"], "float")

            # Verify C++ candidate struct output
            cpp_text = cpp_out.read_text(encoding="utf-8")
            self.assertIn("struct CandidateStruct_00401000", cpp_text)
            self.assertIn("void** vtable;", cpp_text)
            self.assertIn("void* ptr_0x8;", cpp_text)
            self.assertIn("std::uint8_t u8_0x10;", cpp_text)
            self.assertIn("float f32_0x14;", cpp_text)
            self.assertIn("float f32_0x24;", cpp_text)

            # Also test --profiles-dir direct mode
            direct_report = propagate_structs.propagate_from_profiles(profiles_dir)
            self.assertEqual(direct_report["schema"], "win2win.struct-propagation.v1")
            self.assertEqual(
                direct_report["summary"]["total_fields_inferred"],
                report["summary"]["total_fields_inferred"],
            )


class TestTarjanSccAndCalleeSignatures(unittest.TestCase):
    def test_tarjan_scc_dag_diamond_and_mutual_recursion(self) -> None:
        # Diamond graph: A -> B, A -> C, B -> D, C -> D
        A, B, C, D = 0x00401000, 0x00401100, 0x00401200, 0x00401300
        diamond_edges = {A: [B, C], B: [D], C: [D], D: []}
        sccs = program_db.compute_tarjan_scc([A, B, C, D], diamond_edges)
        # Bottom-up: D (rank 0), then B & C (rank 1, sorted by VA), then A (rank 2)
        self.assertEqual(sccs, [[D], [B], [C], [A]])

        sccs_meta, node_order = program_db.compute_call_graph_order([A, B, C, D], diamond_edges)
        self.assertEqual(len(sccs_meta), 4)
        self.assertEqual(node_order[D][1], 0)
        self.assertEqual(node_order[B][1], 1)
        self.assertEqual(node_order[C][1], 1)
        self.assertEqual(node_order[A][1], 2)

        # Mutual recursion cycle: X <-> Y calling leaf Z, called by root R
        R, X, Y, Z = 0x00500000, 0x00500100, 0x00500200, 0x00500300
        cyc_edges = {R: [X], X: [Y, Z], Y: [X], Z: []}
        cyc_sccs = program_db.compute_tarjan_scc([R, X, Y, Z], cyc_edges)
        self.assertEqual(cyc_sccs, [[Z], [X, Y], [R]])

        _, cyc_order = program_db.compute_call_graph_order([R, X, Y, Z], cyc_edges)
        # Verify invariant: callee.topo_rank <= caller.topo_rank, strictly < across distinct SCCs
        for caller, callees in cyc_edges.items():
            c_scc, c_rank, _ = cyc_order[caller]
            for callee in callees:
                t_scc, t_rank, _ = cyc_order[callee]
                self.assertLessEqual(t_rank, c_rank)
                if c_scc != t_scc:
                    self.assertLess(t_rank, c_rank)
        # Mutual recursion nodes share identical scc_id, topo_rank, and scc_size == 2
        self.assertEqual(cyc_order[X][0], cyc_order[Y][0])
        self.assertEqual(cyc_order[X][1], cyc_order[Y][1])
        self.assertEqual(cyc_order[X][2], 2)
        self.assertEqual(cyc_order[Z][1], 0)
        self.assertEqual(cyc_order[X][1], 1)
        self.assertEqual(cyc_order[R][1], 2)

    def test_tarjan_scc_deep_chain_5000_no_recursion_error(self) -> None:
        # 5,000-node deep linear chain: 0x00400000 -> 0x00400010 -> ... -> leaf
        n = 5000
        base = 0x00400000
        nodes = [base + i * 0x10 for i in range(n)]
        edges = {nodes[i]: [nodes[i + 1]] for i in range(n - 1)}

        sccs = program_db.compute_tarjan_scc(nodes, edges)
        self.assertEqual(len(sccs), n)
        # Leaf (nodes[-1]) must be first; root (nodes[0]) must be last
        self.assertEqual(sccs[0], [nodes[-1]])
        self.assertEqual(sccs[-1], [nodes[0]])

        _, node_order = program_db.compute_call_graph_order(nodes, edges)
        self.assertEqual(node_order[nodes[-1]][1], 0)
        self.assertEqual(node_order[nodes[0]][1], n - 1)
        # Every edge strictly increases topo_rank from callee to caller
        for i in range(n - 1):
            self.assertLess(node_order[nodes[i + 1]][1], node_order[nodes[i]][1])

    def test_callee_signatures_thunk_propagation_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles_dir = root / "profiles"
            p = profiles_dir / "synth_sigs"
            p.mkdir(parents=True)

            # Construct synthetic profile covering:
            # - 0x00401000: __cdecl, 2 params, returns eax, calls 0x00401100 & unrecovered 0x00900100
            # - 0x00401100: __stdcall with ret 8 (code_hex "558becc20800"), returns float -> st0
            # - 0x00401200: __thiscall (ecx present), returns void, calls unrecovered 0x00900200
            # - 0x00401300: 5-byte jmp rel32 thunk jumping directly to 0x00401100
            #               rel32 = 0x00401100 - (0x00401300 + 5) = -0x205 = 0xFFFFFDFB -> fb fd ff ff
            # - 0x00401400: verified tail_jmp_direct wrapper jumping to unrecovered 0x00900300 (expected_cleanup=12, ecx)
            thunk_rel32 = (0x00401100 - (0x00401300 + 5)) & 0xFFFFFFFF
            thunk_hex = "e9" + thunk_rel32.to_bytes(4, "little").hex()

            (p / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "synth_sigs",
                        "image_sha256": "cafebabe" * 8,
                        "regions": {
                            "sub_00401000": {
                                "start": "0x00401000",
                                "end": "0x00401030",
                                "code_hex": "8b44240403442408c3",
                            },
                            "sub_00401100": {
                                "start": "0x00401100",
                                "end": "0x00401120",
                                "code_hex": "d9442404d8442408c20800",
                            },
                            "sub_00401200": {
                                "start": "0x00401200",
                                "end": "0x00401220",
                                "code_hex": "8b4104c3",
                            },
                            "cg_tail_jmp_direct_00401300": {
                                "start": "0x00401300",
                                "end": "0x00401305",
                                "code_hex": thunk_hex,
                            },
                            "cg_tail_jmp_direct_00401400": {
                                "start": "0x00401400",
                                "end": "0x00401405",
                            },
                        },
                        "scenarios": [
                            {
                                "name": "s0",
                                "calls": [
                                    {"entry": "0x00401000", "args": [1, 2], "expected_cleanup": 4},
                                    {"entry": "0x00401100", "args": [1, 2], "expected_cleanup": 12},
                                    {"entry": "0x00401200", "ecx": "0x30000000", "args": [], "expected_cleanup": 4},
                                    {"entry": "0x00401400", "ecx": "0x30000000", "args": [7, 8], "expected_cleanup": 12},
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (p / "synth_sigs.hpp").write_text(
                """
#pragma once
#include <cstdint>
std::uint32_t __cdecl sub_00401000(std::uint32_t a, std::uint32_t b);
float __stdcall sub_00401100(float x, float y);
void __thiscall sub_00401200(void* self);
std::uint32_t __cdecl recovered_tail_jmp_direct_00401400(void* self, std::uint32_t self_va, std::uint32_t arg0, std::uint32_t arg1, const SynthOps* ops);
""",
                encoding="utf-8",
            )
            (p / "synth_sigs.cpp").write_text(
                """
#include "synth_sigs.hpp"

std::uint32_t __cdecl sub_00401000(std::uint32_t a, std::uint32_t b) {
    ops->invoke_callee(0x00401100u, 0u, 2u, a, b, 0u, 0u);
    ops->invoke_callee(0x00900100u, 0u, 1u, a, 0u, 0u, 0u);
    return a + b;
}

float __stdcall sub_00401100(float x, float y) {
    return x + y;
}

void __thiscall sub_00401200(void* self) {
    ops->invoke_callee(0x00900200u, self_va, 2u, 1u, 2u, 0u, 0u);
}

std::uint32_t __cdecl recovered_tail_jmp_direct_00401400(void* self, std::uint32_t self_va, std::uint32_t arg0, std::uint32_t arg1, const SynthOps* ops) {
    return ops->invoke_callee(0x00900300u, self_va, 2u, arg0, arg1, 0u, 0u);
}
""",
                encoding="utf-8",
            )

            db_path = root / "sigs.sqlite"
            sigs_json = root / "callee_sigs.json"
            order_json = root / "lifting_order.json"

            # Build DB + export both JSON files via CLI
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = program_db.main(
                    [
                        "--build",
                        "--profiles-dir",
                        str(profiles_dir),
                        "--out",
                        str(db_path),
                        "--export-callee-sigs",
                        str(sigs_json),
                        "--export-lifting-order",
                        str(order_json),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            build_res = json.loads(buf.getvalue())
            self.assertGreaterEqual(build_res["scc_count"], 8)
            self.assertEqual(build_res["verified_callee_signatures"], 5)
            self.assertEqual(build_res["propagated_callee_signatures"], 3)

            # Verify win2win.callee-signatures.v1 JSON
            sigs_doc = json.loads(sigs_json.read_text(encoding="utf-8"))
            self.assertEqual(sigs_doc["schema"], "win2win.callee-signatures.v1")
            sigs = sigs_doc["signatures"]

            # __cdecl
            s_cdecl = sigs["0x00401000"]
            self.assertEqual(s_cdecl["calling_convention"], "__cdecl")
            self.assertEqual(s_cdecl["stack_cleanup_bytes"], 0)
            self.assertEqual(s_cdecl["param_count"], 2)
            self.assertEqual(s_cdecl["return_reg"], "eax")
            self.assertFalse(s_cdecl["uses_ecx"])
            self.assertTrue(s_cdecl["verified"])

            # __stdcall with ret 8 + float return -> st0
            s_std = sigs["0x00401100"]
            self.assertEqual(s_std["calling_convention"], "__stdcall")
            self.assertEqual(s_std["stack_cleanup_bytes"], 8)
            self.assertEqual(s_std["param_count"], 2)
            self.assertEqual(s_std["return_reg"], "st0")
            self.assertFalse(s_std["uses_ecx"])
            self.assertTrue(s_std["verified"])

            # __thiscall + void return
            s_this = sigs["0x00401200"]
            self.assertEqual(s_this["calling_convention"], "__thiscall")
            self.assertEqual(s_this["stack_cleanup_bytes"], 0)
            self.assertEqual(s_this["return_reg"], "void")
            self.assertTrue(s_this["uses_ecx"])
            self.assertTrue(s_this["verified"])

            # Thunk 0x00401300 -> inherits exact __stdcall / ret 8 / float st0 signature from 0x00401100
            s_thunk = sigs["0x00401300"]
            self.assertEqual(s_thunk["calling_convention"], "__stdcall")
            self.assertEqual(s_thunk["stack_cleanup_bytes"], 8)
            self.assertEqual(s_thunk["param_count"], 2)
            self.assertEqual(s_thunk["return_reg"], "st0")
            self.assertFalse(s_thunk["uses_ecx"])

            # Unrecovered 0x00900300 inherits from verified tail_jmp_direct thunk 0x00401400
            s_prop_thunk = sigs["0x00900300"]
            self.assertEqual(s_prop_thunk["calling_convention"], "__thiscall")
            self.assertEqual(s_prop_thunk["stack_cleanup_bytes"], 8)
            self.assertEqual(s_prop_thunk["param_count"], 2)
            self.assertTrue(s_prop_thunk["uses_ecx"])
            self.assertFalse(s_prop_thunk["verified"])

            # Unrecovered 0x00900200 propagated from invoke_callee call site
            s_prop_cs = sigs["0x00900200"]
            self.assertEqual(s_prop_cs["calling_convention"], "__thiscall")
            self.assertEqual(s_prop_cs["param_count"], 2)
            self.assertTrue(s_prop_cs["uses_ecx"])
            self.assertFalse(s_prop_cs["verified"])

            # Verify win2win.lifting-order.v1 JSON
            order_doc = json.loads(order_json.read_text(encoding="utf-8"))
            self.assertEqual(order_doc["schema"], "win2win.lifting-order.v1")
            self.assertEqual(order_doc["summary"]["unrecovered_nodes"], 3)
            unrec_vas = [item["va"] for item in order_doc["unrecovered_order"]]
            self.assertEqual(unrec_vas, ["0x00900100", "0x00900200", "0x00900300"])
            # All 3 unrecovered leaves have topo_rank 0
            for item in order_doc["unrecovered_order"]:
                self.assertEqual(item["topo_rank"], 0)

            # Also verify standalone --db --export-callee-sigs / --export-lifting-order CLI mode
            sigs_json_2 = root / "callee_sigs_2.json"
            order_json_2 = root / "lifting_order_2.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc2 = program_db.main(
                    [
                        "--db",
                        str(db_path),
                        "--export-callee-sigs",
                        str(sigs_json_2),
                        "--export-lifting-order",
                        str(order_json_2),
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(
                json.loads(sigs_json_2.read_text(encoding="utf-8"))["total_signatures"],
                sigs_doc["total_signatures"],
            )
            self.assertEqual(
                json.loads(order_json_2.read_text(encoding="utf-8"))["summary"]["unrecovered_nodes"],
                3,
            )


if __name__ == "__main__":
    unittest.main()
