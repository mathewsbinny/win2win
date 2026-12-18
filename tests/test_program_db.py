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


if __name__ == "__main__":
    unittest.main()
