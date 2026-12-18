"""Unit tests for Phase 2 Value-Width & Layout Classifier (classify_widths.py)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
CLASSIFIER_SCRIPT = TOOL_DIR / "classify_widths.py"

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import classify_widths  # noqa: E402
import widen_x64  # noqa: E402


class TestClassifyWidths(unittest.TestCase):
    def _index_structs(self, report: dict) -> dict[str, dict]:
        by_name: dict[str, dict] = {}
        for frep in report["files"]:
            for s in frep["structs"]:
                by_name.setdefault(s["name"], s)
        return by_name

    def _index_functions(self, report: dict) -> dict[str, dict]:
        by_name: dict[str, dict] = {}
        for frep in report["files"]:
            for fn in frep["functions"]:
                by_name[fn["name"]] = fn
        return by_name

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "thread_handle_table").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_all_8_bfbc2_profiles_fallback_parser(self) -> None:
        """Deterministic fallback parser classifies all 8 BFBC2 profiles cleanly (CI-portable)."""
        report = classify_widths.classify_files(
            list(classify_widths.ALL_BFBC2_PROFILE_HEADERS),
            use_clang=False,
        )
        self.assertEqual(report["schema"], classify_widths.REPORT_SCHEMA)
        self.assertEqual(report["backends_used"], ["fallback_parser"])

        summary = report["summary"]
        self.assertEqual(summary["file_count"], 8)
        self.assertEqual(summary["struct_count"], 43)
        self.assertEqual(summary["fixed_wire_struct_count"], 32)
        self.assertEqual(summary["invariant_fixed_wire_count"], 20)
        self.assertEqual(summary["widening_fixed_wire_count"], 12)
        self.assertEqual(summary["host_struct_count"], 11)
        self.assertEqual(summary["function_count"], 93)
        self.assertEqual(summary["field_counts"]["unknown"], 0)
        self.assertGreater(summary["field_counts"]["host_pointer"], 50)
        self.assertGreater(summary["field_counts"]["guest_handle_or_va"], 10)
        self.assertGreater(summary["field_counts"]["fixed_scalar"], 100)

        structs = self._index_structs(report)
        # Invariant fixed-wire structs
        cs = structs["CriticalSection32"]
        self.assertEqual(cs["category"], "fixed_wire_struct")
        self.assertEqual(cs["layout_kind"], "invariant_fixed_wire")
        self.assertEqual((cs["i386_size"], cs["amd64_size"]), (24, 24))
        self.assertEqual((cs["i386_align"], cs["amd64_align"]), (4, 4))

        tht = structs["ThreadHandleTable32"]
        self.assertEqual(tht["category"], "fixed_wire_struct")
        self.assertEqual(tht["layout_kind"], "invariant_fixed_wire")
        self.assertEqual((tht["i386_size"], tht["amd64_size"]), (0x218, 0x218))
        tht_fields = {f["name"]: f for f in tht["fields"]}
        self.assertEqual(tht_fields["handles"]["category"], "guest_handle_or_va")
        self.assertTrue(tht_fields["handles"]["boundary_metadata"]["requires_boundary_translation"])
        self.assertEqual(tht_fields["lock"]["category"], "embedded_struct")

        sincos = structs["SinCosTable91"]
        self.assertEqual(sincos["category"], "fixed_wire_struct")
        self.assertEqual(sincos["layout_kind"], "invariant_fixed_wire")
        self.assertEqual((sincos["i386_size"], sincos["amd64_size"]), (0x2D8, 0x2D8))

        vec4 = structs["Vec4f32"]
        self.assertEqual(vec4["category"], "fixed_wire_struct")
        self.assertEqual((vec4["i386_size"], vec4["i386_align"]), (16, 16))
        self.assertEqual((vec4["amd64_size"], vec4["amd64_align"]), (16, 16))

        # Widening fixed-wire structs (have x86 static_asserts + embedded host pointers)
        sm = structs["SingleMgr32"]
        self.assertEqual(sm["category"], "fixed_wire_struct")
        self.assertEqual(sm["layout_kind"], "widening_fixed_wire")
        self.assertTrue(sm["widens_on_x64"])
        self.assertEqual((sm["i386_size"], sm["amd64_size"]), (0x24, 0x30))
        sm_fields = {f["name"]: f for f in sm["fields"]}
        self.assertEqual(sm_fields["list_next"]["category"], "host_pointer")
        self.assertEqual(sm_fields["ref_count"]["category"], "fixed_scalar")

        sa = structs["SimpleArray32"]
        self.assertEqual(sa["category"], "fixed_wire_struct")
        self.assertEqual(sa["layout_kind"], "widening_fixed_wire")
        self.assertEqual((sa["i386_size"], sa["amd64_size"]), (12, 16))

        # Host ops struct
        ops = structs["StartupRuntimeOps"]
        self.assertEqual(ops["category"], "host_struct")
        self.assertTrue(ops["widens_on_x64"])
        for f in ops["fields"]:
            self.assertEqual(f["category"], "host_pointer")
            self.assertTrue(f["is_function_pointer"])

        # Function parameter & return classification
        funcs = self._index_functions(report)
        vtable_fn = funcs["recovered_cleanup_vtable_reset"]
        self.assertEqual(vtable_fn["return"]["category"], "void")
        self.assertEqual(vtable_fn["parameters"][0]["category"], "host_pointer")

        pair_fn = funcs["recovered_stream_set_pair"]
        self.assertEqual(pair_fn["parameters"][0]["category"], "host_pointer")
        self.assertEqual(pair_fn["parameters"][1]["category"], "guest_handle_or_va")
        self.assertEqual(pair_fn["parameters"][2]["category"], "fixed_scalar")

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "thread_handle_table").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_clang_ast_matches_fallback_on_all_8_profiles(self) -> None:
        """When Clang is available, Clang AST and fallback parser agree on all 43 structs."""
        if widen_x64.find_clang() is None:
            self.skipTest("Clang not available in this environment")

        r_clang = classify_widths.classify_files(
            list(classify_widths.ALL_BFBC2_PROFILE_HEADERS),
            use_clang=True,
        )
        r_fallback = classify_widths.classify_files(
            list(classify_widths.ALL_BFBC2_PROFILE_HEADERS),
            use_clang=False,
        )
        self.assertEqual(r_clang["backends_used"], ["clang_ast"])
        self.assertEqual(r_clang["summary"], r_fallback["summary"])

        for f1, f2 in zip(r_clang["files"], r_fallback["files"]):
            self.assertEqual(len(f1["structs"]), len(f2["structs"]))
            for s1, s2 in zip(f1["structs"], f2["structs"]):
                self.assertEqual(s1["name"], s2["name"])
                self.assertEqual(s1["category"], s2["category"])
                self.assertEqual(s1["layout_kind"], s2["layout_kind"])
                self.assertEqual(
                    (s1["i386_size"], s1["i386_align"], s1["amd64_size"], s1["amd64_align"]),
                    (s2["i386_size"], s2["i386_align"], s2["amd64_size"], s2["amd64_align"]),
                    msg=f"Layout mismatch for {s1['name']}",
                )

    def test_synthetic_edge_cases_and_layout_asserts_header(self) -> None:
        """Verify all categories on synthetic C++ edge cases and compile-check generated guards."""
        synthetic_hpp = """#pragma once
#include <cstddef>
#include <cstdint>

namespace demo {

struct WirePacket32 {
    std::uint32_t object_handle;
    std::uint32_t target_va;
    std::uint32_t base_addr;
    std::uint32_t next_ptr32;
    std::uint32_t worker_tls;
    std::uint32_t vtable_slot;
    std::uint8_t flags;
    std::uint16_t tag;
    std::int32_t delta;
    std::uint64_t timestamp;
    float weight;
    double scale;
};
static_assert(sizeof(WirePacket32) == 56, "wire packet");

struct alignas(16) HybridNode32 {
    void* host_ctx;
    void(__cdecl* callback)(std::uint32_t handle_val);
    std::size_t byte_len;
    WirePacket32 packet;
};

struct PureHostOps {
    int* counter_ptr;
    void (*notify_fn)();
};

extern "C" {
std::uint32_t __cdecl demo_resolve(void* host_ptr, std::uint32_t guest_va, double factor);
}

} // namespace demo
"""
        with tempfile.TemporaryDirectory(prefix="w2w_classify_test_") as tmp:
            tmp_dir = Path(tmp)
            hdr = tmp_dir / "synthetic.hpp"
            hdr.write_text(synthetic_hpp, encoding="utf-8")
            out_json = tmp_dir / "report.json"
            out_asserts = tmp_dir / "layout_asserts.hpp"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(CLASSIFIER_SCRIPT),
                    str(hdr),
                    "--out",
                    str(out_json),
                    "--emit-layout-asserts",
                    str(out_asserts),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_asserts.is_file())

            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.width-classification.v1")
            structs = self._index_structs(report)

            wp = structs["WirePacket32"]
            self.assertEqual(wp["category"], "fixed_wire_struct")
            self.assertEqual(wp["layout_kind"], "invariant_fixed_wire")
            self.assertEqual((wp["i386_size"], wp["amd64_size"]), (56, 56))
            wp_fields = {f["name"]: f for f in wp["fields"]}
            for token_field in (
                "object_handle",
                "target_va",
                "base_addr",
                "next_ptr32",
                "worker_tls",
                "vtable_slot",
            ):
                self.assertEqual(
                    wp_fields[token_field]["category"],
                    "guest_handle_or_va",
                    msg=f"Expected guest_handle_or_va for {token_field}",
                )
                self.assertIn("boundary_metadata", wp_fields[token_field])
            for scalar_field in ("flags", "tag", "delta", "timestamp", "weight", "scale"):
                self.assertEqual(wp_fields[scalar_field]["category"], "fixed_scalar")

            hn = structs["HybridNode32"]
            self.assertEqual(hn["category"], "host_struct")
            self.assertTrue(hn["widens_on_x64"])
            hn_fields = {f["name"]: f for f in hn["fields"]}
            self.assertEqual(hn_fields["host_ctx"]["category"], "host_pointer")
            self.assertEqual(hn_fields["callback"]["category"], "host_pointer")
            self.assertTrue(hn_fields["callback"]["is_function_pointer"])
            self.assertEqual(hn_fields["byte_len"]["category"], "host_pointer_sized_int")
            self.assertEqual(hn_fields["packet"]["category"], "embedded_struct")

            ops = structs["PureHostOps"]
            self.assertEqual(ops["category"], "host_struct")
            self.assertEqual((ops["i386_size"], ops["amd64_size"]), (8, 16))

            funcs = self._index_functions(report)
            fn = funcs["demo_resolve"]
            self.assertEqual(fn["return"]["category"], "fixed_scalar")
            self.assertEqual(fn["parameters"][0]["category"], "host_pointer")
            self.assertEqual(fn["parameters"][1]["category"], "guest_handle_or_va")
            self.assertEqual(fn["parameters"][2]["category"], "fixed_scalar")

            asserts_text = out_asserts.read_text(encoding="utf-8")
            self.assertIn("#if defined(_M_X64) || defined(__x86_64__)", asserts_text)
            self.assertIn("#else", asserts_text)
            self.assertIn("sizeof(::demo::WirePacket32) == 56", asserts_text)
            self.assertIn("sizeof(::demo::PureHostOps) == 16", asserts_text)
            self.assertIn("sizeof(::demo::PureHostOps) == 8", asserts_text)

            # If Clang is installed, compile-verify the generated dual-arch asserts on BOTH i686 & x86_64!
            clang = widen_x64.find_clang()
            if clang is not None:
                check_cpp = tmp_dir / "check_asserts.cpp"
                check_cpp.write_text(
                    '#include "synthetic.hpp"\n#include "layout_asserts.hpp"\n',
                    encoding="utf-8",
                )
                sys_incs = widen_x64.discover_windows_system_includes()
                for triple in (widen_x64.I386_TARGET, widen_x64.AMD64_TARGET):
                    rc, _ast, stderr = widen_x64.run_clang_ast(
                        clang, triple, check_cpp, [tmp_dir], sys_incs, dump_ast=False
                    )
                    self.assertEqual(
                        rc,
                        0,
                        msg=f"Generated layout_asserts.hpp failed under {triple}:\n{stderr}",
                    )

    def test_incremental_cache_dir_hit_and_invalidation(self) -> None:
        """--cache-dir caches unchanged headers by SHA-256 and invalidates on edits."""
        with tempfile.TemporaryDirectory(prefix="w2w_classify_cache_") as tmp:
            tmp_dir = Path(tmp)
            cache_dir = tmp_dir / "cache"
            hdr = tmp_dir / "cached_sample.hpp"
            hdr.write_text(
                "#pragma once\n#include <cstdint>\nstruct SampleA { std::uint32_t count; };\n",
                encoding="utf-8",
            )

            r1 = classify_widths.classify_files([hdr], use_clang=False, cache_dir=cache_dir)
            cache_files = list(cache_dir.glob("classify_*.json"))
            self.assertEqual(len(cache_files), 1)

            r2 = classify_widths.classify_files([hdr], use_clang=False, cache_dir=cache_dir)
            self.assertEqual(r1, r2)

            # Mutate the header -> SHA-256 changes -> cache invalidates cleanly.
            hdr.write_text(
                "#pragma once\n#include <cstdint>\nstruct SampleA { std::uint32_t count; void* ptr; };\n",
                encoding="utf-8",
            )
            r3 = classify_widths.classify_files([hdr], use_clang=False, cache_dir=cache_dir)
            self.assertEqual(r3["summary"]["field_counts"]["host_pointer"], 1)
            self.assertEqual(len(list(cache_dir.glob("classify_*.json"))), 2)

    def test_batch_compile_check_headers_and_failure_isolation(self) -> None:
        """Batched MSVC dual-arch compile check passes valid headers and isolates failures."""
        try:
            classify_widths.find_vcvars("x86")
            classify_widths.find_vcvars("x64")
        except FileNotFoundError:
            self.skipTest("MSVC vcvars32/vcvars64 not available in this environment")

        with tempfile.TemporaryDirectory(prefix="w2w_batch_chk_") as tmp:
            tmp_dir = Path(tmp)
            cache_dir = tmp_dir / "cache"
            h_good = tmp_dir / "good_mod.hpp"
            h_good.write_text(
                "#pragma once\n#include <cstdint>\nstruct GoodWire { std::uint32_t a; std::uint32_t b; };\n",
                encoding="utf-8",
            )
            h_good2 = tmp_dir / "good_mod2.hpp"
            h_good2.write_text(
                "#pragma once\n#include <cstdint>\nstruct GoodHost { void* p; std::uint32_t n; };\n",
                encoding="utf-8",
            )

            rep = classify_widths.classify_files([h_good, h_good2], use_clang=False)
            specs = [
                (
                    Path(frep["source"]),
                    classify_widths.render_layout_asserts_header(
                        {"schema": rep["schema"], "files": [frep]}
                    ),
                )
                for frep in rep["files"]
            ]

            res1 = classify_widths.batch_compile_check_headers(
                specs, tmp_dir / "run1", cache_dir=cache_dir
            )
            self.assertEqual(res1["compiled_headers"], 2)
            self.assertEqual(res1["cache_hits"], 0)

            res2 = classify_widths.batch_compile_check_headers(
                specs, tmp_dir / "run2", cache_dir=cache_dir
            )
            self.assertEqual(res2["compiled_headers"], 0)
            self.assertEqual(res2["cache_hits"], 2)

            # Now include a broken header and verify per-file isolation reports its exact filename.
            h_bad = tmp_dir / "broken_mod.hpp"
            h_bad.write_text(
                "#pragma once\n#include <cstdint>\nstruct BadWire { std::uint32_t a; };\n",
                encoding="utf-8",
            )
            bad_asserts = 'static_assert(sizeof(::BadWire) == 999, "intentional mismatch");\n'
            with self.assertRaises(RuntimeError) as ctx:
                classify_widths.batch_compile_check_headers(
                    [*specs, (h_bad, bad_asserts)], tmp_dir / "run_bad"
                )
            self.assertIn("broken_mod.hpp", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
