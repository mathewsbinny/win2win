"""Clean-room unit tests for `tools/source-reconstruction/pointer_promoter.py`.

Covers:
  1. Single-function `this_va` + multi-hop pointer chain (`p -> next -> value`)
     promoted to `std::uintptr_t` (and typed `T*`), while integer `count`/`flags`
     remain `std::uint32_t`.
  2. Vtable dispatch (`vtable = read_u32(this_va + 0); fn = read_u32(vtable + 0x0C)`)
     classified as `pointer` (both `vtable` and `fn`, plus struct fields).
  3. Inter-procedural propagation across caller <-> callee call graph (both
     downward argument->parameter and upward return->caller & callee->caller).
  4. Negative / fail-closed safety:
     - Bit-tagged pointer `(ptr & ~3u)` dereferenced -> `guest32_required`
     - Pointer-difference narrowed to `int32_t` -> `guest32_required`
     - XOR-linked pointer (`prev ^ link` dereferenced) -> `guest32_required`
     - Non-constant stride addressing (`base + idx * stride`) -> `guest32_required`
     - Ensures `mode_eligibility == "guest32_only"` and emitted C++ does NOT
       silently widen unsafe functions.
  5. CLI `--help`, `analyze_directory` across multiple files, and end-to-end
     JSON report schema `win2win.pointer-promotion.v1`.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import pointer_promoter as pp  # noqa: E402


def _func_by_name(report: dict, name: str) -> dict:
    for fn in report["functions"]:
        if fn["name"] == name:
            return fn
    raise KeyError(f"Function {name!r} not found in report")


def _param_map(fn_entry: dict) -> dict[str, dict]:
    return {p["name"]: p for p in fn_entry["parameters"]}


def _local_map(fn_entry: dict) -> dict[str, dict]:
    return {loc["name"]: loc for loc in fn_entry["locals"]}


class TestPointerPromoter(unittest.TestCase):
    def test_single_function_multihop_pointer_chain_and_scalars(self) -> None:
        src = """#include <cstdint>

std::uint32_t __cdecl sum_chain(
    const MemOps* ops,
    std::uint32_t this_va,
    std::uint32_t count,
    std::uint32_t flags
) {
    std::uint32_t p = ops->read_u32(this_va + 0x04u);
    std::uint32_t next = ops->read_u32(p + 0x08u);
    std::uint32_t value = ops->read_u32(next + 0x10u);
    std::uint32_t masked_flags = (flags & 0xFFu) | 0x1u;
    std::uint32_t total = value + count + masked_flags;
    return total;
}
"""
        promoted, report = pp.promote_cpp_source(src, source_name="chain.cpp")
        self.assertEqual(report["schema"], "win2win.pointer-promotion.v1")
        self.assertTrue(report["converged"])

        fn = _func_by_name(report, "sum_chain")
        self.assertEqual(fn["mode_eligibility"], "native64")
        self.assertEqual(fn["return_classification"], "scalar")
        self.assertEqual(fn["promoted_return_type"], "std::uint32_t")

        params = _param_map(fn)
        self.assertEqual(params["this_va"]["classification"], "pointer")
        self.assertEqual(params["this_va"]["promoted_type"], "std::uintptr_t")
        self.assertEqual(params["count"]["classification"], "scalar")
        self.assertEqual(params["count"]["promoted_type"], "std::uint32_t")
        self.assertEqual(params["flags"]["classification"], "scalar")
        self.assertEqual(params["flags"]["promoted_type"], "std::uint32_t")

        locs = _local_map(fn)
        self.assertEqual(locs["p"]["classification"], "pointer")
        self.assertEqual(locs["p"]["promoted_type"], "std::uintptr_t")
        self.assertEqual(locs["next"]["classification"], "pointer")
        self.assertEqual(locs["next"]["promoted_type"], "std::uintptr_t")
        self.assertEqual(locs["value"]["classification"], "scalar")
        self.assertEqual(locs["value"]["promoted_type"], "std::uint32_t")
        self.assertEqual(locs["masked_flags"]["classification"], "scalar")
        self.assertEqual(locs["total"]["classification"], "scalar")

        # Verify emitted C++ promotes pointer chain to std::uintptr_t and keeps scalars uint32_t
        self.assertIn("// win2win: mode_eligibility=native64", promoted)
        self.assertIn("std::uintptr_t this_va", promoted)
        self.assertIn("std::uint32_t count", promoted)
        self.assertIn("std::uint32_t flags", promoted)
        self.assertIn("std::uintptr_t p =", promoted)
        self.assertIn("std::uintptr_t next =", promoted)
        self.assertIn("std::uint32_t value =", promoted)
        self.assertIn("std::uint32_t masked_flags =", promoted)

        # Also verify custom typed pointer emission (`void*` / `T*`)
        promoted_typed, _ = pp.promote_cpp_source(src, pointer_type="void*")
        self.assertIn("void* this_va", promoted_typed)
        self.assertIn("void* p =", promoted_typed)
        self.assertIn("void* next =", promoted_typed)

    def test_vtable_dispatch_classified_as_pointer(self) -> None:
        src = """#include <cstdint>

std::uint32_t __cdecl resolve_vcall_target(const MemOps* ops, std::uint32_t this_va) {
    std::uint32_t vtable = ops->read_u32(this_va + 0u);
    std::uint32_t fn = ops->read_u32(vtable + 0x0Cu);
    return fn;
}
"""
        promoted, report = pp.promote_cpp_source(src, source_name="vtable.cpp")
        fn = _func_by_name(report, "resolve_vcall_target")
        self.assertEqual(fn["mode_eligibility"], "native64")

        params = _param_map(fn)
        locs = _local_map(fn)
        self.assertEqual(params["this_va"]["classification"], "pointer")
        self.assertEqual(locs["vtable"]["classification"], "pointer")
        self.assertEqual(locs["fn"]["classification"], "pointer")
        self.assertEqual(fn["return_classification"], "pointer")
        self.assertEqual(fn["promoted_return_type"], "std::uintptr_t")

        # Struct fields `(this_va, 0)` and `(vtable, 0x0C)` must be classified as pointer
        fields = {(f["struct_id"], f["offset"]): f["classification"] for f in report["struct_fields"]}
        self.assertEqual(fields[("resolve_vcall_target::this_va", 0)], "pointer")
        self.assertEqual(fields[("resolve_vcall_target::vtable", 0x0C)], "pointer")

        self.assertIn("std::uintptr_t __cdecl resolve_vcall_target", promoted)
        self.assertIn("std::uintptr_t vtable =", promoted)
        self.assertIn("std::uintptr_t fn =", promoted)

    def test_interprocedural_propagation_caller_callee(self) -> None:
        src = """#include <cstdint>

std::uint32_t __cdecl read_payload(const MemOps* ops, std::uint32_t node) {
    return ops->read_u32(node + 0x14u);
}

std::uint32_t __cdecl fetch_child(const MemOps* ops, std::uint32_t parent) {
    return ops->read_u32(parent + 0x08u);
}

std::uint32_t __cdecl walk_tree(const MemOps* ops, std::uint32_t root, std::uint32_t bias) {
    std::uint32_t child = fetch_child(ops, root);
    std::uint32_t val = read_payload(ops, child);
    return val + bias;
}
"""
        promoted, report = pp.promote_cpp_source(src, source_name="callgraph.cpp")
        self.assertTrue(report["converged"])

        fn_payload = _func_by_name(report, "read_payload")
        fn_child = _func_by_name(report, "fetch_child")
        fn_walk = _func_by_name(report, "walk_tree")

        for fn in (fn_payload, fn_child, fn_walk):
            self.assertEqual(fn["mode_eligibility"], "native64")

        # `read_payload`: node is pointer, return is scalar
        self.assertEqual(_param_map(fn_payload)["node"]["classification"], "pointer")
        self.assertEqual(fn_payload["return_classification"], "scalar")

        # `fetch_child`: parent is pointer, return is proven pointer because caller
        # passes it to `read_payload(ops, child)` where `node` is dereferenced!
        self.assertEqual(_param_map(fn_child)["parent"]["classification"], "pointer")
        self.assertEqual(fn_child["return_classification"], "pointer")
        self.assertEqual(fn_child["promoted_return_type"], "std::uintptr_t")

        # `walk_tree`: root is pointer (via fetch_child), child is pointer, bias & val are scalar
        walk_params = _param_map(fn_walk)
        walk_locals = _local_map(fn_walk)
        self.assertEqual(walk_params["root"]["classification"], "pointer")
        self.assertEqual(walk_params["bias"]["classification"], "scalar")
        self.assertEqual(walk_locals["child"]["classification"], "pointer")
        self.assertEqual(walk_locals["val"]["classification"], "scalar")
        self.assertEqual(fn_walk["return_classification"], "scalar")
        self.assertIn("fetch_child", fn_walk["callees"])
        self.assertIn("read_payload", fn_walk["callees"])

        # Emitted code promotes `fetch_child` return and `walk_tree`'s `root`/`child`
        self.assertIn("std::uintptr_t __cdecl fetch_child", promoted)
        self.assertIn("std::uintptr_t root", promoted)
        self.assertIn("std::uint32_t bias", promoted)
        self.assertIn("std::uintptr_t child =", promoted)
        self.assertIn("std::uint32_t val =", promoted)

    def test_fail_closed_bit_tagged_pointer(self) -> None:
        src = """#include <cstdint>

std::uint32_t __cdecl deref_tagged_inline(const MemOps* ops, std::uint32_t ptr) {
    return ops->read_u32((ptr & ~3u) + 0x04u);
}

std::uint32_t __cdecl deref_tagged_local(const MemOps* ops, std::uint32_t raw_ptr) {
    std::uint32_t clean = raw_ptr & ~3u;
    return ops->read_u32(clean + 0x08u);
}
"""
        promoted, report = pp.promote_cpp_source(src, source_name="tagged.cpp")

        fn_inline = _func_by_name(report, "deref_tagged_inline")
        self.assertEqual(fn_inline["mode_eligibility"], "guest32_only")
        self.assertEqual(_param_map(fn_inline)["ptr"]["classification"], "guest32_required")
        self.assertIn("bit_tagged_pointer", fn_inline["guest32_reasons"])

        fn_local = _func_by_name(report, "deref_tagged_local")
        self.assertEqual(fn_local["mode_eligibility"], "guest32_only")
        self.assertEqual(_param_map(fn_local)["raw_ptr"]["classification"], "guest32_required")
        self.assertEqual(_local_map(fn_local)["clean"]["classification"], "guest32_required")
        self.assertIn("bit_tagged_pointer", fn_local["guest32_reasons"])

        # Fail-closed: must NOT widen types in guest32_only functions
        self.assertIn("// win2win: mode_eligibility=guest32_only", promoted)
        self.assertNotIn("std::uintptr_t", promoted)

    def test_fail_closed_pointer_diff_to_int32(self) -> None:
        src = """#include <cstdint>

std::int32_t __cdecl ptr_distance_cast(const MemOps* ops, std::uint32_t p1, std::uint32_t p2) {
    std::uint32_t a = ops->read_u32(p1 + 0u);
    std::uint32_t b = ops->read_u32(p2 + 0u);
    std::int32_t diff = static_cast<std::int32_t>(p1 - p2);
    return diff + static_cast<std::int32_t>(a - b);
}

std::int32_t __cdecl ptr_distance_implicit(const MemOps* ops, std::uint32_t p1, std::uint32_t p2) {
    (void)ops->read_u32(p1 + 4u);
    (void)ops->read_u32(p2 + 4u);
    std::int32_t diff = p1 - p2;
    return diff;
}
"""
        promoted, report = pp.promote_cpp_source(src, source_name="ptrdiff.cpp")

        fn_cast = _func_by_name(report, "ptr_distance_cast")
        self.assertEqual(fn_cast["mode_eligibility"], "guest32_only")
        self.assertEqual(_local_map(fn_cast)["diff"]["classification"], "guest32_required")
        self.assertIn("pointer_diff_narrowing_int32", fn_cast["guest32_reasons"])

        fn_imp = _func_by_name(report, "ptr_distance_implicit")
        self.assertEqual(fn_imp["mode_eligibility"], "guest32_only")
        self.assertEqual(_local_map(fn_imp)["diff"]["classification"], "guest32_required")
        self.assertIn("pointer_diff_narrowing_int32", fn_imp["guest32_reasons"])

        self.assertNotIn("std::uintptr_t", promoted)

    def test_fail_closed_xor_linked_and_non_const_stride(self) -> None:
        src = """#include <cstdint>

std::uint32_t __cdecl xor_list_step(const MemOps* ops, std::uint32_t prev, std::uint32_t link) {
    std::uint32_t next = prev ^ link;
    return ops->read_u32(next + 0x04u);
}

std::uint32_t __cdecl dynamic_stride_read(const MemOps* ops, std::uint32_t base, std::uint32_t idx, std::uint32_t stride) {
    return ops->read_u32(base + idx * stride);
}
"""
        _, report = pp.promote_cpp_source(src, source_name="unsafe_misc.cpp")

        fn_xor = _func_by_name(report, "xor_list_step")
        self.assertEqual(fn_xor["mode_eligibility"], "guest32_only")
        self.assertEqual(_local_map(fn_xor)["next"]["classification"], "guest32_required")
        self.assertIn("xor_linked_pointer", fn_xor["guest32_reasons"])

        fn_stride = _func_by_name(report, "dynamic_stride_read")
        self.assertEqual(fn_stride["mode_eligibility"], "guest32_only")
        self.assertIn("non_constant_stride_addressing", fn_stride["guest32_reasons"])

    def test_cli_help_and_end_to_end_directory_report(self) -> None:
        script = SRC_RECON_DIR / "pointer_promoter.py"

        # 1. CLI --help
        help_res = subprocess.run(
            [sys.executable, "-B", str(script), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--input", help_res.stdout)
        self.assertIn("--out-dir", help_res.stdout)
        self.assertIn("--report-out", help_res.stdout)

        # 2. End-to-end directory run with cross-file inter-procedural propagation + guest32_only sibling
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            in_dir = tmp_path / "in"
            out_dir = tmp_path / "out"
            report_path = tmp_path / "report.json"
            in_dir.mkdir()

            (in_dir / "callee.cpp").write_text(
                """#include <cstdint>
std::uint32_t __cdecl leaf_read(const MemOps* ops, std::uint32_t obj) {
    return ops->read_u32(obj + 0x10u);
}
""",
                encoding="utf-8",
            )
            (in_dir / "caller.cpp").write_text(
                """#include <cstdint>
std::uint32_t __cdecl safe_caller(const MemOps* ops, std::uint32_t ptr_arg, std::uint32_t n) {
    return leaf_read(ops, ptr_arg) + n;
}

std::uint32_t __cdecl unsafe_tagged(const MemOps* ops, std::uint32_t tagged) {
    return ops->read_u32((tagged & ~3u) + 0x04u);
}
""",
                encoding="utf-8",
            )

            run_res = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "--input",
                    str(in_dir),
                    "--out-dir",
                    str(out_dir),
                    "--report-out",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertTrue(report_path.is_file())

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.pointer-promotion.v1")
            self.assertTrue(report["converged"])
            self.assertEqual(report["summary"]["total_functions"], 3)
            self.assertEqual(report["summary"]["native64_functions"], 2)
            self.assertEqual(report["summary"]["guest32_only_functions"], 1)

            safe_caller = _func_by_name(report, "safe_caller")
            self.assertEqual(safe_caller["mode_eligibility"], "native64")
            self.assertEqual(_param_map(safe_caller)["ptr_arg"]["classification"], "pointer")
            self.assertEqual(_param_map(safe_caller)["n"]["classification"], "scalar")

            unsafe_tagged = _func_by_name(report, "unsafe_tagged")
            self.assertEqual(unsafe_tagged["mode_eligibility"], "guest32_only")

            # Verify promoted files written to --out-dir
            promoted_caller = (out_dir / "caller.cpp").read_text(encoding="utf-8")
            self.assertIn("std::uintptr_t ptr_arg", promoted_caller)
            self.assertIn("std::uint32_t n", promoted_caller)
            self.assertIn("mode_eligibility=guest32_only", promoted_caller)

    def test_write_u32_struct_field_and_const_offset_propagation(self) -> None:
        src = """#include <cstdint>

void __cdecl link_nodes(const MemOps* ops, std::uint32_t head, std::uint32_t tail, std::uint32_t tag) {
    std::uint32_t shifted = tail + 0x10u;
    ops->write_u32(head + 0x04u, shifted);
    ops->write_u32(head + 0x08u, tag);
    (void)ops->read_u8(shifted + 0x00u);
}
"""
        promoted, report = pp.promote_cpp_source(src, source_name="write_field.cpp")
        fn = _func_by_name(report, "link_nodes")
        self.assertEqual(fn["mode_eligibility"], "native64")

        params = _param_map(fn)
        locs = _local_map(fn)
        self.assertEqual(params["head"]["classification"], "pointer")
        self.assertEqual(params["tail"]["classification"], "pointer")
        self.assertEqual(params["tag"]["classification"], "scalar")
        self.assertEqual(locs["shifted"]["classification"], "pointer")

        fields = {(f["struct_id"], f["offset"]): f["classification"] for f in report["struct_fields"]}
        self.assertEqual(fields[("link_nodes::head", 0x04)], "pointer")
        self.assertEqual(fields[("link_nodes::head", 0x08)], "scalar")
        self.assertEqual(fields[("link_nodes::shifted", 0x00)], "scalar")

        self.assertIn("std::uintptr_t head", promoted)
        self.assertIn("std::uintptr_t tail", promoted)
        self.assertIn("std::uint32_t tag", promoted)
        self.assertIn("std::uintptr_t shifted =", promoted)


if __name__ == "__main__":
    unittest.main()
