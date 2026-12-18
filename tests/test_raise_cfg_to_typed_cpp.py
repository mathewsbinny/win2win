"""CI-portable unit tests for the SSA-Raising / De-Lifting Pass (`raise_cfg_to_typed_cpp.py`).

Does NOT require BFBC2Game.exe. Covers:
  1. Dead-flag elimination (pure flag ops, dead flags in xor/and/alu_add)
  2. Complete `CfgCpuState` removal when all functions are raisable
  3. Stack-frame slot promotion (`push32`/`pop32`, `st.esp + off`, `st.ebp + off`,
     float slots, direct constant `st.frame[C]`, and `arg0..argN`)
  4. Copy propagation, `cmp`/`test` + `jcc` fusion, and `goto L_exit` collapsing
  5. Graceful hybrid fallback for escaping `&st.frame` (keeps `CfgCpuState` ONLY
     for the escaping function while still eliminating its dead flags, and raises
     sibling functions cleanly)
  6. Optional `--callee-sigs`, `--struct-hints`, `--symbol-names`, and
     non-mutating `--out-dir`
  7. End-to-end synthetic CFG profile -> `raise_cfg_to_typed_cpp.py` ->
     MSVC `/W4 /WX /O2 /EHsc /std:c++20` (0 warnings) +
     `classify_widths.py` (0 unknown) + `run_profile.py --launches 3` (100% parity)
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
TESTS_DIR = REPO_ROOT / "tests"
for p in (SRC_RECON_DIR, TESTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import bulk_cfg_recovery  # noqa: E402
import classify_widths  # noqa: E402
import raise_cfg_to_typed_cpp as raiser  # noqa: E402
import test_bulk_cfg_recovery  # noqa: E402
import verify_profiles_parallel  # noqa: E402


_MINIMAL_PREAMBLE = """#include "synth.hpp"

#include <cstdint>

namespace win2win::recovered {

namespace {

constexpr std::uint32_t kFrameBaseVa = 0x31003000u;
constexpr std::uint32_t kFrameSize = 0x1000u;
constexpr std::uint32_t kStackTopVa = 0x31003f00u;
constexpr std::uint32_t kRetSentinelVa = 0x20001000u;
constexpr std::uint32_t kStepBudgetMax = 4096u;

struct CfgCpuState {
    std::uint32_t eax, ecx, edx, ebx, esi, edi, ebp, esp;
    bool cf, zf, sf, of, pf;
    std::uint32_t step_budget;
    std::uint8_t frame[kFrameSize];
};

[[maybe_unused]] inline void init_cpu_state(CfgCpuState& st, std::uint32_t ecx_val) {
    st = {};
    st.ecx = ecx_val;
    st.esp = kStackTopVa;
}

} // namespace

extern "C" {
"""

_MINIMAL_EPILOGUE = """} // extern "C"

} // namespace win2win::recovered"""


def _wrap_funcs(*func_bodies: str) -> str:
    return _MINIMAL_PREAMBLE + "\n" + "\n\n".join(func_bodies) + "\n\n" + _MINIMAL_EPILOGUE + "\n"


class TestRaiseCfgToTypedCpp(unittest.TestCase):
    def test_dead_flag_elimination_and_cfg_state_removal(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401000(std::uint32_t this_va, std::uint32_t arg0, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    mem_w32(st, ops, kStackTopVa + 4u, arg0);
    (void)ops;
    { std::uint32_t r_ = (st.eax) ^ (st.eax); set_flags_logic(st, r_, 32u); st.eax = (r_); }
    (void)alu_sub(st, st.ecx, 0x10u, 32u, false);
    set_flags_logic(st, (st.edx) & (st.edx), 32u);
    st.eax = (mem_r32(st, ops, (st.esp + 0x4u)));
    st.eax = (alu_add(st, st.eax, 0x5u, 32u, false));
    st.esp += 8u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(fn))
        self.assertEqual(report["schema"], raiser.REPORT_SCHEMA)
        self.assertEqual(report["raised_functions"], 1)
        self.assertEqual(report["fallback_functions"], 0)
        self.assertTrue(report["cfg_cpu_state_eliminated_completely"])
        self.assertGreaterEqual(report["dead_flag_stmts_eliminated"], 4)
        self.assertGreaterEqual(report["alu_calls_lowered"], 1)
        self.assertNotIn("CfgCpuState", raised)
        self.assertNotIn("set_flags_logic", raised)
        self.assertNotIn("alu_add", raised)
        self.assertNotIn("alu_sub", raised)
        self.assertIn("return arg0 + 0x5u;", raised)

    def test_stack_slot_promotion_and_float_slot(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401100(std::uint32_t this_va, std::uint32_t arg0, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    mem_w32(st, ops, kStackTopVa + 4u, arg0);
    (void)ops;
    push32(st, ops, st.ebp);
    st.ebp = (st.esp);
    st.esp = (alu_sub(st, st.esp, 0x8u, 32u, false));
    mem_w32(st, ops, (st.ebp - 0x4u), (mem_r32(st, ops, (st.ebp + 0x8u))));
    mem_w32(st, ops, (st.ebp - 0x8u), f32_to_u32(u32_to_f32(mem_r32(st, ops, (st.ebp - 0x4u))) + 1.0f));
    (void)alu_sub(st, st.ecx, 0x0u, 32u, false);
    if (st.zf) goto L_ret_float;
    st.eax = (mem_r32(st, ops, (st.ebp - 0x4u)));
    goto L_done;
L_ret_float:
    st.eax = f32_to_u32(u32_to_f32(mem_r32(st, ops, (st.ebp - 0x8u))) + 2.0f);
L_done:
    st.esp = (st.ebp);
    st.ebp = (pop32(st, ops));
    st.esp += 4u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(fn))
        self.assertEqual(report["raised_functions"], 1)
        self.assertGreaterEqual(report["stack_slots_promoted"], 2)
        self.assertNotIn("CfgCpuState", raised)
        self.assertNotIn("push32", raised)
        self.assertNotIn("pop32", raised)
        # Float stack slot promoted to typed `float flt_0c` local
        self.assertIn("float flt_0c = 0.0f;", raised)

    def test_copy_propagation_and_cmp_jcc_fusion(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401200(std::uint32_t this_va, std::uint32_t arg0, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    mem_w32(st, ops, kStackTopVa + 4u, arg0);
    (void)ops;
    st.eax = (mem_r32(st, ops, (st.esp + 0x4u)));
    (void)alu_sub(st, st.eax, 0x8u, 32u, false);
    if ((st.cf || st.zf)) goto L_00401210;
    st.eax = (alu_add(st, st.eax, st.eax, 32u, false));
    st.esp += 8u;
    goto L_exit;
L_00401210:
    st.eax = (0x8u);
    st.esp += 8u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(fn))
        self.assertEqual(report["raised_functions"], 1)
        self.assertEqual(report["cmp_jcc_fused"], 1)
        self.assertGreaterEqual(report["copies_propagated"], 1)
        self.assertIn("if (arg0 <= 0x8u) goto L_00401210;", raised)
        self.assertIn("return arg0 + arg0;", raised)
        self.assertIn("return 0x8u;", raised)
        self.assertNotIn("L_exit:", raised)
        self.assertNotIn("CfgCpuState", raised)

    def test_graceful_fallback_escaping_frame(self) -> None:
        raisable_fn = """std::uint32_t __cdecl recovered_synth_00401300(std::uint32_t this_va, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    (void)ops;
    st.eax = (st.ecx);
    st.esp += 4u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        escaping_fn = """std::uint32_t __cdecl recovered_synth_00401340(std::uint32_t this_va, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    (void)ops;
    (void)alu_sub(st, st.ecx, 0x1u, 32u, false);
    std::uint8_t* raw_ptr = &st.frame[0x100u];
    st.eax = static_cast<std::uint32_t>(raw_ptr[0]);
    st.esp += 4u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(raisable_fn, escaping_fn))
        self.assertEqual(report["total_functions"], 2)
        self.assertEqual(report["raised_functions"], 1)
        self.assertEqual(report["fallback_functions"], 1)
        self.assertEqual(report["fallback_reasons"], {"raw_frame_escape": 1})
        self.assertFalse(report["cfg_cpu_state_eliminated_completely"])
        # Dead flag statement in the fallback function MUST still be eliminated!
        fn_by_name = {f["name"]: f for f in report["functions"]}
        self.assertTrue(fn_by_name["recovered_synth_00401300"]["raised"])
        self.assertFalse(fn_by_name["recovered_synth_00401340"]["raised"])
        self.assertEqual(fn_by_name["recovered_synth_00401340"]["fallback_reason"], "raw_frame_escape")
        self.assertGreaterEqual(fn_by_name["recovered_synth_00401340"]["dead_flag_stmts_eliminated"], 1)
        self.assertNotIn("alu_sub", raised)
        # Sibling function has NO CfgCpuState!
        f1_block = raised.split("recovered_synth_00401300")[1].split("recovered_synth_00401340")[0]
        self.assertNotIn("CfgCpuState", f1_block)
        self.assertIn("return this_va;", f1_block)

    def test_metadata_enrichment_and_non_mutating_out_dir(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401400(std::uint32_t this_va, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    (void)ops;
    st.edx = (mem_r32(st, ops, (st.ecx + 0x4u)));
    st.eax = ops->call_fn(0x0040c250u, st.ecx, st.edx, 0u, 0u, 0u);
    st.esp += 4u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        with tempfile.TemporaryDirectory(prefix="w2w_raise_meta_") as tmp:
            tmp_path = Path(tmp)
            in_dir = tmp_path / "in_prof"
            out_dir = tmp_path / "out_prof"
            in_dir.mkdir()
            orig_cpp = _wrap_funcs(fn)
            (in_dir / "synth.cpp").write_text(orig_cpp, encoding="utf-8")
            (in_dir / "synth.hpp").write_text("#pragma once\n", encoding="utf-8")
            (in_dir / "profile.json").write_text(
                json.dumps({"name": "synth", "sources": ["synth.cpp"]}), encoding="utf-8"
            )
            callee_sigs = tmp_path / "callee_sigs.json"
            callee_sigs.write_text(
                json.dumps(
                    {
                        "schema": "win2win.callee-signatures.v1",
                        "signatures": {
                            "0x0040c250": {
                                "va": "0x0040c250",
                                "name": "ResourceMgr_Load",
                                "calling_convention": "thiscall",
                                "param_count": 1,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            struct_hints = tmp_path / "struct_hints.json"
            struct_hints.write_text(
                json.dumps({"0x00401400": {"0x4": "m_resourceId"}}), encoding="utf-8"
            )
            sym_names = tmp_path / "symbols.json"
            sym_names.write_text(
                json.dumps({"0x00401400": "Entity::loadResource"}), encoding="utf-8"
            )

            report = raiser.raise_profile_dir(
                profile_dir=in_dir,
                out_dir=out_dir,
                callee_sigs_path=callee_sigs,
                struct_hints_path=struct_hints,
                symbol_names_path=sym_names,
            )
            # Input file MUST NOT be mutated!
            self.assertEqual((in_dir / "synth.cpp").read_text(encoding="utf-8"), orig_cpp)
            out_cpp = (out_dir / "synth.cpp").read_text(encoding="utf-8")
            self.assertIn("// @symbol Entity::loadResource", out_cpp)
            self.assertIn("/* callee: ResourceMgr_Load (thiscall, params=1) */", out_cpp)
            self.assertIn("/* this->m_resourceId */", out_cpp)
            self.assertTrue((out_dir / "ssa_raise_report.json").exists())
            self.assertEqual(report["raised_functions"], 1)

    def test_mixed_width_stack_slot_raising(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401500(std::uint32_t this_va, std::uint32_t arg0, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    mem_w32(st, ops, kStackTopVa + 4u, arg0);
    (void)ops;
    st.esp = (alu_sub(st, st.esp, 0x4u, 32u, false));
    mem_w32(st, ops, st.esp, 0x12345678u);
    mem_w8(st, ops, st.esp, static_cast<std::uint8_t>(mem_r8(st, ops, (st.esp + 0x8u))));
    (void)alu_sub(st, static_cast<std::uint32_t>(mem_r16(st, ops, st.esp)), 0x5600u, 16u, false);
    if (st.zf) goto L_match;
    st.eax = (mem_r32(st, ops, st.esp));
    st.esp += 8u;
    goto L_exit;
L_match:
    st.eax = 0x1u;
    st.esp += 8u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(fn))
        self.assertEqual(report["raised_functions"], 1)
        self.assertEqual(report["fallback_functions"], 0)
        self.assertTrue(report["cfg_cpu_state_eliminated_completely"])
        self.assertNotIn("CfgCpuState", raised)
        self.assertIn("std::uint32_t local_04 = 0u;", raised)
        self.assertIn("static_cast<std::uint8_t>(arg0 & 0xFFu)", raised)
        self.assertIn("static_cast<std::uint16_t>(local_04 & 0xFFFFu)", raised)
        self.assertIn("& 0xFFFFFF00u)", raised)

    def test_scalar_xmm_float_local_raising(self) -> None:
        scalar_fn = """std::uint32_t __cdecl recovered_synth_00401600(std::uint32_t this_va, std::uint32_t arg0, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    mem_w32(st, ops, kStackTopVa + 4u, arg0);
    (void)ops;
    st.xmm[0].u32[0] = mem_r32(st, ops, (st.esp + 0x4u)); st.xmm[0].u32[1] = 0u; st.xmm[0].u32[2] = 0u; st.xmm[0].u32[3] = 0u;
    for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[1].u32[i_] = st.xmm[1].u32[i_] ^ st.xmm[1].u32[i_];
    st.xmm[0].u32[0] = f32_to_u32(u32_to_f32(st.xmm[0].u32[0]) + u32_to_f32(st.xmm[1].u32[0]) + 1.5f);
    mem_w32(st, ops, st.ecx, st.xmm[0].u32[0]);
    st.eax = st.ecx;
    st.esp += 8u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(scalar_fn))
        self.assertEqual(report["raised_functions"], 1)
        self.assertEqual(report["fallback_functions"], 0)
        self.assertTrue(report["cfg_cpu_state_eliminated_completely"])
        self.assertNotIn("CfgCpuState", raised)
        self.assertIn("float xmm0 = 0.0f;", raised)
        self.assertIn("float xmm1 = 0.0f;", raised)
        self.assertIn("xmm0 = u32_to_f32(arg0);", raised)
        self.assertIn("xmm1 = 0.0f;", raised)
        self.assertIn("xmm0 = xmm0 + xmm1 + 1.5f;", raised)
        self.assertIn("ops->write_u32(this_va, f32_to_u32(xmm0));", raised)

        # Packed 128-bit XmmVal ops must still gracefully fall back to vector_xmm_state
        packed_fn = """std::uint32_t __cdecl recovered_synth_00401640(std::uint32_t this_va, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    (void)ops;
    { XmmVal a_ = st.xmm[0]; st.xmm[0].u32[0] = a_.u32[0u]; st.xmm[0].u32[1] = a_.u32[0u]; }
    st.esp += 4u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        _, packed_report = raiser.raise_cpp_source(_wrap_funcs(packed_fn))
        self.assertEqual(packed_report["raised_functions"], 0)
        self.assertEqual(packed_report["fallback_reasons"], {"vector_xmm_state": 1})

    def test_x87_stack_raising(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401700(std::uint32_t this_va, std::uint32_t arg0, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    mem_w32(st, ops, kStackTopVa + 4u, arg0);
    (void)ops;
    fpu_push(st, static_cast<double>(u32_to_f32(mem_r32(st, ops, (st.esp + 0x4u)))));
    { double v_ = fpu_reg(st, 0); fpu_reg(st, 0) = (v_ < 0.0) ? -v_ : v_; }
    { mem_w32(st, ops, st.ecx, f32_to_u32(static_cast<float>(fpu_reg(st, 0)))); (void)fpu_pop(st); }
    st.eax = st.ecx;
    st.esp += 8u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        raised, report = raiser.raise_cpp_source(_wrap_funcs(fn))
        self.assertEqual(report["raised_functions"], 1)
        self.assertTrue(report["cfg_cpu_state_eliminated_completely"])
        self.assertNotIn("CfgCpuState", raised)
        self.assertIn("struct X87Stack", raised)
        self.assertIn("X87Stack fpu; init_x87_stack(fpu);", raised)
        self.assertIn("x87_push(fpu,", raised)
        self.assertIn("x87_pop(fpu)", raised)

    def test_batch_glob_mode(self) -> None:
        fn = """std::uint32_t __cdecl recovered_synth_00401800(std::uint32_t this_va, const SynthOps* ops) {
    CfgCpuState st;
    init_cpu_state(st, this_va);
    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);
    (void)ops;
    st.eax = (st.ecx);
    st.esp += 4u;
    goto L_exit;
L_exit:
    return st.eax;
}"""
        with tempfile.TemporaryDirectory(prefix="w2w_raise_batch_") as tmp:
            tmp_path = Path(tmp)
            in_root = tmp_path / "in"
            out_root = tmp_path / "out"
            for idx in (0, 1):
                pdir = in_root / f"shard_{idx}"
                pdir.mkdir(parents=True)
                (pdir / f"shard_{idx}.cpp").write_text(_wrap_funcs(fn), encoding="utf-8")
                (pdir / f"shard_{idx}.hpp").write_text("#pragma once\n", encoding="utf-8")
                (pdir / "profile.json").write_text(
                    json.dumps({"name": f"shard_{idx}", "sources": [f"shard_{idx}.cpp"]}),
                    encoding="utf-8",
                )
            rc = raiser.main(
                [
                    "--profiles-glob",
                    str(in_root / "shard_*"),
                    "--out-dir",
                    str(out_root),
                    "--workers",
                    "1",
                ]
            )
            self.assertEqual(rc, 0)
            rep_path = out_root / "ssa_raise_batch_report.json"
            self.assertTrue(rep_path.exists())
            rep = json.loads(rep_path.read_text(encoding="utf-8"))
            self.assertEqual(rep["schema"], raiser.BATCH_REPORT_SCHEMA)
            self.assertEqual(rep["shards_total"], 2)
            self.assertEqual(rep["raised_functions"], 2)
            self.assertEqual(rep["raised_pct"], 100.0)
            self.assertEqual(rep["shards_100pct_raised"], 2)

    def test_end_to_end_synthetic_cfg_raise_parity_and_w4_wx(self) -> None:
        pe_bytes, funcs = test_bulk_cfg_recovery.build_synthetic_cfg_pe32()
        with tempfile.TemporaryDirectory(prefix="w2w_raise_e2e_") as tmp:
            tmp_path = Path(tmp)
            pe_path = tmp_path / "synthetic_cfg.exe"
            pe_path.write_bytes(pe_bytes)

            # 1. Recover synthetic CFG profile via bulk_cfg_recovery
            census = bulk_cfg_recovery.scan_cfg_functions(pe_path, scan_mode="calls", workers=1)
            raw_prof_dir = tmp_path / "raw_cfg_profile"
            bulk_cfg_recovery.emit_cfg_profile(
                pe_path,
                "synth_raise_profile",
                raw_prof_dir,
                census_data=census,
                offset=0,
                limit=20,
            )

            # 2. Run SSA-Raising pass into a separate output directory
            raised_prof_dir = tmp_path / "raised_cfg_profile"
            report = raiser.raise_profile_dir(raw_prof_dir, raised_prof_dir)
            self.assertEqual(report["schema"], raiser.REPORT_SCHEMA)
            # Exclude private helper callees (_*) and callee-sig-gated test fixtures
            expected_funcs = [
                name for name in funcs
                if not name.startswith("_") and name != "callee_sigs_stdcall8"
            ]
            self.assertGreaterEqual(report["total_functions"], len(expected_funcs))
            # Most synthetic functions (loops, 10-diamond, switch, direct calls) raise cleanly out of CfgCpuState!
            self.assertGreaterEqual(report["raised_functions"], 4)
            self.assertGreater(report["dead_flag_stmts_eliminated"], 0)
            self.assertLess(report["func_lines_after"], report["func_lines_before"])

            # 3. classify_widths.py -> 0 unknown fields & 0 unknown params/returns
            width_report = classify_widths.classify_files(
                [raised_prof_dir / "synth_raise_profile.hpp"]
            )
            self.assertEqual(width_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(width_report["summary"]["param_and_return_counts"]["unknown"], 0)

            # 4. Strict MSVC /W4 /WX compile on raised C++ source
            env = verify_profiles_parallel.capture_vcvars32_env()
            cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path"))
            self.assertIsNotNone(cl_exe, "cl.exe not found in vcvars32 PATH")
            w4_proc = subprocess.run(
                [
                    cl_exe,
                    "/nologo",
                    "/c",
                    "/W4",
                    "/WX",
                    "/O2",
                    "/EHsc",
                    "/std:c++20",
                    str(raised_prof_dir / "synth_raise_profile.cpp"),
                    f"/Fo:{tmp_path / 'raised.obj'}",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                w4_proc.returncode,
                0,
                f"MSVC /W4 /WX failed:\nSTDOUT:\n{w4_proc.stdout}\nSTDERR:\n{w4_proc.stderr}",
            )

            # 5. End-to-end Unicorn vs native Win32 3-launch behavioral parity!
            run_out = tmp_path / "run_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SRC_RECON_DIR / "run_profile.py"),
                    "--profile",
                    str(raised_prof_dir / "profile.json"),
                    "--image",
                    str(pe_path),
                    "--out",
                    str(run_out),
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"run_profile --launches 3 failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
