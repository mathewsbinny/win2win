"""CI-portable unit tests for symbol_enrichment.py, overlay_hints.py, and BFBC2 hints.

Does NOT require BFBC2Game.exe or clang-format; safe for CI environments.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools" / "source-reconstruction"))

import overlay_hints  # noqa: E402
import symbol_enrichment  # noqa: E402


class TestSymbolEnrichmentMining(unittest.TestCase):
    def test_string_log_and_assertion_mining(self) -> None:
        evidence = symbol_enrichment.mine_string_evidence(
            {
                0x00410000: ["ResourceManager::load failed: file missing"],
                0x00410100: ["Assertion failed: Frostbite::AudioMixer::update"],
                0x00410200: ["[RenderQueue] flush batches"],
            }
        )
        by_va = {e.va: e for e in evidence}
        self.assertEqual(by_va[0x00410000].proposed_name, "ResourceManager_load")
        self.assertEqual(by_va[0x00410000].source, "string_log")
        self.assertEqual(by_va[0x00410100].proposed_name, "Frostbite_AudioMixer_update")
        self.assertEqual(by_va[0x00410200].proposed_name, "RenderQueue_flush")

    def test_msvc_rtti_demangling_and_mining(self) -> None:
        self.assertEqual(
            symbol_enrichment.demangle_msvc_rtti_name(".?AVCHeuristicEuclidianDistance@Kaim@@"),
            "Kaim::CHeuristicEuclidianDistance",
        )
        self.assertEqual(
            symbol_enrichment.demangle_msvc_rtti_name(".?AUhkpMoppCode@@"),
            "hkpMoppCode",
        )
        self.assertEqual(
            symbol_enrichment.demangle_msvc_rtti_name(".?AV?$CVarRestorer@E@Kaim@@"),
            "Kaim::CVarRestorer_E",
        )

        rtti_ev = symbol_enrichment.mine_rtti_evidence(
            [
                {
                    "va": "0x010590b0",
                    "mangled_type": ".?AVIHeuristic@Kaim@@",
                    "vslot": 0,
                },
                {
                    "va": "0x00d33960",
                    "mangled_type": ".?AUhkpMoppCode@@",
                    "vslot": 1,
                    "method_hint": "calcContentStatistics",
                },
            ]
        )
        by_va = {e.va: e for e in rtti_ev}
        self.assertEqual(by_va[0x010590B0].proposed_name, "Kaim_IHeuristic_scalar_dtor")
        self.assertEqual(by_va[0x00D33960].proposed_name, "hkpMoppCode_calcContentStatistics")

    def test_iat_api_mining(self) -> None:
        iat_ev = symbol_enrichment.mine_iat_evidence(
            {
                0x004BE580: ["kernel32.dll!CreateFileA"],
                0x004BE600: ["kernel32.dll!QueryPerformanceCounter"],
                0x004BE640: ["kernel32.dll!EnterCriticalSection"],
            }
        )
        by_va = {e.va: e for e in iat_ev}
        self.assertEqual(by_va[0x004BE580].proposed_name, "win32_open_file_004be580")
        self.assertEqual(by_va[0x004BE600].proposed_name, "win32_query_perf_counter_004be600")
        self.assertEqual(by_va[0x004BE640].proposed_name, "win32_lock_critical_section_004be640")

    def test_synthetic_pe_buffer_mining_strings_rtti_and_iat(self) -> None:
        image_base = 0x00400000
        code_va = 0x00401000
        rdata_va = 0x00410000
        iat_create_file_va = 0x00420004

        # Build synthetic .rdata with:
        # 0x0000: "ResourceManager::load failed\0"
        # 0x0040: TypeDescriptor { pVFTable=0, spare=0, name=".?AVShaderCache@fb@@\0" }
        # 0x0080: CompleteObjectLocator { sig=0, off=0, cd=0, pTD=rdata_va+0x40, pCD=0 }
        # 0x00A0: vtable[-1] = COL VA, vtable[0] = 0x00401020, vtable[1] = 0x00401040
        rdata = bytearray(0x100)
        log_str = b"ResourceManager::load failed\x00"
        rdata[0x00 : len(log_str)] = log_str

        td_off = 0x40
        mangled = b".?AVShaderCache@fb@@\x00"
        rdata[td_off + 8 : td_off + 8 + len(mangled)] = mangled

        col_off = 0x80
        struct.pack_into("<5I", rdata, col_off, 0, 0, 0, rdata_va + td_off, 0)

        vt_meta_off = 0xA0
        struct.pack_into("<3I", rdata, vt_meta_off, rdata_va + col_off, 0x00401020, 0x00401040)

        # Build synthetic .text:
        # func 0x00401000..0x00401020 pushes rdata_va+0x00 (log string) and calls [iat_create_file_va]
        code = bytearray(0x60)
        code[0] = 0x68  # push imm32
        struct.pack_into("<I", code, 1, rdata_va + 0x00)
        code[5:7] = b"\xff\x15"  # call dword ptr [imm32]
        struct.pack_into("<I", code, 7, iat_create_file_va)

        mined = symbol_enrichment.mine_from_pe_bytes(
            image_base=image_base,
            code_va=code_va,
            code_bytes=bytes(code),
            rdata_va=rdata_va,
            rdata_bytes=bytes(rdata),
            func_ranges=[(0x00401000, 0x00401020), (0x00401020, 0x00401040), (0x00401040, 0x00401060)],
            iat_map={iat_create_file_va: "kernel32.dll!CreateFileA"},
        )

        self.assertEqual(len(mined["string_evidence"]), 1)
        self.assertEqual(mined["string_evidence"][0].proposed_name, "ResourceManager_load")
        self.assertEqual(len(mined["iat_evidence"]), 1)
        self.assertEqual(mined["iat_evidence"][0].proposed_name, "win32_open_file_00401000")

        rtti_by_va = {e.va: e.proposed_name for e in mined["rtti_evidence"]}
        self.assertEqual(rtti_by_va[0x00401020], "fb_ShaderCache_scalar_dtor")
        self.assertEqual(rtti_by_va[0x00401040], "fb_ShaderCache_vslot_1")

        # Priority check: overlay_hint > rtti > string_log > iat_api
        hint_ev = symbol_enrichment.mine_overlay_hint_evidence(
            {
                "schema": overlay_hints.SCHEMA,
                "functions": {
                    "0x00401020": {"name": "fb_shader_cache_dtor_override"},
                },
            }
        )
        report = symbol_enrichment.resolve_symbol_evidence(
            mined["string_evidence"] + mined["rtti_evidence"] + mined["iat_evidence"] + hint_ev
        )
        self.assertEqual(report["schema"], symbol_enrichment.SCHEMA)
        sym_by_va = {s["va"]: s for s in report["symbols"]}
        # At 0x00401000, string_log beats iat_api
        self.assertEqual(sym_by_va["0x00401000"]["name"], "ResourceManager_load")
        self.assertEqual(sym_by_va["0x00401000"]["source"], "string_log")
        # At 0x00401020, overlay_hint beats rtti
        self.assertEqual(sym_by_va["0x00401020"]["name"], "fb_shader_cache_dtor_override")
        self.assertEqual(sym_by_va["0x00401020"]["source"], "overlay_hint")


class TestCppReadabilityCleanups(unittest.TestCase):
    def test_safe_identifier_renaming_preserves_strings_comments_and_partial_words(self) -> None:
        src = (
            '// Keep comment sub_00401000 untouched\n'
            'const char* kTag = "sub_00401000";\n'
            'int sub_00401000_helper(int x) { return x; }\n'
            'int sub_00401000(int x) { return sub_00401000_helper(x); }\n'
        )
        out, count = overlay_hints.replace_cpp_identifiers(
            src, {"sub_00401000": "ResourceManager_load"}
        )
        self.assertEqual(count, 1)
        self.assertIn('// Keep comment sub_00401000 untouched', out)
        self.assertIn('const char* kTag = "sub_00401000";', out)
        self.assertIn('int sub_00401000_helper(int x)', out)
        self.assertIn('int ResourceManager_load(int x) { return sub_00401000_helper(x); }', out)

    def test_collapse_trivial_temporaries_is_semantics_preserving(self) -> None:
        cpp = """\
std::uint32_t __cdecl fn_forward(void* self, const Ops* ops) {
    (void)self;
    const std::uint32_t call_ret_0 = ops->invoke_callee(0x0040A6D0u, 0u);
    (void)call_ret_0;
    return call_ret_0;
}

std::uint32_t __cdecl fn_side_effect(void* self, const Ops* ops) {
    const std::uint32_t call_ret_0 = ops->invoke_callee(0x004014C0u, 1u);
    (void)call_ret_0;
    return 0u;
}

std::uint32_t __cdecl fn_multi_use(void* self, const Ops* ops) {
    const std::uint32_t call_ret_0 = ops->invoke_callee(0x00420B90u, 3u);
    (void)call_ret_0;
    if (call_ret_0 == 0u) {
        return 0u;
    }
    return call_ret_0;
}
"""
        cleaned, count = symbol_enrichment.collapse_trivial_temporaries(cpp)
        self.assertGreaterEqual(count, 3)
        # fn_forward collapsed to direct return
        self.assertIn("    return ops->invoke_callee(0x0040A6D0u, 0u);\n", cleaned)
        # fn_side_effect preserved the call side effect while removing dead temp + (void)
        self.assertIn("    ops->invoke_callee(0x004014C0u, 1u);\n", cleaned)
        # fn_multi_use removed redundant (void)call_ret_0; but preserved the variable!
        self.assertIn("const std::uint32_t call_ret_0 = ops->invoke_callee(0x00420B90u, 3u);", cleaned)
        self.assertNotIn("(void)call_ret_0;", cleaned)
        # Unused parameter cast (void)self; is still preserved
        self.assertIn("(void)self;", cleaned)

    def test_enrich_profile_with_verify_profile_hook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "gen_profile"
            out_dir = root / "enriched_profile"
            src_dir.mkdir()

            (src_dir / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "demo",
                        "regions": {
                            "cg_forward_00412360": {
                                "start": "0x00412360",
                                "end": "0x00412378",
                            }
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (src_dir / "demo.hpp").write_text(
                "std::uint32_t __cdecl recovered_demo_00412360(const Ops* ops);\n",
                encoding="utf-8",
            )
            (src_dir / "demo.cpp").write_text(
                "std::uint32_t __cdecl recovered_demo_00412360(const Ops* ops) {\n"
                "    const std::uint32_t call_ret_0 = ops->invoke_callee(0x0040A6D0u, 0u);\n"
                "    (void)call_ret_0;\n"
                "    return call_ret_0;\n"
                "}\n",
                encoding="utf-8",
            )
            (src_dir / "fixture_entry.cpp").write_text(
                "int main() { return (int)recovered_demo_00412360(nullptr); }\n",
                encoding="utf-8",
            )

            # Stub runner simulating run_profile.py success
            ok_runner = root / "fake_run_profile_ok.py"
            ok_runner.write_text("import sys; print('VERIFIED OK'); sys.exit(0)\n", encoding="utf-8")

            report = symbol_enrichment.enrich_profile_directory(
                src_dir,
                out_dir,
                extra_evidence=[
                    symbol_enrichment.SymbolEvidence(
                        va=0x00412360,
                        proposed_name="ResourceManager_load",
                        source="string_log",
                        confidence=0.85,
                        evidence="ResourceManager::load failed",
                    )
                ],
                collapse_temps=True,
                verify_profile=True,
                verify_runner_script=ok_runner,
            )

            self.assertEqual(report["schema"], symbol_enrichment.SCHEMA)
            self.assertTrue(report["verify_result"]["verified"])
            self.assertEqual(report["temporaries_collapsed"], 1)

            # All 4 files in out_dir updated consistently
            self.assertIn("ResourceManager_load", (out_dir / "demo.hpp").read_text(encoding="utf-8"))
            cpp_out = (out_dir / "demo.cpp").read_text(encoding="utf-8")
            self.assertIn("ResourceManager_load", cpp_out)
            self.assertIn("return ops->invoke_callee(0x0040A6D0u, 0u);", cpp_out)
            self.assertIn("ResourceManager_load", (out_dir / "fixture_entry.cpp").read_text(encoding="utf-8"))
            prof_out = json.loads((out_dir / "profile.json").read_text(encoding="utf-8"))
            self.assertIn("ResourceManager_load", prof_out["regions"])

            # Original src_dir remained completely untouched
            self.assertIn("recovered_demo_00412360", (src_dir / "demo.cpp").read_text(encoding="utf-8"))


class TestOverlayHints(unittest.TestCase):
    def test_validation_accepts_valid_and_rejects_malformed(self) -> None:
        valid = {
            "schema": overlay_hints.SCHEMA,
            "target": "sample",
            "functions": {
                "0x0044cc10": {
                    "name": "fb_resource_load",
                    "calling_convention": "__thiscall",
                    "return_type": "bool",
                    "comment": "Loads a resource bundle",
                }
            },
            "structs": {
                "SampleStruct": {
                    "fields": {
                        "0x18": {"name": "radius", "type": "float"},
                    }
                }
            },
        }
        self.assertEqual(overlay_hints.validate_hints(valid), [])

        bad = {
            "schema": "wrong.schema.v0",
            "functions": {
                "not_a_va": {"name": "ok"},
                "0x00401000": {
                    "name": "return",  # C++ keyword
                    "calling_convention": "__boguscall",
                },
            },
            "structs": {
                "123BadStruct": {"fields": {}},
                "GoodStruct": {
                    "fields": {
                        "bad_off": {"name": "a", "type": "int"},
                        "0x0": {"name": "dup", "type": "int"},
                        "0x4": {"name": "dup", "type": "float"},
                    }
                },
            },
        }
        errs = overlay_hints.validate_hints(bad)
        self.assertGreaterEqual(len(errs), 6)

    def test_non_destructive_merge_and_regeneration_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overrides_dir = root / "overrides"
            overrides_dir.mkdir()
            (overrides_dir / "custom_body.inl").write_text(
                "return self->radius * 2.0f;\n", encoding="utf-8"
            )
            hints_path = overrides_dir / "hints.json"
            hints_path.write_text(
                json.dumps(
                    {
                        "schema": overlay_hints.SCHEMA,
                        "target": "unit_test",
                        "functions": {
                            "0x0044cc10": {
                                "name": "fb_sphere_diameter",
                                "calling_convention": "__thiscall",
                                "return_type": "float",
                                "comment": "Computes sphere diameter",
                                "body_override_file": "custom_body.inl",
                            }
                        },
                        "structs": {
                            "SphereObj": {
                                "comment": "Bounding sphere",
                                "fields": {
                                    "0x18": {"name": "radius", "type": "float", "comment": "Radius in meters"},
                                },
                            }
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            hints = overlay_hints.load_hints(hints_path, check_override_files=True)

            def write_fresh_generated_profile(gen_dir: Path) -> None:
                if gen_dir.exists():
                    for p in gen_dir.iterdir():
                        p.unlink()
                else:
                    gen_dir.mkdir()
                (gen_dir / "profile.json").write_text(
                    json.dumps(
                        {
                            "schema": "win2win.reconstruction-profile.v1",
                            "name": "sphere_prof",
                            "regions": {
                                "sub_0044cc10": {"start": "0x0044cc10", "end": "0x0044cc40"}
                            },
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                (gen_dir / "sphere.hpp").write_text(
                    "struct SphereObj {\n"
                    "    std::uint32_t vtable;\n"
                    "    std::uint32_t field_18;\n"
                    "};\n"
                    "std::uint32_t __cdecl recovered_sub_0044cc10(const SphereObj* self);\n",
                    encoding="utf-8",
                )
                (gen_dir / "sphere.cpp").write_text(
                    '#include "sphere.hpp"\n'
                    "std::uint32_t __cdecl recovered_sub_0044cc10(const SphereObj* self) {\n"
                    "    return self->field_18;\n"
                    "}\n",
                    encoding="utf-8",
                )
                (gen_dir / "fixture_entry.cpp").write_text(
                    '#include "sphere.hpp"\n'
                    "int main() { SphereObj s{}; return (int)recovered_sub_0044cc10(&s); }\n",
                    encoding="utf-8",
                )

            gen_dir = root / "generated"
            out_dir = root / "merged"

            # First generation + overlay merge
            write_fresh_generated_profile(gen_dir)
            s1 = overlay_hints.merge_hints_into_profile_sources(
                gen_dir, out_dir, hints, hints_base_dir=overrides_dir
            )
            self.assertEqual(s1["functions_matched"], 1)
            self.assertEqual(s1["functions_renamed"], 1)
            self.assertEqual(s1["bodies_overridden"], 1)
            self.assertEqual(s1["structs_updated"], 1)

            # Simulate lifter completely overwriting gen_dir from scratch, then re-merging
            write_fresh_generated_profile(gen_dir)
            s2 = overlay_hints.merge_hints_into_profile_sources(
                gen_dir, out_dir, hints, hints_base_dir=overrides_dir
            )
            self.assertEqual(s2["functions_renamed"], 1)
            self.assertEqual(s2["bodies_overridden"], 1)

            # Verify merged output preserves all manual refinements
            hpp_out = (out_dir / "sphere.hpp").read_text(encoding="utf-8")
            cpp_out = (out_dir / "sphere.cpp").read_text(encoding="utf-8")
            fix_out = (out_dir / "fixture_entry.cpp").read_text(encoding="utf-8")

            self.assertIn("float radius;", hpp_out)
            self.assertIn("float __thiscall fb_sphere_diameter(const SphereObj* self);", hpp_out)
            self.assertIn("// [overlay-hint 0x0044cc10] Computes sphere diameter", cpp_out)
            self.assertIn("return self->radius * 2.0f;", cpp_out)
            self.assertIn("fb_sphere_diameter(&s)", fix_out)

            # Verify gen_dir was never mutated
            self.assertIn("recovered_sub_0044cc10", (gen_dir / "sphere.cpp").read_text(encoding="utf-8"))
            self.assertIn("field_18", (gen_dir / "sphere.hpp").read_text(encoding="utf-8"))

    def test_real_bfbc2_hints_json_is_valid_and_matches_verified_profiles(self) -> None:
        hints_path = REPO_ROOT / "targets" / "bfbc2" / "overrides" / "hints.json"
        self.assertTrue(hints_path.is_file(), f"Missing {hints_path}")

        hints = overlay_hints.load_hints(hints_path)
        self.assertEqual(hints["schema"], overlay_hints.SCHEMA)
        self.assertEqual(hints["target"], "bfbc2")
        self.assertGreaterEqual(len(hints["functions"]), 10)
        self.assertGreaterEqual(len(hints["structs"]), 3)

        # Cross-check that every VA in BFBC2 hints.json exists in verified profiles/
        # when BFBC2 profiles are materialized locally (skipped on clean-room repo).
        profiles_dir = REPO_ROOT / "tools" / "source-reconstruction" / "profiles"
        profile_jsons = list(profiles_dir.glob("*/profile.json")) if profiles_dir.is_dir() else []
        if profile_jsons:
            known_vas: set[str] = set()
            for pjson in profile_jsons:
                try:
                    data = json.loads(pjson.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                for reg in data.get("regions", {}).values():
                    if isinstance(reg, dict):
                        va = overlay_hints.parse_va(reg.get("start"))
                        if va is not None:
                            known_vas.add(overlay_hints.format_va(va))
            for va_hex in hints["functions"]:
                self.assertIn(
                    va_hex,
                    known_vas,
                    f"BFBC2 hint VA {va_hex} not found in tools/source-reconstruction/profiles/",
                )


if __name__ == "__main__":
    unittest.main()
