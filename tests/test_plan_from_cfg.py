"""Unit tests for Stage S3 bulk CFG+RTTI module-plan generator (`plan_from_cfg.py`)."""

from __future__ import annotations

from hashlib import sha256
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

import plan_from_cfg  # noqa: E402
import recover_module  # noqa: E402

SYNTHETIC_SHA = "a" * 64
IMAGE_BASE = 0x00400000


def build_synthetic_dataset(
    *,
    extra_non_admitted: int = 0,
) -> tuple[dict, dict]:
    """Build a 150-function synthetic function index (3 RTTI classes x 20 + 90 free) + RTTI JSON."""
    classes = [
        ("fb::ClientSoldier", "Frostbite::Gameplay", 0x00501000, 20),
        ("fb::WeaponComponent", "Frostbite::Gameplay", 0x00502000, 20),
        ("Scaleform::GFxMovie", "Scaleform", 0x00503000, 20),
    ]

    functions: list[dict] = []
    vtables: list[dict] = []
    cur_va = IMAGE_BASE + 0x1000

    for cls_name, ns, vt_va, count in classes:
        methods = []
        for slot in range(count):
            va = cur_va
            cur_va += 0x40
            methods.append({"slot": slot, "preferred_va": va, "rva": va - IMAGE_BASE})
            functions.append(
                {
                    "rva": va - IMAGE_BASE,
                    "preferred_va": va,
                    "sources": ["cfg", "rtti"],
                    "trace_hits": 1,
                    "callers": [],
                    "range_end": va + 0x38,
                    "admitted_instructions": 12,
                    "translation_status": "admitted",
                    "blocking_forms": [],
                }
            )
        vtables.append(
            {
                "class_name": cls_name,
                "mangled_name": f".?AV{cls_name.replace('::', '@')}@@",
                "namespace": ns,
                "vtable_va": vt_va,
                "vtable_rva": vt_va - IMAGE_BASE,
                "locator_va": vt_va - 0x20,
                "offset": 0,
                "base_classes": [],
                "method_count": len(methods),
                "methods": methods,
            }
        )

    # 90 free / ungrouped functions
    for _ in range(90):
        va = cur_va
        cur_va += 0x30
        functions.append(
            {
                "rva": va - IMAGE_BASE,
                "preferred_va": va,
                "sources": ["cfg"],
                "trace_hits": 0,
                "callers": [],
                "range_end": va + 0x28,
                "admitted_instructions": 8,
                "translation_status": "admitted",
                "blocking_forms": [],
            }
        )

    # Optional non-admitted functions for status-filter verification
    for idx in range(extra_non_admitted):
        va = cur_va
        cur_va += 0x30
        functions.append(
            {
                "rva": va - IMAGE_BASE,
                "preferred_va": va,
                "sources": ["cfg"],
                "trace_hits": 0,
                "callers": [],
                "range_end": va + 0x20,
                "admitted_instructions": 0,
                "translation_status": "candidate-only" if idx % 2 == 0 else "unsupported-instruction",
                "blocking_forms": [],
            }
        )

    struct_layouts = [
        {
            "class_name": "fb::ClientSoldier",
            "namespace": "Frostbite::Gameplay",
            "size": 0x20,
            "alignment": 4,
            "super_class": "",
            "factory_va": 0,
            "field_count": 3,
            "fields": [
                {"name": "health", "type": "float", "offset": 0x04, "flags": 0},
                {"name": "teamId", "type": "uint32_t", "offset": 0x08, "flags": 0},
                {"name": "isAlive", "type": "bool", "offset": 0x0C, "flags": 0},
            ],
        }
    ]

    function_index = {
        "schema": "win2win.function-index.v1",
        "image_sha256": SYNTHETIC_SHA,
        "preferred_image_base": IMAGE_BASE,
        "image_size": 0x00200000,
        "function_count": len(functions),
        "functions": functions,
        "trace_entry_count": 0,
        "trace_entries": [],
        "range_note": "Synthetic test index.",
    }
    rtti_data = {
        "schema": "win2win.semantic-rtti.v1",
        "image_sha256": SYNTHETIC_SHA,
        "preferred_image_base": IMAGE_BASE,
        "image_size": 0x00200000,
        "type_descriptor_count": len(classes),
        "locator_count": len(classes),
        "frostbite_vtable_count": 0,
        "vtable_count": len(vtables),
        "unique_method_count": 60,
        "struct_layout_count": len(struct_layouts),
        "namespaces": {"Frostbite::Gameplay": 2, "Scaleform": 1},
        "vtables": vtables,
        "struct_layouts": struct_layouts,
    }
    return function_index, rtti_data


class TestPlanFromCfg(unittest.TestCase):
    def test_150_functions_grouping_chunking_and_validation(self) -> None:
        index_data, rtti_data = build_synthetic_dataset(extra_non_admitted=4)
        plans, plan_index = plan_from_cfg.generate_plans(
            index_data,
            rtti_data=rtti_data,
            batch_size=64,
            status_filter="admitted",
            source_index_label="synthetic-index.json",
        )

        self.assertEqual(plan_index["schema"], "win2win.module-plan-index.v1")
        self.assertEqual(plan_index["image_sha256"], SYNTHETIC_SHA)
        self.assertEqual(plan_index["module_count"], 5)
        self.assertEqual(plan_index["total_functions"], 150)
        self.assertEqual(len(plans), 5)

        class_plans = [p for p, m in zip(plans, plan_index["modules"]) if m["kind"] == "class"]
        free_plans = [p for p, m in zip(plans, plan_index["modules"]) if m["kind"] == "address_window"]
        self.assertEqual(len(class_plans), 3)
        self.assertEqual(len(free_plans), 2)
        self.assertEqual([len(p["functions"]) for p in class_plans], [20, 20, 20])
        self.assertEqual([len(p["functions"]) for p in free_plans], [64, 26])

        # Verify calling conventions, structs, and validate_plan + generate_header on every plan
        by_module = {p["module"]: p for p in plans}
        self.assertIn("fb_ClientSoldier", by_module)
        self.assertIn("fb_WeaponComponent", by_module)
        self.assertIn("Scaleform_GFxMovie", by_module)

        soldier_plan = by_module["fb_ClientSoldier"]
        self.assertEqual(len(soldier_plan["structs"]), 1)
        self.assertEqual(soldier_plan["structs"][0]["size"], 0x20)
        field_names = [f["name"] for f in soldier_plan["structs"][0]["fields"]]
        self.assertEqual(field_names, ["vftable", "health", "teamId", "isAlive"])
        self.assertEqual(len(soldier_plan["vtable_symbols"]), 1)
        self.assertEqual(soldier_plan["vtable_symbols"][0]["address"], 0x00501000)

        # Placeholder struct for class without known layout
        weapon_plan = by_module["fb_WeaponComponent"]
        self.assertEqual(weapon_plan["structs"][0]["size"], 4)
        self.assertEqual(weapon_plan["structs"][0]["fields"][0]["kind"], "vtable")

        for plan in class_plans:
            recover_module.validate_plan(plan)
            header = recover_module.generate_header(plan)
            self.assertIn("WIN2WIN_CC_THISCALL", header)
            self.assertIn("static_assert(sizeof(", header)
            self.assertIn("guest_vtable", header)
            sname = plan["structs"][0]["name"]
            for fn in plan["functions"]:
                self.assertEqual(fn["calling_convention"], "__thiscall")
                self.assertEqual(fn["params"], [{"name": "self", "type": f"{sname}*"}])

        for plan in free_plans:
            recover_module.validate_plan(plan)
            header = recover_module.generate_header(plan)
            self.assertIn("WIN2WIN_CC_CDECL", header)
            self.assertEqual(plan["structs"], [])
            for fn in plan["functions"]:
                self.assertEqual(fn["calling_convention"], "__cdecl")
                self.assertEqual(fn["params"], [])

    def test_class_filter_selection(self) -> None:
        index_data, rtti_data = build_synthetic_dataset()
        plans, plan_index = plan_from_cfg.generate_plans(
            index_data,
            rtti_data=rtti_data,
            class_filter=r"Weapon|GFx",
            module_prefix="bfbc2",
            batch_size=64,
        )

        self.assertEqual(plan_index["module_count"], 2)
        self.assertEqual(plan_index["total_functions"], 40)
        self.assertEqual(
            [p["module"] for p in plans],
            ["bfbc2_Scaleform_GFxMovie", "bfbc2_fb_WeaponComponent"],
        )
        for plan in plans:
            recover_module.validate_plan(plan)
            header = recover_module.generate_header(plan)
            self.assertIn("WIN2WIN_CC_THISCALL", header)

    def test_status_filter_all_includes_non_admitted(self) -> None:
        index_data, rtti_data = build_synthetic_dataset(extra_non_admitted=4)
        plans, plan_index = plan_from_cfg.generate_plans(
            index_data,
            rtti_data=rtti_data,
            batch_size=64,
            status_filter="all",
        )
        self.assertEqual(plan_index["total_functions"], 154)
        for plan in plans:
            recover_module.validate_plan(plan)

    def test_cli_determinism_headers_and_plan_index_accounting(self) -> None:
        index_data, rtti_data = build_synthetic_dataset()
        script_path = SRC_RECON_DIR / "plan_from_cfg.py"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            index_file = tmp_path / "function-index.json"
            rtti_file = tmp_path / "semantic-rtti.json"
            index_file.write_text(json.dumps(index_data, indent=2), encoding="utf-8")
            rtti_file.write_text(json.dumps(rtti_data, indent=2), encoding="utf-8")

            out_a = tmp_path / "run_a"
            out_b = tmp_path / "run_b"

            for out_dir in (out_a, out_b):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(script_path),
                        "--index",
                        str(index_file),
                        "--rtti",
                        str(rtti_file),
                        "--out-dir",
                        str(out_dir),
                        "--module-prefix",
                        "game",
                        "--batch-size",
                        "64",
                        "--status-filter",
                        "admitted",
                        "--emit-headers",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")

            files_a = sorted(p.name for p in out_a.iterdir())
            files_b = sorted(p.name for p in out_b.iterdir())
            self.assertEqual(files_a, files_b)

            # Byte-for-byte deterministic output across runs
            for name in files_a:
                self.assertEqual((out_a / name).read_bytes(), (out_b / name).read_bytes(), msg=f"mismatch in {name}")

            # Verify plan-index.json accounting & SHA-256 checksums
            summary = json.loads((out_a / "plan-index.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["schema"], "win2win.module-plan-index.v1")
            self.assertEqual(summary["module_count"], 5)
            self.assertEqual(summary["total_functions"], 150)
            self.assertEqual(len(summary["modules"]), 5)

            counted_functions = 0
            for mod in summary["modules"]:
                plan_path = out_a / mod["plan_file"]
                header_path = out_a / mod["header_file"]
                self.assertTrue(plan_path.is_file())
                self.assertTrue(header_path.is_file())

                raw_bytes = plan_path.read_bytes()
                self.assertEqual(mod["plan_sha256"], sha256(raw_bytes).hexdigest())

                loaded_plan = json.loads(raw_bytes.decode("utf-8"))
                recover_module.validate_plan(loaded_plan)
                self.assertEqual(len(loaded_plan["functions"]), mod["function_count"])
                self.assertEqual(header_path.read_text(encoding="utf-8"), recover_module.generate_header(loaded_plan))
                counted_functions += mod["function_count"]

            self.assertEqual(counted_functions, 150)


if __name__ == "__main__":
    unittest.main()
