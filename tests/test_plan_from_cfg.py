"""Unit tests for Stage S3 bulk CFG+RTTI module-plan generator (`plan_from_cfg.py`)."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import struct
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

    @staticmethod
    def _build_synthetic_pe32() -> bytes:
        """Synthesize a minimal valid Win32 PE32/i386 executable with MSVC RTTI + call rel32."""
        image_base = 0x00400000
        file_align = 0x200
        sec_align = 0x1000

        # .text (RVA 0x1000, VA 0x00401000, size 0x200)
        text = bytearray(b"\xCC" * file_align)
        # Vtable methods for fb::SyntheticActor (0x00401000, 0x00401010)
        text[0x00:0x04] = b"\x55\x8B\xEC\xC3"
        text[0x10:0x13] = b"\x33\xC0\xC3"
        # Vtable methods for Game::SyntheticItem (0x00401020, 0x00401030)
        text[0x20:0x24] = b"\x55\x8B\xEC\xC3"
        text[0x30:0x36] = b"\xB8\x01\x00\x00\x00\xC3"
        # Caller stub at 0x00401040 invoking free functions at 0x00401080 and 0x004010A0
        rel_a = 0x00401080 - (0x00401040 + 5)
        rel_b = 0x004010A0 - (0x00401045 + 5)
        text[0x40:0x4B] = b"\xE8" + struct.pack("<i", rel_a) + b"\xE8" + struct.pack("<i", rel_b) + b"\xC3"
        # Free functions at 0x00401080 and 0x004010A0
        text[0x80:0x84] = b"\x55\x8B\xEC\xC3"
        text[0xA0:0xA4] = b"\x55\x8B\xEC\xC3"

        # .data (RVA 0x3000, VA 0x00403000, size 0x200): MSVC TypeDescriptors
        data = bytearray(file_align)
        # TypeDescriptor #1 at 0x00403000
        td1_name = b".?AVSyntheticActor@fb@@\x00"
        struct.pack_into("<II", data, 0x00, 0x00402000, 0)
        data[0x08 : 0x08 + len(td1_name)] = td1_name
        # TypeDescriptor #2 at 0x00403040
        td2_name = b".?AUSyntheticItem@Game@@\x00"
        struct.pack_into("<II", data, 0x40, 0x00402000, 0)
        data[0x48 : 0x48 + len(td2_name)] = td2_name

        # .rdata (RVA 0x2000, VA 0x00402000, size 0x200): CHD + COLs + vtables
        rdata = bytearray(file_align)
        chd_va = 0x00402000  # 16-byte dummy RTTIClassHierarchyDescriptor at offset 0x00
        # COL #1 at 0x00402020 -> TD #1 (0x00403000)
        struct.pack_into("<IIIII", rdata, 0x20, 0, 0, 0, 0x00403000, chd_va)
        # COL #2 at 0x00402040 -> TD #2 (0x00403040)
        struct.pack_into("<IIIII", rdata, 0x40, 0, 0, 0, 0x00403040, chd_va)
        # Vtable #1: meta-pointer at 0x00402100 -> COL #1, vtable starts at 0x00402104
        struct.pack_into("<IIII", rdata, 0x100, 0x00402020, 0x00401000, 0x00401010, 0)
        # Vtable #2: meta-pointer at 0x00402120 -> COL #2, vtable starts at 0x00402124
        struct.pack_into("<IIII", rdata, 0x120, 0x00402040, 0x00401020, 0x00401030, 0)

        # Build PE headers (total size = 0x200)
        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)  # e_lfanew

        pe_sig = b"PE\x00\x00"
        coff = struct.pack(
            "<HHIIIHH",
            0x014C,  # Machine: i386
            3,       # NumberOfSections
            0,       # TimeDateStamp
            0,       # PointerToSymbolTable
            0,       # NumberOfSymbols
            0xE0,    # SizeOfOptionalHeader
            0x0102,  # Characteristics: EXECUTABLE_IMAGE | 32BIT_MACHINE
        )
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B,       # Magic: PE32
            14, 0,        # Major/MinorLinkerVersion
            file_align,   # SizeOfCode
            file_align * 2,  # SizeOfInitializedData
            0,            # SizeOfUninitializedData
            0x1000,       # AddressOfEntryPoint
            0x1000,       # BaseOfCode
            0x2000,       # BaseOfData
            image_base,   # ImageBase
            sec_align,    # SectionAlignment
            file_align,   # FileAlignment
            6, 0,         # Major/MinorOSVersion
            0, 0,         # Major/MinorImageVersion
            6, 0,         # Major/MinorSubsystemVersion
            0,            # Win32VersionValue
            0x4000,       # SizeOfImage
            file_align,   # SizeOfHeaders
            0,            # CheckSum
            3,            # Subsystem: CUI
            0,            # DllCharacteristics
            0x100000, 0x1000,  # Stack reserve/commit
            0x100000, 0x1000,  # Heap reserve/commit
            0,            # LoaderFlags
            16,           # NumberOfRvaAndSizes
        ) + (b"\x00" * (16 * 8))

        def section_hdr(name: bytes, vsize: int, rva: int, raw_size: int, raw_ptr: int, chars: int) -> bytes:
            return struct.pack(
                "<8sIIIIIIHHI",
                name.ljust(8, b"\x00")[:8],
                vsize,
                rva,
                raw_size,
                raw_ptr,
                0, 0, 0, 0,
                chars,
            )

        sec_headers = (
            section_hdr(b".text", file_align, 0x1000, file_align, 0x200, 0x60000020)
            + section_hdr(b".rdata", file_align, 0x2000, file_align, 0x400, 0x40000040)
            + section_hdr(b".data", file_align, 0x3000, file_align, 0x600, 0xC0000040)
        )

        headers = bytearray(dos + pe_sig + coff + opt + sec_headers)
        assert len(headers) <= file_align
        headers.extend(b"\x00" * (file_align - len(headers)))
        return bytes(headers + text + rdata + data)

    def test_pe_mode_extracts_rtti_vtables_and_direct_calls(self) -> None:
        pe_bytes = self._build_synthetic_pe32()
        expected_sha = sha256(pe_bytes).hexdigest()
        script_path = SRC_RECON_DIR / "plan_from_cfg.py"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_file = tmp_path / "synthetic.exe"
            pe_file.write_bytes(pe_bytes)
            out_dir = tmp_path / "plans"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script_path),
                    "--pe",
                    str(pe_file),
                    "--out",
                    str(out_dir),
                    "--emit-headers",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")

            summary = json.loads((out_dir / "plan-index.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["schema"], "win2win.module-plan-index.v1")
            self.assertEqual(summary["image_sha256"], expected_sha)
            self.assertEqual(summary["module_count"], 3)
            self.assertEqual(summary["total_functions"], 6)

            by_module = {}
            for mod in summary["modules"]:
                loaded = json.loads((out_dir / mod["plan_file"]).read_text(encoding="utf-8"))
                recover_module.validate_plan(loaded)
                by_module[loaded["module"]] = loaded
                header_text = (out_dir / mod["header_file"]).read_text(encoding="utf-8")
                self.assertEqual(header_text, recover_module.generate_header(loaded))

            self.assertIn("fb_SyntheticActor", by_module)
            self.assertIn("Game_SyntheticItem", by_module)

            actor_plan = by_module["fb_SyntheticActor"]
            self.assertEqual([fn["entry"] for fn in actor_plan["functions"]], [0x00401000, 0x00401010])
            self.assertEqual(actor_plan["vtable_symbols"][0]["address"], 0x00402104)
            for fn in actor_plan["functions"]:
                self.assertEqual(fn["calling_convention"], "__thiscall")

            item_plan = by_module["Game_SyntheticItem"]
            self.assertEqual([fn["entry"] for fn in item_plan["functions"]], [0x00401020, 0x00401030])
            self.assertEqual(item_plan["vtable_symbols"][0]["address"], 0x00402124)

            free_mods = [p for name, p in by_module.items() if name.startswith("free_")]
            self.assertEqual(len(free_mods), 1)
            self.assertEqual([fn["entry"] for fn in free_mods[0]["functions"]], [0x00401080, 0x004010A0])
            for fn in free_mods[0]["functions"]:
                self.assertEqual(fn["calling_convention"], "__cdecl")

    def test_pe_mode_max_functions_address_window_and_rtti_merge(self) -> None:
        pe_bytes = self._build_synthetic_pe32()
        expected_sha = sha256(pe_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pe_file = tmp_path / "synthetic.exe"
            pe_file.write_bytes(pe_bytes)

            # 1. --max-functions caps total extracted functions
            capped_idx = plan_from_cfg.extract_pe_index(pe_file, max_functions=3)
            plans_capped, summary_capped = plan_from_cfg.generate_plans(capped_idx)
            self.assertEqual(summary_capped["total_functions"], 3)
            for plan in plans_capped:
                recover_module.validate_plan(plan)

            # 2. --address-window restricts extraction to [0x00401000, 0x00401020)
            win = plan_from_cfg.parse_address_window("0x00401000:0x00401020")
            win_idx = plan_from_cfg.extract_pe_index(pe_file, address_window=win)
            plans_win, summary_win = plan_from_cfg.generate_plans(win_idx)
            self.assertEqual(summary_win["module_count"], 1)
            self.assertEqual(summary_win["total_functions"], 2)
            self.assertEqual(plans_win[0]["module"], "fb_SyntheticActor")
            recover_module.validate_plan(plans_win[0])

            # 3. Combining --pe with external --rtti struct_layouts enriches struct declaration
            external_rtti = {
                "schema": "win2win.semantic-rtti.v1",
                "image_sha256": expected_sha,
                "vtables": [],
                "struct_layouts": [
                    {
                        "class_name": "fb::SyntheticActor",
                        "size": 0x10,
                        "alignment": 4,
                        "fields": [
                            {"name": "health", "type": "float", "offset": 0x04},
                            {"name": "flags", "type": "uint32_t", "offset": 0x08},
                        ],
                    }
                ],
            }
            plans_merged, _ = plan_from_cfg.generate_plans(win_idx, rtti_data=external_rtti)
            recover_module.validate_plan(plans_merged[0])
            self.assertEqual(plans_merged[0]["structs"][0]["size"], 0x10)
            self.assertEqual(
                [f["name"] for f in plans_merged[0]["structs"][0]["fields"]],
                ["vftable", "health", "flags"],
            )


if __name__ == "__main__":
    unittest.main()
