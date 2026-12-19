"""Clean-room unit tests for ExportGiantDecomp.java HighFunction metadata export.

Verifies the upgraded Java script structure, 8-thread ThreadLocal<DecompInterface>
pool preservation, backward-compatible `win2win.ghidra-batch-decomp.v1` JSON
contract, and rich HighFunction / Function metadata round-tripping through the
cache layer without requiring any proprietary game binary.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
JAVA_SCRIPT_PATH = SRC_RECON_DIR / "ghidra_scripts" / "ExportGiantDecomp.java"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import ghidra_batch_giant as gbg  # noqa: E402


EXPECTED_LEGACY_KEYS = {
    "va",
    "name",
    "size",
    "signature",
    "calling_convention",
    "return_type",
    "decompiled_c",
    "callees",
    "params",
    "local_vars",
    "status",
    "error",
}

EXPECTED_NEW_METADATA_KEYS = {
    "stack_purge",
    "has_valid_stack_purge",
    "return_storage",
    "switch_targets",
}

EXPECTED_PARAM_KEYS = {
    "name",
    "type",
    "data_type",
    "storage",
    "is_register",
    "register_name",
    "stack_offset",
    "size",
}

EXPECTED_RETURN_STORAGE_KEYS = {
    "data_type",
    "storage",
    "is_register",
    "register_name",
    "size",
}


def validate_exported_function_entry(entry: dict) -> None:
    """Validate a single `win2win.ghidra-batch-decomp.v1` function entry."""
    missing_legacy = EXPECTED_LEGACY_KEYS - set(entry.keys())
    if missing_legacy:
        raise AssertionError(f"Missing legacy keys: {sorted(missing_legacy)}")

    missing_new = EXPECTED_NEW_METADATA_KEYS - set(entry.keys())
    if missing_new:
        raise AssertionError(f"Missing new metadata keys: {sorted(missing_new)}")

    if not isinstance(entry["stack_purge"], int) or isinstance(entry["stack_purge"], bool):
        raise AssertionError(f"stack_purge must be int, got {type(entry['stack_purge']).__name__}")
    if not isinstance(entry["has_valid_stack_purge"], bool):
        raise AssertionError("has_valid_stack_purge must be bool")
    if not isinstance(entry["calling_convention"], str) or not entry["calling_convention"]:
        raise AssertionError("calling_convention must be non-empty str")

    ret_storage = entry["return_storage"]
    if not isinstance(ret_storage, dict):
        raise AssertionError("return_storage must be a dict")
    missing_ret = EXPECTED_RETURN_STORAGE_KEYS - set(ret_storage.keys())
    if missing_ret:
        raise AssertionError(f"Missing return_storage keys: {sorted(missing_ret)}")
    if not isinstance(ret_storage["is_register"], bool):
        raise AssertionError("return_storage.is_register must be bool")
    if not isinstance(ret_storage["size"], int):
        raise AssertionError("return_storage.size must be int")

    if not isinstance(entry["params"], list):
        raise AssertionError("params must be a list")
    for idx, param in enumerate(entry["params"]):
        missing_param = EXPECTED_PARAM_KEYS - set(param.keys())
        if missing_param:
            raise AssertionError(f"params[{idx}] missing keys: {sorted(missing_param)}")
        if param["type"] != param["data_type"]:
            raise AssertionError(
                f"params[{idx}] backward-compat type ({param['type']!r}) != data_type ({param['data_type']!r})"
            )
        if not isinstance(param["is_register"], bool):
            raise AssertionError(f"params[{idx}].is_register must be bool")
        if param["is_register"] and not param["register_name"]:
            raise AssertionError(f"params[{idx}] is_register=True requires register_name")
        if not isinstance(param["size"], int):
            raise AssertionError(f"params[{idx}].size must be int")

    if not isinstance(entry["switch_targets"], list):
        raise AssertionError("switch_targets must be a list")
    for target in entry["switch_targets"]:
        if not isinstance(target, str) or not re.fullmatch(r"0x[0-9a-f]{8,16}", target):
            raise AssertionError(f"Invalid switch target hex VA: {target!r}")


class TestExportGiantDecompScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = JAVA_SCRIPT_PATH.read_text(encoding="utf-8")

    def test_java_script_exists_and_preserves_schema(self) -> None:
        self.assertTrue(JAVA_SCRIPT_PATH.is_file())
        self.assertIn('OUTPUT_SCHEMA = "win2win.ghidra-batch-decomp.v1"', self.source)
        self.assertIn("public class ExportGiantDecomp extends GhidraScript", self.source)

    def test_multithreaded_decompiler_pool_preserved(self) -> None:
        self.assertIn("ThreadLocal<DecompInterface>", self.source)
        self.assertIn("Executors.newFixedThreadPool(workerThreads)", self.source)
        self.assertIn("Math.min(8, Math.max(2, Runtime.getRuntime().availableProcessors() / 2))", self.source)
        self.assertIn("WIN2WIN_GHIDRA_THREADS", self.source)

    def test_stack_purge_metadata_emitted(self) -> None:
        self.assertIn("fn.getStackPurgeSize()", self.source)
        self.assertIn("fn.isStackPurgeSizeValid()", self.source)
        self.assertIn('"stack_purge"', self.source)
        self.assertIn('"has_valid_stack_purge"', self.source)

    def test_param_and_return_storage_metadata_emitted(self) -> None:
        self.assertIn("private JsonObject buildParamDescriptor(", self.source)
        self.assertIn("private JsonObject buildReturnStorageDescriptor(", self.source)
        for key in (
            '"data_type"',
            '"type"',
            '"storage"',
            '"is_register"',
            '"register_name"',
            '"stack_offset"',
            '"size"',
            '"return_storage"',
        ):
            self.assertIn(key, self.source)
        self.assertIn("varStorage.isRegisterStorage()", self.source)
        self.assertIn("varStorage.isStackStorage()", self.source)
        self.assertIn("varStorage.getStackOffset()", self.source)
        self.assertIn("proto.getReturnStorage()", self.source)

    def test_switch_targets_extracted_from_jump_tables_and_branchind(self) -> None:
        self.assertIn("private JsonArray collectSwitchTargets(HighFunction highFn)", self.source)
        self.assertIn("highFn.getJumpTables()", self.source)
        self.assertIn("jt.getCases()", self.source)
        self.assertIn("highFn.getPcodeOps()", self.source)
        self.assertIn("PcodeOp.BRANCHIND", self.source)
        self.assertIn("getReferenceManager().getReferencesFrom(", self.source)
        self.assertIn('"switch_targets"', self.source)

    def test_no_function_and_exception_reports_include_new_fields(self) -> None:
        for method_name in ("buildNoFunctionReport", "buildExceptionReport"):
            match = re.search(
                rf"private JsonObject {method_name}\([^)]*\)\s*\{{(.*?)\n    \}}",
                self.source,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(match, f"Method {method_name} not found")
            body = match.group(1)
            for key in (
                '"calling_convention"',
                '"stack_purge"',
                '"has_valid_stack_purge"',
                '"return_storage"',
                '"switch_targets"',
                '"params"',
            ):
                self.assertIn(key, body, f"{method_name} missing {key}")


class TestExportGiantDecompMetadataContract(unittest.TestCase):
    def _sample_rich_report(self) -> dict:
        return {
            "schema": "win2win.ghidra-batch-decomp.v1",
            "tool_version": "12.1.4",
            "program_name": "clean_room_fixture.exe",
            "image_sha256": "0" * 64,
            "timeout_seconds": 30,
            "threads": 8,
            "elapsed_ms": 42,
            "count": 2,
            "decompiled_count": 2,
            "failed_count": 0,
            "functions": [
                {
                    "va": "0x00401000",
                    "name": "FUN_00401000",
                    "size": 36,
                    "signature": "int __thiscall FUN_00401000(void *this, int idx)",
                    "calling_convention": "__thiscall",
                    "stack_purge": 4,
                    "has_valid_stack_purge": True,
                    "return_type": "int",
                    "return_storage": {
                        "data_type": "int",
                        "storage": "EAX:4",
                        "is_register": True,
                        "register_name": "EAX",
                        "size": 4,
                    },
                    "decompiled_c": "int __thiscall FUN_00401000(void *this, int idx) { return idx + 1; }\n",
                    "callees": [],
                    "params": [
                        {
                            "name": "this",
                            "type": "void *",
                            "data_type": "void *",
                            "storage": "ECX:4",
                            "is_register": True,
                            "register_name": "ECX",
                            "stack_offset": None,
                            "size": 4,
                        },
                        {
                            "name": "idx",
                            "type": "int",
                            "data_type": "int",
                            "storage": "Stack[0x4]:4",
                            "is_register": False,
                            "register_name": None,
                            "stack_offset": 4,
                            "size": 4,
                        },
                    ],
                    "local_vars": [],
                    "switch_targets": ["0x00401010", "0x00401018", "0x00401020"],
                    "status": "ok",
                    "error": None,
                },
                {
                    "va": "0x00401100",
                    "name": "FUN_00401100",
                    "size": 16,
                    "signature": "void __cdecl FUN_00401100(void)",
                    "calling_convention": "__cdecl",
                    "stack_purge": 0,
                    "has_valid_stack_purge": True,
                    "return_type": "void",
                    "return_storage": {
                        "data_type": "void",
                        "storage": "",
                        "is_register": False,
                        "register_name": None,
                        "size": 0,
                    },
                    "decompiled_c": "void __cdecl FUN_00401100(void) { return; }\n",
                    "callees": [],
                    "params": [],
                    "local_vars": [],
                    "switch_targets": [],
                    "status": "ok",
                    "error": None,
                },
            ],
        }

    def test_rich_metadata_entries_satisfy_contract(self) -> None:
        report = self._sample_rich_report()
        for fn in report["functions"]:
            validate_exported_function_entry(fn)

        thiscall_fn = report["functions"][0]
        self.assertEqual(thiscall_fn["stack_purge"], 4)
        self.assertTrue(thiscall_fn["has_valid_stack_purge"])
        self.assertEqual(thiscall_fn["calling_convention"], "__thiscall")
        self.assertEqual(thiscall_fn["params"][0]["register_name"], "ECX")
        self.assertIsNone(thiscall_fn["params"][0]["stack_offset"])
        self.assertFalse(thiscall_fn["params"][1]["is_register"])
        self.assertEqual(thiscall_fn["params"][1]["stack_offset"], 4)
        self.assertEqual(thiscall_fn["return_storage"]["register_name"], "EAX")
        self.assertEqual(len(thiscall_fn["switch_targets"]), 3)

    def test_cache_round_trip_preserves_highfunction_metadata(self) -> None:
        report = self._sample_rich_report()
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "tiny_cache.json"
            merged = gbg.merge_decomp_cache(cache_path, report)
            self.assertEqual(merged["count"], 2)
            self.assertEqual(merged["decompiled_count"], 2)

            loaded = gbg.load_decomp_cache(cache_path)
            converted = gbg.cache_to_decomp_data(loaded)
            self.assertEqual(converted["schema"], "win2win.ghidra-batch-decomp.v1")
            self.assertEqual(converted["count"], 2)

            fn0 = converted["functions"][0]
            validate_exported_function_entry(fn0)
            self.assertEqual(fn0["stack_purge"], 4)
            self.assertTrue(fn0["has_valid_stack_purge"])
            self.assertEqual(fn0["return_storage"]["register_name"], "EAX")
            self.assertEqual(fn0["switch_targets"], ["0x00401010", "0x00401018", "0x00401020"])
            self.assertEqual(fn0["params"][0]["data_type"], "void *")
            self.assertEqual(fn0["params"][1]["stack_offset"], 4)

    def test_backward_compatibility_with_legacy_cache_entries(self) -> None:
        legacy_report = {
            "schema": "win2win.ghidra-batch-decomp.v1",
            "tool_version": "12.1.4",
            "program_name": "legacy_fixture.exe",
            "image_sha256": "1" * 64,
            "count": 1,
            "decompiled_count": 1,
            "failed_count": 0,
            "functions": [
                {
                    "va": "0x00402000",
                    "name": "FUN_00402000",
                    "size": 24,
                    "signature": "int __cdecl FUN_00402000(int a)",
                    "calling_convention": "__cdecl",
                    "return_type": "int",
                    "decompiled_c": "int __cdecl FUN_00402000(int a) { return a; }\n",
                    "callees": [],
                    "params": [{"name": "a", "type": "int", "storage": "Stack[0x4]:4"}],
                    "local_vars": [],
                    "status": "ok",
                    "error": None,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "legacy_cache.json"
            cache_path.write_text(json.dumps(legacy_report), encoding="utf-8")
            loaded = gbg.load_decomp_cache(cache_path)
            self.assertEqual(loaded["count"], 1)
            self.assertEqual(loaded["decompiled_count"], 1)
            fn = loaded["functions"]["0x00402000"]
            self.assertEqual(fn["calling_convention"], "__cdecl")
            self.assertEqual(fn["params"][0]["type"], "int")


if __name__ == "__main__":
    unittest.main()
