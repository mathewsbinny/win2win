"""Convert verified reconstruction profiles and object records into a Stage S3 module plan.

Reads one or more `win2win.reconstruction-profile.v1` profiles and/or
`win2win.source-recovery-object.v1` object records bound to the same PE image
SHA-256 and emits a validated `win2win.module-recovery-plan.v1` JSON plan ready
for `recover_module.py` / `ghidra/RecoverModule.java`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from recover_module import SCHEMA, generate_header, validate_plan


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def build_plan(
    module_name: str,
    namespace: str,
    profile_paths: list[Path],
    object_paths: list[Path],
) -> dict:
    image_sha: str | None = None
    structs: list[dict] = []
    seen_structs: set[str] = set()
    vtable_symbols: dict[str, dict] = {}
    globals_list: list[dict] = []
    seen_globals: set[str] = set()
    functions: list[dict] = []
    seen_entries: set[int] = set()
    direct_calls: list[dict] = []

    def bind_sha(sha: str, source: Path) -> None:
        nonlocal image_sha
        if image_sha is None:
            image_sha = sha
        elif image_sha != sha:
            raise ValueError(f"{source}: image_sha256 {sha} differs from {image_sha}")

    for path in object_paths:
        rec = json.loads(path.read_bytes())
        if rec.get("schema") != "win2win.source-recovery-object.v1":
            raise ValueError(f"{path}: unexpected object record schema {rec.get('schema')!r}")
        bind_sha(rec["image_sha256"], path)
        obj = rec["object"]
        obj_name = obj["name"]
        if obj_name not in seen_structs:
            seen_structs.add(obj_name)
            structs.append(
                {
                    "name": obj_name,
                    "size": int(obj["size"]),
                    "alignment": int(obj.get("alignment", 4)),
                    "fields": [
                        {
                            "name": f["name"],
                            "offset": int(f["offset"]),
                            "size": int(f["size"]),
                            "kind": f["kind"],
                        }
                        for f in obj["fields"]
                    ],
                }
            )
        for key, sym in rec.get("vtable_symbols", {}).items():
            vtable_symbols[key] = {
                "class": sym["class"],
                "address": parse_int(sym["address"]),
                "slot_targets": [parse_int(t) for t in sym.get("slot_targets", ())],
            }
        abi = rec.get("abi", {})
        cc = "__" + abi.get("calling_convention", "thiscall").lstrip("_")
        for idx, body in enumerate(rec["bodies"]):
            entry = parse_int(body["entry"])
            if entry in seen_entries:
                continue
            seen_entries.add(entry)
            fn_name = f"{obj_name}_body_{idx}"
            params = [{"name": "self", "type": f"{obj_name}*"}]
            for arg_i in range(int(abi.get("argument_words", 0))):
                params.append({"name": f"arg{arg_i}", "type": "uint32_t"})
            functions.append(
                {
                    "name": fn_name,
                    "entry": entry,
                    "bytes": int(body["bytes"]),
                    "calling_convention": cc,
                    "return_type": f"{obj_name}*" if abi.get("returns") == "this_in_eax" else "uint32_t",
                    "params": params,
                }
            )
        for call in rec.get("direct_calls", ()):
            direct_calls.append(
                {
                    "source": parse_int(call["source"]),
                    "target": parse_int(call["target"]),
                }
            )

    for path in profile_paths:
        prof = json.loads(path.read_bytes())
        if prof.get("schema") != "win2win.reconstruction-profile.v1":
            raise ValueError(f"{path}: unexpected profile schema {prof.get('schema')!r}")
        bind_sha(prof["image_sha256"], path)
        for gname, gspec in prof.get("globals", {}).items():
            if gname in seen_globals:
                continue
            seen_globals.add(gname)
            width = int(gspec.get("width", 4))
            globals_list.append(
                {
                    "name": gname,
                    "address": parse_int(gspec["va"]),
                    "type": "uint8_t" if width == 1 else "uint32_t",
                }
            )
        for rname, rspec in prof.get("regions", {}).items():
            start = parse_int(rspec["start"])
            end = parse_int(rspec["end"])
            if start in seen_entries:
                continue
            seen_entries.add(start)
            functions.append(
                {
                    "name": rname,
                    "entry": start,
                    "bytes": end - start,
                    "calling_convention": "__cdecl",
                    "return_type": "void",
                    "params": [],
                }
            )

    if image_sha is None:
        raise ValueError("at least one --profile or --object input is required")

    plan = {
        "schema": SCHEMA,
        "module": module_name,
        "namespace": namespace,
        "image_sha256": image_sha,
        "structs": structs,
        "vtable_symbols": vtable_symbols,
        "globals": globals_list,
        "functions": functions,
        "direct_calls": direct_calls,
    }
    validate_plan(plan)
    return plan


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True)
    parser.add_argument("--namespace", default="win2win::recovered")
    parser.add_argument("--profile", action="append", default=[], type=Path)
    parser.add_argument("--object", action="append", default=[], type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--emit-header", type=Path)
    args = parser.parse_args()

    plan = build_plan(args.module, args.namespace, args.profile, args.object)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    if args.emit_header:
        args.emit_header.parent.mkdir(parents=True, exist_ok=True)
        args.emit_header.write_text(generate_header(plan), encoding="utf-8")
    print(
        f"Exported validated module plan '{plan['module']}': "
        f"{len(plan['structs'])} structs, {len(plan['globals'])} globals, "
        f"{len(plan['functions'])} functions."
    )


if __name__ == "__main__":
    main()
