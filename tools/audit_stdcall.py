"""Compare guest import bridge stack signatures with x86 Windows SDK symbols."""

import argparse
import json
from pathlib import Path
import re
import subprocess


DECORATED = re.compile(r"^\s*[0-9a-f]+\s+(?:__imp_)?_([A-Za-z_][A-Za-z0-9_]*)@(\d+)\s*$",
                       re.IGNORECASE | re.MULTILINE)
DLL = re.compile(r"[a-z0-9_.-]+\.dll")


def sdk_slots(symbols):
    result = {}
    for name, raw_bytes in DECORATED.findall(symbols):
        argument_bytes = int(raw_bytes)
        if argument_bytes % 4 == 0:
            result.setdefault(name, set()).add(argument_bytes // 4)
    return result


def audit(document, sdk_dir, dumpbin):
    if document.get("schema") != "win2win.imports.v1":
        raise ValueError("expected a win2win.imports.v1 report")
    cache = {}
    rows = []
    inventories = [document, *document.get("modules", [])]
    for inventory in inventories:
        for kind in ("imports", "delay_imports"):
            for item in inventory[kind]:
                dll = item["dll"].lower()
                symbol = item["symbol"]
                bridge = item.get("bridge_stack")
                row = {"image_sha256": inventory["input_sha256"], "kind": kind,
                       "dll": dll, "symbol": symbol, "iat": item["iat"]}
                if bridge is not None:
                    row["bridge_stack"] = bridge
                if item["ordinal"] is not None:
                    row.update(status="out_of_scope", reason="ordinal")
                elif bridge is None:
                    row.update(status="out_of_scope", reason="no_registered_function_bridge",
                               binding=item.get("binding"))
                elif not DLL.fullmatch(dll):
                    row["status"] = "out_of_scope"
                    row["reason"] = "nonstandard_sdk_library_name"
                else:
                    lib = sdk_dir / (dll[:-4] + ".lib")
                    if dll not in cache:
                        cache[dll] = None
                        if lib.is_file():
                            result = subprocess.run(
                                [dumpbin, "/NOLOGO", "/LINKERMEMBER:1", str(lib)],
                                capture_output=True, text=True, errors="replace", check=True,
                            )
                            cache[dll] = sdk_slots(result.stdout)
                    evidence = cache[dll]
                    sizes = sorted(evidence.get(symbol, ())) if evidence is not None else []
                    row["sdk_argument_slots"] = sizes
                    if evidence is None:
                        row["status"] = "sdk_library_missing"
                    elif not sizes:
                        row["status"] = "no_decorated_sdk_symbol"
                    elif len(sizes) != 1:
                        row["status"] = "ambiguous_sdk_signature"
                    elif bridge["caller_cleans_stack"] or bridge["argument_slots"] != sizes[0]:
                        row["status"] = "mismatch"
                    else:
                        row["status"] = "match"
                rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("imports", type=Path, help="JSON from win2win imports or preflight")
    parser.add_argument("--sdk-lib", required=True, type=Path, help="Windows SDK um/x86 directory")
    parser.add_argument("--dumpbin", default="dumpbin.exe")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    sdk_dir = args.sdk_lib.resolve()
    if not sdk_dir.is_dir() or sdk_dir.name.lower() != "x86":
        parser.error("--sdk-lib must point to an x86 import-library directory")
    with args.imports.open(encoding="utf-8-sig") as stream:
        rows = audit(json.load(stream), sdk_dir, args.dumpbin)
    counts = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    report = {"schema": "win2win.sdk-stack-audit.v1", "sdk_lib": str(sdk_dir),
              "counts": counts, "imports": rows}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(bool(counts.get("mismatch")))


if __name__ == "__main__":
    raise SystemExit(main())
