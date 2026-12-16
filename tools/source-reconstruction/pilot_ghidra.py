"""Pilot offline Ghidra recovery on pinned i386 constructor records."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

import pefile

from verify_source_object import ABI, inspect_source

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE / "ghidra"

# The pilot turns a deliberately narrow candidate vocabulary into real methods.
# Each mapping identifies source-owned types and storage paths for one fixture.
PROFILES = {
    "Packet32": ("packet.hpp", "", ("Packet32", "initialize"), ("Packet32", "initialize_fields"), ""),
    "ResourceObject32": ("resource_object.hpp", "win2win::recovered",
                        ("ResourceObject32", "initialize"), ("ResourceBase32", "initialize"), "base."),
}


def digest(data):
    return sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def emit_fixture(record, candidates):
    name = record["object"]["name"]
    header, namespace, outer, inner, path_to_inner = PROFILES[name]
    bodies = record["bodies"]
    require(len(bodies) == 2 and len(record["direct_calls"]) == 1, "expected one caller and one helper")
    call = record["direct_calls"][0]
    require(call["target"] == bodies[1]["entry"] and bodies[0]["entry"] <= call["source"] <
            bodies[0]["entry"] + bodies[0]["bytes"], "the declared caller does not reach the helper")

    fields = {entry["name"] for entry in record["object"]["fields"] if entry["kind"] != "opaque"}
    methods = []
    alias_by_address = {symbol["address"]: key for key, symbol in record.get("vtable_symbols", {}).items()}
    helper_name = f"recovered_{call['target']:08x}"
    for index, (function, method) in enumerate(zip(candidates, (outer, inner), strict=True)):
        owner, member = method
        declaration, code = function["candidate_c"].strip().split("{",1)
        expected = rf"{name}\s*\*\s*__thiscall\s+recovered_{function['entry']:08x}\({name}\s*\*self,\s*uint\s+argument\)"
        require(re.fullmatch(expected, declaration.strip()), "unexpected compiler signature")
        require(code.strip().endswith("}"), "expected a complete function body")
        lines = code.strip()[:-1].split(";")
        pointer, saw_call, saw_return = None, False, False
        output = []

        def field_ref(ref, field):
            require((ref == "self" or (pointer and ref == pointer and saw_call)) and field in fields,
                    "candidate uses an unsupported reference or field")
            if ref != "self":
                return f"result->{field}"
            if index == 0 and path_to_inner and field != "cleared_byte":
                return f"{path_to_inner}{field}"
            return field

        def expression(expr):
            expr = expr.strip()
            if expr == "(ushort)argument":
                return "static_cast<std::uint16_t>(argument)"
            symbol = re.fullmatch(r"\(uint\)&(?:UNK_([0-9a-f]+)|guest_vtable_(\w+))", expr)
            if symbol:
                if symbol[1]:
                    key = alias_by_address.get(int(symbol[1],16))
                else:
                    key = next((key for key, table in record.get("vtable_symbols", {}).items()
                                if table["class"] == symbol[2]), None)
                require(key and re.fullmatch(r"\w+::guest_vtable", key),
                        "candidate references an unverified guest vtable")
                return key
            parts = re.split(r"\s*(<<|>>|\||\^|&)\s*", expr)
            for pos in range(0,len(parts),2):
                atom = parts[pos]
                ref = re.fullmatch(r"(\w+)->(\w+)", atom)
                if ref:
                    parts[pos] = field_ref(*ref.groups())
                else:
                    require(re.fullmatch(r"argument|0x[0-9a-f]+|[0-9]+", atom), "unsupported candidate expression")
            return " ".join(parts)

        for statement in (row.strip() for row in lines if row.strip()):
            require(not saw_return, "candidate contains statements after its return")
            local = re.fullmatch(rf"{name}\s*\*\s*(\w+)", statement)
            nested = re.fullmatch(rf"(?:(\w+)\s*=\s*)?{helper_name}\(self,\s*argument\)", statement)
            assign = re.fullmatch(r"(\w+)->(\w+)\s*=\s*(.+)", statement)
            ret = re.fullmatch(r"return\s+(\w+)", statement)
            if local:
                require(index == 0 and pointer is None and local[1] != "self", "unexpected local pointer")
                pointer = local[1]
            elif nested:
                require(index == 0 and not saw_call and nested[1] == pointer, "unsupported candidate helper call")
                output.append(("auto* result = " if pointer else "") + f"{path_to_inner}{inner[1]}(argument);")
                saw_call = True
            elif assign:
                destination = field_ref(assign[1], assign[2])
                output.append(f"{destination} = {expression(assign[3])};")
            elif ret:
                require(ret[1] == "self" or (ret[1] == pointer and saw_call), "unsupported candidate return")
                output.append(f"return {'this' if ret[1] == 'self' else 'result'};")
                saw_return = True
            else:
                raise ValueError("candidate statement requires manual reconstruction")
        require(saw_return and saw_call == (index == 0), "candidate loses a pinned transfer")
        methods.append(f"__declspec(noinline) {owner}* {owner}::{member}(std::uint32_t argument) {{\n"
                       + "\n".join("    "+line for line in output) + "\n}\n")
    source = f'#include "{header}"\n\n'
    if namespace:
        source += f"namespace {namespace} {{\n\n"
    source += "\n".join(reversed(methods))
    if namespace:
        source += f"\n}} // namespace {namespace}\n"
    return source


def qualify_source(out, original, graph, record, name):
    if name == "Packet32":
        fixture = HERE / "fixtures/hybrid_win32"
        probe_source = fixture / "native_probe.cpp"
    else:
        fixture = HERE / "fixtures/resource_object"
        probe_source = fixture / "native_resource_probe.cpp"
    subprocess.run(["cl", "/nologo", "/std:c++17", "/O2", "/Oy-", "/EHsc", "/MT", f"/I{fixture}",
                    "candidate.cpp", str(probe_source), "/Fecandidate-probe.exe",
                    "/link", "/MAP:candidate-probe.map", "/Brepro"],
                   cwd=out, check=True, timeout=120)
    verification = subprocess.run([sys.executable, "-B", str(HERE / "verify_source_object.py"),
                                   "--record", str(record), "--original", str(original), "--graph", str(graph),
                                   "--probe", "candidate-probe.exe", "--probe-map", "candidate-probe.map",
                                   "--report", "candidate-source-report.json",
                                   "--compatibility-cases", "candidate-compatibility-cases.json"],
                                  cwd=out, timeout=120)
    verification_path = out / "candidate-source-report.json"
    if not verification_path.exists():
        return {"status":"failed", "exit_code":verification.returncode}
    result = verification_path.read_bytes()
    report = json.loads(result)
    return {"status":"passed" if verification.returncode == 0 and report["behavior_matches"] else "failed",
            "report_sha256":digest(result), "case_count":len(report["cases"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("headless", "original", "record", "graph", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--verify-win32", action="store_true",
                        help="compile the emitted fixture in an x86 MSVC shell and run the native source gate")
    args = parser.parse_args()
    out = args.out.resolve()
    original = args.original.resolve()
    record_bytes = args.record.read_bytes()
    record = json.loads(record_bytes)
    require(record["schema"] == "win2win.source-recovery-object.v1" and record["abi"] == ABI,
            "expected a verified i386 constructor record")
    require(digest(original.read_bytes()) == record["image_sha256"], "original image digest changed")
    with pefile.PE(str(original),fast_load=True) as pe:
        inspect_source(pe, record, args.graph)
    out.mkdir(parents=True)
    staging = out/"analysis"
    staging.mkdir()
    plan = out/"recovery-record.json"
    plan.write_bytes(record_bytes)
    report_path = out/"decompiler.json"
    with (out/"ghidra.log").open("wb") as log:
        subprocess.run([str(args.headless.resolve()), str(staging), "constructor-pilot", "-import", str(original),
                        "-noanalysis", "-scriptPath", str(SCRIPTS), "-postScript", "RecoverConstructors.java",
                        str(plan), str(report_path)], cwd=out, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=180)
    require(report_path.is_file(), f"Ghidra did not produce a result. See {out / 'ghidra.log'}")
    analysis = json.loads(report_path.read_bytes())
    require(analysis["image_sha256"] == record["image_sha256"], "Ghidra analyzed a different image")
    candidates = analysis["candidates"]
    require([row["entry"] for row in candidates] == [row["entry"] for row in record["bodies"]],
            "Ghidra omitted or reordered a pinned function")
    summary = {"schema":"win2win.ghidra-constructor-pilot.v1", "original_sha256":record["image_sha256"],
               "graph_pins":record["graph_pins"], "record_sha256":digest(record_bytes),
               "decompiler_report_sha256":digest(report_path.read_bytes()), "tool_version":analysis["tool_version"],
               "pinned_direct_calls":record["direct_calls"], "unresolved":record["unresolved"],
               "decompiled_count":sum(row["decompiled"] is True for row in candidates)}
    try:
        require(all(row["decompiled"] is True for row in candidates), "incomplete Ghidra result")
        source = emit_fixture(record, candidates)
    except (KeyError, ValueError) as exc:
        summary["source_generation"] = {"status":"requires_review", "reason":str(exc)}
    else:
        (out/"candidate.cpp").write_bytes(source.encode())
        summary["source_generation"] = {"status":"ready_for_differential_verification",
                                        "sha256":digest(source.encode())}
    if args.verify_win32 and summary["source_generation"]["status"] == "ready_for_differential_verification":
        summary["native_source_verification"] = qualify_source(
            out, original, args.graph.resolve(), plan, record["object"]["name"])
    (out/"pilot-report.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    print(f"Ghidra recovered {summary['decompiled_count']} candidates. {summary['source_generation']['status']}.")
    if args.verify_win32:
        return int(summary.get("native_source_verification", {}).get("status") != "passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
