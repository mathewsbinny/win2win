"""Build and verify the independent i386 source recovery and hybrid CRT fixture."""

import argparse
from hashlib import sha256
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys

import pefile

from export_leaf import read_code
from verify_source_object import ABI, GRAPH_FILES

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixtures/hybrid_win32"
COMPILER = ["cl", "/nologo", "/std:c++17", "/O2", "/Oy-", "/W4", "/WX", "/EHsc"]
HYBRID_OBSERVATIONS = {
    "stack_and_nonvolatile_preserved_in_both_directions", "crt_errno_isolated",
    "allocation_ownership_preserved", "callback_lifetime_verified", "failure_cleanup_verified",
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def run(out, *args, **kwargs):
    return subprocess.run([str(arg) for arg in args], cwd=out, check=True, timeout=120, **kwargs)


def build_module(out, crt):
    run(out, *COMPILER, crt, "/LD", "/DW2W_HYBRID_EXPORTS", FIXTURE / "recovered_dll.cpp",
        FIXTURE / "packet.cpp", "/Ferecovered.dll", "/link", "/Brepro", "/IMPLIB:recovered.lib")


def build_fixture(out):
    run(out, "ml", "/nologo", "/c", "/coff", "/safeseh", "/Fooriginal.obj", FIXTURE / "original.asm")
    run(out, "link", "/nologo", "/machine:x86", "/subsystem:console", "/entry:fixture_entry",
        "/nodefaultlib", "/Brepro", "/map:original.map", "/out:original.exe",
        "original.obj", "kernel32.lib")
    packet = FIXTURE / "packet.cpp"
    run(out, *COMPILER, "/MT", FIXTURE / "native_probe.cpp", packet, "/Fenative_probe.exe",
        "/link", "/Brepro", "/MAP:native_probe.map")
    build_module(out, "/MT")
    run(out, *COMPILER, "/MD", FIXTURE / "hybrid_host.cpp", "original.obj", "recovered.lib",
        "kernel32.lib", "/Fehybrid_host.exe", "/link", "/Brepro")


def original_symbols(path):
    names = {"_original_initialize", "_original_initialize_end", "_original_base", "_original_base_end",
             "_call_base", "_write_encoded", "_write_checksum", "_write_low_word"}
    found = {}
    for line in path.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[1] in names:
            if fields[1] in found:
                raise ValueError(f"duplicate fixture symbol {fields[1]}")
            found[fields[1]] = int(fields[2], 16)
    if found.keys() != names:
        raise ValueError(f"fixture map omits {sorted(names - found.keys())}")
    return found


def make_recovery_record(out, pins):
    symbols = original_symbols(out / "original.map")
    original = out / "original.exe"
    with pefile.PE(str(original), fast_load=True) as image:
        bodies = []
        for label, symbol in (("_original_initialize", "?initialize@Packet32@@QAEPAU1@I@Z"),
                              ("_original_base", "?initialize_fields@Packet32@@QAEPAU1@I@Z")):
            start, end = symbols[label], symbols[f"{label}_end"]
            body = read_code(image, start, end - start, exact=True)
            bodies.append({"entry": start, "bytes": len(body), "body_sha256": sha256(body).hexdigest(),
                           "return": end - 3, "probe_symbol": symbol, "alternate_entries": []})
    fields = [
        {"name": "encoded", "offset": 0, "size": 4, "kind": "uint32", "writes": [symbols["_write_encoded"]]},
        {"name": "checksum", "offset": 4, "size": 4, "kind": "uint32", "writes": [symbols["_write_checksum"]]},
        {"name": "low_word", "offset": 8, "size": 2, "kind": "uint16", "writes": [symbols["_write_low_word"]]},
        {"name": "opaque", "offset": 10, "size": 2, "kind": "opaque", "writes": []},
    ]
    call = symbols["_call_base"]
    return {"schema": "win2win.source-recovery-object.v1", "image_sha256": digest(original),
            "graph_pins": pins, "abi": ABI,
            "object": {"name": "Packet32", "size": 12, "alignment": 4, "fields": fields},
            "bodies": bodies, "direct_calls": [{"source": call, "target": bodies[1]["entry"],
                                               "continuation": call + 5}],
            "imports": [], "unresolved": [],
            "cases": [{"argument": value, "prefill": prefill}
                      for value in (0, 1, 0x8000, 0x12345678, 0xFFFFFFFF) for prefill in (0x00, 0xA5)]}


def imports(path):
    with pefile.PE(str(path)) as pe:
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14C, 0x10B):
            raise ValueError(f"{path.name} is not PE32/i386")
        return {dll.dll.decode("ascii").lower() for dll in pe.DIRECTORY_ENTRY_IMPORT}


def dynamic_crt(dlls):
    return {dll for dll in dlls if dll.startswith(("msvcr", "msvcp", "vcruntime", "ucrt", "api-ms-win-crt-"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    tool = args.tool.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True)
    build_fixture(out)

    run(out, out / "original.exe")
    for graph in ("graph", "graph-recheck"):
        run(out, tool, "graph-export", "original.exe", graph, "--entry-only", "--max-instructions", "256")
    pins = {name: digest(out / "graph" / name) for name in sorted(GRAPH_FILES)}
    if any(digest(out / "graph-recheck" / name) != pin for name, pin in pins.items()):
        raise ValueError("authored graph pins changed during the independent re-export")
    save(out / "recovery-record.json", make_recovery_record(out, pins))
    run(out, sys.executable, "-B", HERE / "verify_source_object.py", "--record", "recovery-record.json",
        "--original", "original.exe", "--graph", "graph", "--probe", "native_probe.exe",
        "--probe-map", "native_probe.map", "--report", "source-report.json",
        "--compatibility-cases", "compatibility-cases.json")

    host = out / "hybrid_host.exe"
    module = out / "recovered.dll"
    host_imports, module_imports = imports(host), imports(module)
    if "recovered.dll" not in host_imports or not dynamic_crt(host_imports) or dynamic_crt(module_imports):
        raise ValueError("expected the /MD host to import the /MT recovered module and the dynamic CRT")
    observed = json.loads(run(out, host, capture_output=True, text=True).stdout)
    if observed.keys() != HYBRID_OBSERVATIONS or any(value is not True for value in observed.values()):
        raise ValueError(f"incomplete native hybrid observations: {observed}")
    control = out / "shared-crt-control"
    control.mkdir()
    build_module(control, "/MD")
    shared_module = control / module.name
    if not dynamic_crt(imports(shared_module)):
        raise ValueError("expected the control module to use the host's dynamic CRT")
    shared_host = control / host.name
    shutil.copyfile(host, shared_host)
    rejected = subprocess.run([str(shared_host)], cwd=control, capture_output=True, text=True, timeout=10)
    if rejected.returncode != 8:
        raise ValueError(f"expected shared CRT control to fail during callback isolation, got {rejected.returncode}")
    save(out / "hybrid-report.json", {
        "schema": "win2win.hybrid-win32-verification.v1",
        "analyzer_sha256": digest(tool),
        "msvc_tools_version": os.environ.get("VCToolsVersion"),
        "original_sha256": digest(out / "original.exe"),
        "source_report_sha256": digest(out / "source-report.json"),
        "host": {"sha256": digest(host), "crt": "/MD", "imports": sorted(host_imports)},
        "recovered_module": {"sha256": digest(module), "crt": "/MT", "imports": sorted(module_imports)},
        "graph_pins_reproduced": pins, "observations": observed,
        "shared_crt_control": {"module_sha256": digest(shared_module), "exit_code": rejected.returncode},
    })
    source = json.loads((out / "source-report.json").read_bytes())
    print(f"{len(source['cases'])} source comparisons and the native hybrid CRT/ABI checks passed.")


if __name__ == "__main__":
    main()
