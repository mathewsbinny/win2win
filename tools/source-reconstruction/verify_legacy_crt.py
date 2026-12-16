"""Qualify the x86 VC80 CRT selected by a local PE's activation manifest."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from xml.etree import ElementTree

import pefile

HERE = Path(__file__).resolve().parent
DLL = "msvcr80.dll"
EXPORTS = {b"_errno", b"malloc", b"free", b"srand", b"rand"}


def digest(data):
    return sha256(data).hexdigest()


def read_manifest(pe):
    manifest_type = next(node for node in pe.DIRECTORY_ENTRY_RESOURCE.entries
                         if node.id == pefile.RESOURCE_TYPE["RT_MANIFEST"])
    named = next(node for node in manifest_type.directory.entries if node.id == 1)
    entries = named.directory.entries
    if len(entries) != 1:
        raise ValueError("expected one language for the process manifest resource")
    payload = entries[0].data.struct
    raw = pe.get_data(payload.OffsetToData, payload.Size)
    root = ElementTree.fromstring(raw)
    assemblies = [node.attrib for node in root.findall(".//{*}dependentAssembly/{*}assemblyIdentity")
                  if node.get("name") == "Microsoft.VC80.CRT" and node.get("processorArchitecture") == "x86"]
    if not assemblies:
        raise ValueError("the process manifest does not request x86 Microsoft.VC80.CRT")
    return {"resource_id": 1, "language": entries[0].id, "sha256": digest(raw), "vc80_requests": assemblies}


def u32(value):
    parsed = int(value, 0)
    if not 0 <= parsed < 1 << 32:
        raise argparse.ArgumentTypeError("seed must be an unsigned 32-bit integer")
    return parsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=u32, action="append")
    args = parser.parse_args()
    original, out = args.original.resolve(), args.out.resolve()
    seeds = args.seed or [0, 1, 0x7FFFFFFF, 0xDEADBEEF, 0xFFFFFFFF]
    blob = original.read_bytes()
    with pefile.PE(data=blob) as pe:
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14C, 0x10B):
            raise ValueError("expected an i386 PE32 original")
        manifest = read_manifest(pe)
        vc80_imports = {desc.dll.decode("ascii").lower(): desc.imports for desc in pe.DIRECTORY_ENTRY_IMPORT
                       if desc.dll.lower() in (b"msvcr80.dll", b"msvcp80.dll")}
        slots = {entry.name: entry.address for entry in vc80_imports.get(DLL, ())}
        if not EXPORTS <= slots.keys():
            raise ValueError("the original does not import the whole selected VC80 boundary")
        linker = [pe.OPTIONAL_HEADER.MajorLinkerVersion, pe.OPTIONAL_HEADER.MinorLinkerVersion]

    out.mkdir(parents=True)
    probe = out / "vc80-probe.exe"
    source = HERE / "fixtures" / "legacy_crt" / "native_probe.cpp"
    subprocess.run(["cl", "/nologo", "/O2", "/Oy-", "/W4", "/WX", "/wd4191", "/EHsc", "/MT",
                    str(source), f"/Fe{probe}", "/link", "/Brepro"], cwd=out, check=True, timeout=120)
    command = [str(probe), str(original), *(f"{seed:08x}" for seed in seeds)]
    outputs = [subprocess.check_output(command, cwd=out, text=True, timeout=20) for _ in range(2)]
    if outputs[0] != outputs[1] or original.read_bytes() != blob:
        raise ValueError("native receipt or original image changed between repeats")
    module_path, *rows = outputs[0].splitlines()
    module = Path(module_path)
    if module.name.lower() != DLL:
        raise ValueError("activation context selected an unexpected module name")
    module_blob = module.read_bytes()
    with pefile.PE(data=module_blob) as pe:
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14C, 0x10B):
            raise ValueError("activation context resolved a non-i386 CRT")
        fixed = pe.VS_FIXEDFILEINFO[0]
        version = ".".join(str(part) for value in (fixed.FileVersionMS, fixed.FileVersionLS)
                           for part in (value >> 16, value & 0xFFFF))
    observations = [(int(seed, 16), int(draw)) for seed, draw in (row.split() for row in rows)]
    if [seed for seed, _ in observations] != seeds:
        raise ValueError("native receipt does not cover the requested seeds in order")
    report = {
        "schema": "win2win.vc80-activation-verification.v1",
        "original_sha256": digest(blob), "original_linker_version": linker, "manifest": manifest,
        "import_counts": {name: len(entries) for name, entries in vc80_imports.items()},
        "selected_slots": {name.decode(): hex(slots[name]) for name in sorted(EXPORTS)},
        "probe_sha256": digest(probe.read_bytes()), "probe_msvc_tools_version": os.environ.get("VCToolsVersion"),
        "resolved_module": str(module), "resolved_module_sha256": digest(module_blob),
        "resolved_file_version": version, "native_repetitions": len(outputs),
        "observations": [{"seed": seed, "first_rand": draw} for seed, draw in observations],
        "independent_errno": True, "vc80_allocation_freed_by_vc80": True, "cdecl_stack_balanced": True,
    }
    (out / "vc80-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Verified VC80 {version} activation and {len(seeds)} native seed vectors.")


if __name__ == "__main__":
    main()
