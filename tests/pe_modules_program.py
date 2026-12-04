"""Exercise a fixed-base PE32 executable and a colliding preferred-base helper DLL."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run



def alias_export(dll):
    # Give the authored DLL two importable names for the exact same code.
    image = bytearray(dll.read_bytes())
    nt = struct.unpack_from("<I", image, 0x3c)[0]
    sections = struct.unpack_from("<H", image, nt + 6)[0]
    size = struct.unpack_from("<H", image, nt + 20)[0]
    optional = nt + 24
    export_rva = struct.unpack_from("<I", image, optional + 96)[0]

    def file_offset(rva):
        for section in range(sections):
            _, va, length, raw = struct.unpack_from("<4I", image, optional + size + section * 40 + 8)
            if va <= rva < va + length:
                return raw + rva - va
        raise AssertionError(f"unmapped RVA: {rva:#x}")

    count, eat, names, ordinals = struct.unpack_from("<4I", image, file_offset(export_rva) + 24)
    export_indices = {}
    for index in range(count):
        string = file_offset(struct.unpack_from("<I", image, file_offset(names) + 4 * index)[0])
        slot = struct.unpack_from("<H", image, file_offset(ordinals) + index * 2)[0]
        export_indices[bytes(image[string:image.index(0, string)])] = file_offset(eat) + 4 * slot
    destination = export_indices[b"_fixture_tail_alias@8"]
    source = export_indices[b"_fixture_add@8"]
    image[destination:destination + 4] = image[source:source + 4]
    dll.write_bytes(image)


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    native, translated = out / "native", out / "translated"
    for folder in (native, translated):
        folder.mkdir(parents=True, exist_ok=True)
        for name in ("detach.bin", "records.bin", "process.json"):
            (folder / name).unlink(missing_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    fixture = source.with_name("pe_modules_fixture.c")
    exports = fixture.with_suffix(".def")
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    build_cmd = out / "build-oracle.cmd"
    build_cmd.write_text(
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
        '@if errorlevel 1 exit /b %errorlevel%\n'
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{fixture}" /Fe:helper.dll /link /DLL '
        f'/IMPLIB:helper.lib /DEF:"{exports}" /NODEFAULTLIB /BREPRO /ENTRY:fixture_entry@12 '
        '/BASE:0x400000 /DYNAMICBASE /FIXED:NO kernel32.lib\n'
        '@if errorlevel 1 exit /b %errorlevel%\n'
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        '/BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE /BASE:0x400000 /FIXED:NO /DYNAMICBASE kernel32.lib helper.lib\n'
    )
    run(["cmd.exe", "/d", "/c", str(build_cmd)], out)
    exe, dll = out / "fixture.exe", out / "helper.dll"
    alias_export(dll)
    run([str(exe)], native)

    project = out / "project"
    refresh_project(args.tool, exe, project, seeds=["--module", str(dll)])
    manifest = json.loads((project / "manifest.json").read_text())
    expected_dll = hashlib.sha256(dll.read_bytes()).hexdigest()
    expected_exe = hashlib.sha256(exe.read_bytes()).hexdigest()
    assert manifest["sha256"] == expected_exe and manifest["fixed_image_base"] == 0x400000, manifest
    assert len(manifest["modules"]) == 1, manifest
    entry = next(item["target"] for item in manifest["lifted_imports"] if item["symbol"] == "_fixture_add@8")
    seeded = out / "module-seed-coverage.json"
    run([args.tool, "coverage", str(exe), str(seeded), "--module", str(dll), "--seed", hex(entry)], out)
    coverage = json.loads(seeded.read_text())
    assert not coverage["discovery_diagnostics"], coverage
    assert manifest["modules"][0]["sha256"] == expected_dll and manifest["modules"][0]["name"] == "helper.dll"
    assert manifest["modules"][0]["fixed_image_base"] != 0x400000, manifest

    imports_path = out / "imports.json"
    run([args.tool, "imports", str(exe), str(imports_path)], out)
    imports = json.loads(imports_path.read_text())
    helper = [entry for entry in imports["imports"] if entry["dll"].lower() == "helper.dll"]
    assert {entry["symbol"] for entry in helper} == {
        "_fixture_add@8", "_fixture_dormant@4", "_fixture_tail_alias@8",
        "_fixture_terminate@0", "#12", "fixture_bias",
    }, helper

    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    runner = build / "recompiled_program.exe"
    report = translated / "process.json"
    watched = {item["symbol"]: item["target"] for item in manifest["lifted_imports"]}
    entry = manifest["entry"]
    reached = watched["_fixture_add@8"]
    dormant = watched["_fixture_dormant@4"]
    run_result = subprocess.run(
        [str(runner), str(exe), "--module", str(dll), "--root", str(translated),
         "--allow-write", "--report", str(report), "--progress-every", "64",
         "--first-hit", hex(dormant), "--first-hit", hex(reached), "--first-hit", str(entry),
         "--first-hit", hex(reached), "--diagnostics-ms", "20"],
        cwd=translated, text=True, capture_output=True, timeout=180,
    )
    assert run_result.returncode == 0, run_result
    expected = (native / "records.bin").read_bytes()
    observed = (translated / "records.bin").read_bytes()
    fields = struct.unpack("<18I", observed)
    assert expected == observed, (struct.unpack("<18I", expected), fields)
    assert fields == (120, 27, 128, 39, 12, 12, 1, 1, 1, 28, 0x1000000, 1, 1, 1, 155, 1, 1, 122), fields
    detach = (translated / "detach.bin").read_bytes()
    assert detach == (native / "detach.bin").read_bytes() == struct.pack("<3I",100,30,1), detach
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0 and evidence["native_instructions"] > 0
    events = [json.loads(line) for line in run_result.stderr.splitlines()]
    hits = [event for event in events if event["schema"] == "win2win.first-hit.v1"]
    assert hits == evidence["first_hits"]
    assert [event["guest_pc"] for event in hits] == [entry, reached], hits
    assert hits[0]["native_instructions"] < hits[1]["native_instructions"]
    assert all(event["thread_id"] == 1 and event["next_guest_pc"] for event in hits)
    assert evidence["unreached_first_hit_addresses"] == [dormant]
    diag = evidence["diagnostics"]
    assert diag["image_sha256"] == evidence["input_sha256"]
    assert diag["native_instructions"] == evidence["native_instructions"] and diag["api_calls"] == evidence["api_calls"]
    assert diag["active_apis"] == []
    assert any(branch["thread_id"] == 1 and branch["guest_pc"] and branch["target"]
               for branch in diag["last_indirect_by_thread"]), diag
    phases = diag["phases"]
    assert [phase["guest_pc"] for phase in phases] == [0, entry, reached], phases
    assert sum(phase["guest_instructions"] for phase in phases) == evidence["native_instructions"]
    assert sum(phase["wall_ms"] for phase in phases) == diag["wall_ms"]
    assert sum(phase["api_calls"] for phase in phases) == evidence["api_calls"]
    progress = [event for event in events if event["schema"] == "win2win.progress.v1"]
    assert progress and [event["native_instructions"] for event in progress] == list(
        range(64, evidence["native_instructions"] + 1, 64)
    )
    assert all(event["schema"] == "win2win.progress.v1" and event["thread_id"] == 1
               and event["guest_pc"] for event in progress)
    assert [event["budget_left"] for event in progress] == sorted(
        (event["budget_left"] for event in progress), reverse=True
    )
    transfers = {item["symbol"]: item for item in evidence["lifted_iat_transfers"]}
    planned = {item["symbol"]: item for item in manifest["lifted_imports"]}
    assert set(planned)-set(transfers) == {"fixture_bias", "_fixture_dormant@4"}, (planned, transfers)
    for name, calls, jumps, returned in (
        ("_fixture_add@8", 1, 0, 1),
        ("_fixture_tail_alias@8", 0, 1, 1),
        ("#12", 1, 0, 1),
        ("_fixture_terminate@0", 1, 0, 0),
    ):
        item = transfers[name]
        assert item["dll"] == "helper.dll" and item["importer"] is None and not item["delay"], item
        assert item["iat"] == planned[name]["iat"] and item["target"] == planned[name]["target"], item
        assert (item["reached"], item["calls"], item["jumps"], item["returned"]) == (
            calls + jumps, calls, jumps, returned
        ), item
        assert "passed" not in item
    entries = {item["target"]: item for item in evidence["unattributed_lifted_entries"]}
    for names in (("_fixture_add@8", "_fixture_tail_alias@8"), ("#12",)):
        entry = entries[transfers[names[0]]["target"]]
        assert entry["count"] == 1 and set(entry["candidate_iats"]) == {
            transfers[name]["iat"] for name in names
        }, entry
    assert {item["symbol"] for item in evidence["dynamic_lookups"] if item["dll"] == "helper.dll"} == {
        "_fixture_add@8", "#12", "fixture_bias"
    }, evidence["dynamic_lookups"]
    assert evidence["omitted_lifted_return_tracking"] == 0

    damaged = out / "damaged"
    damaged.mkdir(exist_ok=True)
    altered_dll = damaged / dll.name
    altered_exe = damaged / exe.name
    altered_dll.write_bytes(dll.read_bytes()+b"changed original hash")
    altered_exe.write_bytes(exe.read_bytes()+b"changed original hash")
    for inputs, message in (
        ([exe, "--module", altered_dll], "module SHA-256 does not match"),
        ([altered_exe, "--module", dll], "input SHA-256 does not match"),
        ([exe], "supply one --module path"),
        ([exe, "--module", dll, "--progress-every", "0"], "invalid progress interval"),
        ([exe, "--module", dll, "--first-hit", "0x100000000"], "invalid first-hit address"),
        ([exe, "--module", dll, "--diagnostics-ms", "0"], "invalid diagnostics interval"),
    ):
        rejected = subprocess.run([str(runner), *map(str, inputs)], cwd=damaged,
                                  text=True, capture_output=True, check=False)
        assert rejected.returncode == 2 and message in rejected.stderr, rejected
        assert json.loads(rejected.stderr)["process"] is None, rejected.stderr
    protected_dll = damaged / "protected" / dll.name
    protected_dll.parent.mkdir(exist_ok=True)
    protected_dll.write_bytes(dll.read_bytes())
    for extra in (["--module",str(protected_dll)],
                  ["--invalid","unused","--module",str(protected_dll)]):
        rejected = subprocess.run([str(runner),str(exe),"--report",str(protected_dll),*extra],
                                  cwd=damaged,text=True,capture_output=True,check=False)
        assert rejected.returncode == 2, rejected
        assert hashlib.sha256(protected_dll.read_bytes()).hexdigest() == expected_dll
    stripped = damaged / "no-reloc" / dll.name
    stripped.parent.mkdir(exist_ok=True)
    raw = bytearray(dll.read_bytes())
    pe_header = struct.unpack_from("<I",raw,0x3c)[0]
    struct.pack_into("<II",raw,pe_header+24+96+5*8,0,0)
    stripped.write_bytes(raw)
    cannot_rebase = subprocess.run([args.tool,"project",str(exe),str(damaged / "project"),
                                    "--module",str(stripped)],text=True,capture_output=True,check=False)
    assert cannot_rebase.returncode != 0 and "no usable base relocation table" in cannot_rebase.stderr, cannot_rebase
    assert not (damaged / "project").exists()
    print("Original and lifted PE32 app plus DLL matched 18 main fields and 3 detach fields.")
    print("Named, ordinal and data imports were bound; colliding DLL rebased; both hash negatives rejected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
