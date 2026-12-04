"""Exercise actual MSVC delay thunks and authored PE32 forwarders."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def write_forwarders(path, targets):
    """Populate forwarder strings in a reserved section of an authored PE32 DLL."""
    image = bytearray(path.read_bytes())
    def dword(at):
        return struct.unpack_from("<I",image,at)[0]
    pe = dword(0x3c)
    sections = struct.unpack_from("<H",image,pe+6)[0]
    optional = pe+24
    optional_size = struct.unpack_from("<H",image,pe+20)[0]
    export_rva, export_size = struct.unpack_from("<II",image,optional+96)
    backing = {}
    for index in range(sections):
        row = optional+optional_size+40*index
        name = bytes(image[row:row+8]).rstrip(b"\0")
        length, rva, raw_size, raw = struct.unpack_from("<IIII",image,row+8)
        backing[name] = (rva,raw,min(length,raw_size))
    src_rva, src_raw, _ = next(record for record in backing.values()
                                if record[0] <= export_rva and
                                export_rva+export_size <= record[0]+record[2])
    src = src_raw+export_rva-src_rva
    dst_rva,dst_raw,capacity = backing[b".fwd"]
    directory = bytearray(image[src:src+export_size])

    def read(offset):
        return struct.unpack_from("<I",directory,offset)[0]

    def write(offset,value):
        struct.pack_into("<I",directory,offset,value)

    ordinal_base,functions,names = struct.unpack_from("<III",directory,16)
    function_table,name_table,ordinal_table = (read(at)-export_rva for at in (28,32,36))
    by_index = {}
    for index in range(names):
        at = name_table+4*index
        name_at = read(at)-export_rva
        symbol = bytes(directory[name_at:directory.index(0,name_at)]).decode("ascii")
        slot = struct.unpack_from("<H",directory,ordinal_table+2*index)[0]
        by_index[slot] = symbol
        write(at,dst_rva+name_at)
    for at in (12,28,32,36):
        write(at,dst_rva+read(at)-export_rva)
    seen = set()
    for index in range(functions):
        at = function_table+4*index
        if not read(at):
            continue
        key = by_index.get(index,f"#{ordinal_base+index}")
        write(at,dst_rva+len(directory))
        directory.extend(targets[key].encode("ascii")+b"\0")
        seen.add(key)
    assert seen == targets.keys() and len(directory) <= capacity
    image[dst_raw:dst_raw+len(directory)] = directory
    struct.pack_into("<II",image,optional+96,dst_rva,len(directory))
    path.write_bytes(image)


def local_fixture(out, source):
    helper = source.with_name("pe_delay_forward_helper.c")
    defs = {
        "helper": "_late_calc@8\n_late_multiply@4 @19 NONAME\nlate_value DATA",
        "front": "_late_sum@8\n_late_ord@4 @12 NONAME\nlate_data DATA",
        "cyclea": "Loop",
        "cycleb": "Loop",
    }
    for name, exports in defs.items():
        (out / f"{name}.def").write_text(f"LIBRARY {name}.dll\nEXPORTS\n{exports}\n")
    (out / "empty.c").write_text(
        '#pragma section(".fwd", read)\n'
        '__declspec(allocate(".fwd")) const char forward_area[1024] = {1};\n'
        'int late_data;\n'
        'int *volatile relocation_anchor = &late_data;\n'
        'int __stdcall late_sum(int a,int b) { return a+b; }\n'
        'int __stdcall late_ord(int a) { return a; }\n'
        'int Loop(void) { return 0; }\n'
    )
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    guarded = "@if errorlevel 1 exit /b %errorlevel%\n"
    lines = [
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n',
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{helper}" /Fe:helper.dll /link /DLL /IMPLIB:helper.lib '
        '/DEF:helper.def /NODEFAULTLIB /BREPRO /ENTRY:helper_entry@12 /BASE:0x400000 /DYNAMICBASE /FIXED:NO kernel32.lib\n',
        '@cl /nologo /c /GS- empty.c /Fo:empty.obj\n',
    ]
    for index, name in enumerate(("front", "cyclea", "cycleb")):
        lines.append(f'@link /nologo /dll /noentry /nodefaultlib /machine:x86 /brepro /fixed:no /dynamicbase '
                     f'/base:{0x05000000 + index * 0x10000:#x} /def:{name}.def /out:{name}.dll '
                     f'/include:_forward_area /include:_relocation_anchor empty.obj\n')
    lines.append(f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
                 '/BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE /BASE:0x400000 /FIXED:NO /DYNAMICBASE '
                 '/DELAYLOAD:front.dll /DELAY:NOBIND kernel32.lib front.lib delayimp.lib libcmt.lib libvcruntime.lib libucrt.lib\n')
    script.write_text(guarded.join(lines))
    run(["cmd.exe", "/d", "/c", str(script)], out)
    write_forwarders(out/"front.dll",{"_late_sum@8":"helper._late_calc@8", "#12":"helper.#19",
                                      "late_data":"helper.late_value"})
    write_forwarders(out/"cyclea.dll",{"Loop":"cycleb.Loop"})
    write_forwarders(out/"cycleb.dll",{"Loop":"cyclea.Loop"})


def check_missing_optional(args,out,source,image,implementation):
    native=out/"native-missing"
    caller=out/"guest-missing"
    native.mkdir(exist_ok=True)
    caller.mkdir(exist_ok=True)
    copy=native/image.name
    copy.write_bytes(image.read_bytes())
    marker=native/"skip-delay"
    marker.touch()
    run([str(copy)],native)
    marker.unlink()
    native_failure=subprocess.run([str(copy)],cwd=native,capture_output=True,text=True,
                                  check=False,timeout=15)
    missing_module=0xC06D007E
    assert native_failure.returncode==missing_module, native_failure

    project=out/"optional-project"
    build=project/"build"
    supplied=["--module",str(implementation)]
    refresh_project(args.tool,image,project,seeds=supplied)
    optional_manifest=json.loads((project/"manifest.json").read_text())
    unbundled=optional_manifest["unbundled_delay_imports"]
    assert sorted((row["dll"].lower(),row["symbol"]) for row in unbundled) == [
        ("front.dll","#12"), ("front.dll","_late_sum@8")],unbundled
    assert all(row["importer"] is None for row in unbundled),unbundled
    run([args.cmake,"-S",str(project),"-B",str(build),"-G","Ninja",
         "-DCMAKE_BUILD_TYPE=Release","-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"],out)
    run([args.cmake,"--build",str(build),"--target","recompiled_program","--parallel","4"],out)
    runner=build/"recompiled_program.exe"
    command=[str(runner),str(image),*supplied,"--root",str(caller)]
    marker=caller/"skip-delay"
    marker.touch()
    run(command,caller)
    marker.unlink()
    report=caller/"failure.json"
    rejected=subprocess.run(command+["--report",str(report)],cwd=caller,capture_output=True,
                            text=True,check=False,timeout=15)
    assert rejected.returncode==2,rejected
    evidence=json.loads(report.read_text())
    assert str(missing_module) in evidence["error"],evidence
    transfers=evidence["process"]["recent_transfers"]
    assert any("LoadLibraryExA" in row["api"] and row["detail"]=="front.dll"
               for row in transfers),transfers
    print("Absent optional provider allowed generation and dormant execution; invoking its delay thunk raised the native missing-module code.")


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    native, guest = out / "native", out / "guest"
    for folder in (native, guest):
        folder.mkdir(exist_ok=True, parents=True)
        for output in ("forward.bin", "forward-detach.bin", "process.json"):
            (folder / output).unlink(missing_ok=True)

    source = Path(__file__).resolve().with_suffix(".c")
    local_fixture(out, source)
    image, facade, implementation = out / "fixture.exe", out / "front.dll", out / "helper.dll"
    run([str(image)], native)
    module_options = ["--module", str(facade), "--module", str(implementation)]
    project = out / "project"
    refresh_project(args.tool, image, project, seeds=module_options)
    import_file = out / "imports.json"
    run([args.tool, "imports", str(image), str(import_file)], out)
    import_report = json.loads(import_file.read_text())
    assert {(row["dll"].lower(),row["symbol"]) for row in import_report["delay_imports"]} == {
        ("front.dll","_late_sum@8"),("front.dll","#12")}, import_report["delay_imports"]
    assert not any(row["dll"].lower() == "front.dll" for row in import_report["imports"])

    manifest = json.loads((project / "manifest.json").read_text())
    expected_modules = {item.name: hashlib.sha256(item.read_bytes()).hexdigest() for item in (facade,implementation)}
    assert {row["name"]:row["sha256"] for row in manifest["modules"]} == expected_modules
    delayed = sorted((row["symbol"], row["module_chain"], row["target"])
                     for row in manifest["lifted_imports"] if row["delay"])
    assert [symbol for symbol, _, _ in delayed] == ["#12", "_late_sum@8"], delayed
    assert all(chain == ["front.dll", "helper.dll"] and target >= 0x10000
               for _, chain, target in delayed), delayed
    assert all(row["importer"] is None and row["kind"] == "function"
               for row in manifest["lifted_imports"] if row["delay"]), manifest
    assert next(row["fixed_image_base"] for row in manifest["modules"] if row["name"] == "helper.dll") != 0x400000
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    runner = build / "recompiled_program.exe"
    report = guest / "process.json"
    run([str(runner),str(image),*module_options,"--root",str(guest),"--allow-write","--report",str(report)], guest)

    host = struct.unpack("<15I",(native / "forward.bin").read_bytes())
    translated = struct.unpack("<15I",(guest / "forward.bin").read_bytes())
    assert host == translated == (1,1,1013,1,1,30,1,1,1,10,1037,47,1042,49,1), (host,translated)
    assert (guest / "forward-detach.bin").read_bytes()==(native / "forward-detach.bin").read_bytes()==struct.pack("<I",1000)
    evidence=json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"]==0, evidence
    linked_slots = {row["symbol"]: row for row in manifest["lifted_imports"] if row["delay"]}
    reached = {row["symbol"]: row for row in evidence["lifted_iat_transfers"]}
    unattributed = {row["target"]: row for row in evidence["unattributed_lifted_entries"]}
    assert set(reached) == set(linked_slots) and len(unattributed) == len(linked_slots), evidence
    for symbol, binding in linked_slots.items():
        row = reached[symbol]
        assert row["dll"] == "front.dll" and row["importer"] is None and row["delay"], row
        assert row["iat"] == binding["iat"] and row["target"] == binding["target"], row
        assert (row["reached"], row["calls"], row["jumps"], row["returned"]) == (1, 1, 0, 1), row
        assert "passed" not in row
        # The first lazy resolution and the dynamic pointer call give no proven IAT transfer.
        entry = unattributed[row["target"]]
        assert entry["count"] == 2 and entry["candidate_iats"] == [row["iat"]], entry
    status=0xC0000409
    for folder, command in ((native,[str(image)]),
                            (guest,[str(runner),str(image),*module_options,"--root",str(guest)])):
        marker=folder/"fast-fail"
        marker.touch()
        failure=subprocess.run(command,cwd=folder,text=True,capture_output=True,check=False,timeout=15)
        marker.unlink()
        assert failure.returncode==status,failure
        if folder==guest:
            details=json.loads(failure.stderr)
            assert details["fault"]["kind"]=="fast-fail" and "reason 7" in details["error"],details
            assert details["process"]["exit_code"]==status,details
    for name, inputs, diagnostic in (
        ("cycle",[facade,implementation,out/"cyclea.dll",out/"cycleb.dll"],"forwarding cycle"),
        ("untracked-forwarder",[facade],"untracked forwarder module"),
    ):
        output=out / name
        arguments=[str(args.tool),"project",str(image),str(output)]
        for path in inputs:
            arguments+=["--module",str(path)]
        rejection=subprocess.run(arguments,capture_output=True,text=True,check=False)
        assert rejection.returncode != 0 and diagnostic in rejection.stderr and not output.exists(), rejection
    print("15 native/translated observations and dynamic detach matched. Delay import IAT stayed lazy; name, ordinal and data forwarders resolved.")
    print("Forwarding cycle and untracked forwarder module rejected before output.")
    check_missing_optional(args,out,source,image,implementation)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
