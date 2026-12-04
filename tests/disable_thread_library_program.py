"""Compare native PE32 DLL thread callbacks against the lifted process loader."""
import argparse
import json
from pathlib import Path
import re
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser=argparse.ArgumentParser()
    for option in ("tool","cxx","cmake","ninja","out"):
        parser.add_argument(f"--{option}",required=True)
    args=parser.parse_args()
    out=Path(args.out).resolve()
    native,guest=out/"native",out/"guest"
    for folder in (native,guest):
        folder.mkdir(exist_ok=True,parents=True)
        for name in ("thread-notify.bin","alpha-detach.bin","bravo-detach.bin","process.json"):
            (folder/name).unlink(missing_ok=True)
    source=Path(__file__).resolve().with_suffix(".c")
    dll_source=source.with_name("disable_thread_library_helper.c")
    vs=visual_studio()/"Common7"/"Tools"/"VsDevCmd.bat"
    script=out/"build-oracle.cmd"
    commands=[f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n']
    for name in ("alpha","bravo"):
        definitions="/DOPT_OUT" if name=="alpha" else ""
        commands.append(f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 {definitions} "{dll_source}" '
                        f'/Fe:{name}.dll /link /DLL /NODEFAULTLIB /BREPRO /ENTRY:fixture_entry@12 '
                        f'/EXPORT:_{name}_state@4 /BASE:0x400000 /FIXED:NO /DYNAMICBASE kernel32.lib\n')
    commands.append(f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
                    '/BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map /BASE:0x400000 /FIXED:NO '
                    '/DYNAMICBASE kernel32.lib alpha.lib bravo.lib\n')
    script.write_text("@if errorlevel 1 exit /b %errorlevel%\n".join(commands))
    run(["cmd.exe","/d","/c",str(script)],out)
    image=out/"fixture.exe"
    match=re.search(r"\b_fixture_thread@4\s+([0-9a-fA-F]{8})\b",(out/"fixture.map").read_text())
    if not match:
        raise RuntimeError("missing authored worker callback")
    options=["--module",str(out/"alpha.dll"),"--module",str(out/"bravo.dll")]
    run([str(image)],native)
    project=out/"project"
    build=project/"build"
    refresh_project(args.tool,image,project,seeds=options+["--seed","0x"+match[1]])
    run([args.cmake,"-S",str(project),"-B",str(build),"-G","Ninja",
         "-DCMAKE_BUILD_TYPE=Release","-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"],out)
    run([args.cmake,"--build",str(build),"--target","recompiled_program","--parallel","4"],out)
    report=guest/"process.json"
    run([str(build/"recompiled_program.exe"),str(image),*options,"--root",str(guest),
         "--allow-write","--report",str(report)],guest)
    for name, values in (("thread-notify.bin",(1,1,1,1,0,27,0,0,1,1,0,126)),
                         ("alpha-detach.bin",(1,0,0,1,1)),("bravo-detach.bin",(1,1,1,0,1))):
        fmt=f"<{len(values)}I"
        host=struct.unpack(fmt,(native/name).read_bytes())
        translated=struct.unpack(fmt,(guest/name).read_bytes())
        assert host==translated==values,(name,host,translated)
    evidence=json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"]==0,evidence
    calls=[row for row in evidence["api_dispatch_totals"] if row["symbol"]=="DisableThreadLibraryCalls"]
    assert len(calls)==1 and calls[0]["completed"]==calls[0]["attempted"]==2,calls
    print("22 PE32 and lifted observations matched. Only the opted-out DLL skipped worker thread notifications.")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
