"""Compare authored PE32 windows and DIB reads with lifted Win2Win."""
import argparse
import json
from pathlib import Path
import re
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from user32_messagebox_program import DesktopUnavailable, drive_fixture
from winsock_program import run


def main():
    parser=argparse.ArgumentParser()
    for option in ("tool","cxx","cmake","ninja","out"):
        parser.add_argument(f"--{option}",required=True)
    args=parser.parse_args()
    out=Path(args.out).resolve()
    native,guest=out/"native",out/"translated"
    outputs=("fields.bin","top.bin","bottom.bin","partial.bin","indexed.bin","colors.bin")
    for folder in (native,guest):
        folder.mkdir(exist_ok=True,parents=True)
        for name in (*outputs,"process.json"):
            (folder/name).unlink(missing_ok=True)
    source=Path(__file__).resolve().with_suffix(".c")
    compiler=visual_studio()/"Common7"/"Tools"/"VsDevCmd.bat"
    helper_source=out/"legacy-helper.c"
    helper_source.write_text(
        "#include <windows.h>\n"
        "static HINSTANCE module;\n"
        "BOOL WINAPI helper_entry(HINSTANCE base,DWORD reason,LPVOID reserved) {"
        "if(reason==DLL_PROCESS_ATTACH)module=base; return TRUE;}\n"
        "HINSTANCE WINAPI fixture_class_module(void) {return module;}\n"
    )
    script=out/"build-oracle.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{helper_source}" /Fe:legacy-helper.dll /link /DLL '
        '/NODEFAULTLIB /BREPRO /ENTRY:helper_entry@12 /EXPORT:_fixture_class_module@0 '
        '/BASE:0x5000000 /FIXED:NO /DYNAMICBASE kernel32.lib\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        '/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib gdi32.lib legacy-helper.lib\n'
    )
    run(["cmd.exe","/d","/c",str(script)],out)
    fixture=out/"fixture.exe"
    module_options=["--module",str(out/"legacy-helper.dll")]
    callback=re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b",(out/"fixture.map").read_text())
    if not callback:
        raise RuntimeError("Missing authored window callback address")
    try:
        drive_fixture([str(fixture)],native)
    except DesktopUnavailable as reason:
        print(f"Private Win32 desktop unavailable: {reason}")
        return 77
    project=out/"project"
    build=project/"build"
    refresh_project(args.tool,fixture,project,seeds=module_options+["--seed","0x"+callback[1]])
    run([args.cmake,"-S",str(project),"-B",str(build),"-G","Ninja",
         "-DCMAKE_BUILD_TYPE=Release","-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"],out)
    run([args.cmake,"--build",str(build),"--target","recompiled_program","--parallel","4"],out)
    report=guest/"process.json"
    drive_fixture([str(build/"recompiled_program.exe"),str(fixture),*module_options,"--root",str(guest),
                   "--allow-write","--report",str(report)],guest)
    for name in outputs:
        expected=(native/name).read_bytes()
        actual=(guest/name).read_bytes()
        if name=="fields.bin":
            host=struct.unpack("<42I",expected)
            lifted=struct.unpack("<42I",actual)
            assert host==lifted,[(i,x,y) for i,(x,y) in enumerate(zip(host,lifted)) if x!=y]
            assert host[:16]==(1,1410,1,1,1,1,1,1,1,0,1,1,0,8,8,12),host
            assert host[16:22]==(1,1,1,1,1,1),host
            assert host[27:29]==(1,3),host
            assert host[32] in (2,3) and host[33:38]==(2,1,1,2,8),host
            assert host[39:]==(1,1,1),host
        assert expected==actual,(name,expected.hex(),actual.hex())
        print(f"{name} matched native PE32 ({len(actual)} bytes)")
    evidence=json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"]==0,evidence
    calls={"GetTopWindow":5,"IsIconic":3,"RegisterClassA":2,"GetClassLongA":12,"GetDIBits":5}
    completed={row["symbol"]:row["completed"] for row in evidence["api_dispatch_totals"]
               if row["symbol"] in calls}
    assert completed==calls,completed
    return 0


if __name__=="__main__":
    raise SystemExit(main())
