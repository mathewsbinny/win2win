"""Compare legacy scanf writes and FILE position in original PE32 and generated x64."""
import argparse
import json
from pathlib import Path
import struct
from crt_case_program import refresh_project, installed_vc80
from crt_program import visual_studio
from winsock_program import run


def main():
    parser=argparse.ArgumentParser()
    for option in ("tool","cxx","cmake","ninja","out"):
        parser.add_argument(f"--{option}",required=True)
    args=parser.parse_args()
    version=installed_vc80()
    if not version:
        return 77
    source=Path(__file__).resolve().with_suffix(".c")
    out=Path(args.out).resolve()
    out.mkdir(parents=True,exist_ok=True)
    dirs=[out/name for name in ("native","translated")]
    for directory in dirs:
        directory.mkdir(exist_ok=True)
        (directory/"record.bin").unlink(missing_ok=True)
    exports=("sscanf","swscanf","fscanf","fopen","fclose","fwrite","ftell","fseek",
             "fgetc","feof","memset","_errno","_set_invalid_parameter_handler")
    (out/"crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n    "+"\n    ".join(exports)+"\n")
    vs=visual_studio()/"Common7"/"Tools"/"VsDevCmd.bat"
    script=out/"build-fixture.cmd"
    script.write_text(
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /machine:x86 /def:crt.def /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /wd4477 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /MANIFEST:EMBED /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib\n"
    )
    run(["cmd.exe","/d","/c",str(script)],out)
    fixture=out/"fixture.exe"
    run([str(fixture)],dirs[0])
    project=out/"project"
    refresh_project(args.tool,fixture,project)
    build=project/"build"
    run([args.cmake,"-S",str(project),"-B",str(build),"-G","Ninja",
         "-DCMAKE_BUILD_TYPE=Release","-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"],out)
    run([args.cmake,"--build",str(build),"--target","recompiled_program","--parallel","3"],out)
    report=dirs[1]/"process.json"
    report.unlink(missing_ok=True)
    run([str(build/f"{fixture.stem} Recompiled.exe"),str(fixture),"--root",str(dirs[1]),
         "--allow-write","--report",str(report)],dirs[1])
    fmt=struct.Struct("<7i12I")
    expected,observed=[list(fmt.iter_unpack((d/"record.bin").read_bytes())) for d in dirs]
    assert len(expected)==len(observed)==72
    differences=[(i,a,b) for i,(a,b) in enumerate(zip(expected,observed,strict=True)) if a!=b]
    assert not differences,differences
    trace=json.loads(report.read_text())
    assert trace["exited"] and trace["exit_code"]==0,trace
    names={row["symbol"] for row in trace["api_dispatch_totals"]
           if row["dll"].lower()=="msvcr80.dll" and row["attempted"]==row["completed"]}
    assert {"sscanf","swscanf","fscanf"}<=names,names
    print(f"VC80 PE32 and generated x64 matched {len(expected)} scan and FILE records.")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
