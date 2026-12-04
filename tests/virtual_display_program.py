"""Compare read-only native display validation and translated guest-only simulation."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import re
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from user32_messagebox_program import DesktopUnavailable, drive_fixture
from winsock_program import run


def physical_state():
    enum=ct.WinDLL("user32").EnumDisplaySettingsA
    enum.argtypes=(ct.c_char_p,ct.c_uint32,ct.c_void_p)
    enum.restype=ct.c_int
    result=[]
    for selector in (0xffffffff,0xfffffffe):
        mode=ct.create_string_buffer(156)
        struct.pack_into("<H",mode,36,156)
        if not enum(None,selector,mode):
            raise RuntimeError("could not query physical display state")
        result.append(struct.unpack_from("<5I",mode,104))
    return result


def main():
    parser=argparse.ArgumentParser()
    for option in ("tool","cxx","cmake","ninja","out"):
        parser.add_argument(f"--{option}",required=True)
    args=parser.parse_args()
    out=Path(args.out).resolve()
    native,guest=out/"native",out/"translated"
    standard_native,standard_guest=out/"native-default-desktop",out/"translated-default-desktop"
    for folder in (native,guest,standard_native,standard_guest):
        folder.mkdir(exist_ok=True,parents=True)
        for name in ("base.bin","applied.bin","process.json","guest-only"):
            (folder/name).unlink(missing_ok=True)
    (guest/"guest-only").touch()
    source=Path(__file__).resolve().with_suffix(".c")
    read_only_source=source.with_name("virtual_display_native_program.c")
    vs=visual_studio()/"Common7"/"Tools"/"VsDevCmd.bat"
    script=out/"build-oracle.cmd"
    script.write_text(f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
                      "@if errorlevel 1 exit /b %errorlevel%\n"
                      f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{read_only_source}" /Fe:native-fixture.exe '
                      '/link /NODEFAULTLIB /BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib user32.lib\n'
                      "@if errorlevel 1 exit /b %errorlevel%\n"
                      f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
                      '/BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib gdi32.lib\n')
    run(["cmd.exe","/d","/c",str(script)],out)
    exe=out/"fixture.exe"
    read_only_exe=out/"native-fixture.exe"
    callback=re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b",(out/"fixture.map").read_text())
    if not callback:
        raise RuntimeError("missing authored display-change callback")
    physical_before=physical_state()
    try:
        drive_fixture([str(read_only_exe)],native)
    except DesktopUnavailable as reason:
        print(f"Private Win32 desktop unavailable: {reason}")
        return 77
    run([str(read_only_exe)],standard_native)
    assert not (standard_native/"applied.bin").exists()
    assert not (native/"applied.bin").exists()
    assert physical_state()==physical_before
    project=out/"project"
    build=project/"build"
    refresh_project(args.tool,exe,project,seeds=["--seed","0x"+callback[1]])
    run([args.cmake,"-S",str(project),"-B",str(build),"-G","Ninja",
         "-DCMAKE_BUILD_TYPE=Release","-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"],out)
    run([args.cmake,"--build",str(build),"--target","recompiled_program","--parallel","4"],out)
    report=guest/"process.json"
    drive_fixture([str(build/"recompiled_program.exe"),str(exe),"--root",str(guest),
                   "--allow-write","--report",str(report)],guest)
    run([str(build/"recompiled_program.exe"),str(exe),"--root",str(standard_guest),
         "--allow-write"],standard_guest)
    assert not (standard_guest/"applied.bin").exists()
    standard_original=(standard_native/"base.bin").read_bytes()
    standard_translated=(standard_guest/"base.bin").read_bytes()
    assert standard_original==standard_translated,(struct.unpack("<19I",standard_original),
                                                  struct.unpack("<19I",standard_translated))
    standard_fields=struct.unpack("<19I",standard_original)
    assert standard_fields[8:11]==(0,0,0xfffffffe),standard_fields
    assert physical_state()==physical_before
    host=struct.unpack("<19I",(native/"base.bin").read_bytes())
    translated=struct.unpack("<19I",(guest/"base.bin").read_bytes())
    assert host==translated,(host,translated)
    assert host[13:15]==(1,1) and (host[0],host[1])!=(host[15],host[16]),host
    simulation=struct.unpack("<26I",(guest/"applied.bin").read_bytes())
    expect=(0,1,host[15],host[16],host[15],host[16],host[17],host[18],
            1,host[17],host[15],host[16],0xfffffffc,host[8],1,1,1,0xfffffffe,
            0,1,2,host[11],host[12],host[4],host[5],0)
    assert simulation==expect,(simulation,expect)
    evidence=json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"]==0,evidence
    calls={row["symbol"]:(row["attempted"],row["completed"]) for row in evidence["api_dispatch_totals"]}
    assert calls["ChangeDisplaySettingsA"]==(9,9),calls
    print(f"19 native PE32 validation records matched; 26 simulated-mode observations verified ({host[0]}x{host[1]} -> {host[15]}x{host[16]} -> {host[4]}x{host[5]}).")
    print("Normal desktop CDS_TEST matched success and bad-mode results. Physical current and registry snapshots matched across every run.")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
