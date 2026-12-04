"""Compare native VC80 class exception copy, lifetime, and base adjustment to x64."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, installed_vc80, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve().with_suffix(".cpp")
    wrapper = source.with_name("vc80_cxx_class_wrappers.asm")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@ml /nologo /c /coff /safeseh /Fowrappers.obj "{wrapper}"\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /EHsc /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" wrappers.obj /Fe:fixture.exe /link /NODEFAULTLIB /MANIFEST:EMBED '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib libcmt.lib libvcruntime.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    cfg = out / "cfg.json"
    run([args.tool, "cfg", str(fixture), str(cfg)], out)
    edges = json.loads(cfg.read_text())["edges"]
    assert len({e["to"] for e in edges if e["kind"] == "cxx_catch_static"}) == 3

    native, translated = (out / folder for folder in ("native", "translated"))
    for directory in (native, translated):
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    run([str(fixture)], native)
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = translated / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    expected = (
        0x107,0x208,0x209,0x307,0x409,1,0x309,0x308,0x50,
        0x10c,0x20d,0x30c,0x40d,1,0x30d,0x51,
        0x520,0x621,0x720,0x821,4,0x721,0x52,
    )
    values = [struct.unpack(f"<{len(expected)}I", (path / "record.bin").read_bytes())
              for path in (native, translated)]
    assert values[0] == values[1] == expected, values
    trace = json.loads(report.read_text())
    assert trace["exited"] and trace["exit_code"] == 0
    for name, count in (("_CxxThrowException", 3), ("__CxxFrameHandler3", 9)):
        calls = [item for item in trace["api_dispatch_totals"] if item["symbol"] == name]
        assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == count, calls
    print(f"Matched {len(expected)} native VC80 class copy, destruction, and reference observations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
