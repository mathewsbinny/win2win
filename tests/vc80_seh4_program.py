"""Compare VC80 x86 Handler4 cookie, filter, and unwind behavior to generated x64."""
import json
from pathlib import Path
import struct
import subprocess

from crt_case_program import fixture_options, installed_vc80, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n_except_handler4_common\n", encoding="ascii")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:crt.def /machine:x86 /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB /MANIFEST:EMBED '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib libcmt.lib libvcruntime.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    cfg = out / "cfg.json"
    run([args.tool, "cfg", str(fixture), str(cfg)], out)
    edges = json.loads(cfg.read_text())["edges"]
    targets = {name: {e["to"] for e in edges if e["kind"] == name}
               for name in ("seh_filter_static", "seh_handler_static", "seh_finally_static",
                            "seh_registration_static", "seh_cookie_static")}
    assert list(map(len, targets.values())) == [2, 2, 1, 1, 1], targets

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
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "3"], out)
    exe = build / "recompiled_program.exe"
    report = translated / "process.json"
    run([str(exe), str(fixture), "--root", str(translated), "--allow-write", "--report", str(report)], out)
    expected, actual = [list(item[0] for item in struct.iter_unpack("<I", (path / "record.bin").read_bytes()))
                        for path in (native, translated)]
    assert expected == actual and len(expected) >= 62, (expected, actual)
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    for name, count in (("RaiseException", 3), ("_except_handler4_common", 6)):
        calls = [item for item in result["api_dispatch_totals"] if item["symbol"] == name]
        assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == count, calls
    print(f"Matched {len(expected)} observations across native VC80 and generated x64 Handler4 paths.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
