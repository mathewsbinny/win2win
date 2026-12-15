"""Compare native PE32 and generated x64 symbol module and FPO lookups."""
import json
from pathlib import Path
import shutil
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    lines = [f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64',
             "@if errorlevel 1 exit /b %errorlevel%"]
    for name, define in (("fixture", ""), ("alternate", "/DALTERNATE_FIXTURE")):
        lines.extend([
            f'@cl /nologo /O2 /Oy /Oi- /Zi /Fd:{name}-obj.pdb /arch:IA32 /GS- {define} '
            f'"{source}" /Fe:{name}.exe /link /NODEFAULTLIB /DEBUG:FULL /INCREMENTAL:NO /PDB:{name}.pdb '
            "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib dbghelp.lib libcmt.lib",
            "@if errorlevel 1 exit /b %errorlevel%",
        ])
    script.write_text("\n".join(lines) + "\n", encoding="ascii")
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native, translated, missing, mismatched = (
        out / folder for folder in ("native", "translated", "missing", "mismatched")
    )
    for folder in (native, translated, missing, mismatched):
        folder.mkdir(exist_ok=True)
        (folder / "record.bin").unlink(missing_ok=True)
    shutil.copyfile(out / "fixture.pdb", translated / "fixture.pdb")
    (missing / "fixture.pdb").unlink(missing_ok=True)
    shutil.copyfile(out / "alternate.pdb", mismatched / "fixture.pdb")
    run([str(fixture)], native)

    cfg = out / "cfg.json"
    run([args.tool, "cfg", str(fixture), str(cfg)], out)
    discovered = {edge["to"] for edge in json.loads(cfg.read_text())["edges"] if edge["kind"] == "dbghelp_enum_static"}
    assert len(discovered) == 2, discovered

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         "-DWIN2WIN_OUTPUT_NAME=recompiled_program",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = translated / "process.json"
    execute = [str(build / "recompiled_program.exe"), str(fixture), "--allow-write", "--root"]
    run(execute + [str(translated), "--report", str(report)], out)
    expected, actual = (struct.unpack("<41I", (folder / "record.bin").read_bytes()) for folder in (native, translated))
    assert expected == actual, [(i, hex(a), hex(b)) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    calls = {row["symbol"]: row for row in result["api_dispatch_totals"] if row["dll"] == "dbghelp.dll"}
    for symbol, count in (("EnumerateLoadedModules", 2), ("EnumerateLoadedModules64", 1),
                          ("SymInitialize", 3), ("SymCleanup", 3), ("SymGetModuleBase64", 4),
                          ("SymFunctionTableAccess64", 4)):
        assert calls[symbol]["attempted"] == calls[symbol]["completed"] == count, calls
    for folder in (missing, mismatched):
        (folder / "scope.flag").touch()
        run(execute + [str(folder)], out)
    print("Matched 41 native observations, including x86 FPO metadata from a matching local PDB.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
