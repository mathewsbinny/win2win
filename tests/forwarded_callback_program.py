"""Recover authored x86 member callbacks through a bounded direct call chain."""
import json
from pathlib import Path
import re

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".asm")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@ml /nologo /c /coff /safeseh /Fofixture.obj "{source}"\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@link /nologo /machine:x86 /nodefaultlib /subsystem:console /entry:probe "
        "/brepro /out:fixture.exe /map:fixture.map fixture.obj kernel32.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], out)
    symbols = {name: int(address, 16) for name, address in
               re.findall(r"^\s*\w+:\w+\s+(_\w+)\s+([0-9a-fA-F]+)\s",
                          (out / "fixture.map").read_text(), re.MULTILINE)}
    good = {address for name, address in symbols.items() if name.startswith("_positive_")}
    bad = {address for name, address in symbols.items() if name.startswith("_negative_")}
    assert len(good) == 2 and len(bad) == 4, symbols
    path = out / "cfg.json"
    run([args.tool, "cfg", str(fixture), str(path)], out)
    result = json.loads(path.read_text())
    candidates = [edge for edge in result["edges"] if edge["kind"] == "forwarded_member_callback_static"]
    assert {edge["to"] for edge in candidates} == good and len(candidates) == 2, candidates
    indirects = {edge["from"] for edge in result["edges"] if edge["kind"] == "call_indirect"}
    assert all(edge["from"] in indirects and "store" in edge["detail"] for edge in candidates), candidates
    decoded = {instruction["address"] for instruction in result["instructions"]}
    assert good <= decoded and not (bad & decoded), (good, bad, candidates)

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(out), "--report", str(report)], out)
    trace = json.loads(report.read_text())
    assert trace["exited"] and trace["exit_code"] == 0, trace
    print("Recovered both authored callback paths, rejected four unrelated candidates, and matched native exit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
