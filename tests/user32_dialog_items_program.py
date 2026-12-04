"""Compare offscreen dialog-item operations in native PE32 and generated x64."""
import argparse
import json
from pathlib import Path
import re

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


APIS = {"GetDlgItem", "GetDlgItemTextA", "GetDlgItemTextW", "SetDlgItemTextA"}


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-dialog-item-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    callback = re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b", (out / "fixture.map").read_text())
    if not callback:
        raise RuntimeError("Missing window procedure in the original x86 fixture")

    native = out / "native"
    native.mkdir(exist_ok=True)
    run([str(fixture)], native)
    project = out / "project"
    refresh_project(args.tool, fixture, project, seeds=["--seed", "0x" + callback[1]])
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)

    translated = out / "translated"
    translated.mkdir(exist_ok=True)
    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], translated)
    assert (native / "dialog-items.bin").read_bytes() == (translated / "dialog-items.bin").read_bytes()
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    entries = {row["symbol"]: row for row in evidence["api_dispatch_totals"]
               if row["dll"].lower() == "user32.dll" and row["symbol"] in APIS}
    assert set(entries) == APIS and all(row["attempted"] == row["completed"] for row in entries.values()), entries
    print("Native and translated dialog-item lookup, notification and text records match.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
