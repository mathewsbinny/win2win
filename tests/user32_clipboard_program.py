"""Exercise the guest-owned clipboard without opening the native clipboard."""
import argparse
import json
from pathlib import Path
import re

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


APIS = {"OpenClipboard", "CloseClipboard", "EmptyClipboard", "SetClipboardData"}


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-clipboard-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    map_text = (out / "fixture.map").read_text()
    seeds = []
    for callback in ("fixture_window@16", "contender@4", "thread_leaves_clipboard_open@4"):
        address = re.search(rf"\b_{callback}\s+([0-9a-fA-F]{{8}})\b", map_text)
        if not address:
            raise RuntimeError(f"Missing fixture callback {callback} in linker map")
        seeds.extend(("--seed", "0x" + address[1]))

    project = out / "project"
    refresh_project(args.tool, fixture, project, seeds=seeds)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    dispatches = {entry["symbol"]: entry for entry in evidence["api_dispatch_totals"]
                  if entry["dll"].lower() == "user32.dll" and entry["symbol"] in APIS}
    assert dispatches.keys() == APIS, dispatches
    assert all(entry["attempted"] == entry["completed"] for entry in dispatches.values()), dispatches
    print("Guest-local clipboard ownership, transfer, replacement and thread cleanup passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
