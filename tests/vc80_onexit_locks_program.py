"""Compare DLL callback tables, CRT locking, and the debugger hook to native VC80."""
import argparse
import json
from pathlib import Path
import struct

from crt_case_program import installed_vc80, refresh_project
from crt_program import visual_studio
from winsock_program import run


SYMBOLS = {"__dllonexit", "_lock", "_unlock", "_crt_debugger_hook"}


def build(args, out, source, version):
    out.mkdir(parents=True, exist_ok=True)
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /MANIFEST:EMBED /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    target = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(target), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(target), "--target", "recompiled_program", "--parallel", "3"], out)
    return fixture, target / "recompiled_program.exe"


def translated(binary, fixture, root, report, *args):
    return [str(binary), str(fixture), "--root", str(root), "--allow-write",
            "--report", str(report), *args]


def verify_dispatch(path, symbols, code):
    trace = json.loads(path.read_text())
    assert (trace["exited"], trace["exit_code"]) == (True, code), trace
    counts = {row["symbol"]: row for row in trace["api_dispatch_totals"]
              if row["dll"].lower() == "msvcr80.dll" and row["symbol"] in symbols}
    assert set(counts) == symbols and all(
        row["completed"] == row["attempted"] and row["completed"] > 0
        for row in counts.values()), counts


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve()
    out = Path(args.out).resolve()
    native, guest = (out / mode for mode in ("native", "translated"))
    for directory in (native, guest):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    fixture, binary = build(args, out / "fixture", source.with_suffix(".c"), version)
    run([str(fixture)], native)
    report = guest / "process.json"
    run(translated(binary, fixture, guest, report), guest)
    reference, observed = [struct.unpack("<31I", (d / "record.bin").read_bytes()) for d in (native, guest)]
    expected = (1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 4, 0, 321, 0, 0, 258, 258, 0, 27,
                1, 0, 258, 1, 0, 28, 2, 1, 1, 1, 1, 81)
    assert reference == observed == expected, (reference, observed, expected)
    verify_dispatch(report, SYMBOLS, 0)
    trace = json.loads(report.read_text())
    totals = {row["symbol"]: row["completed"] for row in trace["api_dispatch_totals"]
              if row["dll"].lower() == "msvcr80.dll" and row["symbol"] in SYMBOLS}
    assert totals == {"__dllonexit": 6, "_lock": 6, "_unlock": 6, "_crt_debugger_hook": 3}, totals
    tail = trace["recent_transfers"]
    pending_append = next(row for row in tail
                          if row["api"] == "msvcr80.dll!__dllonexit" and row["thread_id"] != 1)
    main_release = next(row for row in tail if row["api"] == "msvcr80.dll!_unlock"
                        and row["thread_id"] == 1 and row["arguments"][0] == 8)
    assert pending_append["completed"] and pending_append["sequence"] < main_release["sequence"]
    hook_calls = [row for row in tail if row["api"] == "msvcr80.dll!_crt_debugger_hook"]
    assert [row["arguments"][0] for row in hook_calls] == [0, 1, 0xffffffff]
    assert all(row["result"] == 0x12345678 and row["last_error"] == 81 for row in hook_calls)
    print("Matched 31 native VC80 DLL on-exit, recursive lock, and debugger hook records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
