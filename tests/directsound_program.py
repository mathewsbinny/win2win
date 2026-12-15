"""Compare DSOUND ordinal calls in an original PE32 and generated Windows x64."""
import json
from pathlib import Path
import re
import struct
import subprocess

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib dsound.lib dxguid.lib uuid.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    imports = out / "imports.json"
    run([args.tool, "imports", str(fixture), str(imports)], out)
    dsound = {row["symbol"]: row["support"] for row in json.loads(imports.read_text())["imports"]
              if row["dll"].lower() == "dsound.dll"}
    assert dsound == {"#1": "function", "#2": "function", "#9": "function"}, dsound
    wndproc = re.search(r"\b_DirectSoundFixtureWindow@16\s+([0-9A-Fa-f]{8})\b", (out / "fixture.map").read_text())
    if not wndproc:
        raise RuntimeError("Missing window procedure symbol in original PE32")
    cfg = out / "cfg.json"
    run([args.tool, "cfg", str(fixture), str(cfg), "--seed", "0x" + wndproc[1]], out)
    callbacks = {edge["to"] for edge in json.loads(cfg.read_text())["edges"]
                 if edge["kind"] == "directsound_enum_static"}
    assert len(callbacks) == 2, callbacks

    native = out / "native"
    translated = out / "translated"
    for folder in (native, translated):
        folder.mkdir(exist_ok=True)
        (folder / "directsound.bin").unlink(missing_ok=True)

    result = subprocess.run([str(fixture)], cwd=native, capture_output=True, timeout=20)
    if result.returncode == 77:
        print("Native DirectSound has no default rendering endpoint.")
        return 77
    if result.returncode != 0:
        raise RuntimeError(f"Native fixture exit {result.returncode}: {result.stdout!r} {result.stderr!r}")

    project = out / "project"
    refresh_project(args.tool, fixture, project, seeds=["--seed", "0x" + wndproc[1]])
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = translated / "process.json"
    run([str(build / f"{fixture.stem} Recompiled.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--profile-boundaries", "--report", str(report)], out)
    expected, actual = (list(struct.iter_unpack("<I", (base / "directsound.bin").read_bytes()))
                        for base in (native, translated))
    assert len(expected) == len(actual) and len(expected) >= 60, (len(expected), len(actual))
    assert expected == actual, [(i, hex(a[0]), hex(b[0])) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    runtime = json.loads(report.read_text())
    assert runtime["exited"] and runtime["exit_code"] == 0
    stats = {entry["symbol"]: (entry["attempted"], entry["completed"])
             for entry in runtime["api_dispatch_totals"] if entry["dll"] == "dsound.dll"}
    assert all(stats[key] == (count, count) for key, count in (("#1", 4), ("#2", 3), ("#9", 3))), stats
    boundaries = {row["api"]: row for row in runtime["boundary_profile"]}
    for symbol, to_guest, from_guest in (("Lock", 64, 0), ("Unlock", 0, 64)):
        row = boundaries[f"dsound.dll!IDirectSoundBuffer::{symbol}"]
        assert (row["calls"], row["payload_to_guest_bytes"], row["payload_from_guest_bytes"]) == (
            2, to_guest, from_guest), row
    print(f"DirectSound native PE32 and translated x64 matched {len(expected)} observations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
