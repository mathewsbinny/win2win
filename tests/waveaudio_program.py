"""Compare WinMM fixtures in native PE32 and generated x64 executables."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from crt_program import visual_studio


def run(command, cwd, allow_skip=False):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
    if allow_skip and result.returncode == 77:
        print("The required native WinMM endpoint is unavailable.")
        raise SystemExit(77)
    if result.returncode:
        raise RuntimeError(f"{command[0]} exited with {result.returncode}\n{result.stdout}\n{result.stderr}")


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--mode", choices=("playback", "capture", "loopback", "callbacks"), default="playback")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_name({
        "playback": "waveout_program.c",
        "capture": "wavein_program.c",
        "loopback": "waveaudio_loopback.c",
        "callbacks": "waveaudio_callbacks.c",
    }[args.mode])
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    build_script = out / "build-oracle.cmd"
    build_script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib winmm.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(build_script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], out, allow_skip=True)

    with TemporaryDirectory(prefix="waveaudio-", dir=out) as generated:
        project = Path(generated) / "project"
        build = project / "build"
        seeds = []
        if args.mode == "callbacks":
            symbol_map = (out / "fixture.map").read_text()
            window_proc = re.search(r"\b_waveform_window@16\s+([0-9a-fA-F]{8})\b", symbol_map)
            wave_proc = re.search(r"\b_waveform_callback@20\s+([0-9a-fA-F]{8})\b", symbol_map)
            if not window_proc or not wave_proc:
                raise RuntimeError("Missing callback address in fixture.map")
            seeds = ["--seed", "0x" + window_proc[1]]
            cfg = out / "cfg.json"
            run([args.tool, "cfg", str(fixture), str(cfg), *seeds], out)
            edgelist = json.loads(cfg.read_text())["edges"]
            assert any(edge["kind"] == "wave_callback_static" and edge["to"] == int(wave_proc[1], 16)
                       for edge in edgelist)
        run([args.tool, "project", str(fixture), str(project), *seeds], out)
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
             f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
        report = out / "process.json"
        run([str(build / f"{fixture.stem} Recompiled.exe"), str(fixture), "--root", str(out),
             "--budget", "100000", "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    dispatches = {row["symbol"]: row for row in evidence["api_dispatch_totals"]
                  if row["dll"] == "winmm.dll"}
    if args.mode in ("playback", "loopback"):
        for symbol in ("waveOutGetDevCapsA", "waveOutOpen", "waveOutPrepareHeader", "waveOutWrite",
                       "waveOutReset", "waveOutUnprepareHeader", "waveOutClose"):
            assert dispatches[symbol]["completed"], dispatches
    if args.mode == "callbacks":
        for symbol in ("waveOutOpen", "waveOutWrite", "waveOutUnprepareHeader", "waveOutClose"):
            assert dispatches[symbol]["completed"], dispatches
    if args.mode in ("capture", "loopback"):
        for symbol in ("waveInGetDevCapsA", "waveInOpen", "waveInPrepareHeader", "waveInAddBuffer",
                       "waveInStart", "waveInStop", "waveInUnprepareHeader", "waveInClose"):
            assert dispatches[symbol]["completed"], dispatches
    print(f"Original PE32 and generated x64 passed the WinMM {args.mode} fixture.")


if __name__ == "__main__":
    main()
