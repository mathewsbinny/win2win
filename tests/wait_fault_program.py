"""Check the reported API and guest PC when an older worker wait faults."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from crt_program import visual_studio
from winsock_program import run


SOURCE = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static HANDLE ready, gate;

static DWORD WINAPI worker(void *unused) {
    (void)unused;
    if (!SetEvent(ready)) return 3;
    return WaitForSingleObject(gate, INFINITE);
}

static void CALLBACK wait_from_apc(ULONG_PTR parameter) {
    HANDLE handles[] = {gate, (HANDLE)parameter};
    WaitForMultipleObjects(2, handles, FALSE, INFINITE);
}

void probe(void) {
    ready = CreateEventA(0, 0, 0, 0);
    gate = CreateEventA(0, 0, 0, 0);
    HANDLE thread = CreateThread(0, 0, worker, 0, 0, 0);
    if (!ready || !gate || !thread || WaitForSingleObject(ready, INFINITE) != WAIT_OBJECT_0)
        ExitProcess(4);

    for (unsigned int i = 0; i < 12; ++i) SwitchToThread();
    Sleep(50);
    if (!QueueUserAPC(wait_from_apc, GetCurrentThread(), (ULONG_PTR)thread)) ExitProcess(6);
    SleepEx(0, TRUE);
    ExitProcess(5);
}
"""


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parents[1]
    (out / "fixture.c").write_text(SOURCE, encoding="ascii")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@cl /nologo /O1 /arch:IA32 /GS- fixture.c /link /NODEFAULTLIB "
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)

    report = out / "process.json"
    with TemporaryDirectory(prefix="fault-", dir=out) as generated:
        project = Path(generated) / "project"
        build = project / "build"
        run([args.tool, "project", str(out / "fixture.exe"), str(project)], out)
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={root}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
        result = subprocess.run(
            [str(build / "recompiled_program.exe"), str(out / "fixture.exe"),
             "--root", str(out), "--wait-budget-ms", "1000", "--report", str(report)],
            cwd=out, capture_output=True, text=True, timeout=30,
        )
        if result.returncode != 2:
            raise RuntimeError(f"Expected budget fault, got {result.returncode}\n{result.stderr}")
    evidence = json.loads(report.read_text())
    pending = [transfer for transfer in evidence["process"]["recent_transfers"]
               if not transfer["completed"]]
    worker, outer_callback, main_wait = pending
    assert outer_callback["api"] == "kernel32.dll!SleepEx", evidence
    fault = evidence["fault"]
    assert main_wait["api"] == "kernel32.dll!WaitForMultipleObjects", evidence
    assert main_wait["thread_id"] == 1 and worker["thread_id"] != 1, evidence
    assert main_wait["callback_depth"] == 1 and worker["callback_depth"] == 0, evidence
    assert "callback_depth" not in fault, evidence
    assert fault["kind"] == "budget" and fault["phase"] == "api-dispatch", evidence
    assert fault["active_api"] == worker["api"] == "kernel32.dll!WaitForSingleObject", evidence
    assert fault["thread_id"] == worker["thread_id"], evidence
    assert fault["transfer_sequence"] == worker["sequence"], evidence
    assert fault["guest_pc"] == fault["address"] == worker["pc"], evidence


if __name__ == "__main__":
    main()
