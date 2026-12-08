"""Native PE32 oracle and translated runtime check for small KERNEL32 bridges."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

SOURCE = r'''
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>

__declspec(noreturn) void entry(void) {
    FILETIME creation, exit_time, kernel, user;
    HANDLE process = GetCurrentProcess();
    if (MulDiv(5, 1, 2) != 3 || MulDiv(-5, 1, 2) != -3 ||
        MulDiv(0x7fffffff, 2, 1) != -1) ExitProcess(10);
    if (!GetProcessTimes(process, &creation, &exit_time, &kernel, &user) ||
        (!creation.dwLowDateTime && !creation.dwHighDateTime) ||
        exit_time.dwLowDateTime || exit_time.dwHighDateTime) ExitProcess(11);
    if (SleepEx(0, TRUE) != 0) ExitProcess(12);
    DWORD before = GetTickCount();
    DWORD multimedia = timeGetTime();
    DWORD clock_delta = multimedia - before;
    if (before < 1000 || (clock_delta > 1000 && clock_delta < 0xfffffc18u)) ExitProcess(18);
    Sleep(20);
    if (GetTickCount() - before < 1) ExitProcess(13);
    (void)SwitchToThread();
    if (IsDebuggerPresent()) ExitProcess(14);
    TIMECAPS caps;
    if (timeGetDevCaps(&caps, sizeof(caps)) != TIMERR_NOERROR ||
        !caps.wPeriodMin || caps.wPeriodMin > caps.wPeriodMax) ExitProcess(15);
    if (timeBeginPeriod(caps.wPeriodMin) != TIMERR_NOERROR) ExitProcess(16);
    if (timeBeginPeriod(caps.wPeriodMin) != TIMERR_NOERROR) ExitProcess(16);
    if (timeEndPeriod(caps.wPeriodMin) != TIMERR_NOERROR) ExitProcess(17);
    ExitProcess(42);
}
'''

BRIDGES = {
    'MulDiv', 'GetProcessTimes', 'Sleep', 'SleepEx',
    'SwitchToThread', 'IsDebuggerPresent'
}
EXPECTED_CALLS = {name: 1 for name in BRIDGES}
EXPECTED_CALLS['MulDiv'] = 3
WINMM_CALLS = {'timeGetTime': 1, 'timeGetDevCaps': 1, 'timeBeginPeriod': 2, 'timeEndPeriod': 1}

def run(command: list[str], *, expected: int = 0, timeout: int = 180,
        **kwargs) -> subprocess.CompletedProcess:
    result = subprocess.run(command, capture_output=True, text=True,
                            timeout=timeout, **kwargs)
    if result.returncode != expected:
        raise RuntimeError(
            f'command failed ({result.returncode}): {command}\n'
            f'{result.stdout}\n{result.stderr}')
    return result

def visual_studio() -> Path:
    existing = os.environ.get('VSINSTALLDIR')
    if existing:
        return Path(existing)
    vswhere = Path(os.environ['ProgramFiles(x86)'])/'Microsoft Visual Studio'/'Installer'/'vswhere.exe'
    result = run([str(vswhere), '-latest', '-products', '*', '-requires',
                  'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                  '-property', 'installationPath'])
    return Path(result.stdout.strip().splitlines()[0])

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--tool', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--cmake', type=Path, required=True)
    parser.add_argument('--ninja', type=Path, required=True)
    parser.add_argument('--cxx', type=Path, required=True)
    args = parser.parse_args()
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)

    source = args.out/'kernel_batch_x86.c'
    image = args.out/'kernel_batch_x86.exe'
    source.write_text(SOURCE, encoding='utf-8')
    devcmd = visual_studio()/'Common7'/'Tools'/'VsDevCmd.bat'
    command = args.out/'build-x86.cmd'
    command.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        '@if errorlevel 1 exit /b %errorlevel%\n'
        f'@cl /nologo /O1 /arch:IA32 /GS- /Zl "{source}" /Fe:"{image}" '
        '/link /nodefaultlib /entry:entry /subsystem:console kernel32.lib winmm.lib\n',
        encoding='utf-8')
    run(['cmd.exe', '/d', '/c', str(command)], cwd=args.out)
    run([str(image)], expected=42, cwd=args.out)

    imports = json.loads(run([str(args.tool), 'imports', str(image)]).stdout)
    imported = {row['symbol'] for row in imports['imports']
                if row['dll'].lower() == 'kernel32.dll'}
    if not BRIDGES.issubset(imported):
        raise RuntimeError(f'missing fixture imports: {sorted(BRIDGES-imported)}')
    imported_winmm = {row['symbol'] for row in imports['imports']
                      if row['dll'].lower() == 'winmm.dll'}
    if not WINMM_CALLS.keys() <= imported_winmm:
        raise RuntimeError(f'missing WinMM fixture imports: {sorted(WINMM_CALLS.keys()-imported_winmm)}')

    project = args.out/'project'
    if project.exists():
        shutil.rmtree(project)
    run([str(args.tool), 'project', str(image), str(project)])
    build = args.out/'build'
    run([str(args.cmake), '-S', str(project), '-B', str(build), '-G', 'Ninja',
         '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_TRY_COMPILE_CONFIGURATION=Release',
         f'-DWIN2WIN_SOURCE={args.source.resolve()}',
         f'-DCMAKE_CXX_COMPILER={args.cxx}',
         f'-DCMAKE_MAKE_PROGRAM={args.ninja}'])
    run([str(args.cmake), '--build', str(build), '--target',
         'recompiled_program', '--parallel', '4'])

    report_path = args.out/'runtime-report.json'
    executable = build/'recompiled_program.exe'
    run([str(executable), str(image), '--report', str(report_path)], expected=42)
    report = json.loads(report_path.read_text(encoding='utf-8'))
    totals = {(row['dll'].lower(), row['symbol']):
              (row['attempted'], row['completed'])
              for row in report['api_dispatch_totals']}
    for bridge, count in EXPECTED_CALLS.items():
        if totals.get(('kernel32.dll', bridge)) != (count, count):
            raise RuntimeError(f'bad translated dispatch for {bridge}: {totals}')
    for bridge, count in WINMM_CALLS.items():
        if totals.get(('winmm.dll', bridge)) != (count, count):
            raise RuntimeError(f'bad translated WinMM dispatch for {bridge}: {totals}')
    if not report['exited'] or report['exit_code'] != 42:
        raise RuntimeError(f'bad translated exit: {report}')
    print('Native PE32 oracle and translated kernel/WinMM fixture: passed')

if __name__ == '__main__':
    main()
