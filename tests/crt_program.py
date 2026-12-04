"""Native Windows x86 oracle for the supported MSVCR80 sprintf subset."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import struct
import subprocess

SOURCE = r'''
#include <stdio.h>
#include <string.h>
int main(void) {
    char output[256] = {0};
    char exact[3] = {'a','b','c'};
    const char *word = "alphabet";
    int first = sprintf(output, "%s:%+06d:%#x:%-5.3s:%*.*u:%%", word, -12, 0x2a, word, 7, 4, 23u);
    if (first != 36 || memcmp(output, "alphabet:-00012:0x2a:alp  :   0023:%", 37)) return 10;
    if (fwrite(&first, 1, 4, stdout) != 4 || fwrite(output, 1, (size_t)first + 1, stdout) != (size_t)first + 1) return 11;
    int second = sprintf(output, "%.3s|%hhd|%hhu|%hd|%hu", exact, 0x1ff, 0x1ff, 0x18001, 0x18001);
    if (second != 23 || memcmp(output, "abc|-1|255|-32767|32769", 24)) return 12;
    if (fwrite(&second, 1, 4, stdout) != 4 || fwrite(output, 1, (size_t)second + 1, stdout) != (size_t)second + 1) return 13;
    return 0;
}
'''

def visual_studio() -> Path:
    existing = os.environ.get('VSINSTALLDIR')
    if existing:
        return Path(existing)
    vswhere = Path(os.environ['ProgramFiles(x86)'])/'Microsoft Visual Studio'/'Installer'/'vswhere.exe'
    result = subprocess.run([str(vswhere), '-latest', '-products', '*',
        '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath'],
        check=True, capture_output=True, text=True)
    return Path(result.stdout.strip().splitlines()[0])

def main() -> None:
    parser=argparse.ArgumentParser()
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args();args.out=args.out.resolve();args.out.mkdir(parents=True,exist_ok=True)
    source=args.out/'crt_sprintf_x86.c';executable=args.out/'crt_sprintf_x86.exe';source.write_text(SOURCE)
    devcmd=visual_studio()/'Common7'/'Tools'/'VsDevCmd.bat'
    command=args.out/'build-oracle.cmd'
    command.write_text(f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n@if errorlevel 1 exit /b %errorlevel%\n@cl /nologo /O2 /MT "{source}" /Fe:"{executable}"\n')
    built=subprocess.run(['cmd.exe','/d','/c',str(command)],cwd=args.out,capture_output=True,text=True,timeout=120)
    if built.returncode: raise RuntimeError(f'x86 oracle build failed\n{built.stdout}\n{built.stderr}')
    run=subprocess.run([str(executable)],cwd=args.out,capture_output=True,timeout=30)
    if run.returncode: raise RuntimeError(f'x86 oracle failed with {run.returncode}: {run.stderr!r}')
    first=b'alphabet:-00012:0x2a:alp  :   0023:%\0'
    second=b'abc|-1|255|-32767|32769\0'
    expected=struct.pack('<I',len(first)-1)+first+struct.pack('<I',len(second)-1)+second
    if run.stdout!=expected: raise RuntimeError(f'x86 sprintf bytes differ: {run.stdout!r}')
    print('Native Windows x86 sprintf output, return values, precision boundary: passed')

if __name__=='__main__': main()
