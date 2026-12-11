"""Run a Win2Win mod-map action and require a Ghidra completion receipt."""
from __future__ import annotations

import argparse
from pathlib import Path
import os
import subprocess
import sys
import tempfile


def run_headless(launcher: Path, project_dir: Path, project: str, program: str,
                 action: str, operands: list[str]) -> None:
    scripts = Path(__file__).resolve().parent / 'ghidra'
    project_dir = project_dir.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='win2win-ghidra-', dir=project_dir) as directory:
        receipt = Path(directory) / 'completed'
        command = [str(launcher.resolve(strict=True)), str(project_dir), project,
                   '-process', program, '-noanalysis', '-scriptPath', str(scripts),
                   '-postScript', 'Win2WinModMap.java', 'status-file', str(receipt), action, *operands]
        if os.name == 'nt' and launcher.suffix.lower() in ('.bat', '.cmd'):
            if any(any(char in argument for char in '%!&|<>^\r\n"') for argument in command):
                raise ValueError('Windows batch launcher arguments contain shell metacharacters')
        result = subprocess.run(command, check=False)
        if result.returncode:
            raise ValueError(f'Ghidra exited with status {result.returncode}')
        if not receipt.is_file() or receipt.read_text(encoding='utf-8').strip() != action:
            raise ValueError('Ghidra did not complete the Win2Win script; see the Ghidra output above')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--launcher', type=Path, required=True, help='Ghidra analyzeHeadless launcher')
    parser.add_argument('--project-dir', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--program', required=True, help='Exact program name in the Ghidra project')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('import').add_argument('file', type=Path)
    sub.add_parser('export').add_argument('file', type=Path)
    review = sub.add_parser('review')
    review.add_argument('rva', help='Hexadecimal module-relative address')
    review.add_argument('evidence')
    args = parser.parse_args()
    if args.program.startswith('-') or any(char in args.program for char in '*?[]'):
        parser.error('--program must be an exact name and must not start with a dash')
    operands = [args.rva, args.evidence] if args.action == 'review' else [str(args.file.resolve())]
    try:
        run_headless(args.launcher, args.project_dir, args.project, args.program, args.action, operands)
    except (OSError, ValueError) as error:
        print(f'run_ghidra_mod_map: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
