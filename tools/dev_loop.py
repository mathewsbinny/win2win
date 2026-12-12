"""Incrementally regenerate, build, run, and summarize a Win2Win project."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid


STATE_NAME = '.win2win-generated-files.json'
PROFILE_SCHEMAS = {'win2win.runtime-profile.v1', 'winrecomp.runtime-profile.v1'}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def profile_seeds(path: Path, executable: Path) -> list[int]:
    profile = json.loads(path.read_text(encoding='utf-8'))
    if profile.get('schema') not in PROFILE_SCHEMAS:
        raise ValueError('unknown runtime profile schema')
    if profile.get('sha256') != sha256(executable):
        raise ValueError('profile/input SHA-256 mismatch; no addresses applied')
    seeds = profile.get('seeds')
    if not isinstance(seeds, list) or any(type(seed) is not int or not 0 <= seed <= 0xffffffff for seed in seeds):
        raise ValueError('profile seeds must be uint32 addresses')
    return sorted(set(seeds))


def generated_files(root: Path) -> set[str]:
    return {path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file()}


def sync_generated(staging: Path, destination: Path) -> dict[str, list[str]]:
    """Content-sync generated files and remove only files owned by the prior sync."""
    destination.mkdir(parents=True, exist_ok=True)
    state_path = destination / STATE_NAME
    old: set[str] = set()
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding='utf-8'))
        if state.get('schema') != 'win2win.generated-files.v1' or not isinstance(state.get('files'), list):
            raise ValueError(f'invalid generated-file state: {state_path}')
        old = set(state['files'])
    new = generated_files(staging)
    changed: list[str] = []
    unchanged: list[str] = []
    for relative in sorted(new):
        source = staging / Path(relative)
        target = destination / Path(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.is_file() and source.read_bytes() == target.read_bytes():
            unchanged.append(relative)
        else:
            shutil.copy2(source, target)
            changed.append(relative)
    removed: list[str] = []
    for relative in sorted(old - new):
        target = destination / Path(relative)
        if target.is_file():
            target.unlink()
            removed.append(relative)
    state = {'schema': 'win2win.generated-files.v1', 'files': sorted(new)}
    state_path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf-8')
    return {'changed': changed, 'unchanged': unchanged, 'removed': removed}


INLINE_SEED_LIMIT = 256


def generator_command(tool: Path, executable: Path, staging: Path, modules: list[Path],
                      seeds: list[int], maximum: int | None, hot_blocks: list[int],
                      trap_unsupported: bool, discover_object_tables: bool,
                      extra: list[str], seed_file: Path | None = None) -> list[str]:
    command = [str(tool), 'project', str(executable), str(staging)]
    for module in modules:
        command += ['--module', str(module)]
    if maximum is not None:
        command += ['--max-instructions', str(maximum)]
    if trap_unsupported:
        command.append('--trap-unsupported')
    if discover_object_tables:
        command.append('--discover-object-tables')
    if seed_file is not None:
        command += ['--seed-file', str(seed_file)]
    else:
        for seed in seeds:
            command += ['--seed', hex(seed)]
    for address in sorted(set(hot_blocks)):
        command += ['--hot-block', hex(address)]
    command += extra
    return command


def generate(tool: Path, executable: Path, profile: Path, project: Path,
             modules: list[Path], maximum: int | None, hot_blocks: list[int],
             trap_unsupported: bool = False, discover_object_tables: bool = False,
             extra: list[str] | None = None) -> dict[str, list[str]]:
    seeds = profile_seeds(profile, executable)
    project.parent.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    staging = project.parent / f'.{project.name}.staging-{token}'
    seed_file: Path | None = None
    if len(seeds) > INLINE_SEED_LIMIT:
        seed_file = project.parent / f'.{project.name}.seeds-{token}.txt'
        seed_file.write_text(''.join(f'{hex(seed)}\n' for seed in seeds), encoding='utf-8')
    command = generator_command(tool, executable, staging, modules, seeds, maximum,
                                hot_blocks, trap_unsupported, discover_object_tables,
                                extra or [], seed_file=seed_file)
    try:
        result = subprocess.run(command)
        if result.returncode:
            raise RuntimeError(f'generation failed with status {result.returncode}; live project was not changed')
        return sync_generated(staging, project)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
        if seed_file is not None and seed_file.exists():
            seed_file.unlink()


def configure(cmake: str, project: Path, build: Path, source: Path,
              generator: str, configuration: str, unity_build: bool | None = False) -> None:
    build.parent.mkdir(parents=True, exist_ok=True)
    command = [cmake, '-S', str(project), '-B', str(build),
               f'-DWIN2WIN_SOURCE={source}', f'-DCMAKE_BUILD_TYPE={configuration}',
               '-DBUILD_TESTING=OFF']
    if unity_build is not None:
        command.append(f'-DWIN2WIN_UNITY_BUILD={"ON" if unity_build else "OFF"}')
    if not (build / 'CMakeCache.txt').exists():
        command += ['-G', generator]
    subprocess.run(command, check=True)


def build_project(cmake: str, build: Path, configuration: str, jobs: int | None) -> Path:
    command = [cmake, '--build', str(build), '--config', configuration,
               '--target', 'recompiled_program']
    if jobs is not None:
        command += ['--parallel', str(jobs)]
    subprocess.run(command, check=True)
    ext = '.exe' if os.name == 'nt' else ''
    candidates = [build / f'recompiled_program{ext}', build / configuration / f'recompiled_program{ext}']
    for directory in (build, build / configuration):
        if directory.is_dir():
            for p in sorted(directory.glob(f'* Recompiled{ext}')):
                if p.is_file():
                    return p
    for executable in candidates:
        if executable.is_file():
            return executable
    raise RuntimeError('built runner not found: ' + ' or '.join(str(path) for path in candidates))


def summarize_report(report: dict) -> list[str]:
    process = report.get('process') or {}
    fault = report.get('fault') or {}
    lines = [f"stop: {report.get('error', 'clean exit' if process.get('exited') else 'unknown')}"]
    if fault:
        lines.append(f"fault: {fault.get('kind', 'unknown')} address=0x{fault.get('address', 0):08X} phase={fault.get('phase', 'unknown')}")
        if 'guest_pc' in fault:
            lines.append(f"guest: pc=0x{fault['guest_pc']:08X} thread={fault.get('thread_id', 0)}")
        if fault.get('active_api'):
            lines.append(f"active API: {fault['active_api']}")
    lines.append(f"work: instructions={process.get('native_instructions', 0)} APIs={process.get('api_calls', 0)} budget_left={process.get('budget_left', 0)}")
    missing = [row for row in process.get('dynamic_lookups', []) if row.get('status') != 'resolved']
    if missing:
        row = missing[-1]
        lines.append(f"missing lookup: {row.get('dll', '?')}!{row.get('symbol', '?')} ({row.get('status', '?')})")
    transfers = process.get('recent_transfers', [])
    for row in transfers[-3:]:
        result = f" -> {row.get('result')}" if row.get('completed') else ' (active)'
        lines.append(f"recent: T{row.get('thread_id', 0)} {row.get('api', '?')}{result}")
    return lines[:10]


def run_program(runner: Path, executable: Path, modules: list[Path], root: Path,
                report: Path, diagnostics_ms: int, budget: int,
                wait_budget_ms: int, extra: list[str]) -> int:
    report.parent.mkdir(parents=True, exist_ok=True)
    command = [str(runner), str(executable)]
    for module in modules:
        command += ['--module', str(module)]
    command += ['--root', str(root), '--report', str(report),
                '--diagnostics-ms', str(diagnostics_ms), '--budget', str(budget),
                '--wait-budget-ms', str(wait_budget_ms), *extra]
    result = subprocess.run(command)
    if report.is_file():
        for line in summarize_report(json.loads(report.read_text(encoding='utf-8'))):
            print(line)
    else:
        print(f'run stopped with status {result.returncode}; no report was written')
    return result.returncode


def number(value: str) -> int:
    result = int(value, 0)
    if not 0 <= result <= 0xffffffff:
        raise argparse.ArgumentTypeError('address must be uint32')
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool', type=Path)
    parser.add_argument('--exe', type=Path)
    parser.add_argument('--profile', type=Path)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--root', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--module', type=Path, action='append', default=[])
    parser.add_argument('--win2win-source', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--cmake', default='cmake')
    parser.add_argument('--generator', default='Ninja')
    parser.add_argument('--config', default='Release')
    parser.add_argument('--jobs', type=int)
    parser.add_argument('--max-instructions', type=int)
    parser.add_argument('--hot-block', type=number, action='append', default=[])
    parser.add_argument('--trap-unsupported', action='store_true')
    parser.add_argument('--discover-object-tables', action='store_true')
    parser.add_argument('--unity-build', action='store_true',
                        help='Enable CMake UNITY_BUILD for faster full rebuilds')
    parser.add_argument('--generator-arg', action='append', default=[])
    parser.add_argument('--diagnostics-ms', type=int, default=2000)
    parser.add_argument('--budget', type=int, default=1_000_000_000)
    parser.add_argument('--wait-budget-ms', type=int, default=60_000)
    parser.add_argument('--runner-arg', action='append', default=[])
    parser.add_argument('--reuse-generated', action='store_true',
                        help='Build an existing generated project without invoking Win2Win code generation')
    parser.add_argument('--skip-run', action='store_true')
    args = parser.parse_args()
    if not args.skip_run and not all((args.exe, args.root, args.report)):
        parser.error('--exe, --root and --report are required when running a project')
    modules = [path.resolve(strict=True) for path in args.module]
    executable = args.exe.resolve(strict=True) if args.exe else None
    project, build = args.project.resolve(), args.build.resolve()
    if args.reuse_generated:
        if not (project / 'CMakeLists.txt').is_file() or not (project / 'manifest.json').is_file():
            raise ValueError('--reuse-generated requires an existing generated project')
        if any((args.max_instructions is not None, args.hot_block, args.trap_unsupported,
                args.discover_object_tables, args.generator_arg)):
            parser.error('--reuse-generated cannot be used with code-generation options')
        print('generate: reused existing project')
    else:
        if not all((args.tool, executable, args.profile)):
            parser.error('--tool, --exe and --profile are required for code generation')
        changes = generate(args.tool.resolve(strict=True), executable, args.profile.resolve(strict=True),
                           project, modules, args.max_instructions, args.hot_block,
                           args.trap_unsupported, args.discover_object_tables, args.generator_arg)
        print(f"generate: {len(changes['changed'])} changed, {len(changes['unchanged'])} unchanged, {len(changes['removed'])} removed")
    unity_build = args.unity_build
    if args.reuse_generated and not args.unity_build:
        unity_build = None
    configure(args.cmake, project, build, args.win2win_source.resolve(strict=True), args.generator, args.config,
              unity_build=unity_build)
    runner = build_project(args.cmake, build, args.config, args.jobs)
    if args.skip_run:
        return 0
    return run_program(runner, executable, modules, args.root.resolve(strict=True),
                       args.report.resolve(), args.diagnostics_ms, args.budget,
                       args.wait_budget_ms, args.runner_arg)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'dev_loop: {error}', file=sys.stderr)
        raise SystemExit(1)
