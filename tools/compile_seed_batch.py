"""Validate isolated candidate entries and compile a proposed runtime profile."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

import compile_trace_profile as trace_profile


def address(value: object) -> int:
    if type(value) is int:
        result = value
    elif isinstance(value, str):
        result = int(value, 0)
    else:
        raise ValueError('candidate address must be an integer or numeric string')
    if not 0 <= result <= 0xffffffff:
        raise ValueError('candidate address must be uint32')
    return result


def candidates(path: Path, expected_image_sha256: str | None = None) -> list[dict]:
    text = path.read_text(encoding='utf-8')
    if path.suffix.lower() == '.jsonl':
        return missed_edge_candidates(text, path, expected_image_sha256)
    if path.suffix.lower() == '.json':
        document = json.loads(text)
        rows = document.get('candidates') if isinstance(document, dict) else document
        if not isinstance(rows, list):
            raise ValueError('candidate JSON must be a list or an object with a candidates list')
        result = []
        for row in rows:
            if isinstance(row, dict):
                item = dict(row); item['va'] = address(item.get('va'))
                for field in ('cfg', 'coverage'):
                    if item.get(field) and not Path(item[field]).is_absolute():
                        item[field] = str((path.parent / item[field]).resolve())
            else:
                item = {'va': address(row)}
            result.append(item)
        return result
    result = []
    for number, line in enumerate(text.splitlines(), 1):
        value = line.split('#', 1)[0].strip()
        if value:
            try:
                result.append({'va': address(value)})
            except ValueError as error:
                raise ValueError(f'{path}:{number}: {error}') from error
    return result


def missed_edge_candidates(text: str, path: Path, expected_image_sha256: str | None) -> list[dict]:
    predecessors: dict[int, set[int | None]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get('schema') != 'win2win.missed-edge.v1':
                raise ValueError('expected win2win.missed-edge.v1 record')
            if 'input_sha256' in row:
                digest = row['input_sha256']
                if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
                    raise ValueError('invalid missed-edge input SHA-256')
                if expected_image_sha256 is not None and digest != expected_image_sha256:
                    raise ValueError('missed-edge input SHA-256 mismatch')
            target, source = row.get('target_guest_pc'), row.get('previous_guest_pc')
            if type(target) is not int or 'previous_guest_pc' not in row:
                raise ValueError('missing or invalid target_guest_pc or previous_guest_pc')
            if source is not None and type(source) is not int:
                raise ValueError('previous_guest_pc must be uint32 or null')
            predecessors.setdefault(address(target), set()).add(None if source is None else address(source))
        except ValueError as error:
            raise ValueError(f'{path}:{number}: {error}') from error
    return [
        {'va': target, 'observed_previous_guest_pcs': sorted(pc for pc in sources if pc is not None),
         'observed_without_previous_guest_pc': None in sources}
        for target, sources in sorted(predecessors.items())
    ]


def image_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for path in paths:
        base, size = trace_profile.pe32_image_layout(path)
        rows.append({'path': path, 'name': path.name, 'sha256': trace_profile.file_sha256(path),
                     'base': base, 'size': size})
    unique = []
    seen_identity: set[tuple[str, int, int]] = set()
    names: dict[str, str] = {}
    for row in rows:
        identity = (row['sha256'], row['base'], row['size'])
        if identity in seen_identity:
            continue
        seen_identity.add(identity)
        folded = row['name'].casefold()
        if folded in names and names[folded] != row['sha256']:
            raise ValueError(f"ambiguous module name: {row['name']}")
        names[folded] = row['sha256']
        unique.append(row)
    ordered = sorted(unique, key=lambda row: (row['base'], row['size'], row['name'].casefold()))
    for left, right in zip(ordered, ordered[1:]):
        if right['base'] < left['base'] + left['size']:
            raise ValueError(f"overlapping preferred image ranges: {left['name']} and {right['name']}")
    return unique


def owner(images: list[dict], va: int) -> dict:
    matches = [row for row in images if row['base'] <= va < row['base'] + row['size']]
    if len(matches) != 1:
        raise ValueError('candidate belongs to no image' if not matches else 'candidate image range is ambiguous')
    return matches[0]


def evidence_paths(row: dict, evidence_dir: Path) -> tuple[Path, Path]:
    stem = f"{row['va']:08x}"
    return (Path(row['cfg']) if row.get('cfg') else evidence_dir / f'{stem}.cfg.json',
            Path(row['coverage']) if row.get('coverage') else evidence_dir / f'{stem}.coverage.json')


def run_evidence(tool: Path, image: Path, va: int, maximum: int,
                 cfg: Path, coverage: Path) -> list[dict]:
    cfg.parent.mkdir(parents=True, exist_ok=True); coverage.parent.mkdir(parents=True, exist_ok=True)
    commands = []
    for command, output in (('cfg', cfg), ('coverage', coverage)):
        output.unlink(missing_ok=True)
        invocation = [str(tool), command, str(image), str(output), '--entry', hex(va),
                      '--max-instructions', str(maximum)]
        result = subprocess.run(invocation)
        commands.append({'command': command, 'status': result.returncode})
    return commands


def validate(va: int, image: dict, cfg: dict, coverage: dict) -> list[str]:
    if not isinstance(cfg, dict) or not isinstance(coverage, dict):
        raise ValueError('CFG and coverage evidence must be JSON objects')
    reasons = []
    if cfg.get('schema') != 'win2win.cfg.v1': reasons.append('unknown CFG schema')
    if coverage.get('schema') != 'win2win.coverage.v1': reasons.append('unknown coverage schema')
    if cfg.get('budget_exhausted'): reasons.append('CFG budget exhausted')
    if coverage.get('budget_exhausted'): reasons.append('coverage budget exhausted')
    if cfg.get('diagnostics'): reasons.append('CFG discovery diagnostics')
    if coverage.get('discovery_diagnostics'): reasons.append('coverage discovery diagnostics')
    if coverage.get('unsupported_forms'): reasons.append('unsupported instruction forms')
    cfg_image = cfg.get('image')
    if isinstance(cfg_image, dict) and (cfg_image.get('image_base') != image['base'] or
                                       cfg_image.get('image_size') != image['size']):
        reasons.append('CFG image layout mismatch')
    if 'images' in coverage:
        coverage_images = coverage['images']
        if not isinstance(coverage_images, list) or not any(
                isinstance(row, dict) and row.get('input_sha256') == image['sha256'] and
                row.get('base') == image['base'] and row.get('size') == image['size']
                for row in coverage_images):
            reasons.append('coverage image identity mismatch')
    if any('entry' in report and report['entry'] != va for report in (cfg, coverage)):
        reasons.append('isolated entry mismatch')
    instructions = cfg.get('instructions')
    if not isinstance(instructions, list):
        instructions = []
    if not any(isinstance(row, dict) and type(row.get('address')) is int and row['address'] == va
               for row in instructions):
        reasons.append('candidate entry was not admitted')
    count = coverage.get('admitted_instructions')
    supported = coverage.get('supported_instruction_forms')
    if type(count) is not int or count <= 0 or type(supported) is not int or not 0 <= supported <= count:
        reasons.append('invalid coverage instruction counts')
    else:
        if count != len(instructions):
            reasons.append('CFG and coverage instruction counts differ')
        if supported != count:
            reasons.append('not every admitted instruction is supported')
    return reasons


def compile_batch(primary: Path, modules: list[Path], rows: list[dict], profile: dict,
                  evidence_dir: Path, tool: Path | None, maximum: int) -> tuple[dict, dict]:
    images = image_rows([primary, *modules])
    primary_sha = images[0]['sha256']
    if profile.get('schema') not in ('win2win.runtime-profile.v1', 'winrecomp.runtime-profile.v1'):
        raise ValueError('unknown runtime profile schema')
    if profile.get('sha256') != primary_sha:
        raise ValueError('profile/input SHA-256 mismatch')
    old = profile.get('seeds')
    if not isinstance(old, list) or any(type(seed) is not int or not 0 <= seed <= 0xffffffff for seed in old):
        raise ValueError('profile seeds must be uint32 addresses')
    existing = set(old); accepted: set[int] = set(); results = []
    unique = {}
    for row in rows:
        previous = unique.get(row['va'])
        if previous is not None and previous != row:
            raise ValueError(f"conflicting duplicate candidate: 0x{row['va']:08X}")
        unique[row['va']] = row
    for va, row in sorted(unique.items()):
        result = {'va': va, 'va_hex': f'0x{va:08X}'}
        for field in ('observed_previous_guest_pcs', 'observed_without_previous_guest_pc'):
            if field in row:
                result[field] = row[field]
        try:
            image = owner(images, va)
            result.update(image=image['name'], image_sha256=image['sha256'])
            if va in existing:
                result['status'] = 'already-present'; results.append(result); continue
            cfg_path, coverage_path = evidence_paths(row, evidence_dir)
            commands = run_evidence(tool, image['path'], va, maximum, cfg_path, coverage_path) if tool else []
            result['commands'] = commands
            if not cfg_path.is_file() or not coverage_path.is_file():
                raise ValueError('isolated CFG/coverage evidence is missing')
            cfg = json.loads(cfg_path.read_text(encoding='utf-8'))
            coverage = json.loads(coverage_path.read_text(encoding='utf-8'))
            reasons = validate(va, image, cfg, coverage)
            result.update(cfg=str(cfg_path), coverage=str(coverage_path), reasons=reasons)
            if reasons or any(command['status'] for command in commands):
                result['status'] = 'rejected'
            else:
                result['status'] = 'accepted'; accepted.add(va)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            result.update(status='rejected', reasons=[str(error)])
        results.append(result)
    proposed = {'schema': 'win2win.runtime-profile.v1', 'sha256': primary_sha,
                'seeds': sorted(existing | accepted)}
    report = {'schema': 'win2win.seed-batch-report.v1', 'primary_sha256': primary_sha,
              'existing_seed_count': len(existing), 'candidate_count': len(unique),
              'accepted_count': len(accepted),
              'already_present_count': sum(row['status'] == 'already-present' for row in results),
              'rejected_count': sum(row['status'] == 'rejected' for row in results),
              'proposed_seed_count': len(proposed['seeds']), 'results': results}
    return proposed, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--module', type=Path, action='append', default=[])
    parser.add_argument('--candidates', type=Path, required=True)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--evidence-dir', type=Path, required=True)
    parser.add_argument('--tool', type=Path)
    parser.add_argument('--max-instructions', type=int, default=100000)
    parser.add_argument('--out-profile', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.max_instructions <= 0: parser.error('--max-instructions must be positive')
    primary = args.image.resolve(strict=True); modules = [path.resolve(strict=True) for path in args.module]
    tool = args.tool.resolve(strict=True) if args.tool else None
    profile = json.loads(args.profile.resolve(strict=True).read_text(encoding='utf-8'))
    rows = candidates(args.candidates.resolve(strict=True), profile.get('sha256'))
    proposed, report = compile_batch(primary, modules, rows, profile, args.evidence_dir.resolve(),
                                     tool, args.max_instructions)
    for path, document in ((args.out_profile, proposed), (args.report, report)):
        path.parent.mkdir(parents=True, exist_ok=True)
        trace_profile.write_json_atomic(path, document)
    print(f"seed batch: {report['accepted_count']} accepted, {report['already_present_count']} already present, {report['rejected_count']} rejected")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f'compile_seed_batch: {error}', file=sys.stderr)
        raise SystemExit(1)
