"""Compare a scenario's ordered Win2Win runs with native trace and seed evidence."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from compile_seed_batch import image_rows
from compile_trace_profile import compile_profile, digest, uint32, write_json_atomic


def read_object(path: Path) -> dict:
    document = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(document, dict):
        raise ValueError(f'{path}: expected a JSON object')
    return document


def read_run(path: Path, expected_sha: str | None, *,
             allow_legacy: bool = False) -> tuple[dict, dict, str]:
    document = read_object(path)
    process = document.get('process', document)
    schemas = {'win2win.process.v1'}
    if allow_legacy:
        schemas.add('winrecomp.process.v1')
    if not isinstance(process, dict) or process.get('schema') not in schemas:
        raise ValueError(f'{path}: expected a Win2Win process report with image identity')
    sha = digest(process.get('input_sha256'), f'{path}: input_sha256')
    if expected_sha is not None and sha != expected_sha:
        raise ValueError(f'{path}: process/image SHA-256 mismatch')
    return document, process, sha


def address_context(va: int, images: list[dict]) -> dict:
    context = {'guest_va': va, 'guest_va_hex': f'0x{va:08X}'}
    for image in images:
        if image['base'] <= va < image['base'] + image['size']:
            context.update(image=image['name'], image_sha256=image['sha256'],
                           rva=va - image['base'])
            break
    return context


def native_targets(path: Path | None, image: Path | None,
                   modules: list[Path]) -> dict:
    targets: dict[tuple[str, int], Counter] = defaultdict(Counter)
    if path is not None:
        if image is None:
            raise ValueError('--original-trace requires --image')
        trace = read_object(path)
        compile_profile(trace, image, modules)
        for row in trace['indirect_targets']:
            targets[(row['image_sha256'], row['target_rva'])][row['kind']] += row.get('count', 1)
    return targets


def seed_results(paths: list[Path], sha: str) -> dict:
    results: dict[int, list[dict]] = defaultdict(list)
    for path in paths:
        report = read_object(path)
        if report.get('schema') != 'win2win.seed-batch-report.v1':
            raise ValueError(f'{path}: expected a seed batch report')
        if report.get('primary_sha256') != sha:
            raise ValueError(f'{path}: seed batch/image SHA-256 mismatch')
        rows = report.get('results')
        if not isinstance(rows, list):
            raise ValueError(f'{path}: expected a seed results list')
        for row in rows:
            if not isinstance(row, dict) or row.get('status') not in (
                    'accepted', 'already-present', 'rejected'):
                raise ValueError(f'{path}: invalid seed result')
            va = uint32(row.get('va'), f'{path}: seed va')
            image_sha = row.get('image_sha256')
            if image_sha is not None or row['status'] != 'rejected':
                digest(image_sha, f'{path}: seed image_sha256')
            results[va].append({'report': str(path), 'status': row['status'],
                                'image_sha256': image_sha, 'reasons': row.get('reasons', [])})
    return results


def first_blocker(document: dict, images: list[dict], targets: dict,
                  seeds: dict, has_trace: bool) -> dict | None:
    fault = document.get('fault')
    if fault is None:
        error = document.get('error')
        return {'kind': 'unstructured-error', 'error': error} if error else None
    if not isinstance(fault, dict) or fault.get('schema') != 'win2win.guest-fault.v1':
        raise ValueError('unknown guest fault schema')
    blocker = dict(fault)
    blocker['error'] = document.get('error')
    if fault.get('kind') == 'untranslated' and fault.get('phase') == 'execution':
        va = uint32(fault.get('guest_pc'), 'untranslated guest_pc')
        context = address_context(va, images)
        blocker['location'] = context
        image_sha = context.get('image_sha256')
        key = (image_sha, context.get('rva'))
        observations = targets.get(key, {})
        blocker['original_trace'] = {
            'state': ('unavailable' if not has_trace else 'unmapped' if image_sha is None
                      else 'observed' if observations else 'not_observed' if targets else 'empty'),
            'observations': dict(sorted(observations.items())),
        }
        blocker['seed_validation'] = [
            row for row in seeds.get(va, [])
            if row['image_sha256'] is None or row['image_sha256'] == image_sha
        ]
    return blocker


def compare(previous: dict | None, current: dict | None, process: dict) -> dict:
    if previous is None:
        return {'state': 'no_prior_blocker'}
    fields = ('kind', 'phase', 'address', 'guest_pc', 'active_api')
    if (current is not None and previous.get('schema') == current.get('schema')
            == 'win2win.guest-fault.v1' and previous.get('address') is not None
            and all(previous.get(field) == current.get(field) for field in fields)):
        return {'state': 'same_blocker'}
    location = previous.get('location')
    if location is not None:
        pc = location['guest_va']
        if current is not None and current.get('location', {}).get('guest_va') == pc:
            return {'state': 'same_blocker'}
        for hit in process.get('first_hits', []):
            if (isinstance(hit, dict) and hit.get('schema') == 'win2win.first-hit.v1'
                    and hit.get('guest_pc') == pc
                    and type(hit.get('next_guest_pc')) is int and hit['next_guest_pc'] != pc):
                return {'state': 'passed_previous_blocker', 'proof': 'completed_first_hit',
                        'event': hit}
        if (current is not None and current.get('phase') == 'execution'
                and current.get('previous_guest_pc') == pc and current.get('guest_pc') != pc):
            return {'state': 'passed_previous_blocker', 'proof': 'fault_predecessor',
                    'guest_pc': current.get('guest_pc'), 'thread_id': current.get('thread_id')}
    return {'state': 'different_blocker_unverified' if current is not None
            else 'no_reported_blocker_unverified'}


def build_ledger(scenario: str, reports: list[Path], image: Path | None = None,
                 modules: list[Path] | None = None, original_trace: Path | None = None,
                 seed_reports: list[Path] | None = None) -> dict:
    modules = modules or []
    seed_reports = seed_reports or []
    if image is None and (modules or seed_reports):
        raise ValueError('--module and --seed-report require --image')
    if not reports:
        raise ValueError('at least one process report is required')
    if len({path.resolve() for path in reports}) != len(reports):
        raise ValueError('each chronological report must be a distinct file')
    images = image_rows([image, *modules]) if image is not None else []
    sha = images[0]['sha256'] if images else None
    targets = native_targets(original_trace, image, modules)
    runs = []
    previous = None
    first_document, first_process, sha = read_run(reports[0], sha)
    seeds = seed_results(seed_reports, sha)
    for index, path in enumerate(reports):
        if index == 0:
            document, process = first_document, first_process
        else:
            document, process, _ = read_run(path, sha)
        blocker = first_blocker(document, images, targets, seeds, original_trace is not None)
        runs.append({
            'report': str(path), 'instruction_map_sha256': process.get('instruction_map_sha256'),
            'native_instructions': process.get('native_instructions'), 'first_blocker': blocker,
            'comparison': compare(previous, blocker, process) if runs else {'state': 'baseline'},
        })
        previous = blocker
    return {'schema': 'win2win.scenario-ledger.v1', 'scenario': scenario, 'input_sha256': sha,
            'original_trace': str(original_trace) if original_trace is not None else None,
            'original_trace_unique_locations': len(targets) if original_trace is not None else None,
            'seed_reports': [str(path) for path in seed_reports], 'runs': runs}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', required=True)
    parser.add_argument('--report', type=Path, action='append', required=True,
                        help='Process report, repeat in chronological order')
    parser.add_argument('--image', type=Path, help='Original primary PE32 image')
    parser.add_argument('--module', type=Path, action='append', default=[])
    parser.add_argument('--original-trace', type=Path, help='Neutral native trace JSON')
    parser.add_argument('--seed-report', type=Path, action='append', default=[])
    parser.add_argument('--out', type=Path, help='Write ledger JSON to this path')
    args = parser.parse_args()
    try:
        inputs = [*args.report, *args.module, *args.seed_report, args.image, args.original_trace]
        if args.out and args.out.resolve() in {p.resolve() for p in inputs if p is not None}:
            raise ValueError('--out must not overwrite an input')
        ledger = build_ledger(args.scenario, args.report, args.image, args.module,
                              args.original_trace, args.seed_report)
        if args.out:
            write_json_atomic(args.out, ledger)
        else:
            print(json.dumps(ledger, indent=2))
    except (OSError, ValueError) as error:
        print(f'scenario_ledger: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
