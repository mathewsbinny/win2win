"""Turn archived trace observations into a pinned, verified seed batch."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

from audit_trace_edges import GRAPH_FILES, audit
from compile_frida_trace import compile_traces
from compile_trace_profile import file_sha256, write_json_atomic


def read_json(path: Path) -> dict:
    document = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(document, dict):
        raise ValueError(f'expected a JSON object in {path}')
    return document


def write_addresses(path: Path, addresses: list[int]) -> None:
    path.write_text(''.join(f'{address:#010x}\n' for address in addresses), encoding='ascii')


def discovery_args(discovery: dict, out: Path) -> list[str]:
    args = ['--max-instructions', str(discovery['budget'])]
    if not discovery['image_roots']:
        args.extend(['--entry', hex(discovery['entry'])])
    for key, option in (('object_tables', '--discover-object-tables'),
                        ('data_tables', '--discover-data-tables'),
                        ('rtti', '--discover-rtti'), ('prologues', '--discover-prologues')):
        if discovery[key]:
            args.append(option)
    seeds = out / 'baseline-seeds.txt'
    write_addresses(seeds, discovery['seeds'])
    return args + ['--seed-file', str(seeds)]


def verify_batch(tool: Path, image: Path, modules: list[Path], trace: dict,
                 graph: Path, out: Path, limit: int | None) -> tuple[dict, int]:
    manifest = read_json(graph / 'graph-manifest.json')
    trace_audit = audit(trace, graph)
    if set(trace_audit['graph_sha256']) != set(GRAPH_FILES):
        raise ValueError('pinned baseline must have all six graph files')
    images = [file_sha256(path) for path in [image, *modules]]
    if images != [row['sha256'] for row in manifest['images']]:
        raise ValueError('supplied image and modules differ from the ordered pinned graph images')
    candidates = [row['va'] for row in trace_audit['candidates']]
    selected = candidates[:limit]
    out.mkdir(parents=True, exist_ok=False)
    write_json_atomic(out / 'trace-edge-audit.json', trace_audit)
    args = discovery_args(manifest['discovery'], out)
    for module in modules:
        args.extend(['--module', str(module)])
    protected = out / 'protected-trace-pcs.txt'
    addresses = {row['va'] for row in trace_audit['targets']}
    addresses.update(row['source_va'] for row in trace_audit['edges'])
    write_addresses(protected, sorted(addresses))
    args.extend(['--baseline-graph', str(graph), '--preserve-baseline-layout',
                 '--protected-pc-file', str(protected)])

    def stage(name: str, schema: str, *options: str) -> tuple[dict, int]:
        report = out / f'{name}.json'
        log = out / f'{name}.log'
        command = [str(tool), 'verify-indirect-batch', str(image), str(report), *args, *options]
        with log.open('wb') as stream:
            stream.write((json.dumps(command) + '\n').encode('utf-8'))
            stream.flush()
            status = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT).returncode
        if status not in (0, 3) or not report.is_file():
            raise ValueError(f'{name} failed with exit {status}. See {log}')
        result = read_json(report)
        if result.get('schema') != schema:
            raise ValueError(f'unexpected report schema in {report}')
        return result, status

    report = {'schema': 'win2win.trace-seed-batch.v1', 'graph_sha256': trace_audit['graph_sha256'],
              'edge_summary': trace_audit['summary'], 'target_count': len(trace_audit['targets']),
              'unrecorded_source_kinds': trace_audit['unrecorded_source_kinds'],
              'selected': selected, 'deferred': candidates[len(selected):],
              'isolated_rejections': [], 'verified_seeds': []}
    if not selected:
        baseline, status = stage('baseline', 'win2win.baseline-graph-check.v1', '--baseline-only')
        if status or baseline.get('matches') is not True:
            raise ValueError('baseline check did not establish a match')
        report['status'] = 'no_candidates'
        return report, 0

    trials = out / 'trial-seeds.txt'
    write_addresses(trials, selected)
    isolation, status = stage('isolation', 'win2win.indirect-seed-isolation.v1',
                              '--trial-seed-file', str(trials), '--isolate-trial-seeds')
    results = isolation['trials']
    by_root = {row['root']: row['report']['accepted'] for row in results}
    if (len(results) != len(selected) or set(by_root) != set(selected) or
            any(type(passed) is not bool for passed in by_root.values()) or
            (status == 0) != all(by_root.values())):
        raise ValueError('incomplete or inconsistent isolated trial results')
    accepted = sorted(root for root, passed in by_root.items() if passed)
    report['isolated_rejections'] = sorted(set(selected) - set(accepted))
    report['status'] = 'rejected'
    if accepted:
        proposed = out / 'isolated-accepted-seeds.txt'
        write_addresses(proposed, accepted)
        combined, status = stage('combined', 'win2win.indirect-batch.v1', '--trial-seed-file', str(proposed))
        if combined.get('accepted') is not (status == 0):
            raise ValueError('combined trial disagrees with the verifier exit status')
        if status == 0:
            write_addresses(out / 'verified-seeds.txt', accepted)
            report['verified_seeds'] = accepted
            report['status'] = 'partially_verified' if report['isolated_rejections'] else 'verified'
    return report, 0 if report['status'] == 'verified' else 3


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('tool', 'image', 'graph', 'out'):
        parser.add_argument(f'--{name}', required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--trace', type=Path)
    source.add_argument('--frida-input', type=Path, action='append')
    parser.add_argument('--module', type=Path, action='append', default=[])
    parser.add_argument('--limit', type=int)
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error('--limit must be positive')
    try:
        trace = read_json(args.trace) if args.trace else compile_traces(args.image, args.frida_input)
        report, status = verify_batch(args.tool.resolve(strict=True), args.image, args.module,
                                      trace, args.graph, args.out, args.limit)
        write_json_atomic(args.out / 'batch.json', report)
    except (OSError, ValueError, KeyError, TypeError, struct.error) as error:
        print(f'verify_trace_batch: {error}', file=sys.stderr)
        return 1
    print(f"{report['status']}: {len(report['verified_seeds'])} verified seeds, "
          f"{len(report['deferred'])} deferred")
    return status


if __name__ == '__main__':
    raise SystemExit(main())
