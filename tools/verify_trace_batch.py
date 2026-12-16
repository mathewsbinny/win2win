"""Validate trace or relocation-backed RTTI candidates against a pinned graph."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys

from audit_trace_edges import GRAPH_FILES, audit, select_records
from compile_frida_trace import compile_traces
from compile_trace_profile import file_sha256, uint32, write_json_atomic
from seed_trial_cache import IsolationCache, content_hash, graph_digest, matches_batch, matches_trial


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


def trial_args(image: Path, modules: list[Path], graph: Path, out: Path,
               addresses: set[int], protected_filename: str) -> tuple[list[str], dict]:
    manifest = read_json(graph / 'graph-manifest.json')
    if manifest.get('schema') != 'win2win.graph-export.v1' or manifest.get('diagnostics'):
        raise ValueError('expected a diagnostic-free graph export')
    images = [file_sha256(path) for path in [image, *modules]]
    if images != [row['sha256'] for row in manifest['images']]:
        raise ValueError('supplied image and modules differ from the ordered pinned graph images')
    out.mkdir(parents=True, exist_ok=False)
    args = discovery_args(manifest['discovery'], out)
    for module in modules:
        args.extend(['--module', str(module)])
    protected = out / protected_filename
    write_addresses(protected, sorted(addresses))
    return (args + ['--baseline-graph', str(graph), '--preserve-baseline-layout',
                    '--protected-pc-file', str(protected)], manifest)


def verify_candidates(tool: Path, image: Path, out: Path, args: list[str],
                      manifest: dict, graph_hashes: dict[str, str], candidates: list[int], limit: int | None,
                      cache: IsolationCache | None, conflict_probes: int = 0,
                      audit_layout_control: bool = False) -> tuple[dict, int, list[dict]]:
    selected = candidates[:limit]
    input_sha = manifest['images'][0]['sha256']
    baseline_sha = graph_digest(graph_hashes)
    baseline_roots = set(manifest['discovery']['seeds'])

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

    def check_baseline() -> None:
        baseline, status = stage('baseline', 'win2win.baseline-graph-check.v1', '--baseline-only')
        if (status or baseline.get('matches') is not True
                or baseline.get('input_sha256') != input_sha
                or baseline.get('baseline_graph_sha256') != baseline_sha):
            raise ValueError('baseline check did not establish a match')

    def check_trial_receipt(name: str, result: dict, status: int, roots: set[int]) -> None:
        if not matches_batch(result, input_sha, baseline_sha, roots):
            raise ValueError(f'{name} does not match the pinned image, graph, layout mode, or requested roots')
        if result['accepted'] is not (status == 0):
            raise ValueError(f'{name} disagrees with the verifier exit status')

    def verify_combination(name: str, proposed: Path, roots: list[int]) -> bool:
        write_addresses(proposed, roots)
        result, status = stage(name, 'win2win.indirect-batch.v1', '--trial-seed-file', str(proposed))
        check_trial_receipt(name, result, status, baseline_roots.union(roots))
        return status == 0

    control = None
    if audit_layout_control:
        report_name = 'layout-control.json'
        ambient, status = stage('layout-control', 'win2win.indirect-batch.v1')
        check_trial_receipt('layout-control', ambient, status, baseline_roots)
        control = {'report': report_name, 'report_sha256': file_sha256(out / report_name),
                   'accepted': ambient['accepted'], 'address_sets': frontier_addresses(ambient)}

    report = {'selected': selected, 'deferred': candidates[len(selected):],
              'isolated_rejections': [], 'verified_seeds': []}
    if not selected:
        if control is None:
            check_baseline()
        else:
            report['layout_control'] = control | {'isolated_trial_deltas': []}
        report['status'] = 'no_candidates'
        return report, 0, []

    ready = cache.load(selected) if cache else {}
    pending = [root for root in selected if root not in ready]
    trials = out / 'trial-seeds.txt'
    write_addresses(trials, selected)
    fresh = []
    if pending:
        stage_name = 'isolation'
        if ready:
            stage_name = 'isolation-misses'
            trials = out / 'trial-seed-misses.txt'
            write_addresses(trials, pending)
        isolation, status = stage(stage_name, 'win2win.indirect-seed-isolation.v1',
                                  '--trial-seed-file', str(trials), '--isolate-trial-seeds')
        fresh = isolation['trials']
        by_root = {row['root']: row for row in fresh}
        if (len(fresh) != len(pending) or set(by_root) != set(pending)
                or isolation.get('input_sha256') != input_sha
                or isolation.get('baseline_graph_sha256') != baseline_sha
                or isolation.get('accepted') is not (status == 0)
                or any(not matches_trial(row, root, input_sha, baseline_sha, baseline_roots)
                       for root, row in by_root.items())
                or (status == 0) != all(row['report']['accepted'] for row in fresh)):
            raise ValueError('incomplete or inconsistent isolated trial results')
        ready.update(by_root)
    results = [ready[root] for root in sorted(ready)]
    accepted = [row['root'] for row in results if row['report']['accepted']]
    if cache and cache.activity['hits']:
        write_json_atomic(out / 'isolation.json', {
            'schema': 'win2win.indirect-seed-isolation.v1', 'input_sha256': input_sha,
            'baseline_graph_sha256': baseline_sha,
            'accepted': len(accepted) == len(selected), 'trials': results,
        })
    report['isolated_rejections'] = sorted(set(selected) - set(accepted))
    report['status'] = 'rejected'
    combined_passed = False
    held = []
    if accepted:
        combined_passed = verify_combination('combined', out / 'isolated-accepted-seeds.txt', accepted)
        if not combined_passed and conflict_probes and len(accepted) > 1:
            required = len(accepted) + 1  # One omission per root, plus a fresh remainder trial.
            conflict_report = {'probe_budget': conflict_probes, 'required_budget': required,
                               'omissions': [], 'held_roots': [], 'status': 'insufficient_budget'}
            report['combined_conflicts'] = conflict_report
            if conflict_probes >= required:
                passing_omissions = set()
                for root in accepted:
                    name = f'combined-without-{root:08x}'
                    subset = [candidate for candidate in accepted if candidate != root]
                    passes = verify_combination(name, out / f'{name}-seeds.txt', subset)
                    conflict_report['omissions'].append({'root': root, 'accepted': passes, 'report': f'{name}.json'})
                    if passes:
                        passing_omissions.add(root)
                remainder = [root for root in accepted if root not in passing_omissions]
                conflict_report['status'] = 'no_unambiguous_remainder'
                if len(passing_omissions) > 1 and remainder:
                    combined_passed = verify_combination('combined-remainder', out / 'combined-remainder-seeds.txt',
                                                          remainder)
                    conflict_report['status'] = 'remainder_verified' if combined_passed else 'remainder_rejected'
                    if combined_passed:
                        held = sorted(passing_omissions)
                        conflict_report['held_roots'] = held
                        accepted = remainder
    elif not pending and control is None:
        # Warm rejected entries still need a native check of this pinned baseline.
        check_baseline()

    if control is not None:
        report['layout_control'] = control | {
            'isolated_trial_deltas': [
                {'root': row['root'], 'address_deltas': compare_frontier(
                    control['address_sets'], frontier_addresses(row['report']))}
                for row in results
            ],
        }

    if cache:
        cache.finish(fresh)
        report['isolation_cache'] = cache.activity
    if combined_passed:
        write_addresses(out / 'verified-seeds.txt', accepted)
        report['verified_seeds'] = accepted
        remaining = report['isolated_rejections'] or held or report['deferred']
        report['status'] = 'partially_verified' if remaining else 'verified'
    return report, (0 if report['status'] == 'verified' else 3), results


def verify_batch(tool: Path, image: Path, modules: list[Path], trace: dict,
                 graph: Path, out: Path, limit: int | None,
                 cache_dir: Path | None = None, conflict_probes: int = 0,
                 audit_layout_control: bool = False) -> tuple[dict, int]:
    trace_audit = audit(trace, graph)
    if set(trace_audit['graph_sha256']) != set(GRAPH_FILES):
        raise ValueError('pinned baseline must have all six graph files')
    addresses = {row['va'] for row in trace_audit['targets']}
    addresses.update(row['source_va'] for row in trace_audit['edges'])
    args, manifest = trial_args(image, modules, graph, out, addresses, 'protected-trace-pcs.txt')
    write_json_atomic(out / 'trace-edge-audit.json', trace_audit)
    candidates = [row['va'] for row in trace_audit['candidates']]
    cache = (IsolationCache(cache_dir, tool, [image, *modules], graph, trace_audit['graph_sha256'],
                            manifest, addresses) if cache_dir and candidates else None)
    outcome, status, _ = verify_candidates(tool, image, out, args, manifest, trace_audit['graph_sha256'],
                                           candidates, limit, cache, conflict_probes, audit_layout_control)
    return ({'schema': 'win2win.trace-seed-batch.v1', 'graph_sha256': trace_audit['graph_sha256'],
             'edge_summary': trace_audit['summary'], 'target_count': len(trace_audit['targets']),
             'unrecorded_source_kinds': trace_audit['unrecorded_source_kinds']} | outcome, status)


def is_address(value: object) -> bool:
    return type(value) is int and 0 <= value <= 0xffffffff


def frontier_addresses(report: dict) -> dict[str, list[int]]:
    result = {}
    for name in ('unliftable_new_boundaries', 'new_open_sites'):
        values = report.get(name)
        if not isinstance(values, list) or any(not is_address(value) for value in values):
            raise ValueError(f'{name} must contain numeric uint32 addresses')
        if len(values) != len(set(values)):
            raise ValueError(f'{name} contains duplicate addresses')
        result[name] = sorted(values)
    return result


def compare_frontier(control: dict[str, list[int]], trial: dict[str, list[int]]) -> dict:
    result = {}
    for name, addresses in control.items():
        ambient = set(addresses)
        observed = set(trial[name])
        result[name] = {'shared_count': len(ambient & observed),
                        'control_only': sorted(ambient - observed),
                        'trial_only': sorted(observed - ambient)}
    return result


def summarize_vtable_trials(trials: list[dict]) -> dict:
    """Summarize evidence from checked trials without changing their decisions."""
    summaries = {}
    frontiers = {}
    for trial in trials:
        root = trial.get('root')
        if not is_address(root) or root in summaries:
            raise ValueError('trial evidence requires distinct numeric uint32 roots')
        report = trial['report']
        frontier = frontier_addresses(report)
        unliftable = frontier['unliftable_new_boundaries']
        new_open = frontier['new_open_sites']
        losses = report.get('lost_edge_details')
        lost_count = report.get('lost_edges')
        if (not isinstance(losses, list) or type(lost_count) is not int or
                lost_count != len(losses) or
                any(not isinstance(edge, dict) or not isinstance(edge.get('kind'), str)
                    or not edge['kind'] for edge in losses)):
            raise ValueError('trial evidence has inconsistent lost edge details')

        summary = {
            'root': root,
            'accepted': report['accepted'],
            'unliftable_new_boundary_count': len(unliftable),
            'new_open_site_count': len(new_open),
            'lost_edge_kinds': dict(sorted(Counter(edge['kind'] for edge in losses).items())),
            'downstream_frontier_sha256': None,
        }
        if unliftable or new_open:
            # These two sets identify a shared triage frontier. Per-root edge
            # losses and native acceptance remain separate evidence.
            key = content_hash([unliftable, new_open])
            summary['downstream_frontier_sha256'] = key
            group = frontiers.setdefault(key, {
                'sha256': key,
                'unliftable_new_boundary_count': len(unliftable),
                'new_open_site_count': len(new_open),
                'roots': [],
            })
            group['roots'].append(root)
        summaries[root] = summary

    shared = []
    for key, group in sorted(frontiers.items()):
        if len(group['roots']) > 1:
            group['roots'].sort()
            shared.append(group)
    return {
        'isolated_trial_evidence': [summaries[root] for root in sorted(summaries)],
        'shared_downstream_frontiers': shared,
    }


def verify_vtable_batch(tool: Path, image: Path, modules: list[Path], vtable_audit: dict,
                        graph: Path, out: Path, limit: int | None,
                        cache_dir: Path | None = None, conflict_probes: int = 0,
                        audit_layout_control: bool = False) -> tuple[dict, int]:
    if vtable_audit.get('schema') != 'win2win.relocated-vtable-audit.v1':
        raise ValueError('unsupported vtable audit schema')
    image_sha = file_sha256(image)
    if vtable_audit.get('image_sha256') != image_sha:
        raise ValueError('vtable audit does not describe the supplied primary image')
    graph_hashes = {name: file_sha256(graph / name) for name in GRAPH_FILES}
    source_pins = {'manifest': 'graph-manifest.json', 'pcs': 'pcs.u32le'}
    supplied_pins = vtable_audit['graph_sha256']
    if not isinstance(supplied_pins, dict):
        raise ValueError('vtable graph hashes must be an object')
    if 'ingress_provenance' in supplied_pins:
        source_pins['ingress_provenance'] = 'ingress-provenance.u32le'
    if any(supplied_pins.get(key) != graph_hashes[name] for key, name in source_pins.items()):
        raise ValueError('vtable audit does not describe the supplied graph')

    inventory = vtable_audit.get('target_references')
    if not isinstance(inventory, list):
        raise ValueError('vtable audit needs target_references from audit_relocated_vtables.py')
    primary = read_json(graph / 'graph-manifest.json')['images'][0]
    lo, hi = primary['base'], primary['base'] + primary['size']
    rows = {}
    rtti = set()
    for row in inventory:
        target = uint32(row['va'], 'vtable target')
        if target in rows or not isinstance(row['references'], list) or not row['references']:
            raise ValueError('vtable references must have one nonempty record per target')
        if not lo <= target < hi or any(
                not lo <= uint32(reference['slot_va'], 'vtable source slot') < hi
                for reference in row['references']):
            raise ValueError('vtable targets and reference slots must belong to the primary image')
        rows[target] = row
        if any(reference['kind'] == 'rtti_vtable_slot' for reference in row['references']):
            rtti.add(target)
    indexed = {pc for pc, in select_records(graph / 'pcs.u32le', struct.Struct('<I'), set(rows))}
    if any(row['indexed'] is not (va in indexed) for va, row in rows.items()):
        raise ValueError('vtable audit disagrees with pinned instruction boundaries')
    expected = sorted(rtti - indexed)
    candidates = sorted(uint32(row['va'], 'vtable candidate') for row in vtable_audit['candidates'])
    if candidates != expected:
        raise ValueError('vtable candidate list disagrees with unindexed RTTI references')

    # Matching hashes tie the receipt to the inputs. The local scan must
    # also agree on which PE slots support each target before trial staging.
    try:
        import pefile
        from audit_relocated_vtables import audit as audit_vtables
    except ImportError as error:
        raise ValueError('vtable verification requires pefile') from error
    try:
        checked_audit = audit_vtables(image, graph)
    except pefile.PEFormatError as error:
        raise ValueError(str(error)) from error
    checked_rows = {row['va']: row for row in checked_audit['target_references']}

    def slots(row: dict) -> list[tuple[int, str]]:
        return sorted((uint32(ref['slot_va'], 'vtable source slot'), ref['kind'])
                      for ref in row['references'])

    if rows.keys() != checked_rows.keys() or any(
            slots(row) != slots(checked_rows[target]) for target, row in rows.items()):
        raise ValueError('vtable references disagree with the pinned PE32 scan')
    rows = checked_rows

    args, manifest = trial_args(image, modules, graph, out, indexed, 'protected-vtable-pcs.txt')
    write_json_atomic(out / 'vtable-audit.json', checked_audit)
    cache = (IsolationCache(cache_dir, tool, [image, *modules], graph, graph_hashes, manifest, indexed)
             if cache_dir and candidates else None)
    outcome, status, trials = verify_candidates(tool, image, out, args, manifest, graph_hashes,
                                                candidates, limit, cache, conflict_probes, audit_layout_control)
    isolated = {row['root']: row['report'] for row in trials}
    verified = set(outcome['verified_seeds'])
    held = set(outcome.get('combined_conflicts', {}).get('held_roots', []))
    results = []
    for target, row in sorted(rows.items()):
        decision = dict(row)
        if target in indexed:
            decision['status'] = 'already_indexed'
        elif target not in rtti:
            decision['status'] = 'reference_only'
        elif target not in isolated:
            decision['status'] = 'deferred'
        elif target in verified:
            decision['status'] = 'verified'
        elif target in held:
            decision['status'] = 'combined_conflict'
        elif not isolated[target]['accepted']:
            conflicts = isolated[target].get('layout_conflicts', [])
            decision['status'] = 'layout_sensitive' if conflicts else 'isolated_rejected'
            decision['layout_conflict_count'] = len(conflicts)
            decision['unadmitted_trial_root'] = target in isolated[target]['unadmitted_trial_roots']
        else:
            decision['status'] = 'combined_rejected'
        results.append(decision)
    return ({'schema': 'win2win.vtable-seed-batch.v1', 'image_sha256': image_sha,
             'graph_sha256': graph_hashes, 'results': results} |
            outcome | summarize_vtable_trials(trials), status)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('tool', 'image', 'graph', 'out'):
        parser.add_argument(f'--{name}', required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--trace', type=Path)
    source.add_argument('--frida-input', type=Path, action='append')
    source.add_argument('--vtable-audit', type=Path)
    parser.add_argument('--module', type=Path, action='append', default=[])
    parser.add_argument('--limit', type=int)
    parser.add_argument('--audit-layout-control', action='store_true',
                        help='repeat the pinned layout scan with no new seeds and compare exact frontier addresses')
    parser.add_argument('--cache-dir', type=Path, help='reuse pinned isolated trial results')
    parser.add_argument('--combined-conflict-probes', type=int, default=0,
                        help='maximum extra native trials to isolate conflicts in an otherwise rejected batch')
    args = parser.parse_args()
    if args.combined_conflict_probes < 0:
        parser.error('--combined-conflict-probes cannot be negative')
    if args.limit is not None and args.limit < 1:
        parser.error('--limit must be positive')
    try:
        tool = args.tool.resolve(strict=True)
        if args.vtable_audit:
            report, status = verify_vtable_batch(tool, args.image, args.module, read_json(args.vtable_audit),
                                                 args.graph, args.out, args.limit, args.cache_dir,
                                                 args.combined_conflict_probes, args.audit_layout_control)
        else:
            trace = read_json(args.trace) if args.trace else compile_traces(args.image, args.frida_input)
            report, status = verify_batch(tool, args.image, args.module, trace, args.graph, args.out,
                                          args.limit, args.cache_dir, args.combined_conflict_probes,
                                          args.audit_layout_control)
        write_json_atomic(args.out / 'batch.json', report)
    except (OSError, ValueError, KeyError, TypeError, struct.error) as error:
        print(f'verify_trace_batch: {error}', file=sys.stderr)
        return 1
    print(f"{report['status']}: {len(report['verified_seeds'])} verified seeds, "
          f"{len(report['deferred'])} deferred")
    return status


if __name__ == '__main__':
    raise SystemExit(main())
