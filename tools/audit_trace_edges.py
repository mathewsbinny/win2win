"""Join recorded indirect transfers to an immutable Win2Win graph export."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from compile_trace_profile import TARGET_KINDS, digest, file_sha256, uint32, write_json_atomic


GRAPH_FILES = ('graph-manifest.json', 'pcs.u32le', 'edges.u32le', 'switches.u32le',
               'ingress.u32le', 'ingress-provenance.u32le')


def select_records(path: Path, layout: struct.Struct, sources: set[int]) -> set[tuple[int, ...]]:
    records = set()
    with path.open('rb') as stream:
        while block := stream.read(layout.size * 8192):
            for record in layout.iter_unpack(block):
                if record[0] in sources:
                    records.add(record)
    return records


def audit(trace: dict, graph: Path) -> dict:
    if trace.get('schema') != 'win2win.local-trace.v1':
        raise ValueError('unsupported trace schema')
    rows = trace.get('indirect_edges', [])
    target_rows = trace.get('indirect_targets', [])
    if not isinstance(rows, list) or not isinstance(target_rows, list):
        raise ValueError('trace observations must be arrays')
    if 'indirect_edges' not in trace and 'indirect_targets' not in trace:
        raise ValueError('trace lacks indirect observations')
    manifest_path = graph / 'graph-manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if manifest.get('schema') != 'win2win.graph-export.v1' or manifest.get('diagnostics'):
        raise ValueError('expected a diagnostic-free graph export')
    images = {row['sha256']: (row['base'], row['size']) for row in manifest['images']}

    def target_observation(row: dict) -> tuple[str, int, str, int]:
        if not isinstance(row, dict):
            raise ValueError('trace observation must be an object')
        sha = digest(row.get('image_sha256'), 'observation image SHA-256')
        if sha not in images:
            raise ValueError(f'observation image {sha} is missing from the graph')
        base, size = images[sha]
        target = uint32(row.get('target_rva'), 'target RVA')
        count = row.get('count', 1)
        kind = row.get('kind')
        if target >= size:
            raise ValueError('indirect target lies outside its image')
        if not isinstance(kind, str) or kind not in TARGET_KINDS or type(count) is not int or count <= 0:
            raise ValueError('indirect observation requires a valid kind and a positive count')
        return sha, base + target, kind, count

    target_counts: Counter[tuple[str, int, str]] = Counter()
    for row in target_rows:
        sha, target, kind, count = target_observation(row)
        target_counts[(sha, target, kind)] += count

    observations: Counter[tuple[str, int, int, str]] = Counter()
    paired_counts: Counter[tuple[str, int, str]] = Counter()
    for row in rows:
        sha, target, kind, count = target_observation(row)
        base, size = images[sha]
        source = uint32(row.get('source_rva'), 'source RVA')
        if source >= size or kind not in ('indirect-call', 'indirect-jump'):
            raise ValueError('indirect edge requires an in-image source and a branch kind')
        observations[(sha, base + source, target, kind)] += count
        paired_counts[(sha, target, kind)] += count

    sources = {key[1] for key in observations}
    # Target totals may already include the paired observations.
    combined_counts = target_counts | paired_counts
    target_pcs = {key[1] for key in combined_counts}
    pcs = {pc for pc, in select_records(graph / 'pcs.u32le', struct.Struct('<I'), sources | target_pcs)}
    edge_layout = struct.Struct('<III')
    edges = select_records(graph / 'edges.u32le', edge_layout, sources)
    switches = select_records(graph / 'switches.u32le', edge_layout, sources)
    # Graph-export v1 stores the kind IDs in the order in graph_export.cpp.
    call_ids = {4, 6, 8, 10, 12, 14}
    jump_ids = {5, 7, 9, 11, 13, 15, 16, 17}
    dynamic_ids = {'indirect-call': 20, 'indirect-jump': 21}
    dynamic_sources = {(src, kind) for src, _, kind in edges if kind in dynamic_ids.values()}
    calls = {(src, dst) for src, dst, kind in edges if kind in call_ids}
    jumps = {(src, dst) for src, dst, kind in edges if kind in jump_ids}
    jumps.update((src, dst) for src, dst, _ in switches)

    results = []
    summary: Counter[str] = Counter()
    unrecorded_source_kinds: Counter[str] = Counter()
    for (sha, source, target, kind), count in sorted(observations.items()):
        represented = (source, target) in (calls if kind == 'indirect-call' else jumps)
        status = ('recorded_transfer' if represented else 'unindexed_target' if target not in pcs
                  else 'unindexed_source' if source not in pcs else 'unrecorded_transfer')
        summary[status] += 1
        dynamic = (source, dynamic_ids[kind]) in dynamic_sources
        if status == 'unrecorded_transfer':
            unrecorded_source_kinds['matching_dynamic_edge' if dynamic else 'no_matching_dynamic_edge'] += 1
        results.append({'image_sha256': sha, 'source_va': source, 'target_va': target,
                        'kind': kind, 'count': count, 'source_indexed': source in pcs,
                        'target_indexed': target in pcs, 'source_has_dynamic_edge': dynamic, 'status': status})

    targets = [{'image_sha256': sha, 'va': va, 'kind': kind, 'count': count,
                'paired_count': paired_counts[(sha, va, kind)], 'indexed': va in pcs}
               for (sha, va, kind), count in sorted(combined_counts.items())]
    seeds: Counter[int] = Counter()
    for row in targets:
        if not row['indexed']:
            seeds[row['va']] += row['count']

    return {'schema': 'win2win.trace-edge-audit.v1',
            'graph_sha256': {name: file_sha256(graph / name) for name in
                             GRAPH_FILES if (graph / name).is_file()},
            'summary': dict(sorted(summary.items())), 'edges': results,
            'unrecorded_source_kinds': dict(sorted(unrecorded_source_kinds.items())),
            'targets': targets,
            'candidates': [{'va': va, 'observations': count}
                           for va, count in sorted(seeds.items(), key=lambda item: (-item[1], item[0]))]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('trace', 'graph', 'out'):
        parser.add_argument(f'--{name}', required=True, type=Path)
    args = parser.parse_args()
    try:
        trace = json.loads(args.trace.read_text(encoding='utf-8'))
        report = audit(trace, args.graph)
        write_json_atomic(args.out, report)
    except (OSError, ValueError, KeyError, struct.error) as exc:
        print(f'audit_trace_edges: {exc}', file=sys.stderr)
        return 1
    print(f"{len(report['edges'])} pairs, {len(report['candidates'])} target seed candidates")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
