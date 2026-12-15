"""Join recorded indirect transfers to an immutable Win2Win graph export."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from compile_trace_profile import digest, file_sha256, uint32, write_json_atomic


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
    rows = trace.get('indirect_edges')
    if not isinstance(rows, list):
        raise ValueError('trace lacks indirect edge observations')
    manifest_path = graph / 'graph-manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if manifest.get('schema') != 'win2win.graph-export.v1' or manifest.get('diagnostics'):
        raise ValueError('expected a diagnostic-free graph export')
    images = {row['sha256']: (row['base'], row['size']) for row in manifest['images']}

    observations: Counter[tuple[str, int, int, str]] = Counter()
    for row in rows:
        sha = digest(row.get('image_sha256'), 'edge image SHA-256')
        if sha not in images:
            raise ValueError(f'edge image {sha} is missing from the graph')
        base, size = images[sha]
        source = uint32(row.get('source_rva'), 'source RVA')
        target = uint32(row.get('target_rva'), 'target RVA')
        count = row.get('count')
        kind = row.get('kind')
        if source >= size or target >= size:
            raise ValueError('indirect edge lies outside its image')
        if kind not in ('indirect-call', 'indirect-jump') or type(count) is not int or count <= 0:
            raise ValueError('indirect edge requires a branch kind and a positive count')
        observations[(sha, base + source, base + target, kind)] += count

    sources = {key[1] for key in observations}
    targets = {key[2] for key in observations}
    pcs = {pc for pc, in select_records(graph / 'pcs.u32le', struct.Struct('<I'), sources | targets)}
    edge_layout = struct.Struct('<III')
    edges = select_records(graph / 'edges.u32le', edge_layout, sources)
    switches = select_records(graph / 'switches.u32le', edge_layout, sources)
    # Graph-export v1 stores the kind IDs in the order in graph_export.cpp.
    call_ids = {4, 6, 8, 10, 12, 14}
    jump_ids = {5, 7, 9, 11, 13, 15, 16, 17}
    calls = {(src, dst) for src, dst, kind in edges if kind in call_ids}
    jumps = {(src, dst) for src, dst, kind in edges if kind in jump_ids}
    jumps.update((src, dst) for src, dst, _ in switches)

    results = []
    summary: Counter[str] = Counter()
    seeds: Counter[int] = Counter()
    for (sha, source, target, kind), count in sorted(observations.items()):
        if target not in pcs:
            seeds[target] += count
        represented = (source, target) in (calls if kind == 'indirect-call' else jumps)
        status = ('recorded_transfer' if represented else 'unindexed_target' if target not in pcs
                  else 'unindexed_source' if source not in pcs else 'unrecorded_transfer')
        summary[status] += 1
        results.append({'image_sha256': sha, 'source_va': source, 'target_va': target,
                        'kind': kind, 'count': count, 'source_indexed': source in pcs,
                        'target_indexed': target in pcs, 'status': status})

    return {'schema': 'win2win.trace-edge-audit.v1',
            'graph_sha256': {name: file_sha256(graph / name) for name in
                             ('graph-manifest.json', 'pcs.u32le', 'edges.u32le', 'switches.u32le')},
            'summary': dict(sorted(summary.items())), 'edges': results,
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
