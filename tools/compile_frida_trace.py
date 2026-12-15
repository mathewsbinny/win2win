"""Compile Win2Win's local Frida JSONL captures into the neutral trace schema."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import compile_trace_profile as trace_profile


def compile_traces(image: Path, inputs: list[Path]) -> dict:
    sha = trace_profile.file_sha256(image)
    preferred_base, image_size = trace_profile.pe32_image_layout(image)
    counts: Counter[tuple[int, str]] = Counter()
    edges: Counter[tuple[int, int, str]] = Counter()
    observed_bases: set[int] = set()
    for path in inputs:
        saw_run = False
        with path.open(encoding='utf-8') as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError(f'{path}:{number}: trace row must be an object')
                if row.get('type') == 'run':
                    if saw_run:
                        raise ValueError(f'{path}:{number}: duplicate run header')
                    if row.get('sha256') != sha:
                        raise ValueError(f'{path}:{number}: trace/image SHA-256 mismatch')
                    base = row.get('image_base')
                    if (type(base) is not int or not 0 <= base <= 0xffffffff or
                            base + image_size > 0x100000000):
                        raise ValueError(f'{path}:{number}: invalid image_base')
                    observed_bases.add(base); saw_run = True
                elif row.get('type') == 'indirect':
                    if not saw_run:
                        raise ValueError(f'{path}:{number}: indirect row precedes run header')
                    target = row.get('target')
                    rva = target.get('rva') if isinstance(target, dict) else None
                    branch = row.get('branch')
                    if type(rva) is not int or not 0 <= rva <= 0xffffffff:
                        raise ValueError(f'{path}:{number}: invalid indirect target RVA')
                    if branch not in ('call', 'jmp'):
                        raise ValueError(f'{path}:{number}: invalid indirect branch kind')
                    if rva >= image_size:
                        continue
                    kind = 'indirect-call' if branch == 'call' else 'indirect-jump'
                    counts[(rva, kind)] += 1
                    if 'source' in row:
                        source = row['source']
                        source_rva = source.get('rva') if isinstance(source, dict) else None
                        if type(source_rva) is not int or not 0 <= source_rva <= 0xffffffff:
                            raise ValueError(f'{path}:{number}: invalid indirect source RVA')
                        if source_rva < image_size:
                            edges[(source_rva, rva, kind)] += 1
        if not saw_run:
            raise ValueError(f'{path}: missing run header')
    if not observed_bases:
        raise ValueError('input traces have no observed image base')
    targets = [{'image_sha256': sha, 'target_rva': rva, 'kind': kind, 'count': count}
               for (rva, kind), count in sorted(counts.items())]
    transfers = [{'image_sha256': sha, 'source_rva': source, 'target_rva': target,
                  'kind': kind, 'count': count}
                 for (source, target, kind), count in sorted(edges.items())]
    return {'schema': 'win2win.local-trace.v1',
            'images': [{'role': 'primary', 'name': image.name, 'sha256': sha,
                        'image_base': preferred_base, 'image_size': image_size,
                        'observed_image_bases': sorted(observed_bases)}],
            'indirect_targets': targets, 'indirect_edges': transfers,
            'loaded_modules': [], 'export_lookups': []}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--input', type=Path, action='append', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result = compile_traces(args.image.resolve(strict=True),
                            [path.resolve(strict=True) for path in args.input])
    trace_profile.write_json_atomic(args.out, result)
    print(f"neutral trace: {len(result['indirect_targets'])} unique targets, "
          f"{len(result['indirect_edges'])} observed site-target pairs")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f'compile_frida_trace: {error}', file=sys.stderr)
        raise SystemExit(1)
