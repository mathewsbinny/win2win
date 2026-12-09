"""Merge static CFG, coverage, and local trace evidence into a function index."""
from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
import json
from pathlib import Path
import sys

import compile_trace_profile as trace_profile
import semantic_rtti


def load(path: Path | None) -> dict | None:
    return json.loads(path.read_text(encoding='utf-8')) if path else None


def build_index(image: Path, cfg: dict, coverage: dict | None = None,
                trace: dict | None = None, include_rtti: bool = False,
                include_strings: bool = False) -> dict:
    if cfg.get('schema') != 'win2win.cfg.v1':
        raise ValueError('unknown CFG schema')
    if coverage is not None and coverage.get('schema') != 'win2win.coverage.v1':
        raise ValueError('unknown coverage schema')
    if trace is not None and trace.get('schema') != 'win2win.local-trace.v1':
        raise ValueError('unknown local trace schema')
    sha = trace_profile.file_sha256(image)
    base, image_size = trace_profile.pe32_image_layout(image)
    limit = base + image_size
    cfg_image = cfg.get('image')
    if isinstance(cfg_image, dict):
        if cfg_image.get('image_base') != base or cfg_image.get('image_size') != image_size:
            raise ValueError('CFG image layout does not match the local PE image')
    cfg_candidates = {int(value) for value in cfg.get('function_candidates', [])
                      if base <= int(value) < limit}
    candidates = set(cfg_candidates)
    roots = {int(value) for value in cfg.get('roots', []) if base <= int(value) < limit}
    candidates.update(roots)
    instructions = {int(row['address']): int(row['size']) for row in cfg.get('instructions', [])
                    if base <= int(row['address']) < limit}
    instruction_addresses = sorted(instructions)
    trace_hits: dict[int, int] = {}
    trace_entries: dict[int, int] = {}
    if trace:
        local_rows = [row for row in trace.get('images', [])
                      if isinstance(row, dict) and row.get('sha256') == sha]
        known = {row.get('sha256') for row in trace.get('images', []) if isinstance(row, dict)}
        if sha not in known:
            raise ValueError('local image SHA-256 is absent from trace')
        if any('image_size' in row and row.get('image_size') != image_size for row in local_rows):
            raise ValueError('trace image size does not match the local PE image')
        for row in trace.get('indirect_targets', []):
            if row.get('image_sha256') == sha:
                address = base + int(row['target_rva'])
                if not base <= address < base + image_size:
                    raise ValueError('trace target is outside the local PE image')
                trace_hits[address] = trace_hits.get(address, 0) + int(row.get('count', 1))
                if address not in candidates and address not in roots and address in instructions:
                    trace_entries[address] = trace_entries.get(address, 0) + int(row.get('count', 1))
                else:
                    candidates.add(address)
    coverage_image = None
    if coverage and isinstance(coverage.get('images'), list):
        matches = [row for row in coverage['images'] if isinstance(row, dict) and
                   row.get('input_sha256') == sha and row.get('size') == image_size]
        if len(matches) != 1:
            raise ValueError('coverage image identity does not match the local PE image')
        coverage_image = matches[0]
    rtti_data = semantic_rtti.scan_msvc_rtti(image) if include_rtti else None
    rtti_owners = semantic_rtti.build_method_owner_map(rtti_data) if rtti_data else {}
    if rtti_owners:
        candidates.update(va for va in rtti_owners if base <= va < limit)
    ordered = sorted(candidates)
    if include_strings:
        pe_view = semantic_rtti.Pe32View(image)
        exec_ranges = [
            (s['va'], s['va'] + max(s['vsize'], s['raw_sz']))
            for s in pe_view.sections if s['executable']
        ]
        string_xrefs = semantic_rtti.scan_string_xrefs(pe_view, ordered)
        file_attribution, translation_units = semantic_rtti.interpolate_source_files(
            ordered, string_xrefs, section_ranges=exec_ranges
        )
    else:
        string_xrefs, file_attribution, translation_units = {}, {}, {}
    callers: dict[int, set[int]] = {address: set() for address in ordered}
    for edge in cfg.get('edges', []):
        target = edge.get('to')
        if target in callers and isinstance(edge.get('from'), int):
            callers[target].add(edge['from'])
    blockers: dict[int, list[dict]] = {address: [] for address in ordered}
    if coverage:
        for form in coverage.get('unsupported_forms', []):
            for site in form.get('sites', []):
                address = int(site['address'])
                if coverage_image is not None:
                    address += base - int(coverage_image['base'])
                position = bisect_right(ordered, address) - 1
                if position >= 0 and base <= address < limit:
                    blockers[ordered[position]].append({'address': address, 'form': form['form'],
                                                        'reason': form['reason']})
    functions = []
    max_end = max((address + size for address, size in instructions.items()), default=base)
    for index, address in enumerate(ordered):
        end = ordered[index + 1] if index + 1 < len(ordered) else max(max_end, address + 1)
        admitted = (bisect_left(instruction_addresses, end) -
                    bisect_left(instruction_addresses, address))
        sources = []
        if address in roots: sources.append('root')
        if address in cfg_candidates: sources.append('cfg')
        if address in trace_hits: sources.append('trace')
        if address in rtti_owners: sources.append('rtti')
        if blockers[address]: status = 'unsupported-instruction'
        elif address not in instructions: status = 'candidate-only'
        else: status = 'admitted'
        fn_row = {'rva': address - base, 'preferred_va': address, 'sources': sources,
                  'trace_hits': trace_hits.get(address, 0),
                  'callers': sorted(callers[address]), 'range_end': end,
                  'admitted_instructions': admitted, 'translation_status': status,
                  'blocking_forms': sorted(blockers[address], key=lambda row: (row['address'], row['form'], row['reason']))}
        if address in rtti_owners:
            fn_row['semantic_owners'] = rtti_owners[address]
        if address in string_xrefs:
            fn_row['referenced_strings'] = string_xrefs[address]['strings']
            if string_xrefs[address]['subsystems']:
                fn_row['inferred_subsystems'] = string_xrefs[address]['subsystems']
        if address in file_attribution:
            fn_row['source_file'] = file_attribution[address]['source_file']
            fn_row['source_file_evidence'] = file_attribution[address]['evidence']
        functions.append(fn_row)
    entry_rows = [{'rva': address - base, 'preferred_va': address,
                   'trace_hits': hits, 'admitted': True,
                   'classification': 'trace-entry-not-static-function'}
                  for address, hits in sorted(trace_entries.items())]
    result = {'schema': 'win2win.function-index.v1', 'image_sha256': sha,
              'preferred_image_base': base, 'image_size': image_size,
              'function_count': len(functions), 'functions': functions,
              'trace_entry_count': len(entry_rows), 'trace_entries': entry_rows,
              'range_note': 'Candidate boundaries are evidence, not proven function extents.'}
    if rtti_data is not None:
        result['rtti_vtable_count'] = rtti_data['vtable_count']
        result['rtti_namespaces'] = rtti_data['namespaces']
        result['rtti_vtables'] = rtti_data['vtables']
        result['struct_layout_count'] = rtti_data.get('struct_layout_count', 0)
        result['struct_layouts'] = rtti_data.get('struct_layouts', [])
    if include_strings:
        result['string_attributed_function_count'] = len(string_xrefs)
        result['source_file_attributed_count'] = len(file_attribution)
        result['translation_unit_count'] = len(translation_units)
        result['translation_units'] = translation_units
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--cfg', type=Path, required=True)
    parser.add_argument('--coverage', type=Path)
    parser.add_argument('--trace', type=Path)
    parser.add_argument('--with-rtti', action='store_true',
                        help='Attach MSVC RTTI and Frostbite typeinfo class/vtable/field semantic labels')
    parser.add_argument('--with-strings', action='store_true',
                        help='Attach referenced ASCII strings and inferred subsystems per function')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    result = build_index(args.image.resolve(strict=True), load(args.cfg.resolve(strict=True)),
                         load(args.coverage.resolve(strict=True)) if args.coverage else None,
                         load(args.trace.resolve(strict=True)) if args.trace else None,
                         include_rtti=args.with_rtti,
                         include_strings=args.with_strings)
    trace_profile.write_json_atomic(args.out, result)
    print(f"function index: {result['function_count']} candidates")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f'build_function_index: {error}', file=sys.stderr)
        raise SystemExit(1)
