"""Export an RVA-based modding map for a local PE32 executable or DLL."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from build_function_index import build_index, load
from compile_trace_profile import uint32, write_json_atomic
from semantic_rtti import Pe32View


def symbol_rows(symbols: dict | None, image_sha256: str, size: int) -> list[dict]:
    if symbols is None:
        return []
    if symbols.get('schema') != 'win2win.mod-symbols.v1':
        raise ValueError('unknown mod symbols schema')
    if symbols.get('image_sha256') != image_sha256:
        raise ValueError('mod symbols belong to a different image SHA-256')
    seen = set()
    rows = []
    for symbol in symbols['symbols']:
        rva = uint32(symbol['rva'], 'symbol RVA')
        if rva >= size or rva in seen:
            raise ValueError(f'symbol RVA 0x{rva:x} is outside the image or duplicated')
        if symbol['kind'] not in ('function', 'data'):
            raise ValueError(f'unknown symbol kind at RVA 0x{rva:x}')
        row = {'rva': rva, 'kind': symbol['kind']}
        for field in ('name', 'evidence', 'calling_convention', 'type'):
            if field not in symbol and field not in ('name', 'evidence'):
                continue
            value = symbol.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f'symbol {field} at RVA 0x{rva:x} must be nonempty text')
            row[field] = value
        if symbol['kind'] == 'data' and 'calling_convention' in row:
            raise ValueError(f'data symbol at RVA 0x{rva:x} cannot have a calling convention')
        seen.add(rva)
        rows.append(row)
    return sorted(rows, key=lambda row: row['rva'])


def build_mod_map(image: Path, cfg: dict, coverage: dict | None = None,
                  trace: dict | None = None, symbols: dict | None = None) -> dict:
    metadata = cfg['image']
    if cfg.get('schema') != 'win2win.cfg.v1' or metadata.get('machine') != 'i386':
        raise ValueError('expected a Win2Win i386 CFG')
    view = Pe32View(image)
    if (metadata['image_base'], metadata['image_size']) != (view.image_base, view.image_size):
        raise ValueError('CFG image layout does not match the local PE image')
    base, size = view.image_base, view.image_size

    def rva(address: int | None) -> int | None:
        return address - base if address is not None and base <= address < base + size else None

    # Legacy CFGs have no image hash. Validate the recorded instruction bytes
    # against the supplied executable before using the CFG as evidence.
    for instruction in cfg['instructions']:
        address = instruction['address']
        if rva(address) is None:
            raise ValueError('export requires a single-image CFG')
        raw = bytes.fromhex(instruction['bytes'])
        start = view.va_to_offset(address)
        end = view.va_to_offset(address + len(raw) - 1)
        if (not raw or len(raw) != instruction['size'] or start is None or
                end != start + len(raw) - 1 or view.data[start:end + 1] != raw):
            raise ValueError(f'CFG instruction bytes do not match image at 0x{address:08x}')
    index = build_index(image, cfg, coverage, trace)
    annotations = symbol_rows(symbols, index['image_sha256'], size)

    functions = []
    for fn in index['functions']:
        functions.append({
            'rva': fn['rva'], 'sources': fn['sources'], 'trace_hits': fn['trace_hits'],
            'admitted_instructions': fn['admitted_instructions'],
            'translation_status': fn['translation_status'],
            'blocking_forms': [{'rva': rva(site['address']), 'form': site['form'],
                                'reason': site['reason']} for site in fn['blocking_forms']],
        })

    transfers = []
    for edge in cfg['edges']:
        kind = edge['kind']
        if kind == 'call_continuation' or (not kind.startswith('call_') and
                                          kind not in ('jump_indirect', 'jump_import')):
            continue
        source = rva(edge['from'])
        if source is None:
            raise ValueError('export requires a single-image CFG')
        target = edge.get('to')
        row = {'source_rva': source, 'kind': kind, 'target_rva': rva(target)}
        if edge.get('detail'):
            row['detail'] = edge['detail']
        if target is not None and row['target_rva'] is None:
            row['target_outside_image'] = True
        transfers.append(row)

    imports = []
    for group in ('imports', 'delay_imports'):
        for entry in metadata.get(group, []):
            iat = rva(entry['iat'])
            if iat is None:
                raise ValueError('CFG import IAT is outside the image')
            imports.append({'dll': entry['dll'], 'name': entry['name'], 'ordinal': entry['ordinal'],
                            'iat_rva': iat, 'delayed': group == 'delay_imports'})

    return {
        'schema': 'win2win.mod-map.v1',
        'image': {'module': image.name, 'sha256': index['image_sha256'], 'machine': 'i386',
                  'preferred_base': base, 'size': size},
        'analysis': {'budget_exhausted': cfg['budget_exhausted'],
                     'whole_program_complete': cfg['whole_program_complete']},
        'functions': functions,
        'trace_entries': [{'rva': row['rva'], 'trace_hits': row['trace_hits']}
                          for row in index['trace_entries']],
        'transfers': sorted(transfers, key=lambda row: (row['source_rva'], row['kind'])),
        'imports': sorted(imports, key=lambda row: (row['iat_rva'], row['delayed'])),
        'symbols': annotations,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image', 'cfg', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('coverage', 'trace', 'symbols'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    for source in (args.image, args.cfg, args.coverage, args.trace, args.symbols):
        if source is not None and (args.out.resolve() == source.resolve() or
                                   (args.out.exists() and args.out.samefile(source))):
            parser.error('--out must differ from every input file')
    result = build_mod_map(args.image, load(args.cfg), load(args.coverage),
                           load(args.trace), load(args.symbols))
    write_json_atomic(args.out, result)
    print(f"mod map: {len(result['functions'])} function candidates, "
          f"{len(result['symbols'])} supplied symbols")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'export_mod_map: {error}', file=sys.stderr)
        raise SystemExit(1)
