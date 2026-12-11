"""Cross-check exact Win2Win RVAs against OPFOR's reviewed detour inventory."""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import sys

from build_function_index import load
from compile_trace_profile import SHA256, uint32, write_json_atomic
from export_mod_map import symbol_rows


def abi_name(value: str) -> str | None:
    name = value.strip().lower().lstrip('_')
    aliases = {'c': 'cdecl', 'system': 'stdcall'}
    name = aliases.get(name, name)
    return name if name in ('cdecl', 'stdcall', 'fastcall', 'thiscall', 'vectorcall') else None


def compare_inventory(mod_map: dict, inventory: dict) -> dict:
    if mod_map.get('schema') != 'win2win.mod-map.v1':
        raise ValueError('unknown mod map schema')
    if inventory.get('schema') != 'opfor.detour-inventory.v1':
        raise ValueError('unknown OPFOR inventory schema')
    image = mod_map['image']
    digest = image['sha256']
    if not SHA256.fullmatch(digest) or digest != inventory['image_sha256']:
        raise ValueError('mod map and OPFOR inventory must describe the same image SHA-256')
    if image['machine'] != 'i386' or image['preferred_base'] != inventory['preferred_base']:
        raise ValueError('expected matching i386 image layout')
    size = uint32(image['size'], 'image size')
    reviewed = {row['rva']: row for row in symbol_rows({
        'schema': 'win2win.mod-symbols.v1', 'image_sha256': digest, 'symbols': mod_map['symbols'],
    }, digest, size)}
    candidates = {row['rva']: row['translation_status'] for row in mod_map['functions']}

    results = []
    for site in inventory['sites']:
        rva = uint32(site['rva'], 'site RVA')
        if rva >= size:
            raise ValueError(f'OPFOR site RVA 0x{rva:x} is outside the image')
        expected = abi_name(site['abi'])
        symbol = reviewed.get(rva)
        comparison = 'unreviewed'
        if symbol is not None:
            reported = abi_name(symbol.get('calling_convention', ''))
            if symbol['kind'] != 'function':
                comparison = 'kind-conflict'
            elif expected is None or reported is None:
                comparison = 'abi-unknown'
            else:
                comparison = 'abi-match' if reported == expected else 'abi-conflict'
        results.append({'rva': rva, 'source': site['source'], 'detour': site['detour'],
                        'opfor_abi': site['abi'], 'opfor_verification': site['verification'],
                        'candidate_status': candidates.get(rva), 'reviewed_symbol': symbol,
                        'comparison': comparison})
    results.sort(key=lambda row: (row['rva'], row['source'], row['detour']))
    counts = Counter(row['comparison'] for row in results)
    return {'schema': 'win2win.opfor-comparison.v1', 'image_sha256': digest,
            'inventory_skipped': inventory['skipped'], 'site_count': len(results),
            'counts': dict(sorted(counts.items())), 'sites': results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('mod-map', 'inventory', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        for source in (args.mod_map, args.inventory):
            if args.out.resolve() == source.resolve() or (args.out.exists() and args.out.samefile(source)):
                raise ValueError('--out must be different from each input')
        result = compare_inventory(load(args.mod_map), load(args.inventory))
        write_json_atomic(args.out, result)
    except (OSError, TypeError, ValueError, KeyError) as error:
        print(f'compare_opfor_inventory: {error}', file=sys.stderr)
        return 2
    counts = result['counts']
    print(f"{result['site_count']} OPFOR sites: {counts}")
    return int(any(counts.get(status, 0) for status in ('abi-conflict', 'kind-conflict')))


if __name__ == '__main__':
    raise SystemExit(main())
