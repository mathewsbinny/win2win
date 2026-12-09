"""Locate high-leverage CPU hot-spot functions (zlib inflate/adler32/crc32) in a PE32 binary.

Finds classic cryptographic/compression constant tables and error strings so
developers can differentially verify them with `tools/diff_unicorn.py` or
optionally hook them via `Process::register_guest_hook`.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
from typing import Any

import semantic_rtti


def find_hotspots(image: Path) -> dict[str, Any]:
    pe = semantic_rtti.Pe32View(image)
    hits: dict[str, list[dict[str, Any]]] = {
        'crc32_tables': [],
        'adler32_sites': [],
        'zlib_strings': [],
    }
    # 1. Standard IEEE 802.3 CRC32 table signature: 0x00000000, 0x77073096, 0xee0e612c, 0x990951ba
    crc_sig = struct.pack('<IIII', 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)
    for sec in pe.sections:
        if sec['executable'] or sec['raw_sz'] < 16:
            continue
        blob = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        pos = 0
        while True:
            pos = blob.find(crc_sig, pos)
            if pos == -1:
                break
            hits['crc32_tables'].append({'section': sec['name'], 'va': sec['va'] + pos})
            pos += 16

    # 2. Classic zlib inflate/deflate strings
    needles = (
        b'invalid distance too far back\0',
        b'invalid literal/length code\0',
        b'incorrect header check\0',
        b'incorrect data check\0',
    )
    str_vas: dict[int, str] = {}
    for sec in pe.sections:
        if sec['executable'] or sec['raw_sz'] < 16:
            continue
        blob = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        for n in needles:
            pos = 0
            while True:
                pos = blob.find(n, pos)
                if pos == -1:
                    break
                va = sec['va'] + pos
                text = n[:-1].decode('ascii')
                str_vas[va] = text
                hits['zlib_strings'].append({'va': va, 'text': text, 'xrefs': []})
                pos += len(n)

    # 3. Scan executable sections for xrefs to zlib strings & adler32 constant (65521 = 0x0000FFF1)
    adler_sig = struct.pack('<I', 0x0000FFF1)
    for sec in pe.sections:
        if not sec['executable'] or sec['raw_sz'] < 8:
            continue
        code = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        pos = 0
        while True:
            pos = code.find(adler_sig, pos)
            if pos == -1:
                break
            if pos >= 1 and code[pos - 1] in (0xB8, 0xB9, 0xBA, 0xBB, 0xBD, 0xBE, 0xBF, 0x3D, 0x81):
                hits['adler32_sites'].append({'section': sec['name'], 'va': sec['va'] + pos - 1})
            pos += 4
        for row in hits['zlib_strings']:
            pat = struct.pack('<I', row['va'])
            p = 0
            while True:
                p = code.find(pat, p)
                if p == -1:
                    break
                row['xrefs'].append(sec['va'] + p)
                p += 4

    return {
        'schema': 'win2win.hotspots.v1',
        'image': str(image),
        'crc32_tables': hits['crc32_tables'],
        'adler32_sites': hits['adler32_sites'],
        'zlib_strings': hits['zlib_strings'],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    res = find_hotspots(args.image.resolve(strict=True))
    print(f"hotspots: {len(res['crc32_tables'])} CRC32 table(s), "
          f"{len(res['adler32_sites'])} adler32 site(s), "
          f"{len(res['zlib_strings'])} zlib string(s)")
    for row in res['crc32_tables'][:5]:
        print(f"  crc32 table: 0x{row['va']:08x} ({row['section']})")
    for row in res['adler32_sites'][:5]:
        print(f"  adler32 site: 0x{row['va']:08x} ({row['section']})")
    for row in res['zlib_strings'][:6]:
        xrefs = ', '.join(f'0x{x:08x}' for x in row['xrefs'][:4])
        print(f"  zlib {row['text']!r} -> xrefs: [{xrefs}]")
    if args.out:
        args.out.write_text(json.dumps(res, indent=2) + '\n', encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
