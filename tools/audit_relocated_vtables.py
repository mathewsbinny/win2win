"""Find initial PE32 vtable targets supported by HIGHLOW relocations and RTTI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from struct import Struct
import sys

import pefile

from audit_trace_edges import select_records
from compile_trace_profile import file_sha256, write_json_atomic


POINTER = Struct('<I')
LOCATOR = Struct('<5I')
CLASS_HIERARCHY = Struct('<4I')
HIGHLOW = 3
EXECUTE = 0x20000000
WRITE = 0x80000000


def read(pe: pefile.PE, rva: int, size: int) -> bytes:
    if rva < 0:
        return b''
    section = pe.get_section_by_rva(rva)
    if section is None or rva + size > section.VirtualAddress + section.SizeOfRawData:
        return b''
    return pe.get_data(rva, size)


def scan(image: Path) -> list[dict]:
    with pefile.PE(str(image), fast_load=True) as pe:
        if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
            raise ValueError('expected an i386 PE32 image')
        base = pe.OPTIONAL_HEADER.ImageBase
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']])
        relocations = {item.rva for page in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', [])
                       for item in page.entries if item.type == HIGHLOW and not item.rva % 4}

        tables = []
        for slot in sorted(relocations):
            section = pe.get_section_by_rva(slot)
            data = read(pe, slot, POINTER.size)
            if section is None or section.Characteristics & EXECUTE or len(data) != POINTER.size:
                continue

            locator = POINTER.unpack(data)[0] - base
            fields = read(pe, locator, LOCATOR.size)
            if len(fields) != LOCATOR.size or not {locator + 12, locator + 16} <= relocations:
                continue
            signature, subobject_offset, constructor_offset, descriptor, hierarchy = LOCATOR.unpack(fields)
            if signature or subobject_offset > 0x100000 or constructor_offset > 0x100000:
                continue
            name = read(pe, descriptor - base, 12)
            class_fields = read(pe, hierarchy - base, CLASS_HIERARCHY.size)
            if len(name) != 12 or name[4:8] != b'\0'*4 or name[8:11] != b'.?A':
                continue
            if len(class_fields) != CLASS_HIERARCHY.size or not CLASS_HIERARCHY.unpack(class_fields)[2]:
                continue

            entries = []
            table_slot = slot + 4
            section_end = section.VirtualAddress + section.SizeOfRawData
            while table_slot in relocations and table_slot + POINTER.size <= section_end:
                data = read(pe, table_slot, POINTER.size)
                if len(data) != POINTER.size:
                    break
                target = POINTER.unpack(data)[0]
                target_rva = target-base
                target_section = pe.get_section_by_rva(target_rva)
                if target_section is None or not target_section.Characteristics & EXECUTE or not read(pe, target_rva, 1):
                    break
                entries.append({'slot_va': base+table_slot, 'target_va': target})
                table_slot += POINTER.size
            if entries:
                tables.append({'table_va': base+slot+4, 'locator_va': base+locator,
                               'subobject_offset': subobject_offset,
                               'writable': bool(section.Characteristics & WRITE), 'entries': entries})
        return tables


def audit(image: Path, graph: Path) -> dict:
    image_sha = file_sha256(image)
    manifest = graph / 'graph-manifest.json'
    metadata = json.loads(manifest.read_text(encoding='utf-8'))
    if (metadata.get('schema') != 'win2win.graph-export.v1' or metadata.get('diagnostics')
            or not any(row['sha256'] == image_sha for row in metadata['images'])):
        raise ValueError('graph does not describe this PE32 image')
    tables = scan(image)
    targets = {entry['target_va'] for table in tables for entry in table['entries']}
    pcs_path = graph / 'pcs.u32le'
    indexed = {pc for pc, in select_records(pcs_path, POINTER, targets)}
    for table in tables:
        for entry in table['entries']:
            entry['indexed'] = entry['target_va'] in indexed
    return {'schema': 'win2win.relocated-vtable-audit.v1', 'image_sha256': image_sha,
            'graph_sha256': {'manifest': file_sha256(manifest), 'pcs': file_sha256(pcs_path)},
            'tables': tables, 'target_count': len(targets), 'indexed_count': len(indexed),
            'candidates': [{'va': target} for target in sorted(targets-indexed)]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image', 'graph', 'out'):
        parser.add_argument(f'--{name}', required=True, type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.image, args.graph)
        write_json_atomic(args.out, report)
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as exc:
        print(f'audit_relocated_vtables: {exc}', file=sys.stderr)
        return 1
    print(f"{len(report['tables'])} tables, {report['indexed_count']} indexed targets, "
          f"{len(report['candidates'])} candidates for isolated validation")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
