"""Find PE32 vtable candidates supported by MSVC RTTI and PE layout."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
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
INGRESS = Struct('<III')
HIGHLOW = 3
PAGE_SIZE = 4096
EXECUTE = 0x20000000
WRITE = 0x80000000
INITIALIZED_DATA = 0x00000040


def read(pe: pefile.PE, rva: int, size: int) -> bytes:
    if rva < 0:
        return b''
    section = pe.get_section_by_rva(rva)
    if section is None or rva + size > section.VirtualAddress + section.SizeOfRawData:
        return b''
    return pe.get_data(rva, size)


def fixed_base_slots(pe: pefile.PE) -> Iterator[int]:
    for section in pe.sections:
        if (section.Characteristics & EXECUTE
                or not section.Characteristics & INITIALIZED_DATA
                or section.Name.rstrip(b'\0') not in (b'.rdata', b'.data')):
            continue
        offset = (-section.VirtualAddress) % POINTER.size
        data = section.get_data()
        for index in range(offset, len(data) - POINTER.size * 2 + 1, POINTER.size):
            yield section.VirtualAddress + index


def hierarchy_matches_type(pe: pefile.PE, hierarchy: tuple[int, ...], descriptor: int, base: int) -> bool:
    signature, _, count, base_array = hierarchy
    if signature or not count:
        return False
    first_base = read(pe, base_array - base, POINTER.size)
    if len(first_base) != POINTER.size:
        return False
    base_descriptor = read(pe, POINTER.unpack(first_base)[0] - base, POINTER.size)
    return len(base_descriptor) == POINTER.size and POINTER.unpack(base_descriptor)[0] == descriptor


def mapped_writable(pe: pefile.PE, slot: int) -> bool:
    lo = slot // PAGE_SIZE * PAGE_SIZE
    hi = (slot + POINTER.size + PAGE_SIZE - 1) // PAGE_SIZE * PAGE_SIZE
    return any(section.Characteristics & WRITE and
               section.VirtualAddress < hi and
               section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData) > lo
               for section in pe.sections
               if section.Misc_VirtualSize or section.SizeOfRawData)


def executable_backed(pe: pefile.PE, rva: int) -> bool:
    section = pe.get_section_by_rva(rva)
    return bool(section is not None and section.Characteristics & EXECUTE and read(pe, rva, 1))


def scan(image: Path) -> tuple[list[dict], dict[int, list[dict]]]:
    with pefile.PE(str(image), fast_load=True) as pe:
        if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
            raise ValueError('expected an i386 PE32 image')
        base = pe.OPTIONAL_HEADER.ImageBase
        reloc_index = pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        reloc_dir = directory[reloc_index] if len(directory) > reloc_index else None
        fixed_base = reloc_dir is None or not (reloc_dir.VirtualAddress or reloc_dir.Size)
        if not fixed_base:
            pe.parse_data_directories(directories=[reloc_index])
        relocations = {item.rva for page in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', [])
                       for item in page.entries if item.type == HIGHLOW}

        tables = []
        references: dict[int, list[dict]] = {}
        table_slots: set[int] = set()
        slots = fixed_base_slots(pe) if fixed_base else sorted(slot for slot in relocations if not slot % 4)
        for slot in slots:
            section = pe.get_section_by_rva(slot)
            data = read(pe, slot, POINTER.size)
            if section is None or section.Characteristics & EXECUTE or len(data) != POINTER.size:
                continue

            locator = POINTER.unpack(data)[0] - base
            fields = read(pe, locator, LOCATOR.size)
            if len(fields) != LOCATOR.size:
                continue
            if not fixed_base and not {locator + 12, locator + 16} <= relocations:
                continue
            signature, subobject_offset, constructor_offset, descriptor, hierarchy = LOCATOR.unpack(fields)
            if signature or subobject_offset > 0x100000 or constructor_offset > 0x100000:
                continue
            name = read(pe, descriptor - base, 12)
            class_fields = read(pe, hierarchy - base, CLASS_HIERARCHY.size)
            if len(name) != 12 or name[4:8] != b'\0'*4 or name[8:11] != b'.?A':
                continue
            if len(class_fields) != CLASS_HIERARCHY.size:
                continue
            class_hierarchy = CLASS_HIERARCHY.unpack(class_fields)
            if not class_hierarchy[2]:
                continue
            if fixed_base and not hierarchy_matches_type(pe, class_hierarchy, descriptor, base):
                continue

            entries = []
            table_slot = slot + 4
            section_end = section.VirtualAddress + section.SizeOfRawData
            while table_slot + POINTER.size <= section_end and (fixed_base or table_slot in relocations):
                data = read(pe, table_slot, POINTER.size)
                if len(data) != POINTER.size:
                    break
                target = POINTER.unpack(data)[0]
                if not executable_backed(pe, target-base):
                    break
                entries.append({'slot_va': base+table_slot, 'target_va': target})
                references.setdefault(target, []).append({
                    'kind': 'rtti_vtable_slot', 'slot_va': base+table_slot,
                    'table_va': base+slot+POINTER.size, 'locator_va': base+locator,
                    'subobject_offset': subobject_offset,
                    'section': section.Name.rstrip(b'\0').decode('ascii', errors='replace'),
                    'mapped_writable': mapped_writable(pe, table_slot),
                    'relocation': 'HIGHLOW' if not fixed_base else None,
                })
                table_slots.add(table_slot)
                table_slot += POINTER.size
            if entries:
                tables.append({'table_va': base+slot+4, 'locator_va': base+locator,
                               'subobject_offset': subobject_offset,
                               'pointer_evidence': 'fixed_base_rtti' if fixed_base else 'highlow_rtti',
                               'writable': bool(section.Characteristics & WRITE), 'entries': entries})
        # Keep ordinary relocation-backed values outside the RTTI candidate list.
        # A HIGHLOW slot records an image value, without proving dispatch or entry.
        for slot in sorted(relocations - table_slots):
            section = pe.get_section_by_rva(slot)
            if (section is None or section.Characteristics & EXECUTE
                    or not section.Characteristics & INITIALIZED_DATA):
                continue
            data = read(pe, slot, POINTER.size)
            if len(data) != POINTER.size:
                continue
            target = POINTER.unpack(data)[0]
            if executable_backed(pe, target-base):
                references.setdefault(target, []).append({
                    'kind': 'highlow_data_slot', 'slot_va': base+slot,
                    'section': section.Name.rstrip(b'\0').decode('ascii', errors='replace'),
                    'mapped_writable': mapped_writable(pe, slot), 'relocation': 'HIGHLOW',
                })
        return tables, references


def audit(image: Path, graph: Path) -> dict:
    image_sha = file_sha256(image)
    manifest = graph / 'graph-manifest.json'
    metadata = json.loads(manifest.read_text(encoding='utf-8'))
    if (metadata.get('schema') != 'win2win.graph-export.v1' or metadata.get('diagnostics')
            or not any(row['sha256'] == image_sha for row in metadata['images'])):
        raise ValueError('graph does not describe this PE32 image')
    tables, references = scan(image)
    targets = {entry['target_va'] for table in tables for entry in table['entries']}
    pcs_path = graph / 'pcs.u32le'
    indexed = {pc for pc, in select_records(pcs_path, POINTER, set(references))}
    graph_hashes = {'manifest': file_sha256(manifest), 'pcs': file_sha256(pcs_path)}
    provenance = metadata.get('ingress_provenance', {})
    kinds = provenance.get('kinds', [])
    function_entries = None
    if 'function_candidate' in kinds:
        ingress_path = graph / 'ingress-provenance.u32le'
        graph_hashes['ingress_provenance'] = file_sha256(ingress_path)
        if graph_hashes['ingress_provenance'] != provenance['sha256']:
            raise ValueError('ingress provenance SHA-256 does not match the graph manifest')
        kind = kinds.index('function_candidate')
        function_entries = {target for target, _, tag in select_records(ingress_path, INGRESS, indexed) if tag == kind}
    for table in tables:
        for entry in table['entries']:
            entry['indexed'] = entry['target_va'] in indexed
            entry['function_entry'] = None if function_entries is None else entry['target_va'] in function_entries
    return {'schema': 'win2win.relocated-vtable-audit.v1', 'image_sha256': image_sha,
            'graph_sha256': graph_hashes,
            'tables': tables, 'target_count': len(targets), 'indexed_count': len(indexed & targets),
            'candidates': [{'va': target} for target in sorted(targets-indexed)],
            'indexed_without_function_entry': (None if function_entries is None
                                               else sorted((indexed & targets)-function_entries)),
            'target_references': [
                {'va': target, 'indexed': target in indexed,
                 'function_entry': None if function_entries is None else target in function_entries,
                 'references': sorted(rows, key=lambda row: (row['slot_va'], row.get('table_va', 0)))}
                for target, rows in sorted(references.items())
            ]}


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
