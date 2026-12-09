"""Reconstruct 32-bit MSVC RTTI class hierarchies, vtables, and semantic function labels.

Parses PE32 TypeDescriptor (.?AV / .?AU), RTTICompleteObjectLocator,
RTTIClassHierarchyDescriptor, and .rdata vftables without decompiling or
mutating the target binary. Supports:
  - Full class/vtable/method inventory JSON export
  - Point lookup of any guest VA (--lookup 0xVA)
  - Subsystem-filtered candidate seed export (--export-seeds-for REGEX)
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

import compile_trace_profile as trace_profile


class Pe32View:
    """Minimal read-only PE32 section mapper."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        if len(self.data) < 0x40 or self.data[:2] != b'MZ':
            raise ValueError('not a PE executable')
        pe_off = struct.unpack_from('<I', self.data, 0x3C)[0]
        if pe_off + 24 > len(self.data) or self.data[pe_off:pe_off + 4] != b'PE\0\0':
            raise ValueError('invalid PE header')
        num_sec = struct.unpack_from('<H', self.data, pe_off + 6)[0]
        opt_sz = struct.unpack_from('<H', self.data, pe_off + 20)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from('<H', self.data, opt_off)[0]
        if magic != 0x10B:
            raise ValueError('expected PE32 (32-bit) image')
        self.image_base = struct.unpack_from('<I', self.data, opt_off + 28)[0]
        self.image_size = struct.unpack_from('<I', self.data, opt_off + 56)[0]
        self.sections: list[dict[str, Any]] = []
        sec_off = opt_off + opt_sz
        for i in range(num_sec):
            o = sec_off + i * 40
            if o + 40 > len(self.data):
                break
            name = self.data[o:o + 8].rstrip(b'\0').decode('latin1', errors='replace')
            vsize, rva, raw_sz, raw_off = struct.unpack_from('<IIII', self.data, o + 8)
            chars = struct.unpack_from('<I', self.data, o + 36)[0]
            self.sections.append({
                'name': name,
                'va': self.image_base + rva,
                'vsize': vsize,
                'raw_off': raw_off,
                'raw_sz': raw_sz,
                'chars': chars,
                'executable': bool(chars & 0x20000000),
            })

    def va_to_offset(self, va: int) -> int | None:
        for sec in self.sections:
            span = min(sec['raw_sz'], max(sec['vsize'], sec['raw_sz']))
            if sec['va'] <= va < sec['va'] + span:
                off = sec['raw_off'] + (va - sec['va'])
                if off < len(self.data):
                    return off
        return None

    def is_executable_va(self, va: int) -> bool:
        for sec in self.sections:
            if sec['executable'] and sec['va'] <= va < sec['va'] + max(sec['vsize'], sec['raw_sz']):
                return True
        return False

    def read_u32(self, va: int) -> int | None:
        off = self.va_to_offset(va)
        if off is None or off + 4 > len(self.data):
            return None
        return struct.unpack_from('<I', self.data, off)[0]

    def read_cstr(self, va: int, limit: int = 512) -> bytes | None:
        off = self.va_to_offset(va)
        if off is None:
            return None
        end = self.data.find(b'\0', off, min(len(self.data), off + limit))
        if end == -1:
            return None
        return self.data[off:end]


def demangle_msvc_type_name(mangled: str) -> tuple[str, str]:
    """Demangle a 32-bit MSVC TypeDescriptor name (.?AVFoo@Bar@@ -> Bar::Foo).

    Returns (demangled_name, top_namespace).
    """
    raw = mangled
    for prefix in ('.?AV', '.?AU', '.?AT', '.?AW4'):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
            break
    if raw.endswith('@@'):
        raw = raw[:-2]
    parts = [p for p in raw.split('@') if p]
    if not parts:
        return mangled, ''
    # MSVC encodes innermost-first: Class@SubNs@TopNs -> TopNs::SubNs::Class
    parts.reverse()
    demangled = '::'.join(parts)
    namespace = parts[0] if len(parts) > 1 else _infer_prefix_subsystem(parts[0])
    return demangled, namespace


def _infer_prefix_subsystem(symbol: str) -> str:
    if symbol.startswith(('hk', 'hkp', 'hka', 'hkx')):
        return 'Havok'
    if symbol.startswith(('GFx', 'GArray', 'GMemory', 'GRenderer', 'GString', 'GAS')):
        return 'Scaleform'
    if symbol.startswith(('Bink', 'RAD')):
        return 'Bink'
    return ''


def scan_msvc_rtti(image: Path, max_vtable_slots: int = 256) -> dict[str, Any]:
    """Scan a PE32 binary for MSVC RTTI TypeDescriptors, locators, hierarchies, and vtables."""
    pe = Pe32View(image)
    sha = trace_profile.file_sha256(image)

    # 1. Discover TypeDescriptors: [pVFTable: u32][spare: u32][".?AV..." / ".?AU..."]
    type_descriptors: dict[int, dict[str, str]] = {}
    td_pattern = re.compile(rb'\.\?A[VUT][A-Za-z0-9_?$<>@]{1,256}@@\x00')
    for sec in pe.sections:
        if sec['executable'] or sec['raw_sz'] < 16:
            continue
        blob = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        for match in td_pattern.finditer(blob):
            name_off = match.start()
            if name_off < 8:
                continue
            td_va = sec['va'] + name_off - 8
            # spare field at +4 is typically 0
            spare = struct.unpack_from('<I', blob, name_off - 4)[0]
            if spare != 0:
                continue
            mangled = match.group(0)[:-1].decode('ascii', errors='replace')
            demangled, ns = demangle_msvc_type_name(mangled)
            type_descriptors[td_va] = {
                'mangled': mangled,
                'name': demangled,
                'namespace': ns,
            }

    # 2. Discover RTTICompleteObjectLocators in non-executable sections:
    #    struct { u32 signature(0); u32 offset; u32 cdOffset; u32 pTypeDescriptor; u32 pClassDescriptor; }
    locators: dict[int, dict[str, Any]] = {}
    for sec in pe.sections:
        if sec['executable'] or sec['raw_sz'] < 20:
            continue
        blob = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        limit = len(blob) - 20
        for off in range(0, limit + 1, 4):
            sig, v_offset, cd_offset, p_td, p_chd = struct.unpack_from('<IIIII', blob, off)
            if sig != 0 or p_td not in type_descriptors or v_offset > 0x100000 or cd_offset > 0x100000:
                continue
            if pe.va_to_offset(p_chd) is None:
                continue
            loc_va = sec['va'] + off
            locators[loc_va] = {
                'locator_va': loc_va,
                'offset': v_offset,
                'cd_offset': cd_offset,
                'type_descriptor_va': p_td,
                'class_hierarchy_va': p_chd,
            }

    def read_base_classes(chd_va: int) -> list[str]:
        sig = pe.read_u32(chd_va)
        num_bases = pe.read_u32(chd_va + 8)
        base_array_va = pe.read_u32(chd_va + 12)
        if sig != 0 or num_bases is None or base_array_va is None or num_bases == 0 or num_bases > 128:
            return []
        bases: list[str] = []
        for idx in range(num_bases):
            bcd_va = pe.read_u32(base_array_va + idx * 4)
            if bcd_va is None:
                break
            td_va = pe.read_u32(bcd_va)
            if td_va in type_descriptors:
                bases.append(type_descriptors[td_va]['name'])
        return bases

    # 3. Discover vftables: [locator_va] immediately followed by executable method pointers
    vtables: list[dict[str, Any]] = []
    method_owners: dict[int, list[dict[str, Any]]] = {}
    for sec in pe.sections:
        if sec['executable'] or sec['raw_sz'] < 8:
            continue
        blob = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        limit = len(blob) - 8
        for off in range(0, limit + 1, 4):
            cand_loc = struct.unpack_from('<I', blob, off)[0]
            if cand_loc not in locators:
                continue
            first_method = struct.unpack_from('<I', blob, off + 4)[0]
            if not pe.is_executable_va(first_method):
                continue
            vtable_va = sec['va'] + off + 4
            methods: list[dict[str, int]] = []
            slot = 0
            cur_off = off + 4
            while slot < max_vtable_slots and cur_off + 4 <= len(blob):
                m_va = struct.unpack_from('<I', blob, cur_off)[0]
                if not pe.is_executable_va(m_va):
                    break
                # Stop if this dword is itself another RTTI locator
                if slot > 0 and m_va in locators:
                    break
                methods.append({'slot': slot, 'preferred_va': m_va, 'rva': m_va - pe.image_base})
                slot += 1
                cur_off += 4
            if not methods:
                continue
            loc = locators[cand_loc]
            td = type_descriptors[loc['type_descriptor_va']]
            bases = read_base_classes(loc['class_hierarchy_va'])
            vt_entry = {
                'class_name': td['name'],
                'mangled_name': td['mangled'],
                'namespace': td['namespace'],
                'vtable_va': vtable_va,
                'vtable_rva': vtable_va - pe.image_base,
                'locator_va': cand_loc,
                'offset': loc['offset'],
                'base_classes': bases,
                'method_count': len(methods),
                'methods': methods,
            }
            vtables.append(vt_entry)
            for m in methods:
                method_owners.setdefault(m['preferred_va'], []).append({
                    'class_name': td['name'],
                    'namespace': td['namespace'],
                    'vtable_va': vtable_va,
                    'slot': m['slot'],
                })

    # 4. Also scan Frostbite-style `typeinfo` section if present:
    #    Static initializers emit `68 <TypeInfoData_VA> b9 <ClassInfo_VA>` (push TypeInfoData*; mov ecx, ClassInfo*)
    #    and virtual `getType()` stubs emit `b8 <ClassInfo_VA> c3` (mov eax, ClassInfo*; ret) at vtable[0].
    frostbite_types = _scan_frostbite_typeinfo(pe, max_vtable_slots, {v['vtable_va'] for v in vtables})
    for vt_entry in frostbite_types:
        vtables.append(vt_entry)
        for m in vt_entry['methods']:
            method_owners.setdefault(m['preferred_va'], []).append({
                'class_name': vt_entry['class_name'],
                'namespace': vt_entry['namespace'],
                'vtable_va': vt_entry['vtable_va'],
                'slot': m['slot'],
            })

    namespaces: dict[str, int] = {}
    for vt in vtables:
        ns = vt['namespace'] or '<global>'
        namespaces[ns] = namespaces.get(ns, 0) + 1

    return {
        'schema': 'win2win.semantic-rtti.v1',
        'image_sha256': sha,
        'preferred_image_base': pe.image_base,
        'image_size': pe.image_size,
        'type_descriptor_count': len(type_descriptors),
        'locator_count': len(locators),
        'frostbite_vtable_count': len(frostbite_types),
        'vtable_count': len(vtables),
        'unique_method_count': len(method_owners),
        'namespaces': dict(sorted(namespaces.items(), key=lambda kv: (-kv[1], kv[0]))),
        'vtables': sorted(vtables, key=lambda v: v['vtable_va']),
    }


def _infer_frostbite_subsystem(name: str) -> str:
    for prefix, subsys in (
        ('Client', 'Frostbite::Client'),
        ('Server', 'Frostbite::Server'),
        ('UI', 'Frostbite::UI'),
        ('Scaleform', 'Scaleform'),
        ('GFx', 'Scaleform'),
        ('Havok', 'Havok'),
        ('Physics', 'Frostbite::Physics'),
        ('Audio', 'Frostbite::Audio'),
        ('Sound', 'Frostbite::Audio'),
        ('Render', 'Frostbite::Render'),
        ('Shader', 'Frostbite::Render'),
        ('Texture', 'Frostbite::Render'),
        ('Mesh', 'Frostbite::Render'),
        ('Network', 'Frostbite::Network'),
        ('Online', 'Frostbite::Online'),
        ('Soldier', 'Frostbite::Gameplay'),
        ('Weapon', 'Frostbite::Gameplay'),
        ('Vehicle', 'Frostbite::Gameplay'),
        ('Entity', 'Frostbite::Entity'),
        ('AI', 'Frostbite::AI'),
        ('Ant', 'Frostbite::Animation'),
    ):
        if name.startswith(prefix):
            return subsys
    return 'Frostbite'


def _scan_frostbite_typeinfo(pe: Pe32View, max_vtable_slots: int, existing_vtables: set[int]) -> list[dict[str, Any]]:
    ti_sec = next((s for s in pe.sections if s['name'] == 'typeinfo'), None)
    if ti_sec is None or ti_sec['raw_sz'] < 16:
        return []
    ti_va = ti_sec['va']
    ti_end = ti_va + ti_sec['raw_sz']

    # Map TypeInfoData VA -> ASCII class name
    ti_data_names: dict[int, str] = {}
    blob = pe.data[ti_sec['raw_off']:ti_sec['raw_off'] + ti_sec['raw_sz']]
    for off in range(0, len(blob) - 4, 4):
        name_va = struct.unpack_from('<I', blob, off)[0]
        raw = pe.read_cstr(name_va, 128)
        if raw and len(raw) >= 3 and all(32 <= b < 127 for b in raw):
            text = raw.decode('ascii')
            if text[0].isalpha() and all(c.isalnum() or c in '_:' for c in text):
                ti_data_names[ti_va + off] = text

    if not ti_data_names:
        return []

    # Map ClassInfo VA -> class name via `68 <TypeInfoData_VA> b9 <ClassInfo_VA>` in executable sections
    class_info_names: dict[int, str] = {}
    for sec in pe.sections:
        if not sec['executable'] or sec['raw_sz'] < 10:
            continue
        code = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        pos = 0
        limit = len(code) - 10
        while True:
            pos = code.find(b'\x68', pos, limit)
            if pos == -1:
                break
            if code[pos + 5] == 0xB9:
                tid_va = struct.unpack_from('<I', code, pos + 1)[0]
                if tid_va in ti_data_names:
                    ci_va = struct.unpack_from('<I', code, pos + 6)[0]
                    class_info_names[ci_va] = ti_data_names[tid_va]
            pos += 1

    if not class_info_names:
        return []

    # Map getType() stub VA -> class name via `b8 <ClassInfo_VA> c3` in executable sections
    get_type_stubs: dict[int, str] = {}
    for sec in pe.sections:
        if not sec['executable'] or sec['raw_sz'] < 6:
            continue
        code = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        pos = 0
        limit = len(code) - 6
        while True:
            pos = code.find(b'\xB8', pos, limit)
            if pos == -1:
                break
            if code[pos + 5] == 0xC3:
                ci_va = struct.unpack_from('<I', code, pos + 1)[0]
                if ci_va in class_info_names:
                    get_type_stubs[sec['va'] + pos] = class_info_names[ci_va]
            pos += 1

    if not get_type_stubs:
        return []

    # Find .rdata vtables whose slot 0 is a getType() stub
    results: list[dict[str, Any]] = []
    for sec in pe.sections:
        if sec['executable'] or sec['raw_sz'] < 8:
            continue
        rdata = pe.data[sec['raw_off']:sec['raw_off'] + sec['raw_sz']]
        for off in range(0, len(rdata) - 4, 4):
            fn0 = struct.unpack_from('<I', rdata, off)[0]
            if fn0 not in get_type_stubs:
                continue
            vtable_va = sec['va'] + off
            if vtable_va in existing_vtables:
                continue
            methods: list[dict[str, int]] = []
            slot = 0
            cur = off
            while slot < max_vtable_slots and cur + 4 <= len(rdata):
                m_va = struct.unpack_from('<I', rdata, cur)[0]
                if not pe.is_executable_va(m_va):
                    break
                if slot > 0 and m_va in get_type_stubs:
                    break
                methods.append({'slot': slot, 'preferred_va': m_va, 'rva': m_va - pe.image_base})
                slot += 1
                cur += 4
            if not methods:
                continue
            cls_name = get_type_stubs[fn0]
            results.append({
                'class_name': cls_name,
                'mangled_name': cls_name,
                'namespace': _infer_frostbite_subsystem(cls_name),
                'source': 'frostbite-typeinfo',
                'vtable_va': vtable_va,
                'vtable_rva': vtable_va - pe.image_base,
                'locator_va': 0,
                'offset': 0,
                'base_classes': [],
                'method_count': len(methods),
                'methods': methods,
            })
    return results


def build_method_owner_map(rtti: dict[str, Any]) -> dict[int, list[dict[str, Any]]]:
    owners: dict[int, list[dict[str, Any]]] = {}
    for vt in rtti.get('vtables', []):
        for m in vt.get('methods', []):
            owners.setdefault(int(m['preferred_va']), []).append({
                'class_name': vt['class_name'],
                'namespace': vt['namespace'],
                'vtable_va': int(vt['vtable_va']),
                'slot': int(m['slot']),
            })
    return owners


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--out', type=Path, help='Write full semantic RTTI inventory JSON')
    parser.add_argument('--lookup', action='append', default=[], help='Hex/int VA to look up')
    parser.add_argument('--export-seeds-for', help='Regex matching class_name or namespace')
    parser.add_argument('--profile', type=Path, help='Optional existing profile.json to exclude already-seeded VAs')
    parser.add_argument('--out-candidates', type=Path, help='Output candidate JSON for compile_seed_batch.py')
    args = parser.parse_args()

    rtti = scan_msvc_rtti(args.image.resolve(strict=True))
    print(f"semantic-rtti: {rtti['type_descriptor_count']} TypeDescriptors, "
          f"{rtti['vtable_count']} vtables, {rtti['unique_method_count']} unique virtual methods")
    top_ns = list(rtti['namespaces'].items())[:12]
    print('top namespaces:', top_ns)

    if args.out:
        trace_profile.write_json_atomic(args.out, rtti)

    if args.lookup:
        owners = build_method_owner_map(rtti)
        for raw in args.lookup:
            va = int(raw, 0)
            hits = owners.get(va, [])
            print(f'lookup 0x{va:08x}: {len(hits)} vtable owner(s)')
            for h in hits[:10]:
                print(f"  {h['class_name']} [slot {h['slot']}] (vtable 0x{h['vtable_va']:08x})")

    if args.export_seeds_for:
        rx = re.compile(args.export_seeds_for, re.IGNORECASE)
        existing: set[int] = set()
        if args.profile:
            prof = json.loads(args.profile.read_text(encoding='utf-8'))
            existing = {int(s) for s in prof.get('seeds', [])}
        matched_vtables = 0
        cands: set[int] = set()
        for vt in rtti['vtables']:
            if rx.search(vt['class_name']) or rx.search(vt['namespace']):
                matched_vtables += 1
                for m in vt['methods']:
                    va = int(m['preferred_va'])
                    if va not in existing:
                        cands.add(va)
        ordered = sorted(cands)
        print(f'export-seeds-for {args.export_seeds_for!r}: {matched_vtables} matching vtables -> {len(ordered)} missing methods')
        if args.out_candidates:
            trace_profile.write_json_atomic(args.out_candidates, {'candidates': ordered})

    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f'semantic_rtti: {error}', file=sys.stderr)
        raise SystemExit(1)
