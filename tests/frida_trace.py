from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import audit_trace_edges
import compile_frida_trace as compiler
from verify_trace_batch import compare_frontier, frontier_addresses, summarize_vtable_trials


def pe32(base: int = 0x400000, size: int = 0x4000) -> bytes:
    data = bytearray(0x200); data[:2] = b'MZ'; struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'; struct.pack_into('<H', data, 0x94, 0xe0)
    struct.pack_into('<H', data, 0x98, 0x10b)
    struct.pack_into('<I', data, 0x98 + 28, base); struct.pack_into('<I', data, 0x98 + 56, size)
    return bytes(data)


class FridaTraceTests(unittest.TestCase):
    def test_layout_control_compares_addresses_instead_of_counts(self):
        ambient = frontier_addresses({'unliftable_new_boundaries': [0x401010, 0x401020],
                                      'new_open_sites': [0x401030]})
        trial = frontier_addresses({'unliftable_new_boundaries': [0x401020, 0x401040],
                                     'new_open_sites': [0x401050]})
        self.assertEqual(compare_frontier(ambient, trial), {
            'unliftable_new_boundaries': {'shared_count': 1, 'control_only': [0x401010],
                                         'trial_only': [0x401040]},
            'new_open_sites': {'shared_count': 0, 'control_only': [0x401030],
                               'trial_only': [0x401050]},
        })

    def test_vtable_trial_summary_groups_exact_downstream_frontiers(self):
        def result(root, unliftable, new_open, edge_kinds, accepted=False):
            return {'root': root, 'report': {
                'accepted': accepted,
                'unliftable_new_boundaries': unliftable,
                'new_open_sites': new_open,
                'lost_edges': len(edge_kinds),
                'lost_edge_details': [{'kind': kind} for kind in edge_kinds],
            }}

        summary = summarize_vtable_trials([
            result(0x401030, [0x401140, 0x401150], [0x401160], ['linear_prologue_candidate']),
            result(0x401010, [0x401120, 0x401110], [0x401130],
                   ['forwarded_callback_static', 'linear_prologue_candidate']),
            result(0x401020, [0x401110, 0x401120], [0x401130], ['linear_prologue_candidate']),
            result(0x401040, [], [0x401160], [], accepted=True),
            result(0x401050, [], [], [], accepted=True),
        ])
        rows = summary['isolated_trial_evidence']
        group, = summary['shared_downstream_frontiers']
        self.assertEqual(group['roots'], [0x401010, 0x401020])
        self.assertEqual(group['unliftable_new_boundary_count'], 2)
        self.assertEqual(group['new_open_site_count'], 1)
        self.assertEqual(rows[0]['downstream_frontier_sha256'], group['sha256'])
        self.assertEqual(rows[1]['downstream_frontier_sha256'], group['sha256'])
        self.assertNotEqual(rows[2]['downstream_frontier_sha256'], group['sha256'])
        self.assertEqual(rows[0]['lost_edge_kinds'],
                         {'forwarded_callback_static': 1, 'linear_prologue_candidate': 1})
        self.assertEqual(rows[1]['lost_edge_kinds'], {'linear_prologue_candidate': 1})
        self.assertTrue(rows[3]['accepted'])  # A new open site is expansion, not a gate failure.
        self.assertIsNone(rows[4]['downstream_frontier_sha256'])

    def test_vtable_trial_summary_rejects_malformed_addresses(self):
        report = {'accepted': False, 'unliftable_new_boundaries': [], 'new_open_sites': [],
                  'lost_edges': 0, 'lost_edge_details': []}
        for field in ('unliftable_new_boundaries', 'new_open_sites'):
            for invalid in ([1, 1], ['0x401000'], [True], [1.0], [-1], [2**32]):
                with self.subTest(field=field, invalid=invalid):
                    with self.assertRaisesRegex(ValueError, field):
                        summarize_vtable_trials([{'root': 0x401010, 'report': report | {field: invalid}}])
        row = {'root': 0x401010, 'report': report}
        with self.assertRaisesRegex(ValueError, 'distinct numeric uint32 roots'):
            summarize_vtable_trials([row, row])
        with self.assertRaisesRegex(ValueError, 'distinct numeric uint32 roots'):
            summarize_vtable_trials([row | {'root': True}])

    def test_compiles_and_counts_in_image_indirect_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); image = root / 'game.exe'; image.write_bytes(pe32())
            sha = hashlib.sha256(image.read_bytes()).hexdigest()
            trace = root / 'run.jsonl'
            rows = [
                {'type': 'run', 'sha256': sha, 'image_base': 0x700000},
                {'type': 'indirect', 'branch': 'call', 'target': {'rva': 0x120}},
                {'type': 'indirect', 'branch': 'call', 'target': {'rva': 0x120}},
                {'type': 'indirect', 'branch': 'jmp', 'target': {'rva': 0x130}},
                {'type': 'indirect', 'branch': 'call', 'target': {'rva': 0x5000}},
                {'type': 'api', 'target': {'rva': 0x140}}]
            trace.write_text('\n'.join(json.dumps(row) for row in rows) + '\n', encoding='utf-8')
            result = compiler.compile_traces(image, [trace])
            self.assertEqual(result['images'][0]['image_base'], 0x400000)
            self.assertEqual(result['images'][0]['observed_image_bases'], [0x700000])
            self.assertEqual(result['indirect_targets'], [
                {'image_sha256': sha, 'target_rva': 0x120, 'kind': 'indirect-call', 'count': 2},
                {'image_sha256': sha, 'target_rva': 0x130, 'kind': 'indirect-jump', 'count': 1}])

    def test_rejects_wrong_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); image = root / 'game.exe'; image.write_bytes(pe32())
            trace = root / 'run.jsonl'; trace.write_text(json.dumps(
                {'type': 'run', 'sha256': '0' * 64, 'image_base': 0x400000}) + '\n')
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                compiler.compile_traces(image, [trace])

    def test_merges_runs_with_different_aslr_bases(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); image = root / 'game.exe'; image.write_bytes(pe32())
            sha = hashlib.sha256(image.read_bytes()).hexdigest()
            traces = []
            for number, base in enumerate((0x700000, 0x900000)):
                trace = root / f'run-{number}.jsonl'
                trace.write_text('\n'.join(json.dumps(row) for row in (
                    {'type': 'run', 'sha256': sha, 'image_base': base},
                    {'type': 'indirect', 'branch': 'call', 'source': {'rva': 0x200},
                     'target': {'rva': 0x120}},
                    {'type': 'indirect', 'branch': 'call', 'source': {'rva': 0x300 + number},
                     'target': {'rva': 0x120}})) + '\n')
                traces.append(trace)
            result = compiler.compile_traces(image, traces)
            self.assertEqual(result['images'][0]['observed_image_bases'], [0x700000, 0x900000])
            self.assertEqual(result['indirect_targets'][0]['count'], 4)
            self.assertEqual(result['indirect_edges'], [
                {'image_sha256': sha, 'source_rva': source, 'target_rva': 0x120,
                 'kind': 'indirect-call', 'count': count}
                for source, count in [(0x200, 2), (0x300, 1), (0x301, 1)]])

    def test_edge_audit_separates_graph_gaps_from_seed_candidates(self):
        with tempfile.TemporaryDirectory() as temporary:
            graph = Path(temporary)
            sha = '1' * 64
            base = 0x400000
            manifest = {'schema': 'win2win.graph-export.v1', 'images': [
                {'sha256': sha, 'base': base, 'size': 0x4000}], 'diagnostics': []}
            (graph / 'graph-manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            (graph / 'pcs.u32le').write_bytes(struct.pack('<3I', base+0x100, base+0x200, base+0x220))
            (graph / 'edges.u32le').write_bytes(struct.pack('<6I', base+0x100, 0, 20,
                                                           base+0x100, base+0x200, 12))
            (graph / 'switches.u32le').write_bytes(b'')
            trace = {'schema': 'win2win.local-trace.v1', 'indirect_edges': [
                {'image_sha256': sha, 'source_rva': source, 'target_rva': target,
                 'kind': 'indirect-call', 'count': count}
                for source, target, count in [(0x100, 0x200, 3), (0x100, 0x220, 2),
                                              (0x110, 0x200, 1), (0x100, 0x240, 4)]]}
            report = audit_trace_edges.audit(trace, graph)
            self.assertEqual(report['summary'], {
                'recorded_transfer': 1, 'unindexed_source': 1,
                'unindexed_target': 1, 'unrecorded_transfer': 1})
            self.assertEqual(report['candidates'], [{'va': base+0x240, 'observations': 4}])
            self.assertEqual(report['unrecorded_source_kinds'], {'matching_dynamic_edge': 1})
            self.assertEqual(report['graph_sha256']['edges.u32le'],
                             hashlib.sha256((graph / 'edges.u32le').read_bytes()).hexdigest())

    @unittest.skipUnless(importlib.util.find_spec('pefile'), 'optional pefile dependency')
    def test_relocated_writable_secondary_vtable_has_candidate_provenance(self):
        from audit_relocated_vtables import audit
        from fixtures import make_pe, put32

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / 'fixture.exe'
            code = bytes.fromhex('c3').ljust(0x20, b'\xcc')
            code += bytes.fromhex('cc 83e904 c3')
            data = bytearray(0x100)
            for offset, value in ((0, 0x402020), (4, 0x401021),
                                  (0x10, 0x402020), (0x14, 0x401021),
                                  (0x24, 4), (0x2c, 0x402040), (0x30, 0x402060), (0x68, 1),
                                  (0x71, 0x401000), (0x76, 0x401024)):
                put32(data, offset, value)
            data[0x48:0x50] = b'.?AVC@@\0'
            struct.pack_into('<II8H', data, 0x80, 0x2000, 24, 0x3000, 0x3004, 0x3010,
                             0x3014, 0x302c, 0x3030, 0x3071, 0x3076)
            pe = make_pe(code, data)
            put32(pe, 0x98+96+5*8, 0x2080)
            put32(pe, 0x98+100+5*8, 24)
            image.write_bytes(pe)
            (root / 'pcs.u32le').write_bytes(struct.pack('<I', 0x401000))
            manifest = root / 'graph-manifest.json'

            def bind():
                sha = hashlib.sha256(image.read_bytes()).hexdigest()
                manifest.write_text(json.dumps({'schema': 'win2win.graph-export.v1',
                                                'images': [{'sha256': sha}]}), encoding='utf-8')

            bind()
            result = audit(image, root)
            self.assertEqual(result['candidates'], [{'va': 0x401021}])
            self.assertEqual(result['tables'][0]['subobject_offset'], 4)
            self.assertTrue(result['tables'][0]['writable'])
            self.assertEqual(result['tables'][0]['entries'][0]['slot_va'], 0x402004)
            self.assertEqual(result['target_count'], 1)
            self.assertEqual(result['indexed_count'], 0)
            generic, adjustor, separate = result['target_references']
            self.assertTrue(generic['indexed'])
            self.assertEqual(generic['references'], [
                {'kind': 'highlow_data_slot', 'slot_va': 0x402071, 'section': '.data',
                 'mapped_writable': True, 'relocation': 'HIGHLOW'},
            ])
            self.assertEqual(adjustor['va'], 0x401021)
            self.assertEqual(adjustor['references'], [
                {'kind': 'rtti_vtable_slot', 'slot_va': slot, 'table_va': slot, 'locator_va': 0x402020,
                 'subobject_offset': 4, 'section': '.data', 'mapped_writable': True, 'relocation': 'HIGHLOW'}
                for slot in (0x402004, 0x402014)
            ])
            self.assertEqual(separate['va'], 0x401024)
            self.assertFalse(separate['indexed'])
            self.assertEqual(separate['references'][0]['kind'], 'highlow_data_slot')

            # Section flags and page writability are different when two
            # PE sections share a page. A low section alignment permits this.
            data_section = 0x178 + 40
            put32(pe, data_section+8, 0x200)
            put32(pe, data_section+36, 0x40000040)
            image.write_bytes(pe)
            bind()
            self.assertFalse(audit(image, root)['target_references'][1]['references'][0]['mapped_writable'])
            struct.pack_into('<H', pe, 0x86, 3)
            put32(pe, 0x98+32, 0x200)
            adjacent_section = data_section + 40
            pe[adjacent_section:adjacent_section+8] = b'.shared\0'
            for offset, value in ((8, 0x200), (12, 0x2200), (16, 0x200),
                                  (20, len(pe)), (36, 0xc0000040)):
                put32(pe, adjacent_section+offset, value)
            pe.extend(b'\0'*0x200)
            image.write_bytes(pe)
            bind()
            shared = audit(image, root)
            self.assertFalse(shared['tables'][0]['writable'])
            self.assertTrue(shared['target_references'][1]['references'][0]['mapped_writable'])

            # Without the relocations on both RTTI entry slots, neither is
            # admitted to the candidate list, even with unchanged raw values.
            struct.pack_into('<H', pe, 0x400+0x8a, 0x0004)
            struct.pack_into('<H', pe, 0x400+0x8e, 0x0014)
            image.write_bytes(pe)
            bind()
            stripped = audit(image, root)
            self.assertEqual(stripped['candidates'], [])
            self.assertEqual([row['va'] for row in stripped['target_references']], [0x401000, 0x401024])

    @unittest.skipUnless(importlib.util.find_spec('pefile'), 'optional pefile dependency')
    def test_fixed_base_secondary_table_distinguishes_entries_from_boundaries(self):
        from audit_relocated_vtables import audit
        from fixtures import make_pe, put32

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / 'fixture.exe'
            code = bytes.fromhex('c3').ljust(0x21, b'\xcc') + bytes.fromhex('83e904 eb0a')
            code = code.ljust(0x30, b'\xcc') + bytes.fromhex('c3')
            data = bytearray(0x100)
            for offset, value in ((0, 0x402020), (4, 0x401021), (8, 0x401000), (12, 0x401030),
                                  (0x24, 4), (0x2c, 0x402040), (0x30, 0x402060), (0x68, 1),
                                  (0x6c, 0x402070), (0x70, 0x402078), (0x78, 0x402040)):
                put32(data, offset, value)
            data[0x48:0x50] = b'.?AVC@@\0'
            (root / 'pcs.u32le').write_bytes(struct.pack('<2I', 0x401000, 0x401030))
            provenance = struct.pack('<3I', 0x401000, 0, 0)
            (root / 'ingress-provenance.u32le').write_bytes(provenance)

            def bind():
                pe = make_pe(code, data)
                image.write_bytes(pe)
                (root / 'graph-manifest.json').write_text(json.dumps({
                    'schema': 'win2win.graph-export.v1',
                    'images': [{'sha256': hashlib.sha256(pe).hexdigest()}],
                    'ingress_provenance': {'kinds': ['function_candidate'],
                                           'sha256': hashlib.sha256(provenance).hexdigest()},
                }), encoding='utf-8')

            bind()
            result = audit(image, root)
            self.assertEqual(result['candidates'], [{'va': 0x401021}])
            self.assertEqual(result['indexed_without_function_entry'], [0x401030])
            table, = result['tables']
            self.assertEqual(table['pointer_evidence'], 'fixed_base_rtti')
            self.assertEqual(table['subobject_offset'], 4)
            self.assertEqual([row['function_entry'] for row in table['entries']], [False, True, False])
            self.assertTrue(all(reference['relocation'] is None for row in result['target_references']
                                for reference in row['references']))
            put32(data, 0x78, 0x402048)
            bind()
            self.assertEqual(audit(image, root)['tables'], [])

    def test_rejects_indirect_rows_before_header(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); image = root / 'game.exe'; image.write_bytes(pe32())
            sha = hashlib.sha256(image.read_bytes()).hexdigest()
            trace = root / 'run.jsonl'; trace.write_text('\n'.join(json.dumps(row) for row in (
                {'type': 'indirect', 'branch': 'call', 'target': {'rva': 0x120}},
                {'type': 'run', 'sha256': sha, 'image_base': 0x700000})) + '\n')
            with self.assertRaisesRegex(ValueError, 'precedes run header'):
                compiler.compile_traces(image, [trace])


if __name__ == '__main__':
    unittest.main()
