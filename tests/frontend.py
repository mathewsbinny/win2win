from __future__ import annotations
import json
import os
import hashlib
import importlib.util
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from fixtures import make_pe, with_crt_initializers, with_imports, put16, put32

EXE = pathlib.Path(sys.argv.pop(1)).resolve()
class Frontend(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=pathlib.Path(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()
    def invoke(self, command, data, *args, expected=0):
        p=self.path/'input.exe';p.write_bytes(data)
        result=subprocess.run([str(EXE),command,str(p),*map(str,args)],capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,expected,result.stderr)
        return result
    def cfg(self,code,*args):
        return json.loads(self.invoke('cfg',make_pe(bytes.fromhex(code)),*args).stdout)
    def test_prologue_exclusion_is_trial_only_and_preserves_direct_entries(self):
        code = bytes.fromhex('c3').ljust(0x10, bytes([0xcc]))
        code += bytes.fromhex('e911000000')
        code = code.ljust(0x26, bytes([0xcc])) + bytes.fromhex('fac3')
        code = code.ljust(0x35, bytes([0xcc])) + bytes.fromhex('e9d6ffffff')
        image = make_pe(code)
        seeds = self.path / 'trial-seeds.txt'
        seeds.write_text('0x401026\n', encoding='ascii')
        excluded = self.path / 'excluded.txt'
        excluded.write_text('0x401010\n', encoding='ascii')
        result = self.invoke('verify-indirect-batch', image, '--trial-seed-file', seeds,
                             '--exclude-new-prologue-file', excluded, expected=3)
        report = json.loads(result.stdout)
        self.assertEqual(report['trial_prologue_exclusions'], [
            {'pc': 0x401010, 'skipped_guess': True, 'admitted': False},
        ])
        self.assertEqual(report['lost_boundaries'], [])
        self.assertEqual(report['unliftable_new_boundaries'], [0x401026])

        seeds.write_text('0x401026\n0x401035\n', encoding='ascii')
        result = self.invoke('verify-indirect-batch', image, '--trial-seed-file', seeds,
                             '--exclude-new-prologue-file', excluded, expected=3)
        report = json.loads(result.stdout)
        self.assertEqual(report['trial_prologue_exclusions'], [
            {'pc': 0x401010, 'skipped_guess': False, 'admitted': True},
        ])
        self.assertEqual(report['lost_boundaries'], [])

        output = self.path / 'project'
        self.invoke('project', image, output, '--exclude-new-prologue-file', excluded, expected=1)
        self.assertFalse(output.exists())
        excluded.write_text('0x401000\n', encoding='ascii')
        protected = self.invoke('verify-indirect-batch', image, '--trial-seed-file', seeds,
                                '--exclude-new-prologue-file', excluded, expected=1)
        self.assertIn('cannot exclude an existing boundary or protected entry', protected.stderr)

    def test_trial_preserves_baseline_instruction_spans(self):
        code = bytes.fromhex('e92b000000').ljust(0x0f, b'\xcc')
        code += bytes.fromhex('68 b81131c0c3 c3')
        code = code.ljust(0x30, b'\xcc') + bytes.fromhex('e9dbffffff')
        image = make_pe(code)
        seeds = self.path / 'trial-seeds.txt'
        seeds.write_text('0x40100f\n0x401012\n', encoding='ascii')
        result = self.invoke('verify-indirect-batch', image, '--trial-seed-file', seeds,
                             '--preserve-baseline-layout', expected=3)
        report = json.loads(result.stdout)
        self.assertTrue(report['preserve_baseline_layout'])
        self.assertEqual(report['lost_boundaries'], [])
        self.assertEqual(report['lost_edges'], 0)
        self.assertEqual(report['requested_trial_roots'], [0x40100f, 0x401012])
        self.assertEqual(sorted(report['unadmitted_trial_roots']), [0x40100f, 0x401012])
        original_jump = {'from': 0x401030, 'to': 0x401010, 'kind': 'jump_direct', 'detail': ''}
        self.assertEqual(report['layout_conflicts'], [
            {'attempted_pc': pc, 'attempted_size': size, 'baseline_pc': 0x401010, 'baseline_size': 5,
             'attempted_root': True, 'baseline_root': False, 'trial_incoming': [],
             'baseline_incoming': [original_jump]}
            for pc, size in [(0x40100f, 5), (0x401012, 2)]
        ])

        transfer = code[:0x20] + bytes.fromhex('e9edffffff') + code[0x25:]
        seeds.write_text('0x401020\n', encoding='ascii')
        result = self.invoke('verify-indirect-batch', make_pe(transfer), '--trial-seed-file', seeds,
                             '--preserve-baseline-layout', expected=3)
        [collision] = json.loads(result.stdout)['layout_conflicts']
        self.assertFalse(collision['attempted_root'])
        self.assertEqual(collision['trial_incoming'], [
            {'from': 0x401020, 'to': 0x401012, 'kind': 'jump_direct', 'detail': ''},
        ])
        self.assertEqual(collision['baseline_incoming'], [original_jump])
        usable = code.ljust(0x40, b'\xcc') + bytes.fromhex('31c0 c3')
        seeds.write_text('0x401040\n', encoding='ascii')
        result = self.invoke('verify-indirect-batch', make_pe(usable), '--trial-seed-file', seeds,
                             '--preserve-baseline-layout')
        report = json.loads(result.stdout)
        self.assertTrue(report['accepted'])
        self.assertEqual(report['added_boundaries'], 2)
        self.assertEqual(report['layout_conflicts'], [])
        self.assertEqual(report['lost_boundaries'], [])
        self.assertEqual(report['lost_edges'], 0)

        seeds.write_text('0x401012\n0x401040\n', encoding='ascii')
        isolated = self.invoke('verify-indirect-batch', make_pe(usable), '--trial-seed-file', seeds,
                               '--preserve-baseline-layout', '--isolate-trial-seeds', expected=3)
        matrix = json.loads(isolated.stdout)
        self.assertEqual(matrix['schema'], 'win2win.indirect-seed-isolation.v1')
        self.assertFalse(matrix['accepted'])
        rejected, accepted = matrix['trials']
        self.assertEqual(rejected['root'], 0x401012)
        self.assertEqual(rejected['report']['requested_trial_roots'], [0x401012])
        self.assertEqual(rejected['report']['unadmitted_trial_roots'], [0x401012])
        self.assertEqual(report['requested_trial_roots'], [0x401040])
        self.assertEqual(accepted, {'root': 0x401040, 'report': report})
        self.invoke('verify-indirect-batch', make_pe(usable), '--isolate-trial-seeds', expected=1)

        output = self.path / 'project'
        self.invoke('project', image, output, '--preserve-baseline-layout', expected=1)
        self.assertFalse(output.exists())

    def test_flag_branch_audit_preserves_independent_ingress(self):
        # TEST clears CF, so JB cannot take its edge through this predecessor.
        code = bytes.fromhex('c3').ljust(0x10, b'\xcc') + bytes.fromhex('85c0 7204 c3')
        image = make_pe(code.ljust(0x18, b'\xcc') + bytes.fromhex('fa ffe0'))
        seeds = self.path / 'flag-audit-seeds.txt'
        for extra, witnesses, removed in (
            ('', 1, [0x401018]),
            ('0x401018\n', 1, []),
            ('0x401012\n', 0, []),
        ):
            with self.subTest(extra=extra):
                seeds.write_text('0x401010\n' + extra, encoding='ascii')
                result = self.invoke('verify-indirect-batch', image, '--trial-seed-file', seeds,
                                     '--preserve-baseline-layout', '--audit-flag-branches', expected=3)
                report = json.loads(result.stdout)
                self.assertFalse(report['accepted'])
                self.assertEqual(report['unliftable_new_boundaries'], [0x401018])
                self.assertEqual(report['new_open_sites'], [0x401019])
                audit = report['flag_branch_audit']
                self.assertEqual(len(audit['witnesses']), witnesses)
                self.assertEqual(audit['unsupported_removed_in_projection'], removed)
                self.assertEqual(audit['reachable_unsupported'], int(bool(extra)))
                self.assertEqual(audit['open_sites_removed_in_projection'], [] if extra else [0x401019])
                self.assertEqual(audit['reachable_new_open_sites'], [0x401019] if extra else [])
                self.assertEqual(audit['reachable_new_open'], int(bool(extra)))
                self.assertEqual(audit['previously_admitted_new_open_sites'], [])
                self.assertEqual(audit['new_open_sites_outside_recorded_reach'], [])
                if extra:
                    entry = int(extra.strip(), 16)
                    transfers = [] if entry == 0x401018 else [
                        {'from': 0x401012, 'to': 0x401018, 'kind': 'branch_taken'},
                    ]
                    self.assertEqual(audit['residual_paths'], [{
                        'pc': 0x401018, 'entry': entry, 'path_edges': len(transfers),
                        'omitted_transfers': 0, 'transfers': transfers,
                    }])
                    self.assertEqual(audit['residual_open_paths'], [{
                        'pc': 0x401019, 'entry': entry, 'path_edges': len(transfers) + 1,
                        'omitted_transfers': 0, 'transfers': transfers,
                    }])
                    self.assertEqual([row['pc'] for row in audit['residual_ingress']], [entry])
                    ingress = audit['residual_ingress'][0]
                    self.assertTrue(ingress['requested_root'])
                    self.assertEqual(ingress['baseline_source_edge_count'], 0)
                    self.assertIsNone(ingress['sample_baseline_source_edge'])
                else:
                    self.assertEqual(audit['residual_open_paths'], [])
                    self.assertEqual(audit['residual_ingress'], [])
                if witnesses:
                    self.assertEqual(audit['witnesses'][0], {
                        'branch': 0x401012, 'producer': 0x401010, 'flag': 'CF', 'value': 0,
                        'excluded_target': 0x401018,
                    })

    def test_flag_branch_audit_tracks_taken_and_not_taken_ingress(self):
        # JNZ fallthrough makes the following JZ true. A jump into JZ
        # independently of JNZ must keep both outcomes.
        complement = bytes.fromhex('75 0e 74 08 fa ffe0').ljust(0x0c, b'\xcc') + b'\xc3'
        complement = complement.ljust(0x10, b'\xcc') + b'\xc3'
        # A taken JZ makes the next JZ true even at a noncontiguous target.
        repeat = bytes.fromhex('74 04 c3 cc cc cc 74 04 fa ffe0 cc c3')
        for body, branch, rejected, taken in ((complement, 0x401012, 0x401014, False),
                                              (repeat, 0x401016, 0x401018, True)):
            for extra in ('', f'{branch:#x}\n'):
                with self.subTest(branch=branch, extra=extra):
                    image = make_pe(b'\xc3'.ljust(0x10, b'\xcc') + body)
                    seeds = self.path / 'condition-audit-seeds.txt'
                    seeds.write_text('0x401010\n' + extra, encoding='ascii')
                    result = self.invoke('verify-indirect-batch', image, '--trial-seed-file', seeds,
                                         '--preserve-baseline-layout', '--audit-flag-branches', expected=3)
                    report = json.loads(result.stdout)
                    self.assertEqual(report['unliftable_new_boundaries'], [rejected])
                    audit = report['flag_branch_audit']
                    self.assertEqual(audit['unsupported_removed_by_condition_witnesses'],
                                     [] if extra else [rejected])
                    self.assertEqual(report['new_open_sites'], [rejected + 1])
                    self.assertEqual(audit['open_sites_removed_by_condition_witnesses'],
                                     [] if extra else [rejected + 1])
                    self.assertEqual(audit['condition_witnesses'], [] if extra else [{
                        'branch': branch, 'predecessor': 0x401010, 'predecessor_taken': taken,
                        'excluded_target': rejected,
                    }])

    def test_pinned_trace_batch_checks_all_streams_and_combines_safe_roots(self):
        body = bytes.fromhex('ffd0 c3').ljust(0x10, b'\xcc')
        body += bytes.fromhex('b801000000 c3').ljust(0x10, b'\xcc')
        body += bytes.fromhex('fa c3').ljust(0x10, b'\xcc')
        body += bytes.fromhex('b890909090 c3')
        image = make_pe(body)
        pinned = self.path / 'pinned'
        self.invoke('graph-export', image, pinned, '--entry-only', '--max-instructions', '50')
        for stream in sorted(pinned.iterdir()):
            with self.subTest(stream=stream.name):
                original = stream.read_bytes()
                stream.write_bytes((bytes([original[0] ^ 1]) + original[1:]) if original else b'\0')
                try:
                    error = self.invoke('verify-indirect-batch', image, '--entry-only',
                                        '--max-instructions', '50', '--baseline-only',
                                        '--baseline-graph', pinned, expected=1)
                    self.assertIn(stream.name, error.stderr)
                finally:
                    stream.write_bytes(original)

        trace = self.path / 'trace.json'
        sha = hashlib.sha256(image).hexdigest()
        trace.write_text(json.dumps({
            'schema': 'win2win.local-trace.v1',
            'indirect_targets': [
                {'image_sha256': sha, 'target_rva': 0x1010, 'kind': 'indirect-call', 'count': 3},
                {'image_sha256': sha, 'target_rva': 0x1020, 'kind': 'indirect-call', 'count': 2},
            ],
            'indirect_edges': [
                {'image_sha256': sha, 'source_rva': 0x1000, 'target_rva': 0x1010,
                 'kind': 'indirect-call', 'count': 2},
            ],
        }), encoding='utf-8')
        script = pathlib.Path(__file__).resolve().parents[1] / 'tools/verify_trace_batch.py'
        out = self.path / 'trace-batch'
        command = [sys.executable, '-B', str(script), '--tool', str(EXE), '--image',
                   str(self.path / 'input.exe'), '--graph', str(pinned), '--trace', str(trace),
                   '--out', str(out)]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        report = json.loads((out / 'batch.json').read_text(encoding='utf-8'))
        self.assertEqual(report['status'], 'partially_verified')
        self.assertEqual(report['verified_seeds'], [0x401010])
        self.assertEqual(report['isolated_rejections'], [0x401020])
        self.assertEqual((out / 'verified-seeds.txt').read_text(), '0x00401010\n')
        baseline_sha = hashlib.sha256(''.join(
            hashlib.sha256(file.read_bytes()).hexdigest() for file in sorted(pinned.iterdir())
        ).encode('ascii')).hexdigest()
        isolated = json.loads((out / 'isolation.json').read_bytes())
        self.assertEqual(isolated['baseline_graph_sha256'], baseline_sha)
        self.assertEqual(isolated['input_sha256'], sha)
        for trial in isolated['trials']:
            self.assertEqual(trial['report']['requested_trial_roots'], [trial['root']])
            self.assertEqual(trial['report']['baseline_graph_sha256'], baseline_sha)
        combined = json.loads((out / 'combined.json').read_bytes())
        self.assertEqual(combined['baseline_graph_sha256'], baseline_sha)
        self.assertEqual(combined['requested_trial_roots'], [0x401010])
        audit = json.loads((out / 'trace-edge-audit.json').read_text(encoding='utf-8'))
        self.assertEqual(audit['candidates'], [{'va': 0x401010, 'observations': 3},
                                               {'va': 0x401020, 'observations': 2}])

        limited = self.path / 'trace-limited'
        completed = subprocess.run(command[:-1] + [str(limited), '--limit', '1'],
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        limited_report = json.loads((limited / 'batch.json').read_bytes())
        self.assertEqual(limited_report['status'], 'partially_verified')
        self.assertEqual(limited_report['verified_seeds'], [0x401010])
        self.assertEqual(limited_report['deferred'], [0x401020])
        self.assertEqual(limited_report['isolated_rejections'], [])
        self.assertEqual((limited / 'verified-seeds.txt').read_text(), '0x00401010\n')

        trace.write_text(json.dumps({
            'schema': 'win2win.local-trace.v1',
            'indirect_targets': [{'image_sha256': sha, 'target_rva': 0x1000, 'kind': 'indirect-call'}],
        }), encoding='utf-8')
        indexed = self.path / 'indexed-batch'
        completed = subprocess.run(command[:-1] + [str(indexed)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads((indexed / 'batch.json').read_text())['status'], 'no_candidates')
        checked = json.loads((indexed / 'baseline.json').read_bytes())
        self.assertTrue(checked['matches'])
        self.assertEqual(checked['input_sha256'], sha)
        self.assertEqual(checked['baseline_graph_sha256'], baseline_sha)
        self.assertFalse((indexed / 'verified-seeds.txt').exists())

        # The second seed starts inside the first seed's MOV immediate.
        trace.write_text(json.dumps({
            'schema': 'win2win.local-trace.v1',
            'indirect_targets': [
                {'image_sha256': sha, 'target_rva': rva, 'kind': 'indirect-call'}
                for rva in (0x1030, 0x1031)
            ],
        }), encoding='utf-8')
        conflict = self.path / 'conflicting-batch'
        completed = subprocess.run(command[:-1] + [str(conflict)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertTrue(json.loads((conflict / 'isolation.json').read_text())['accepted'])
        self.assertFalse(json.loads((conflict / 'combined.json').read_text())['accepted'])
        self.assertFalse((conflict / 'verified-seeds.txt').exists())
        cache_dir = str(self.path / 'trace-isolation-cache')
        for name, expected_hits in (('conflict-cold', []), ('conflict-warm', [0x401030, 0x401031])):
            cached = self.path / name
            completed = subprocess.run(command[:-1] + [str(cached), '--cache-dir', cache_dir],
                                       capture_output=True, text=True, timeout=30)
            self.assertEqual(completed.returncode, 3, completed.stderr)
            record = json.loads((cached / 'batch.json').read_bytes())
            self.assertEqual(record['isolation_cache']['hits'], expected_hits)
            self.assertFalse(json.loads((cached / 'combined.json').read_bytes())['accepted'])
            self.assertFalse((cached / 'verified-seeds.txt').exists())

        # One independent root can survive without choosing between the conflicting entries.
        trace.write_text(json.dumps({
            'schema': 'win2win.local-trace.v1',
            'indirect_targets': [
                {'image_sha256': sha, 'target_rva': rva, 'kind': 'indirect-call'}
                for rva in (0x1010, 0x1030, 0x1031)
            ],
        }), encoding='utf-8')
        for budget in (3, 4):
            with self.subTest(conflict_probe_budget=budget):
                destination = self.path / f'conflict-probes-{budget}'
                completed = subprocess.run(command[:-1] + [str(destination), '--cache-dir', cache_dir,
                                           '--combined-conflict-probes', str(budget)],
                                           capture_output=True, text=True, timeout=30)
                self.assertEqual(completed.returncode, 3, completed.stderr)
                batch = json.loads((destination / 'batch.json').read_bytes())
                probes = batch['combined_conflicts']
                self.assertFalse(json.loads((destination / 'combined.json').read_bytes())['accepted'])
                self.assertEqual(probes['required_budget'], 4)
                if budget == 3:
                    self.assertEqual(probes['status'], 'insufficient_budget')
                    self.assertFalse(probes['omissions'])
                    self.assertFalse((destination / 'verified-seeds.txt').exists())
                    continue
                self.assertEqual(batch['status'], 'partially_verified')
                self.assertEqual(batch['verified_seeds'], [0x401010])
                self.assertEqual(probes['status'], 'remainder_verified')
                self.assertEqual(probes['held_roots'], [0x401030, 0x401031])
                self.assertEqual([(row['root'], row['accepted']) for row in probes['omissions']],
                                 [(0x401010, False), (0x401030, True), (0x401031, True)])
                self.assertTrue(json.loads((destination / 'combined-remainder.json').read_bytes())['accepted'])
                self.assertEqual((destination / 'verified-seeds.txt').read_text(), '0x00401010\n')

    @unittest.skipUnless(importlib.util.find_spec('pefile'), 'offline vtable audit requires pefile')
    def test_vtable_inventory_trials_preserve_slot_provenance(self):
        # The entry jumps back to the baseline MOV through a later block.
        # A seed inside the MOV's immediate decodes first in the trial.
        code = bytes.fromhex('e92b000000').ljust(0x10, b'\xcc')
        code += bytes.fromhex('b8c3000000 c3')
        code = code.ljust(0x30, b'\xcc') + bytes.fromhex('e9dbffffff')
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('83e904 c3')
        code = code.ljust(0x50, b'\xcc') + bytes.fromhex('33c0 c3')
        data = bytearray(0x100)
        for offset, value in ((0, 0x402040), (4, 0x401010), (8, 0x401040), (12, 0x401011),
                              (0x18, 0x402040), (0x1c, 0x401040), (0x44, 4),
                              (0x4c, 0x402060), (0x50, 0x402080), (0x88, 1), (0xa0, 0x401050)):
            put32(data, offset, value)
        data[0x68:0x70] = b'.?AVC@@\0'
        struct.pack_into('<II10H', data, 0xb0, 0x2000, 28, 0x3000, 0x3004, 0x3008, 0x300c,
                         0x3018, 0x301c, 0x304c, 0x3050, 0x30a0, 0)
        image = make_pe(code, data)
        put32(image, 0x98+96+5*8, 0x20b0)
        put32(image, 0x98+100+5*8, 28)
        graph = self.path / 'vtable-baseline'
        self.invoke('graph-export', image, graph, '--entry-only', '--max-instructions', '50')
        pins = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in graph.iterdir()}
        root = pathlib.Path(__file__).resolve().parents[1]
        inventory = self.path / 'vtable-inventory.json'
        result = subprocess.run(
            [sys.executable, '-B', str(root / 'tools/audit_relocated_vtables.py'),
             '--image', str(self.path / 'input.exe'), '--graph', str(graph), '--out', str(inventory)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        source = json.loads(inventory.read_bytes())
        self.assertEqual(source['candidates'], [{'va': 0x401011}, {'va': 0x401040}])

        command = [sys.executable, '-B', str(root / 'tools/verify_trace_batch.py'),
                   '--tool', str(EXE), '--image', str(self.path / 'input.exe'), '--graph', str(graph),
                   '--vtable-audit', str(inventory)]
        out = self.path / 'vtable-seed-batch'
        completed = subprocess.run(command + ['--out', str(out)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        batch = json.loads((out / 'batch.json').read_bytes())
        self.assertEqual(batch['status'], 'partially_verified')
        self.assertEqual(batch['graph_sha256'], pins)
        self.assertEqual(batch['verified_seeds'], [0x401040])
        self.assertEqual(batch['isolated_rejections'], [0x401011])
        self.assertEqual((out / 'verified-seeds.txt').read_text(), '0x00401040\n')
        self.assertEqual((out / 'protected-vtable-pcs.txt').read_text(), '0x00401010\n')
        decisions = {row['va']: row for row in batch['results']}
        self.assertEqual({va: row['status'] for va, row in decisions.items()}, {
            0x401010: 'already_indexed', 0x401011: 'layout_sensitive',
            0x401040: 'verified', 0x401050: 'reference_only',
        })
        self.assertEqual(decisions[0x401011]['layout_conflict_count'], 1)
        self.assertTrue(decisions[0x401011]['unadmitted_trial_root'])
        self.assertEqual([ref['slot_va'] for ref in decisions[0x401040]['references']],
                         [0x402008, 0x40201c])
        self.assertTrue(decisions[0x401050]['references'][0]['mapped_writable'])
        trial_evidence = {row['root']: row for row in batch['isolated_trial_evidence']}
        self.assertEqual(set(trial_evidence), {0x401011, 0x401040})
        self.assertFalse(trial_evidence[0x401011]['accepted'])
        self.assertTrue(trial_evidence[0x401040]['accepted'])
        self.assertEqual(batch['shared_downstream_frontiers'], [])

        cache_dir = self.path / 'vtable-isolation-cache'
        cached_command = command + ['--cache-dir', str(cache_dir)]

        def cached_batch(name, *options):
            destination = self.path / name
            completed = subprocess.run(cached_command + ['--out', str(destination), *options],
                                       capture_output=True, text=True, timeout=30)
            self.assertEqual(completed.returncode, 3, completed.stderr)
            return destination, json.loads((destination / 'batch.json').read_bytes())

        cold, cold_batch = cached_batch('cache-cold', '--limit', '1')
        self.assertEqual(cold_batch['isolation_cache']['misses'], [0x401011])
        self.assertTrue((cold / 'isolation.log').is_file())
        warm_rejected, warm_rejected_batch = cached_batch('cache-warm-rejected', '--limit', '1')
        self.assertEqual(warm_rejected_batch['isolation_cache']['hits'], [0x401011])
        self.assertTrue(json.loads((warm_rejected / 'baseline.json').read_bytes())['matches'])
        self.assertFalse((warm_rejected / 'isolation.log').exists())
        partial, partial_batch = cached_batch('cache-partial')
        self.assertEqual(partial_batch['isolation_cache']['hits'], [0x401011])
        self.assertEqual(partial_batch['isolation_cache']['misses'], [0x401040])
        self.assertEqual((partial / 'trial-seed-misses.txt').read_text(), '0x00401040\n')
        fully_warm, warm_batch = cached_batch('cache-warm')
        self.assertEqual(warm_batch['isolation_cache']['hits'], [0x401011, 0x401040])
        self.assertEqual(warm_batch['verified_seeds'], [0x401040])
        self.assertEqual(warm_batch['isolated_trial_evidence'], batch['isolated_trial_evidence'])
        self.assertEqual(json.loads((fully_warm / 'isolation.json').read_bytes()),
                         json.loads((out / 'isolation.json').read_bytes()))
        self.assertTrue((fully_warm / 'combined.log').is_file())
        self.assertFalse((fully_warm / 'isolation.log').exists())

        with_control, control_batch = cached_batch('cache-warm-with-layout-control', '--audit-layout-control')
        control = control_batch['layout_control']
        self.assertTrue(control['accepted'])
        self.assertEqual(control_batch['verified_seeds'], batch['verified_seeds'])
        self.assertEqual(control_batch['isolated_rejections'], batch['isolated_rejections'])
        self.assertEqual(control['address_sets'], {'unliftable_new_boundaries': [], 'new_open_sites': []})
        self.assertEqual([row['root'] for row in control['isolated_trial_deltas']], [0x401011, 0x401040])
        control_report = with_control / control['report']
        self.assertEqual(control['report_sha256'], hashlib.sha256(control_report.read_bytes()).hexdigest())
        control_command = json.loads((with_control / 'layout-control.log').read_text().splitlines()[0])
        self.assertNotIn('--trial-seed-file', control_command)

        receipt, = cache_dir.glob('*/00401040.json')
        altered = json.loads(receipt.read_bytes())
        altered['trial']['report']['accepted'] = False
        receipt.write_text(json.dumps(altered), encoding='utf-8')
        recomputed, recomputed_batch = cached_batch('cache-recomputed')
        self.assertEqual(recomputed_batch['isolation_cache']['invalid'], [0x401040])
        self.assertTrue((recomputed / 'isolation-misses.log').is_file())
        self.assertEqual(recomputed_batch['verified_seeds'], [0x401040])

        stream = graph / 'edges.u32le'
        original = stream.read_bytes()
        stream.write_bytes(original + b'\0')
        try:
            altered_out = self.path / 'cache-altered-graph'
            completed = subprocess.run(cached_command + ['--out', str(altered_out)],
                                       capture_output=True, text=True, timeout=30)
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertFalse((altered_out / 'verified-seeds.txt').exists())
            self.assertIn('edges.u32le', (altered_out / 'isolation.log').read_text())
        finally:
            stream.write_bytes(original)

        limited = self.path / 'vtable-limited'
        completed = subprocess.run(command + ['--out', str(limited), '--limit', '1'],
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 3, completed.stderr)
        limited_batch = json.loads((limited / 'batch.json').read_bytes())
        self.assertEqual(limited_batch['results'][2]['status'], 'deferred')
        self.assertEqual(limited_batch['isolated_trial_evidence'], [trial_evidence[0x401011]])
        self.assertFalse((limited / 'verified-seeds.txt').exists())

        source['candidates'].append({'va': 0x401050})
        inventory.write_text(json.dumps(source), encoding='utf-8')
        rejected = self.path / 'vtable-invalid-input'
        completed = subprocess.run(command + ['--out', str(rejected)], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn('vtable candidate list disagrees with unindexed RTTI references', completed.stderr)
        self.assertFalse(rejected.exists())

        # The image hashes and candidate ledger can agree while a stale
        # inventory misclassifies a real data relocation as an RTTI slot.
        for row in source['target_references']:
            if row['va'] == 0x401050:
                row['references'][0]['kind'] = 'rtti_vtable_slot'
        inconsistent = self.path / 'vtable-relocation-misclassified'
        inventory.write_text(json.dumps(source), encoding='utf-8')
        completed = subprocess.run(cached_command + ['--out', str(inconsistent)],
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn('vtable references disagree with the pinned PE32 scan', completed.stderr)
        self.assertFalse(inconsistent.exists())

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('capstone', 'unicorn')),
                         'offline dispatch replay requires Capstone and Unicorn')
    def test_trace_dispatch_replay_keeps_pre_push_operand_and_reports_skips(self):
        # call [esp-4]; ret. The return address overwrites the input pointer.
        code = bytes.fromhex('ff5424fc c3').ljust(0x10, b'\xcc')
        code += bytes.fromhex('ffe4').ljust(0x10, b'\xcc') + bytes.fromhex('c3')
        image = make_pe(code)
        graph = self.path / 'dispatch-graph'
        self.invoke('graph-export', image, graph, '--entry-only',
                    '--seed', '0x401010', '--seed', '0x401020')
        sha = hashlib.sha256(image).hexdigest()
        trace = self.path / 'dispatch-trace.json'
        trace.write_text(json.dumps({'schema': 'win2win.local-trace.v1', 'indirect_edges': [
            {'image_sha256': sha, 'source_rva': rva, 'target_rva': 0x1020, 'kind': kind}
            for rva, kind in ((0x1000, 'indirect-call'), (0x1010, 'indirect-jump'))
        ]}), encoding='utf-8')
        root = pathlib.Path(__file__).resolve().parents[1]
        audit = self.path / 'dispatch-audit.json'
        result = subprocess.run([sys.executable, '-B', str(root / 'tools/audit_trace_edges.py'),
                                 '--trace', str(trace), '--graph', str(graph), '--out', str(audit)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.path / 'dispatch-replay'
        result = subprocess.run([sys.executable, '-B', str(root / 'tests/replay_trace_dispatch.py'),
                                 'prepare', '--image', str(self.path / 'input.exe'), '--graph', str(graph),
                                 '--audit', str(audit), '--out', str(out)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 3, result.stderr)
        plan = json.loads((out / 'plan.json').read_bytes())
        accepted, skipped = plan['pairs']
        self.assertEqual(accepted['bytes'], 'ff5424fc')
        self.assertEqual(accepted['vector'], 0)
        self.assertIn('unsupported stack context', skipped['skipped'])
        transfer, dispatch = json.loads((out / 'oracle.json').read_bytes())['cases']
        self.assertEqual(transfer['eip'], 0x401020)
        self.assertEqual(transfer['dumps'][0]['hex'], '04104000a5a5a5a5')
        self.assertEqual(dispatch['eip'], 0x401021)
        self.assertEqual(dispatch['regs'][6], transfer['regs'][6]+1)

        import replay_trace_dispatch
        from unittest.mock import patch

        runner = self.path / 'authored-runner.exe'
        runner.write_bytes(b'runner hash fixture')
        cases = [dict(case, entry=0x401000, defined_flags=replay_trace_dispatch.diff.STATUS_FLAGS_MASK,
                      executed_instructions=index + 1) for index, case in enumerate((transfer, dispatch))]
        document = {'schema': 'win2win.diff-results.v1', 'cases': cases}

        def write_runner_receipt(command, **_):
            pathlib.Path(command[4]).write_text(json.dumps(document), encoding='utf-8')

        with patch.object(replay_trace_dispatch.subprocess, 'run', side_effect=write_runner_receipt):
            self.assertEqual(replay_trace_dispatch.verify(out, runner), (1, 2))
        verified = json.loads((out / 'verification.json').read_bytes())
        self.assertEqual((verified['matched_transfers'], verified['matched_target_dispatch'],
                          verified['skipped_pairs'], verified['mismatched_pairs']), (1, 1, 1, 0))
        self.assertEqual([row['verification_status'] for row in verified['pairs']], ['matched', 'skipped'])
        self.assertEqual(verified['plan_sha256'], hashlib.sha256((out / 'plan.json').read_bytes()).hexdigest())
        self.assertEqual(verified['translated_sha256'],
                         hashlib.sha256((out / 'translated.json').read_bytes()).hexdigest())

        receipt = out / 'verification.json'
        pin = hashlib.sha256(receipt.read_bytes()).hexdigest()
        reused_out = self.path / 'reuse-transfer'
        with self.assertRaisesRegex(ValueError, 'no supported transfer contexts'):
            replay_trace_dispatch.prepare(self.path / 'input.exe', graph, audit, reused_out,
                                          reuse_receipts=[(receipt, pin), (receipt, pin)])
        reuse = json.loads((reused_out / 'reuse.json').read_bytes())
        self.assertEqual((len(reuse['reused_pairs']), reuse['pending_pairs']), (1, 1))
        self.assertEqual(reuse['reused_pairs'][0]['receipt_sha256'], pin)
        reject_out = self.path / 'reuse-wrong-digest'
        with self.assertRaisesRegex(ValueError, 'receipt SHA-256 mismatch'):
            replay_trace_dispatch.prepare(self.path / 'input.exe', graph, audit, reject_out,
                                          reuse_receipts=[(receipt, '0' * 64)])
        self.assertFalse(reject_out.exists())
        inconsistent = out / 'inconsistent.json'
        inconsistent.write_text(json.dumps(dict(verified, target_code='original_first_instruction')),
                                encoding='utf-8')
        inconsistent_pin = hashlib.sha256(inconsistent.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'metadata disagrees with its plan'):
            replay_trace_dispatch.prepare(self.path / 'input.exe', graph, audit, reject_out, True,
                                          reuse_receipts=[(inconsistent, inconsistent_pin)])
        wrong_pairs = [dict(verified['pairs'][0], target_va=0x401024), verified['pairs'][1]]
        inconsistent.write_text(json.dumps(dict(verified, pairs=wrong_pairs)), encoding='utf-8')
        inconsistent_pin = hashlib.sha256(inconsistent.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'pair disagrees with its plan'):
            replay_trace_dispatch.prepare(self.path / 'input.exe', graph, audit, reject_out,
                                          reuse_receipts=[(inconsistent, inconsistent_pin)])

        # An empty success from the runner cannot reuse the previously published receipt.
        with patch.object(replay_trace_dispatch.subprocess, 'run'), self.assertRaises(FileNotFoundError):
            replay_trace_dispatch.verify(out, runner)
        cases[1]['entry'] = 0x401010
        with patch.object(replay_trace_dispatch.subprocess, 'run', side_effect=write_runner_receipt):
            with self.assertRaisesRegex(ValueError, 'case 1 does not identify'):
                replay_trace_dispatch.verify(out, runner)

        real_target = self.path / 'original-target-replay'
        result = subprocess.run([sys.executable, '-B', str(root / 'tests/replay_trace_dispatch.py'),
                                 'prepare', '--image', str(self.path / 'input.exe'), '--graph', str(graph),
                                 '--audit', str(audit), '--out', str(real_target), '--original-target'],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 3, result.stderr)
        plan = json.loads((real_target / 'plan.json').read_bytes())
        self.assertEqual(plan['target_code'], 'original_first_instruction')
        self.assertEqual(plan['pairs'][0]['target_bytes'], 'c3')
        transfer, returned = json.loads((real_target / 'oracle.json').read_bytes())['cases']
        self.assertEqual(returned['eip'], 0x401004)
        self.assertEqual(returned['regs'][4], transfer['regs'][4]+4)
        stronger = self.path / 'reuse-original-target'
        self.assertEqual(replay_trace_dispatch.prepare(self.path / 'input.exe', graph, audit, stronger, True,
                                                       reuse_receipts=[(receipt, pin)]), (1, 2))
        reuse = json.loads((stronger / 'reuse.json').read_bytes())
        self.assertFalse(reuse['receipts'][0]['eligible'])
        self.assertEqual(reuse['reused_pairs'], [])
        self.assertEqual(json.loads((stronger / 'plan.json').read_bytes())['reuse_sha256'],
                         hashlib.sha256((stronger / 'reuse.json').read_bytes()).hexdigest())

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('capstone', 'unicorn')),
                         'offline dispatch replay requires Capstone and Unicorn')
    def test_trace_dispatch_replay_binds_absolute_pointer_in_data(self):
        import replay_trace_dispatch as replay

        # CALL [0x404020]; RET; a possible target reads that same pointer slot.
        code = bytes.fromhex('ff1520404000 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('a120404000 c3')
        # A second target is a direct jump to a pinned return.
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('eb0e')
        code = code.ljust(0x50, b'\xcc') + b'\xc3'
        code = code.ljust(0x60, b'\xcc') + bytes.fromhex('e80b000000 c3')
        code = code.ljust(0x70, b'\xcc') + b'\xc3'
        image = make_pe(code.ljust(0x3000, b'\xcc'))
        graph = self.path / 'absolute-graph'
        self.invoke('graph-export', image, graph, '--entry-only',
                    '--seed', '0x401020', '--seed', '0x401040', '--seed', '0x401060')
        digest = hashlib.sha256(image).hexdigest()
        audit = self.path / 'absolute-audit.json'
        audit.write_text(json.dumps({'schema': 'win2win.trace-edge-audit.v1',
                                     'graph_sha256': {name: replay.file_sha256(graph / name)
                                                      for name in replay.GRAPH_FILES},
                                     'edges': [{'status': 'unrecorded_transfer', 'image_sha256': digest,
                                                'source_va': 0x401000, 'target_va': va,
                                                'kind': 'indirect-call'} for va in (0x401020, 0x401040, 0x401060)]}),
                         encoding='utf-8')
        for original_target in (False, True):
            out = self.path / f'absolute-{original_target}'
            self.assertEqual(replay.prepare(self.path / 'input.exe', graph, audit, out, original_target), (3, 3))
            plan = json.loads((out / 'plan.json').read_bytes())
            self.assertEqual(plan['pairs'][0]['source_pointer_slot'], 0x404020)
            transfer, target, jump_in, jump_out, call_in, call_out = json.loads((out / 'oracle.json').read_bytes())['cases']
            self.assertEqual(transfer['eip'], 0x401020)
            self.assertEqual(transfer['dumps'][1]['hex'], '20104000')
            self.assertEqual(jump_in['eip'], 0x401040)
            self.assertEqual(jump_in['dumps'][1]['hex'], '40104000')
            if original_target:
                self.assertEqual(target['regs'][0], 0x401020)
                self.assertEqual(jump_out['eip'], 0x401050)
                self.assertEqual(call_out['eip'], 0x401070)
                self.assertEqual(call_out['regs'][4], call_in['regs'][4] - 4)
            else:
                self.assertEqual(target['regs'][6], transfer['regs'][6] + 1)

    def test_full_graph_export_and_pin_gate(self):
        image = make_pe(bytes.fromhex('31c0 7401 40 c3'))
        reference = self.path / 'reference'
        candidate = self.path / 'candidate'
        self.invoke('graph-export', image, reference)
        self.invoke('graph-export', image, candidate)
        self.assertEqual((reference / 'pcs.u32le').read_bytes(),
                         struct.pack('<4I', 0x401000, 0x401002, 0x401004, 0x401005))
        expected_edges = [
            (0x401000, 0x401002, 0), (0x401002, 0x401004, 2), (0x401002, 0x401005, 1),
            (0x401004, 0x401005, 0), (0x401005, 0, 18),
        ]
        self.assertEqual(list(struct.iter_unpack('<III', (reference / 'edges.u32le').read_bytes())),
                         expected_edges)
        self.assertEqual((reference / 'switches.u32le').read_bytes(), b'')
        ingress = (reference / 'ingress.u32le').read_bytes()
        manifest = json.loads((reference / 'graph-manifest.json').read_text(encoding='utf-8'))
        self.assertIn((0x401000,), list(struct.iter_unpack('<I', ingress)))
        self.assertEqual(manifest['ingress']['sha256'], hashlib.sha256(ingress).hexdigest())
        provenance = (reference / 'ingress-provenance.u32le').read_bytes()
        kinds = manifest['ingress_provenance']['kinds']
        self.assertEqual(manifest['ingress_provenance']['sha256'], hashlib.sha256(provenance).hexdigest())
        self.assertIn((0x401000, 0, kinds.index('image_root')), list(struct.iter_unpack('<III', provenance)))


        names = ('pcs.u32le', 'edges.u32le', 'switches.u32le')
        pins = self.path / 'pins.json'
        pins.write_text(json.dumps({
            'directory': reference.name,
            'sha256': {name: hashlib.sha256((reference / name).read_bytes()).hexdigest() for name in names},
        }), encoding='utf-8')
        root = pathlib.Path(__file__).resolve().parents[1]
        verifier = root / 'tools/verify_graph_export.py'
        legacy = root / 'tools/source-reconstruction/verify_graph_export.py'
        def verify(path, command=verifier):
            return subprocess.run([sys.executable, '-B', str(command), str(pins), str(path)],
                                  capture_output=True, text=True, timeout=20)
        report = verify(candidate)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertTrue(json.loads(report.stdout)['matches'])
        compatibility = verify(candidate, legacy)
        self.assertEqual((compatibility.returncode, compatibility.stdout, compatibility.stderr),
                         (report.returncode, report.stdout, report.stderr))

        different_image = self.path / 'different-image'
        self.invoke('graph-export', make_pe(bytes.fromhex('31c0 7401 40 c3'), b'changed'), different_image)
        report = verify(different_image)
        self.assertEqual(report.returncode, 3, report.stderr)
        diff = json.loads(report.stdout)
        self.assertEqual(diff['manifest_mismatches'], ['images'])
        self.assertTrue(all(stream['matches'] for stream in diff['streams'].values()))

        other = self.path / 'other'
        self.invoke('graph-export', make_pe(bytes.fromhex('c3')), other)
        report = verify(other)
        self.assertEqual(report.returncode, 3, report.stderr)
        diff = json.loads(report.stdout)
        self.assertIn('images', diff['manifest_mismatches'])
        self.assertEqual(diff['streams']['pcs.u32le']['removed'], 3)
        self.assertEqual(diff['streams']['edges.u32le']['removed'], 5)
        self.assertEqual(diff['streams']['edges.u32le']['added_sample'], [[0x401000, 0, 18]])

        self.invoke('graph-export', image, reference, expected=1)
        self.assertEqual(verify(candidate).returncode, 0)
        partial = self.path / 'partial'
        self.invoke('graph-export', image, partial, '--max-instructions', '1', expected=1)
        self.assertFalse(partial.exists())

        full_names = (*names, 'graph-manifest.json', 'ingress.u32le', 'ingress-provenance.u32le')
        pins.write_text(json.dumps({
            'directory': reference.name,
            'sha256': {name: hashlib.sha256((reference / name).read_bytes()).hexdigest() for name in full_names},
        }), encoding='utf-8')
        report = verify(candidate)
        self.assertEqual(report.returncode, 0, report.stderr)
        result = json.loads(report.stdout)
        self.assertTrue(result['full_graph_pins'])
        self.assertTrue(result['manifest_file']['matches'])
        self.assertEqual(set(result['streams']), set(full_names) - {'graph-manifest.json'})

        # A self-consistent ingress-only difference still fails the pin check.
        path = candidate / 'ingress.u32le'
        earlier = path.read_bytes()
        ingress_with_extra_boundary = earlier + struct.pack('<I', 0x401100)
        path.write_bytes(ingress_with_extra_boundary)
        manifest_path = candidate / 'graph-manifest.json'
        manifest['ingress']['records'] += 1
        manifest['ingress']['sha256'] = hashlib.sha256(ingress_with_extra_boundary).hexdigest()
        manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        report = verify(candidate)
        self.assertEqual(report.returncode, 3, report.stderr)
        result = json.loads(report.stdout)
        self.assertEqual(result['manifest_mismatches'], ['ingress'])
        self.assertEqual(result['streams']['ingress.u32le']['added_sample'], [[0x401100]])
        self.assertTrue(result['streams']['pcs.u32le']['matches'])
        self.assertFalse(result['manifest_file']['matches'])
        path.write_bytes(earlier)
        report = verify(candidate)
        self.assertEqual(report.returncode, 2, report.stderr)
        self.assertIn('ingress stream disagrees with its manifest', report.stderr)

        missing = self.path / 'missing'
        self.invoke('graph-export', image, missing, '--seed', '0x400000', expected=1)
        self.assertFalse(missing.exists())

    def test_explain_indirect_paths_spill_and_archive(self):
        # Two predecessors store distinct receivers in a slot above the saved EBX.
        # Both converge through a reload and two vtable loads before the indirect call.
        image = make_pe(bytes.fromhex(
            '85c0 7408 89742404 eb06 9090 897c2404 53 8b4c2408 8b11 8b420c 89c3 ffd3 c3'))
        site = 0x40101c
        observations = self.path / 'observations.tsv'
        image_hash = hashlib.sha256(image).hexdigest()
        witness_hash = 'a' * 64
        observations.write_text(
            f'win2win.indirect-observations.v1\t{image_hash}\n'
            f'{site:#x}\t0x401000\t{witness_hash}\t42\tcapture.jsonl\n', encoding='ascii')
        sites = self.path / 'sites.txt'
        sites.write_text(f'{site:#x}\n{site:#x} # duplicate\n', encoding='ascii')
        options = ['--site-file', sites, '--indirect-observations', observations]
        report = json.loads(self.invoke('explain-indirect', image, *options).stdout)
        self.assertEqual(report['input_sha256'], image_hash)
        self.assertEqual(report['site_count'], 1)
        self.assertEqual(report['observed_sites'], 1)
        self.assertEqual(report['observation_singleton_sites'], 1)
        self.assertEqual(report['observation_polymorphic_sites'], 0)
        self.assertEqual(report['observation_confirmed_sites'], 0)
        self.assertEqual(report['observation_conflict_sites'], 0)
        self.assertEqual(report['observation_singleton_unproved_site_addresses'], [site])
        self.assertEqual(report['blocker_sites'], {'entry_state_unproved': 1})
        call, = report['sites']
        self.assertEqual(call['site'], site)
        self.assertEqual({p['remaining_value'] for p in call['paths']}, {'esi','edi'})
        for path in call['paths']:
            self.assertEqual(path['method_slot_bytes'], 12)
            operations = {d['operation'] for d in path['definitions']}
            self.assertTrue({'register_copy','method_pointer_load','receiver_field_load',
                             'stack_load','stack_store'} <= operations)
            self.assertTrue(path['incoming_branches'])
        self.assertEqual(call['archived_targets'], [
            {'target':0x401000,'trace_sha256':witness_hash,'sequence':42,'trace':'capture.jsonl',
             'matches_local_candidate':False}])
        self.assertEqual(call['observation_assessment'], {
            'records':1, 'distinct_targets':1,
            'disposition':'observed_singleton_unproved', 'consensus_target':0x401000})
        summary = json.loads(self.invoke('explain-indirect', image, *options, '--summary').stdout)
        self.assertEqual(summary['blocker_sites'], report['blocker_sites'])
        self.assertEqual(summary['sites'], [])
        self.assertEqual(summary['observation_records'], 1)
        self.assertEqual(summary['observation_singleton_unproved_site_addresses'], [site])
        limited = self.invoke('explain-indirect', image, *options, '--max-instructions', '1', expected=3)
        self.assertTrue(json.loads(limited.stdout)['budget_exhausted'])
        self.invoke('explain-indirect', image, observations, *options, expected=1)
        invalid = observations.read_text(encoding='ascii').replace(image_hash, '0' * 64)
        observations.write_text(invalid, encoding='ascii')
        result = self.invoke('explain-indirect', image, *options, expected=1)
        self.assertIn('input SHA-256 mismatch', result.stderr)

    def test_explain_indirect_candidate_and_blocker(self):
        # A literal vtable install immediately precedes the load. The receiver
        # itself comes from a field with unknown reaching writes.
        code = bytes.fromhex('8b4e04 c70100204000 8b11 ff6204 c3')
        image = make_pe(code, bytes.fromhex('00000000 0e104000'))
        report = json.loads(self.invoke('explain-indirect', image, '--site', '0x40100b').stdout)
        jump, = report['sites']
        path, = jump['paths']
        self.assertEqual(path['blocker'], 'object_field_reaching_writes_unproved')
        self.assertEqual(path['at'], 0x401000)
        self.assertEqual(path['method_slot_bytes'], 4)
        self.assertEqual(path['candidate'], {'store':0x401003,'table':0x402000,
                                            'target':0x40100e,'proven':False})

        summary = json.loads(self.invoke('explain-indirect', image, '--site', '0x40100b',
                                         '--summary').stdout)
        self.assertEqual(summary['candidate_site_addresses'], [0x40100b])
        self.assertEqual(summary['candidate_sites'], 1)
        self.assertEqual(summary['sites'], [])

        observations = self.path / 'observations.tsv'
        image_hash = hashlib.sha256(image).hexdigest()
        witness_hash = 'b' * 64
        observations.write_text(
            f'win2win.indirect-observations.v1\t{image_hash}\n'
            f'0x40100b\t0x40100e\t{witness_hash}\t7\tcapture.jsonl\n', encoding='ascii')
        confirmed = json.loads(self.invoke(
            'explain-indirect', image, '--site', '0x40100b',
            '--indirect-observations', observations).stdout)
        self.assertEqual(confirmed['observation_confirmed_sites'], 1)
        self.assertEqual(confirmed['observation_conflict_sites'], 0)
        self.assertEqual(confirmed['sites'][0]['observation_assessment']['disposition'],
                         'local_candidate_confirmed')

        observations.write_text(
            f'win2win.indirect-observations.v1\t{image_hash}\n'
            f'0x40100b\t0x401000\t{witness_hash}\t8\tcapture.jsonl\n', encoding='ascii')
        conflict = json.loads(self.invoke(
            'explain-indirect', image, '--site', '0x40100b',
            '--indirect-observations', observations).stdout)
        self.assertEqual(conflict['observation_confirmed_sites'], 0)
        self.assertEqual(conflict['observation_conflict_sites'], 1)
        self.assertEqual(conflict['observation_conflict_site_addresses'], [0x40100b])
        self.assertEqual(conflict['sites'][0]['observation_assessment']['disposition'],
                         'local_candidate_conflict')

    def test_explain_indirect_leaf_getter_provenance(self):
        # The near getter loads EAX from an absolute slot and returns.
        code = bytes.fromhex('e808000000 8b10 8b4204 ffd0 c3 a100204000 c3')
        report = json.loads(self.invoke('explain-indirect', make_pe(code), '--site', '0x40100a').stdout)
        path, = report['sites'][0]['paths']
        self.assertEqual(path['blocker'], 'absolute_memory_value_unproved')
        self.assertEqual((path['at'], path['absolute_slot']), (0x40100d, 0x402000))
        self.assertEqual(path['incoming_branches'], [0x401000])
        self.assertEqual(path['definitions'][-1]['operation'], 'absolute_pointer_load')
        self.assertEqual(path['definitions'][-1]['role'], 'receiver')

    def test_explain_indirect_thread_local_receiver(self):
        code = bytes.fromhex('e808000000 8b10 8b4204 ffd0 c3 a100204000 50 ff15a0204000 c3')
        image = with_imports(code)
        image[0x460:0x47f] = b'KeRnEl32.DlL\0'.ljust(31, b'\0')
        image[0x4c2:0x4e2] = b'TlsGetValue\0'.ljust(32, b'\0')
        result = self.invoke('explain-indirect', image, '--site', '0x40100a')
        path, = json.loads(result.stdout)['sites'][0]['paths']
        self.assertEqual(path['blocker'], 'tls_slot_reaching_writes_unproved')
        self.assertEqual(path['thread_local_read'], {
            'index_storage': 0x402000, 'index_load': 0x40100d, 'import_call': 0x401013})
        self.assertNotIn('candidate', path)

        image[0x460:0x47f] = b'other.dll\0'.ljust(31, b'\0')
        result = self.invoke('explain-indirect', image, '--site', '0x40100a')
        path, = json.loads(result.stdout)['sites'][0]['paths']
        self.assertEqual(path['blocker'], 'call_clobber_unproved')
        self.assertNotIn('thread_local_read', path)

    def test_explain_indirect_branching_callee_receiver_literal(self):
        prefix = bytes.fromhex('e813000000 8b5010 8b4204 ffd0 c3').ljust(0x18, b'\xcc')
        # Both paths join before setting EAX. The nested call may clobber
        # EAX and memory, so only the returned address is established.
        body = bytes.fromhex('85c9 7405 e81f000000 b800204000 c3')
        image = make_pe((prefix + body).ljust(0x40, b'\xcc') + b'\xc3')
        result = self.invoke('explain-indirect', image, '--site', '0x40100b')
        path, = json.loads(result.stdout)['sites'][0]['paths']
        self.assertEqual(path['callee_return'], {'entry':0x401018,'eax':0x402000,
                                                 'normal_return_sites':[0x401026]})
        self.assertEqual(path['receiver_vtable_field'], 0x402010)
        self.assertEqual(path['blocker'], 'receiver_vtable_reaching_writes_unproved')
        self.assertNotIn('candidate', path)
        self.assertEqual(path['definitions'][-1]['pc'], 0x401021)

        divergent = bytes.fromhex('85c9 7406 b800204000 c3 b804204000 c3')
        result = self.invoke('explain-indirect', make_pe(prefix + divergent), '--site', '0x40100b')
        path, = json.loads(result.stdout)['sites'][0]['paths']
        self.assertEqual(path['blocker'], 'call_clobber_unproved')
        self.assertNotIn('callee_return', path)

    def test_explain_indirect_constructor_and_receiver_publication(self):
        for gap_hex in ('', '891e', '895e04'):
            with self.subTest(gap=gap_hex):
                # Constructor writes [ECX]. The caller publishes ECX in
                # an object field and reloads it before reading the vtable.
                gap = bytes.fromhex(gap_hex)
                code = bytes.fromhex('e816000000 894e04') + gap
                code += bytes.fromhex('8b4e04 8b11 8b4204 ffd0 c3')
                code = code.ljust(0x1b, b'\xcc') + bytes.fromhex('c70100204000 c3')
                code = code.ljust(0x30, b'\xcc') + b'\xc3'
                image = make_pe(code, bytes.fromhex('00000000 30104000'))
                site = 0x401010 + len(gap)
                result = self.invoke('explain-indirect', image, '--site', hex(site))
                path, = json.loads(result.stdout)['sites'][0]['paths']
                if gap:
                    self.assertNotIn('candidate', path)
                    # A disjoint store preserves the published pointer but may
                    # still overwrite the vtable in the pointed-to object.
                    if gap_hex == '891e':
                        self.assertTrue(any(d['operation']=='object_field_store' for d in path['definitions']))
                else:
                    self.assertEqual(path['candidate'], {'store':0x40101b,'table':0x402000,
                                                         'target':0x401030,'proven':False})
                    self.assertTrue(any(d['operation']=='object_field_store' for d in path['definitions']))

    def test_explain_indirect_collects_branch_and_loop_table_definitions(self):
        cases = (
            ('85d2 7408 c70100204000 eb06 c70108204000', 0x401017, True, (0x401030, 0x401034)),
            ('85d2 7408 c70100204000 eb06 c70608204000', 0x401017, False, (0x401030,)),
            ('c70100204000 4a 75fd', 0x40100e, True, (0x401030,)),
        )
        for prefix, site, complete, targets in cases:
            with self.subTest(prefix=prefix):
                code = bytes.fromhex(prefix + ' 8b11 8b4204 ffd0 c3').ljust(0x30, b'\xcc')
                code += b'\xc3\xcc\xcc\xcc\xc3'
                image = make_pe(code, bytes.fromhex('00000000 30104000 00000000 34104000'))
                report = json.loads(self.invoke('explain-indirect', image, '--site', hex(site)).stdout)
                evidence = [p['reaching_table_stores'] for p in report['sites'][0]['paths']
                            if 'reaching_table_stores' in p]
                self.assertTrue(evidence)
                for record in evidence:
                    self.assertIs(record['all_paths_covered'], complete)
                    self.assertEqual(tuple(c['target'] for c in record['candidates']), targets)

    def test_explain_indirect_prunes_conflicting_repeated_zero_test(self):
        main = '85d2 7408 c70100204000 eb06 c70108204000'
        for redef in (False, True):
            with self.subTest(redef=redef):
                # The taken first branch cannot reach this call unless EDX changes.
                gap = '31d2 42' if redef else ''
                code = bytes.fromhex(main + gap + '85d2 7408 8b11 8b4204 ffd0 c3 c3')
                code = code.ljust(0x30, b'\xcc') + b'\xc3\xcc\xcc\xcc\xc3'
                image = make_pe(code, bytes.fromhex('00000000 30104000 00000000 34104000'))
                site = 0x40101b + (3 if redef else 0)
                report = json.loads(self.invoke('explain-indirect', image, '--site', hex(site)).stdout)
                evidence = next(p['reaching_table_stores'] for p in report['sites'][0]['paths']
                                if 'reaching_table_stores' in p)
                self.assertTrue(evidence['all_paths_covered'])
                self.assertEqual(evidence['pruned_predecessors'], 0 if redef else 1)
                self.assertEqual(tuple(c['target'] for c in evidence['candidates']),
                                 (0x401030, 0x401034) if redef else (0x401030,))

    def test_explain_indirect_fixed_point_tracks_register_and_stack_values(self):
        cases = (
            ('b830104000 4a 75fd ffd0 c3', 0x401008),
            ('6830104000 4a 75fd ff1424 c3', 0x401008),
        )
        for code, site in cases:
            with self.subTest(code=code):
                report = json.loads(self.invoke('explain-indirect', make_pe(bytes.fromhex(code)),
                                                '--site', hex(site)).stdout)
                path, = report['sites'][0]['paths']
                self.assertEqual(path['blocker'], 'literal_definition')
                self.assertEqual(path['at'], 0x401000)

    def test_explain_indirect_summary_reuses_equivalent_loop_states(self):
        # Every arm preserves EAX. Reconverging diamonds would enumerate
        # exponentially many witnesses without merging equal value states.
        code = bytes.fromhex('b830104000') + bytes.fromhex('740190') * 16
        code += bytes.fromhex('4a75cd ffd0 c3')
        report = json.loads(self.invoke('explain-indirect', make_pe(code),
                                        '--site', '0x401038', '--summary').stdout)
        self.assertEqual(report['blocker_sites'], {'literal_definition': 1})
        self.assertEqual(report['literal_definition_site_addresses'], [0x401038])
        self.assertEqual(report['instruction_limit_site_addresses'], [])
        self.assertEqual(report['path_limit_site_addresses'], [])

    def test_explain_indirect_literal_proof_checks_unmodeled_ingress(self):
        code = bytes.fromhex('7407 b830104000 eb05 b834104000 ffd0 c3')
        code = code.ljust(0x30, b'\xcc') + b'\xc3\xcc\xcc\xcc\xc3'
        image = make_pe(code)
        args = ['explain-indirect', image, '--site', '0x40100e', '--seed', '0x401030',
                '--seed', '0x401034', '--summary', '--prove-literals']
        report = json.loads(self.invoke(*args).stdout)
        proof, = report['literal_target_proofs']
        self.assertTrue(proof['proven'])
        self.assertEqual([target['target'] for target in proof['targets']], [0x401030, 0x401034])
        report = json.loads(self.invoke(*args, '--seed', '0x40100e').stdout)
        proof, = report['literal_target_proofs']
        self.assertFalse(proof['proven'])
        self.assertIn('entry_state_unproved', proof['blockers'])

    def test_explain_indirect_deep_reaches_a_definition_beyond_default_budget(self):
        code = bytes.fromhex('b830114000') + b'\x90' * 100 + bytes.fromhex('ffd0 c3')
        code = code.ljust(0x130, b'\xcc') + b'\xc3'
        args = ['explain-indirect', make_pe(code), '--site', '0x401069', '--seed', '0x401130',
                '--summary', '--prove-literals']
        report = json.loads(self.invoke(*args).stdout)
        self.assertEqual(report['instruction_limit_site_addresses'], [0x401069])
        self.assertFalse(report['literal_target_proofs'][0]['proven'])
        report = json.loads(self.invoke(*args, '--deep').stdout)
        self.assertEqual(report['instruction_limit_site_addresses'], [])
        self.assertTrue(report['literal_target_proofs'][0]['proven'])

    def test_explain_indirect_prunes_signed_and_unsigned_range_conflicts(self):
        cases = (
            ('83fa08 7208', '83fa08 7208', [0x401030]),
            ('83faf8 7c08', '83faf8 7c08', [0x401030]),
            # Unsigned >= 8 does not exclude the signed range below -8.
            ('83faf8 7c08', '83fa08 7208', [0x401030, 0x401034]),
        )
        for before, after, expected in cases:
            with self.subTest(before=before, after=after):
                code = bytes.fromhex(before + ' c70100204000 eb06 c70108204000 ' + after +
                                     ' 8b11 8b4204 ffd0 c3 c3')
                code = code.ljust(0x30, b'\xcc') + b'\xc3\xcc\xcc\xcc\xc3'
                image = make_pe(code, bytes.fromhex('00000000 30104000 00000000 34104000'))
                report = json.loads(self.invoke('explain-indirect', image, '--site', '0x40101d').stdout)
                evidence = next(p['reaching_table_stores'] for p in report['sites'][0]['paths']
                                if 'reaching_table_stores' in p)
                self.assertTrue(evidence['all_paths_covered'])
                self.assertEqual([c['target'] for c in evidence['candidates']], expected)

    def test_explain_indirect_receiver_store_survives_disjoint_direct_write(self):
        for offset in (4, 8):
            with self.subTest(offset=offset):
                code = bytes.fromhex('894e04 e813000000 8b4e04 8b11 8b4204 ffd0 c3')
                code = code.ljust(0x1b, b'\xcc') + bytes.fromhex(f'c746{offset:02x} 01000000 c3')
                report = json.loads(self.invoke('explain-indirect', make_pe(code),
                                                '--site', '0x401010').stdout)
                path, = report['sites'][0]['paths']
                recovered = any(d['operation']=='object_field_store' for d in path['definitions'])
                self.assertEqual(recovered, offset == 8)

    def test_explain_indirect_constrains_guarded_readonly_switch_cases(self):
        code = bytes.fromhex('83f801 773a bf40104000 ff248500204000').ljust(0x20, b'\xcc')
        code += bytes.fromhex('83f801 740a c3')
        code = code.ljust(0x2f, b'\xcc') + bytes.fromhex('ffd7 c3')
        code = code.ljust(0x3f, b'\xcc') + b'\xc3\xc3'
        for readonly, shared, expected in (
            (True, False, 'no_feasible_predecessor_proved'),
            (False, False, 'literal_definition'),
            (True, True, 'literal_definition'),
        ):
            with self.subTest(readonly=readonly, shared=shared):
                data = bytearray(8)
                put32(data, 0, 0x401020)
                put32(data, 4, 0x401020 if shared else 0x40103f)
                image = make_pe(code, data)
                if readonly:
                    put32(image, 0x98+224+40+36, 0x40000040)
                report = json.loads(self.invoke('explain-indirect', image, '--site', '0x40102f').stdout)
                paths = report['sites'][0]['paths']
                self.assertTrue(paths)
                self.assertEqual({path['blocker'] for path in paths}, {expected})

    def test_explain_indirect_callee_preserves_register_and_cleans_stack(self):
        # The callee only executes RET 4. EAX remains live, and its RET
        # removes the argument before the saved pointer is read from ESP.
        code = bytes.fromhex('b820104000 50 6a00 e805000000 8b0424 ffd0 c20400')
        report = json.loads(self.invoke('explain-indirect', make_pe(code), '--site', '0x401010').stdout)
        path, = report['sites'][0]['paths']
        self.assertEqual(path['blocker'], 'literal_definition')
        self.assertTrue(any(d['operation']=='callee_stack_cleanup' for d in path['definitions']))

    def test_explain_indirect_proves_saved_register_and_caller_stack(self):
        cases = (
            ('b820104000 e803000000 ffd0 c3 50 31c0 58 c3',
             0x40100a, 'literal_definition', 'callee_paths_preserve_register'),
            ('b820104000 50 6a00 e805000000 8b0424 ffd0 85c9 7401 90 c20400',
             0x401010, 'literal_definition', 'callee_frame_local_stack_cleanup'),
            ('b820104000 50 6a00 e805000000 8b0424 ffd0 c744240801000000 c20400',
             0x401010, 'call_may_alias_stack', None),
        )
        for code, site, blocker, operation in cases:
            with self.subTest(code=code):
                report = json.loads(self.invoke('explain-indirect', make_pe(bytes.fromhex(code)),
                                                '--site', hex(site)).stdout)
                path, = report['sites'][0]['paths']
                self.assertEqual(path['blocker'], blocker)
                if operation:
                    self.assertIn(operation, [d['operation'] for d in path['definitions']])

    def test_explain_indirect_tracks_crt_tail_thunk_register_and_alias_effects(self):
        code = bytes.fromhex('be30104000 e816000000 ffd6 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('56 31f6 e818000000 5e c3')
        code = code.ljust(0x30, b'\xcc') + b'\xc3'
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('ff25a0204000')
        for symbol, blocker in ((b'_CIsqrt', 'literal_definition'),
                                (b'_CIcos', 'literal_definition'),
                                (b'_CIasin', 'literal_definition'),
                                (b'memset', 'call_clobber_unproved'),
                                (b'unknown', 'call_clobber_unproved')):
            with self.subTest(symbol=symbol):
                image = with_imports(code)
                image[0x460:0x480] = b'MsVcR80.DlL\0'.ljust(32, b'\0')
                image[0x4c2:0x4e2] = (symbol + b'\0').ljust(32, b'\0')
                report = json.loads(self.invoke('explain-indirect', image, '--site', '0x40100a').stdout)
                self.assertEqual(report['blocker_sites'], {blocker:1})

    def test_explain_indirect_uses_proven_import_continuations(self):
        cases = (
            ('be30104000 ffd0 ffd6 c3', 0x401007, 'call_clobber_unproved'),
            ('be30104000 ff15a0204000 ffd6 c3', 0x40100b, 'literal_definition'),
            ('be30104000 8b1da0204000 ffd3 ffd6 c3', 0x40100d, 'literal_definition'),
            ('b830104000 ff15a0204000 ffd0 c3', 0x40100b, 'call_clobber_unproved'),
        )
        for code, site, blocker in cases:
            with self.subTest(code=code):
                image = with_imports(bytes.fromhex(code))
                report = json.loads(self.invoke('explain-indirect', image, '--site', hex(site)).stdout)
                self.assertEqual(report['blocker_sites'], {blocker:1})
                if blocker=='literal_definition':
                    path, = report['sites'][0]['paths']
                    self.assertIn('resolved_call_preserves_register',
                                  [definition['operation'] for definition in path['definitions']])

    def test_explain_indirect_deep_extends_callee_summary_budget(self):
        # Each helper has a direct call and RET. The innermost helper saves
        # and restores ESI, so a complete normal-return summary preserves it.
        code = bytes.fromhex('be60104000 e803000000 ffd6 c3')
        code += bytes.fromhex('e801000000 c3') * 5
        code += bytes.fromhex('56 31f6 5e c3')
        for flags, blocker in (((), 'call_clobber_unproved'), (('--deep',), 'literal_definition')):
            with self.subTest(flags=flags):
                report = json.loads(self.invoke('explain-indirect', make_pe(code), '--site',
                                                '0x40100a', *flags).stdout)
                self.assertEqual(report['blocker_sites'], {blocker:1})

    def test_explain_indirect_checks_caller_frame_argument_overlap(self):
        for argument, blocker in (('8d442408 50', 'literal_definition'),
                                  ('8d4424f4 50', 'call_clobber_unproved')):
            with self.subTest(argument=argument):
                code = bytes.fromhex('be40104000 '+argument+' e811000000 83c404 ffd6 c3')
                code = code.ljust(0x20, b'\xcc') + bytes.fromhex('56 31f6 8b442408 c70001000000 5e c3')
                report = json.loads(self.invoke('explain-indirect', make_pe(code), '--site', '0x401012').stdout)
                self.assertEqual(report['blocker_sites'], {blocker:1})
                if blocker=='literal_definition':
                    path, = report['sites'][0]['paths']
                    self.assertIn('callee_frame_argument_preserves_register',
                                  [definition['operation'] for definition in path['definitions']])

    def test_explain_indirect_looks_up_getter_field_in_the_caller(self):
        code = bytes.fromhex('895118 e818000000 8b10 8b4204 ffd0 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('8b4118 c3')
        report = json.loads(self.invoke('explain-indirect', make_pe(code), '--site', '0x40100d').stdout)
        path, = report['sites'][0]['paths']
        self.assertEqual(path['blocker'], 'entry_state_unproved')
        self.assertEqual(path['remaining_value'], 'edx')
        definitions = {(entry['pc'], entry['operation']) for entry in path['definitions']}
        self.assertIn((0x401003, 'callee_returns_receiver_field'), definitions)
        self.assertIn((0x401000, 'object_field_store'), definitions)

    def test_explain_indirect_reports_call_and_alias_barriers(self):
        cases = (
            ('8b118b4204e803000000ffd0c331c0c3', 0x40100a, 0x401005, 'call_clobber_unproved'),
            ('89442404891e8b442404ffd0c3', 0x40100a, 0x401004, 'memory_write_alias_unproved'),
        )
        for code, site, stopped, blocker in cases:
            with self.subTest(blocker=blocker):
                result = self.invoke('explain-indirect', make_pe(bytes.fromhex(code)),
                                     '--site', hex(site))
                report = json.loads(result.stdout)
                path, = report['sites'][0]['paths']
                self.assertEqual((path['at'], path['blocker']), (stopped, blocker))
                self.assertTrue(path['stopping_instruction'])

    def test_basic_pe(self):
        j=json.loads(self.invoke('analyze',make_pe(b'\xc3')).stdout)
        self.assertEqual((j['image_base'],j['entry'],len(j['sections'])),(0x400000,0x401000,2))
    def test_reject_non_pe(self):
        self.invoke('analyze',b'no',expected=1)
    def test_reject_wrong_machine(self):
        b=make_pe(b'\xc3');put16(b,0x84,0x8664);self.invoke('analyze',b,expected=1)
    def test_reject_pe32_plus(self):
        b=make_pe(b'\xc3');put16(b,0x98,0x20b);self.invoke('analyze',b,expected=1)
    def test_pe_pointer_overflow(self):
        b=make_pe(b'\xc3');put32(b,0x3c,0xffffffff);self.invoke('analyze',b,expected=1)
    def test_short_optional_header(self):
        b=make_pe(b'\xc3');put16(b,0x94,50);self.invoke('analyze',b,expected=1)
    def test_directory_count_overflow(self):
        b=make_pe(b'\xc3');put32(b,0x98+92,0xffffffff);self.invoke('analyze',b,expected=1)
    def test_virtual_wrap(self):
        b=make_pe(b'\xc3',base=0xfffff000);self.invoke('analyze',b,expected=1)
    def test_raw_overflow(self):
        b=make_pe(b'\xc3');put32(b,0x178+20,0xfffffff0);self.invoke('analyze',b,expected=1)
    def test_virtual_overlap(self):
        b=make_pe(b'\xc3');put32(b,0x178+40+12,0x1000);self.invoke('analyze',b,expected=1)
    def test_raw_overlap(self):
        b=make_pe(b'\xc3');put32(b,0x178+40+20,0x200);self.invoke('analyze',b,expected=1)
    def test_zero_fill(self):
        out=self.path/'mapped.bin';self.invoke('dump-image',make_pe(b'\xc3'),out)
        b=out.read_bytes();self.assertEqual(b[0x2200:0x2300],bytes(0x100));self.assertEqual(b[0x1000],0xc3)
    def test_loop_import_keeps_checked_register_transfer(self):
        # First ingress initializes EBX. Both loop arms preserve it.
        body = '8b1da0204000 ffd3 49 75fb c3'
        cases = (
            (body, (), 'call_import'),
            (body, ('--seed', '0x401006'), 'call_indirect'),
            ('8b1da0204000 ffd3 b301 75fa c3', (), 'call_indirect'),
            ('8b1da0204000 ffd3 e803000000 75f7 c3 c70100204000 c3', (), 'call_import'),
            ('8b1da0204000 ffd3 e803000000 75f7 c3 b301 c3', (), 'call_indirect'),
            ('8b1da0204000 ffd3 e803000000 75f7 c3 31db c3', (), 'call_indirect'),
            ('8b1da0204000 ffd3 8b1da4204000 75f6 c3', (), 'call_indirect'),
        )
        for code, options, expected in cases:
            with self.subTest(code=code, options=options):
                graph = json.loads(self.invoke('cfg', with_imports(bytes.fromhex(code)), *options).stdout)
                calls = [e for e in graph['edges'] if e['from']==0x401006 and e['kind'] in
                         ('call_import','call_indirect')]
                self.assertEqual([(e['kind'], e['to']) for e in calls], [(expected, None)])
                transfer = next(i for i in graph['instructions'] if i['address']==0x401006)
                self.assertEqual(transfer['bytes'], 'ffd3')

    def test_multiple_cached_imports_require_every_loop_call_to_be_proved(self):
        initial = '8b1da0204000 8b35a4204000'
        sites = (0x40100c, 0x40100e)
        for tail, options, expected in (
            ('49 75f9 c3', (), 'call_import'),
            ('b301 75f8 c3', (), 'call_indirect'),
            ('49 75f9 c3', ('--seed', '0x40100c'), 'call_indirect'),
        ):
            with self.subTest(tail=tail, options=options):
                code = bytes.fromhex(initial + ' ffd3 ffd6 ' + tail)
                graph = json.loads(self.invoke('cfg', with_imports(code), *options).stdout)
                calls = [e for e in graph['edges'] if e['from'] in sites and
                         e['kind'] in ('call_import', 'call_indirect')]
                self.assertEqual([(e['from'], e['kind'], e['to']) for e in calls],
                                 [(site, expected, None) for site in sites])
                if expected == 'call_import':
                    self.assertEqual([e['detail'] for e in calls], ['fake.dll!Thing', 'fake.dll!#42'])

    def test_cached_import_paths_follow_full_width_register_copies(self):
        joined = '85c0 740a 8b1da0204000 89de eb08 8b3d{slot}204000 89fe ffd6 c3'
        cases = (
            ('8b1da0204000 89db 89d9 ffd1 c3', 0x40100a, 'call_import'),
            ('8b1da0204000 88cb 89d9 ffd1 c3', 0x40100a, 'call_indirect'),
            ('a1a0204000 ff15a4204000 89c3 ffd3 c3', 0x40100d, 'call_indirect'),
            (joined.format(slot='a0'), 0x401016, 'call_import'),
            (joined.format(slot='a4'), 0x401016, 'call_indirect'),
        )
        for code, site, expected in cases:
            with self.subTest(code=code):
                graph = json.loads(self.invoke('cfg', with_imports(bytes.fromhex(code))).stdout)
                self.assertEqual(graph['diagnostics'], [])
                edges = [e for e in graph['edges'] if e['from']==site and
                         e['kind'] in ('call_import', 'call_indirect')]
                self.assertEqual([(e['kind'], e['to']) for e in edges], [(expected, None)])

    def test_cached_import_preservation_checks_all_direct_callee_paths(self):
        prefix = '8b1da0204000 ffd3 e803000000 75f7 c3 '
        cases = (
            ('85c9 7401 90 c3', 'call_import'),
            ('85c9 7402 b301 c3', 'call_indirect'),
            ('e801000000 c3 dd01 c3', 'call_import'),
            ('ff15a4204000 c3', 'call_import'),
            ('ffd0 c3', 'call_indirect'),
            ('53 31db 5b c3', 'call_import'),
            ('53 31db c7042401000000 5b c3', 'call_indirect'),
            ('53 31db 8901 5b c3', 'call_indirect'),
            ('53 31db 85c9 7401 90 5b c3', 'call_import'),
            ('53 31db e802000000 5b c3 51 59 c3', 'call_import'),
            ('53 31db e802000000 5b c3 8901 c3', 'call_indirect'),
            ('53 31db e802000000 5b c3 c744240401000000 c3', 'call_indirect'),
            ('53 31db 83ec04 c6042401 83c404 5b c3', 'call_import'),
            ('53 31db c644240101 5b c3', 'call_indirect'),
            ('53 31db 83ec04 d9e8 d91c24 83c404 5b c3', 'call_import'),
            ('53 31db d9e8 d91c24 5b c3', 'call_indirect'),
            ('53 31db 83ec04 f30f110424 83c404 5b c3', 'call_import'),
            ('53 31db 83ec04 f20f110424 83c404 5b c3', 'call_indirect'),
        )
        for callee, expected in cases:
            with self.subTest(callee=callee):
                graph = json.loads(self.invoke('cfg', with_imports(bytes.fromhex(prefix + callee))).stdout)
                self.assertEqual(graph['diagnostics'], [])
                calls = [e for e in graph['edges'] if e['from']==0x401006 and
                         e['kind'] in ('call_import', 'call_indirect')]
                self.assertEqual([(e['kind'], e['to']) for e in calls], [(expected, None)])

    def test_cached_import_preservation_accounts_for_loop_counter(self):
        prefix = '8b0da0204000 e803000000 ffd1 c3 '
        for callee, expected in (('90 c3', 'call_import'), ('e2fe c3', 'call_indirect')):
            with self.subTest(callee=callee):
                graph = json.loads(self.invoke('cfg', with_imports(bytes.fromhex(prefix + callee))).stdout)
                self.assertEqual(graph['diagnostics'], [])
                calls = [e for e in graph['edges'] if e['from']==0x40100b and
                         e['kind'] in ('call_import', 'call_indirect')]
                self.assertEqual([(e['kind'], e['to']) for e in calls], [(expected, None)])

    def test_name_and_ordinal_imports(self):
        j=json.loads(self.invoke('analyze',with_imports(b'\xc3')).stdout)
        self.assertEqual([(i['name'],i['ordinal']) for i in j['imports']],[('Thing',None),('#42',42)])
    def test_original_thunk_fallback(self):
        j=json.loads(self.invoke('analyze',with_imports(b'\xc3',True)).stdout)
        self.assertEqual(len(j['imports']),2)
    def named_import_probe(self, dll, symbol):
        image = with_imports(b'\xc3')
        image[0x460:0x47f] = (dll + b'\0').ljust(31, b'\0')
        image[0x4c2:0x4e2] = (symbol + b'\0').ljust(32, b'\0')
        report = json.loads(self.invoke('imports', image).stdout)
        self.assertEqual(report['input_sha256'], hashlib.sha256(image).hexdigest())
        return report['imports']

    def test_import_preflight(self):
        cases = [
            (b'KeRnEl32.DlL', b'GetTickCount', 'function'),
            (b'kernel32.dll', b'gettickcount', 'missing'),
            (b'MSVCR80.dll', b'_adjust_fdiv', 'data'),
        ]
        for dll, symbol, support in cases:
            with self.subTest(symbol=symbol):
                named = dict(dll=dll.decode(), symbol=symbol.decode(), ordinal=None,
                             iat=0x4020a0, support=support)
                if support == 'function':
                    named['bridge_stack'] = {'argument_slots': 0, 'caller_cleans_stack': False}
                self.assertEqual(self.named_import_probe(dll, symbol), [
                    named,
                    dict(dll=dll.decode(), symbol='#42', ordinal=42, iat=0x4020a4, support='missing'),
                ])
        self.assertEqual(json.loads(self.invoke('imports', make_pe(b'\xc3')).stdout)['imports'], [])
        self.invoke('imports', make_pe(b'\xc3'), '--entry-only', expected=1)
    def test_optional_runtime_import_catalog(self):
        disabled = set(os.environ.get('WIN2WIN_TEST_DISABLED_RUNTIME_MODULES', '').split(','))
        probes = (
            ('WINHTTP', b'winhttp.dll', b'WinHttpOpen'),
            ('IPHELPER', b'iphlpapi.dll', b'GetAdaptersInfo'),
            ('NETBIOS', b'netapi32.dll', b'Netbios'),
            ('WAVEAUDIO', b'winmm.dll', b'waveOutGetNumDevs'),
            ('DIRECTINPUT8', b'dinput8.dll', b'DirectInput8Create'),
            ('DIRECTSOUND', b'dsound.dll', b'DirectSoundCreate'),
        )
        for module, dll, symbol in probes:
            with self.subTest(module=module):
                expected = 'function' if sys.platform == 'win32' and module not in disabled else 'missing'
                self.assertEqual(self.named_import_probe(dll, symbol)[0]['support'], expected)
        self.assertEqual(self.named_import_probe(b'winmm.dll', b'timeGetTime')[0]['support'], 'function')

    def test_preflight_reports_partial_imports_and_separate_com_requirements(self):
        image = with_imports(b'\xc3')
        image[0x460:0x480] = b'D3D11.dll\0'.ljust(32, b'\0')
        image[0x4c2:0x4e2] = b'D3D11CreateDevice\0'.ljust(32, b'\0')
        result = self.invoke('preflight', image, '--com', 'ID3D11Device::CreateBuffer',
                             '--com', 'IUnknownFuture::Missing')
        report = json.loads(result.stdout)
        self.assertEqual(report['compatibility_totals']['missing'], 1 if sys.platform == 'win32' else 2)
        self.assertEqual(report['imports'][0]['compatibility'], 'partial' if sys.platform == 'win32' else 'missing')
        self.assertEqual(report['com']['factory_imports'], ['d3d11.dll!D3D11CreateDevice'])
        methods = {row['name']: row['status'] for row in report['com']['requirements']}
        self.assertEqual(methods['IUnknownFuture::Missing'], 'unresolved')
        self.assertEqual(methods['ID3D11Device::CreateBuffer'], 'registered' if sys.platform == 'win32' else 'unresolved')

    def test_guest_symbols_point_to_exact_generated_cases(self):
        image = make_pe(bytes.fromhex('31c0 c3'))
        for name, options in (('page', ()), ('function', ('--function-lift', '--fast-codegen'))):
            with self.subTest(name=name):
                project = self.path / name
                self.invoke('project', image, project, '--guest-symbols', *options)
                lines = (project / 'guest-symbols.tsv').read_text().splitlines()
                manifest = json.loads((project / 'manifest.json').read_text())
                self.assertEqual(lines[0].split('\t')[2], manifest['instruction_map_sha256'])
                self.assertEqual(len(lines), 4)
                for index, row in enumerate(lines[2:]):
                    pc, entry, symbol, file, line_number = row.split('\t')
                    self.assertEqual(pc, hex(0x401000 + 2 * index))
                    self.assertEqual(entry, hex(0x401000))
                    self.assertTrue(symbol)
                    source = (project / file).read_text().splitlines()
                    self.assertRegex(source[int(line_number) - 1],
                                     rf'^(?:case {pc}u: )?(?:L_{pc[2:]}: )?{{ (?:guard\.before|if\(!guard\.before_deferred)\({pc}u,')

    def test_import_termination(self):
        b=with_imports(b'\xc3');put32(b,0x98+100+8,20);self.invoke('analyze',b,expected=1)

    @staticmethod
    def delay_fixture(legacy=False):
        image = with_imports(bytes.fromhex('ff1560214000 c3 c3 c3'))
        put32(image, 0x98 + 96 + 13 * 8, 0x2100)
        put32(image, 0x98 + 100 + 13 * 8, 64)
        bias = 0x400000 if legacy else 0
        put32(image, 0x500, 0 if legacy else 1)
        for index, rva in enumerate((0x2140, 0x2150, 0x2160, 0x2170), 1):
            put32(image, 0x500 + 4*index, bias + rva)
        image[0x540:0x54d] = b'ADVAPI32.dll\0'
        put32(image, 0x560, 0x401007)
        put32(image, 0x564, 0x401008)
        put32(image, 0x570, bias + 0x2180)
        put32(image, 0x574, 0x8000002a)
        image[0x582:0x58f] = b'GetUserNameA\0'
        return image

    def test_delay_imports_keep_thunks_and_static_slots_separate(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                image = self.delay_fixture(legacy)
                graph = json.loads(self.invoke('cfg', image).stdout)
                self.assertEqual(graph['roots'], [0x401000, 0x401007, 0x401008])
                delayed_edges = [(edge['from'],edge['to']) for edge in graph['edges']
                                 if edge['kind'] == 'call_delay_import']
                self.assertIn((0x401000,0x401007), delayed_edges)
                imported = json.loads(self.invoke('imports', image).stdout)
                self.assertEqual(len(imported['imports']), 2)
                self.assertEqual(imported['delay_imports'], [
                    dict(dll='ADVAPI32.dll', symbol='GetUserNameA', ordinal=None, iat=0x402160,
                         initial_target=0x401007, support='function'),
                    dict(dll='ADVAPI32.dll', symbol='#42', ordinal=42, iat=0x402164,
                         initial_target=0x401008, support='missing'),
                ])

    def test_invalid_delay_imports(self):
        for offset,value in ((0x500,2),(0x50c,0x20a0),(0x560,0x402000),
                             (0x508,0x4000),(0x98+100+13*8,32)):
            with self.subTest(offset=offset,value=value):
                image = self.delay_fixture()
                put32(image,offset,value)
                self.invoke('analyze',image,expected=1)
    def test_back_edge_splits_existing_block(self):
        j=self.cfg('31c04083f80575fac3')
        self.assertEqual([b['start'] for b in j['blocks']],[0x401000,0x401002,0x401008])
        self.assertEqual(len(j['instructions']),5)
    def test_direct_call_seed(self):
        j=self.cfg('e801000000c3c3');self.assertIn(0x401006,j['function_candidates'])
    def test_import_is_external_not_guessed_code(self):
        j=json.loads(self.invoke('cfg',with_imports(bytes.fromhex('ff15a0204000c3'))).stdout)
        self.assertTrue(any(e['kind']=='call_import' and e['detail']=='fake.dll!Thing' for e in j['edges']))
    def test_crt_initializer_discovery(self):
        for via_thunk, symbol in [(False, b'_initterm_e'), (True, b'_initterm')]:
            with self.subTest(via_thunk=via_thunk):
                image = with_crt_initializers(via_thunk=via_thunk, symbol=symbol)
                graph = json.loads(self.invoke('cfg', image).stdout)
                callbacks = [e for e in graph['edges'] if e['kind'] == 'crt_initializer_static']
                self.assertEqual([(e['from'], e['to']) for e in callbacks],
                                 [(0x40100a, 0x401030), (0x40100a, 0x401040)])
                self.assertEqual(graph['diagnostics'], [])
                self.assertEqual(graph['roots'], [0x401000])
                self.assertTrue({0x401030, 0x401040}.issubset(graph['function_candidates']))
        output = self.path / 'crt-project'
        self.invoke('project', image, output)
        emitted = (output / 'code_page_1025.cpp').read_text()
        self.assertIn('case 0x401030u:', emitted)
        self.assertIn('case 0x401040u:', emitted)

    def test_crt_initializer_discovery_with_reserved_stack_slot(self):
        for write, expected in (('', True), ('c644240500', False)):
            with self.subTest(write=write):
                image = with_crt_initializers(via_thunk=False)
                code = bytes.fromhex(
                    '83ec04 c704240c214000 6800214000 ' + write + ' ff15a0204000 83c408 c3')
                image[0x200:0x200+len(code)] = code
                graph = json.loads(self.invoke('cfg', image).stdout)
                targets = [e['to'] for e in graph['edges'] if e['kind'] == 'crt_initializer_static']
                self.assertEqual(targets, [0x401030, 0x401040] if expected else [])

    def test_crt_initializer_discovery_rejects_invalid_tables(self):
        for offset, value in [(0x201, 0x40210b), (0x201, 0x403004),
                              (0x201, 0x4020fc), (0x504, 0x402110)]:
            with self.subTest(offset=offset, value=value):
                image = with_crt_initializers(via_thunk=True)
                put32(image, offset, value)
                graph = json.loads(self.invoke('cfg', image).stdout)
                self.assertFalse(any(e['kind'] == 'crt_initializer_static' for e in graph['edges']))
                self.assertNotIn(0x401030, graph['function_candidates'])

    def test_crt_initializer_discovery_across_crt_dlls(self):
        for dll, expected in (
            (b'msvcrt.dll', True),
            (b'MSVCR90.DLL', True),
            (b'msvcr100.dll', True),
            (b'msvcr120.dll', True),
            (b'ucrtbase.dll', True),
            (b'notacrt.dll', False),
        ):
            with self.subTest(dll=dll):
                image = with_crt_initializers(via_thunk=False, symbol=b'_initterm')
                image[0x460:0x480] = (dll + b'\0').ljust(32, b'\0')
                graph = json.loads(self.invoke('cfg', image).stdout)
                targets = [e['to'] for e in graph['edges'] if e['kind'] == 'crt_initializer_static']
                self.assertEqual(targets, [0x401030, 0x401040] if expected else [])

    def test_forwarded_direct_callback_discovery(self):
        # Caller at 0x401000: push 0x401030; call 0x401010; ret
        caller = bytes.fromhex('6830104000 e806000000 c3').ljust(0x10, b'\xcc')
        cases = (
            # push ebp; mov ebp, esp; call dword ptr [ebp+8]; pop ebp; ret 4
            ('ehvec_style', '55 89e5 ff5508 5d c20400', True),
            # push ebp; mov ebp, esp; mov fs:[0], esp; call dword ptr [ebp+8]; pop ebp; ret 4
            ('with_teb_write', '55 89e5 64892500000000 ff5508 5d c20400', True),
            # ret 4 (does not invoke argument)
            ('unused_arg', 'c20400', False),
        )
        for name, helper_hex, expected in cases:
            with self.subTest(name=name):
                helper = bytes.fromhex(helper_hex).ljust(0x20, b'\xcc')
                code = caller + helper + b'\xc3'  # callback at 0x401030
                graph = self.cfg(code.hex())
                targets = [e['to'] for e in graph['edges'] if e['kind'] == 'forwarded_callback_static']
                self.assertEqual(targets, [0x401030] if expected else [])
                self.assertEqual(0x401030 in graph['function_candidates'], expected)
    def test_indirect_is_unresolved(self):
        j=self.cfg('ffe0');self.assertEqual(j['edges'][0]['kind'],'jump_indirect');self.assertIsNone(j['edges'][0]['to'])

    def test_user_apc_callback_discovery(self):
        arguments = bytes.fromhex('6a07 6afe 6830104000')
        cases = [
            ('direct', b'', bytes.fromhex('ff15a0204000'), True),
            ('cached', bytes.fromhex('8b1da0204000'), bytes.fromhex('ffd3'), True),
            ('clobbered', bytes.fromhex('8b1da0204000 31db'), bytes.fromhex('ffd3'), False),
        ]
        for name, prefix, call, expected in cases:
            with self.subTest(name=name):
                code = (prefix + arguments + call + b'\xc3').ljust(0x30, b'\xcc')
                image = with_imports(code + bytes.fromhex('c20400'))
                image[0x460:0x480] = b'kernel32.dll\0'.ljust(32, b'\0')
                image[0x4c0:0x4e0] = b'\0\0QueueUserAPC\0'.ljust(32, b'\0')
                graph = json.loads(self.invoke('cfg', image).stdout)
                targets = [edge['to'] for edge in graph['edges'] if edge['kind'] == 'user_apc_static']
                self.assertEqual(targets, [0x401030] if expected else [])
                self.assertEqual(0x401030 in graph['function_candidates'], expected)

    def test_apc_callback_pushed_from_register(self):
        cases = (
            ('bb30104000', True),             # mov ebx, callback
            ('bb30104000 b300', False),       # mov bl, 0 clobbers part of EBX
            ('7505 bb30104000', False),       # a branch can bypass the MOV
            ('bb30104000 e830000000', False), # an intervening call ends the proof
        )
        for setup, expected in cases:
            with self.subTest(setup=setup):
                code = bytes.fromhex('8b3da0204000 ' + setup + ' 6a07 6afe 53 ffd7 c3')
                code = code.ljust(0x30, b'\xcc') + bytes.fromhex('c20400')
                image = with_imports(code.ljust(0x40, b'\xcc') + b'\xc3')
                image[0x460:0x480] = b'kernel32.dll\0'.ljust(32, b'\0')
                image[0x4c0:0x4e0] = b'\0\0QueueUserAPC\0'.ljust(32, b'\0')
                graph = json.loads(self.invoke('cfg', image).stdout)
                recovered = [e['to'] for e in graph['edges'] if e['kind']=='user_apc_static']
                self.assertEqual(recovered, [0x401030] if expected else [])

    def test_invalid_parameter_callback_with_scheduled_stack_store(self):
        for write, expected in (('897c2410', True), ('893c24', False), ('897df8', False)):
            with self.subTest(write=write):
                # Push the callback, reuse EBP, then write before calling the import.
                code = bytes.fromhex('6830104000 bd38404000 ' + write + ' ff15a0204000 c3')
                code = code.ljust(0x30, b'\xcc') + b'\xc3'
                image = with_imports(code)
                image[0x460:0x480] = b'msvcr80.dll\0'.ljust(32, b'\0')
                name = b'\0\0_set_invalid_parameter_handler\0'
                image[0x4c0:0x4c0+len(name)] = name
                graph = json.loads(self.invoke('cfg', image).stdout)
                self.assertEqual(0x401030 in graph['function_candidates'], expected)

    def test_vc80_signal_callback(self):
        for handler,expected in (('6830104000',True),('6a00',False),('6a01',False)):
            with self.subTest(handler=handler):
                code=bytes.fromhex(handler+' 6a08 ff15a0204000 83c408 c3')
                image=with_imports(code.ljust(0x30,b'\xcc')+b'\xc3')
                image[0x460:0x480]=b'msvcr80.dll\0'.ljust(32,b'\0')
                image[0x4c0:0x4e0]=b'\0\0signal\0'.ljust(32,b'\0')
                graph=json.loads(self.invoke('cfg',image).stdout)
                targets=[edge['to'] for edge in graph['edges'] if edge['kind']=='crt_signal_static']
                self.assertEqual(targets,[0x401030] if expected else [])
                self.assertEqual(graph['diagnostics'],[])

    def test_qsort_callback_in_reserved_stack_slot(self):
        for extra, expected in (('890424', True), ('c644240d00', False), ('8906', False)):
            with self.subTest(extra=extra):
                code = bytes.fromhex('83ec10 c744240c30104000 ' + extra + ' ff15a0204000 c3')
                image = with_imports(code.ljust(0x30, b'\xcc') + b'\xc3')
                image[0x460:0x480] = b'msvcr80.dll\0'.ljust(32, b'\0')
                image[0x4c0:0x4e0] = b'\0\0qsort\0'.ljust(32, b'\0')
                graph = json.loads(self.invoke('cfg', image).stdout)
                targets = [edge['to'] for edge in graph['edges'] if edge['kind'] == 'crt_sort_static']
                self.assertEqual(targets, [0x401030] if expected else [])

    def test_address_taken_import_thunk(self):
        for prefix in ('b830104000', '6830104000'):
            for slot, expected in (('a0204000', True), ('b0204000', False)):
                with self.subTest(prefix=prefix, slot=slot):
                    code = bytes.fromhex(prefix + ' c3').ljust(0x30, b'\xcc')
                    graph = json.loads(self.invoke(
                        'cfg', with_imports(code + bytes.fromhex('ff25' + slot))).stdout)
                    edges = [e['to'] for e in graph['edges'] if e['kind'] == 'address_taken_import_thunk']
                    self.assertEqual(edges, [0x401030] if expected else [])

    def test_thread_start_discovery(self):
        start = '6830104000'
        extended = '6a00 6a04 6a00 ' + start + ' 6a00 6a00'
        cases = [
            (b'kernel32.dll', b'CreateThread', extended + ' ff15a0204000', True),
            (b'msvcr80.dll', b'_beginthreadex', '8b1da0204000 ' + extended + ' ffd3', True),
            (b'msvcr80.dll', b'_beginthread', '6a00 6a00 ' + start + ' ff15a0204000', True),
            (b'kernel32.dll', b'CreateThread', extended.replace(start, '6830204000') + ' ff15a0204000', False),
            (b'kernel32.dll', b'CreateThread', extended.replace(start, start + ' 83c404') + ' ff15a0204000', False),
            (b'kernel32.dll', b'CreateThread', '55 8bec 51 51 ' + extended + ' 895df8 ff15a0204000', True),
            (b'kernel32.dll', b'CreateThread', '55 8bec 51 51 ' + extended + ' 895de8 ff15a0204000', False),
            (b'fake.dll', b'CreateThread', extended + ' ff15a0204000', False),
        ]
        for dll, name, instructions, expected in cases:
            with self.subTest(dll=dll, api=name, instructions=instructions):
                code = (bytes.fromhex(instructions) + b'\xc3').ljust(0x30, b'\xcc')
                image = with_imports(code + bytes.fromhex('31c0 c20400'))
                image[0x460:0x480] = dll.ljust(32, b'\0')
                image[0x4c0:0x4e0] = (b'\0\0' + name).ljust(32, b'\0')
                graph = json.loads(self.invoke('cfg', image).stdout)
                edges = [edge for edge in graph['edges'] if edge['kind'] == 'thread_start_static']
                self.assertEqual([edge['to'] for edge in edges], [0x401030] if expected else [])
                self.assertEqual(0x401030 in graph['function_candidates'], expected)

    def test_waveform_function_callback_discovery(self):
        cases = [
            (b'winmm.dll', b'waveOutOpen', 0x30000, '', True),
            (b'winmm.dll', b'waveInOpen', 0x30004, '891d00204000 896c2428', True),
            (b'winmm.dll', b'waveInOpen', 0x30000, '896c240c', False),
            (b'winmm.dll', b'waveInOpen', 0x30000, '896c2414', False),
            (b'winmm.dll', b'waveInOpen', 0x30000, '891d00000030', False),
            (b'winmm.dll', b'waveOutOpen', 0x30001, '', False),
            (b'winmm.dll', b'waveInOpen', 0x10000, '', False),
            (b'winmm.dll', b'waveOutOpen', 0x20000, '', False),
            (b'other.dll', b'waveOutOpen', 0x30000, '', False),
        ]
        for dll, name, flags, writes, expected in cases:
            with self.subTest(dll=dll, api=name, flags=flags):
                code = b'\x68' + flags.to_bytes(4, 'little')
                code += bytes.fromhex('6a00 6830104000 6a00 6aff 6a00 ' + writes + ' ff15a0204000 c3')
                image = with_imports(code.ljust(0x30, b'\xcc') + bytes.fromhex('c21400'))
                image[0x460:0x480] = dll.ljust(32, b'\0')
                image[0x4c0:0x4e0] = (b'\0\0' + name).ljust(32, b'\0')
                graph = json.loads(self.invoke('cfg', image).stdout)
                actual = [e['to'] for e in graph['edges'] if e['kind'] == 'wave_callback_static']
                self.assertEqual(actual, [0x401030] if expected else [])
                self.assertEqual(0x401030 in graph['function_candidates'], expected)

    @staticmethod
    def pointer_fixture():
        code=bytearray.fromhex('ff1500204000 b830104000 ffd0 8b0d04204000 ffd1 ff2508204000')
        for offset, body in [(0x20,'b80b000000c3'),(0x30,'b816000000c3'),
                             (0x40,'b821000000c3'),(0x50,'c3')]:
            code=code.ljust(offset,b'\xcc')
            code.extend(bytes.fromhex(body))
        data=bytearray(12)
        for i,target in enumerate((0x401020,0x401040,0x401050)):
            put32(data,i*4,target)
        return make_pe(code,data)

    def test_readonly_pointers_and_register_constants(self):
        image=self.pointer_fixture()
        put32(image,0x178+40+36,0x40000040)
        graph=json.loads(self.invoke('cfg',image).stdout)
        edges={(e['from'],e['to'],e['kind']) for e in graph['edges']}
        self.assertIn((0x401000,0x401020,'call_readonly_pointer'),edges)
        self.assertIn((0x40100b,0x401030,'call_register_constant'),edges)
        self.assertIn((0x401013,0x401040,'call_register_constant'),edges)
        self.assertIn((0x401015,0x401050,'jump_readonly_pointer'),edges)
        self.assertIn((0x401013,None,'call_indirect'),edges)
        self.assertEqual(graph['diagnostics'],[])
        output=self.path/'pointer-project'
        self.invoke('project',image,output)
        emitted=(output/'code_page_1025.cpp').read_text()
        self.assertIn('case 0x401050u:',emitted)
        self.assertIn('auto target=fm.load(',emitted)

    def test_writable_pointer_slots_remain_unresolved(self):
        for shared_page in (False,True):
            with self.subTest(shared_page=shared_page):
                image=self.pointer_fixture()
                if shared_page:
                    put32(image,0x178+40+36,0x40000040)
                    put16(image,0x86,3)
                    section=0x178+80
                    image[section:section+8]=b'.bss\0\0\0\0'
                    put32(image,section+8,16)
                    put32(image,section+12,0x2300)
                    put32(image,section+36,0xc0000080)
                graph=json.loads(self.invoke('cfg',image).stdout)
                sites={instruction['address'] for instruction in graph['instructions']}
                self.assertIn(0x401030,sites)
                self.assertTrue({0x401020,0x401040,0x401050}.isdisjoint(sites))

    def test_object_method_through_registers(self):
        table_store = 'c70600204000'  # mov [esi], 0x402000
        transfer = '8b06 8b5004 ffd2 c3'  # table load, method load, call edx
        cases = (
            ('direct', '', table_store, True, True),
            # The direct call preserves ESI and EDI under the Windows x86 ABI.
            ('member', '8d7e38 e848000000', table_store+' c70710204000', True, True),
            ('partial overwrite', '', table_store+' c6460100', True, False),
            ('unknown alias', '', table_store+' c70710204000', True, False),
            ('overlapping member', '8d3e', table_store+' c70710204000', True, False),
            ('branch bypass', '7506', table_store, True, False),
            ('writable table', '', table_store, False, False),
        )
        for name,prefix,setup,read_only,expected in cases:
            with self.subTest(name=name):
                code = bytes.fromhex(f'{prefix} {setup} {transfer}')
                code = code.ljust(0x40,b'\xcc')+b'\xc3'
                code = code.ljust(0x50,b'\xcc')+b'\xc3'
                data = bytearray(32)
                put32(data,4,0x401040)
                image = make_pe(code,data)
                if read_only:
                    put32(image,0x178+40+36,0x40000040)
                graph = json.loads(self.invoke('cfg',image).stdout)
                edges = [e for e in graph['edges'] if e['kind']=='call_object_method']
                self.assertEqual([e['to'] for e in edges],[0x401040] if expected else [])
                self.assertTrue(any(e['kind']=='call_indirect' for e in graph['edges']))
                self.assertEqual(graph['diagnostics'],[])

    def test_reloaded_object_method_after_call(self):
        first = 'c70600204000 8b06 8b5004 ffd2'
        cases = (
            ('same object', '', '8b06', True),
            ('different object', '', '8b07', False),
            ('overlapping write', 'c6460100', '8b06', False),
            ('different member', '', '8b4604', False),
            ('second call in between', 'ffd7', '8b06', False),
        )
        for name,between,reload,expected in cases:
            with self.subTest(name=name):
                code=bytes.fromhex(f'{first} {between} {reload} 8b4008 ffd0 c3')
                code=code.ljust(0x40,b'\xcc')+b'\xc3'
                code=code.ljust(0x50,b'\xcc')+b'\xc3'
                table=bytearray(16)
                put32(table,4,0x401040)
                put32(table,8,0x401050)
                image=make_pe(code,table)
                put32(image,0x178+40+36,0x40000040)
                graph=json.loads(self.invoke('cfg',image).stdout)
                candidate=[e for e in graph['edges'] if e['kind']=='object_method_after_call_candidate']
                self.assertEqual([e['to'] for e in candidate],[0x401050] if expected else [])
                self.assertEqual(graph['diagnostics'],[])
                if expected:
                    self.assertTrue(any(e['from']==candidate[0]['from'] and e['kind']=='call_indirect'
                                        for e in graph['edges']))
                    output=self.path/'object-after-call-project'
                    self.invoke('project',image,output)
                    self.assertIn('case 0x401050u:',(output/'code_page_1025.cpp').read_text())

    def test_factory_object_method_candidate(self):
        # Call the factory, keep its result in EDI across another call, then dispatch slot zero.
        prefix = 'e83b000000 8bf8 85ff 740d'
        dispatch = '8b07 8b10 8bcf ffd2 c3'
        factory = 'e83b000000 85c0 7407 8bc8 e910000000 33c0 c3'
        constructor = '56 8bf1 c70600204000 8bc6 5e c3'
        cases = (
            ('read-only table', 'e870000000', True, True),
            ('writable table', 'e870000000', False, False),
            ('object overwritten', '8bfa909090', True, False),
        )
        for name,middle,read_only,expected in cases:
            with self.subTest(name=name):
                code = bytes.fromhex(f'{prefix} {middle} {dispatch}')
                code = code.ljust(0x40,b'\xcc')+bytes.fromhex(factory)
                code = code.ljust(0x60,b'\xcc')+bytes.fromhex(constructor)
                code = code.ljust(0x80,b'\xcc')+b'\xc3'
                code = code.ljust(0x90,b'\xcc')+b'\xc3'
                data = bytearray(16)
                put32(data,0,0x401090)
                image = make_pe(code,data)
                if read_only:
                    put32(image,0x178+40+36,0x40000040)
                graph = json.loads(self.invoke('cfg',image).stdout)
                edges = {(e['from'],e['to'],e['kind']) for e in graph['edges']}
                self.assertIn((0x401016,None,'call_indirect'),edges)
                self.assertEqual((0x401016,0x401090,'factory_object_method_candidate') in edges,expected)
                self.assertEqual(graph['diagnostics'],[])
                if expected:
                    output = self.path/'factory-object-project'
                    self.invoke('project',image,output)
                    self.assertIn('case 0x401090u:',(output/'code_page_1025.cpp').read_text())


    def test_readonly_object_dispatch_candidates(self):
        # mov [esi], table; mov eax, [esi]; call [eax+4]; ret
        code=bytes.fromhex('c70600204000 8b06 ff5004 c3')
        code=code.ljust(0x20,b'\xcc')+b'\xc3'
        code=code.ljust(0x30,b'\xcc')+b'\xc3'
        data=bytearray(16)
        put32(data,0,0x401020)
        put32(data,4,0x401030)
        put32(data,12,0x401040)
        for read_only in (False,True):
            with self.subTest(read_only=read_only):
                image=make_pe(code,data)
                if read_only:
                    put32(image,0x178+40+36,0x40000040)
                ordinary=json.loads(self.invoke('cfg',image).stdout)
                self.assertNotIn(0x401030,ordinary['function_candidates'])
                graph=json.loads(self.invoke('cfg',image,'--discover-object-tables').stdout)
                entries=[e['to'] for e in graph['edges']
                         if e['kind']=='object_dispatch_candidate']
                self.assertEqual(entries,[0x401020,0x401030] if read_only else [])
                self.assertEqual(graph['diagnostics'],[])
                self.assertIn((0x401008,'call_indirect'),
                              [(e['from'],e['kind']) for e in graph['edges']])
                if read_only:
                    output=self.path/'object-dispatch-project'
                    self.invoke('project',image,output,'--discover-object-tables')
                    emitted=(output/'code_page_1025.cpp').read_text()
                    self.assertIn('case 0x401030u:',emitted)

    def test_rtti_secondary_vtable_recovers_unaligned_adjustor_thunk(self):
        # The secondary vtable has a nonzero COL offset. Its lone entry adjusts
        # ECX and tail-jumps to an implementation. It has no clean alignment.
        code = bytes.fromhex('c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('66 83e904 eb0a')
        code = code.ljust(0x30, b'\xcc') + bytes.fromhex('8bc1 c3')
        data = bytearray(0x90)
        for offset, value in (
            (0x00, 0x402020), (0x04, 0x401021),
            (0x24, 4), (0x2c, 0x402040), (0x30, 0x402060),
        ):
            put32(data, offset, value)
        data[0x48:0x50] = b'.?AVC@@\0'
        image = make_pe(code, data)
        put32(image, 0x178+40+36, 0x40000040)
        ordinary = json.loads(self.invoke('cfg', image).stdout)
        self.assertNotIn(0x401021, ordinary['function_candidates'])
        graph = json.loads(self.invoke('cfg', image, '--discover-rtti').stdout)
        edges = {(edge['from'], edge['to'], edge['kind']) for edge in graph['edges']}
        self.assertIn((0x401000, 0x401021, 'rtti_vtable_candidate'), edges)
        self.assertIn((0x401024, 0x401030, 'jump_direct'), edges)
        self.assertEqual(graph['diagnostics'], [])

    def test_jump_table_with_two_taken_guards(self):
        # JBE enters the table directly or through a shared index-preserving load.
        code = bytearray.fromhex(
            '85d2 7508 83f801 760f c3 cccc '
            '83f802 7606 c3 cccccccccc 90 ff248500204000'
        ).ljust(0x30,b'\xcc')+b'\xc3\xc3\xc3'
        data = bytearray(12)
        for index in range(3):
            put32(data,index*4,0x401030+index)
        graph = json.loads(self.invoke('cfg',make_pe(code,data)).stdout)
        self.assertEqual(len(graph['recovered_tables']),1)
        table = graph['recovered_tables'][0]
        self.assertEqual((table['branch'],table['guard'],table['targets']),
                         (0x401018,0x401007,[0x401030,0x401031,0x401032]))
        self.assertTrue(table['runtime_target_still_checked'])
        for name,patch,args in (
            ('guard bypass',None,('--seed','0x401017')),
            ('index clobber',(0x17,0x40),()),
            ('signed guard',(0x0f,0x7e),()),
        ):
            with self.subTest(name=name):
                mutated = bytearray(code)
                if patch:
                    mutated[patch[0]] = patch[1]
                graph = json.loads(self.invoke('cfg',make_pe(mutated,data),*args).stdout)
                self.assertEqual(graph['recovered_tables'],[])

    def test_jump_table_with_byte_remap(self):
        # cmp eax,2; ja default; movzx ecx,[eax+map]; jmp [ecx*4+table].
        code = bytes.fromhex('83f802 771b 0fb68810204000 ff248d00204000')
        code = code.ljust(0x20,b'\xcc')+b'\xc3\xc3\xc3'
        data = bytearray(0x13)
        put32(data,0,0x401021)
        put32(data,4,0x402000)  # Unreferenced slot is not executable.
        put32(data,8,0x401022)
        data[0x10:]=bytes((2,0,2))
        image = make_pe(code,data)
        graph = json.loads(self.invoke('cfg',image).stdout)
        table = graph['recovered_tables'][0]
        self.assertEqual((table['branch'],table['targets']),(0x40100c,[0x401021,0x401022]))
        self.assertTrue(table['runtime_target_still_checked'])
        for address in (0x401005,0x40100c):
            graph = json.loads(self.invoke('cfg',image,'--seed',hex(address)).stdout)
            self.assertEqual(graph['recovered_tables'],[])
        data[0x10]=1
        graph = json.loads(self.invoke('cfg',make_pe(code,data)).stdout)
        self.assertEqual(graph['recovered_tables'],[])

    def test_jump_table_remap_across_conditional_and_masked_shift(self):
        code = bytes.fromhex(
            '83f802 772b 7601 c3 31c9 7224 c1e940 8a8808204000 ff248d00204000')
        code = code.ljust(0x30, b'\xcc') + b'\xc3' * 3
        data = bytearray(11)
        put32(data, 0, 0x401031)
        put32(data, 4, 0x401032)
        data[8:] = bytes((0, 1, 0))
        graph = json.loads(self.invoke('cfg', make_pe(code, data)).stdout)
        self.assertEqual([(table['branch'], table['targets']) for table in graph['recovered_tables']],
                         [(0x401015, [0x401031, 0x401032])])
        bypass = json.loads(self.invoke('cfg', make_pe(code, data), '--seed', '0x40100f').stdout)
        self.assertEqual(bypass['recovered_tables'], [])
        clobbered = code[:12] + bytes.fromhex('b50190') + code[15:]  # MOV CH,1
        changed = json.loads(self.invoke('cfg', make_pe(clobbered, data)).stdout)
        self.assertEqual(changed['recovered_tables'], [])

    def test_jump_table_with_constant_register_guard(self):
        # mov edx,1; push esi; cmp eax,edx; ja default; jmp [eax*4+table].
        code = bytes.fromhex('ba01000000 56 39d0 7716 ff248500204000').ljust(0x20, b'\xcc') + b'\xc3' * 3
        data = bytearray(8)
        put32(data, 0, 0x401021)
        put32(data, 4, 0x401022)
        graph = json.loads(self.invoke('cfg', make_pe(code, data)).stdout)
        self.assertEqual([(table['branch'], table['targets']) for table in graph['recovered_tables']],
                         [(0x40100a, [0x401021, 0x401022])])
        bypass = json.loads(self.invoke('cfg', make_pe(code, data), '--seed', '0x401006').stdout)
        self.assertEqual(bypass['recovered_tables'], [])

    def test_jump_table_constant_survives_unique_conditional_fallthrough(self):
        code = bytearray.fromhex('ba01000000 85c9 7417 90 39d0 7712 ff248500204000')
        code = code.ljust(0x20, b'\xcc') + b'\xc3' * 3
        data = bytearray(8)
        put32(data, 0, 0x401021)
        put32(data, 4, 0x401022)
        graph = json.loads(self.invoke('cfg', make_pe(code, data)).stdout)
        self.assertEqual([(table['branch'], table['targets']) for table in graph['recovered_tables']],
                         [(0x40100e, [0x401021, 0x401022])])

        clobbered = bytearray(code)
        clobbered[9] = 0x42  # INC EDX changes the bound.
        for image, seeds in ((make_pe(clobbered, data), ()),
                             (make_pe(code, data), ('--seed', '0x401009'))):
            with self.subTest(seeds=seeds):
                graph = json.loads(self.invoke('cfg', image, *seeds).stdout)
                self.assertEqual(graph['recovered_tables'], [])

    def test_jump_table_with_affine_byte_remap_guard(self):
        # cmp (esi - 4),2 protects a remap indexed by esi.
        code = bytearray.fromhex('8d4efc 90 83f902 7717 0fb6960c204000 ff249500204000')
        code = code.ljust(0x20, b'\xcc') + b'\xc3' * 3
        data = bytearray(0x13)
        put32(data, 0, 0x401021)
        put32(data, 8, 0x401022)
        data[0x10:] = bytes((2, 0, 2))
        graph = json.loads(self.invoke('cfg', make_pe(code, data)).stdout)
        self.assertEqual([(table['branch'], table['targets']) for table in graph['recovered_tables']],
                         [(0x401010, [0x401021, 0x401022])])

        clobbered = bytearray(code)
        clobbered[3] = 0x46  # INC ESI after the LEA invalidates the adjustment.
        for image, seeds in ((make_pe(clobbered, data), ()),
                             (make_pe(code, data), ('--seed', '0x401004'))):
            with self.subTest(seeds=seeds):
                graph = json.loads(self.invoke('cfg', image, *seeds).stdout)
                self.assertEqual(graph['recovered_tables'], [])

    def test_indirect_target_from_literal_leaf_return(self):
        # The direct callee loads the destination into EAX and returns.
        prefix = bytes.fromhex('e808000000 ffd0 c3').ljust(0xd, b'\xcc')
        leaf = bytes.fromhex('b820104000 c3')
        flags = ('--seed', '0x401020')
        def run(body, *extra):
            code = (prefix + body).ljust(0x20, b'\xcc') + b'\xc3'
            code = code.ljust(0x30, b'\xcc') + bytes.fromhex('ebd3')
            graph = json.loads(self.invoke('cfg', make_pe(code), *extra).stdout)
            return graph, [e for e in graph['edges'] if e['from'] == 0x401005
                           and e['kind'] != 'call_continuation']

        graph, recovered = run(leaf, *flags)
        self.assertEqual([(e['kind'], e['to']) for e in recovered],
                         [('call_register_constant', 0x401020)])
        _, longer = run(bytes.fromhex('b820104000 b934120000 c3'), *flags)
        self.assertEqual([(e['kind'], e['to']) for e in longer],
                         [('call_register_constant', 0x401020)])
        transfer = next(i for i in graph['instructions'] if i['address'] == 0x401005)
        self.assertEqual(transfer['bytes'], 'ffd0')
        for body, options in ((leaf, ()), (leaf, (*flags, '--seed', '0x401005')),
                              (leaf, (*flags, '--seed', '0x401030')),
                              (bytes.fromhex('66b82010 c3'), flags),
                              (bytes.fromhex('b820104000 c20400'), flags)):
            with self.subTest(body=body.hex(), options=options):
                _, unresolved = run(body, *options)
                self.assertEqual([(e['kind'], e['to']) for e in unresolved],
                                 [('call_indirect', None)])

    def test_bounded_switch_cases_precede_linear_prologue_scan(self):
        # A writable callback table discovers the dispatcher at 0x401020.
        # Each selected case begins with a MOV whose immediate also looks
        # like a valid aligned prologue entry two bytes into the instruction.
        code = bytearray(b'\xcc' * 0x71)
        code[0] = 0xc3
        switch = bytes.fromhex('83f801 774b ff248510204000')
        code[0x20:0x20+len(switch)] = switch
        first_case = bytes.fromhex('b89040c300 c3')
        for offset in (0x4e, 0x5e):
            code[offset:offset+len(first_case)] = first_case
        code[0x70] = 0xc3
        data = bytearray(0x18)
        put32(data, 0, 0x401020)
        put32(data, 0x10, 0x40104e)
        put32(data, 0x14, 0x40105e)
        image = make_pe(code, data)
        options = ('--discover-data-tables', '--discover-prologues')
        graph = json.loads(self.invoke('cfg', image, *options).stdout)
        self.assertEqual([(t['branch'], t['targets']) for t in graph['recovered_tables']],
                         [(0x401025, [0x40104e, 0x40105e])])
        decoded = {i['address'] for i in graph['instructions']}
        self.assertTrue({0x40104e, 0x40105e} <= decoded)
        self.assertFalse({0x401050, 0x401060} & decoded)
        self.assertEqual(graph['diagnostics'], [])

        seeded = json.loads(self.invoke('cfg', image, *options, '--seed', '0x401050').stdout)
        self.assertEqual(seeded['recovered_tables'], [])
        self.assertIn(0x401050, {i['address'] for i in seeded['instructions']})
        self.assertEqual(seeded['diagnostics'], [])

        explanation = json.loads(self.invoke('explain-indirect', image, *options,
                                             '--seed', '0x401050', '--site', '0x401025').stdout)
        conflict = explanation['sites'][0]['switch_conflict']
        self.assertEqual((conflict['candidate'], conflict['candidate_end']),
                         (0x40104e, 0x401053))
        self.assertEqual((conflict['incumbent'], conflict['incumbent_end']),
                         (0x401050, 0x401051))
        self.assertEqual(conflict['case_path'], [0x40104e])
        self.assertEqual(conflict['incumbent_discovery']['root'], 0x401050)
        self.assertEqual(conflict['switch_discovery']['root'], 0x401000)
        self.assertTrue(any(e['kind'].endswith('_candidate')
                            for e in conflict['switch_discovery']['edges']))

        # With linear prologue discovery alone, the dispatcher is decoded
        # during the scan. Defer its two competing guesses in a scratch graph.
        deferred = self.path / 'deferred.txt'
        deferred.write_text('0x401050\n0x401060\n', encoding='ascii')
        flags = ('--defer-prologue-file', deferred)
        batch = json.loads(self.invoke('verify-indirect-batch', image, *flags).stdout)
        self.assertTrue(batch['accepted'])
        self.assertEqual(batch['added_switch_pairs'], 2)
        self.assertEqual(batch['resolved_previous_sites'], [0x401025])
        self.assertEqual(batch['lost_edge_details'], [])
        self.assertEqual(batch['retired_prologue_artifacts'],
                         [0x401050, 0x401051, 0x401060, 0x401061])
        protected = self.path / 'protected.txt'
        protected.write_text('0x401050\n', encoding='ascii')
        rejected = self.invoke('verify-indirect-batch', image, *flags,
                               '--protected-pc-file', protected, expected=3)
        batch = json.loads(rejected.stdout)
        self.assertFalse(batch['accepted'])
        self.assertIn(0x401050, batch['lost_boundaries'])
        self.assertEqual(len(batch['lost_edge_details']), batch['lost_edges'])
        self.assertTrue(any(edge['to'] == 0x401050
                            for edge in batch['lost_edge_details']))

        unsupported_image = make_pe(bytes.fromhex('c3').ljust(0x10, b'\xcc') + b'\xfa\xc3')
        trial = self.path / 'unsupported-trial.txt'
        trial.write_text('0x401010\n', encoding='ascii')
        rejected = self.invoke('verify-indirect-batch', unsupported_image,
                               '--trial-seed-file', trial, expected=3)
        unsupported = json.loads(rejected.stdout)
        self.assertEqual(unsupported['unliftable_new_boundaries'], [0x401010])
        self.assertEqual(unsupported['unliftable_new_instructions'], [{
            'address':0x401010, 'bytes':'fa', 'instruction':'cli'}])

        project = self.path / 'accepted-project'
        self.invoke('project', image, project, *flags, '--guest-symbols')
        rows = (project / 'guest-symbols.tsv').read_text().splitlines()[2:]
        emitted = {int(row.split('\t')[0], 16) for row in rows}
        self.assertTrue({0x40104e, 0x40105e} <= emitted)
        self.assertFalse({0x401050, 0x401060} & emitted)

        rejected_project = self.path / 'rejected-project'
        result = self.invoke('project', image, rejected_project, *flags,
                             '--protected-pc-file', protected, expected=3)
        self.assertFalse(json.loads(result.stderr)['accepted'])
        self.assertFalse(rejected_project.exists())
        manifest = (project / 'manifest.json').read_bytes()
        result = self.invoke('project', image, project, *flags, '--refresh-project',
                             '--protected-pc-file', protected, expected=3)
        self.assertFalse(json.loads(result.stderr)['accepted'])
        self.assertEqual((project / 'manifest.json').read_bytes(), manifest)

    def test_indirect_batch_supersedes_prologue_with_direct_root_path(self):
        # Entry returns. The unaligned trial root jumps to an aligned
        # instruction discovered only as a prologue in the baseline.
        code = b'\xc3'.ljust(0x11, b'\xcc') + b'\xeb\x0d'
        code = code.ljust(0x20, b'\xcc') + b'\xc3'
        roots = self.path / 'direct-trial.txt'
        roots.write_text('0x401011\n', encoding='ascii')
        report = json.loads(self.invoke('verify-indirect-batch', make_pe(code),
            '--discover-prologues', '--trial-seed-file', roots).stdout)
        self.assertTrue(report['accepted'])
        self.assertEqual(report['superseded_prologue_sites'], [0x401020])
        self.assertEqual(report['lost_edge_details'], [])
        self.assertEqual(report['lost_boundaries'], [])

    def test_indirect_batch_rejects_unadmitted_trial_root(self):
        roots = self.path / 'trial.txt'
        roots.write_text('0x400000\n', encoding='ascii')
        report = self.invoke('verify-indirect-batch', make_pe(b'\xc3'),
                             '--trial-seed-file', roots, expected=3)
        self.assertEqual(json.loads(report.stdout)['unadmitted_trial_roots'], [0x400000])

    def test_explicit_seed_in_dll_with_only_forwarded_exports(self):
        def dll(base, exported_rva, forwarder=b''):
            data = bytearray(0x100)
            data[0x60:0x60 + len(forwarder) + 1] = forwarder + b'\0'
            for offset, value in ((16, 1), (20, 1), (28, 0x2040), (0x40, exported_rva)):
                put32(data, offset, value)
            image = make_pe(b'\xc3', data, base)
            put16(image, 0x96, 0x2102)
            put32(image, 0xa8, 0)
            put32(image, 0xf8, 0x2000)
            put32(image, 0xfc, 0x100)
            return image

        target = self.path / 'target.dll'
        target.write_bytes(dll(0x500000, 0x1000))
        forwarded = self.path / 'forwarded.dll'
        forwarded.write_bytes(dll(0x600000, 0x2060, b'target.#1'))
        modules = ('--module', target, '--module', forwarded)
        primary = make_pe(b'\xc3')
        initial = json.loads(self.invoke('coverage', primary, *modules).stdout)
        self.assertFalse(initial['images'][-1]['scanned'])

        seeds = self.path / 'seeds.txt'
        seeds.write_text('0x601000\n', encoding='ascii')
        trial = json.loads(self.invoke('verify-indirect-batch', primary, *modules,
                                      '--trial-seed-file', seeds).stdout)
        self.assertTrue(trial['accepted'])
        self.assertEqual(trial['added_boundaries'], 1)
        coverage = json.loads(self.invoke('coverage', primary, *modules, '--seed-file', seeds).stdout)
        self.assertTrue(coverage['images'][-1]['scanned'])
        self.assertEqual(coverage['images'][-1]['admitted_instructions'], 1)

        seeds.write_text('0x602000\n', encoding='ascii')
        rejected = self.invoke('verify-indirect-batch', primary, *modules, '--seed-file', seeds, expected=3)
        self.assertEqual(json.loads(rejected.stdout)['unadmitted_trial_roots'], [0x602000])
        bad_coverage = self.invoke('coverage', primary, *modules, '--seed-file', seeds, expected=3)
        self.assertIn('non-code or unbacked module seed', bad_coverage.stdout)

    def test_jump_table_recomputed_guard_index(self):
        # ECX in the guard and EDX at dispatch both compute EBX - 6.
        code = bytearray.fromhex('8d4bfa 90 83f902 7717 90 8d53fa ff249500204000')
        code = code.ljust(0x20, b'\xcc') + b'\xc3'*4
        data = bytearray(12)
        for n in range(3):
            put32(data, n*4, 0x401021+n)
        gp = json.loads(self.invoke('cfg', make_pe(code, data)).stdout)
        self.assertEqual([(t['branch'], t['targets']) for t in gp['recovered_tables']],
                         [(0x40100d, [0x401021, 0x401022, 0x401023])])

        for location, opcode in ((3, 0x43), (9, 0x43), (12, 0xfb)):
            with self.subTest(location=location):
                mutant = bytearray(code)
                mutant[location] = opcode
                gp = json.loads(self.invoke('cfg', make_pe(mutant, data)).stdout)
                self.assertEqual(gp['recovered_tables'], [])
        bypass = self.invoke('cfg', make_pe(code, data), '--seed', '0x40100a')
        self.assertEqual(json.loads(bypass.stdout)['recovered_tables'], [])

    def test_jump_table_with_register_save_after_byte_remap(self):
        data = bytearray(0x13)
        put32(data, 0, 0x401021)
        put32(data, 8, 0x401022)
        data[0x10:] = bytes((2, 0, 2))
        prefix = bytes.fromhex('83f802 771b 0fb68810204000')
        jump = bytes.fromhex('ff248d00204000')
        def image(gap):
            return make_pe((prefix + gap + jump).ljust(0x20, b'\xcc') + b'\xc3' * 3, data)

        saves = bytes.fromhex('56 57')
        graph = json.loads(self.invoke('cfg', image(saves)).stdout)
        self.assertEqual([(table['branch'], table['targets']) for table in graph['recovered_tables']],
                         [(0x40100e, [0x401021, 0x401022])])
        for gap, seeds in ((saves, ('--seed', '0x40100c')), (bytes.fromhex('b101'), ())):
            with self.subTest(gap=gap, seeds=seeds):
                graph = json.loads(self.invoke('cfg', image(gap), *seeds).stdout)
                self.assertEqual(graph['recovered_tables'], [])

    def test_jump_table_is_only_a_candidate(self):
        j=self.cfg('ff248580204000');self.assertEqual(j['jump_table_candidates'],[0x401000]);self.assertEqual(len(j['instructions']),1)
    def test_overlap_is_diagnostic(self):
        j=self.cfg('7401b878563412c3');self.assertTrue(any('overlap' in x for x in j['diagnostics']))
    def test_decode_stops_at_raw_boundary(self):
        b=make_pe(b'\x0f');put32(b,0x178+16,1)
        j=json.loads(self.invoke('cfg',b).stdout);self.assertTrue(any('decode failure' in x for x in j['diagnostics']))
    def test_budget_is_not_success(self):
        j=json.loads(self.invoke('cfg',make_pe(bytes.fromhex('9090c3')),'--max-instructions','1',expected=3).stdout)
        self.assertTrue(j['budget_exhausted'])
    def test_coverage_groups_unsupported_operand_forms(self):
        # Two CVTSI2SD register variants and a memory variant share a mnemonic.
        image = make_pe(bytes.fromhex('f20f2ac0 f20f2acb f20f2a00 c3'))
        result = self.invoke('coverage', image).stdout
        self.assertEqual(result, self.invoke('coverage', image).stdout)
        report = json.loads(result)
        self.assertEqual(report['schema'], 'win2win.coverage.v1')
        self.assertFalse(report['budget_exhausted'])
        self.assertEqual(report['discovery_diagnostics'], [])
        self.assertEqual((report['admitted_instructions'], report['supported_instruction_forms']), (4, 1))
        self.assertEqual([row['count'] for row in report['unsupported']], [3])
        forms = {row['form'].split(' [')[0]: row for row in report['unsupported_forms']}
        registers = forms['cvtsi2sd xmm, r32']
        self.assertEqual(registers['count'], 2)
        self.assertEqual([site['address'] for site in registers['sites']], [0x401000, 0x401004])
        memory = forms['cvtsi2sd xmm, m32']
        self.assertEqual(memory['count'], 1)
        self.assertEqual(memory['sites'][0]['bytes'], [0xf2, 0x0f, 0x2a, 0])
        self.assertEqual(memory['sites'][0]['address'], 0x401008)
        limited = json.loads(self.invoke('coverage', image, '--max-instructions', '1', expected=3).stdout)
        self.assertTrue(limited['budget_exhausted'])
        project = self.path / 'llvm_partial'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--trap-unsupported')
        backend = json.loads((project / 'llvm-backend-coverage.json').read_bytes())
        rows = {row['mnemonic']: row for row in backend['mnemonics']}
        self.assertEqual(rows['cvtsi2sd'], {
            'mnemonic': 'cvtsi2sd', 'llvm_sites': 0, 'cpp_only_sites': 0, 'unsupported_sites': 3,
        })

    def test_port_io_emits_guest_privilege_faults(self):
        # Scalar register-port and immediate-port forms in a user-mode image.
        image = make_pe(bytes.fromhex('ec ee 66ed 66ef e480 e680 c3'))
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['admitted_instructions'], 7)
        self.assertEqual(report['supported_instruction_forms'], 7)
        output = self.path / 'port_io.cpp'
        self.invoke('lift', image, output)
        emitted = output.read_text(encoding='utf-8')
        self.assertEqual(emitted.count('wr::FaultKind::privileged_instruction'), 6)
    def test_scalar_conversion_emission(self):
        image = make_pe(bytes.fromhex('f30f2acb f30f2a08 f30f2cd9 f30f2c18 f20f2cd9 f20f2c18 c3'))
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['supported_instruction_forms'], 7)
        source = self.path / 'slice.cpp'
        project = self.path / 'project'
        self.invoke('lift', image, source)
        self.invoke('project', image, project)
        for path in (source, project / 'code_page_1025.cpp'):
            text = path.read_text()
            self.assertEqual(text.count('wr::cvtsi2ss('), 2)
            self.assertEqual(text.count('wr::cvtt_to_i32('), 4)
            self.assertEqual(text.count('wr::sse_scalar_load('), 2)
            self.assertIn('wr::cvtt_to_i32(s,3,s.fp.get64(wr::xmm_offset(1)),true)', text)

    def test_sse2_movq_and_mmx_emission(self):
        image = make_pe(bytes.fromhex('f30f7e06 f30f7ec1 660fd607 660fd6c1 c3'))
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['supported_instruction_forms'], 5,report)
        self.assertEqual(report['unsupported_forms'], [])
        source = self.path / 'movq.cpp'
        self.invoke('lift', image, source)
        text = source.read_text()
        self.assertEqual(text.count('wr::sse_movq_to_xmm('), 3)
        self.assertEqual(text.count('wr::sse_movq_to_memory('), 1)
        self.assertIn('wr::sse_scalar_load(m,', text)
        mmx_image = make_pe(bytes.fromhex('0f6fc1 0f7f07 0f77 c3'))
        mmx = json.loads(self.invoke('coverage', mmx_image).stdout)
        self.assertEqual(mmx['supported_instruction_forms'], 4)
        self.assertEqual(mmx['unsupported_forms'], [])
        output = self.path / 'mmx.cpp'
        self.invoke('lift', mmx_image, output)
        code = output.read_text()
        self.assertIn('wr_mmx_111_r1', code)
        self.assertIn('wr_mmx_127_m0', code)
        self.assertIn('wr_mmx_emms', code)

        unsupported = make_pe(bytes.fromhex('0ff5c1 c3'))  # PMADDWD mm0, mm1
        rejected = json.loads(self.invoke('coverage', unsupported).stdout)
        self.assertEqual(rejected['supported_instruction_forms'], 1)
        self.assertEqual(sum(row['count'] for row in rejected['unsupported_forms']), 1)

    def test_mixed_mmx_sse_trace_forms(self):
        image = make_pe(bytes.fromhex(
            '0f2ad1 0f2a18 0f2de5 0f2d2e 0f16ca 0fe70f 0fdbc1 0fdb08 '
            '0f72f410 0f72e110 0f71d008 0f71e108 0f71f208 0f72d308 '
            '0f72e408 0f72f508 0f73d608 0f73f708 0febc2 0ff2e3 0ff228 0f6010 0f14da c3'))
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['admitted_instructions'], 24)
        self.assertEqual(report['unsupported_forms'], [])
        source = self.path / 'mixed.cpp'
        project = self.path / 'mixed-project'
        self.invoke('lift', image, source)
        self.invoke('project', image, project)
        for path in (source, project / 'code_page_1025.cpp'):
            cpp = path.read_text()
            snippets = (
                'wr::x87_wait(s);wr::sse_execute(s,wr_mmx_42_r17,nullptr)',
                'wr::sse_memory(s,m,wr_mmx_42_m3,',
                'wr::x87_wait(s);wr::sse_execute(s,wr_mmx_45_r37,nullptr)',
                'wr::x87_wait(s);wr::sse_memory(s,m,wr_mmx_45_m5,',
                's.fp.put64(wr::xmm_offset(1)+8,s.fp.get64(wr::xmm_offset(2)))',
                'wr::x87_memory(s,m,wr_mmx_127_m1,',
                'wr::x87_execute(s,wr_mmx_219_r1,nullptr',
                'wr::x87_memory(s,m,wr_mmx_219_m1,',
                'wr::mmx_shift_count(s,wr_mmx_242_m4,0x10u)',
                'wr::mmx_shift_count(s,wr_mmx_226_m1,0x10u)',
                'wr::mmx_shift_count(s,wr_mmx_209_m0,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_225_m1,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_241_m2,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_210_m3,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_226_m4,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_242_m5,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_211_m6,0x8u)',
                'wr::mmx_shift_count(s,wr_mmx_243_m7,0x8u)',
                'wr::x87_execute(s,wr_mmx_235_r2,nullptr',
                'wr::x87_memory(s,m,wr_mmx_96_m2,',
                '_mm_unpacklo_ps(',
            )
            for snippet in snippets:
                self.assertIn(snippet, cpp)
            self.assertNotIn('wr::x87_wait(s);wr::sse_memory(s,m,wr_mmx_42_m3,', cpp)

    def test_mmx_psubd_register_and_memory_emission(self):
        image = make_pe(bytes.fromhex('0f6fc1 0ffac1 0ffa0500204000 c3'))
        report = json.loads(self.invoke('coverage',image).stdout)
        self.assertEqual(report['unsupported_forms'],[])
        output = self.path/'mmx-psubd.cpp'
        self.invoke('lift',image,output)
        cpp = output.read_text()
        self.assertIn('wr::x87_execute(s,wr_mmx_250_r1,nullptr',cpp)
        self.assertIn('wr::x87_memory(s,m,wr_mmx_250_m0,',cpp)

    def test_packed_shift_and_high_lane_emission(self):
        image = make_pe(bytes.fromhex(
            '0f12c8 660f72e010 660f71f110 660f71d210 660f72f320 660f72d420 0f15c1 c3'))
        report = json.loads(self.invoke('coverage',image).stdout)
        self.assertEqual(report['unsupported_forms'],[])
        output = self.path/'packed-lane-project'
        self.invoke('project',image,output)
        cpp = (output/'code_page_1025.cpp').read_text()
        self.assertIn('s.fp.put64(wr::xmm_offset(1),s.fp.get64(wr::xmm_offset(0)+8))',cpp)
        self.assertIn('wr::psrad(s.fp,0,0x10u)',cpp)
        self.assertIn('wr::psllw(s.fp,1,0x10u)',cpp)
        self.assertIn('wr::psrlw(s.fp,2,0x10u)',cpp)
        self.assertIn('wr::pslld(s.fp,3,0x20u)',cpp)
        self.assertIn('wr::psrld(s.fp,4,0x20u)',cpp)
        self.assertIn('_mm_unpackhi_ps(',cpp)

    def test_packed_compare_and_sign_mask_emission(self):
        image = make_pe(bytes.fromhex('0fc2da f9 0fc21d00204000 07 0f50cb c3'))
        output = self.path/'packed-compare-project'
        self.invoke('project',image,output)
        cpp = (output/'code_page_1025.cpp').read_text()
        scope = '{wr::FullCpuScope _fc(cpu_out,s);auto& s=cpu_out;'
        self.assertIn(scope + 'wr::cmpps(s,wr_cmpps_1,3,2)', cpp)
        self.assertIn(scope + 'wr::cmpps(s,m,wr_cmpps_7,3,', cpp)
        self.assertIn('wr::movmskps(s.fp,3)', cpp)
        self.assertEqual(cpp.count(scope), 2)

    def test_shuffle_and_segment_selector_emission(self):
        image = make_pe(bytes.fromhex(
            '0fc6c11b 0fc60500204000e4 '  # SHUFPS register and memory
            '8c0500204000 8c0d02204000 8c1504204000 '
            '8c1d06204000 8c2508204000 8c2d0a204000 '  # Store all six selectors
            '8ce0 668cc9 c3'))  # MOV EAX,FS; MOV CX,CS; RET
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['supported_instruction_forms'], 11)
        self.assertEqual(report['unsupported_forms'], [])
        source = self.path / 'slice.cpp'
        self.invoke('lift', image, source)
        text = source.read_text()
        self.assertIn('wr::shufps(s.fp,0,1,0x1bu);', text)
        self.assertIn('wr::shufps(s,m,0,', text)
        for name in ('ES', 'CS', 'SS', 'DS', 'FS', 'GS'):
            self.assertIn(f's.segment_selectors[wr::SEG_{name}]', text)
        self.assertIn('wr::set_reg(s,0,s.segment_selectors[wr::SEG_FS],32,0);', text)
        self.assertIn('wr::set_reg(s,1,s.segment_selectors[wr::SEG_CS],16,0);', text)
    def test_non_code_seed_rejected(self):
        self.invoke('cfg',make_pe(b'\xc3'),'--entry','0x402000',expected=1)
    def test_deterministic_manifest(self):
        b=make_pe(bytes.fromhex('31c04083f80575fac3'))
        self.assertEqual(self.invoke('cfg',b).stdout,self.invoke('cfg',b).stdout)
    def test_unsupported_does_not_clobber_output(self):
        out=self.path/'output.cpp';out.write_text('KEEP')
        self.invoke('lift',make_pe(bytes.fromhex('0f0b')),out,expected=1);self.assertEqual(out.read_text(),'KEEP')
    def test_scalar_operand_addressing_preserves_width_and_segments(self):
        out = self.path / 'output.cpp'
        code = bytes.fromhex('648b448bfc 658b3c4d78563412 678b40fe 648d448bfc b4fe 8827 c3')
        self.invoke('lift', make_pe(code), out)
        text = out.read_text(encoding='utf-8')
        indexed = '((0xfffffffcu+wr::reg(s,3,32,0)+wr::reg(s,1,32,0)*4u)&0xffffffffu)'
        self.assertIn(f'fm.load(wr::segment_address(s,{indexed},1),32)', text)
        self.assertIn('wr::segment_address(s,((0x12345678u+wr::reg(s,1,32,0)*2u)&0xffffffffu),2)', text)
        self.assertIn('fm.load(((0xfffffffeu+wr::reg(s,3,16,0)+wr::reg(s,6,16,0)*1u)&0xffffu),32)', text)
        self.assertIn(f'wr::set_reg(s,0,{indexed},32,0);', text)
        self.assertIn('auto value=0xfffffffeu;wr::set_reg(s,0,value,8,8);', text)
        self.assertIn('auto value=wr::reg(s,0,8,8);fm.store(((0x0u+wr::reg(s,7,32,0))&0xffffffffu),value,8);', text)

    def test_integer_lift(self):
        out=self.path/'output.cpp';self.invoke('lift',make_pe(bytes.fromhex('8b44240403442408c3')),out)
        self.assertIn('wr::add',out.read_text());self.assertNotIn('decode',out.read_text())
    def test_rdtsc_emission(self):
        image = make_pe(bytes.fromhex('0f31c3'))
        source = self.path / 'slice.cpp'
        project = self.path / 'project'
        self.invoke('lift', image, source)
        self.invoke('project', image, project)
        for generated in (source, project / 'code_page_1025.cpp'):
            text = generated.read_text()
            self.assertIn('#include <win2win/cpuid.hpp>', text)
            self.assertIn('wr::rdtsc(s);', text)
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['supported_instruction_forms'], 2)
        self.assertEqual(report['unsupported_forms'], [])
    def test_cmpxchg8b_emission(self):
        image = make_pe(bytes.fromhex('0fc708 f00fc70e c3'))
        source = self.path / 'slice.cpp'
        self.invoke('lift', image, source)
        self.assertEqual(source.read_text().count('wr::cmpxchg8b(s,fm,'), 2)
        report = json.loads(self.invoke('coverage', image).stdout)
        self.assertEqual(report['supported_instruction_forms'], 3)
        self.assertEqual(report['unsupported_forms'], [])
    def test_invalid_identifier(self):
        self.invoke('lift',make_pe(b'\xc3'),self.path/'output.cpp','--name','a;system',expected=1)
    def test_cpp_keyword_rejected(self):
        self.invoke('lift',make_pe(b'\xc3'),self.path/'output.cpp','--name','while',expected=1)
    def test_input_not_overwritten(self):
        b=make_pe(b'\xc3');p=self.path/'input.exe'
        self.invoke('lift',b,p,expected=1);self.assertEqual(p.read_bytes(),b)
    def test_tls_template_in_virtual_section_tail(self):
        for start in (0x4021fc, 0x402200):
            with self.subTest(start=hex(start)):
                image = make_pe(b'\xc3')
                put32(image, 0x98 + 96 + 9 * 8, 0x2000)
                put32(image, 0x98 + 100 + 9 * 8, 24)
                put32(image, 0x400, start)
                put32(image, 0x404, 0x402208)
                put32(image, 0x408, 0x402100)
                tls = json.loads(self.invoke('analyze', image).stdout)['tls']
                self.assertEqual((tls['raw_start'], tls['raw_end']), (start, 0x402208))
                put32(image, 0x404, 0x402301)  # crosses from the virtual tail into an image gap
                result = self.invoke('analyze', image, expected=1)
                self.assertIn('TLS template outside mapped image data', result.stderr)

    def test_exports_and_tls_seeds(self):
        b=make_pe(bytes.fromhex('c3c3c3c3'))
        # Export directory, one function RVA, and a TLS callback VA array.
        put32(b,0x98+96,0x2000);put32(b,0x98+100,0x40)
        put32(b,0x400+20,1);put32(b,0x400+28,0x2040);put32(b,0x440,0x1001)
        put32(b,0x98+96+9*8,0x2060);put32(b,0x98+100+9*8,24)
        put32(b,0x460+8,0x4020a0);put32(b,0x460+12,0x402080)
        for i,callback in enumerate((0x401003,0x401002,0x401002)):
            put32(b,0x480+i*4,callback)
        j=json.loads(self.invoke('cfg',b).stdout)
        self.assertEqual(j['roots'],[0x401000,0x401001,0x401002,0x401003])
        self.assertEqual(j['image']['tls_callbacks'],[0x401003,0x401002,0x401002])
        put32(b,0x480,0x402100)
        self.assertIn('TLS callback is not file-backed executable code',self.invoke('cfg',b,expected=1).stderr)

    def test_seed_file_discovers_entries_and_rejects_bad_input(self):
        image = make_pe(bytes.fromhex('c3 90 c3 90 c3'))
        seed_file = self.path / 'seeds.txt'
        seed_file.write_text('# comment\n\n  0x401002  # inline comment\n4198404\n', encoding='utf-8')
        report = json.loads(self.invoke('cfg', image, '--seed-file', seed_file).stdout)
        self.assertEqual(report['roots'], [0x401000, 0x401002, 0x401004])
        missing = self.path / 'missing-seeds.txt'
        self.assertIn('cannot open seed file', self.invoke('cfg', image, '--seed-file', missing, expected=1).stderr)

    def test_function_lift_and_semantic_index(self):
        # 0x401000: call 0x401010; ret
        # 0x401010: mov eax, 42; ret
        code = bytes.fromhex('e80b000000 c3').ljust(0x10, b'\xcc') + bytes.fromhex('b82a000000 c3')
        image = make_pe(code)
        sem = self.path / 'semantic.json'
        sem.write_text(json.dumps({
            'functions': [
                {'va': '0x00401000', 'name': 'Frostbite::Server::update', 'class_name': 'Frostbite::Server', 'source_file': 'ServerPlayer.cpp'},
                {'va': '0x00401010', 'name': 'Frostbite::Server::helper', 'class_name': 'Frostbite::Server', 'source_file': 'ServerPlayer.cpp'},
            ]
        }), encoding='utf-8')
        proj = self.path / 'fn_proj'
        self.invoke('project', image, proj, '--function-lift', '--semantic-index', sem)
        self.assertTrue((proj / 'functions.hpp').exists())
        tu = (proj / 'tu_ServerPlayer.cpp').read_text(encoding='utf-8')
        self.assertIn('void fn_Frostbite_Server_update_401000(', tu)
        self.assertIn('void fn_Frostbite_Server_helper_401010(', tu)
        self.assertIn('fn_Frostbite_Server_helper_401010(s,cpu_out,fm,m,budget,run);', tu)
        self.assertIn('// Guest VA: 0x401000 | Class: Frostbite::Server | Source: ServerPlayer.cpp', tu)
        dispatch = (proj / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertIn('kFunctions[]', dispatch)

    def test_straight_run_eip_and_direct_jump(self):
        # Straight setup, then a loop containing a direct jump over UD2.
        code = bytes.fromhex('31c0 b902000000 83c007 eb02 0f0b 49 75f6 c3')
        for name, options, source in (
            ('page', (), 'code_page_1025.cpp'),
            ('function', ('--function-lift',), 'fn_group_0.cpp'),
            ('fast', ('--function-lift', '--fast-codegen'), 'fn_group_0.cpp'),
        ):
            with self.subTest(mode=name):
                project = self.path / name
                self.invoke('project', make_pe(code), project, *options)
                text = (project / source).read_text(encoding='utf-8')
                run = text.split('budget-=1u;\n', 1)[1].split('completed+=2u;', 1)[0]
                self.assertNotIn('s.eip=0x401002u;', run)
                self.assertIn('s.eip=0x401007u;last_pc=0x401002u;', run)
                self.assertIn('{auto target=0x40100eu;s.eip=target;}', text)
                self.assertIn('goto L_40100e;', text)

    def test_straight_run_stops_before_implicit_stack_access(self):
        code = bytes.fromhex('bc00105000 31c0 50 58 40 c3')
        for name, options, source in (
            ('page', (), 'code_page_1025.cpp'),
            ('function', ('--function-lift',), 'fn_group_0.cpp'),
            ('fast', ('--function-lift', '--fast-codegen'), 'fn_group_0.cpp'),
        ):
            with self.subTest(mode=name):
                project = self.path / name
                self.invoke('project', make_pe(code), project, *options)
                text = (project / source).read_text(encoding='utf-8')
                run = text.split('budget-=1u;\n', 1)[1].split('completed+=2u;', 1)[0]
                self.assertIn('s.eip=0x401007u;last_pc=0x401005u;', run)
                self.assertNotIn('wr::push', run)
                self.assertNotIn('wr::pop', run)
                self.assertIn('wr::push', text)
                self.assertIn('wr::pop', text)

    def test_straight_run_stops_before_faulting_register_instruction(self):
        # Each form can fault without accessing guest memory.
        for label, instruction, helper in (
            ('shift', '660fa5d0', 'wr::double_shift('),
            ('compare', 'f30fc2c101', 'wr::cmpss_op('),
            ('add', 'f20f7cc1', 'wr::haddps_op('),
        ):
            image = make_pe(bytes.fromhex(f'b911000000 31c0 {instruction} 40 c3'))
            for mode, options, source in (
                ('page', (), 'code_page_1025.cpp'),
                ('function', ('--function-lift',), 'fn_group_0.cpp'),
            ):
                with self.subTest(form=label, mode=mode):
                    project = self.path / f'{label}-{mode}'
                    self.invoke('project', image, project, *options)
                    text = (project / source).read_text(encoding='utf-8')
                    guarded = text.split('case 0x401007u:', 1)
                    self.assertNotIn(helper, guarded[0])
                    self.assertIn(helper, guarded[1])
                    self.assertIn('s.eip=0x401007u;last_pc=0x401005u;completed+=2u;', guarded[0])

    def test_fast_indirect_calls_share_one_dispatch_cache(self):
        code = bytes.fromhex('bb10104000 ffd3 40 ffd3 c3') + bytes(5) + bytes.fromhex('40 c3')
        project = self.path / 'fast_indirect'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--seed', '0x401010')
        body = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertEqual(body.count('run.indirect_cache->lookup(s.eip)'), 2)
        self.assertNotIn('thread_local wr::FastPageSliceFunction', body)
        dispatch = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertEqual(dispatch.count('thread_local wr::IndirectDispatchCache'), 1)

    def test_function_fast_entry_preserves_resume_and_guards_cross_block_flags(self):
        # add eax,1; jmp target; nop; sub ecx,ecx; ret; helper: ret
        code = bytes.fromhex('83c001 eb01 90 29c9 c3 c3')
        project = self.path / 'guarded_fast_paths'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--seed', '0x401009')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        primary, helper = text.split('void fn_401009(', 1)
        self.assertIn('if(s.eip==0x401000u)goto L_401000;', primary)
        self.assertIn('switch(s.eip)', primary)
        self.assertIn('case 0x401006u:', primary)
        self.assertIn('[]={3,131,192,1,2,235,1,0,6,0,2,41,201,1,195,};', primary)
        self.assertIn('guard.before_deferred(0x401006u,2,kBytes_fn_401000+10,', primary)
        first = primary.split('case 0x401000u:', 1)[1].split('case 0x401003u:', 1)[0]
        self.assertIn('guard.region_current() && completed+3u<=limit && budget>=2u', first)
        self.assertIn('auto v=a+b;', first)
        self.assertIn('wr::add(s,a,b,32)', first)
        self.assertIn('if(s.eip!=0x401009u)return;', helper)
        self.assertNotIn('switch(s.eip)', helper)

    def test_fast_linear_leaf_has_exact_resume_without_switch(self):
        # add eax,1; mov ecx,eax; ret. The immediate and ModRM bytes are gaps.
        project = self.path / 'linear_leaf'
        image = make_pe(bytes.fromhex('83c001 89c1 c3'))
        self.invoke('project', image, project, '--function-lift', '--fast-codegen')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertNotIn('switch(s.eip)', text)
        self.assertIn('if(s.eip!=0x401000u){', text)
        self.assertIn('if(s.eip==0x401003u)goto L_401003;', text)
        self.assertIn('if(s.eip==0x401005u)goto L_401005;', text)
        self.assertNotIn('if(s.eip==0x401001u)', text)
        self.assertIn('if(++completed==limit)return;goto L_401003;', text)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['linear_resume_functions'], 1)

    def test_fast_linear_tail_jump_keeps_exact_resume(self):
        # mov ecx,eax; jmp separate target; target: ret.
        code = bytes.fromhex('89c1 eb0c').ljust(0x10, b'\xcc') + b'\xc3'
        project = self.path / 'linear_tail'
        options = ('--function-lift', '--fast-codegen')
        self.invoke('project', make_pe(code), project, *options, '--seed', '0x401010')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        primary, _ = source.split('void fn_401010(', 1)
        self.assertNotIn('switch(s.eip)', primary)
        self.assertIn('if(s.eip!=0x401000u){', primary)
        self.assertIn('if(s.eip==0x401002u)goto L_401002;', primary)
        self.assertNotIn('if(s.eip==0x401001u)', primary)
        self.assertIn('guard.before_deferred(0x401000u,0,', primary)
        self.assertIn('guard.before_deferred(0x401002u,1,', primary)
        self.assertIn('if(++completed==limit)return;goto L_401002;', primary)
        self.assertIn('s.eip=target;', primary)
        self.assertIn('last_pc=0x401002u;++completed;return;', primary)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['linear_resume_functions'], 0)
        self.assertEqual(manifest['linear_tail_jump_resume_functions'], 1)

        # The same shape with a local backward edge keeps its existing switch.
        loop = self.path / 'linear_loop'
        self.invoke('project', make_pe(bytes.fromhex('89c1 ebfc')), loop, *options)
        self.assertIn('switch(s.eip)', (loop / 'fn_group_0.cpp').read_text(encoding='utf-8'))
        manifest = json.loads((loop / 'manifest.json').read_bytes())
        self.assertNotIn('linear_tail_jump_resume_functions', manifest)

    def test_cross_block_flag_proof_follows_transfers_and_keeps_flag_readers(self):
        # add eax,1; mov ecx,eax; jmp target; padding; sub edx,edx; ret.
        project = self.path / 'add_jump'
        image = make_pe(bytes.fromhex('83c001 89c1 eb01 90 29d2 c3'))
        self.invoke('project', image, project, '--function-lift', '--fast-codegen')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        first = text.split('case 0x401000u:', 1)[1].split('case 0x401003u:', 1)[0]
        self.assertIn('completed+4u<=limit && budget>=3u', first)
        self.assertIn('auto v=a+b;', first)
        self.assertIn('wr::add(s,a,b,32)', first)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['cross_block_flag_groups'], 1)

        # A faulting load before the overwrite makes the producer flags observable.
        project = self.path / 'fault_before_overwrite'
        image = make_pe(bytes.fromhex('83c001 eb01 90 8b11 29db c3'))
        self.invoke('project', image, project, '--function-lift', '--fast-codegen')
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['cross_block_flag_groups'], 0)

        # INC preserves CF, so JB may read it while JZ must see INC's flags.
        # Both arms replace the flags written by INC and preserve CF.
        for label, condition, optimized in (('carry', '72', True), ('zero', '74', False)):
            with self.subTest(condition=label):
                project = self.path / label
                self.invoke('project', make_pe(bytes.fromhex(f'40 {condition}02 49 c3 42 c3')),
                            project, '--function-lift', '--fast-codegen')
                text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                first = text.split('case 0x401000u:', 1)[1].split('case 0x401001u:', 1)[0]
                self.assertEqual('completed+3u<=limit && budget>=2u' in first, optimized)
                if optimized:
                    self.assertIn('if((s.flags&wr::CF)!=0)', first)

        # LOOP consumes ECX. LOOPE also depends on the producer's ZF.
        for label, condition, optimized in (('loop', 'e2', True), ('loope', 'e1', False)):
            with self.subTest(condition=label):
                project = self.path / label
                self.invoke('project', make_pe(bytes.fromhex(f'83c001 {condition}03 29d2 c3 29db c3')),
                            project, '--function-lift', '--fast-codegen')
                text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                first = text.split('case 0x401000u:', 1)[1].split('case 0x401003u:', 1)[0]
                self.assertEqual('completed+3u<=limit && budget>=2u' in first, optimized)
                if optimized:
                    self.assertIn('wr::set_reg(s,wr::ECX,wr::reg(s,wr::ECX,32)-1,32);', first)

    def test_cross_block_flag_proof_follows_conditional_subgraphs(self):
        for label, branch, expected in (('carry', '72', 1), ('zero', '74', 0)):
            # inc eax; mov edx,eax; Jcc taken; dec ecx; ret; taken: inc ebx; ret
            with self.subTest(branch=label):
                project = self.path / label
                image = make_pe(bytes.fromhex(f'40 89c2 {branch}02 49 c3 43 c3'))
                self.invoke('project', image, project, '--function-lift', '--fast-codegen')
                manifest = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(manifest['cross_block_flag_groups'], expected)
                if expected:
                    text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                    first = text.split('case 0x401000u:', 1)[1].split('case 0x401001u:', 1)[0]
                    self.assertIn('completed+4u<=limit && budget>=3u', first)
                    self.assertIn('if((s.flags&wr::CF)!=0)', first)

        # The CMP's JE can test its operands directly. Only JECXZ, not JB,
        # lets the nested branch run before the pending flags are overwritten.
        for name, nested, expected in (('jecxz', 'e3', 1), ('jb', '72', 0)):
            with self.subTest(nested=name):
                project = self.path / name
                code = bytes.fromhex(f'39c8 7403 29db c3 {nested}03 29d2 c3 29c9 c3')
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs')
                manifest = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(manifest['cross_block_flag_groups'], expected)
                self.assertEqual(manifest['llvm_register_runs']['branch_groups'], 0)

    def test_compare_branch_elides_flags_only_when_both_paths_overwrite(self):
        # cmp al, -1; je taken; nop; sub ecx,ecx; ret; taken: sub edx,edx; ret
        for label, taken in (('overwrite', '29d2'), ('reads_flags', '11d2')):
            with self.subTest(taken=taken):
                project = self.path / label
                code = bytes.fromhex(f'3cff 7404 90 29c9 c3 {taken} c3')
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen')
                text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                compare = text.split('case 0x401000u:', 1)[1].split('case 0x401002u:', 1)[0]
                self.assertIn('wr::sub(s,a,b,8)', compare)
                if label == 'overwrite':
                    self.assertIn('completed+4u<=limit && budget>=3u', compare)
                    self.assertIn('&wr::mask(8)', compare)
                    self.assertIn('completed+=3u', compare)
                    self.assertIn('completed+=4u', compare)
                else:
                    self.assertNotIn('&wr::mask(8)', compare)

    def test_experimental_llvm_branch_keeps_cpp_and_slice_fallbacks(self):
        project = self.path / 'llvm_branch'
        image = make_pe(bytes.fromhex('3cff 7404 90 29c9 c3 29d2 c3'))
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['branch_groups'], 1)
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 5)
        self.assertIn('define i32 @wr_llvm_branch_L_401000', ir)
        self.assertIn('label %taken, label %fallthrough', ir)
        self.assertIn('ret i32 0', ir)
        self.assertIn('ret i32 1', ir)
        self.assertIn('if(take_branch)', text)
        self.assertIn('wr::sub(s,a,b,8)', text)

    def test_sahf_lahf_overwrite_proof_keeps_observable_overflow(self):
        options = ('--function-lift', '--fast-codegen')
        cases = (
            # ADD; JMP over padding; SAHF; LAHF; SUB replaces OF; RET.
            ('all_replaced', '83c001 eb01 90 9e 9f 29d2 c3', True),
            # JO reads the incoming OF after SAHF replaced the other five flags.
            ('reads_overflow', '83c001 eb01 90 9e 7002 29d2 c3', False),
            # Without SAHF the LAHF reads arithmetic flags written by ADD.
            ('reads_low_flags', '83c001 eb01 90 9f 29d2 c3', False),
            # A faulting load can leave the slice before OF is overwritten.
            ('fault_before_overwrite', '83c001 eb01 90 9e 9f 8b11 29d2 c3', False),
        )
        for name, code, grouped in cases:
            with self.subTest(name=name):
                project = self.path / name
                self.invoke('project', make_pe(bytes.fromhex(code)), project, *options)
                manifest = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(manifest['cross_block_flag_groups'], int(grouped))
                source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                first = source.split('case 0x401000u:', 1)[1].split('case 0x401003u:', 1)[0]
                self.assertIn('wr::add(s,a,b,32)', first)
                if grouped:
                    self.assertIn('completed+5u<=limit && budget>=4u', first)
                    self.assertIn('auto v=a+b;', first)
                    self.assertIn('wr::update_flag_definitions(s,0xd5u);', first)
                    self.assertIn('wr::set_reg(s,wr::EAX,(s.flags&0xd5u)|2u,8,8);', first)
                else:
                    self.assertNotIn('auto v=a+b;', first)

        # SAHF has a scalar-misc renderer even when all its writes are dead.
        project = self.path / 'sahf_then_full_overwrite'
        self.invoke('project', make_pe(bytes.fromhex('9e 31c0 c3')), project, *options)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::update_flag_definitions(s,0xd5u);', source)

    def test_partial_flag_writes_must_collectively_replace_prior_flags(self):
        # TEST clears CF and preserves raw AF. INC replaces AF and preserves CF.
        for label, taken, optimized in (
            ('complete', '85d2 42', True),
            ('reads_replaced_carry', '85d2 11d2', True),
            ('preserves_auxiliary_carry', '85d2 90', False),
            ('preserves_carry', '42 90 90', False),
        ):
            with self.subTest(taken=taken):
                code = bytes.fromhex(f'3cff 7404 85c9 41 c3 {taken} c3')
                project = self.path / label
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs')
                manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
                self.assertEqual(manifest['llvm_register_runs']['branch_groups'], int(optimized))
                text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                compare = text.split('case 0x401000u:', 1)[1].split('case 0x401002u:', 1)[0]
                self.assertIn('wr::sub(s,a,b,8)', compare)
                self.assertEqual('completed+4u<=limit && budget>=3u' in compare, optimized)

        # The same partial writes allow an earlier ADD to skip its flags
        # inside a straight run, with the ordinary ADD kept at short stops.
        code = bytes.fromhex('83c001 85c9 42 c3')
        project = self.path / 'partial_flag_straight'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        first = text.split('{ if(!guard.before_deferred(0x401000u,', 1)[1].split('{ if(!guard.before_deferred(0x401003u,', 1)[0]
        self.assertIn('auto v=a+b;', first)
        self.assertIn('wr::add(s,a,b,32)', first)

    def test_guarded_logical_overwrite_preserves_raw_auxiliary_carry(self):
        for label, producer, taken, optimized in (
            ('logical_overwrite', '85c0', '09d2', True),
            ('arithmetic_auxiliary_carry', '39c8', '09d2', False),
            ('observe_auxiliary_carry', '85c0', '9f 09d2', False),
            ('fault_before_overwrite', '85c0', '8b1a 09d2', False),
        ):
            with self.subTest(label=label):
                # TEST EAX,EAX or CMP EAX,ECX; JZ taken; XOR ECX,ECX;
                # RET; taken: optionally observe or fault; OR EDX,EDX; RET.
                project = self.path / label
                code = bytes.fromhex(f'{producer} 7403 31c9 c3 {taken} c3')
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs')
                manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
                self.assertEqual(manifest['cross_block_flag_groups'], int(optimized))
                self.assertEqual(manifest['llvm_register_runs']['branch_groups'], int(optimized))
                text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                prefix = text.split('case 0x401000u:', 1)[1].split('case 0x401002u:', 1)[0]
                self.assertIn('case 0x401007u:', text)
                self.assertIn('wr::logic(s,a&b,32)' if producer == '85c0' else 'wr::sub(s,a,b,32)',
                              prefix)
                guard = 'guard.region_current() && completed+3u<=limit && budget>=2u'
                self.assertEqual(guard in prefix, optimized)
                if optimized:
                    self.assertIn('if(take_branch)', prefix)
                    self.assertLess(prefix.index(guard), prefix.index('wr::logic(s,a&b,32)'))

        # An adjacent logical pair can skip its first flag update only when
        # the region proof and retirement budget cover both instructions.
        project = self.path / 'straight_logical_overwrite'
        code = bytes.fromhex('21c8 09d2 c3')  # AND EAX,ECX; OR EDX,EDX; RET.
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        prefix = text.split('{ if(!guard.before_deferred(0x401000u,', 1)[1].split(
            '{ if(!guard.before_deferred(0x401002u,', 1)[0]
        guard = 'guard.region_current() && completed+2u<=limit && budget>=1u'
        self.assertIn(guard, prefix)
        self.assertIn('auto v=a&b;', prefix)
        self.assertLess(prefix.index('auto v=a&b;'), prefix.index('wr::logic(s,a&b,32)'))

    def test_guarded_count_one_shift_overwrites_status_except_raw_af(self):
        for label, producer, shift, optimized in (
            ('shl_1', '85c0', 'd1e2', True),
            ('shr_1', '85c0', 'd1ea', True),
            ('sar_1', '85c0', 'd1fa', True),
            ('masked_1', '85c0', 'c1ea21', True),
            ('cmp_raw_af', '39c8', 'd1ea', False),
            ('zero_count', '85c0', 'c1ea00', False),
            ('count_two_of', '85c0', 'c1ea02', False),
            ('cl_count', '85c0', 'd3ea', False),
            ('memory_fault', '85c0', 'd12a', False),
        ):
            with self.subTest(label=label):
                # TEST/CMP; JZ taken; SHL ECX,1; RET; taken: shift; RET.
                project = self.path / label
                code = bytes.fromhex(f'{producer} 7403 d1e1 c3 {shift} c3')
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs')
                runs = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(runs['cross_block_flag_groups'], int(optimized))
                self.assertEqual(runs['llvm_register_runs']['branch_groups'], int(optimized))

    def test_logical_flag_proof_keeps_a_longer_guarded_loop_group(self):
        # XOR EAX,1; TEST EAX,EAX; JZ taken; AND EDX,0x7f; JMP join;
        # taken: XOR EDX,EDX; join: DEC ECX; JNZ loop; RET.
        code = bytes.fromhex('83f001 85c0 7405 83e27f eb02 31d2 49 75ef c3')
        project = self.path / 'preserve_flag_group'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('guard.region_current() && completed+6u<=limit && budget>=5u', text)

    def test_experimental_llvm_splits_register_runs_at_cpp_instructions(self):
        # add ebx,1; adc eax,edx; bt eax,ecx; sbb eax,ecx; xor eax,0x10; ret.
        image = make_pe(bytes.fromhex('83c301 11d0 0fa3c8 19c8 83f010 c3'))
        baseline = self.path / 'llvm_no_mixed_register'
        self.invoke('project', image, baseline, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        counts = json.loads((baseline / 'manifest.json').read_bytes())['llvm_register_runs']
        self.assertEqual(counts['mixed_register_groups'], 0)
        self.assertEqual(counts['instruction_sites'], 0)
        project = self.path / 'llvm_mixed_register'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-mixed-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define void @wr_llvm_run_L_401000(', ir)
        self.assertIn('define void @wr_llvm_run_L_401008(', ir)
        self.assertNotIn('define void @wr_llvm_run_L_401005(', ir)
        body = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        group = body.split('#ifdef WIN2WIN_LLVM_REGISTER_RUNS', 1)[1].split('#else', 1)[0]
        first = group.index('wr_llvm_run_L_401000(')
        second = group.index('wr_llvm_run_L_401008(')
        self.assertIn('wr::bit_op(s,', group[first:second])
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 4)
        self.assertEqual(manifest['llvm_register_runs']['mixed_register_groups'], 1)

        coverage = json.loads((project / 'llvm-backend-coverage.json').read_bytes())
        self.assertEqual(coverage['schema'], 'win2win.llvm-backend-coverage.v1')
        self.assertEqual(coverage['admitted_sites'], 6)
        by_mnemonic = {row['mnemonic']: row for row in coverage['mnemonics']}
        self.assertEqual(sum(row['llvm_sites'] for row in by_mnemonic.values()), 4)
        self.assertEqual(by_mnemonic['bt'], {
            'mnemonic': 'bt', 'llvm_sites': 0, 'cpp_only_sites': 1,
            'unsupported_sites': 0, 'first_cpp_only_pc': 0x401005,
        })
        self.assertEqual(by_mnemonic['ret']['cpp_only_sites'], 1)

    def test_llvm_lowers_bswap_without_reading_or_writing_flags(self):
        # BSWAP EAX; BSWAP EDI; RET.
        project = self.path / 'llvm_bswap'
        self.invoke('project', make_pe(bytes.fromhex('0fc8 0fcf c3')), project,
                    '--function-lift', '--fast-codegen', '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertEqual(ir.count('call i32 @llvm.bswap.i32('), 2)
        self.assertEqual(ir.count('declare i32 @llvm.bswap.i32(i32)'), 1)
        self.assertNotRegex(ir, r'load i32, ptr %flags|store i32 [^,]*, ptr %(flags|defined)')
        coverage = json.loads((project / 'llvm-backend-coverage.json').read_bytes())
        row, = (row for row in coverage['mnemonics'] if row['mnemonic'] == 'bswap')
        self.assertEqual((row['llvm_sites'], row['cpp_only_sites']), (2, 0))
        cpp = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('((a<<8)&0xff0000u)', cpp)

    def test_experimental_llvm_lowers_immediate_rotates_into_one_group(self):
        # rol eax,7; rcl ah,9; rcr ax,1; ror eax,32; adc edx,eax; ret.
        image = make_pe(bytes.fromhex('c1c007 c0d409 66d1d8 c1c820 11c2 c3'))
        project = self.path / 'llvm_rotates'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertEqual(ir.count('define void @wr_llvm_run_'), 1)
        self.assertIn('define void @wr_llvm_run_L_401000(', ir)
        self.assertIn(' = shl i64 ', ir)
        self.assertIn(' = lshr i64 ', ir)
        self.assertFalse(any(('shl i32' in line or 'lshr i32' in line) and line.endswith(', 32')
                             for line in ir.splitlines()))
        stats = json.loads((project / 'manifest.json').read_bytes())['llvm_register_runs']
        self.assertEqual(stats['instruction_sites'], 5)
        self.assertEqual(stats['mixed_register_groups'], 0)

    def test_experimental_llvm_register_run_extends_implicit_operands(self):
        # CBW; CWD; CWDE; CDQ; RET. CWD only updates DX, CBW only updates AX.
        image = make_pe(bytes.fromhex('6698 6699 98 99 c3'))
        project = self.path / 'llvm_implicit_sign_extension'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 4)
        self.assertEqual(manifest['llvm_register_runs']['straight_groups'], 1)
        report = json.loads((project / 'llvm-backend-coverage.json').read_text(encoding='utf-8'))
        sites = {row['mnemonic']: row['llvm_sites'] for row in report['mnemonics']}
        self.assertEqual({name: sites[name] for name in ('cbw', 'cwd', 'cwde', 'cdq')},
                         {'cbw': 1, 'cwd': 1, 'cwde': 1, 'cdq': 1})
        site_bytes = struct.pack('<4I', 0x401000, 0x401002, 0x401004, 0x401005)
        self.assertEqual(report['llvm_site_sha256'], hashlib.sha256(site_bytes).hexdigest())
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertRegex(ir, r'ashr i32 %v\d+, 24')
        self.assertEqual(len(re.findall(r'ashr i32 %v\d+, 16\b', ir)), 2)
        self.assertEqual(len(re.findall(r'ashr i32 %v\d+, 31\b', ir)), 2)
        self.assertGreaterEqual(len(re.findall(r'and i32 %v\d+, 4294901760\b', ir)), 2)
        self.assertNotRegex(ir, r', ptr %(?:flags|defined)\b')
        body = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr_llvm_run_L_401000(', body)
        self.assertIn('wr::sign_extend(s.r[wr::EAX],8)', body)
        self.assertIn('wr::sign_extend(s.r[wr::EAX],16)', body)
        self.assertIn('(s.r[wr::EAX]&0x8000u)', body)
        self.assertIn('(s.r[wr::EAX]&0x80000000u)', body)

    def test_experimental_llvm_register_run_lowers_integer_multiply(self):
        # imul eax,ecx,-7; mul edx; imul ah; imul ax,cx; ret.
        image = make_pe(bytes.fromhex('6bc1f9 f7e2 f6ec 660fafc1 c3'))
        project = self.path / 'llvm_integer_multiply'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define void @wr_llvm_run_L_401000(', ir)
        self.assertEqual(ir.count(' = mul i64 '), 4)
        self.assertIn(' = zext i32 ', ir)
        self.assertIn(' = sext i32 ', ir)
        self.assertIn(' = lshr i64 ', ir)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 4)

    def test_experimental_llvm_uses_checked_stack_operations(self):
        # push esp; pop eax; pop sp; ret.
        image = make_pe(bytes.fromhex('54 58 665c c3'))
        project = self.path / 'llvm_stack'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_memory_run_L_401000(', ir)
        self.assertIn('define i32 @wr_llvm_memory_run_L_401001(', ir)
        self.assertEqual(ir.count('call i32 @wr_llvm_stack_store('), 1)
        self.assertEqual(ir.count('call i64 @wr_llvm_stack_load('), 2)
        self.assertIn('fault.2:', ir)
        self.assertIn('ret i32 2', ir)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['stack_ops'], 3)

    def test_experimental_llvm_groups_read_only_memory_alu(self):
        # add eax,1; cmp eax,[ecx]; add ax,[ebx]; test byte [edx+1],0x10; ret
        image = make_pe(bytes.fromhex('83c001 3b01 660303 f6420110 c3'))
        project = self.path / 'memory_alu'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_memory_run_L_401000(', ir)
        self.assertEqual(ir.count('call i64 @wr_llvm_memory_load32('), 1)
        self.assertEqual(ir.count('call i64 @wr_llvm_memory_load_small('), 2)
        self.assertIn('fault.4:', ir)
        self.assertIn('ret i32 4', ir)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu'], 3)
        self.assertEqual(manifest['llvm_register_runs']['memory_moves'], 0)

    def test_llvm_memory_alu_store_faults_retire_only_the_prefix(self):
        # inc edx; adc byte [ecx],al; mov ebx,[ecx]; add ebx,1; ret.
        code = bytes.fromhex('42 1001 8b19 83c301 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('42 f00101 c3')
        project = self.path / 'llvm_memory_alu_write'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves', '--seed', '0x401020')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        first = ir.split('define i32 @wr_llvm_memory_run_L_401000', 1)[1].split('\n}', 1)[0]
        self.assertIn('fault.2.read:', first)
        self.assertIn('fault.2:', first)
        self.assertEqual(first.count('ret i32 2'), 2)
        self.assertEqual(first.count('call i32 @wr_llvm_memory_store_small'), 1)
        self.assertNotIn('@wr_llvm_memory_load32', first)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertRegex(source, r'if\(wr_llvm_memory_run_L_401000\([^\n]*\)\)\{\n'
                         r's\.eip=0x401001u;last_pc=0x401000u;completed\+=1u;'
                         r'run\.llvm_memory_fault_pending=true;return;\}')
        self.assertNotIn('pcs[]={0x401000u,0x401001u}', source)
        self.assertIn('guard.before_deferred(0x401003u,', source)
        self.assertIn('fm.atomic_rmw<32>', source)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertIn('LLVM memory arithmetic stores require checked memory spans ABI 1', dispatcher)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu_writes'], 1)

    def test_llvm_standalone_memory_alu_store_uses_the_case_guard(self):
        # adc byte [ecx],al; ret. LOCK and FS versions stay on the C++ path.
        code = bytes.fromhex('1001 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('f01001 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('641001 c3')
        project = self.path / 'llvm_standalone_alu_write'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--seed', '0x401020', '--seed', '0x401040')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_memory_run_L_401000', ir)
        self.assertIn('fault.1.read:', ir)
        self.assertIn('fault.1:', ir)
        self.assertEqual(ir.count('ret i32 1'), 2)
        self.assertNotIn('@wr_llvm_memory_run_L_401020', ir)
        self.assertNotIn('@wr_llvm_memory_run_L_401040', ir)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertRegex(source, r'if\(wr_llvm_memory_run_L_401000\([^\n]*\)\)\{\n'
                         r's\.eip=0x401000u;run\.llvm_memory_fault_pending=true;return;\}')
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu_writes'], 1)

    def test_llvm_standalone_memory_alu_read_preserves_the_fault_pc(self):
        # cmp byte [ecx],al; ret. GS word CMP remains on the C++ path.
        code = bytes.fromhex('3801 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('65663901 c3')
        project = self.path / 'llvm_standalone_alu_read'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--seed', '0x401020')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_memory_run_L_401000', ir)
        self.assertIn('call i64 @wr_llvm_memory_load_small(', ir)
        self.assertIn('fault.1:', ir)
        self.assertEqual(ir.count('ret i32 1'), 1)
        self.assertNotIn('@wr_llvm_memory_run_L_401020', ir)
        self.assertNotIn('call i32 @wr_llvm_memory_store', ir)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertRegex(source, r'if\(wr_llvm_memory_run_L_401000\([^\n]*\)\)\{\n'
                         r's\.eip=0x401000u;run\.llvm_memory_fault_pending=true;return;\}')
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu'], 1)
        self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu_writes'], 0)

    def test_experimental_llvm_register_run_supports_partial_registers(self):
        project = self.path / 'llvm_partial_regs'
        # mov cl,ah; add ah,0x7f; sub cl,1; neg ax; ret
        image = make_pe(bytes.fromhex('88e1 80c47f 80e901 66f7d8 c3'))
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define void @wr_llvm_run_L_401000', ir)
        self.assertIn('lshr i32', ir)
        self.assertIn('4294902015', ir)
        self.assertIn('65535', ir)

    def test_llvm_register_run_lowers_register_conditional_transfers(self):
        # CMP EAX,ECX; SETG AH; SETBE DL; CMOVB DX,CX; CMOVNZ EAX,EBX; RET.
        # The other functions exercise memory-source CMOVZ and memory-destination SETZ.
        code = bytes.fromhex('39c8 0f9fc4 0f96c2 660f42d1 0f45c3 c3')
        code = code.ljust(0x20, b'\xcc') + bytes.fromhex('90 0f4403 90 c3')
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('90 0f9403 90 c3')
        project = self.path / 'llvm_conditional_transfers'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--seed', '0x401020', '--seed', '0x401040')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 5)
        self.assertEqual(manifest['llvm_register_runs']['straight_groups'], 1)
        report = json.loads((project / 'llvm-backend-coverage.json').read_text(encoding='utf-8'))
        sites = {row['mnemonic']: row for row in report['mnemonics']}
        for mnemonic in ('setnle', 'setbe', 'cmovb', 'cmovnz'):
            self.assertEqual(sites[mnemonic]['llvm_sites'], 1)
        for mnemonic in ('cmovz', 'setz'):
            self.assertEqual(sites[mnemonic]['cpp_only_sites'], 1)
            self.assertEqual(sites[mnemonic]['llvm_sites'], 0)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define void @wr_llvm_run_L_401000(', ir)
        self.assertRegex(ir, r'lshr i32 %v\d+, 4\b')
        self.assertRegex(ir, r'and i32 %v\d+, 4294901760\b')
        self.assertRegex(ir, r'shl i32 %v\d+, 8\b')
        self.assertRegex(ir, r'select i1 %v\d+, i32 %v\d+, i32 %v\d+')
        body = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::test_condition(s,15)', body)
        self.assertIn('wr::test_condition(s,4)', body)

    def test_llvm_register_run_handles_immediate_shifts(self):
        # shl eax,1; sar dx,16; shr ah,8; shr ecx,32; ret
        code = bytes.fromhex('d1e0 66c1fa10 c0ec08 c1e920 c3').ljust(0x20, b'\xcc')
        # shl eax,cl; rol eax,cl; ret. Variable rotates still use C++.
        code += bytes.fromhex('d3e0 d3c0 c3')
        code = code.ljust(0x40, b'\xcc')
        # shl eax,cl; shr ah,cl; sar dx,cl; inc ebx; ret.
        image = make_pe(code + bytes.fromhex('d3e0 d2ec 66d3fa 43 c3'))
        project = self.path / 'llvm_register_shifts'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--seed', '0x401020', '--seed', '0x401040')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 8)
        self.assertRegex(ir, r'shl i32 %v\d+, 1')
        self.assertRegex(ir, r'ashr i32 %v\d+, 16')
        self.assertRegex(ir, r'lshr i32 %v\d+, 8')
        self.assertNotRegex(ir, r'(shl|ashr|lshr) i32 %v\d+, 32')
        self.assertNotIn('@wr_llvm_run_L_401020', ir)
        variable = ir.split('@wr_llvm_run_L_401040(', 1)[1]
        self.assertRegex(variable, r'shl i32 %v\d+, %v\d+')
        self.assertRegex(variable, r'lshr i32 %v\d+, %v\d+')
        self.assertRegex(variable, r'ashr i32 %v\d+, %v\d+')
        self.assertIn('icmp ne ptr %defined, null', variable)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::shift(s,', source)

    def test_experimental_llvm_register_run_handles_carry_and_lea(self):
        project = self.path / 'llvm_carry_and_lea'
        # lea eax,[ecx+edx*4-1]; stc; inc eax; adc eax,ecx; sbb edx,eax; ret
        image = make_pe(bytes.fromhex('8d4491ff f9 40 11c8 19c2 c3'))
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 5)
        self.assertIn('mul i32', ir)
        self.assertIn('or i1', ir)
        self.assertIn('icmp ult i32', ir)

    def test_experimental_llvm_fold_defined_null_preserves_emission(self):
        image = make_pe(bytes.fromhex('b801000000 83c002 c3'))
        baseline = self.path / 'llvm_fold_control'
        project = self.path / 'llvm_fold_candidate'
        flags = ('--entry-only', '--function-lift', '--fast-codegen')
        llvm = '--experimental-llvm-register-runs'
        fold = '--experimental-llvm-fold-defined-null'
        error = self.invoke('project', image, project, *flags, fold, expected=1)
        self.assertIn(f'{fold} requires {llvm}', error.stderr)
        self.invoke('project', image, baseline, *flags, llvm)
        self.invoke('project', image, project, *flags, llvm, fold)

        helper = project / 'fold_llvm_defined_null.cmake'
        self.assertFalse((baseline / helper.name).exists())
        self.assertNotIn('WIN2WIN_LLVM_FOLD_DEFINED_NULL', (baseline / 'CMakeLists.txt').read_text())
        cmake = (project / 'CMakeLists.txt').read_text()
        self.assertIn('option(WIN2WIN_LLVM_FOLD_DEFINED_NULL "Fold LLVM diagnostic flag guards" OFF)', cmake)
        self.assertIn('LLVM diagnostic null folding requires WIN2WIN_TRACK_DEFINED_FLAGS=OFF', cmake)
        self.assertIn('LLVM diagnostic null folding requires WIN2WIN_LLVM_REGISTER_RUNS=ON', cmake)
        self.assertIn('BYPRODUCTS "${llvm_folded_ir}"', cmake)
        self.assertIn('DEPENDS "${llvm_register_ir}" "${CMAKE_CXX_COMPILER}" "${llvm_fold_script}"', cmake)
        self.assertIn('"-DTRACK_DEFINED_FLAGS=${WIN2WIN_TRACK_DEFINED_FLAGS}" -P "${llvm_fold_script}"', cmake)
        self.assertIn(' -Wno-override-module "${llvm_folded_ir}" "/Fo${llvm_register_obj}"', cmake)
        for source in baseline.iterdir():
            if source.suffix in ('.ll', '.cpp', '.hpp', '.json'):
                self.assertEqual((project / source.name).read_bytes(), source.read_bytes(), source.name)

        if cmake_exe := shutil.which('cmake'):
            original, = project.glob('llvm_*.ll')
            before = original.read_bytes()
            self.assertIn(b'icmp ne ptr %defined, null', before)
            folded = self.path / 'folded.ll'
            command = [cmake_exe, f'-DINPUT={original}', f'-DOUTPUT={folded}']
            tracked = subprocess.run([*command, '-DTRACK_DEFINED_FLAGS=ON', '-P', str(helper)],
                                     capture_output=True, text=True, timeout=20)
            self.assertNotEqual(tracked.returncode, 0)
            self.assertIn('requires WIN2WIN_TRACK_DEFINED_FLAGS=OFF', tracked.stderr)
            self.assertFalse(folded.exists())
            subprocess.run([*command, '-DTRACK_DEFINED_FLAGS=OFF', '-P', str(helper)],
                           check=True, capture_output=True, text=True, timeout=20)
            self.assertEqual(folded.read_bytes(),
                             before.replace(b'icmp ne ptr %defined, null', b'icmp ne ptr null, null'))

    def test_experimental_llvm_exact_aliases_preserve_shards_and_refresh(self):
        duplicate = bytes.fromhex('b801000000 83c002 c3')
        different = bytes.fromhex('b801000000 83c003 c3')
        code = duplicate.ljust(0x40, b'\xcc') + duplicate
        code = code.ljust(0x80, b'\xcc') + different
        code = code.ljust(0xc0, b'\xcc') + duplicate
        image = make_pe(code.ljust(0x20000, b'\xcc') + duplicate)
        baseline = self.path / 'llvm_alias_control'
        project = self.path / 'llvm_aliases'
        flags = ('--entry-only', '--function-lift', '--fast-codegen', '--incremental-layout',
                 '--incremental-range-kib', '4', '--seed', '0x401040', '--seed', '0x401080',
                 '--seed', '0x421000')
        llvm = '--experimental-llvm-register-runs'
        aliases = '--experimental-llvm-exact-aliases'
        error = self.invoke('project', image, project, *flags, aliases, expected=1)
        self.assertIn('--experimental-llvm-exact-aliases requires --experimental-llvm-register-runs',
                      error.stderr)
        self.invoke('project', image, baseline, *flags, llvm)
        self.invoke('project', image, project, *flags, llvm, aliases)
        original_manifest = json.loads((baseline / 'manifest.json').read_bytes())
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs'].pop('exact_body_aliases'), 1)
        self.assertEqual(manifest, original_manifest)
        for source in baseline.iterdir():
            if source.suffix in ('.cpp', '.hpp') or source.name in ('llvm-backend-coverage.json', 'CMakeLists.txt'):
                self.assertEqual((project / source.name).read_bytes(), source.read_bytes(), source.name)

        same_shard = project / 'llvm_range_32.ll'
        other_shard = project / 'llvm_range_33.ll'
        original = same_shard.read_bytes()
        untouched = (other_shard.read_bytes(), other_shard.stat().st_mtime_ns)
        self.assertIn(b'@wr_llvm_run_L_401040 = alias void (ptr, ptr, ptr), ptr @wr_llvm_run_L_401000',
                      original)
        self.assertIn(b'define void @wr_llvm_run_L_401080(', original)
        self.assertIn(b'define void @wr_llvm_run_L_421000(', untouched[0])
        self.assertEqual(untouched[0], (baseline / other_shard.name).read_bytes())

        refresh = (*flags, llvm, aliases, '--refresh-project')
        self.invoke('project', image, project, *refresh, '--seed', '0x4010c0')
        self.assertIn(b'@wr_llvm_run_L_4010c0 = alias void (ptr, ptr, ptr), ptr @wr_llvm_run_L_401000',
                      same_shard.read_bytes())
        self.assertEqual((other_shard.read_bytes(), other_shard.stat().st_mtime_ns), untouched)
        self.invoke('project', image, project, *refresh)
        self.assertEqual(same_shard.read_bytes(), original)
        self.assertEqual((other_shard.read_bytes(), other_shard.stat().st_mtime_ns), untouched)

    def test_incremental_refresh_updates_and_removes_llvm_artifacts(self):
        code = bytes.fromhex('b801000000 83c002 c3').ljust(0x4000, b'\xcc')
        code += bytes.fromhex('b803000000 83c004 c3')
        code = code.ljust(0x20000, b'\xcc') + bytes.fromhex('b805000000 83c006 c3')
        image = make_pe(code)
        project = self.path / 'llvm_refresh'
        base = ('--function-lift', '--fast-codegen', '--incremental-layout', '--seed', '0x421000')
        llvm = '--experimental-llvm-register-runs'
        self.invoke('project', image, project, *base, llvm)
        artifacts = [project / name for name in ('llvm_range_33.ll', 'fn_range_256.hpp', 'fn_range_256.cpp')]
        original = [(path.read_bytes(), path.stat().st_mtime_ns) for path in artifacts]
        updated = project / 'llvm_range_32.ll'
        self.assertNotIn('wr_llvm_run_L_405000', updated.read_text(encoding='utf-8'))
        original_module = updated.read_bytes()
        coverage = project / 'llvm-backend-coverage.json'
        original_coverage = coverage.read_bytes()
        sites = project / 'llvm-sites.u32le'
        self.assertFalse(sites.exists())
        export_sites = '--llvm-coverage-pcs'
        self.invoke('project', image, project, *base, llvm, export_sites, '--refresh-project')
        original_sites = struct.pack('<4I', 0x401000, 0x401005, 0x421000, 0x421005)
        self.assertEqual(sites.read_bytes(), original_sites)
        self.assertEqual(coverage.read_bytes(), original_coverage)
        self.invoke('project', image, project, *base, llvm, export_sites, '--refresh-project', '--seed', '0x405000')
        expected_sites = struct.pack('<6I', 0x401000, 0x401005, 0x405000, 0x405005, 0x421000, 0x421005)
        self.assertEqual(sites.read_bytes(), expected_sites)
        self.assertEqual(json.loads(coverage.read_bytes())['llvm_site_sha256'],
                         hashlib.sha256(expected_sites).hexdigest())
        self.assertEqual(json.loads(coverage.read_bytes())['admitted_sites'],
                         json.loads(original_coverage)['admitted_sites'] + 3)
        self.assertIn('define void @wr_llvm_run_L_405000', updated.read_text(encoding='utf-8'))
        cmake = (project / 'CMakeLists.txt').read_text(encoding='utf-8')
        self.assertIn('foreach(llvm_module IN ITEMS "llvm_range_32" "llvm_range_33")', cmake)
        self.assertEqual([(path.read_bytes(), path.stat().st_mtime_ns) for path in artifacts], original)
        self.invoke('project', image, project, *base, llvm, '--refresh-project')
        self.assertEqual(updated.read_bytes(), original_module)
        self.assertEqual(coverage.read_bytes(), original_coverage)
        self.assertFalse(sites.exists())
        self.assertEqual([(path.read_bytes(), path.stat().st_mtime_ns) for path in artifacts], original)
        self.invoke('project', image, project, *base, '--refresh-project')
        self.assertFalse(artifacts[0].exists())
        self.assertFalse(updated.exists())
        self.assertFalse(coverage.exists())
        self.assertNotIn('wr_llvm_run_', artifacts[1].read_text(encoding='utf-8'))

    def test_experimental_llvm_memory_moves_use_fault_bridge(self):
        # mov eax,[ecx]; mov [edx],eax; mov eax,fs:[ecx]; ret
        image = make_pe(bytes.fromhex('8b01 8902 648b01 c3'))
        project = self.path / 'llvm_memory_moves'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['memory_moves'], 2)
        self.assertEqual(manifest['llvm_register_runs']['memory_groups'], 1)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_memory_run_L_401000', ir)
        self.assertNotIn('define i32 @wr_llvm_move_L_401000', ir)
        self.assertNotIn('define i32 @wr_llvm_move_L_401002', ir)
        self.assertIn('fault.2:', ir)
        self.assertIn('call i64 @wr_llvm_memory_load32', ir)
        self.assertIn('call i32 @wr_llvm_memory_store32', ir)
        self.assertIn('label %fault.1, label %access.1', ir)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertNotIn('wr::detail::rethrow_deferred_memory_fault();', source)
        self.assertIn('run.llvm_memory_fault_pending=true;return;', source)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertEqual(dispatcher.count('wr::detail::rethrow_deferred_memory_fault();'), 1)
        self.assertIn('if(run.llvm_memory_fault_pending)', dispatcher)
        self.assertIn('wr::detail::load_flat_deferred(fm,', source)
        self.assertIn('wr::detail::store_flat_deferred(fm,', source)
        self.assertIn('s.eip=0x401002u;', source)

    def test_deferred_cpp_stack_uses_explicit_progress_for_safe_leaf(self):
        # mov eax,[ecx]; add eax,1; ret, then an indirect call in another slice.
        image = make_pe(bytes.fromhex('8b01 83c001 c3').ljust(0x20, b'\xcc') +
                        bytes.fromhex('ffd0 c3'))
        project = self.path / 'status_only_leaf'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-deferred-cpp-stack', '--seed', '0x401020')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        leaf, call = source.split('void fn_401020(', 1)
        self.assertIn('PageSliceRun& run) noexcept', leaf)
        self.assertNotIn('PageSliceProgress', leaf)
        self.assertIn('run.completed=completed;run.last_pc=last_pc;', leaf)
        self.assertIn('s.flush_to(parent_state);', leaf)
        self.assertIn('PageSliceProgress', call)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['status_only_slices'], 1)

    def test_status_only_slice_defers_read_only_scalar_alu_faults(self):
        # cmp byte [ecx],0; test word [ecx],dx; adc eax,[ecx]; sbb eax,[ecx]; ret.
        # The second function has segmented and locked accesses.
        code = bytes.fromhex('803900 668511 1301 1b01 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('640301 f00101 c3')
        project = self.path / 'deferred_read_only_alu'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-deferred-cpp-stack', '--seed', '0x401020')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        readonly, other = source.split('void fn_401020(', 1)
        self.assertIn('PageSliceRun& run) noexcept', readonly)
        self.assertEqual(readonly.count('wr::detail::load_flat_deferred('), 4)
        self.assertIn('wr::sub(s,a,b,32,s.flags&wr::CF)', readonly)
        self.assertIn('wr::add(s,a,b,32,s.flags&wr::CF)', readonly)
        self.assertNotIn('wr::detail::load_flat_deferred(', other)
        self.assertIn('PageSliceProgress', other)
        self.assertEqual(json.loads((project / 'manifest.json').read_bytes())['status_only_slices'], 1)

    def test_status_only_slice_commits_memory_alu_flags_after_the_store(self):
        # adc byte [ecx],ah; inc word [ecx]; ret. Keep LOCK outside the status-only slice.
        code = bytes.fromhex('1021 66ff01 c3').ljust(0x20, b'\xcc') + bytes.fromhex('f00101 c3')
        project = self.path / 'deferred_memory_alu_store'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-deferred-cpp-stack', '--seed', '0x401020')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        ordinary, locked = source.split('void fn_401020(', 1)
        self.assertIn('PageSliceRun& run) noexcept', ordinary)
        self.assertEqual(ordinary.count('wr::detail::load_flat_deferred(fm,at,'), 2)
        self.assertRegex(ordinary, r'wr::add\(f,a,b,8,s.flags&wr::CF\);'
                         r'if\(!wr::detail::store_flat_deferred\(fm,at,v,8\)\)'
                         r'\{run.llvm_memory_fault_pending=true;return;\}wr::commit_flag_state\(s,f\);')
        self.assertIn('wr::detail::store_flat_deferred(fm,at,v,16)', ordinary)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertIn('defined(WIN2WIN_HW_FAULT_MEM) && WR_HW_CHECKED_MEMORY_SPAN_ABI != 1', dispatcher)
        self.assertIn('fm.atomic_rmw<32>', locked)
        self.assertIn('PageSliceProgress', locked)
        self.assertEqual(json.loads((project / 'manifest.json').read_bytes())['status_only_slices'], 1)

    def test_llvm_flat_memory_imul_uses_checked_read(self):
        # Standalone IMUL EAX,[ECX] and a grouped word IMUL writing its address register.
        code = bytes.fromhex('0faf01 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('83c001 666b09fd c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('640faf01 c3').ljust(0x20, b'\xcc')  # FS override stays in C++.
        code += bytes.fromhex('f729 c3')  # Implicit-result memory IMUL stays in C++.
        project = self.path / 'llvm_memory_imul'
        self.invoke('project', make_pe(code), project, '--entry-only', '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--seed', '0x401020', '--seed', '0x401040', '--seed', '0x401060')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        for pc, ordinal, bridge in (('401000', 1, 'load32'), ('401020', 2, 'load_small')):
            group = ir.split(f'define i32 @wr_llvm_memory_run_L_{pc}(', 1)[1].split('\n}', 1)[0]
            self.assertIn(f'call i64 @wr_llvm_memory_{bridge}', group)
            before_multiply, multiply = group.split(f'access.{ordinal}:', 1)
            self.assertIn(f'ret i32 {ordinal}', before_multiply)
            self.assertNotIn('mul i64', before_multiply)
            self.assertIn('mul i64', multiply)
            self.assertRegex(multiply, r'store i32 %v\d+, ptr %flags')
            self.assertRegex(multiply, r'store i32 %v\d+, ptr %defined')
        self.assertNotIn('@wr_llvm_memory_run_L_401040', ir)
        self.assertNotIn('@wr_llvm_memory_run_L_401060', ir)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('s.eip=0x401000u;run.llvm_memory_fault_pending=true;return;', source)
        self.assertIn('s.eip=0x401023u;last_pc=0x401020u;completed+=1u;', source)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu'], 2)

    def test_status_only_slice_defers_flat_memory_multiply(self):
        # MUL byte [ECX]; IMUL word [ECX]; IMUL EDX,[ECX]; IMUL BX,word [ECX],-3; RET.
        code = bytes.fromhex('f621 66f729 0faf11 666b19fd c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('640faf11 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('0fafd1 c3')
        image = make_pe(code)
        project = self.path / 'deferred_memory_multiply'
        flags = ('--function-lift', '--fast-codegen', '--seed', '0x401020', '--seed', '0x401040')
        self.invoke('project', image, project, *flags, '--experimental-deferred-cpp-stack')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        flat, rest = source.split('void fn_401020(', 1)
        segmented, registers = rest.split('void fn_401040(', 1)
        self.assertIn('PageSliceRun& run) noexcept', flat)
        loads = re.findall(r'load_flat_deferred\(fm,[^\n]+?,(8|16|32),(operand|a|b)\)\)', flat)
        self.assertEqual(loads, [('8', 'operand'), ('16', 'operand'), ('32', 'b'), ('16', 'a')])
        self.assertIn('run.llvm_memory_fault_pending=true;return;}wr::multiply(s,operand,8,false)', flat)
        self.assertIn('run.llvm_memory_fault_pending=true;return;}wr::multiply(s,operand,16,true)', flat)
        self.assertIn('run.llvm_memory_fault_pending=true;return;}auto v=wr::imul(s,a,b,32)', flat)
        self.assertIn('auto v=wr::imul(s,a,b,16);wr::set_reg(s,3,v,16,0);', flat)
        self.assertIn('wr::segment_address(', segmented)
        for fallback in (segmented, registers):
            self.assertNotIn('load_flat_deferred', fallback)
            self.assertIn('PageSliceProgress', fallback)
        self.assertEqual(json.loads((project / 'manifest.json').read_bytes())['status_only_slices'], 1)

        baseline = self.path / 'ordinary_memory_multiply'
        self.invoke('project', image, baseline, *flags)
        ordinary = (baseline / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertNotIn('load_flat_deferred', ordinary)
        self.assertIn('wr::multiply(s,fm.load(', ordinary)

    def test_status_only_slice_defers_flat_packed_sse_moves(self):
        # MOVUPS XMM0,[ECX]; MOVAPS [EDX],XMM0; RET.
        code = bytes.fromhex('0f1001 0f2902 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('640f1001 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('0f1001 d9e8 c3')
        image = make_pe(code)
        flags = ('--function-lift', '--fast-codegen', '--seed', '0x401020', '--seed', '0x401040')
        project = self.path / 'deferred_cpp_packed_sse'
        self.invoke('project', image, project, *flags, '--experimental-deferred-cpp-stack')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        flat, rest = source.split('void fn_401020(', 1)
        segmented, mixed = rest.split('void fn_401040(', 1)
        self.assertIn('PageSliceRun& run) noexcept', flat)
        self.assertIn('wr::detail::wr_llvm_sse_load_unaligned128(&fm,', flat)
        self.assertIn('wr::detail::wr_llvm_sse_store_aligned128(&fm,', flat)
        self.assertIn('run.llvm_memory_fault_pending=true;return;', flat)
        self.assertIn('PageSliceProgress', segmented)
        self.assertIn('sse_mem_load128(m,wr::segment_address', segmented)
        self.assertNotIn('wr_llvm_sse_load_unaligned128', segmented)
        self.assertIn('PageSliceProgress', mixed)
        self.assertIn('wr::sse_mem_load128', mixed)
        self.assertNotIn('wr_llvm_sse_load_unaligned128', mixed)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertIn('WR_LLVM_UNALIGNED_SSE_MEMORY_BRIDGE_ABI != 1', dispatcher)
        self.assertIn('WR_LLVM_PACKED_SSE_MEMORY_BRIDGE_ABI != 1', dispatcher)

        ordinary = self.path / 'ordinary_cpp_packed_sse'
        self.invoke('project', image, ordinary, *flags)
        cpp = (ordinary / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::sse_mem_store128', cpp)
        self.assertNotIn('wr_llvm_sse_store_aligned128', cpp)

    def test_fast_cpp_division_status_reaches_dispatcher(self):
        # idiv ecx; div word [eax]; ret.
        image = make_pe(bytes.fromhex('f7f9 66f730 c3'))
        project = self.path / 'deferred_division'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::try_divide<32,true>(s,divisor)', source)
        self.assertIn('wr::try_divide<16,false>(s,divisor)', source)
        self.assertIn('wr::detail::load_flat_deferred(fm,', source)
        self.assertEqual(source.count('wr::detail::defer_division_fault('), 2)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertEqual(dispatcher.count('wr::detail::rethrow_deferred_instruction_fault();'), 1)

    def test_fast_cpp_defers_stack_and_indirect_target_faults(self):
        # push [esp]; pop [esp+4]; call [esp]; jmp [esp]; ret 8
        image = make_pe(bytes.fromhex('ff3424 8f442404 ff1424 ff2424').ljust(0x20, b'\xcc') +
                        bytes.fromhex('c20800'))
        project = self.path / 'deferred_cpp_stack'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-deferred-cpp-stack', '--seed', '0x401020')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertEqual(source.count('wr::detail::push_stack_deferred('), 2)
        self.assertEqual(source.count('wr::detail::load_flat_deferred('), 3)
        self.assertEqual(source.count('wr::detail::load_stack_deferred('), 1)
        self.assertEqual(source.count('wr::detail::pop_stack_deferred('), 1)
        self.assertIn('0x8u+wr::reg(s,4,32,0)', source)
        self.assertIn('s.r[wr::ESP]+=0x8u;', source)
        self.assertIn('wr::LiftedTransfer::indirect_call', source)
        self.assertIn('wr::LiftedTransfer::indirect_jump', source)

    def test_fast_cpp_memory_move_fault_status_reaches_dispatcher(self):
        # mov ah,[ecx]; movsx edx,word [ebx]; mov [eax],edx; ret
        image = make_pe(bytes.fromhex('8a21 0fbf13 8910 c3'))
        project = self.path / 'deferred_cpp_memory'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertEqual(source.count('wr::detail::load_flat_deferred('), 2)
        self.assertEqual(source.count('wr::detail::store_flat_deferred('), 1)
        self.assertIn('wr::sign_extend(value,16)', source)
        self.assertNotIn('rethrow_deferred_memory_fault', source)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertEqual(dispatcher.count('wr::detail::rethrow_deferred_memory_fault();'), 1)

    def test_fast_function_code_guard_status_reaches_dispatcher(self):
        image = make_pe(bytes.fromhex('e81b000000 43 c3').ljust(0x20, b'\xcc') + b'\xc3')
        project = self.path / 'deferred_code_guard'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        call = source.split('fn_401020(s,cpu_out,fm,m,budget,run);', 1)[1]
        self.assertIn('if(run.llvm_memory_fault_pending || run.code_guard_fault!=wr::CodeGuardFault::none)return;',
                      call.split('goto L_401005;', 1)[0])
        self.assertIn('run.code_guard_fault))return;', source)
        self.assertNotIn('rethrow_deferred(', source)
        dispatcher = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertEqual(dispatcher.count('wr::LiftedCodeGuard::rethrow_deferred('), 1)

    def test_llvm_memory_fault_status_stops_chained_call(self):
        # call helper; inc ebx; ret; ... helper: add eax,1; mov eax,[ecx]; ret
        code = bytes.fromhex('e81b000000 43 c3').ljust(0x20, b'\xcc')
        image = make_pe(code + bytes.fromhex('83c001 8b01 c3'))
        project = self.path / 'llvm_deferred_fault'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        call = source.split('fn_401020(s,cpu_out,fm,m,budget,run);', 1)[1]
        self.assertIn('if(run.llvm_memory_fault_pending || run.code_guard_fault!=wr::CodeGuardFault::none)return;',
                      call.split('goto L_401005;', 1)[0])
        self.assertIn('run.llvm_memory_fault_pending=true;return;', source)

    def test_llvm_narrow_memory_moves_keep_width_and_segment_checks(self):
        # mov ah,[ecx]; movzx edx,word [ecx]; movsx ebx,byte [ecx];
        # mov [edi],dx; movzx eax,byte fs:[ecx]; ret; helper: movsx ax,[ecx]; ret
        code = bytes.fromhex('8a21 0fb711 0fbe19 668917 640fb601 c3').ljust(0x20, b'\xcc')
        image = make_pe(code + bytes.fromhex('660fbe01 c3'))
        project = self.path / 'llvm_narrow_memory_moves'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--seed', '0x401020')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        llvm = manifest['llvm_register_runs']
        self.assertEqual(llvm['narrow_memory_moves'], 5)
        self.assertEqual(llvm['memory_groups'], 1)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertRegex(ir, r'call i64 @wr_llvm_memory_load_small\(ptr %memory, i32 %v\d+, i32 8\)')
        self.assertRegex(ir, r'call i64 @wr_llvm_memory_load_small\(ptr %memory, i32 %v\d+, i32 16\)')
        self.assertRegex(ir, r'call i32 @wr_llvm_memory_store_small\(ptr %memory, i32 %v\d+, i32 %v\d+, i32 16\)')
        self.assertIn('define i32 @wr_llvm_move_L_401020', ir)
        self.assertNotIn('@wr_llvm_move_L_40100b', ir)
        self.assertIn('ashr i32', ir)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::detail::load_flat_deferred', source)
        self.assertIn('wr::detail::store_flat_deferred', source)
        self.assertIn('wr::segment_address', source)

    def test_llvm_sse_moves_keep_lane_and_memory_rules(self):
        # movaps xmm1,xmm0; movss xmm2,xmm1; movss xmm3,[ecx];
        # movss [edx],xmm3; movaps xmm0,[ecx]; movss xmm0,fs:[ecx]; ret
        code = bytes.fromhex('0f28c8 f30f10d1 f30f1019 f30f111a 0f2801 64f30f1001 c3')
        code = code.ljust(0x20, b'\xcc') + bytes.fromhex('f30f1001 c3').ljust(0x10, b'\xcc')
        # movsd xmm0,xmm1; movaps xmm2,xmm0; ret
        code += bytes.fromhex('f20f10c1 0f28d0 c3').ljust(0x10, b'\xcc')
        # Two SSE register moves on separate branch paths that both replace flags.
        image = make_pe(code + bytes.fromhex('83f800 7409 0f28c1 29c9 c3 cccccc f20f10c2 29d2 c3'))
        project = self.path / 'llvm_sse_moves'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--seed', '0x401020', '--seed', '0x401030', '--seed', '0x401040')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['sse_memory_moves'], 4)
        self.assertEqual(manifest['llvm_register_runs']['packed_sse_memory_moves'], 1)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_memory_run_L_401000', ir)
        self.assertIn('define i32 @wr_llvm_move_L_401020', ir)
        self.assertIn('define void @wr_llvm_run_L_401030', ir)
        self.assertRegex(ir, r'define i32 @wr_llvm_branch_L_401040\([^\n]+%xmm\)')
        self.assertIn('call i64 @wr_llvm_sse_load32', ir)
        self.assertIn('call i32 @wr_llvm_sse_store32', ir)
        self.assertIn('insertelement <4 x i32> zeroinitializer', ir)
        self.assertIn('<i32 4, i32 1, i32 2, i32 3>', ir)
        self.assertIn('<i32 4, i32 5, i32 2, i32 3>', ir)
        self.assertIn('define i32 @wr_llvm_move_L_40100f', ir)
        self.assertIn('call i32 @wr_llvm_sse_load_aligned128', ir)
        self.assertNotIn('@wr_llvm_move_L_401012', ir)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('s.fp.bytes.data()+wr::xmm_offset(0)', source)
        self.assertIn('wr::sse_mem_load128(m,', source)
        self.assertIn('wr::segment_address', source)

    def test_llvm_shufps_only_admits_register_sources(self):
        # MOVAPS; SHUFPS with different sources, then the same source and destination.
        code = bytes.fromhex('0f28c2 0fc6c11b 0fc6c0b4 c3')
        code = code.ljust(0x20, b'\xcc') + bytes.fromhex('0f28c2 0fc601e4 c3')
        project = self.path / 'llvm_shufps'
        self.invoke('project', make_pe(code), project, '--entry-only', '--seed', '0x401020',
                    '--function-lift', '--fast-codegen', '--experimental-llvm-register-runs',
                    '--experimental-llvm-memory-moves')
        coverage = json.loads((project / 'llvm-backend-coverage.json').read_bytes())
        row, = (row for row in coverage['mnemonics'] if row['mnemonic'] == 'shufps')
        self.assertEqual((row['llvm_sites'], row['cpp_only_sites']), (2, 1))
        self.assertEqual(row['first_cpp_only_pc'], 0x401023)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('<i32 3, i32 2, i32 5, i32 4>', ir)
        self.assertIn('<i32 0, i32 1, i32 7, i32 6>', ir)
        self.assertNotIn('store i32', ir)
        cpp = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::shufps(s.fp,0,1,0x1bu);', cpp)
        self.assertIn('wr::shufps(s,m,0,', cpp)

    def test_llvm_unpack_singles_only_admits_register_sources(self):
        # MOVAPS; UNPCKLPS across two registers; UNPCKHPS with the same register.
        code = bytes.fromhex('0f28c2 0f14c1 0f15c0 c3')
        code = code.ljust(0x20, b'\xcc') + bytes.fromhex('0f28c2 0f1401 0f1501 c3')
        project = self.path / 'llvm_unpack_singles'
        self.invoke('project', make_pe(code), project, '--entry-only', '--seed', '0x401020',
                    '--function-lift', '--fast-codegen', '--experimental-llvm-register-runs',
                    '--experimental-llvm-memory-moves')
        coverage = json.loads((project / 'llvm-backend-coverage.json').read_bytes())
        rows = {row['mnemonic']: row for row in coverage['mnemonics']}
        for mnemonic, pc in (('unpcklps', 0x401023), ('unpckhps', 0x401026)):
            row = rows[mnemonic]
            self.assertEqual((row['llvm_sites'], row['cpp_only_sites']), (1, 1))
            self.assertEqual(row['first_cpp_only_pc'], pc)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('<i32 0, i32 4, i32 1, i32 5>', ir)
        self.assertIn('<i32 2, i32 6, i32 3, i32 7>', ir)
        cpp = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('_mm_unpacklo_ps', cpp)
        self.assertIn('_mm_unpackhi_ps', cpp)
        self.assertIn('wr::sse_mem_load128(m,', cpp)

    def test_llvm_sse_register_movq_and_movd_zero_unused_lanes(self):
        # Both legacy MOVQ encodings and a same-register copy, then MOVD in and out.
        code = bytes.fromhex('f30f7ec1 660fd6c1 f30f7ec0 660f6ed1 660f7ed2 c3')
        # Keep both memory directions for each width on the existing C++ path.
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('f30f7e06 660fd607 660f6e06 660f7e07 c3')
        # The identical mnemonic in the MMX family still uses the MMX/x87 path.
        code = code.ljust(0x80, b'\xcc') + bytes.fromhex('0f6fc1 0f7f07 0f6ec1 0f7ec1 0f77 c3')
        project = self.path / 'llvm_sse_register_transfers'
        self.invoke('project', make_pe(code), project, '--entry-only', '--seed', '0x401040', '--seed', '0x401080',
                    '--function-lift', '--fast-codegen', '--experimental-llvm-register-runs',
                    '--experimental-llvm-memory-moves')
        coverage = json.loads((project / 'llvm-backend-coverage.json').read_bytes())
        rows = {row['mnemonic']: row for row in coverage['mnemonics']}
        for mnemonic, count, pc in (('movq', 3, 0x401040), ('movd', 2, 0x401048)):
            row = rows[mnemonic]
            self.assertEqual((row['llvm_sites'], row['cpp_only_sites'], row['unsupported_sites']), (count, 4, 0))
            self.assertEqual(row['first_cpp_only_pc'], pc)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertEqual(ir.count('<4 x i32> zeroinitializer, <4 x i32> <i32 0, i32 1, i32 4, i32 5>'), 3)
        self.assertIn('insertelement <4 x i32> zeroinitializer, i32', ir)
        self.assertIn('extractelement <4 x i32>', ir)
        self.assertNotRegex(ir, r'store i32 .*ptr %(?:flags|defined)')
        cpp = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::sse_movq_to_xmm(s.fp,0,s.fp.get64(wr::xmm_offset(1)))', cpp)
        self.assertIn('wr::sse_movq_to_xmm(s.fp,2,wr::reg(s,1,32,0))', cpp)
        self.assertIn('auto& s=cpu_out;wr::sse_movq_to_xmm(s,0,wr::sse_scalar_load(m,', cpp)
        self.assertIn('auto& s=cpu_out;wr::sse_movq_to_xmm(s,0,fm.load(', cpp)
        self.assertIn('auto& s=cpu_out;wr::sse_movq_to_memory(m,', cpp)
        self.assertIn('wr_mmx_111_r1', cpp)
        self.assertIn('wr::mmx_movd_in(', cpp)
        self.assertIn('wr::mmx_movd_out(', cpp)

    def test_llvm_packed_integer_instructions_keep_xmm_lanes(self):
        # Bitwise XMM operations, lane-wise wrapping arithmetic and PMULLW.
        code = bytes.fromhex(
            '0f57c0 0f54c1 0f55c2 0f56c3 660ffcc1 660ffdc2 660ffec3 660fd4c4 '
            '660ff8c5 660ff9c6 660ffac7 660ffbc1 660fd5c2 c3')
        # The memory-source XORPS and register PMADDWD still use their C++ paths.
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('0f5701 660ff5c1 c3')
        project = self.path / 'llvm_packed_integer'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--seed', '0x401040')
        report = json.loads((project / 'llvm-backend-coverage.json').read_text(encoding='utf-8'))
        rows = {row['mnemonic']: row for row in report['mnemonics']}
        for mnemonic in ('xorps', 'andps', 'andnps', 'orps', 'paddb', 'paddw', 'paddd',
                         'paddq', 'psubb', 'psubw', 'psubd', 'psubq', 'pmullw'):
            self.assertEqual(rows[mnemonic]['llvm_sites'], 1, mnemonic)
        self.assertEqual(rows['pmaddwd']['llvm_sites'], 0)
        self.assertEqual(rows['xorps']['cpp_only_sites'], 1)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        for fragment in ('xor <4 x i32>', 'and <4 x i32>', 'or <4 x i32>', 'add <16 x i8>',
                         'sub <8 x i16>', 'add <2 x i64>', 'mul <8 x i16>'):
            self.assertIn(fragment, ir)
        self.assertNotIn('store i32', ir)

    def test_llvm_packed_sse_memory_moves_keep_alignment_and_segment_rules(self):
        # Aligned moves, MOVUPS load, MOVUPD store, and MOVDQU in both
        # directions. Both FS-relative stores and loads remain C++ cases.
        code = bytes.fromhex(
            '0f2809 660f290a 660f6f21 640f290a 0f1001 '
            '660f1102 f30f6f11 f30f7f12 64f30f6f11 c3')
        project = self.path / 'llvm_sse_aligned_packed'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_move_L_401000', ir)
        self.assertIn('define i32 @wr_llvm_move_L_401003', ir)
        self.assertIn('define i32 @wr_llvm_move_L_401007', ir)
        self.assertEqual(ir.count('call i32 @wr_llvm_sse_load_aligned128'), 2)
        self.assertEqual(ir.count('call i32 @wr_llvm_sse_store_aligned128'), 1)
        self.assertNotIn('@wr_llvm_move_L_40100b', ir)
        self.assertNotIn('@wr_llvm_move_L_40101e', ir)
        self.assertEqual(ir.count('call i32 @wr_llvm_sse_load_unaligned128'), 2)
        self.assertEqual(ir.count('call i32 @wr_llvm_sse_store_unaligned128'), 2)
        self.assertNotIn('@wr_llvm_memory_run_', ir)
        header = (project / 'llvm_register_runs.hpp').read_text(encoding='utf-8')
        self.assertIn('WR_LLVM_UNALIGNED_SSE_MEMORY_BRIDGE_ABI != 1', header)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['packed_sse_memory_moves'], 7)
        self.assertEqual(manifest['llvm_register_runs']['unaligned_sse_memory_moves'], 4)

    def test_llvm_packed_sse_memory_run_publishes_exact_fault_prefix(self):
        # MOVAPS XMM0,XMM2; aligned load to XMM0; XORPS; unaligned store; INC; RET.
        code = bytes.fromhex('0f28c2 0f2801 0f57c1 0f1102 40 c3')
        image = make_pe(code)
        baseline = self.path / 'llvm_packed_memory_standalone'
        candidate = self.path / 'llvm_packed_memory_run'
        flags = ('--entry-only', '--function-lift', '--fast-codegen',
                 '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        self.invoke('project', image, baseline, *flags)
        self.invoke('project', image, candidate, *flags, '--experimental-llvm-packed-memory-runs')
        manifest = json.loads((candidate / 'manifest.json').read_bytes())
        before = json.loads((baseline / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['packed_sse_memory_groups'], 1)
        self.assertEqual(manifest['instruction_map_sha256'], before['instruction_map_sha256'])
        self.assertEqual((candidate / 'dispatch.cpp').read_bytes(), (baseline / 'dispatch.cpp').read_bytes())
        ir = (candidate / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        group = ir.split('define i32 @wr_llvm_memory_run_L_401000(', 1)[1].split('\n}', 1)[0]
        self.assertIn('call i32 @wr_llvm_sse_load_aligned128', group)
        self.assertIn('call i32 @wr_llvm_sse_store_unaligned128', group)
        self.assertEqual(group.count('alloca <4 x i32>, align 16'), 1)
        self.assertRegex(group, r'access\.2:\n  %v[0-9]+ = load <4 x i32>, ptr %v[0-9]+, align 16')
        self.assertIn('ret i32 2', group)
        self.assertIn('ret i32 4', group)
        self.assertIn('xor <4 x i32>', group)
        self.assertNotIn('llvm.ctpop', group)  # INC comes after a potentially code-writing store.
        cpp = (candidate / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('pcs[]={0x401000u,0x401003u,0x401006u,0x401009u}', cpp)
        self.assertIn('budget+=4u-fault;', cpp)
        for pc in ('401003', '401006', '401009', '40100c'):
            self.assertIn(f'case 0x{pc}u:', cpp)

    def test_llvm_memory_run_keeps_register_and_flag_prefix(self):
        # mov eax,[ecx]; add eax,1; mov ebx,[eax]; mov [edx],ebx; ret
        image = make_pe(bytes.fromhex('8b01 83c001 8b18 891a c3'))
        project = self.path / 'llvm_memory_flag_prefix'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['llvm_register_runs']['mixed_memory_groups'], 1)
        self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 4)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        fault = ir.split('fault.3:', 1)[1].split('access.3:', 1)[0]
        self.assertIn('ptr %flags', fault)
        self.assertIn('ret i32 3', fault)

    def test_llvm_memory_run_carries_registers_through_one_fallthrough_boundary(self):
        for name, code, optimized in (
            # JNZ 7; MOV EAX,[ECX]; ADD EAX,1; side entry: MOV EBX,[EAX]; RET.
            ('read_prefix', '7505 8b01 83c001 8b18 c3', True),
            # The same split with a second read through unchanged EDX.
            ('independent_read', '7505 8b01 83c001 8b1a c3', False),
            # A carried register feeds the SIB index, even with an unrelated base.
            ('dependent_index', '7505 8b01 83c001 8b1c42 c3', True),
            ('dependent_addr16', '7505 8b19 83c301 678b00 c3', True),
            ('dependent_store_value', '7505 8b01 83c001 8902 c3', False),
            # A single register instruction still needs the crossing for LLVM emission.
            ('register_suffix', '7505 8b01 83c001 8d18 c3', True),
            # JNZ 8; MOV EAX,[ECX]; MOV [EAX],EDX; MOV EAX,EAX; side entry: MOV EBX,[EAX]; RET.
            ('store_barrier', '7506 8b01 8910 8bc0 8b18 c3', False),
        ):
            with self.subTest(name=name):
                project = self.path / name
                self.invoke('project', make_pe(bytes.fromhex(code)), project, '--function-lift',
                            '--fast-codegen', '--experimental-llvm-register-runs',
                            '--experimental-llvm-memory-moves')
                manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
                self.assertEqual(manifest['llvm_register_runs']['cross_block_memory_groups'], int(optimized))
                if not optimized:
                    continue
                source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                if name == 'register_suffix':
                    self.assertIn('budget+=2u;s.eip=0x401002u;run.llvm_memory_fault_pending=true;', source)
                    self.assertNotIn('pcs[]={0x401002u,0x401004u,0x401007u}', source)
                else:
                    self.assertIn('pcs[]={0x401002u,0x401004u,0x401007u}', source)
                self.assertIn('guard.before_deferred(0x401007u,', source)
                self.assertIn('goto L_401007;', source)
                ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
                group = ir.split('define i32 @wr_llvm_memory_run_L_401002', 1)[1].split('\n}', 1)[0]
                if name == 'register_suffix':
                    self.assertNotIn('fault.3:', group)
                    continue
                fault = group.split('fault.3:', 1)[1].split('access.3:', 1)[0]
                self.assertIn('ptr %flags', fault)
                self.assertIn('ret i32 3', fault)

    def test_llvm_fallthrough_preserves_an_implicit_stack_address(self):
        for name, code, side_entry, crosses in (
            # JNZ to POP EBX; POP EAX; POP EBX; RET.
            ('stack_dword', '7501 58 5b c3', 3, True),
            # The pair uses independent 16-bit stack loads and partial writes.
            ('stack_word', '7502 6658 665b c3', 4, True),
            # The MOV prefix can lower independently and does not write ESP.
            ('unchanged_stack', '7502 8b01 5b c3', 4, False),
        ):
            with self.subTest(name=name):
                project = self.path / name
                self.invoke('project', make_pe(bytes.fromhex(code)), project, '--function-lift',
                            '--fast-codegen', '--experimental-llvm-register-runs',
                            '--experimental-llvm-memory-moves')
                manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
                self.assertEqual(manifest['llvm_register_runs']['cross_block_memory_groups'], int(crosses))
                pc = f'{0x401000 + side_entry:x}'
                source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                self.assertIn(f'guard.before_deferred(0x{pc}u,', source)
                self.assertIn(f'goto L_{pc};', source)
                ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
                self.assertIn(f'define i32 @wr_llvm_memory_run_L_{pc}(', ir)
                if crosses:
                    self.assertIn(f'pcs[]={{0x401002u,0x{pc}u}}', source)
                    group = ir.split('define i32 @wr_llvm_memory_run_L_401002(', 1)[1].split('\n}', 1)[0]
                    fault = group.split('fault.2:', 1)[1].split('access.2:', 1)[0]
                    self.assertRegex(fault, r'getelementptr inbounds i32, ptr %regs, i32 4\b')
                    self.assertIn('ret i32 2', fault)

    def test_llvm_memory_run_keeps_single_memory_compare_prefix(self):
        # JNZ to MOV; CMP [ECX],EAX; MOV EBX,[EDX]; RET.
        # Keep the existing combined path through CMP and MOV even though
        # each instruction can now lower independently.
        code = bytes.fromhex('7502 3901 8b1a c3')
        project = self.path / 'cross_block_single_compare'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['cross_block_memory_groups'], 1)
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('pcs[]={0x401002u,0x401004u}', source)

    def test_experimental_llvm_memory_run_finishes_with_near_return(self):
        # movaps xmm1,[ecx]; movss xmm3,[ecx]; mov eax,[esp+4]; add eax,1; ret 8.
        code = bytes.fromhex('0f2809 f30f1019 8b442404 83c001 c20800')
        project = self.path / 'llvm_terminal_return'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--experimental-llvm-terminal-returns')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('pcs[]={0x401003u,0x401007u,0x40100bu,0x40100eu}', source)
        self.assertIn('last_pc=0x40100eu;completed+=4u;', source)
        self.assertIn('guard.before_deferred(0x40100eu,', source)
        self.assertIn('&s.eip,s.fp.bytes.data()+wr::xmm_offset(0)', source)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('ptr nonnull align 4 %next_eip, ptr nonnull align 16 %xmm', ir)
        self.assertIn('call i32 @wr_llvm_sse_load_aligned128', ir)
        self.assertIn('call i64 @wr_llvm_stack_load', ir)
        self.assertIn(', 12\n', ir)
        self.assertIn('ret i32 4', ir)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['packed_sse_memory_moves'], 1)
        self.assertEqual(manifest['llvm_register_runs']['terminal_returns'], 1)

    def test_experimental_llvm_memory_run_finishes_with_zero_branch(self):
        # mov eax,[ecx]; cmp eax,1; jz target; xor edx,edx; ret; target: inc edx; ret.
        image = make_pe(bytes.fromhex('8b01 83f801 7403 31d2 c3 42 c3'))
        project = self.path / 'llvm_terminal_jcc'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--experimental-llvm-terminal-jcc')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('budget+=2u;s.eip=0x401000u;run.llvm_memory_fault_pending=true;', source)
        self.assertIn('last_pc=0x401005u;completed+=3u;', source)
        self.assertIn('const bool taken=s.eip==0x40100au;', source)
        self.assertIn('guard.before_deferred(0x401005u,', source)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('ptr nonnull align 4 %next_eip', ir)
        self.assertIn('select i1', ir)
        self.assertIn(', i32 4198410, i32 4198407', ir)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_jcc'], 1)

    def test_llvm_terminal_direct_call_preserves_chained_continuation(self):
        # Load EAX; call local emitted function; inc EDX; return.
        code = bytes.fromhex('8b01 e819000000 42 c3').ljust(0x20, b'\xcc') + bytes.fromhex('43 c3')
        project = self.path / 'llvm_terminal_direct_call'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--experimental-llvm-terminal-calls')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('call i32 @wr_llvm_stack_store(ptr %memory, i32 ', ir)
        self.assertIn(', i32 4198407, i32 32)', ir)
        self.assertIn('ret i32 2', ir)
        self.assertNotIn('%next_eip', ir)
        body = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('pcs[]={0x401000u,0x401002u}', body)
        fused = body.split('s.eip=0x401020u;last_pc=0x401002u;completed+=2u;', 1)[1].split('#endif', 1)[0]
        self.assertIn('goto call_tail_L_401002;', fused)
        tail = body.split('call_tail_L_401002:', 1)[1]
        self.assertIn('fn_401020(s,cpu_out,fm,m,budget,run);', tail)
        self.assertEqual(body.count('fn_401020(s,cpu_out,fm,m,budget,run);'), 1)
        self.assertIn('if(s.eip==0x401007u && completed<limit)goto L_401007;', tail)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_calls'], 1)

    def test_llvm_standalone_direct_call_uses_the_checked_stack_store(self):
        # Call at function entry; inc EDX; ret. A second entry calls EAX.
        code = bytes.fromhex('e81b000000 42 c3').ljust(0x20, b'\xcc')
        code += bytes.fromhex('43 c3').ljust(0x20, b'\xcc') + bytes.fromhex('ffd0 c3')
        project = self.path / 'llvm_standalone_call'
        self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--experimental-llvm-terminal-calls', '--seed', '0x401040')
        ir = ''.join(path.read_text(encoding='utf-8') for path in project.glob('*.ll'))
        shared = (project / 'llvm_standalone_call.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_standalone_call(', shared)
        self.assertIn('i32 %new_sp, i32 %return_pc, i32 32)', shared)
        self.assertIn('ret i32 1', shared)
        self.assertNotIn('@wr_llvm_memory_run_L_401000', ir)
        self.assertNotIn('@wr_llvm_memory_run_L_401040', ir)
        body = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertRegex(body, r'if\(wr_llvm_standalone_call\(&s\.r\[wr::ESP\],&fm,0x401005u\)\)\{\n'
                         r's\.eip=0x401000u;run\.llvm_memory_fault_pending=true;return;\}')
        self.assertIn('s.eip=0x401020u;last_pc=0x401000u;completed+=1u;'
                      'if(completed==limit)return;goto call_tail_L_401000;', body)
        self.assertEqual(body.count('fn_401020(s,cpu_out,fm,m,budget,run);'), 1)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_calls'], 1)

    def test_llvm_terminal_calls_leave_lifted_import_thunks_observable(self):
        code = bytes.fromhex('8b01 e819000000 c3').ljust(0x20, b'\xcc')
        image = with_imports(code + bytes.fromhex('ff25a0204000'))
        exports = bytearray(0x100)
        for offset, value in ((16, 42), (20, 1), (24, 1), (28, 0x2040), (32, 0x2044), (36, 0x2048),
                              (0x40, 0x1000), (0x44, 0x2060)):
            put32(exports, offset, value)
        exports[0x60:0x66] = b'Thing\0'
        module = make_pe(b'\xc3', exports, base=0x500000)
        put16(module, 0x96, 0x2102)
        put32(module, 0xa8, 0)
        put32(module, 0xf8, 0x2000)
        put32(module, 0xfc, 0x100)
        helper = self.path / 'fake.dll'
        helper.write_bytes(module)
        project = self.path / 'llvm_terminal_observed_thunk'
        self.invoke('project', image, project, '--module', helper, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                    '--experimental-llvm-terminal-calls')
        generated = ''.join(file.read_text(encoding='utf-8') for file in project.glob('fn_group_*.cpp'))
        self.assertIn('s.pending_lifted_thunk=0x401020u;', generated)
        self.assertIn('s.pending_lifted_continuation=0x401007u;', generated)
        manifest = json.loads((project / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_calls'], 0)

    def test_experimental_llvm_memory_run_finishes_with_unsigned_branch(self):
        for opcode,mask,compare in ((0x72, 1, 'ne'), (0x73, 1, 'eq'),
                                    (0x76, 65, 'ne'), (0x77, 65, 'eq')):
            with self.subTest(opcode=hex(opcode)):
                # mov eax,[ecx]; cmp eax,1; jcc target; xor edx,edx; ret; target: inc edx; ret.
                code = bytes.fromhex(f'8b01 83f801 {opcode:02x}03 31d2 c3 42 c3')
                project = self.path / f'llvm_unsigned_jcc_{opcode:02x}'
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                            '--experimental-llvm-terminal-jcc')
                ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
                selected = re.search(rf'(%v\d+) = and i32 %v\d+, {mask}\n'
                                     rf'  %v\d+ = icmp {compare} i32 \1, 0', ir)
                self.assertIsNotNone(selected)
                self.assertIn(', i32 4198410, i32 4198407', ir)
                source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                self.assertIn('budget+=2u;s.eip=0x401000u;run.llvm_memory_fault_pending=true;', source)
                self.assertIn('guard.before_deferred(0x401005u,', source)
                manifest = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(manifest['llvm_register_runs']['terminal_jcc'], 1)

    def test_experimental_llvm_memory_run_finishes_with_signed_and_flag_branches(self):
        for opcode, mask, compare in ((0x70, 2048, 'ne'), (0x71, 2048, 'eq'),
                                      (0x78, 128, 'ne'), (0x79, 128, 'eq'),
                                      (0x7a, 4, 'ne'), (0x7b, 4, 'eq'),
                                      (0x7c, 128, 'ne'), (0x7d, 128, 'eq'),
                                      (0x7e, 192, 'ne'), (0x7f, 192, 'eq')):
            with self.subTest(opcode=hex(opcode)):
                code = bytes.fromhex(f'8b01 83f801 {opcode:02x}03 31d2 c3 42 c3')
                project = self.path / f'llvm_flag_jcc_{opcode:02x}'
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                            '--experimental-llvm-terminal-jcc')
                ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
                self.assertRegex(ir, rf'(%v\d+) = and i32 %v\d+, {mask}\n'
                                     rf'  %v\d+ = icmp {compare} i32 \1, 0')
                if opcode >= 0x7c:
                    self.assertRegex(ir, r'(%v\d+) = and i32 (%v\d+), 2048\n'
                                         r'  (%v\d+) = lshr i32 \1, 4\n'
                                         r'  %v\d+ = xor i32 \2, \3')
                self.assertIn(', i32 4198410, i32 4198407', ir)
                manifest = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(manifest['llvm_register_runs']['terminal_jcc'], 1)

    def test_experimental_llvm_memory_run_fuses_a_single_checked_read_and_branch(self):
        # Memory CMP, memory TEST, and MOV with incoming flags.
        for prefix, branch, width in (('803901', '7c', 8), ('66f7010080', '75', 16),
                                      ('8b01', '74', 32)):
            with self.subTest(prefix=prefix):
                code = bytes.fromhex(f'{prefix} {branch}03 31d2 c3 42 c3')
                project = self.path / f'llvm_single_read_jcc_{width}'
                self.invoke('project', make_pe(code), project, '--function-lift', '--fast-codegen',
                            '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves',
                            '--experimental-llvm-terminal-jcc')
                branch_pc = 0x401000 + len(bytes.fromhex(prefix))
                source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
                self.assertIn('budget+=1u;s.eip=0x401000u;run.llvm_memory_fault_pending=true;', source)
                self.assertIn(f'guard.before_deferred({branch_pc:#x}u,', source)
                ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
                if width == 32:
                    self.assertRegex(ir, r'call i64 @wr_llvm_memory_load32\(ptr %memory, i32 %v\d+\)')
                else:
                    self.assertRegex(ir, rf'call i64 @wr_llvm_memory_load_small\(ptr %memory, i32 %v\d+, i32 {width}\)')
                manifest = json.loads((project / 'manifest.json').read_bytes())
                self.assertEqual(manifest['llvm_register_runs']['terminal_jcc'], 1)
                self.assertEqual(manifest['llvm_register_runs']['scalar_memory_alu'], int(width != 32))

    def test_llvm_memory_run_keeps_independent_direct_jump_entry(self):
        options = ('--entry-only', '--function-lift', '--fast-codegen',
                   '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        jumps = '--experimental-llvm-terminal-jumps'
        for encoding, target_options in (('eb04', ()), ('e901000000', ('--seed', '0x401008'))):
            with self.subTest(encoding=encoding):
                prefix = bytes.fromhex('8b01 ' + encoding)
                image = make_pe(prefix.ljust(8, b'\xcc') + b'\xc3')
                baseline = self.path / (encoding + '_control')
                candidate = self.path / (encoding + '_jump')
                self.invoke('project', image, baseline, *options, *target_options)
                self.invoke('project', image, candidate, *options, *target_options, jumps)
                self.assertEqual((baseline / 'dispatch.cpp').read_bytes(),
                                 (candidate / 'dispatch.cpp').read_bytes())
                source = (candidate / 'fn_group_0.cpp').read_text(encoding='utf-8')
                manifest = json.loads((candidate / 'manifest.json').read_bytes())
                self.assertEqual(manifest['llvm_register_runs']['terminal_jumps'], 1)
                self.assertEqual(manifest['llvm_register_runs']['instruction_sites'], 2)
                self.assertIn('budget+=1u;s.eip=0x401000u;run.llvm_memory_fault_pending=true;', source)
                self.assertIn('s.eip=0x401008u;last_pc=0x401002u;completed+=2u;', source)
                self.assertIn('guard.before_deferred(0x401002u,', source)
                report = json.loads((candidate / 'llvm-backend-coverage.json').read_bytes())
                jump = next(row for row in report['mnemonics'] if row['mnemonic'] == 'jmp')
                self.assertEqual(jump['llvm_sites'], 1)
        indirect = self.path / 'indirect_jump'
        self.invoke('project', make_pe(bytes.fromhex('8b01 ffe0')), indirect, *options, jumps)
        manifest = json.loads((indirect / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_jumps'], 0)
        store = self.path / 'jump_after_store'
        self.invoke('project', make_pe(bytes.fromhex('8901 eb04 cccccccc c3')), store, *options, jumps)
        manifest = json.loads((store / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_jumps'], 0)

    def test_llvm_memory_run_refunds_after_a_single_late_fault(self):
        # INC EDX; MOV EAX,[ECX]; LEA EBX,[EDX+4]; RET.
        # Only the middle instruction can fault, after INC retires and before LEA.
        image = make_pe(bytes.fromhex('42 8b01 8d5a04 c3'))
        project = self.path / 'llvm_single_late_fault'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertRegex(source, r'if\(wr_llvm_memory_run_L_401000\([^\n]*\)\)\{\n'
                         r'budget\+=1u;s\.eip=0x401001u;last_pc=0x401000u;completed\+=1u;'
                         r'run\.llvm_memory_fault_pending=true;return;\}')
        self.assertIn('s.eip=0x401006u;last_pc=0x401003u;completed+=3u;', source)
        self.assertNotIn('pcs[]={0x401000u,0x401001u,0x401003u}', source)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        group = ir.split('define i32 @wr_llvm_memory_run_L_401000(', 1)[1].split('\n}', 1)[0]
        self.assertEqual(re.findall(r'^\s*ret i32 ([1-9]\d*)$', group, re.MULTILINE), ['2'])

    def test_shared_retirement_tails_are_opt_in_and_keep_the_guarded_fallback(self):
        # INC EDX; MOV EAX,[ECX]; LEA EBX,[EDX+4]; RET.
        image = make_pe(bytes.fromhex('42 8b01 8d5a04 c3'))
        baseline = self.path / 'retire_before'
        shared = self.path / 'retire_shared'
        options = ('--function-lift', '--fast-codegen', '--experimental-llvm-register-runs',
                   '--experimental-llvm-memory-moves')
        error = self.invoke('project', image, shared, '--experimental-shared-retirement-tails', expected=1)
        self.assertIn('--experimental-shared-retirement-tails requires --function-lift and --fast-codegen',
                      error.stderr)
        self.invoke('project', image, baseline, *options)
        self.invoke('project', image, shared, *options, '--experimental-shared-retirement-tails')
        before = (baseline / 'fn_group_0.cpp').read_text(encoding='utf-8')
        after = (shared / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertNotIn('retire_L_', before)
        self.assertIn('s.eip=0x401006u;last_pc=0x401003u;completed+=3u;', before)
        self.assertIn('s.eip=0x401006u;completed+=2u;goto retire_L_401003;', after)
        self.assertIn('guard.before_deferred(0x401003u,', after)
        self.assertEqual(after.count('retire_L_401003:'), 1)
        self.assertRegex(after, r'\}\nretire_L_401003:\nlast_pc=0x401003u;'
                         r'if\(\+\+completed==limit\)return;goto L_401006;')
        for name in ('manifest.json', 'dispatch.cpp', 'llvm-backend-coverage.json',
                     'llvm_register_runs.ll'):
            self.assertEqual((shared / name).read_bytes(), (baseline / name).read_bytes())

    def test_llvm_register_jcc_shares_guarded_retirement(self):
        # Taken and fallthrough resolve to exactly the same guest PC.
        code = bytes.fromhex('83f800 7400 ba99999999 c3')
        # A separate straight-line leaf retains its direct and interior entries.
        image = make_pe(code.ljust(0x20, b'\xcc') + bytes.fromhex('8bc1 83c001 c3'))
        plain, shared, no_jcc = (self.path / label for label in ('separate_jcc', 'shared_jcc', 'no_jcc'))
        flags = ('--entry-only', '--seed', '0x401020', '--function-lift', '--fast-codegen',
                 '--guest-symbols', '--experimental-llvm-register-runs')
        terminal = '--experimental-llvm-terminal-register-jcc'
        retirement = '--experimental-shared-retirement-tails'
        self.invoke('project', image, plain, *flags, terminal)
        self.invoke('project', image, shared, *flags, terminal, retirement)
        self.invoke('project', image, no_jcc, *flags, retirement)
        before = (plain / 'fn_group_0.cpp').read_text(encoding='utf-8')
        after = (shared / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertNotIn('shared_jcc_taken', before)
        self.assertNotIn('shared_jcc_taken', (no_jcc / 'fn_group_0.cpp').read_text(encoding='utf-8'))
        self.assertEqual(after.count('bool shared_jcc_taken'), 1)
        self.assertIn('completed+=1u;goto rj_L_401003;', after)
        self.assertRegex(after, r'guard\.before_deferred\(0x401003u,[^\n]+\n'
                         r'shared_jcc_taken=\(\(s.flags&wr::ZF\)!=0\);\n'
                         r'#ifdef WIN2WIN_LLVM_REGISTER_RUNS\nrj_L_401003:\n#endif\n'
                         r's.eip=shared_jcc_taken\?0x401005u:0x401005u;\n'
                         r'last_pc=0x401003u;if\(\+\+completed==limit\)return;\n'
                         r'if\(shared_jcc_taken\)\{goto L_401005;\}else\{goto L_401005;\}')
        for name in ('manifest.json', 'dispatch.cpp', 'llvm-backend-coverage.json', 'llvm_register_runs.ll'):
            self.assertEqual((shared / name).read_bytes(), (plain / name).read_bytes())
        rows = (shared / 'guest-symbols.tsv').read_text().splitlines()[2:]
        for row in rows:
            pc, _, _, filename, line = row.split('\t')
            source = (shared / filename).read_text().splitlines()[int(line) - 1]
            self.assertIn(f'guard.before_deferred({pc}u,', source)

    def test_llvm_memory_run_stops_at_a_store(self):
        # Two loads, a store, then another load. The store can modify that load.
        image = make_pe(bytes.fromhex('8b01 8b11 8910 8b19 c3'))
        project = self.path / 'llvm_store_boundary'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs', '--experimental-llvm-memory-moves')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('pcs[]={0x401000u,0x401002u,0x401004u}', source)
        self.assertIn('if(const auto fault=wr_llvm_memory_run_L_401000(', source)
        self.assertIn('const auto retired=fault-1u;budget+=3u-fault;', source)
        self.assertIn('s.eip=pcs[retired];if(retired)last_pc=pcs[retired-1u];completed+=retired;', source)
        self.assertIn('s.eip=0x401006u;last_pc=0x401004u;completed+=3u;', source)
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        group = ir.split('define i32 @wr_llvm_memory_run_L_401000(', 1)[1].split('\n}', 1)[0]
        self.assertEqual(re.findall(r'^\s*ret i32 ([1-9]\d*)$', group, re.MULTILINE), ['1', '2', '3'])
        self.assertIn('define i32 @wr_llvm_move_L_401006', ir)

    def test_llvm_terminal_register_jcc_aliases_inverse_predicates(self):
        # Equal destinations still use distinct logical outcomes. Include a
        # prior exact duplicate of JNZ and inverse sign and parity pairs.
        forms = ('83f800 7400', '83f800 7500', '83f800 7500',
                 '85c0 7800', '85c0 7900', '85c0 7a00', '85c0 7b00')
        code = b''.join((bytes.fromhex(form + ' ba01000000 c3')).ljust(0x20, b'\xcc') for form in forms)
        image = make_pe(code)
        plain, aliases = self.path / 'terminal_predicates', self.path / 'terminal_predicate_aliases'
        seeds = tuple(arg for i in range(1, len(forms)) for arg in ('--seed', hex(0x401000 + i * 0x20)))
        flags = ('--entry-only', *seeds, '--function-lift', '--fast-codegen',
                 '--experimental-llvm-register-runs', '--experimental-llvm-terminal-register-jcc',
                 '--experimental-shared-retirement-tails')
        self.invoke('project', image, plain, *flags)
        self.invoke('project', image, aliases, *flags, '--experimental-llvm-exact-aliases')
        baseline = (plain / 'llvm_register_runs.ll').read_text()
        ir = (aliases / 'llvm_register_runs.ll').read_text()
        cpp = (aliases / 'fn_group_0.cpp').read_text()
        self.assertNotIn(' = alias ', baseline)
        for address, canonical in ((0x401020, 0x401000), (0x401040, 0x401000),
                                   (0x401080, 0x401060), (0x4010c0, 0x4010a0)):
            self.assertIn(f'@wr_llvm_register_jcc_L_{address:x} = alias i32 (ptr, ptr, ptr), '
                          f'ptr @wr_llvm_register_jcc_L_{canonical:x}', ir)
            self.assertRegex(cpp, rf'wr_llvm_register_jcc_L_{address:x}\([^;]+\)==0;')
        for address in (0x401000, 0x401060, 0x4010a0):
            self.assertRegex(cpp, rf'wr_llvm_register_jcc_L_{address:x}\([^;]+\)!=0;')
        self.assertIn('s.eip=shared_jcc_taken?0x401025u:0x401025u;', cpp)
        for name in ('dispatch.cpp', 'llvm-backend-coverage.json'):
            self.assertEqual((plain / name).read_bytes(), (aliases / name).read_bytes())
        manifest = json.loads((aliases / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_register_jcc'], len(forms))
        self.assertEqual(manifest['llvm_register_runs']['exact_body_aliases'], 4)

    def test_llvm_shared_terminal_flags_preserve_aliases_and_pins(self):
        first = bytes.fromhex('83f8ff 7406 b801000000 c3 b802000000 c3')
        second = bytes.fromhex('83f901 7506 b803000000 c3 b804000000 c3')
        code = first.ljust(0x20, b'\xcc') + second
        image = make_pe(code.ljust(0x40, b'\xcc') + first)
        baseline = self.path / 'inline_terminal_flags'
        shared = self.path / 'shared_terminal_flags'
        flags = ('--entry-only', '--seed', '0x401020', '--seed', '0x401040',
                 '--function-lift', '--fast-codegen', '--experimental-llvm-register-runs',
                 '--experimental-llvm-exact-aliases')
        terminal = '--experimental-llvm-terminal-register-jcc'
        option = '--experimental-llvm-shared-terminal-flags'
        error = self.invoke('project', image, shared, *flags, option, expected=1)
        self.assertIn(f'{option} requires {terminal}', error.stderr)
        self.invoke('project', image, baseline, *flags, terminal)
        self.invoke('project', image, shared, *flags, terminal, option)
        for name in ('manifest.json', 'dispatch.cpp', 'llvm-backend-coverage.json', 'fn_group_0.cpp',
                     'llvm_register_runs.hpp'):
            self.assertEqual((shared / name).read_bytes(), (baseline / name).read_bytes())
        name = 'llvm_register_runs.ll'
        before, after = ((project / name).read_text() for project in (baseline, shared))
        helper = '@wr_llvm_terminal_cmp_flags32'
        self.assertNotIn(helper, before)
        self.assertIn(f'define internal i32 {helper}(', after)
        self.assertEqual(after.count(f'call i32 {helper}('), 2)
        alias = '@wr_llvm_register_jcc_L_401040 = alias i32 (ptr, ptr, ptr), ptr @wr_llvm_register_jcc_L_401000'
        self.assertIn(alias, before)
        self.assertIn(alias, after)
        self.assertEqual(after.count('ptr %defined, null'), before.count('ptr %defined, null'))
        self.assertLess(len(after), len(before))

    def test_llvm_register_terminal_jcc_keeps_flags_and_side_entry(self):
        # MOV ECX, EAX; CMP ECX, -1; JL, with the flags live on both paths.
        code = bytes.fromhex('8bc8 83f9ff 7c06 b804000000 c3 b805000000 c3')
        # TEST AH, AH; JB gets an independent entry and must stay separately dispatched.
        code = code.ljust(0x20, b'\xcc') + bytes.fromhex('84e4 7206 b806000000 c3 b807000000 c3')
        # TEST EAX, EAX; JNP consumes parity without changing the other flags.
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('85c0 7b06 b808000000 c3 b809000000 c3')
        image = make_pe(code)
        base, candidate = self.path / 'register_jcc_base', self.path / 'register_jcc_candidate'
        flags = ('--entry-only', '--function-lift', '--fast-codegen',
                 '--seed', '0x401020', '--seed', '0x401022', '--seed', '0x401040')
        option = '--experimental-llvm-terminal-register-jcc'
        error = self.invoke('project', image, candidate, *flags, option, expected=1)
        self.assertIn(f'{option} requires --experimental-llvm-register-runs', error.stderr)
        flags = (*flags, '--experimental-llvm-register-runs')
        self.invoke('project', image, base, *flags)
        self.invoke('project', image, candidate, *flags, option)
        base_manifest = json.loads((base / 'manifest.json').read_bytes())
        manifest = json.loads((candidate / 'manifest.json').read_bytes())
        self.assertNotIn('terminal_register_jcc', base_manifest['llvm_register_runs'])
        self.assertEqual(manifest['llvm_register_runs']['terminal_register_jcc'], 2)
        self.assertEqual(manifest['instruction_map_sha256'], base_manifest['instruction_map_sha256'])
        self.assertEqual((candidate / 'dispatch.cpp').read_bytes(), (base / 'dispatch.cpp').read_bytes())
        ir = (candidate / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertIn('define i32 @wr_llvm_register_jcc_L_401000', ir)
        self.assertNotIn('@wr_llvm_run_L_401000', ir)
        self.assertNotIn('@wr_llvm_register_jcc_L_401020', ir)
        self.assertIn('define i32 @wr_llvm_register_jcc_L_401040', ir)
        self.assertRegex(ir, r'zext i1 %v\d+ to i32')
        self.assertRegex(ir, r'store i32 %v\d+, ptr %flags')
        self.assertRegex(ir, r'store i32 %v\d+, ptr %defined')
        cpp = (candidate / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('completed+3u<=limit && budget>=2u', cpp)
        self.assertIn('case 0x401005u:', cpp)

    def test_llvm_register_terminal_jcc_sub_and_dec(self):
        # SUB/JG uses the signed result. DEC/JB reads the incoming carry.
        tail = bytes.fromhex('b804000000 c3 b805000000 c3')
        code = bytes.fromhex('83e801 7f06') + tail
        for offset, prefix in (
            (0x20, '49 7206'),         # DEC ECX; JB
            (0x40, '2b01 7f06'),       # SUB EAX, [ECX]; JG, with a faulting source
            (0x60, 'fc 83e801 7f06'),  # CLD before SUB; the register run cannot lower CLD
            (0x80, '83c001 7f06'),    # ADD is outside this producer family
            (0xa0, '83e801 7f06'),    # An independently reachable JG stays separate
        ):
            code = code.ljust(offset, b'\xcc') + bytes.fromhex(prefix) + tail
        image = make_pe(code)
        base, candidate = self.path / 'register_alu_base', self.path / 'register_alu_jcc'
        flags = ('--entry-only', '--function-lift', '--fast-codegen',
                 '--experimental-llvm-register-runs', '--experimental-shared-retirement-tails')
        seeds = ('0x401020', '0x401040', '0x401060', '0x401080', '0x4010a0', '0x4010a3')
        flags = (*flags, *(part for seed in seeds for part in ('--seed', seed)))
        self.invoke('project', image, base, *flags)
        self.invoke('project', image, candidate, *flags, '--experimental-llvm-terminal-register-jcc',
                    '--experimental-llvm-shared-terminal-flags')
        base_manifest = json.loads((base / 'manifest.json').read_bytes())
        manifest = json.loads((candidate / 'manifest.json').read_bytes())
        self.assertEqual(manifest['llvm_register_runs']['terminal_register_jcc'], 2)
        self.assertEqual(manifest['instruction_map_sha256'], base_manifest['instruction_map_sha256'])
        self.assertEqual((candidate / 'dispatch.cpp').read_bytes(), (base / 'dispatch.cpp').read_bytes())
        ir = (candidate / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertCountEqual(re.findall(r'define i32 @wr_llvm_register_jcc_L_([0-9a-f]+)', ir),
                              ['401000', '401020'])
        self.assertNotIn('@wr_llvm_terminal_cmp_flags', ir)
        dec = ir.split('define i32 @wr_llvm_register_jcc_L_401020(', 1)[1].split('\n}', 1)[0]
        carry = 1
        dec_status_flags = 4 | 16 | 64 | 128 | 2048
        # Read the old flags, clear only the flags DEC writes, and test CF.
        self.assertIn('load i32, ptr %flags, align 4', dec)
        self.assertRegex(dec, rf'and i32 %v\d+, {0xffffffff ^ dec_status_flags}\b')
        self.assertRegex(dec, rf'and i32 %v\d+, {carry}\b')
        self.assertRegex(dec, rf'or i32 %v\d+, {dec_status_flags}\b')
        self.assertIn('store i32', dec)
        self.assertIn('ptr %defined', dec)
        cpp = (candidate / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('completed+2u<=limit && budget>=1u', cpp)
        self.assertIn('completed+=1u;goto rj_L_401003;', cpp)
        self.assertIn('completed+=1u;goto rj_L_401021;', cpp)
        for pc in ('401003', '401021', '4010a3'):
            self.assertIn(f'case 0x{pc}u:', cpp)

    def test_llvm_register_terminal_jcc_mixed_head(self):
        tail = bytes.fromhex('b804000000 c3 b805000000 c3')
        code = bytes.fromhex('fc 83e801 7f06') + tail
        for offset, prefix in (
            (0x20, 'fc 2b01 7f06'),       # Memory SUB keeps its ordinary fault boundary.
            (0x40, 'fc 83e801 7f06'),     # The branch has a separate seed.
            (0x60, '8bc8 fc 83e801 7f06'),# An unlowered interior operation still splits the run.
            (0x80, 'fc fd 83e801 7f06'),  # Only one C++ instruction may head the group.
        ):
            code = code.ljust(offset, b'\xcc') + bytes.fromhex(prefix) + tail
        image = make_pe(code)
        base, candidate = self.path / 'register_terminal_only', self.path / 'register_terminal_mixed'
        flags = ('--entry-only', '--function-lift', '--fast-codegen', '--guest-symbols',
                 '--experimental-llvm-register-runs', '--experimental-llvm-terminal-register-jcc',
                 '--experimental-shared-retirement-tails')
        seeds = ('0x401020', '0x401040', '0x401044', '0x401060', '0x401080')
        flags = (*flags, *(part for seed in seeds for part in ('--seed', seed)))
        self.invoke('project', image, base, *flags)
        self.invoke('project', image, candidate, *flags, '--experimental-llvm-mixed-register-runs')
        base_manifest = json.loads((base / 'manifest.json').read_bytes())
        manifest = json.loads((candidate / 'manifest.json').read_bytes())
        self.assertEqual(base_manifest['llvm_register_runs']['terminal_register_jcc'], 0)
        self.assertEqual(manifest['llvm_register_runs']['terminal_register_jcc'], 1)
        self.assertEqual(manifest['llvm_register_runs']['mixed_terminal_register_jcc'], 1)
        self.assertEqual(manifest['instruction_map_sha256'], base_manifest['instruction_map_sha256'])
        self.assertEqual((candidate / 'dispatch.cpp').read_bytes(), (base / 'dispatch.cpp').read_bytes())
        coverage = json.loads((candidate / 'llvm-backend-coverage.json').read_bytes())
        counts = {row['mnemonic']: row['llvm_sites'] for row in coverage['mnemonics']}
        self.assertEqual({op: counts[op] for op in ('cld', 'sub', 'jnle')}, {'cld': 0, 'sub': 1, 'jnle': 1})
        ir = (candidate / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'define i32 @wr_llvm_register_jcc_L_([0-9a-f]+)', ir), ['401000'])
        cpp = (candidate / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertRegex(cpp, r'if\(guard\.region_current\(\) && completed\+3u<=limit && budget>=2u\)'
                         r'\{budget-=2u;\n'
                         r's\.flags&=~wr::DF;\nshared_jcc_taken=wr_llvm_register_jcc_L_401000\(')
        self.assertIn('completed+=2u;goto rj_L_401004;', cpp)
        for pc in ('401001', '401004', '401044'):
            self.assertIn(f'case 0x{pc}u:', cpp)

    def test_experimental_llvm_register_run_keeps_step_fallback(self):
        image = make_pe(bytes.fromhex('b801000000 83c002 83e801 c3'))
        project = self.path / 'llvm_runs'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--experimental-llvm-register-runs')
        ir = (project / 'llvm_register_runs.ll').read_text(encoding='utf-8')
        text = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('define void @wr_llvm_run_L_401000', ir)
        self.assertIn('call i8 @llvm.ctpop.i8', ir)
        self.assertIn('wr_llvm_run_L_401000(s.r.data(),&s.flags,', text)
        self.assertIn('wr::add(s,a,b,32)', text)

    def test_function_lift_fast_codegen(self):
        # 0x401000: xor eax,eax; mov ecx, 5; loop: add eax, ecx; dec ecx; jnz loop;
        #           cmp cl, 0xff; je done; xor eax,eax; ret; done: xor eax,eax; ret
        code = bytes.fromhex('31c0 b905000000 01c8 49 75fb 80f9ff 7403 31c0 c3 31c0 c3')
        image = make_pe(code)
        proj = self.path / 'fast_proj'
        self.invoke('project', image, proj, '--function-lift', '--fast-codegen')
        tu = (proj / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('run.last_pc', tu)
        self.assertIn('wr::LocalFastCpu local{parent_state};auto& s=local.state;', tu)
        self.assertEqual(tu.count('wr::LiftedCodeGuard guard('), 1)
        self.assertNotIn('thread_local', tu)
        self.assertIn('run.first_instruction_prepaid', tu)
        self.assertIn('wr::CodeGuardRecords::contiguous', tu)
        self.assertIn('guard.before_deferred(0x401000u,0,kBytes_fn_401000+0,', tu)
        self.assertNotIn('m.exec_epoch()', tu)
        # CMP must publish flags before Jcc so a slice can end at either PC.
        proj_pg = self.path / 'pg_proj'
        self.invoke('project', image, proj_pg)
        pg = (proj_pg / 'code_page_1025.cpp').read_text(encoding='utf-8')
        self.assertIn('guard.before(0x401000u,0,kPageBytes_1025+2,', pg)
        self.assertNotIn('thread_local', pg)
        cmp_case = pg.split('case 0x40100cu:', 1)[1].split('case 0x40100fu:', 1)[0]
        self.assertIn('wr::sub(s,a,b,8)', cmp_case)
        self.assertIn('if(++completed==limit)return;', cmp_case)
        cmake_txt = (proj_pg / 'CMakeLists.txt').read_text(encoding='utf-8')
        self.assertIn('OUTPUT_NAME "${WIN2WIN_OUTPUT_NAME}"', cmake_txt)
        self.assertIn('add_subdirectory("${WIN2WIN_SOURCE}" win2win EXCLUDE_FROM_ALL)', cmake_txt)
        self.assertIn('Recompiled"', cmake_txt)
        self.assertIn('/bigobj', cmake_txt)
        self.assertIn('win2win_apply_codegen_options(recompiled_program)', cmake_txt)
        self.assertIn('WIN2WIN_PGO_GEN and WIN2WIN_PGO_USE are mutually exclusive', cmake_txt)
        self.assertIn('Win2Win runtime ABI mismatch', cmake_txt)
        self.assertEqual(json.loads((proj_pg / 'manifest.json').read_text())['generated_runtime_abi'], 2)
        self.assertRegex(cmake_txt, r'option\(WIN2WIN_UNITY_BUILD "[^"]*" ON\)')
        # Verify --fast-x87 emits the inline helpers with guarded defaults.
        x87_code = bytes.fromhex('d9e8 d9e8 dec1 d91c24 c3') # fld1; fld1; faddp; fstp [esp]; ret
        x87_proj = self.path / 'fast_x87_proj'
        self.invoke('project', make_pe(x87_code), x87_proj, '--function-lift', '--fast-codegen', '--fast-x87')
        x87_tu = (x87_proj / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::f87_push_constant(s,cpu_out,wr_x87_217_r232,488,true)', x87_tu)
        self.assertIn('wr::f87_arithmetic_register(s,cpu_out,wr_x87_222_r193,1729,1,0,wr::X87BinaryOperation::add,true);', x87_tu)
        self.assertNotIn('wr::x87_execute', x87_tu)
        self.assertNotIn('FullCpuScope', x87_tu)
        x87_disp = (x87_proj / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertIn('wr_lookup_fn', x87_disp)


    def test_incremental_refresh_preserves_unchanged_sources(self):
        code = bytes.fromhex('e8fb3f0000 c3').ljust(0x4000, b'\xcc')
        code += b'\xc3' + b'\xcc' * 0x3fff + bytes.fromhex('31c0 c3')
        image = make_pe(code)
        project = self.path / 'incremental'
        options = ('--function-lift', '--fast-codegen', '--incremental-layout')
        self.invoke('project', image, project, *options)
        root = project / 'fn_range_256.cpp'
        header = project / 'fn_range_256.hpp'
        self.assertIn('void fn_405000(', header.read_text(encoding='utf-8'))
        previous = (root.stat().st_mtime_ns, root.read_bytes(), header.read_bytes())
        preset_file = project / 'CMakePresets.json'
        preset_bytes = preset_file.read_bytes()
        presets = json.loads(preset_bytes)
        clang = presets['configurePresets'][0]
        self.assertEqual(clang['name'], 'windows-clang')
        self.assertEqual(clang['generator'], 'Ninja')
        self.assertEqual(clang['cacheVariables']['CMAKE_CXX_COMPILER'], 'clang-cl')
        self.assertEqual(clang['cacheVariables']['CMAKE_LINKER_TYPE'], 'LLD')
        self.assertEqual(presets['buildPresets'][0]['configurePreset'], clang['name'])
        self.assertNotIn('WIN2WIN_TRACK_DEFINED_FLAGS', clang['cacheVariables'])
        release = presets['configurePresets'][1]
        self.assertEqual(release['name'], 'windows-clang-release')
        self.assertEqual(release['inherits'], clang['name'])
        self.assertEqual(release['binaryDir'], '${sourceDir}/build-clang-release')
        self.assertNotEqual(release['binaryDir'], clang['binaryDir'])
        self.assertIs(release['cacheVariables']['WIN2WIN_TRACK_DEFINED_FLAGS'], False)
        self.assertEqual(presets['buildPresets'][1]['configurePreset'], release['name'])
        previous_preset = (preset_file.stat().st_mtime_ns, preset_bytes)
        main = project / 'main.cpp'
        previous_main = (main.stat().st_mtime_ns, main.read_bytes())
        old_manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        notes = project / 'notes.txt'
        notes.write_bytes(b'local notes')

        refresh = (*options, '--refresh-project', '--seed', '0x409000')
        self.invoke('project', image, project, *refresh)
        manifest = json.loads((project / 'manifest.json').read_text(encoding='utf-8'))
        self.assertTrue(manifest['incremental_layout'])
        self.assertRegex((project / 'CMakeLists.txt').read_text(encoding='utf-8'),
                         r'option\(WIN2WIN_UNITY_BUILD "[^"]*" OFF\)')
        self.assertRegex((project / 'CMakeLists.txt').read_text(encoding='utf-8'),
                         r'option\(WIN2WIN_RUNTIME_ONLY_CORE "[^"]*" ON\)')
        self.assertIn(0x409000, manifest['roots'])
        self.assertNotEqual(manifest['instruction_map_sha256'], old_manifest['instruction_map_sha256'])
        dispatch = (project / 'dispatch.cpp').read_text(encoding='utf-8')
        self.assertIn(f'wr_instruction_map_sha256[]="{manifest["instruction_map_sha256"]}"', dispatch)
        self.assertEqual(previous_main, (main.stat().st_mtime_ns, main.read_bytes()))
        self.assertEqual(previous_preset, (preset_file.stat().st_mtime_ns, preset_file.read_bytes()))
        self.assertTrue((project / 'fn_range_258.cpp').is_file())
        self.assertEqual(previous, (root.stat().st_mtime_ns, root.read_bytes(), header.read_bytes()))
        self.assertEqual(notes.read_bytes(), b'local notes')

        root.write_bytes(b'local generated source edit')
        snapshot = {p.name: p.read_bytes() for p in project.iterdir()}
        result = self.invoke('project', image, project, *options, '--refresh-project', expected=1)
        self.assertIn('generated file was modified', result.stderr)
        self.assertEqual(snapshot, {p.name: p.read_bytes() for p in project.iterdir()})

        root.write_bytes(previous[1])
        self.invoke('project', image, project, *options, '--refresh-project')
        self.assertFalse((project / 'fn_range_258.cpp').exists())
        self.assertEqual(notes.read_bytes(), b'local notes')

    def test_incremental_unity_standalone_ranges_are_opt_in(self):
        body = bytes.fromhex('b82a000000 c3')
        code = body.ljust(0x4000, b'\xcc') + body
        code = code.ljust(0x20000, b'\xcc') + body
        image = make_pe(code)
        baseline, capable = self.path / 'unity_baseline', self.path / 'unity_capable'
        flag = '--experimental-unity-standalone-ranges'
        options = ('--entry-only', '--seed', '0x405000', '--seed', '0x421000',
                   '--function-lift', '--fast-codegen')
        error = self.invoke('project', image, capable, *options, flag, expected=1)
        self.assertIn(f'{flag} requires --incremental-layout', error.stderr)
        options = (*options, '--incremental-layout')
        self.invoke('project', image, baseline, *options)
        self.invoke('project', image, capable, *options, flag)
        changed = {file.name for file in baseline.iterdir()
                   if file.read_bytes() != (capable / file.name).read_bytes()}
        self.assertEqual(changed, {'CMakeLists.txt', '.win2win-generated', 'README.md'})
        self.assertEqual({file.name for file in baseline.iterdir()}, {file.name for file in capable.iterdir()})
        before, after = ((project / 'CMakeLists.txt').read_text() for project in (baseline, capable))
        self.assertNotIn('WIN2WIN_UNITY_STANDALONE_RANGES', before)
        self.assertIn('set(WIN2WIN_UNITY_STANDALONE_RANGES "" CACHE STRING', after)
        self.assertIn('if(group IN_LIST win2win_standalone_groups)', after)
        self.assertIn('set_source_files_properties("${source}" PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)', after)
        for assignment in ('win2win_group_range(fn_range_256.cpp range_32 0)',
                           'win2win_group_range(fn_range_257.cpp range_32 1)',
                           'win2win_group_range(fn_range_264.cpp range_33 0)'):
            self.assertIn(assignment, after)
        self.assertIn('BATCH_SIZE LESS 8', after)

    def test_incremental_range_size_preserves_source_and_refresh_identity(self):
        code = bytes.fromhex('b82a000000 c3').ljust(0x1000, b'\xcc') + b'\xc3'
        image = make_pe(code)
        options = ('--function-lift', '--incremental-layout')
        default = self.path / 'default'
        narrow = self.path / 'narrow'
        self.invoke('project', image, default, *options)
        narrow_options = (*options, '--incremental-range-kib', '4')
        self.invoke('project', image, narrow, *narrow_options)
        default_root = default / 'fn_range_256.cpp'
        narrow_root = narrow / 'fn_range_1025.cpp'
        initial = (narrow_root.stat().st_mtime_ns, narrow_root.read_bytes())
        self.invoke('project', image, narrow, *narrow_options, '--seed', '0x402000', '--refresh-project')
        self.invoke('project', image, default, *options, '--seed', '0x402000', '--refresh-project')
        self.assertIn('fn_402000(', default_root.read_text(encoding='utf-8'))
        self.assertTrue((narrow / 'fn_range_1026.cpp').is_file())
        cmake = (narrow / 'CMakeLists.txt').read_text(encoding='utf-8')
        self.assertIn('WIN2WIN_UNITY_BATCH_SIZE LESS 32', cmake)
        self.assertIn('win2win_group_range(fn_range_1025.cpp range_32 1)', cmake)
        self.assertIn('win2win_group_range(fn_range_1026.cpp range_32 2)', cmake)
        self.assertEqual(initial, (narrow_root.stat().st_mtime_ns, narrow_root.read_bytes()))
        default_manifest = json.loads((default / 'manifest.json').read_text(encoding='utf-8'))
        narrow_manifest = json.loads((narrow / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(narrow_manifest.pop('incremental_range_kib'), 4)
        self.assertEqual(default_manifest, narrow_manifest)

        before = {file.name: file.read_bytes() for file in narrow.iterdir()}
        result = self.invoke('project', image, narrow, *options, '--refresh-project', expected=1)
        self.assertIn('different executable, module set, or incremental range size', result.stderr)
        self.assertEqual(before, {file.name: file.read_bytes() for file in narrow.iterdir()})
        invalid = self.path / 'invalid'
        result = self.invoke('project', image, invalid, *options, '--incremental-range-kib', '6', expected=1)
        self.assertIn('must be 4, 8, 16, 32, 64, or 128', result.stderr)
        self.assertFalse(invalid.exists())

    def test_fast_x87_sign_operations_keep_native_fallback(self):
        project = self.path / 'fp_sign'
        self.invoke('project', make_pe(bytes.fromhex('31c0 40 d9e0 d9e1 c3')), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('wr::f87_change_sign(s,cpu_out,wr_x87_217_r224,480,false);', source)
        self.assertIn('wr::f87_change_sign(s,cpu_out,wr_x87_217_r225,481,true);', source)
        self.assertIn('s.eip=0x401003u;last_pc=0x401002u;completed+=2u;', source)
        self.assertEqual(source.count('wr::f87_change_sign('), 2)
        self.assertIn('#include <win2win/fp_fast.hpp>', source)
        self.assertIn('<win2win/fp_fast.hpp>', (project / 'CMakeLists.txt').read_text(encoding='utf-8'))

    def test_fast_x87_register_moves_keep_native_fallback(self):
        project = self.path / 'fp_register_moves'
        self.invoke('project', make_pe(bytes.fromhex('d9c1 d9c9 ddd1 ddd9 c3')), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        for move in ('duplicate', 'exchange', 'store', 'store_pop'):
            self.assertIn('wr::X87RegisterMove::' + move + ');', source)
        self.assertEqual(source.count('wr::f87_move_register('), 4)
        self.assertNotIn('wr::f87_get(', source)

    def test_fast_x87_register_groups_keep_exact_fallback(self):
        # FCHS; FXCH ST1; FABS; RET. The other sequences cross a faulting
        # FLD or a separately seeded instruction boundary.
        code = bytes.fromhex('d9e0 d9c9 d9e1 c3')
        code = code.ljust(0x20, b'\xcc') + bytes.fromhex('d9e0 d901 d9e1 c3')
        code = code.ljust(0x40, b'\xcc') + bytes.fromhex('d9e0 d9e1 c3')
        image = make_pe(code)
        baseline = self.path / 'fp_register_groups_base'
        candidate = self.path / 'fp_register_groups'
        flags = ('--entry-only', '--function-lift', '--fast-codegen', '--fast-x87',
                 '--seed', '0x401020', '--seed', '0x401040', '--seed', '0x401042')
        self.invoke('project', image, baseline, *flags)
        self.invoke('project', image, candidate, *flags, '--experimental-fast-x87-register-groups')
        manifest = json.loads((candidate / 'manifest.json').read_bytes())
        before = json.loads((baseline / 'manifest.json').read_bytes())
        self.assertEqual(manifest['fast_x87_register_groups'], 1)
        self.assertEqual(manifest['instruction_map_sha256'], before['instruction_map_sha256'])
        self.assertEqual((candidate / 'dispatch.cpp').read_bytes(), (baseline / 'dispatch.cpp').read_bytes())
        source = (candidate / 'fn_group_0.cpp').read_text(encoding='utf-8')
        self.assertIn('completed+3u<=limit && budget>=2u && wr::f87_try_register_group<'
                      'wr::X87RegisterEdit::negate,wr::f87_exchange_edit(1),'
                      'wr::X87RegisterEdit::absolute>(s.fp,0x401004u,481)){budget-=2u;', source)
        for fallback in ('wr::f87_change_sign(s,cpu_out,wr_x87_217_r224,480,false);',
                         'wr::f87_change_sign(s,cpu_out,wr_x87_217_r225,481,true);',
                         'wr::X87RegisterMove::exchange);'):
            self.assertIn(fallback, source)

    def test_fast_x87_register_comparison_forms(self):
        project = self.path / 'fp_register_comparison'
        code = bytes.fromhex('d0c8 d8d1 d8da dae9 ded9 dbe9 dbf2 dfe9 dff2 c3')
        self.invoke('project', make_pe(code), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        for native, opcode, index, pops, flags in (
            ('216_r209', 209, 1, 0, 'false'), ('216_r218', 218, 2, 1, 'false'),
            ('218_r233', 745, 1, 2, 'false'), ('222_r217', 1753, 1, 2, 'false'),
            ('219_r233', 1001, 1, 0, 'true'), ('219_r242', 1010, 2, 0, 'true'),
            ('223_r233', 2025, 1, 1, 'true'), ('223_r242', 2034, 2, 1, 'true'),
        ):
            self.assertIn(
                f'wr::f87_compare_register(s,cpu_out,wr_x87_{native},{opcode},{index},{pops},{flags});',
                source)
        self.assertNotIn('wr::f87_get(', source)

    def test_fast_x87_memory_comparison_forms(self):
        project = self.path / 'fp_memory_comparison'
        code = bytes.fromhex('d810 d818 dc10 dc18 de10 de18 da10 da18 c3')
        self.invoke('project', make_pe(code), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        for fmt, opcode in (('float32', 216), ('float64', 220), ('int16', 222), ('int32', 218)):
            for pop in (False, True):
                modrm = 24 if pop else 16
                digit = 3 if pop else 2
                operation = ((opcode & 7) << 8) | modrm
                self.assertRegex(
                    source,
                    rf'wr::f87_compare_memory<wr::X87CompareOperand::{fmt}>'
                    rf'\(s,cpu_out,m,wr_x87_{opcode}_m{digit},{operation},[^;]+,{str(pop).lower()}\);')
        self.assertNotIn('wr::f87_get(', source)

    def test_fast_x87_memory_load_formats(self):
        project = self.path / 'fp_memory_loads'
        code = bytes.fromhex('d900 dd00 db28 df00 db00 df28 d9ee d9e8 c3')
        self.invoke('project', make_pe(code), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        for fmt, native, opcode in (
            ('float32', '217_m0', 256), ('float64', '221_m0', 1280), ('float80', '219_m5', 808),
            ('int16', '223_m0', 1792), ('int32', '219_m0', 768), ('int64', '223_m5', 1832),
        ):
            self.assertIn(
                f'wr::f87_load_memory<wr::X87MemoryFormat::{fmt}>(s,cpu_out,m,wr_x87_{native},{opcode},',
                source)
        self.assertIn('wr::f87_push_constant(s,cpu_out,wr_x87_217_r238,494,false);', source)
        self.assertIn('wr::f87_push_constant(s,cpu_out,wr_x87_217_r232,488,true);', source)

    def test_fast_x87_memory_store_formats(self):
        project = self.path / 'fp_memory_stores'
        code = bytes.fromhex('d910 d918 dd10 dd18 db38 df10 df18 db10 db18 df38 c3')
        self.invoke('project', make_pe(code), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        for fmt, native, opcode, pop in (
            ('float32', '217_m2', 272, 'false'), ('float32', '217_m3', 280, 'true'),
            ('float64', '221_m2', 1296, 'false'), ('float64', '221_m3', 1304, 'true'),
            ('float80', '219_m7', 824, 'true'),
            ('int16', '223_m2', 1808, 'false'), ('int16', '223_m3', 1816, 'true'),
            ('int32', '219_m2', 784, 'false'), ('int32', '219_m3', 792, 'true'),
            ('int64', '223_m7', 1848, 'true'),
        ):
            self.assertRegex(
                source,
                rf'wr::f87_store_memory<wr::X87MemoryFormat::{fmt}>'
                rf'[(]s,cpu_out,m,wr_x87_{native},{opcode},[^;]+,{pop}[)];')
        self.assertNotIn('wr::f87_get(', source)

    def test_fast_x87_memory_arithmetic_and_waiting_operations(self):
        project = self.path / 'fp_memory_arithmetic'
        code = bytes.fromhex('d800 d808 d820 d828 d830 d838 dc00 de00 da00 d9fa d9d0 c3')
        self.invoke('project', make_pe(code), project,
                    '--function-lift', '--fast-codegen', '--fast-x87')
        source = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        for modrm, operation in (
            (0, 'add'), (1, 'multiply'), (4, 'subtract'), (5, 'reverse_subtract'),
            (6, 'divide'), (7, 'reverse_divide'),
        ):
            self.assertRegex(source, rf'f87_arithmetic_memory<wr::X87MemoryFormat::float32>'
                             rf'[(]s,cpu_out,m,wr_x87_216_m{modrm},{modrm * 8},'
                             rf'[^;]+,wr::X87BinaryOperation::{operation}[)];')
        for fmt in ('float64', 'int16', 'int32'):
            self.assertIn(f'f87_arithmetic_memory<wr::X87MemoryFormat::{fmt}>', source)
        self.assertIn('wr::f87_square_root(s,cpu_out,wr_x87_217_r250,506);', source)
        self.assertIn('wr::x87_execute(s,wr_x87_217_r208,nullptr,464,false,false);', source)
        self.assertNotIn('wr::f87_get(', source)
        self.assertNotIn('std::sqrt(', source)

    def test_selective_fast_x87_keeps_callee_exact(self):
        # Entry loads 1, calls a second x87 function, and returns.
        image = make_pe(bytes.fromhex('d9e8 e801000000 c3 d9e8 dec1 c3'))
        project = self.path / 'selective_x87'
        self.invoke('project', image, project, '--function-lift', '--fast-codegen',
                    '--fast-x87-entry', '0x401000')
        tu = (project / 'fn_group_0.cpp').read_text(encoding='utf-8')
        entry, callee = tu.split('void fn_401008(', 1)
        self.assertIn('wr::f87_push_constant(s,cpu_out,wr_x87_217_r232,488,true)', entry)
        self.assertNotIn('wr::x87_execute', entry)
        self.assertIn('wr::x87_execute', callee)
        self.assertNotIn('wr::f87_push', callee)

        # Keep the dependency out of unrelated shards and the shared PCH.
        far_image = make_pe(bytes.fromhex('d9e8 e8f93f0000 c3').ljust(0x4000, b'\xcc') +
                            bytes.fromhex('d9e8 dec1 c3'))
        incremental = self.path / 'selective_x87_incremental'
        self.invoke('project', far_image, incremental, '--function-lift', '--fast-codegen',
                    '--incremental-layout', '--fast-x87-entry', '0x401000')
        selected = (incremental / 'fn_range_256.cpp').read_text(encoding='utf-8')
        unrelated = (incremental / 'fn_range_257.cpp').read_text(encoding='utf-8')
        self.assertIn('#include <win2win/fp_fast.hpp>', selected)
        self.assertIn('wr::f87_push_constant(', selected)
        self.assertNotIn('fp_fast.hpp', unrelated)
        self.assertIn('wr::x87_execute(', unrelated)
        self.assertNotIn('fp_fast.hpp', (incremental / 'CMakeLists.txt').read_text(encoding='utf-8'))

        hot_project = self.path / 'selective_x87_hot'
        hot_image = make_pe(bytes.fromhex('d9e8 d9e8 dec1 c3'))
        self.invoke('project', hot_image, hot_project, '--function-lift', '--fast-codegen',
                    '--fast-x87-entry', '0x401000', '--hot-block', '0x401000')
        hot = (hot_project / 'hot_blocks.cpp').read_text(encoding='utf-8')
        self.assertIn('auto& cpu_out=s;', hot)
        self.assertIn('wr::f87_push_constant(s,cpu_out,wr_x87_217_r232,488,true)', hot)

if __name__=='__main__': unittest.main(verbosity=2)
