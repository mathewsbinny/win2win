from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import compile_seed_batch as compiler
from onboard_target import seed_batch_command
from seed_trial_cache import GRAPH_FILES, IsolationCache, graph_digest
from verify_trace_batch import verify_candidates


def pe32(base: int, size: int, marker: bytes) -> bytes:
    data = bytearray(0x200); data[:2] = b'MZ'; struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'; struct.pack_into('<H', data, 0x94, 0xe0)
    struct.pack_into('<H', data, 0x98, 0x10b)
    struct.pack_into('<I', data, 0x98 + 28, base); struct.pack_into('<I', data, 0x98 + 56, size)
    data[-len(marker):] = marker; return bytes(data)


def missed_edge_log(rows) -> str:
    return ''.join(json.dumps({'schema': 'win2win.missed-edge.v1',
                               'previous_guest_pc': source, 'target_guest_pc': target}) + '\n'
                   for source, target in rows)


class SeedBatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
        self.image = self.root / 'game.exe'; self.image.write_bytes(pe32(0x400000, 0x4000, b'game'))
        self.module = self.root / 'helper.dll'; self.module.write_bytes(pe32(0x10000000, 0x3000, b'helper'))
        self.sha = hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.evidence = self.root / 'evidence'; self.evidence.mkdir()

    def tearDown(self): self.temp.cleanup()

    def write_evidence(self, va: int, *, diagnostics=False, unsupported=False):
        cfg = {'schema': 'win2win.cfg.v1', 'budget_exhausted': False,
               'diagnostics': ['overlap'] if diagnostics else [],
               'instructions': [{'address': va, 'size': 1}]}
        coverage = {'schema': 'win2win.coverage.v1', 'budget_exhausted': False,
                    'discovery_diagnostics': [], 'admitted_instructions': 1,
                    'supported_instruction_forms': 0 if unsupported else 1,
                    'unsupported_forms': [{'form': 'bad'}] if unsupported else []}
        (self.evidence / f'{va:08x}.cfg.json').write_text(json.dumps(cfg))
        (self.evidence / f'{va:08x}.coverage.json').write_text(json.dumps(coverage))

    def test_accepts_clean_primary_and_module_entries_without_mutating_profile(self):
        self.write_evidence(0x401000); self.write_evidence(0x10001000)
        profile = {'schema': 'win2win.runtime-profile.v1', 'sha256': self.sha, 'seeds': [0x401100]}
        original = json.loads(json.dumps(profile))
        proposed, report = compiler.compile_batch(
            self.image, [self.module], [{'va': 0x401000}, {'va': 0x10001000}, {'va': 0x401100}],
            profile, self.evidence, None, 100)
        self.assertEqual(profile, original)
        self.assertEqual(proposed['seeds'], [0x401000, 0x401100, 0x10001000])
        self.assertEqual((report['accepted_count'], report['already_present_count'], report['rejected_count']), (2, 1, 0))

    def test_rejects_bad_evidence_and_out_of_image_entries(self):
        self.write_evidence(0x401000, diagnostics=True)
        self.write_evidence(0x401100, unsupported=True)
        profile = {'schema': 'win2win.runtime-profile.v1', 'sha256': self.sha, 'seeds': []}
        proposed, report = compiler.compile_batch(
            self.image, [self.module], [{'va': 0x401000}, {'va': 0x401100}, {'va': 0x90000000}],
            profile, self.evidence, None, 100)
        self.assertEqual(proposed['seeds'], [])
        self.assertEqual(report['rejected_count'], 3)
        self.assertTrue(any('unsupported instruction forms' in row.get('reasons', []) for row in report['results']))

    def test_parses_text_and_json_candidates(self):
        text = self.root / 'batch.txt'; text.write_text('0x401000 # first\n4198656\n')
        self.assertEqual([row['va'] for row in compiler.candidates(text)], [0x401000, 4198656])
        data = self.root / 'batch.json'; data.write_text(json.dumps({'candidates': ['0x401000', {'va': 0x401100}]}))
        self.assertEqual([row['va'] for row in compiler.candidates(data)], [0x401000, 0x401100])

    def test_missed_edges_preserve_pairs_even_when_the_seed_is_rejected(self):
        path = self.root / 'observations.jsonl'
        path.write_text(missed_edge_log([(0x401300, 0x401000), (0x401200, 0x401000),
                                        (0x401300, 0x401000), (None, 0x401000)]))
        profile = {'schema': 'win2win.runtime-profile.v1', 'sha256': self.sha, 'seeds': []}
        proposed, report = compiler.compile_batch(
            self.image, [], compiler.candidates(path), profile, self.evidence, None, 100)
        self.assertEqual(proposed['seeds'], [])
        self.assertEqual(report['candidate_count'], 1)
        decision = report['results'][0]
        self.assertEqual(decision['status'], 'rejected')
        self.assertEqual(decision['observed_previous_guest_pcs'], [0x401200, 0x401300])
        self.assertTrue(decision['observed_without_previous_guest_pc'])
        old_log = path.read_text()
        header = {'schema': 'win2win.missed-edge.v1', 'target_guest_pc': 0x401000,
                  'previous_guest_pc': None}
        path.write_text(old_log + json.dumps(header | {'input_sha256': self.sha}) + '\n')
        self.assertEqual(len(compiler.candidates(path, self.sha)), 1)
        path.write_text(old_log + json.dumps(header | {'input_sha256': '0' * 64}) + '\n')
        with self.assertRaisesRegex(ValueError, 'observations.jsonl:5:.*SHA-256 mismatch'):
            compiler.candidates(path, self.sha)
        path.write_text(old_log + '{"schema":"win2win.missed-edge.v1","target_guest_pc":0}\n')
        with self.assertRaisesRegex(ValueError, 'observations.jsonl:5:'):
            compiler.candidates(path)

    def test_rejects_overlapping_images_and_conflicting_duplicate_candidates(self):
        overlap = self.root / 'overlap.dll'
        overlap.write_bytes(pe32(0x402000, 0x3000, b'overlap'))
        profile = {'schema': 'win2win.runtime-profile.v1', 'sha256': self.sha, 'seeds': []}
        with self.assertRaisesRegex(ValueError, 'overlapping preferred image ranges'):
            compiler.compile_batch(self.image, [overlap], [], profile, self.evidence, None, 100)
        with self.assertRaisesRegex(ValueError, 'conflicting duplicate candidate'):
            compiler.compile_batch(self.image, [],
                                   [{'va': 0x401000, 'cfg': 'a'},
                                    {'va': 0x401000, 'cfg': 'b'}],
                                   profile, self.evidence, None, 100)

    def test_rejects_coverage_for_another_image(self):
        va = 0x401000; self.write_evidence(va)
        path = self.evidence / f'{va:08x}.coverage.json'
        coverage = json.loads(path.read_text())
        coverage['images'] = [{'input_sha256': '0' * 64, 'base': 0x400000, 'size': 0x4000}]
        path.write_text(json.dumps(coverage))
        profile = {'schema': 'win2win.runtime-profile.v1', 'sha256': self.sha, 'seeds': []}
        proposed, report = compiler.compile_batch(
            self.image, [], [{'va': va}], profile, self.evidence, None, 100)
        self.assertEqual(proposed['seeds'], [])
        self.assertIn('coverage image identity mismatch', report['results'][0]['reasons'])

    def test_rejects_unbound_entry_and_incomplete_counts(self):
        va = 0x401000
        self.write_evidence(va)
        path = self.evidence / f'{va:08x}.coverage.json'
        coverage = json.loads(path.read_text())
        profile = {'schema': 'win2win.runtime-profile.v1', 'sha256': self.sha, 'seeds': []}
        cases = (
            ({'entry': va + 4}, 'isolated entry mismatch'),
            ({'admitted_instructions': None, 'supported_instruction_forms': None},
             'invalid coverage instruction counts'),
            ({'admitted_instructions': 2, 'supported_instruction_forms': 2},
             'CFG and coverage instruction counts differ'),
            ({'images': None}, 'coverage image identity mismatch'),
        )
        for updates, reason in cases:
            with self.subTest(reason=reason):
                path.write_text(json.dumps(coverage | updates))
                proposed, report = compiler.compile_batch(
                    self.image, [], [{'va': va}], profile, self.evidence, None, 100)
                self.assertEqual(proposed['seeds'], [])
                self.assertIn(reason, report['results'][0]['reasons'])

    def test_isolated_cache_binds_tool_images_discovery_and_protected_pcs(self):
        graph = self.root / 'graph'
        graph.mkdir()
        pins = {}
        for name in GRAPH_FILES:
            (graph / name).write_bytes(name.encode())
            pins[name] = hashlib.sha256(name.encode()).hexdigest()
        tool = self.root / 'verifier'
        tool.write_bytes(b'verifier')
        module_sha = hashlib.sha256(self.module.read_bytes()).hexdigest()
        baseline = 0x401000
        manifest = {'images': [{'sha256': self.sha}, {'sha256': module_sha}],
                    'discovery': {'budget': 100, 'seeds': [baseline]}}
        candidate = 0x401010

        def cache(context=manifest, protected=None):
            return IsolationCache(self.root / 'cache', tool, [self.image, self.module], graph, pins,
                                  context, {0x401000} if protected is None else protected)

        original = cache()
        result = {'root': candidate, 'report': {
            'schema': 'win2win.indirect-batch.v1', 'input_sha256': self.sha,
            'accepted': True, 'preserve_baseline_layout': True,
            'requested_trial_roots': [baseline, candidate], 'baseline_graph_sha256': graph_digest(pins),
        }}
        original.finish([result])
        self.assertEqual(cache().load([candidate]), {candidate: result})
        self.assertEqual(cache().load([candidate+1]), {})
        self.assertEqual(cache(protected={0x401000, 0x401004}).load([candidate]), {})
        changed = manifest | {'discovery': {'budget': 101, 'seeds': [baseline]}}
        self.assertEqual(cache(context=changed).load([candidate]), {})
        for mismatch in ({'requested_trial_roots': [candidate]}, {'baseline_graph_sha256': '0' * 64}):
            wrong = result | {'report': result['report'] | mismatch}
            original.finish([wrong])
            reread = cache()
            self.assertEqual(reread.load([candidate]), {})
            self.assertEqual(reread.activity['invalid'], [candidate])

        self.module.write_bytes(self.module.read_bytes() + b'mutated')
        changed = manifest | {'images': [manifest['images'][0], {
            'sha256': hashlib.sha256(self.module.read_bytes()).hexdigest(),
        }]}
        self.assertEqual(cache(context=changed).load([candidate]), {})
        with self.assertRaisesRegex(ValueError, 'inputs changed'):
            original.finish([])
        tool.write_bytes(b'changed verifier')
        self.assertEqual(cache().load([candidate]), {})

    def test_native_receipts_match_the_pinned_graph_image_layout_and_roots(self):
        baseline, candidate = 0x401000, 0x401010
        pins = {name: hashlib.sha256(name.encode()).hexdigest() for name in GRAPH_FILES}
        pinned_sha = graph_digest(pins)
        manifest = {'images': [{'sha256': self.sha}], 'discovery': {'seeds': [baseline]}}
        accepted = {
            'schema': 'win2win.indirect-batch.v1', 'input_sha256': self.sha,
            'accepted': True, 'preserve_baseline_layout': True,
            'requested_trial_roots': [baseline, candidate], 'baseline_graph_sha256': pinned_sha,
        }
        cases = (
            ('wrong-isolation-image', {'input_sha256': '0' * 64},
             {'input_sha256': '0' * 64}, {}, 'inconsistent isolated'),
            ('wrong-isolation-status', {'accepted': False}, {}, {}, 'inconsistent isolated'),
            ('wrong-isolation-graph', {'baseline_graph_sha256': '0' * 64}, {}, {}, 'inconsistent isolated'),
            ('wrong-isolated-graph', {}, {'baseline_graph_sha256': '0' * 64}, {}, 'inconsistent isolated'),
            ('wrong-isolated-roots', {}, {'requested_trial_roots': [candidate]},
             {}, 'inconsistent isolated'),
            ('wrong-combined-image', {}, {}, {'input_sha256': '0' * 64}, 'combined does not match'),
            ('wrong-combined-layout', {}, {}, {'preserve_baseline_layout': False}, 'combined does not match'),
            ('wrong-combined-graph', {}, {}, {'baseline_graph_sha256': '0' * 64}, 'combined does not match'),
            ('wrong-combined-roots', {}, {}, {'requested_trial_roots': [baseline]}, 'combined does not match'),
            ('matching', {}, {}, {}, None),
        )
        for name, outer, isolated, combined, error in cases:
            with self.subTest(name=name):
                out = self.root / name
                out.mkdir()

                def run(command, **_):
                    report = Path(command[3])
                    if '--isolate-trial-seeds' in command:
                        value = {
                            'schema': 'win2win.indirect-seed-isolation.v1', 'input_sha256': self.sha,
                            'accepted': True, 'baseline_graph_sha256': pinned_sha,
                            'trials': [{'root': candidate, 'report': accepted | isolated}],
                        } | outer
                    else:
                        value = accepted | combined
                    report.write_text(json.dumps(value), encoding='utf-8')
                    return subprocess.CompletedProcess(command, 0)

                with patch('verify_trace_batch.subprocess.run', side_effect=run):
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            verify_candidates(self.root / 'tool', self.image, out, [], manifest,
                                              pins, [candidate], None, None)
                        self.assertFalse((out / 'verified-seeds.txt').exists())
                    else:
                        summary, status, _ = verify_candidates(self.root / 'tool', self.image, out, [],
                                                               manifest, pins, [candidate], None, None)
                        self.assertEqual((summary['verified_seeds'], status), ([candidate], 0))
                        self.assertEqual((out / 'verified-seeds.txt').read_text(), '0x00401010\n')

    def test_onboarding_selects_seed_validator(self):
        explicit = self.root / 'seed validator.exe'
        explicit.touch()
        with patch('onboard_target.shutil.which', return_value='installed-validator') as which:
            self.assertEqual(seed_batch_command(explicit), [str(explicit.resolve())])
            which.assert_not_called()
            self.assertEqual(seed_batch_command(None), ['installed-validator'])
        win2win = self.root / 'tool folder' / 'win2win.exe'
        companion = win2win.with_name(
            'win2win-seed-batch.exe' if sys.platform == 'win32' else 'win2win-seed-batch')
        with patch('onboard_target.shutil.which', return_value=str(companion)) as which:
            self.assertEqual(seed_batch_command(None, win2win=win2win), [str(companion)])
            which.assert_called_once()
            self.assertEqual(Path(which.call_args.args[0]).resolve(), companion.resolve())
        with patch('onboard_target.shutil.which', side_effect=[None, 'installed-validator']):
            self.assertEqual(seed_batch_command(None, win2win=win2win), ['installed-validator'])
        with patch('onboard_target.shutil.which', return_value=None):
            self.assertEqual(seed_batch_command(None), [sys.executable, str(ROOT / 'tools/compile_seed_batch.py')])

    def test_failed_commands_remove_stale_evidence_first(self):
        cfg = self.evidence / 'stale.cfg.json'; coverage = self.evidence / 'stale.coverage.json'
        cfg.write_text('{}'); coverage.write_text('{}')
        with patch.object(compiler.subprocess, 'run') as run:
            run.return_value.returncode = 1
            commands = compiler.run_evidence(self.root / 'win2win.exe', self.image,
                                             0x401000, 100, cfg, coverage)
        self.assertFalse(cfg.exists()); self.assertFalse(coverage.exists())
        self.assertEqual([row['status'] for row in commands], [1, 1])

    def test_resolves_relative_evidence_paths_from_candidate_file(self):
        batch = self.root / 'batch.json'
        batch.write_text(json.dumps({'candidates': [
            {'va': '0x401000', 'cfg': 'evidence/a.cfg.json',
             'coverage': 'evidence/a.coverage.json'}]}))
        row = compiler.candidates(batch)[0]
        self.assertEqual(Path(row['cfg']), (self.root / 'evidence/a.cfg.json').resolve())


def verify_packaged_validator(win2win: Path) -> None:
    win2win = win2win.resolve(strict=True)
    command = seed_batch_command(None, win2win=win2win)
    assert len(command) == 1 and Path(command[0]).parent == win2win.parent, command

    with tempfile.TemporaryDirectory(prefix='seed batch ') as scratch:
        root = Path(scratch)
        image = root / 'game.exe'
        image.write_bytes(pe32(0x400000, 0x4000, b'game'))
        profile = root / 'profile.json'
        profile.write_text(json.dumps({
            'schema': 'winrecomp.runtime-profile.v1',
            'sha256': hashlib.sha256(image.read_bytes()).hexdigest(),
            'seeds': [0x401100],
        }), encoding='utf-8')
        candidates = root / 'candidates.jsonl'
        candidates.write_text(missed_edge_log([
            (0x401002, 0x401000), (None, 0x401000), (0x401002, 0x401000),
            (0x401003, 0x401000), (0x401000, 0x401100), (None, 0x401200),
            (0x401100, 0x90000000),
        ]), encoding='utf-8')
        evidence = root / 'evidence'
        evidence.mkdir()
        for va, supported in ((0x401000, 1), (0x401200, 0)):
            (evidence / f'{va:08x}.cfg.json').write_text(json.dumps({
                'schema': 'win2win.cfg.v1', 'entry': va, 'instructions': [{'address': va, 'size': 1}],
            }), encoding='utf-8')
            (evidence / f'{va:08x}.coverage.json').write_text(json.dumps({
                'schema': 'win2win.coverage.v1', 'entry': va, 'admitted_instructions': 1,
                'supported_instruction_forms': supported,
            }), encoding='utf-8')
        arguments = [
            '--image', str(image), '--profile', str(profile),
            '--candidates', str(candidates), '--evidence-dir', str(evidence),
        ]
        outcomes = []
        for name, validator in (('packaged', command),
                                ('legacy', [sys.executable, str(ROOT / 'tools/compile_seed_batch.py')])):
            proposed, report = root / f'{name}-profile.json', root / f'{name}-report.json'
            subprocess.run([
                *validator, *arguments, '--out-profile', str(proposed), '--report', str(report),
            ], check=True)
            proposed_profile = json.loads(proposed.read_text(encoding='utf-8'))
            decision_report = json.loads(report.read_text(encoding='utf-8'))
            decisions = [(row['va'], row['status'], row.get('reasons', []),
                          row['observed_previous_guest_pcs'], row['observed_without_previous_guest_pc'])
                         for row in decision_report['results']]
            outcomes.append((proposed_profile, decisions))
        assert outcomes[0] == outcomes[1], outcomes
        assert outcomes[0][0]['seeds'] == [0x401000, 0x401100], outcomes[0]
        assert [row[1] for row in outcomes[0][1]] == ['accepted', 'already-present', 'rejected', 'rejected']
        assert outcomes[0][1][0][3:] == ([0x401002, 0x401003], True)
        candidates.write_text(candidates.read_text(encoding='utf-8') + json.dumps({
            'schema': 'win2win.missed-edge.v1', 'previous_guest_pc': None,
            'target_guest_pc': 0x401000, 'input_sha256': '0' * 64,
        }) + '\n', encoding='utf-8')
        for name, validator in (('packaged', command),
                                ('legacy', [sys.executable, str(ROOT / 'tools/compile_seed_batch.py')])):
            proposed, report = root / f'{name}-bad-profile.json', root / f'{name}-bad-report.json'
            failed = subprocess.run([
                *validator, *arguments, '--out-profile', str(proposed), '--report', str(report),
            ], capture_output=True, text=True)
            assert failed.returncode != 0 and 'SHA-256 mismatch' in failed.stderr, failed
            assert not proposed.exists() and not report.exists(), failed
        print('Packaged and legacy validators agree on profile, decisions, and predecessor evidence.')
        print('Both reject mismatched fingerprints before writing a proposal or report.')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--packaged-tool':
        verify_packaged_validator(Path(sys.argv[2]))
    else:
        unittest.main()
