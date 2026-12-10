"""Regression checks for scenario evidence attribution and blocker comparison."""
from pathlib import Path
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from scenario_ledger import build_ledger, compare
from compile_trace_profile import file_sha256
from seed_batch import pe32


def fault(pc, previous=None):
    return {'schema': 'win2win.guest-fault.v1', 'kind': 'untranslated',
            'phase': 'execution', 'address': pc, 'guest_pc': pc,
            'previous_guest_pc': previous}


class ScenarioLedgerTests(unittest.TestCase):
    def test_joins_rebased_trace_and_seed_results_and_compares_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / 'game.exe'
            image.write_bytes(pe32(0x400000, 0x4000, b'primary'))
            sha = file_sha256(image)
            old, new = 0x401200, 0x402300

            def save(name, value):
                path = root / name
                path.write_text(json.dumps(value), encoding='utf-8')
                return path

            trace = save('trace.json', {
                'schema': 'win2win.local-trace.v1',
                'images': [{'role': 'primary', 'name': image.name, 'sha256': sha,
                            'image_base': 0x600000, 'image_size': 0x4000}],
                'indirect_targets': [{'image_sha256': sha, 'target_rva': 0x1200,
                                      'kind': 'callback', 'count': 2}],
            })
            batch = save('batch.json', {
                'schema': 'win2win.seed-batch-report.v1', 'primary_sha256': sha,
                'results': [
                    {'va': old, 'status': 'accepted', 'image_sha256': sha},
                    {'va': old, 'status': 'accepted', 'image_sha256': 'f' * 64},
                ],
            })
            process = {'schema': 'win2win.process.v1', 'input_sha256': sha}
            run1 = save('run1.json', {'process': process, 'fault': fault(old)})
            run2 = save('run2.json', {'process': process, 'fault': fault(new, old)})
            run3 = save('run3.json', {'process': process, 'fault': fault(new)})
            ledger = build_ledger('aurora', [run1, run2, run3], image, [], trace, [batch])
            blocker = ledger['runs'][0]['first_blocker']
            self.assertEqual(blocker['location']['rva'], 0x1200)
            self.assertEqual(blocker['original_trace']['observations'], {'callback': 2})
            self.assertEqual([row['status'] for row in blocker['seed_validation']], ['accepted'])
            self.assertEqual(ledger['runs'][1]['comparison']['proof'], 'fault_predecessor')
            self.assertEqual(ledger['runs'][2]['comparison']['state'], 'same_blocker')
            wrong = save('wrong.json', {**process, 'input_sha256': 'f' * 64})
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                build_ledger('aurora', [run1, wrong])

    def test_changed_stop_and_success_without_execution_proof_are_unverified(self):
        old = {**fault(0x401200), 'location': {'guest_va': 0x401200}}
        self.assertEqual(compare(old, fault(0x402300), {})['state'],
                         'different_blocker_unverified')
        self.assertEqual(compare(old, None, {'exited': True})['state'],
                         'no_reported_blocker_unverified')
        hit = {'schema': 'win2win.first-hit.v1', 'guest_pc': 0x401200,
               'next_guest_pc': 0x401204}
        self.assertEqual(compare(old, None, {'first_hits': [hit]})['proof'],
                         'completed_first_hit')
        self.assertEqual(compare(old, fault(0x401200), {'first_hits': [hit]})['state'],
                         'same_blocker')


if __name__ == '__main__':
    unittest.main()
