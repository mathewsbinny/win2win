"""Exercise LLVM address stream validation without generating or building a project."""

from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from compare_llvm_coverage import compare


def write_export(project, data=None, instruction_sites=3, digest=None):
    project.mkdir(exist_ok=True)
    manifest = {
        'sha256': 'image digest', 'fixed_image_base': True, 'entry': 0x401000,
        'instructions': 8, 'instruction_map_sha256': 'map digest', 'modules': [],
        'generated_runtime_abi': 1, 'llvm_register_runs': {'instruction_sites': instruction_sites},
    }
    coverage = {
        'schema': 'win2win.llvm-backend-coverage.v1', 'admitted_sites': 8,
        'llvm_site_sha256': digest if digest is not None else sha256(data or b'').hexdigest(),
        'mnemonics': [{'mnemonic': 'mov', 'llvm_sites': instruction_sites,
                       'cpp_only_sites': 8 - instruction_sites, 'unsupported_sites': 0}],
    }
    (project / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
    (project / 'llvm-backend-coverage.json').write_text(json.dumps(coverage), encoding='utf-8')
    (project / 'dispatch.cpp').write_text('fixture dispatcher', encoding='utf-8')
    stream = project / 'llvm-sites.u32le'
    if data is None:
        stream.unlink(missing_ok=True)
    else:
        stream.write_bytes(data)


def addresses(*pcs):
    return struct.pack(f'<{len(pcs)}I', *pcs)


class CompareLlvmCoverageTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.baseline, self.candidate = root / 'baseline', root / 'candidate'

    def test_same_mnemonic_counts_can_hide_address_changes(self):
        write_export(self.baseline, addresses(0xff, 0x1000, 0x80000000))
        write_export(self.candidate, addresses(0x100, 0x1000, 0xffffffff))
        report = compare(self.baseline, self.candidate)
        self.assertEqual(report['site_count_changes']['llvm_sites'], 0)
        self.assertEqual(report['changed_mnemonics'], {})
        self.assertEqual(report['exact_llvm_sites'], {
            'added_count': 2, 'removed_count': 2,
            'added': ['0x100', '0xffffffff'], 'removed': ['0xff', '0x80000000'],
        })

    def test_present_empty_stream_is_valid_and_distinct_from_missing(self):
        write_export(self.baseline, b'', instruction_sites=0)
        write_export(self.candidate, addresses(0x401000), instruction_sites=1)
        self.assertEqual(compare(self.baseline, self.candidate)['exact_llvm_sites'], {
            'added_count': 1, 'removed_count': 0, 'added': ['0x401000'], 'removed': [],
        })

    def test_legacy_receipt_and_mixed_availability(self):
        write_export(self.baseline)
        write_export(self.candidate)
        legacy = compare(self.baseline, self.candidate)
        data = addresses(0x401000, 0x401001, 0x401002)
        write_export(self.candidate, data)
        with self.assertRaisesRegex(ValueError, 'present in both exports or neither'):
            compare(self.baseline, self.candidate)
        with self.assertRaisesRegex(ValueError, 'present in both exports or neither'):
            compare(self.candidate, self.baseline)
        write_export(self.baseline, data)
        exact = compare(self.baseline, self.candidate)
        self.assertEqual(exact.pop('exact_llvm_sites'), {
            'added_count': 0, 'removed_count': 0, 'added': [], 'removed': [],
        })
        for field in ('baseline_llvm_site_sha256', 'candidate_llvm_site_sha256',
                      'baseline_coverage_sha256', 'candidate_coverage_sha256'):
            exact[field] = legacy[field]
        self.assertEqual(legacy, exact)

    def test_rejects_invalid_streams(self):
        write_export(self.baseline, addresses(1, 2, 3))
        for message, data, digest in (
            ('invalid uint32 stream length', b'\x01', None),
            ('count does not match', addresses(1, 2), None),
            ('SHA-256 does not match', addresses(1, 2, 3), sha256(addresses(1, 2, 4)).hexdigest()),
            ('sorted unique PCs', addresses(2, 1, 3), None),
            ('sorted unique PCs', addresses(1, 2, 2), None),
        ):
            with self.subTest(message=message, data=data):
                write_export(self.candidate, data, digest=digest)
                with self.assertRaisesRegex(ValueError, message):
                    compare(self.baseline, self.candidate)


if __name__ == '__main__':
    unittest.main()
