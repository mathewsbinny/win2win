from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import compile_trace_profile as compiler


def pe32(preferred_base: int, image_size: int, marker: bytes) -> bytes:
    data = bytearray(0x200)
    data[:2] = b'MZ'; struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'; struct.pack_into('<H', data, 0x84, 0x14c)
    struct.pack_into('<H', data, 0x94, 0xe0)
    optional = 0x98; struct.pack_into('<H', data, optional, 0x10b)
    struct.pack_into('<I', data, optional + 28, preferred_base)
    struct.pack_into('<I', data, optional + 56, image_size)
    data[-len(marker):] = marker
    return bytes(data)


class TraceProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.exe_bytes = pe32(0x400000, 0x3000, b'game')
        self.dll_bytes = pe32(0x20000000, 0x2000, b'helper')
        self.exe = self.root / 'game.exe'; self.exe.write_bytes(self.exe_bytes)
        self.dll = self.root / 'helper.dll'; self.dll.write_bytes(self.dll_bytes)
        self.exe_sha = hashlib.sha256(self.exe_bytes).hexdigest()
        self.dll_sha = hashlib.sha256(self.dll_bytes).hexdigest()
        self.trace = {
            'schema': 'win2win.local-trace.v1',
            'images': [
                {'role': 'primary', 'name': 'game.exe', 'sha256': self.exe_sha,
                 'image_base': 0x400000, 'image_size': 0x3000},
                {'role': 'module', 'name': 'helper.dll', 'sha256': self.dll_sha,
                 'image_base': 0x10000000, 'image_size': 0x2000}],
            'indirect_targets': [
                {'image_sha256': self.exe_sha, 'target_rva': 0x100, 'kind': 'indirect-call', 'count': 4},
                {'image_sha256': self.exe_sha, 'target_rva': 0x100, 'kind': 'callback'},
                {'image_sha256': self.dll_sha, 'target_rva': 0x80, 'kind': 'thread-entry'}],
            'loaded_modules': [{'name': 'helper.dll', 'sha256': self.dll_sha}],
            'export_lookups': [{'module': 'helper.dll', 'symbol': 'Run', 'resolver': 'GetProcAddress'}]}

    def tearDown(self):
        self.temp.cleanup()

    def test_compiles_deduplicated_absolute_seeds(self):
        profile = compiler.compile_profile(self.trace, self.exe, [self.dll])
        self.assertEqual(profile, {'schema': 'win2win.runtime-profile.v1',
                                  'sha256': self.exe_sha,
                                  'seeds': [0x400100, 0x20000080]})

    def test_uses_preferred_pe_base_instead_of_aslr_load_base(self):
        profile = compiler.compile_profile(self.trace, self.exe, [self.dll])
        self.assertNotIn(0x10000080, profile['seeds'])
        self.assertIn(0x20000080, profile['seeds'])

    def test_requires_verified_files_for_used_images(self):
        with self.assertRaisesRegex(ValueError, 'no verified local file'):
            compiler.compile_profile(self.trace, self.exe, [])

    def test_rejects_wrong_hash_range_and_kind(self):
        cases = [
            ('primary hash', lambda t: t['images'][0].update(sha256='0' * 64)),
            ('outside range', lambda t: t['indirect_targets'][0].update(target_rva=0x3000)),
            ('invalid kind', lambda t: t['indirect_targets'][0].update(kind='direct-call'))]
        import copy
        for label, mutate in cases:
            with self.subTest(label=label):
                trace = copy.deepcopy(self.trace); mutate(trace)
                with self.assertRaises(ValueError):
                    compiler.compile_profile(trace, self.exe, [self.dll])

    def test_rejects_declared_truncated_optional_header(self):
        malformed = bytearray(self.exe_bytes)
        struct.pack_into('<H', malformed, 0x94, 0x20)
        path = self.root / 'truncated.exe'; path.write_bytes(malformed)
        with self.assertRaisesRegex(ValueError, 'truncated PE optional header'):
            compiler.pe32_image_layout(path)

    def test_rejects_overlapping_distinct_local_images(self):
        overlap = self.root / 'overlap.dll'
        overlap.write_bytes(pe32(0x401000, 0x3000, b'overlap'))
        with self.assertRaisesRegex(ValueError, 'overlapping preferred image ranges'):
            compiler.compile_profile(self.trace, self.exe, [self.dll, overlap])


if __name__ == '__main__':
    unittest.main()
