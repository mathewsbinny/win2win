from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import compile_frida_trace as compiler


def pe32(base: int = 0x400000, size: int = 0x4000) -> bytes:
    data = bytearray(0x200); data[:2] = b'MZ'; struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'; struct.pack_into('<H', data, 0x94, 0xe0)
    struct.pack_into('<H', data, 0x98, 0x10b)
    struct.pack_into('<I', data, 0x98 + 28, base); struct.pack_into('<I', data, 0x98 + 56, size)
    return bytes(data)


class FridaTraceTests(unittest.TestCase):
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
                    {'type': 'indirect', 'branch': 'call', 'target': {'rva': 0x120}})) + '\n')
                traces.append(trace)
            result = compiler.compile_traces(image, traces)
            self.assertEqual(result['images'][0]['observed_image_bases'], [0x700000, 0x900000])
            self.assertEqual(result['indirect_targets'][0]['count'], 2)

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
