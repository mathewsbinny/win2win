"""Unit tests for the whole-function Unicorn differential tester."""
from __future__ import annotations

import argparse
import json
import os
import random
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))

import diff_unicorn  # noqa: E402


def build_synthetic_pe32(code: bytes) -> bytes:
    """Build a minimal valid 32-bit PE with one .text section at 0x401000."""
    base = 0x400000
    data = bytearray(0x400)
    data[0:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', data, 0x84, 0x014C)  # IMAGE_FILE_MACHINE_I386
    struct.pack_into('<H', data, 0x86, 1)       # NumberOfSections
    struct.pack_into('<H', data, 0x94, 0xE0)    # SizeOfOptionalHeader
    struct.pack_into('<H', data, 0x96, 0x0102)  # EXECUTABLE_IMAGE | 32BIT
    opt = 0x98
    struct.pack_into('<H', data, opt, 0x010B)   # PE32
    struct.pack_into('<I', data, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into('<I', data, opt + 20, 0x1000)  # BaseOfCode
    struct.pack_into('<I', data, opt + 28, base)    # ImageBase
    struct.pack_into('<I', data, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into('<I', data, opt + 36, 0x200)   # FileAlignment
    struct.pack_into('<H', data, opt + 40, 4)       # MajorOperatingSystemVersion
    struct.pack_into('<H', data, opt + 48, 4)       # MajorSubsystemVersion
    struct.pack_into('<I', data, opt + 56, 0x2000)  # SizeOfImage
    struct.pack_into('<I', data, opt + 60, 0x200)   # SizeOfHeaders
    struct.pack_into('<H', data, opt + 68, 3)       # Subsystem = CUI
    struct.pack_into('<I', data, opt + 92, 16)      # NumberOfRvaAndSizes
    sec = opt + 0xE0
    data[sec:sec + 5] = b'.text'
    struct.pack_into('<IIII', data, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into('<I', data, sec + 36, 0x60000020)
    data[0x200:0x200 + len(code)] = code
    return bytes(data)


class DiffUnicornTests(unittest.TestCase):
    def test_compare_states_detects_register_and_memory_diffs(self) -> None:
        base = {
            'ok': True, 'eip': diff_unicorn.SENTINEL,
            'regs': [1, 2, 3, 4, 5, 6, 7, 8],
            'flags': 0x246, 'defined_flags': 0x8D5,
            'xmm': ['00' * 16] * 8,
            'dumps': [{'address': 0x19000000, 'hex': '11223344'}],
        }
        self.assertEqual(diff_unicorn.compare_states(base, dict(base)), [])
        bad_reg = dict(base, regs=[99, 2, 3, 4, 5, 6, 7, 8])
        self.assertTrue(any('eax:' in d for d in diff_unicorn.compare_states(base, bad_reg)))
        bad_mem = dict(base, dumps=[{'address': 0x19000000, 'hex': '1122ff44'}])
        self.assertTrue(any('mem@0x19000002' in d for d in diff_unicorn.compare_states(base, bad_mem)))

    def test_compare_states_rejects_incomplete_or_misaddressed_runner_data(self) -> None:
        oracle = {
            'ok': True, 'eip': diff_unicorn.SENTINEL, 'regs': [0] * 8,
            'flags': 0, 'xmm': ['00' * 16] * 8, 'st': [''] * 8,
            'dumps': [{'address': 0x19000000, 'hex': '11223344'}],
        }
        cases = (
            ({'regs': [0] * 7}, 'regs:'),
            ({'xmm': ['00' * 16] * 9}, 'xmm:'),
            ({'st': None}, 'st:'),
            ({'dumps': []}, 'dumps:'),
            ({'dumps': [{'address': 0x19001000, 'hex': '11223344'}]}, 'dump address:'),
            ({'dumps': [{'address': 0x19000000, 'hex': '1122'}]}, 'w2w length=2'),
            ({'dumps': [{'address': 0x19000000, 'hex': 'not hex'}]}, 'invalid runner bytes'),
        )
        for override, reason in cases:
            with self.subTest(override=override):
                self.assertTrue(any(reason in diff for diff in
                                    diff_unicorn.compare_states(oracle, dict(oracle, **override))))

    def test_function_results_distinguish_matched_from_incomplete(self) -> None:
        same = {
            'ok': True, 'eip': diff_unicorn.SENTINEL, 'regs': [0] * 8,
            'flags': 0, 'xmm': ['00' * 16] * 8, 'dumps': [],
        }
        unavailable = {'ok': False}
        untranslated = {'ok': False, 'fault_kind': 'untranslated'}
        different = dict(same, regs=[1] * 8)
        oracle_results = [same, same, same, same, unavailable, unavailable, same, same]
        runner_results = [dict(case, entry=entry) for case, entry in zip(
            [same, same, same, untranslated, different, same],
            [0x401000, 0x401000, 0x401004, 0x401004, 0x40100c, 0x40100c], strict=True)]

        def run_fixture(command, **kwargs):
            Path(command[-1]).write_text(json.dumps({'cases': runner_results}))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'leaf.exe'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                    patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                oracle.return_value.run_vector.side_effect = oracle_results
                report = diff_unicorn.run_differential_test(
                    image, image, [0x401000, 0x401004, 0x401008, 0x40100c], vectors_per_fn=2)

                runner_results[0]['entry'] = 0x401004
                oracle.return_value.run_vector.side_effect = oracle_results
                with self.assertRaisesRegex(RuntimeError, 'runner case 0 entry mismatch'):
                    diff_unicorn.run_differential_test(
                        image, image, [0x401000, 0x401004, 0x401008, 0x40100c], vectors_per_fn=2)

        self.assertEqual(report['functions_matched'], 1)
        fields = ('passed', 'failed', 'untranslated', 'oracle_skipped')
        rows = {row['entry']: tuple(row[field] for field in fields) for row in report['function_results']}
        self.assertEqual(rows, {
            '0x00401000': (2, 0, 0, 0), '0x00401004': (1, 0, 1, 0),
            '0x00401008': (0, 0, 0, 2), '0x0040100c': (1, 1, 0, 0),
        })

    def test_coverage_partitions_duplicate_requests_partial_vectors_and_cap(self) -> None:
        entry = 0x401000
        same = {'ok': True, 'eip': diff_unicorn.SENTINEL, 'regs': [0] * 8,
                'flags': 0, 'xmm': ['00' * 16] * 8, 'dumps': []}
        memory_fault = {'ok': False, 'fault_kind': 'memory', 'fault_access': 'read',
                        'fault_address': 0x500000, 'eip': entry}
        oracle_results = [same, {'ok': False}, memory_fault, same]
        runner_results = [same, memory_fault, {'ok': False, 'fault_kind': 'untranslated'}]

        def run_fixture(command, **_):
            Path(command[-1]).write_text(json.dumps({'cases': [dict(result, entry=entry) for result in runner_results]}))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'leaf.exe'
            module = Path(tmp) / 'helper.dll'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            module.write_bytes(build_synthetic_pe32(b'\x90\xc3'))
            with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                    patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                oracle.return_value.run_vector.side_effect = oracle_results
                report = diff_unicorn.run_differential_test(
                    image, image, [entry, entry, entry + 0x10], modules=[(module, 0x500000)],
                    vectors_per_fn=2, max_verified_functions=2, compare_memory_faults=True, require_complete=True)

        coverage = report['coverage']
        self.assertEqual((coverage['requested_functions'], coverage['unique_entries'], coverage['requested_vectors']),
                         (3, 2, 6))
        self.assertEqual(coverage['function_dispositions'], {'matched': 0, 'failed': 0, 'incomplete': 2, 'deferred': 1})
        self.assertEqual(coverage['vector_outcomes'], {
            'return_matched': 1, 'return_failed': 0, 'memory_fault_matched': 1, 'memory_fault_failed': 0,
            'oracle_skipped': 1, 'untranslated': 1, 'runner_missing': 0, 'deferred': 2,
        })
        self.assertEqual([row['request_index'] for row in coverage['requests']], [0, 1, 2])
        self.assertEqual([row['entry'] for row in coverage['requests']], ['0x00401000', '0x00401000', '0x00401010'])
        self.assertEqual(coverage['requests'][0]['gaps'][0]['vector_index'], 1)
        self.assertEqual(coverage['requests'][0]['gaps'][0]['outcome'], 'oracle_skipped')
        self.assertEqual(coverage['requests'][1]['gaps'][0]['outcome'], 'untranslated')
        request = report['provenance']['request']
        self.assertEqual(request['modules'][0]['requested_base'], 0x500000)
        self.assertEqual(request['modules'][0]['effective_base'], 0x500000)
        self.assertNotEqual(request['image_sha256'], request['modules'][0]['sha256'])
        self.assertEqual(len(report['provenance']['request_sha256']), 64)
        self.assertEqual(len(report['provenance']['runner_spec_sha256']), 64)
        self.assertEqual(len(report['provenance']['runner_receipt_sha256']), 64)
        self.assertEqual(diff_unicorn.result_exit(report, False), 0)
        self.assertEqual(diff_unicorn.result_exit(report, True), 3)

    def test_strict_coverage_exit_distinguishes_incomplete_and_protocol_failure(self) -> None:
        entry = 0x401000
        same = {'ok': True, 'eip': diff_unicorn.SENTINEL, 'regs': [0] * 8,
                'flags': 0, 'xmm': ['00' * 16] * 8, 'dumps': []}
        cases = (
            ('matched', [same, same], [same, same], 0, 'return_matched'),
            ('oracle skipped', [{'ok': False}, {'ok': False}], [], 3, 'oracle_skipped'),
            ('untranslated', [same, same], [{'ok': False, 'fault_kind': 'untranslated'}] * 2, 3, 'untranslated'),
            ('mismatch', [same, same], [dict(same, regs=[1] * 8), dict(same, regs=[1] * 8)], 1, 'return_failed'),
            ('runner short receipt', [same, same], [same], 1, 'runner_missing'),
            ('runner malformed receipt', [same, same], [same, dict(same, flags=None)], 1, 'runner_missing'),
        )
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'leaf.exe'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            for name, oracle_results, runner_results, status, disposition in cases:
                with self.subTest(name=name):
                    def run_fixture(command, **_):
                        Path(command[-1]).write_text(json.dumps({
                            'cases': [dict(result, entry=entry) for result in runner_results],
                        }))
                        return subprocess.CompletedProcess(command, 0)
                    with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                            patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture) as runner:
                        oracle.return_value.run_vector.side_effect = oracle_results
                        report = diff_unicorn.run_differential_test(
                            image, image, [entry], vectors_per_fn=2, require_complete=True)
                        self.assertEqual(runner.call_count, int(name != 'oracle skipped'))
                    self.assertEqual(report['coverage']['vector_outcomes'][disposition], 2)
                    self.assertEqual(sum(report['coverage']['vector_outcomes'].values()), 2)
                    self.assertEqual(diff_unicorn.result_exit(report, True), status)

    @unittest.skipUnless(diff_unicorn.Uc is not None, 'unicorn package not installed')
    def test_normalized_oracle_zeros_unseeded_stack_and_scratch_on_each_case(self) -> None:
        # Store to an otherwise unseeded byte in each arena, then read both.
        writer = bytes.fromhex('c60500f00028aa c605f0000029bb c3')
        reader = bytes.fromhex('0fb60500f00028 0fb60df0000029 c3')
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'arena.exe'
            image.write_bytes(build_synthetic_pe32(writer.ljust(0x20, b'\xcc') + reader))
            mapping = diff_unicorn.parse_pe32_mapped(image)
            rng = random.Random(1337)
            vectors = [diff_unicorn.build_vector(rng, entry, 30, False) for entry in (0x401000, 0x401020)]
            for vector in vectors:
                vector['mem'] = vector['mem'][:1]
            for normalized, expected in ((False, [0xaa, 0xbb]), (True, [0, 0])):
                with self.subTest(normalized=normalized):
                    oracle = diff_unicorn.UnicornOracle([mapping], normalize_generated_arenas=normalized)
                    self.assertTrue(oracle.run_vector(vectors[0])['ok'])
                    read = oracle.run_vector(vectors[1])
                    self.assertTrue(read['ok'])
                    self.assertEqual(read['regs'][:2], expected)

    def test_generated_arena_protocol_is_compact_and_required_from_runner(self) -> None:
        entry = 0x401000
        same = {'ok': True, 'eip': diff_unicorn.SENTINEL, 'regs': [0] * 8, 'flags': 0,
                'xmm': ['00' * 16] * 8, 'dumps': [], 'entry': entry}
        fixture = b'entry 0x00401000\nsentinel 0xdeadf00d\nbudget 5\nregs ' + b' '.join([b'0x00000000']*10) + b'\n'
        fixture += b''.join(b'xmm' + str(index).encode() + b' ' + b'00'*16 + b'\n' for index in range(8))
        vector = {'entry': entry, 'sentinel': diff_unicorn.SENTINEL, 'budget': 5, 'regs': [0]*8, 'flags': 0,
                  'mxcsr': 0, 'xmm': [bytes(16)]*8, 'mem': [], 'dumps': []}
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'leaf.exe'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            spec = Path(tmp) / 'authored.spec'
            diff_unicorn.write_diff_spec(spec, [vector])
            self.assertEqual(spec.read_bytes(), fixture.replace(b'\n', os.linesep.encode()))
            diff_unicorn.write_diff_spec(spec, [vector], normalize_generated_arenas=True)
            self.assertEqual(spec.read_text(), 'generated-arenas-v1\n' + fixture.decode())

            for echo in (None, 'different-policy', diff_unicorn.GENERATED_ARENA_POLICY):
                with self.subTest(echo=echo):
                    def run_fixture(command, **_):
                        self.assertEqual(Path(command[-2]).read_text().splitlines()[0], 'generated-arenas-v1')
                        receipt = {'cases': [same]}
                        if echo is not None:
                            receipt['generated_arena_policy'] = echo
                        Path(command[-1]).write_text(json.dumps(receipt))
                        return subprocess.CompletedProcess(command, 0)
                    with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                            patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                        oracle.return_value.run_vector.return_value = same
                        report = diff_unicorn.run_differential_test(
                            image, image, [entry], vectors_per_fn=1, normalize_generated_arenas=True)
                    correct = echo == diff_unicorn.GENERATED_ARENA_POLICY
                    self.assertEqual(diff_unicorn.result_exit(report, False), 0 if correct else 1)
                    self.assertEqual(report['coverage']['vector_outcomes']['runner_missing'], 0 if correct else 1)
                    self.assertEqual(report['provenance']['request']['generated_arena_policy'],
                                     diff_unicorn.GENERATED_ARENA_POLICY)

    @unittest.skipUnless(diff_unicorn.Uc is not None, 'unicorn package not installed')
    def test_memory_faults_are_compared_separately_from_returning_vectors(self) -> None:
        # Each authored function occupies one 16-byte slot.
        routines = (
            bytes.fromhex('90 a1 78563412 c3'),  # nop; mov eax, [0x12345678]; ret
            bytes.fromhex('a3 00104000 c3'),     # mov [read-only .text], eax; ret
            bytes.fromhex('b8 78563412 ffe0'),  # jump to an unmapped address
            bytes.fromhex('b8 00004000 ffe0'),  # jump to a mapped, non-executable header
            bytes.fromhex('eb fe'),             # consume the instruction budget
        )
        instructions = b''.join(code.ljust(16, b'\xcc') for code in routines)
        base = 0x401000
        entries = [base + index * 16 for index in range(len(routines))]
        read = {'entry': entries[0], 'eip': entries[0] + 1, 'ok': False, 'fault_kind': 'memory',
                'fault_address': 0x12345678, 'fault_access': 'read'}
        write = {'entry': entries[1], 'eip': entries[1], 'ok': False, 'fault_kind': 'memory',
                 'fault_address': base, 'fault_access': 'write'}
        fetches = [
            {'entry': entry, 'eip': target, 'ok': False, 'fault_kind': 'memory',
             'fault_address': target, 'fault_access': 'execute'}
            for entry, target in zip(entries[2:4], (0x12345678, 0x400000), strict=True)
        ]

        def run_fixture(command, **_kwargs):
            spec = Path(command[-2]).read_text()
            self.assertEqual([line for line in spec.splitlines() if line.startswith('entry ')],
                             [f'entry 0x{entry:08x}' for entry in entries[:-1]])
            Path(command[-1]).write_text(json.dumps({'cases': runner_cases}))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'faults.exe'
            image.write_bytes(build_synthetic_pe32(instructions))
            defaults = diff_unicorn.run_differential_test(
                image, image, entries, vectors_per_fn=1, budget=8)
            self.assertEqual(defaults['functions_skipped'], 5)
            self.assertNotIn('memory_faults', defaults)
            runner_cases = [read, write, *fetches]
            with patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                report = diff_unicorn.run_differential_test(
                    image, image, entries, vectors_per_fn=1, budget=8, compare_memory_faults=True)
                self.assertEqual(report['vectors_tested'], 0)
                self.assertEqual(report['functions_skipped'], 1)
                self.assertEqual(report['memory_faults'],
                                 {'matched': 4, 'failed': 0, 'untranslated': 0, 'failures': []})
                self.assertEqual([row['oracle_skipped'] for row in report['function_results']], [0, 0, 0, 0, 1])

                runner_cases = [dict(read, fault_kind='untranslated'),
                                dict(write, eip=0, fault_address=0, fault_access='read'), *fetches]
                report = diff_unicorn.run_differential_test(
                    image, image, entries, vectors_per_fn=1, budget=8, compare_memory_faults=True)
                faults = report['memory_faults']
                self.assertEqual((faults['matched'], faults['failed'], faults['untranslated']), (2, 1, 1))
                self.assertEqual(faults['failures'][0]['diffs'], [
                    "fault_access: uc='write' w2w='read'",
                    f'fault_address: uc={base} w2w=0',
                    f'eip: uc={entries[1]} w2w=0',
                ])

    def test_arithmetic_status_is_opt_in_and_independent_of_returned_data(self) -> None:
        entry = 0x401000
        observed = {'ok': True, 'entry': entry, 'eip': diff_unicorn.SENTINEL, 'regs': [0] * 8,
                    'flags': 0, 'xmm': ['00' * 16] * 8, 'st': [''] * 8, 'dumps': [],
                    'mxcsr': 0x1fa0, 'fsw': 0x3820}
        runner_cases = [dict(observed, fsw=0x3c20), dict(observed, mxcsr=0x1fa2),
                        {k: v for k, v in observed.items() if k != 'fsw'}]

        def run_fixture(command, **_kwargs):
            Path(command[-1]).write_text(json.dumps({'cases': runner_cases}))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'fixture.exe'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                    patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                oracle.return_value.run_vector.return_value = observed
                defaults = diff_unicorn.run_differential_test(image, image, [entry])
                self.assertNotIn('arithmetic_status', defaults)
                report = diff_unicorn.run_differential_test(image, image, [entry],
                                                           compare_arithmetic_status=True)
        self.assertEqual((report['passed'], report['failed']), (3, 0))
        status = report['arithmetic_status']
        self.assertEqual(status['totals'], {'matched': 1, 'different': 1, 'unavailable': 1})
        self.assertEqual(report['function_results'][0]['arithmetic_status'], status['totals'])
        self.assertEqual(status['observations'][0]['case_index'], 1)
        self.assertEqual(status['observations'][0]['observations'], [
            {'field': 'mxcsr', 'state': 'different', 'mask': 0xffff, 'unicorn': 0x1fa0, 'win2win': 0x1fa2},
        ])
        self.assertEqual(status['observations'][1]['observations'][0]['field'], 'fsw')

    def test_stub_trace_compares_order_arguments_and_availability(self) -> None:
        entry = 0x401000
        first = {'target': 0x401040, 'return_address': 0x401010, 'esp': 0x28007ff4,
                 'ecx': 7, 'edx': 9, 'args': [42, 3]}
        second = dict(first, target=0x401050, args=[])
        returned = {'ok': True, 'entry': entry, 'eip': diff_unicorn.SENTINEL,
                    'regs': [0] * 8, 'flags': 0, 'xmm': ['00' * 16] * 8, 'dumps': []}
        observed = dict(returned, stub_calls=[first, second])
        runner_cases = [
            observed,
            dict(returned, stub_calls=[dict(first, args=[43, 3]), second]),
            dict(returned, stub_calls=[second, first]),
            dict(returned, stub_calls=[first]),
            returned,
            dict(returned, stub_calls=[dict(first, ecx=True), second]),
        ]

        def run_fixture(command, **_kwargs):
            spec = Path(command[-2]).read_text()
            self.assertEqual(spec.count('stub 0x00401040 0x00000011 0 2'), len(runner_cases))
            self.assertEqual(spec.count('stub 0x00401050 0x00000022 0 0'), len(runner_cases))
            Path(command[-1]).write_text(json.dumps({'cases': runner_cases}))
            return subprocess.CompletedProcess(command, 0)

        self.assertEqual(diff_unicorn.parse_stub('0x401040=0x11'), (0x401040, 0x11, 0))
        self.assertEqual(diff_unicorn.parse_stub('0x401040=0x11:2'), (0x401040, 0x11, 2))
        traced = [diff_unicorn.parse_stub(text) for text in ('0x401040=0x11:0:2', '0x401050=0x22:0:0')]
        with self.assertRaisesRegex(argparse.ArgumentTypeError, 'word counts'):
            diff_unicorn.parse_stub('0x401040=0x11:0:65')
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'calls.exe'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                    patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                oracle.return_value.run_vector.return_value = observed
                report = diff_unicorn.run_differential_test(
                    image, image, [entry], vectors_per_fn=len(runner_cases), stubs=traced)
        self.assertEqual((report['passed'], report['failed']), (6, 0))
        traces = report['stub_calls']
        self.assertEqual(traces['totals'], {'matched': 1, 'different': 3, 'unavailable': 2, 'matched_calls': 2})
        self.assertEqual(report['function_results'][0]['stub_calls'], traces['totals'])
        self.assertEqual([item.get('field') for item in traces['observations']],
                         ['args', 'target', 'count', None, None])
        self.assertEqual(traces['observations'][0]['call_index'], 0)

    @unittest.skipUnless(diff_unicorn.Uc is not None, 'unicorn package not installed')
    def test_oracle_captures_cdecl_and_stdcall_stack_arguments(self) -> None:
        import random

        # mov ecx,7; mov edx,9; push 3; push 42; call first; add esp,8;
        # push 85; call second; ret. Only second pops its arguments.
        code = bytes.fromhex('b907000000 ba09000000 6a03 6a2a e82d000000 83c408 6a55 e833000000 c3')
        code = code.ljust(0x40, b'\xcc') + b'\xc3'
        code = code.ljust(0x50, b'\xcc') + bytes.fromhex('c20400')
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'calls.exe'
            image.write_bytes(build_synthetic_pe32(code))
            oracle = diff_unicorn.UnicornOracle([diff_unicorn.parse_pe32_mapped(image)])
            vec = diff_unicorn.build_vector(random.Random(42), 0x401000, 40, pointer_mode=False)
            vec['stubs'] = [(0x401040, 17, 0, 2), (0x401050, 34, 1, 1)]
            result = oracle.run_vector(vec)
            self.assertTrue(result['ok'], result)
            self.assertEqual(result['regs'][4], diff_unicorn.STACK_INIT_ESP + 4)
            self.assertEqual(result['regs'][0], 34)
            self.assertEqual(result['stub_calls'], [
                {'target': 0x401040, 'return_address': 0x401013, 'esp': diff_unicorn.STACK_INIT_ESP - 12,
                 'ecx': 7, 'edx': 9, 'args': [42, 3]},
                {'target': 0x401050, 'return_address': 0x40101d, 'esp': diff_unicorn.STACK_INIT_ESP - 8,
                 'ecx': 7, 'edx': 9, 'args': [85]},
            ])
            vec['stubs'] = [(0x401040, 17, 0), (0x401050, 34, 1)]
            self.assertEqual(oracle.run_vector(vec)['stub_calls'], [])

    def test_optional_fallback_accounts_for_attempts_and_retired_instructions(self) -> None:
        entry = 0x401000
        fault = {'ok': False, 'entry': entry, 'eip': entry,
                 'fault_kind': 'memory', 'fault_address': 0x402000, 'fault_access': 'execute'}
        results = [dict(fault, fallback_attempts=1, fallback_interpreted_instructions=0)]

        def run_fixture(command, **_kwargs):
            self.assertIn('--fallback-interpreter', command)
            Path(command[-1]).write_text(json.dumps({'cases': results}))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'fixture.exe'
            image.write_bytes(build_synthetic_pe32(b'\xc3'))
            with patch.object(diff_unicorn, 'UnicornOracle') as oracle, \
                    patch.object(diff_unicorn.subprocess, 'run', side_effect=run_fixture):
                oracle.return_value.run_vector.return_value = fault
                report = diff_unicorn.run_differential_test(
                    image, image, [entry], vectors_per_fn=1, compare_memory_faults=True,
                    fallback_interpreter=True)
                self.assertEqual(report['memory_faults']['matched'], 1)
                self.assertEqual(report['fallback_dispatch'], {'attempted_vectors': 1, 'retired_instructions': 0})
                self.assertEqual(report['function_results'][0]['fallback_dispatch'], report['fallback_dispatch'])
                results[0].pop('fallback_attempts')
                with self.assertRaisesRegex(RuntimeError, 'missing or invalid fallback dispatch counts'):
                    diff_unicorn.run_differential_test(
                        image, image, [entry], vectors_per_fn=1, compare_memory_faults=True,
                        fallback_interpreter=True)

    @unittest.skipUnless(diff_unicorn.Uc is not None, 'unicorn package not installed')
    def test_split_fetch_reports_instruction_start_and_missing_byte(self) -> None:
        import random

        base = 0x400000
        entry = base + 0xffe
        boundary = base + 0x1000
        executable = diff_unicorn.UC_PROT_READ | diff_unicorn.UC_PROT_EXEC
        for next_page_prot in (None, diff_unicorn.UC_PROT_READ, executable):
            with self.subTest(next_page_prot=next_page_prot):
                contents = b'\xcc' * 0xffe + bytes.fromhex('b82a')
                protections = [executable]
                if next_page_prot is not None:
                    contents += bytes.fromhex('000000c3').ljust(0x1000, b'\xcc')
                    protections.append(next_page_prot)
                oracle = diff_unicorn.UnicornOracle(
                    [(base, len(contents), contents, protections)], track_memory_faults=True)
                vector = diff_unicorn.build_vector(random.Random(42), entry, 8, pointer_mode=True)
                result = oracle.run_vector(vector)
                if next_page_prot == executable:
                    self.assertTrue(result['ok'])
                    self.assertEqual(result['regs'][0], 42)
                else:
                    self.assertEqual((result['eip'], result['fault_address'], result['fault_access']),
                                     (entry, boundary, 'execute'))

    @unittest.skipUnless(diff_unicorn.Uc is not None, 'unicorn package not installed')
    def test_unicorn_oracle_runs_arithmetic_and_sse(self) -> None:
        # 0x401000:
        #   03 c2              add eax, edx
        #   33 c3              xor eax, ebx
        #   89 41 04           mov [ecx+4], eax
        #   f3 0f 6f 01        movdqu xmm0, [ecx]
        #   66 0f fe c1        paddd xmm0, xmm1
        #   f3 0f 7f 07        movdqu [edi], xmm0
        #   c3                 ret
        code = bytes([
            0x03, 0xC2,
            0x33, 0xC3,
            0x89, 0x41, 0x04,
            0xF3, 0x0F, 0x6F, 0x01,
            0x66, 0x0F, 0xFE, 0xC1,
            0xF3, 0x0F, 0x7F, 0x07,
            0xC3,
        ])
        pe_bytes = build_synthetic_pe32(code)
        with tempfile.TemporaryDirectory() as tmp:
            pe_path = Path(tmp) / 'leaf.exe'
            pe_path.write_bytes(pe_bytes)
            base, size, mapped, prots = diff_unicorn.parse_pe32_mapped(pe_path)
            oracle = diff_unicorn.UnicornOracle([(base, size, mapped, prots)])
            import random
            vec = diff_unicorn.build_vector(random.Random(42), 0x401000, 1000, pointer_mode=True)
            res = oracle.run_vector(vec)
            self.assertTrue(res['ok'], res)
            expected_eax = ((vec['regs'][0] + vec['regs'][2]) ^ vec['regs'][3]) & 0xFFFFFFFF
            self.assertEqual(res['regs'][0], expected_eax)
            self.assertIn('st', res)
            self.assertEqual(len(res['st']), 8)


if __name__ == '__main__':
    unittest.main()
