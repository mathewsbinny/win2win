from __future__ import annotations

from pathlib import Path
import struct
import sys
import tempfile
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_function_index as indexer
import compare_opfor_inventory as opfor
import run_ghidra_mod_map as headless
import compile_trace_profile as trace_profile
import export_mod_map as exporter
import semantic_rtti


def pe32(base: int = 0x400000, size: int = 0x4000) -> bytes:
    data = bytearray(0x200); data[:2] = b'MZ'; struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'; struct.pack_into('<H', data, 0x94, 0xe0)
    struct.pack_into('<H', data, 0x98, 0x10b)
    struct.pack_into('<I', data, 0x98 + 28, base); struct.pack_into('<I', data, 0x98 + 56, size)
    return bytes(data)


class FunctionIndexTests(unittest.TestCase):
    def test_merges_cfg_coverage_and_relocated_trace(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'game.exe'; image.write_bytes(pe32())
            sha = trace_profile.file_sha256(image)
            cfg = {'schema': 'win2win.cfg.v1', 'roots': [0x401000],
                   'function_candidates': [0x401000, 0x401020],
                   'instructions': [{'address': 0x401000, 'size': 2},
                                    {'address': 0x401002, 'size': 1}],
                   'edges': [{'from': 0x401002, 'to': 0x401020, 'kind': 'call_direct'}]}
            coverage = {'schema': 'win2win.coverage.v1', 'unsupported_forms': [
                {'form': 'bad r32', 'reason': 'unsupported',
                 'sites': [{'address': 0x401002}]}]}
            trace = {'schema': 'win2win.local-trace.v1', 'images': [
                {'sha256': sha, 'image_base': 0x700000, 'image_size': 0x4000}],
                'indirect_targets': [{'image_sha256': sha, 'target_rva': 0x1020,
                                      'kind': 'indirect-call', 'count': 7}]}
            result = indexer.build_index(image, cfg, coverage, trace)
            self.assertEqual(result['functions'][0]['translation_status'], 'unsupported-instruction')
            second = result['functions'][1]
            self.assertEqual((second['preferred_va'], second['rva'], second['trace_hits']),
                             (0x401020, 0x1020, 7))
            self.assertEqual(second['callers'], [0x401002])
            self.assertEqual(second['translation_status'], 'candidate-only')

    def test_keeps_trace_only_interior_entry_out_of_function_boundaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'game.exe'; image.write_bytes(pe32())
            sha = trace_profile.file_sha256(image)
            cfg = {'schema': 'win2win.cfg.v1', 'roots': [0x401000],
                   'function_candidates': [0x401000],
                   'instructions': [{'address': 0x401000, 'size': 2},
                                    {'address': 0x401002, 'size': 2}], 'edges': []}
            trace = {'schema': 'win2win.local-trace.v1',
                     'images': [{'sha256': sha}],
                     'indirect_targets': [{'image_sha256': sha, 'target_rva': 0x1002,
                                           'kind': 'indirect-jump', 'count': 3}]}
            result = indexer.build_index(image, cfg, trace=trace)
            self.assertEqual(result['function_count'], 1)
            self.assertEqual(result['functions'][0]['admitted_instructions'], 2)
            self.assertEqual(result['trace_entries'][0]['preferred_va'], 0x401002)
            self.assertEqual(result['trace_entries'][0]['classification'],
                             'trace-entry-not-static-function')

    def test_filters_candidates_and_instructions_from_other_image_ranges(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'game.exe'; image.write_bytes(pe32())
            cfg = {'schema': 'win2win.cfg.v1', 'roots': [],
                   'function_candidates': [0x401000, 0x10001000],
                   'instructions': [{'address': 0x401000, 'size': 1},
                                    {'address': 0x10001000, 'size': 1}], 'edges': []}
            result = indexer.build_index(image, cfg)
            self.assertEqual([row['preferred_va'] for row in result['functions']], [0x401000])

    def test_reports_trace_entry_even_without_static_function_candidates(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'game.exe'; image.write_bytes(pe32())
            sha = trace_profile.file_sha256(image)
            cfg = {'schema': 'win2win.cfg.v1', 'roots': [], 'function_candidates': [],
                   'instructions': [{'address': 0x401002, 'size': 2}], 'edges': []}
            trace = {'schema': 'win2win.local-trace.v1', 'images': [{'sha256': sha}],
                     'indirect_targets': [{'image_sha256': sha, 'target_rva': 0x1002,
                                           'kind': 'indirect-jump'}]}
            result = indexer.build_index(image, cfg, trace=trace)
            self.assertEqual(result['function_count'], 0)
            self.assertEqual(result['trace_entry_count'], 1)

    def test_rebases_coverage_sites_from_loader_base_to_preferred_base(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'game.exe'; image.write_bytes(pe32(0x18000000, 0x4000))
            sha = trace_profile.file_sha256(image)
            cfg = {'schema': 'win2win.cfg.v1', 'roots': [0x18001000],
                   'function_candidates': [0x18001000],
                   'instructions': [{'address': 0x18001000, 'size': 1}], 'edges': []}
            coverage = {'schema': 'win2win.coverage.v1',
                        'images': [{'input_sha256': sha, 'base': 0x08000000, 'size': 0x4000}],
                        'unsupported_forms': [{'form': 'bad', 'reason': 'unsupported',
                                               'sites': [{'address': 0x08001000}]}]}
            result = indexer.build_index(image, cfg, coverage)
            self.assertEqual(result['functions'][0]['translation_status'],
                             'unsupported-instruction')
            self.assertEqual(result['functions'][0]['blocking_forms'][0]['address'],
                             0x18001000)

    def test_reconstructs_msvc_rtti_vtable_and_semantic_owners(self):
        # Build a minimal 2-section PE32 (.text at RVA 0x1000, .rdata at RVA 0x2000)
        # containing a real 32-bit MSVC TypeDescriptor + CompleteObjectLocator + vftable.
        base = 0x400000
        data = bytearray(0x600)
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 0x3C, 0x80)
        data[0x80:0x84] = b'PE\0\0'
        struct.pack_into('<H', data, 0x80 + 6, 2)       # 2 sections
        struct.pack_into('<H', data, 0x80 + 20, 0xE0)   # OptionalHeader size
        opt = 0x80 + 24
        struct.pack_into('<H', data, opt, 0x10B)        # PE32
        struct.pack_into('<I', data, opt + 28, base)
        struct.pack_into('<I', data, opt + 56, 0x3000)
        sec = opt + 0xE0
        # Section 0: .text (RVA 0x1000, raw 0x200, size 0x200, executable)
        data[sec:sec + 5] = b'.text'
        struct.pack_into('<IIII', data, sec + 8, 0x200, 0x1000, 0x200, 0x200)
        struct.pack_into('<I', data, sec + 36, 0x60000020)
        # Section 1: .rdata (RVA 0x2000, raw 0x400, size 0x200, read-only)
        sec1 = sec + 40
        data[sec1:sec1 + 6] = b'.rdata'
        struct.pack_into('<IIII', data, sec1 + 8, 0x200, 0x2000, 0x200, 0x400)
        struct.pack_into('<I', data, sec1 + 36, 0x40000040)
        # .rdata layout at VA 0x402000 (file offset 0x400):
        #   +0x00: TypeDescriptor { pVFTable=0, spare=0, ".?AVClientSoldier@dice@@\0" }
        #   +0x40: RTTIClassHierarchyDescriptor { sig=0, attr=0, numBases=0, pBaseArray=0 }
        #   +0x60: RTTICompleteObjectLocator { sig=0, off=0, cdOff=0, pTD=0x402000, pCHD=0x402040 }
        #   +0x80: vftable[-1] = 0x402060 (locator), vftable[0] = 0x401010, vftable[1] = 0x401030
        td_name = b'.?AVClientSoldier@dice@@\0'
        data[0x408:0x408 + len(td_name)] = td_name
        struct.pack_into('<IIIII', data, 0x460, 0, 0, 0, base + 0x2000, base + 0x2040)
        struct.pack_into('<III', data, 0x480, base + 0x2060, base + 0x1010, base + 0x1030)

        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'rtti_game.exe'
            image.write_bytes(bytes(data))
            rtti = semantic_rtti.scan_msvc_rtti(image)
            self.assertEqual(rtti['vtable_count'], 1)
            vt = rtti['vtables'][0]
            self.assertEqual(vt['class_name'], 'dice::ClientSoldier')
            self.assertEqual(vt['namespace'], 'dice')
            self.assertEqual([m['preferred_va'] for m in vt['methods']], [0x401010, 0x401030])

            cfg = {'schema': 'win2win.cfg.v1', 'roots': [0x401010],
                   'function_candidates': [0x401010],
                   'instructions': [{'address': 0x401010, 'size': 1}], 'edges': []}
            idx = indexer.build_index(image, cfg, include_rtti=True)
            self.assertEqual(idx['rtti_vtable_count'], 1)
            by_va = {row['preferred_va']: row for row in idx['functions']}
            self.assertIn('rtti', by_va[0x401010]['sources'])
            self.assertEqual(by_va[0x401010]['semantic_owners'][0]['class_name'], 'dice::ClientSoldier')
            self.assertEqual(by_va[0x401030]['semantic_owners'][0]['slot'], 1)

    def test_string_xref_attribution(self) -> None:
        base = 0x400000
        data = bytearray(0x600)
        data[0:2] = b'MZ'
        struct.pack_into('<I', data, 0x3C, 0x80)
        data[0x80:0x84] = b'PE\0\0'
        struct.pack_into('<H', data, 0x86, 2)
        struct.pack_into('<H', data, 0x94, 0xE0)
        struct.pack_into('<H', data, 0x98, 0x10B)
        struct.pack_into('<I', data, 0x98 + 28, base)
        struct.pack_into('<I', data, 0x98 + 56, 0x3000)
        sec = 0x98 + 0xE0
        data[sec:sec + 5] = b'.text'
        struct.pack_into('<IIII', data, sec + 8, 0x200, 0x1000, 0x200, 0x200)
        struct.pack_into('<I', data, sec + 36, 0x60000020)
        sec2 = sec + 40
        data[sec2:sec2 + 6] = b'.rdata'
        struct.pack_into('<IIII', data, sec2 + 8, 0x200, 0x2000, 0x200, 0x400)
        struct.pack_into('<I', data, sec2 + 36, 0x40000040)
        # .rdata @ 0x402000 (file 0x400): "WeaponFiring::fire\0" and "game/ClientSoldier.cpp\0"
        s1 = b'WeaponFiring::fire\0'
        s2 = b'game/ClientSoldier.cpp\0'
        data[0x400:0x400 + len(s1)] = s1
        data[0x440:0x440 + len(s2)] = s2
        # fn1 @ 0x401010: push s1; push s2; ret
        data[0x210] = 0x68
        struct.pack_into('<I', data, 0x211, base + 0x2000)
        data[0x215] = 0x68
        struct.pack_into('<I', data, 0x216, base + 0x2040)
        data[0x21A] = 0xC3
        # fn2 @ 0x401020 (unnamed, between fn1 and fn3): ret
        data[0x220] = 0xC3
        # fn3 @ 0x401030: push s2; ret
        data[0x230] = 0x68
        struct.pack_into('<I', data, 0x231, base + 0x2040)
        data[0x235] = 0xC3
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / 'str_game.exe'
            image.write_bytes(bytes(data))
            cfg = {'schema': 'win2win.cfg.v1', 'roots': [0x401010, 0x401020, 0x401030],
                   'function_candidates': [0x401010, 0x401020, 0x401030],
                   'instructions': [
                       {'address': 0x401010, 'size': 5}, {'address': 0x401015, 'size': 5}, {'address': 0x40101A, 'size': 1},
                       {'address': 0x401020, 'size': 1},
                       {'address': 0x401030, 'size': 5}, {'address': 0x401035, 'size': 1},
                   ], 'edges': []}
            idx = indexer.build_index(image, cfg, include_strings=True)
            self.assertEqual(idx['string_attributed_function_count'], 2)
            self.assertEqual(idx['source_file_attributed_count'], 3)
            self.assertEqual(idx['translation_unit_count'], 1)
            by_va = {row['preferred_va']: row for row in idx['functions']}
            self.assertEqual(by_va[0x401010]['referenced_strings'], ['WeaponFiring::fire', 'game/ClientSoldier.cpp'])
            self.assertIn('Gameplay', by_va[0x401010]['inferred_subsystems'])
            self.assertEqual(by_va[0x401010]['source_file'], 'game/ClientSoldier.cpp')
            self.assertEqual(by_va[0x401010]['source_file_evidence'], 'direct')
            self.assertEqual(by_va[0x401020]['source_file'], 'game/ClientSoldier.cpp')
            self.assertEqual(by_va[0x401020]['source_file_evidence'], 'interpolated')
            self.assertEqual(by_va[0x401030]['source_file_evidence'], 'direct')

            # Section-boundary guard & majority-vote check
            votes_xrefs = {
                0x401000: {'strings': ['helper.cpp', 'main.cpp'], 'source_file_votes': {'helper.cpp': 1, 'main.cpp': 3}},
                0x402000: {'strings': ['main.cpp'], 'source_file_votes': {'main.cpp': 1}},
            }
            attr, _units = semantic_rtti.interpolate_source_files(
                [0x401000, 0x401500, 0x402000],
                votes_xrefs,
                section_ranges=[(0x401000, 0x401800), (0x402000, 0x402800)],
            )
            self.assertEqual(attr[0x401000]['source_file'], 'main.cpp')
            self.assertNotIn(0x401500, attr)  # must NOT interpolate across executable sections


class ModMapTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.image = Path(directory.name) / 'game.exe'
        data = bytearray(pe32()) + bytes(0x200)
        struct.pack_into('<H', data, 0x86, 1)
        section = 0x178
        data[section:section + 8] = b'.text\0\0\0'
        struct.pack_into('<IIII', data, section + 8, 0x200, 0x1000, 0x200, 0x200)
        data[0x200:0x202] = b'\x90\xc3'
        self.image.write_bytes(data)
        self.sha = trace_profile.file_sha256(self.image)
        self.cfg = {
            'schema': 'win2win.cfg.v1', 'budget_exhausted': True, 'whole_program_complete': False,
            'image': {'machine': 'i386', 'image_base': 0x400000, 'image_size': 0x4000,
                      'imports': [{'dll': 'x.dll', 'name': None, 'ordinal': 9, 'iat': 0x402008}]},
            'roots': [0x401000], 'function_candidates': [0x401000, 0x401030],
            'instructions': [{'address': 0x401000, 'size': 1, 'bytes': '90'},
                             {'address': 0x401001, 'size': 1, 'bytes': 'c3'}],
            'edges': [{'from': 0x401000, 'to': 0x401030, 'kind': 'call_direct'},
                      {'from': 0x401000, 'to': 0x401001, 'kind': 'call_continuation'},
                      {'from': 0x401001, 'to': None, 'kind': 'jump_indirect'}],
        }

    def test_exports_rvas_with_separate_symbol_and_coverage_evidence(self):
        symbols = {'schema': 'win2win.mod-symbols.v1', 'image_sha256': self.sha, 'symbols': [
            {'rva': 0x2000, 'kind': 'data', 'name': 'Settings', 'type': 'int[4]', 'evidence': 'review'},
            {'rva': 0x1000, 'kind': 'function', 'name': 'ReadSetting', 'calling_convention': '__cdecl',
             'evidence': 'call site review'},
        ]}
        coverage = {'schema': 'win2win.coverage.v1', 'unsupported_forms': [
            {'form': 'blocked', 'reason': 'unsupported', 'sites': [{'address': 0x401000}]}]}
        result = exporter.build_mod_map(self.image, self.cfg, coverage, symbols=symbols)
        self.assertEqual(result['image']['sha256'], self.sha)
        self.assertTrue(result['analysis']['budget_exhausted'])
        self.assertEqual([row['rva'] for row in result['functions']], [0x1000, 0x1030])
        self.assertEqual(result['functions'][0]['blocking_forms'][0]['rva'], 0x1000)
        self.assertEqual(result['functions'][1]['translation_status'], 'candidate-only')
        self.assertEqual(result['imports'][0]['iat_rva'], 0x2008)
        self.assertEqual(result['imports'][0]['ordinal'], 9)
        self.assertEqual([row['target_rva'] for row in result['transfers']], [0x1030, None])
        self.assertEqual([row['kind'] for row in result['symbols']], ['function', 'data'])

    def test_rejects_cfg_from_same_layout_with_different_instruction_bytes(self):
        self.cfg['instructions'][0]['bytes'] = 'cc'
        with self.assertRaisesRegex(ValueError, 'instruction bytes do not match'):
            exporter.build_mod_map(self.image, self.cfg)

    def test_rejects_mismatched_symbols_and_duplicate_rvas(self):
        symbols = {'schema': 'win2win.mod-symbols.v1', 'image_sha256': '0' * 64, 'symbols': []}
        with self.assertRaisesRegex(ValueError, 'different image SHA-256'):
            exporter.build_mod_map(self.image, self.cfg, symbols=symbols)
        symbols['image_sha256'] = self.sha
        symbols['symbols'] = [{'rva': 0x1000, 'kind': 'function', 'name': 'f', 'evidence': 'review'}] * 2
        with self.assertRaisesRegex(ValueError, 'duplicated'):
            exporter.build_mod_map(self.image, self.cfg, symbols=symbols)


class ModMapWorkflowTests(unittest.TestCase):
    def test_headless_requires_receipt_even_if_ghidra_exits_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            launcher = root / 'headless.exe'
            launcher.touch()
            with patch.object(headless.subprocess, 'run', return_value=CompletedProcess([], 0)):
                with self.assertRaisesRegex(ValueError, 'did not complete'):
                    headless.run_headless(launcher, root, 'Test', 'game.exe', 'export', ['out.json'])

            def complete(command, *, check):
                receipt = Path(command[command.index('status-file') + 1])
                self.assertEqual(receipt.parent.parent, root.resolve())
                receipt.write_text('export\n', encoding='utf-8')
                return CompletedProcess(command, 0)

            with patch.object(headless.subprocess, 'run', side_effect=complete):
                headless.run_headless(launcher, root, 'Test', 'game.exe', 'export', ['out.json'])

    def test_opfor_comparison_matches_rvas_and_reports_abi_conflicts(self):
        sha = 'a' * 64
        mod_map = {'schema': 'win2win.mod-map.v1', 'image': {
            'machine': 'i386', 'sha256': sha, 'preferred_base': 0x400000, 'size': 0x4000},
            'functions': [{'rva': 0x1000, 'translation_status': 'admitted'}], 'symbols': [
                {'rva': rva, 'kind': 'function', 'name': 'Original', 'evidence': 'review',
                 'calling_convention': '__cdecl'} for rva in (0x1000, 0x1010)]}
        inventory = {'schema': 'opfor.detour-inventory.v1', 'image_sha256': sha,
                     'preferred_base': 0x400000, 'skipped': 1, 'sites': [
                         {'rva': rva, 'abi': abi, 'detour': 'opfor_shim', 'source': 'ui.rs',
                          'verification': {'return_cleanup': 'match'}}
                         for rva, abi in ((0x1000, 'C'), (0x1010, 'system'), (0x1020, 'cdecl'))]}
        result = opfor.compare_inventory(mod_map, inventory)
        self.assertEqual(result['counts'], {'abi-match': 1, 'abi-conflict': 1, 'unreviewed': 1})
        first = result['sites'][0]
        self.assertEqual(first['candidate_status'], 'admitted')
        self.assertEqual(first['detour'], 'opfor_shim')
        self.assertEqual(first['reviewed_symbol']['name'], 'Original')
        inventory['image_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'same image SHA-256'):
            opfor.compare_inventory(mod_map, inventory)


if __name__ == '__main__':
    unittest.main()
