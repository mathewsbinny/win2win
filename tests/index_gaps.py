from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import index_gaps


class IndexGapsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_aggregates_missing_imports_forms_and_dynamic_lookups(self):
        imports_a = {
            'schema': 'win2win.imports.v1',
            'input_sha256': 'a' * 64,
            'imports': [
                {'dll': 'KERNEL32.dll', 'symbol': 'CreateFileA', 'support': 'function'},
                {'dll': 'D3D9.dll', 'symbol': 'Direct3DCreate9Ex', 'support': 'missing'},
                {'dll': 'binkw32.dll', 'symbol': '_BinkOpen@8', 'support': 'missing'},
            ],
            'delay_imports': [
                {'dll': 'd3d9.dll', 'symbol': 'Direct3DCreate9Ex', 'support': 'missing'},
            ],
            'modules': [
                {
                    'name': 'helper.dll',
                    'imports': [{'dll': 'USER32.dll', 'symbol': 'MissingGuiApi', 'support': 'missing'}],
                    'delay_imports': [],
                }
            ],
        }
        imports_b = {
            'schema': 'win2win.imports.v1',
            'input_sha256': 'b' * 64,
            'imports': [
                {'dll': 'd3d9.dll', 'symbol': 'Direct3DCreate9Ex', 'support': 'missing'},
            ],
            'delay_imports': [],
        }
        coverage_a = {
            'schema': 'win2win.coverage.v1',
            'admitted_instructions': 100,
            'supported_instruction_forms': 95,
            'budget_exhausted': True,
            'unsupported_forms': [
                {
                    'form': 'psadbw mm, mm',
                    'reason': 'unsupported MMX operation',
                    'count': 5,
                    'sites': [{'address': 0x00401234, 'text': 'psadbw mm0, mm1', 'bytes': '0ff6c1'}],
                }
            ],
        }
        trace = {
            'schema': 'win2win.local-trace.v1',
            'images': [],
            'indirect_targets': [],
            'export_lookups': [
                {'module': 'd3d9.dll', 'symbol': 'Direct3DCreate9Ex', 'resolver': 'GetProcAddress'},
            ],
        }
        run_report = {
            'process': {
                'dynamic_lookups': [
                    {'dll': 'kernel32.dll', 'symbol': 'IsDebuggerPresent', 'status': 'resolved'},
                    {'dll': 'dinput8.dll', 'symbol': 'DirectInput8Create', 'status': 'missing-bridge'},
                ]
            }
        }

        missing = (
            index_gaps.collect_missing_imports(imports_a, 'game.exe')
            + index_gaps.collect_missing_imports(imports_b, 'tool.exe')
        )
        cov_summary, forms = index_gaps.collect_unsupported_forms(coverage_a, 'game.exe')
        lookups = (
            index_gaps.collect_dynamic_lookups_from_trace(trace, 'run.trace.json')
            + index_gaps.collect_dynamic_lookups_from_run_report(run_report, 'latest.json')
        )
        index = index_gaps.build_gap_index(
            [{'name': 'game.exe', 'missing_imports': 3, **cov_summary}],
            missing,
            forms,
            lookups,
        )

        self.assertEqual(index['schema'], 'win2win.gap-index.v1')
        self.assertEqual(index['summary']['unique_missing_imports'], 3)
        self.assertEqual(index['summary']['unique_unsupported_forms'], 1)
        self.assertEqual(index['summary']['unique_dynamic_lookups'], 2)
        # Direct3DCreate9Ex appears in both game.exe and tool.exe, so it must rank first.
        top_import = index['missing_imports'][0]
        self.assertEqual(top_import['symbol'], 'Direct3DCreate9Ex')
        self.assertEqual(top_import['targets'], ['game.exe', 'tool.exe'])
        self.assertEqual(top_import['slots'], 3)
        self.assertEqual(top_import['kinds'], ['delay_import', 'import'])

        markdown = index_gaps.render_markdown(index)
        self.assertIn('Direct3DCreate9Ex', markdown)
        self.assertIn('psadbw mm, mm', markdown)
        self.assertIn('0x00401234', markdown)
        self.assertIn('DirectInput8Create', markdown)
        self.assertNotIn('IsDebuggerPresent', markdown)

    def test_rejects_unknown_schemas(self):
        with self.assertRaisesRegex(ValueError, 'imports report schema'):
            index_gaps.collect_missing_imports({'schema': 'wrong'}, 'x.exe')
        with self.assertRaisesRegex(ValueError, 'coverage report schema'):
            index_gaps.collect_unsupported_forms({'schema': 'wrong'}, 'x.exe')
        with self.assertRaisesRegex(ValueError, 'local trace schema'):
            index_gaps.collect_dynamic_lookups_from_trace({'schema': 'wrong'}, 't.json')


if __name__ == '__main__':
    unittest.main()
