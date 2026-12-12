from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import dev_loop


class DevLoopTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_content_sync_preserves_unchanged_and_removes_only_owned_files(self):
        staging, destination = self.root / 'staging', self.root / 'project'
        staging.mkdir(); destination.mkdir()
        (staging / 'same.cpp').write_text('same')
        (staging / 'changed.cpp').write_text('new')
        (destination / 'same.cpp').write_text('same')
        (destination / 'changed.cpp').write_text('old')
        (destination / 'stale.cpp').write_text('stale')
        (destination / 'user.txt').write_text('keep')
        (destination / dev_loop.STATE_NAME).write_text(json.dumps({
            'schema': 'win2win.generated-files.v1',
            'files': ['same.cpp', 'changed.cpp', 'stale.cpp']}))
        stamp = (destination / 'same.cpp').stat().st_mtime_ns
        result = dev_loop.sync_generated(staging, destination)
        self.assertEqual(result, {'changed': ['changed.cpp'], 'unchanged': ['same.cpp'], 'removed': ['stale.cpp']})
        self.assertEqual((destination / 'same.cpp').stat().st_mtime_ns, stamp)
        self.assertEqual((destination / 'changed.cpp').read_text(), 'new')
        self.assertFalse((destination / 'stale.cpp').exists())
        self.assertEqual((destination / 'user.txt').read_text(), 'keep')

    def test_profile_is_sha_bound(self):
        executable, profile = self.root / 'input.exe', self.root / 'profile.json'
        executable.write_bytes(b'input')
        digest = hashlib.sha256(b'input').hexdigest()
        profile.write_text(json.dumps({'schema': 'win2win.runtime-profile.v1',
                                       'sha256': digest, 'seeds': [9, 2, 9]}))
        self.assertEqual(dev_loop.profile_seeds(profile, executable), [2, 9])
        profile.write_text(json.dumps({'schema': 'win2win.runtime-profile.v1',
                                       'sha256': '0' * 64, 'seeds': [2]}))
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            dev_loop.profile_seeds(profile, executable)

    def test_generator_policy_flags_are_forwarded_before_extra_arguments(self):
        command = dev_loop.generator_command(
            Path('win2win'), Path('game.exe'), Path('staging'), [Path('helper.dll')],
            [0x20, 0x10], 123, [0x40, 0x40], True, True, ['--name', 'fixture'])
        self.assertEqual(command, [
            'win2win', 'project', 'game.exe', 'staging', '--module', 'helper.dll',
            '--max-instructions', '123', '--trap-unsupported', '--discover-object-tables',
            '--seed', '0x20', '--seed', '0x10', '--hot-block', '0x40',
            '--name', 'fixture'])

    def test_report_summary_is_bounded_and_actionable(self):
        report = {'error': 'untranslated worker instruction',
                  'fault': {'kind': 'untranslated', 'address': 0x1234, 'phase': 'execution',
                            'guest_pc': 0x1234, 'thread_id': 7},
                  'process': {'native_instructions': 99, 'api_calls': 4, 'budget_left': 8,
                              'dynamic_lookups': [{'dll': 'x.dll', 'symbol': 'Y', 'status': 'missing-bridge'}],
                              'recent_transfers': [{'thread_id': n, 'api': f'api{n}', 'completed': True, 'result': n}
                                                   for n in range(8)]}}
        lines = dev_loop.summarize_report(report)
        self.assertLessEqual(len(lines), 10)
        self.assertTrue(any('0x00001234' in line for line in lines))
        self.assertTrue(any('x.dll!Y' in line for line in lines))
        self.assertTrue(any('api7' in line for line in lines))

    def test_build_finds_multi_config_runner(self):
        name = 'recompiled_program.exe' if dev_loop.os.name == 'nt' else 'recompiled_program'
        build = self.root / 'build'; runner = build / 'RelWithDebInfo' / name
        runner.parent.mkdir(parents=True); runner.write_bytes(b'runner')
        with mock.patch.object(dev_loop.subprocess, 'run') as run:
            self.assertEqual(dev_loop.build_project('cmake', build, 'RelWithDebInfo', 3), runner)
        run.assert_called_once()

    def test_reuse_generated_builds_without_generator_or_game_inputs(self):
        project = self.root / 'project'
        project.mkdir()
        (project / 'CMakeLists.txt').write_text('project(fixture)')
        (project / 'manifest.json').write_text('{}')
        build = self.root / 'build'
        argv = ['dev_loop.py', '--project', str(project), '--build', str(build),
                '--reuse-generated', '--skip-run']
        with mock.patch.object(sys, 'argv', argv), \
             mock.patch.object(dev_loop, 'generate') as generate, \
             mock.patch.object(dev_loop, 'configure') as configure, \
             mock.patch.object(dev_loop, 'build_project') as compile_project, \
             mock.patch.object(dev_loop, 'run_program') as run:
            self.assertEqual(dev_loop.main(), 0)
        generate.assert_not_called()
        run.assert_not_called()
        configure.assert_called_once()
        self.assertIsNone(configure.call_args.kwargs['unity_build'])
        compile_project.assert_called_once()

    def test_large_seed_profile_uses_seed_file_and_cleans_up(self):
        executable, profile = self.root / 'input.exe', self.root / 'profile.json'
        project = self.root / 'project'
        executable.write_bytes(b'input')
        digest = hashlib.sha256(b'input').hexdigest()
        seeds = [0x401000 + i * 16 for i in range(dev_loop.INLINE_SEED_LIMIT + 50)]
        profile.write_text(json.dumps({'schema': 'win2win.runtime-profile.v1',
                                       'sha256': digest, 'seeds': seeds}))
        seen_seed_file = []

        def fake_run(command):
            self.assertIn('--seed-file', command)
            self.assertNotIn('--seed', command)
            seed_path = Path(command[command.index('--seed-file') + 1])
            seen_seed_file.append(seed_path)
            lines = seed_path.read_text(encoding='utf-8').splitlines()
            self.assertEqual([int(line, 0) for line in lines], seeds)
            staging = Path(command[3])
            staging.mkdir(parents=True, exist_ok=True)
            (staging / 'main.cpp').write_text('int main() { return 0; }\n', encoding='utf-8')
            return mock.Mock(returncode=0)

        with mock.patch.object(dev_loop.subprocess, 'run', side_effect=fake_run):
            changes = dev_loop.generate(Path('win2win'), executable, profile, project, [], None, [])
        self.assertEqual(changes['changed'], ['main.cpp'])
        self.assertEqual(len(seen_seed_file), 1)
        self.assertFalse(seen_seed_file[0].exists())


if __name__ == '__main__':
    unittest.main()
