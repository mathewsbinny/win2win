"""Exercise the measurement guards without building a generated program."""

from argparse import Namespace
import json
from pathlib import Path
import sys
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from compile_trace_profile import file_sha256
from measure_seed_refresh import generated_build_actions
from measure_warm_compilers import (check_generated_optimization, check_warm_actions, measure,
                                    protected_artifacts, qualify_fixture, resolve_objects)


class WarmCompilerMeasurementTests(unittest.TestCase):
    def test_rejects_different_rebuild_actions(self):
        compile_action = "[1/2] Building CXX object CMakeFiles\\recompiled_program.dir\\main.cpp.obj"
        link_action = '[2/2] Linking CXX executable "fixture Recompiled.exe"'
        expected_objects = ["CMakeFiles/recompiled_program.dir/main.cpp.obj"]
        expected_links = ['CXX executable "fixture Recompiled.exe"']
        check_warm_actions(generated_build_actions(compile_action+"\n"+link_action),
                           expected_objects, expected_links)
        for extra in ("[3/3] Building CXX object win2win\\CMakeFiles\\runtime.dir\\part.cpp.obj",
                      "[3/3] Building CXX object CMakeFiles\\recompiled_program.dir\\cmake_pch.cxx.obj",
                      "Re-running CMake...", "[3/3] Linking CXX shared library unexpected.dll"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check_warm_actions(generated_build_actions("\n".join((compile_action, link_action, extra))),
                                   expected_objects, expected_links)

    def test_objects_and_protected_artifacts_stay_in_the_scratch_build(self):
        with TemporaryDirectory() as temporary:
            build = Path(temporary)
            target = build / "CMakeFiles/recompiled_program.dir"
            runtime = build / "win2win"
            target.mkdir(parents=True)
            runtime.mkdir()
            generated = target / "generated.cpp.obj"
            library = runtime / "win2win_core.lib"
            pch = target / "cmake_pch.cxx.pch"
            for path in (generated, library, pch):
                path.write_bytes(path.name.encode())
            self.assertEqual(resolve_objects(build, [str(generated.relative_to(build))]), [generated.resolve()])
            with self.assertRaises(ValueError):
                resolve_objects(build, [str(library.relative_to(build))])
            self.assertEqual(len(protected_artifacts(build, target)), 2)
            before = protected_artifacts(build, target)
            pch.write_bytes(b"changed")
            self.assertNotEqual(protected_artifacts(build, target), before)

    def test_clang_override_requires_effective_generated_scope(self):
        generated = "clang-cl /O2 /FoCMakeFiles/recompiled_program.dir/entry.obj /clang:-O2"
        runtime = "clang-cl /O2 /Fowin2win/CMakeFiles/runtime.dir/helper.obj"
        self.assertEqual(check_generated_optimization(generated+"\n"+runtime, "/clang:-O2"), 1)
        for wrong in (runtime+" /clang:-O2", generated+" /O2"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                check_generated_optimization(wrong, "/clang:-O2")

    def test_fixture_qualification_checks_both_linked_runners(self):
        for difference in ("none", "exit", "stdout", "guest_output", "counter", "fallback", "map", "image"):
            with self.subTest(difference=difference), TemporaryDirectory() as temporary:
                root = Path(temporary)
                image = root / "fixture.exe"
                image.write_bytes(b"authored input")
                runners = {name: root / f"{name}.exe" for name in ("msvc", "clang")}
                for name, runner in runners.items():
                    runner.write_bytes(name.encode())

                def run(command, *, cwd, stdout, stderr, timeout):
                    differing = command[0] == str(runners["clang"])
                    self.assertEqual(command[1], str(image))
                    self.assertEqual(command[command.index("--root") + 1], str(cwd))
                    self.assertEqual(command[-3:], ["--budget", "10000", "--allow-write"])
                    stdout.write(b"different" if differing and difference == "stdout" else b"guest stdout")
                    stderr.write(command[0].encode())
                    (cwd / "result.bin").write_bytes(
                        b"different" if differing and difference == "guest_output" else b"guest file")
                    report = Path(command[command.index("--report") + 1])
                    report.write_text(json.dumps({
                        "schema": "win2win.process.v1", "exited": True, "exit_code": 0,
                        "input_sha256": "wrong" if differing and difference == "image" else file_sha256(image),
                        "instruction_map_sha256": "wrong" if differing and difference == "map" else "map",
                        "native_instructions": 5, "guest_instructions": 5,
                        "fallback_interpreted_instructions": int(differing and difference == "fallback"),
                        "api_calls": 1 if differing and difference == "counter" else 0,
                    }), encoding="utf-8")
                    return CompletedProcess(command, 5 if differing and difference == "exit" else 0)

                with patch("measure_warm_compilers.subprocess.run", side_effect=run) as execute:
                    call = [root, runners, image, file_sha256(image), "map", ["--budget", "10000"], Path("result.bin")]
                    if difference == "none":
                        self.assertEqual(qualify_fixture(*call), root / "fixture-qualification.json")
                    else:
                        with self.assertRaisesRegex(ValueError, "fixture qualification failed"):
                            qualify_fixture(*call)
                    self.assertEqual(execute.call_count, 2)
                receipt = json.loads((root / "fixture-qualification.json").read_bytes())
                self.assertEqual(receipt["passed"], difference == "none")
                self.assertEqual(set(receipt["runs"]), set(runners))

    def test_existing_output_is_not_used_for_a_build(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "generated"
            project.mkdir()
            (project / "manifest.json").write_text(json.dumps({"instructions": 1}))
            (project / "CMakeLists.txt").touch()
            active = root / "active-build"
            active.mkdir()
            sentinel = active / "CMakeCache.txt"
            sentinel.write_bytes(b"active build")
            args = Namespace(project=project, win2win_source=root, out=active, cmake="cmake",
                             ninja="ninja", msvc="cl", clang_cl="clang-cl", comparison="toolchains", fixture=None)
            with patch("measure_warm_compilers.tool_path", side_effect=str), patch("measure_warm_compilers.run") as run:
                with self.assertRaises(FileExistsError):
                    measure(args)
                run.assert_not_called()
            self.assertEqual(sentinel.read_bytes(), b"active build")


if __name__ == "__main__":
    unittest.main()
