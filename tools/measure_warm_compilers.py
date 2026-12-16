"""Measure matched warm rebuilds of an unchanged generated Win2Win C++ project."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import statistics
import subprocess
from time import perf_counter

from compile_trace_profile import file_sha256, write_json_atomic
from measure_seed_refresh import generated_build_actions, rebuilt_source_units


def hashes(root: Path, files) -> dict[str, str]:
    return {path.relative_to(root).as_posix(): file_sha256(path) for path in sorted(files)}


def generated_inputs(project: Path) -> dict[str, str]:
    files = [path for path in project.iterdir() if path.is_file() and (
        path.suffix.lower() in (".cpp", ".hpp", ".h", ".ll")
        or path.name in ("CMakeLists.txt", "manifest.json"))]
    return hashes(project, files)


def protected_artifacts(build: Path, target: Path) -> dict[str, str]:
    runtime = [path for path in (build / "win2win").rglob("*")
               if path.is_file() and path.suffix.lower() in (".obj", ".lib", ".pch")]
    if not runtime:
        raise ValueError(f"no runtime artifacts in {build}")
    return hashes(build, runtime + [path for path in target.glob("cmake_pch.*") if path.is_file()])


def resolve_objects(build: Path, objects: list[str]) -> list[Path]:
    target = (build / "CMakeFiles/recompiled_program.dir").resolve()
    paths = [(build / name).resolve(strict=True) for name in objects]
    if not paths or len(set(paths)) != len(paths):
        raise ValueError("expected a nonempty, unique generated object set")
    if any(not path.is_relative_to(target) or path.suffix.lower() != ".obj"
           or path.name.startswith("cmake_pch") for path in paths):
        raise ValueError("expected only unsharded generated C++ objects")
    return paths


def check_warm_actions(actions: dict, objects: list[str], links: list[str]) -> None:
    if (sorted(actions["cpp_objects"]) != sorted(objects) or actions["links"] != links
            or actions["runtime_objects"] or actions["pch_objects"] or actions["reconfigured"]):
        raise ValueError("warm rebuild did not compile exactly the same generated objects and relink")


def run(log: Path, *command) -> tuple[float, str]:
    with log.open("wb") as stream:
        start = perf_counter()
        status = subprocess.run([str(value) for value in command], stdout=stream,
                                stderr=subprocess.STDOUT).returncode
        seconds = perf_counter() - start
    if status:
        raise RuntimeError(f"command exited with {status}. See {log}")
    return seconds, log.read_text(encoding="utf-8", errors="replace")


def compiler_info(build: Path, compiler_id: str, linker_name: str) -> dict[str, str]:
    descriptor, = (build / "CMakeFiles").glob("*/CMakeCXXCompiler.cmake")
    props = dict(re.findall(r'^set\(CMAKE_CXX_(COMPILER(?:_ID|_VERSION|_LINKER(?:_VERSION)?)) "([^"]+)"\)$',
                            descriptor.read_text(encoding="utf-8"), re.M))
    if (props.get("COMPILER_ID") != compiler_id
            or Path(props.get("COMPILER_LINKER", "")).name.lower() != linker_name):
        raise ValueError(f"expected {compiler_id} with {linker_name} in {build}")
    return props


def check_settings(build: Path, options: dict[str, str]) -> None:
    actual = dict(re.findall(r"^([^#:/\r\n][^:\r\n]*):[^=\r\n]+=(.*)$",
                             (build / "CMakeCache.txt").read_text(encoding="utf-8"), re.M))
    for name, expected in options.items():
        if actual.get(name) != expected:
            raise ValueError(f"{build} has {name}={actual.get(name)!r}, expected {expected!r}")


def check_generated_optimization(commands: str, flag: str) -> int:
    switches = re.compile(r"(?<!\S)(?:/O[0-3s]|/clang:-O[0-3s])(?=\s|$)")
    selected = [line for line in commands.splitlines() if flag in switches.findall(line)]
    if not selected or any("CMakeFiles/recompiled_program.dir/" not in line.replace("\\", "/")
                           or switches.findall(line)[-1] != flag for line in selected):
        raise ValueError(f"optimization {flag} must scope to generated compilation")
    return len(selected)


def tool_path(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise ValueError(f"tool unavailable in the developer environment: {name}")
    return Path(path).resolve().as_posix()


def measure(args):
    project = args.project.resolve(strict=True)
    source = args.win2win_source.resolve(strict=True)
    before = generated_inputs(project)
    if not {"manifest.json", "CMakeLists.txt"} <= before.keys():
        raise ValueError("expected an existing generated Win2Win project")
    manifest = json.loads((project / "manifest.json").read_bytes())
    if not isinstance(manifest.get("instructions"), int) or manifest["instructions"] < 1:
        raise ValueError("expected an instruction count in the generated manifest")

    cmake, ninja = (tool_path(name) for name in (args.cmake, args.ninja))
    clang = ("Clang", "lld-link.exe", tool_path(args.clang_cl))
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    if args.comparison == "toolchains":
        toolchains = {"msvc": ("MSVC", "link.exe", tool_path(args.msvc)), "clang": clang}
    else:
        toolchains = {"clang": clang, args.comparison: clang}
    settings = {
        "CMAKE_MAKE_PROGRAM": ninja, "CMAKE_BUILD_TYPE": "Release",
        "CMAKE_TRY_COMPILE_CONFIGURATION": "Release",
        "CMAKE_C_FLAGS_RELEASE": "/O2 /Ob2 /DNDEBUG",
        "CMAKE_CXX_FLAGS_RELEASE": "/O2 /Ob2 /DNDEBUG",
        "CMAKE_EXE_LINKER_FLAGS_RELEASE": "/INCREMENTAL:NO",
        "WIN2WIN_SOURCE": source.as_posix(), "BUILD_TESTING": "OFF",
        "WIN2WIN_TRACK_DEFINED_FLAGS": "ON" if args.track_defined_flags else "OFF",
        "WIN2WIN_HW_FAULT_MEM": "OFF", "WIN2WIN_UNITY_BUILD": "ON" if args.unity else "OFF",
        "WIN2WIN_UNITY_BATCH_SIZE": str(args.unity_batch_size), "WIN2WIN_FAST_AVX2": "OFF",
        "WIN2WIN_COMPACT_CODE": "OFF", "WIN2WIN_PGO_GEN": "OFF", "WIN2WIN_PGO_USE": "OFF",
        "WIN2WIN_LLVM_REGISTER_RUNS": "OFF",
    }
    builds = {}
    expected_units = None
    for label, (compiler_id, linker, compiler) in toolchains.items():
        build = out / label
        options = dict(settings)
        flag = None
        if compiler_id == "Clang":
            options["CMAKE_LINKER_TYPE"] = "LLD"
        if label == "clang-o2":
            flag = "/clang:-O2"
            hook = out / "clang-o2-benchmark.cmake"
            hook.write_text(
                "if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)\n"
                f"  cmake_language(DEFER CALL target_compile_options recompiled_program PRIVATE {flag})\n"
                "endif()\n", encoding="utf-8")
            options["CMAKE_PROJECT_INCLUDE"] = hook.as_posix()
        if label == "clang-os":
            flag = "/Os"
            options["WIN2WIN_COMPACT_CODE"] = "ON"
        run(out / f"{label}-configure.log", cmake, "-G", "Ninja", "-S", project, "-B", build,
            *(f"-D{key}={value}" for key, value in options.items()),
            f"-DCMAKE_C_COMPILER={compiler}", f"-DCMAKE_CXX_COMPILER={compiler}")
        check_settings(build, options)
        toolchain = compiler_info(build, compiler_id, linker)
        optimized_commands = 0
        if flag:
            _, commands = run(out / f"{label}-commands.log", ninja, "-C", build,
                              "-t", "commands", "recompiled_program")
            optimized_commands = check_generated_optimization(commands, flag)
        command = [ninja, "-C", build, "-j", args.jobs, "recompiled_program"]
        cold, output = run(out / f"{label}-initial.log", *command)
        actions = generated_build_actions(output)
        objects = actions["cpp_objects"]
        paths = resolve_objects(build, objects)
        if flag and optimized_commands != len(paths) + len(actions["pch_objects"]):
            raise ValueError("optimization must cover every generated compile and its PCH")
        units = rebuilt_source_units(build, sorted(objects))
        if expected_units is None:
            expected_units = units
        elif expected_units != units:
            raise ValueError("generated object set or unity source membership differs")
        runner, = build.glob("*.exe")
        links = [line for line in actions["links"]
                 if line.removeprefix("CXX executable ").strip('"') == runner.name]
        if len(links) != 1:
            raise ValueError(f"did not find the link action for {runner}")
        target = build / "CMakeFiles/recompiled_program.dir"
        builds[label] = (command, objects, paths, links, runner, protected_artifacts(build, target),
                         {"toolchain": toolchain, "initial_build_seconds": cold, "warm_rebuilds": [],
                          "generated_optimization": flag, "commands_with_optimization": optimized_commands})

    order = tuple(builds)
    for index in range(args.repetitions):
        for label in (order if index % 2 == 0 else order[::-1]):
            command, objects, paths, links, runner, _, result = builds[label]
            for path in paths:
                path.unlink()
            elapsed, output = run(out / f"{label}-warm-{index+1}.log", *command)
            check_warm_actions(generated_build_actions(output), objects, links)
            result["warm_rebuilds"].append({"seconds": elapsed, "linked_bytes": runner.stat().st_size,
                                            "linked_sha256": file_sha256(runner)})

    results = {}
    for label, (_, objects, _, _, runner, protected, result) in builds.items():
        target = runner.parent / "CMakeFiles/recompiled_program.dir"
        if protected_artifacts(runner.parent, target) != protected:
            raise ValueError(f"{label} runtime or PCH artifacts changed during the warm trials")
        result.update(generated_objects_per_rebuild=len(objects),
                      warm_rebuild_median_seconds=statistics.median(row["seconds"] for row in result["warm_rebuilds"]),
                      cached_runtime_and_pch_sha256=protected)
        results[label] = result
    if generated_inputs(project) != before:
        raise ValueError("generated project inputs changed during verification")
    write_json_atomic(out / "comparison.json", {
        "schema": "win2win.warm-compiler-comparison.v1", "project": str(project), "jobs": args.jobs,
        "comparison": args.comparison,
        "instruction_sites": manifest["instructions"], "instruction_map_sha256": manifest["instruction_map_sha256"],
        "settings": settings, "generated_source_sha256": before, "generated_object_sources": expected_units,
        "results": results,
    })
    return out / "comparison.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("project", "win2win-source", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--ninja", default="ninja")
    parser.add_argument("--msvc", default="cl")
    parser.add_argument("--clang-cl", default="clang-cl")
    parser.add_argument("--comparison", choices=("toolchains", "clang-o2", "clang-os"),
                        default="toolchains", help="toolchain pair or Clang-only generated optimization")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--repetitions", type=int, default=4)
    parser.add_argument("--unity", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--unity-batch-size", type=int, default=16)
    parser.add_argument("--track-defined-flags", action=argparse.BooleanOptionalAction, default=False)
    args = parser.parse_args()
    if args.jobs < 1 or args.repetitions < 2 or args.unity_batch_size < 0:
        parser.error("use positive jobs, at least two repetitions, and a nonnegative unity batch size")
    try:
        receipt = measure(args)
    except (OSError, RuntimeError, KeyError, ValueError) as error:
        parser.exit(1, f"measure_warm_compilers: {error}\n")
    print(receipt)


if __name__ == "__main__":
    main()
