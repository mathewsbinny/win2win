"""Compare clean Ninja unity batches over the same existing emitted BFBC2 files."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics
import subprocess
import time


def inventory(sources):
    result = {}
    for source in sources:
        with source.open("rb") as stream:
            result[str(source)] = {"bytes": source.stat().st_size,
                                   "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cmake", "ninja", "source", "unity-dir", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    groups = []
    for unit in sorted(args.unity_dir.glob("unity_*_cxx.cxx")):
        sources = [Path(match) for match in re.findall(r'^#include "([^"]+)"',
                    unit.read_text(encoding="utf-8"), re.M)]
        if len(sources) == 8 and all(path.name.startswith("fn_group_") for path in sources):
            groups.append((sum(path.stat().st_size for path in sources), unit.name, sources))
    median = statistics.median(size for size, _, _ in groups)
    _, sampled_group, sources = min(groups, key=lambda row: (abs(row[0] - median), row[1]))
    before = inventory(sources)
    cmake = (
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(UnityProbe LANGUAGES C CXX)\n"
        "set(CMAKE_CXX_STANDARD 20)\n"
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n"
        "set(BUILD_TESTING OFF CACHE BOOL \"\" FORCE)\n"
        "set(WIN2WIN_HW_FAULT_MEM ON CACHE BOOL \"\" FORCE)\n"
        f'add_subdirectory("{args.source.resolve().as_posix()}" win2win)\n'
        "add_library(sample OBJECT\n"
        + "".join(f'  "{path.as_posix()}"\n' for path in sources)
        + ")\n"
        "target_link_libraries(sample PRIVATE win2win_core)\n"
        "target_compile_options(sample PRIVATE /bigobj /arch:AVX2)\n"
        "target_precompile_headers(sample PRIVATE <win2win/compiled.hpp> <win2win/sse.hpp>)\n"
        "set_target_properties(sample PROPERTIES UNITY_BUILD ON UNITY_BUILD_BATCH_SIZE \"${BATCH_SIZE}\")\n"
    )
    (out / "CMakeLists.txt").write_text(cmake, encoding="utf-8")
    trials = []
    for size in (8, 4):
        build = out / f"batch-{size}"
        with (out / f"batch-{size}.log").open("w", encoding="utf-8") as log:
            subprocess.run(
                [args.cmake, "-S", out, "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                 "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
                 f"-DBATCH_SIZE={size}"], check=True, stdout=log, stderr=subprocess.STDOUT
            )
            # Build the generated C++ objects directly to exclude runtime build and link time.
            object_dir = build / "CMakeFiles" / "sample.dir"
            objects = [path.relative_to(build).as_posix() + ".obj"
                       for path in sorted((object_dir / "Unity").glob("unity_*_cxx.cxx"))]
            if len(objects) != 8 // size:
                raise RuntimeError(f"unexpected unity compile objects: {objects}")
            start = time.perf_counter()
            subprocess.run([args.ninja, "-C", build, "-j", "4", *objects],
                           check=True, stdout=log, stderr=subprocess.STDOUT)
            trials.append({"batch_size": size, "native_compile_seconds": time.perf_counter() - start,
                           "objects": {name: (build / name).stat().st_size for name in objects}})
    if inventory(sources) != before:
        raise RuntimeError("unity sample compilation inputs changed")
    report = {"sampled_group": sampled_group, "eligible_groups": len(groups), "jobs": 4,
              "sample_selection": "closest to median emitted source bytes among full groups",
              "emitted_inputs": before, "trials": trials}
    (out / "unity-sample.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
