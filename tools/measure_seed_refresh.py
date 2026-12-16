"""Count actual Ninja compile work after a single seed refresh."""
import argparse
from array import array
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
from time import perf_counter


def run(*argv):
    command = [str(value) for value in argv]
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{command} failed ({result.returncode})\n{result.stdout}{result.stderr}")
    return result.stdout


def graph(result):
    document = json.loads(result)
    return (
        {row["address"] for row in document["instructions"]},
        {tuple(sorted(row.items())) for row in document["edges"]},
        {(row["branch"], target) for row in document["recovered_tables"] for target in row["targets"]},
    )


def inventory(project):
    return {path.name: (sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns)
            for path in project.glob("*.cpp")}


def cpp_actions(output):
    return [line.split("Building CXX object ", 1)[1] for line in output.splitlines()
            if "Building CXX object " in line and "cmake_pch" not in line]


def generated_build_actions(output):
    actions = {"cpp_objects": [], "llvm_objects": [], "pch_objects": [], "runtime_objects": [],
               "links": [], "reconfigured": False}
    for line in output.splitlines():
        if "Re-running CMake..." in line:
            actions["reconfigured"] = True
        if "Linking " in line:
            actions["links"].append(line.split("Linking ", 1)[1])
        custom = re.match(r'(?:\[\d+/\d+\]\s+)?Generating "?([^"]+\.obj)"?$', line, re.IGNORECASE)
        if custom:
            actions["llvm_objects"].append(custom[1].replace("\\", "/"))
            continue
        match = re.search(r"Building (?:CXX|C|ASM(?:_MASM)?) object (.+)$", line)
        if match is None:
            continue
        path = match[1].replace("\\", "/")
        if re.match(r"CMakeFiles/(?:recompiled_program|code_shard_[0-9]+)[.]dir/", path):
            category = "pch_objects" if Path(path).name.startswith("cmake_pch") else "cpp_objects"
        else:
            category = "runtime_objects"
        actions[category].append(path)
    return actions


def rebuilt_source_units(build, objects):
    units = {}
    for value in objects:
        obj = Path(value)
        if "Unity" not in obj.parts:
            units[value] = [obj.stem]
            continue
        wrapper = (build / obj).with_suffix("")
        includes = re.findall(r'^#include "([^"]+)"', wrapper.read_text(encoding="utf-8-sig"), re.M)
        if not includes:
            raise RuntimeError(f"no source inputs found in the Ninja unity wrapper {wrapper}")
        units[value] = [Path(source).name for source in includes]
    return units


def code_inventory_sha256(project):
    inputs = {path.name: sha256(path.read_bytes()).hexdigest() for path in project.iterdir()
              if path.is_file() and path.suffix in (".cpp", ".hpp", ".h", ".ll")}
    return sha256(json.dumps(inputs, sort_keys=True).encode("utf-8")).hexdigest()


def source_bytes(project, names):
    return sum((project / name).stat().st_size for name in names)


def compiled_unity_ranges(objects):
    ranges = set()
    for obj in objects:
        match = re.fullmatch(r"unity_range_([0-9]+)(?:_[0-9]+)?_cxx\.cxx", Path(obj).stem)
        if match:
            ranges.add(int(match[1]))
    return sorted(ranges)


def measure(args, out, image, flags, seed, standalone_ranges):
    out.mkdir(parents=True, exist_ok=True)
    generated = out / "generated"
    build = out / "build"
    run(args.tool, "project", image, generated, *flags)

    cmake_src = generated
    cmake_options = []
    ninja_target = []
    if args.generated_build:
        cmake_options.append(f"-DWIN2WIN_SOURCE={args.source.resolve()}")
        if args.unity:
            cmake_options.append("-DWIN2WIN_UNITY_BUILD=ON")
        if args.unity_batch_size is not None:
            cmake_options.append(f"-DWIN2WIN_UNITY_BATCH_SIZE={args.unity_batch_size}")
        if standalone_ranges:
            ranges = ";".join(map(str, standalone_ranges))
            cmake_options.append(f"-DWIN2WIN_UNITY_STANDALONE_RANGES={ranges}")
        ninja_target.append("recompiled_program")
    else:
        # Keep the isolated object measurement available for quick checks.
        cmake_src = out / "probe"
        cmake_src.mkdir()
        (cmake_src / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.20)\n'
            'project(SeedRefreshProbe LANGUAGES CXX)\n'
            'set(CMAKE_CXX_STANDARD 20)\n'
            'file(GLOB generated CONFIGURE_DEPENDS "../generated/*.cpp")\n'
            'add_library(generated_objects OBJECT ${generated})\n'
            f'target_include_directories(generated_objects PRIVATE "{args.source.resolve().as_posix()}/include" '
            f'"{args.source.resolve().as_posix()}/third_party/zydis/include" '
            f'"{args.source.resolve().as_posix()}/third_party/zydis/dependencies/zycore/include")\n',
            encoding="utf-8",
        )
    configure = [args.cmake, "-S", cmake_src, "-B", build, "-G", "Ninja",
                 f"-DCMAKE_MAKE_PROGRAM={args.ninja}", "-DCMAKE_BUILD_TYPE=Release",
                 "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release", *cmake_options]
    build_command = [args.ninja, "-C", build, "-j", str(args.jobs), *ninja_target]
    run(*configure)
    started = perf_counter()
    initial = run(*build_command)
    initial_seconds = perf_counter() - started
    first = inventory(generated)
    if args.standalone_unity_range:
        first_code = code_inventory_sha256(generated)
    run(args.tool, "project", image, generated, *flags, "--refresh-project", "--seed", seed)
    second = inventory(generated)
    manifest = json.loads((generated / "manifest.json").read_bytes())
    if not manifest["incremental_layout"]:
        raise RuntimeError("expected a project with stable function groups")
    if not args.generated_build:
        run(*configure)
    started = perf_counter()
    rebuild = run(*build_command)
    rebuild_seconds = perf_counter() - started
    initial_actions = generated_build_actions(initial) if args.generated_build else None
    refresh_actions = generated_build_actions(rebuild) if args.generated_build else None
    initial_compiled = initial_actions["cpp_objects"] if initial_actions is not None else cpp_actions(initial)
    compiled = refresh_actions["cpp_objects"] if refresh_actions is not None else cpp_actions(rebuild)
    unchanged = sorted(name for name in first if first[name] == second.get(name))
    units = rebuilt_source_units(build, compiled)
    unchanged_in_rebuilt_units = {value: sorted(set(sources).intersection(unchanged))
                                  for value, sources in units.items() if not set(sources).isdisjoint(unchanged)}
    within_budget = args.max_rebuilt_cpp_objects is None or len(compiled) <= args.max_rebuilt_cpp_objects
    report = {
        "measurement": "generated-build" if args.generated_build else "isolated-objects",
        "initial_cpp_objects": initial_compiled,
        "rebuilt_cpp_objects": compiled,
        "initial_ninja_seconds": initial_seconds,
        "refresh_ninja_seconds": rebuild_seconds,
        "max_rebuilt_cpp_objects": args.max_rebuilt_cpp_objects,
        "within_object_budget": within_budget,
        "compiled_unchanged_sources": list(unchanged_in_rebuilt_units),
        "unchanged_sources_by_rebuilt_object": unchanged_in_rebuilt_units,
        "unchanged_sources": unchanged,
        "added_sources": sorted(second.keys() - first.keys()),
        "changed_sources": sorted(name for name in first.keys() & second.keys() if first[name] != second[name]),
    }
    idle = True
    observed_rebuild = True
    if args.generated_build:
        no_op = run(*build_command)
        idle = "ninja: no work to do." in no_op.splitlines()
        observed_dispatch = any(Path(path).stem == "dispatch.cpp" for path in compiled)
        observed_rebuild = observed_dispatch and bool(refresh_actions["links"])
        report.update(initial_build=initial_actions, refresh_build=refresh_actions,
                      followup_build_idle=idle, observed_dispatch_and_link=observed_rebuild,
                      unity=args.unity, unity_batch_size=args.unity_batch_size)
        if args.standalone_unity_range:
            report.update(
                compiled_unity_ranges=compiled_unity_ranges(initial_compiled + compiled),
                before_emitted_code_sha256=first_code,
                after_emitted_code_sha256=code_inventory_sha256(generated),
                after_instruction_map_sha256=manifest["instruction_map_sha256"],
                rebuilt_source_bytes=source_bytes(generated, set().union(*units.values())),
                rebuilt_unchanged_source_bytes=source_bytes(
                    generated, set().union(*unchanged_in_rebuilt_units.values())),
            )
        for label, output in (("initial", initial), ("refresh", rebuild), ("followup", no_op)):
            (out / f"ninja-{label}.log").write_text(output, encoding="utf-8")
    return report, within_budget and idle and observed_rebuild


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "cmake", "ninja", "source", "image", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--seed", required=True, type=lambda value: int(value, 0))
    parser.add_argument("--base-seed", action="append", default=[], type=lambda value: int(value, 0),
                        help="Existing seed to include in both builds; may be repeated")
    parser.add_argument("--generated-build", action="store_true",
                        help="Measure the emitted CMake target, including PCH, reconfigure, and link")
    parser.add_argument("--unity", action="store_true",
                        help="Enable address-grouped unity for the generated build")
    parser.add_argument("--unity-batch-size", type=int,
                        help="Set the maximum number of sources per generated unity object")
    parser.add_argument("--standalone-unity-range", action="append", type=int, default=[],
                        help="Compare standard unity with this decimal address group split into individual objects")
    parser.add_argument("--range-kib", type=int, choices=(4, 8, 16, 32, 64, 128), default=16,
                        help="Guest address range per generated C++ source")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--probe-entry", type=lambda value: int(value, 0),
                        help="Set the entry RVA in a private PE32 copy and restrict discovery to that entry")
    parser.add_argument("--pcs", type=Path, help="Pinned little-endian full-graph instruction addresses")
    parser.add_argument("--pcs-sha256")
    parser.add_argument("--max-rebuilt-cpp-objects", type=int)
    args = parser.parse_args()
    if args.unity and not args.generated_build:
        parser.error("--unity requires --generated-build")
    if args.unity_batch_size is not None and (not args.unity or args.unity_batch_size < 0):
        parser.error("--unity-batch-size requires --unity and a nonnegative value")
    standalone_ranges = sorted(set(args.standalone_unity_range))
    if standalone_ranges and (not args.unity or standalone_ranges[0] < 0):
        parser.error("--standalone-unity-range requires --unity and nonnegative decimal group IDs")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if not 0 <= args.seed <= 0xffffffff or any(not 0 <= seed <= 0xffffffff for seed in args.base_seed):
        parser.error("seeds must be unsigned 32-bit virtual addresses")
    if bool(args.pcs) != bool(args.pcs_sha256):
        parser.error("--pcs and --pcs-sha256 must be used together")
    if args.max_rebuilt_cpp_objects is not None and args.max_rebuilt_cpp_objects < 0:
        parser.error("expected a nonnegative object rebuild budget")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    image = args.image
    roots = ()
    original_sha256 = sha256(args.image.read_bytes()).hexdigest()
    if args.probe_entry is not None:
        import pefile

        data = bytearray(args.image.read_bytes())
        pe = pefile.PE(data=bytes(data), fast_load=True)
        if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
            parser.error("--probe-entry requires PE32/i386")
        rva = args.probe_entry - pe.OPTIONAL_HEADER.ImageBase
        section = pe.get_section_by_rva(rva)
        if section is None or not section.Characteristics & 0x20000000:
            parser.error("--probe-entry must point into an executable section")
        offset = pe.OPTIONAL_HEADER.get_field_absolute_offset("AddressOfEntryPoint")
        pe.close()
        struct.pack_into("<I", data, offset, rva)
        image = out / ("probe-" + args.image.name)
        image.write_bytes(data)
        roots = ("--entry-only",)
    for value in dict.fromkeys(args.base_seed):
        roots += ("--seed", hex(value))
    flags = ("--function-lift", "--incremental-layout", *roots)
    if args.range_kib != 16:
        flags += ("--incremental-range-kib", str(args.range_kib))
    if standalone_ranges:
        flags += ("--experimental-unity-standalone-ranges",)
    seed = hex(args.seed)
    before_graph = graph(run(args.tool, "cfg", image, *roots))
    after_graph = graph(run(args.tool, "cfg", image, *roots, "--seed", seed))
    if args.seed in before_graph[0] or args.seed not in after_graph[0]:
        raise RuntimeError("expected the seed to add a new instruction boundary")
    if any(not before <= after for before, after in zip(before_graph, after_graph)):
        raise RuntimeError("seed change removed an existing boundary, edge, or switch target")
    if args.pcs:
        raw = args.pcs.read_bytes()
        if sha256(raw).hexdigest() != args.pcs_sha256:
            raise RuntimeError("full graph PC pin differs from the audit input")
        pcs = array("I", raw)
        for address in after_graph[0]:
            index = bisect_left(pcs, address)
            if index >= len(pcs) or pcs[index] != address:
                raise RuntimeError(f"probe decoded an address outside the full graph: {address:#x}")
    common = {
        "probe_entry": hex(args.probe_entry) if args.probe_entry is not None else None, "seed": seed,
        "jobs": args.jobs,
        "incremental_range_kib": args.range_kib,
        "base_seeds": [hex(seed) for seed in dict.fromkeys(args.base_seed)],
        "original_image_sha256": original_sha256,
        "effective_image_sha256": original_sha256 if image == args.image else sha256(image.read_bytes()).hexdigest(),
        "tool_sha256": sha256(args.tool.read_bytes()).hexdigest(),
        "before_pcs": len(before_graph[0]), "after_pcs": len(after_graph[0]),
        "pc_pin_sha256": args.pcs_sha256, "preserved_baseline_graph": True,
    }
    if standalone_ranges:
        unity, unity_passed = measure(args, out / "unity", image, flags, seed, [])
        split, split_passed = measure(args, out / "standalone", image, flags, seed, standalone_ranges)
        shared_fields = ("before_emitted_code_sha256", "after_emitted_code_sha256",
                         "after_instruction_map_sha256", "added_sources", "changed_sources")
        identity_matches = all(unity[field] == split[field] for field in shared_fields)
        missing_ranges = sorted(set(standalone_ranges) - set(unity["compiled_unity_ranges"]))
        still_unified_ranges = sorted(set(standalone_ranges) & set(split["compiled_unity_ranges"]))
        report = {
            **common,
            "measurement": "paired-standalone-unity",
            "standalone_unity_ranges": standalone_ranges,
            "emitted_inputs_match": identity_matches,
            "requested_ranges_missing_in_unity": missing_ranges,
            "requested_ranges_still_unified_in_standalone": still_unified_ranges,
            "unity": unity,
            "standalone": split,
            "saved_rebuilt_unchanged_source_bytes": (
                unity["rebuilt_unchanged_source_bytes"] - split["rebuilt_unchanged_source_bytes"]),
            "saved_refresh_ninja_seconds": unity["refresh_ninja_seconds"] - split["refresh_ninja_seconds"],
        }
        passed = identity_matches and not missing_ranges and not still_unified_ranges and unity_passed and split_passed
    else:
        lane, passed = measure(args, out, image, flags, seed, [])
        report = {**common, **lane}
    (out / "seed-refresh.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
