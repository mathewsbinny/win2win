"""Count actual Ninja compile work after a single seed refresh."""
import argparse
from array import array
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "cmake", "ninja", "source", "image", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--seed", required=True, type=lambda value: int(value, 0))
    parser.add_argument("--probe-entry", type=lambda value: int(value, 0),
                        help="Set the entry RVA in a private PE32 copy and restrict discovery to that entry")
    parser.add_argument("--pcs", type=Path, help="Pinned little-endian full-graph instruction addresses")
    parser.add_argument("--pcs-sha256")
    parser.add_argument("--max-rebuilt-cpp-objects", type=int)
    args = parser.parse_args()
    if bool(args.pcs) != bool(args.pcs_sha256):
        parser.error("--pcs and --pcs-sha256 must be used together")
    if args.max_rebuilt_cpp_objects is not None and args.max_rebuilt_cpp_objects < 0:
        parser.error("expected a nonnegative object rebuild budget")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    generated = out / "generated"
    build = out / "build"
    image = args.image
    roots = ()
    original_sha256 = None
    if args.probe_entry is not None:
        import pefile

        data = bytearray(args.image.read_bytes())
        original_sha256 = sha256(data).hexdigest()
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
    flags = ("--function-lift", "--incremental-layout", *roots)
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
    run(args.tool, "project", image, generated, *flags)

    # Compile the real emitted files with Ninja while keeping runtime objects
    # outside the measurement. GLOB is reevaluated after project refresh.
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
                 "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release"]
    run(*configure)
    started = perf_counter()
    initial = run(args.ninja, "-C", build, "-j", "2")
    initial_seconds = perf_counter() - started
    first = inventory(generated)
    run(args.tool, "project", image, generated, *flags, "--refresh-project", "--seed", seed)
    second = inventory(generated)
    manifest = json.loads((generated / "manifest.json").read_bytes())
    if not manifest["incremental_layout"]:
        raise RuntimeError("expected a project with stable function groups")
    run(*configure)
    started = perf_counter()
    rebuild = run(args.ninja, "-C", build, "-j", "2")
    rebuild_seconds = perf_counter() - started
    compiled = cpp_actions(rebuild)
    unchanged = sorted(name for name in first if first[name] == second.get(name))
    redundant = [value for value in compiled if Path(value).stem in unchanged]
    within_budget = args.max_rebuilt_cpp_objects is None or len(compiled) <= args.max_rebuilt_cpp_objects
    report = {
        "probe_entry": hex(args.probe_entry) if args.probe_entry is not None else None, "seed": seed,
        "original_image_sha256": original_sha256,
        "before_pcs": len(before_graph[0]), "after_pcs": len(after_graph[0]),
        "pc_pin_sha256": args.pcs_sha256, "preserved_baseline_graph": True,
        "initial_cpp_objects": cpp_actions(initial),
        "rebuilt_cpp_objects": compiled,
        "initial_ninja_seconds": initial_seconds,
        "refresh_ninja_seconds": rebuild_seconds,
        "max_rebuilt_cpp_objects": args.max_rebuilt_cpp_objects,
        "within_object_budget": within_budget,
        "compiled_unchanged_sources": redundant,
        "unchanged_sources": unchanged,
        "added_sources": sorted(second.keys() - first.keys()),
        "changed_sources": sorted(name for name in first.keys() & second.keys() if first[name] != second[name]),
    }
    (out / "seed-refresh.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if within_budget else 1


if __name__ == "__main__":
    raise SystemExit(main())
