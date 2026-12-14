"""Run local x86 reconstruction batches and record independent verification results."""

import argparse
from bisect import bisect_left
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import pefile

from compare_bytes import RelocationIndex, compare as compare_body, link_symbols
from compare_pe import compare as compare_pe, compare_relocations
from check_reconstruction_lifetime import verify as verify_lifecycle
from export_call_chain import read_imports
from export_leaf import read_code
from reconstruction_frontier import abi_evidence, build_frontier, object_accesses, run_cfg
from reconstruction_cache import CfgCache, digest, fingerprint, publish, restore, toolchain
from reconstruction_coverage import compare as compare_coverage, snapshot as coverage_snapshot
from reconstruction_coverage import GraphEdges, cached_graph_edges


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def resolve(value, variables):
    return Path(value.format_map(variables)).resolve()


def verify_pins(spec, variables, *, load_pcs=True):
    if not spec:
        return {}, None
    directory = resolve(spec["directory"], variables)
    expected_pins = spec["sha256"]
    if "pcs.u32le" not in expected_pins:
        raise ValueError("pinned graph requires pcs.u32le")
    if any(Path(name).name != name for name in expected_pins):
        raise ValueError("expected a pinned graph filename")

    def check(name):
        path = directory / name
        data = None
        if name == "pcs.u32le" and load_pcs:
            data = path.read_bytes()
            size = len(data)
            actual = sha256(data).hexdigest()
        else:
            digest = sha256()
            with path.open("rb") as stream:
                buffer = memoryview(bytearray(256 * 1024))
                while count := stream.readinto(buffer):
                    digest.update(buffer[:count])
                size = stream.tell()
            actual = digest.hexdigest()
        if actual != expected_pins[name]:
            raise ValueError(f"pinned graph changed: {name}")
        if name == "pcs.u32le" and size % 4:
            raise ValueError("pinned graph contains a partial PC record")
        return name, actual, data

    values = {}
    pcs = None
    with ThreadPoolExecutor(max_workers=min(3, len(expected_pins))) as threads:
        for name, actual, data in threads.map(check, expected_pins):
            values[name] = actual
            if data is not None:
                pcs = memoryview(data).cast("I")
    return values, pcs


class PinnedGraphInventory:
    """Collect per-receipt pins and hash each physical graph once per gate check."""

    def __init__(self):
        self._graphs = {}

    def add(self, spec, variables):
        if not spec:
            return {}
        directory = resolve(spec["directory"], variables).resolve(strict=True)
        expected = dict(spec["sha256"])
        if self._graphs.setdefault(directory, expected) != expected:
            raise ValueError(f"Conflicting pins for the same graph directory: {directory}")
        return expected.copy()

    def verify(self):
        for directory, pins in self._graphs.items():
            verify_pins({"directory": "{graph_directory}", "sha256": pins},
                        {"graph_directory": str(directory)}, load_pcs=False)


def planned_incoming_targets(recipes):
    targets = {}
    for recipe in recipes:
        try:
            config = json.loads(recipe.read_bytes())
            digest = config["pinned_graph"]["sha256"]["edges.u32le"]
            entries = {int(region["va"], 0) for row in config["boundaries"]
                       if (region := row.get("original")) and not region.get("symbol") and "va" in region}
            targets.setdefault(digest, set()).update(entries)
        except (OSError, KeyError, ValueError, TypeError, AttributeError):
            # The batch runner reports malformed recipes and resolves symbolic entries.
            continue
    return {digest: tuple(sorted(entries)) for digest, entries in targets.items()}


def first_difference(original, rebuilt, pointer=""):
    if type(original) is not type(rebuilt):
        return {"path": pointer, "original": original, "rebuilt": rebuilt}
    if isinstance(original, dict):
        for key in sorted(original.keys() | rebuilt.keys()):
            name = key.replace("~", "~0").replace("/", "~1")
            path = f"{pointer}/{name}"
            if key not in original or key not in rebuilt:
                return {"path": path, "absent_from": "original" if key not in original else "rebuilt"}
            found = first_difference(original[key], rebuilt[key], path)
            if found:
                return found
    elif isinstance(original, list):
        for index, (left, right) in enumerate(zip(original, rebuilt)):
            found = first_difference(left, right, f"{pointer}/{index}")
            if found:
                return found
        if len(original) != len(rebuilt):
            return {"path": pointer, "original_length": len(original), "rebuilt_length": len(rebuilt)}
    elif original != rebuilt:
        return {"path": pointer, "original": original, "rebuilt": rebuilt}
    return None


def divergence_context(original, rebuilt, difference):
    """Keep the failing observation and its immediate neighbors in a replay note."""
    path = difference["path"]
    parts = [key.replace("~1", "/").replace("~0", "~") for key in path.split("/")[1:]]
    result = {"first_difference": difference}
    left, right = original, rebuilt
    for index, key in enumerate(parts):
        if isinstance(left, list) and isinstance(right, list):
            at = int(key)
            start = max(0, at - 2)
            stop = at + 3
            result = {"first_difference": difference, "container_path": "/" + "/".join(path.split("/")[1:index + 1]),
                      "start_index": start, "original": left[start:stop], "rebuilt": right[start:stop]}
            if at >= min(len(left), len(right)):
                break
            left, right = left[at], right[at]
        elif isinstance(left, dict) and isinstance(right, dict) and key in left and key in right:
            left, right = left[key], right[key]
        else:
            break
    return result


def resolve_range(pe, image, region):
    symbol = region.get("symbol")
    symbols = link_symbols(image.with_suffix(".map")) if symbol else {}
    entry = symbols[symbol] if symbol else int(region["va"], 0)
    if "size" in region:
        return entry, read_code(pe, entry, region["size"], exact=True)
    if symbol:
        limit = min(va for va in symbols.values() if va > entry)
        return entry, read_code(pe, entry, limit - entry, exact=True).rstrip(b"\xcc")
    return entry, None


def evidence(tool, image, pe, region, path, budget, pcs, relocation_index, cfg_scan):
    entry, body = resolve_range(pe, image, region)
    cfg = cfg_scan(image, entry, budget, path)
    base = pe.OPTIONAL_HEADER.ImageBase
    limit = entry + len(body) if body else next(
        (block["end"] for block in cfg["blocks"] if block["start"] == entry), entry)
    instructions = [row for row in cfg["instructions"] if entry <= row["address"] < limit]
    decoded = {row["address"] for row in instructions}
    edges = [row for row in cfg["edges"] if row["from"] in decoded]
    imports = read_imports(pe)
    import_by_name = {f"{dll.decode('ascii')}!{symbol.decode('ascii')}".lower(): va
                      for va, (dll, symbol) in imports.items() if symbol}
    calls = [row for row in edges if row["kind"].startswith("call")]
    import_calls = [{"site_va": row["from"], "import": row["detail"],
                     "iat_va": import_by_name.get(row["detail"].lower())}
                    for row in calls if row["kind"] == "call_import" and "!" in row["detail"]]
    data_refs = []
    for row in instructions:
        for operand in row["operands"]:
            if (operand["kind"] == "memory" and operand["base"] == "none" and operand["index"] == "none"
                    and operand["segment"] not in ("fs", "gs")):
                va = operand["displacement"] & 0xffffffff
                section = pe.get_section_by_rva(va - base)
                if section is not None and not section.Characteristics & 0x20000000:
                    data_refs.append({"site_va": row["address"], "data_va": va, "bits": operand["width"],
                                      "section": section.Name.rstrip(b"\0").decode("ascii", "replace"),
                                      "iat": va in imports, "file_backed": va - base - section.VirtualAddress <
                                      section.SizeOfRawData})
    missing = []
    if pcs is not None:
        for va in sorted(decoded):
            index = bisect_left(pcs, va)
            if index == len(pcs) or pcs[index] != va:
                missing.append(va)
    relocations = relocation_index.function_entries(entry, limit - entry)
    info = {"entry_va": entry, "window_end_va": limit, "exact_window": body is not None,
            "cfg": path.name, "cfg_budget_exhausted": cfg["budget_exhausted"], "instruction_count": len(decoded),
            "direct_calls": [row for row in calls if row["kind"] == "call_direct"], "import_calls": import_calls,
            "data_references": data_refs,
            "calling_convention_evidence": region.get("calling_convention_evidence"),
            "observed_abi": abi_evidence(cfg, entry, limit),
            "entry_ecx_accesses": object_accesses(cfg, entry, limit),
            "unresolved_edges": [row for row in edges if row["to"] is None and row["kind"] != "call_import"],
            "not_in_pinned_pcs": missing,
            "relocations": [{"offset": offset, "type": kind} for offset, kind in relocations]}
    return info, body, relocations


def replay_bundle(out, recipe, config, variables, result):
    import shutil

    directory = out / "replay"
    directory.mkdir()
    shutil.copyfile(recipe, directory / "recipe.json")
    slices = []
    for index, boundary in enumerate(result.get("boundaries", [])):
        for side in ("original", "rebuilt"):
            info = boundary.get(side)
            if not info:
                continue
            cfg = json.loads((out / info["cfg"]).read_bytes())
            lo, hi = info["entry_va"], info["window_end_va"]
            instructions = [row for row in cfg["instructions"] if lo <= row["address"] < hi]
            pcs = {row["address"] for row in instructions}
            name = f"boundary-{index}-{side}.json"
            write_json(directory / name, {"entry": lo, "end": hi, "instructions": instructions,
                                          "edges": [row for row in cfg["edges"] if row["from"] in pcs]})
            slices.append(name)
    inputs = []
    replay_inputs = list(config.get("replay_inputs", []))
    if "required_pinned_coverage" in config:
        replay_inputs.append(config["required_pinned_coverage"])
    if "observed_dispatch" in config:
        replay_inputs.extend(config["observed_dispatch"][name] for name in ("manifest", "trace"))
    if "dependency_frontier" in config:
        frontier = config["dependency_frontier"]
        replay_inputs.append(frontier["manifest"])
        if "checkpoint" in frontier:
            replay_inputs.extend(f"{frontier['checkpoint']}/{name}"
                                 for name in ("project-manifest.json", "promotion.json"))
    for index, template in enumerate(replay_inputs):
        source = resolve(template, variables)
        if source.is_file():
            copy = f"input-{index}-{source.name}"
            shutil.copyfile(source, directory / copy)
            inputs.append({"source": str(source), "file": copy, "sha256": sha256(source.read_bytes()).hexdigest()})
    observations = result.get("behavior", {}).get("observations")
    if observations and (out / observations).is_file():
        shutil.copyfile(out / observations, directory / "observations.json")
    for name in ("first-divergence.json", "verifier.log", "lifecycle.json", "coverage-diff.json"):
        if (out / name).is_file():
            shutil.copyfile(out / name, directory / name)
    argv = result.get("verifier", {}).get("argv")
    write_json(directory / "replay.json", {
        "schema": "win2win.reconstruction-replay.v1", "argv": argv, "cwd": str(Path.cwd()),
        "replay_argv": [arg.replace(str(out), "{replay_out}") for arg in argv] if argv else None,
        "inputs": inputs, "evidence_inputs": result.get("evidence_inputs", []),
        "image": config.get("original"), "images": result.get("images", {}),
        "pinned_graph": result.get("pinned_graph", {}), "instruction_slices": slices,
        "required_pinned_coverage": result.get("required_pinned_coverage"),
        "observed_dispatch": result.get("observed_dispatch"),
        "first_difference": result.get("behavior", {}).get("first_difference"), "error": result.get("error"),
    })
    return "replay/replay.json"


def run_batch(tool, recipe, out, cache_dir=None, compiler=None, planned_targets=None):
    out.mkdir()
    variables = {"out": str(out), "tool": str(tool), "recipe": str(recipe.parent)}
    config = {}
    result = {"schema": "win2win.reconstruction-batch.v1", "name": recipe.stem}
    cached_payload = None
    try:
        recipe_bytes = recipe.read_bytes()
        config = json.loads(recipe_bytes)
        result.update(recipe_sha256=sha256(recipe_bytes).hexdigest(), name=config["name"],
                      unresolved=list(config.get("unresolved", [])))
        pins = config.get("pinned_graph")
        result["pinned_graph"], pcs = verify_pins(pins, variables)
        result["evidence_inputs"] = [{"path": item, "sha256": sha256(resolve(item, variables).read_bytes()).hexdigest()}
                                     for item in config.get("evidence_inputs", [])]
        verifier = config.get("verifier")
        result["mode"] = "reconstruction" if verifier else "evidence_only"
        build_ok = verifier is not None
        if verifier:
            if Path(verifier["script"]).name != verifier["script"] or not verifier["script"].endswith(".py"):
                raise ValueError("verifier must name a repository Python script")
            script = Path(__file__).resolve().parent / verifier["script"]
            args = [arg.format_map(variables) for arg in verifier.get("arguments", [])]
            argv = [sys.executable, "-B", str(script), *args]
            result["verifier"] = {"script": script.name, "argv": argv}
            cache = config.get("cache") if cache_dir else None
            hit = False
            if cache:
                payload = resolve(cache["artifacts"], variables)
                if payload == out or not payload.is_relative_to(out):
                    raise ValueError("cached artifacts must be in a dedicated output subdirectory")
                inputs = [resolve(item, variables) for item in cache.get("inputs", []) + config.get("evidence_inputs", [])]
                external_arguments = [Path(arg).resolve() for arg in args
                                      if Path(arg).is_file() and not Path(arg).resolve().is_relative_to(out)]
                input_image = resolve(config["original"], variables)
                cache_original = None if input_image.is_relative_to(out) else input_image
                key, identity = fingerprint(script, [arg.replace(str(out), "{out}") for arg in args],
                                            cache_original, tool, result["pinned_graph"],
                                            inputs + external_arguments, compiler)
                write_json(out / "cache-inputs.json", identity)
                cached_payload = key, payload
                hit = restore(cache_dir, key, payload)
                result["verifier_cache"] = {"key": key, "status": "reused" if hit else "miss"}
            if hit:
                (out / "verifier.log").write_text("Verified artifacts restored from cache.\n", encoding="utf-8")
                code = 0
            else:
                with (out / "verifier.log").open("wb") as log:
                    process = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=240)
                code = process.returncode
            build_ok = code == 0
            result["verifier"].update(exit_code=code, log="verifier.log")

        rows = []
        original = resolve(config["original"], variables)
        rebuilt = resolve(config["rebuilt"], variables) if build_ok and "rebuilt" in config else None
        cfg_cache = CfgCache(cache_dir, tool) if cache_dir else None
        with ExitStack() as stack:
            sources = {"original": original}
            if rebuilt:
                sources["rebuilt"] = rebuilt
            images = {name: stack.enter_context(pefile.PE(str(path), fast_load=True))
                      for name, path in sources.items()}
            if any((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b) for pe in images.values()):
                raise ValueError("batch images must be Win32 i386 PE files")
            image_hashes = {path: digest(path) for path in dict.fromkeys(sources.values())}
            result["images"] = {name: {"sha256": image_hashes[path],
                                       "entry_rva": images[name].OPTIONAL_HEADER.AddressOfEntryPoint}
                                for name, path in sources.items()}

            def cfg_scan(image, entry, budget, output):
                if cfg_cache is not None:
                    return cfg_cache.scan(tool, image, image_hashes[image], entry, budget, run_cfg, output)
                cfg, raw = run_cfg(tool, image, entry, budget)
                output.write_bytes(raw)
                return cfg
            relocation_indices = {side: RelocationIndex(pe) for side, pe in images.items()}
            for index, boundary in enumerate(config["boundaries"]):
                row = {"name": boundary["name"]}
                data = {}
                relocations = {}
                budget = boundary.get("budget", 2048)
                for side, pe in images.items():
                    if side in boundary:
                        row[side], data[side], relocations[side] = evidence(
                            tool, sources[side], pe, boundary[side], out / f"boundary-{index}-{side}.json",
                            budget, pcs if side == "original" else None, relocation_indices[side], cfg_scan)
                row["exact_function_bytes"] = None
                row["function_relocations_match"] = None
                row["function_relocation_comparison"] = None
                if all(data.get(side) is not None for side in ("original", "rebuilt")):
                    row["exact_function_bytes"] = compare_body(
                        data["original"], data["rebuilt"], row["original"]["entry_va"],
                        row["rebuilt"]["entry_va"], boundary["name"])
                    row["function_relocation_comparison"] = compare_relocations(
                        relocations["original"], relocations["rebuilt"])
                    row["function_relocations_match"] = relocations["original"] == relocations["rebuilt"]
                rows.append(row)
        result["boundaries"] = rows
        if cfg_cache is not None:
            result["cfg_cache"] = {"decoded": cfg_cache.decoded, "reused": cfg_cache.reused}
            if any(digest(image) != expected for image, expected in image_hashes.items()):
                raise ValueError("a PE image changed while collecting CFG evidence")
            if digest(tool) != cfg_cache.tool_sha256:
                raise ValueError("Win2Win changed while collecting CFG evidence")
            cfg_cache.publish()
        graph_edges = None
        if pins:
            path = resolve(pins["directory"], variables) / "edges.u32le"
            targets = {row["original"]["entry_va"] for row in rows if "original" in row}
            edge_digest = result["pinned_graph"].get("edges.u32le")
            if edge_digest is None:
                graph_edges = GraphEdges(path, incoming_targets=targets)
            else:
                planned = planned_targets.get(edge_digest, ()) if planned_targets else tuple(sorted(targets))
                graph_edges = cached_graph_edges(path, edge_digest, planned)
            incoming = graph_edges.incoming_for(targets)
        current_coverage = coverage_snapshot(rows, out, result["images"]["original"]["sha256"],
                                             result["pinned_graph"], pcs, graph_edges)
        write_json(out / "coverage-snapshot.json", current_coverage)
        baseline = (json.loads(resolve(config["coverage_baseline"], variables).read_bytes())
                    if "coverage_baseline" in config else None)
        coverage = compare_coverage(baseline, current_coverage)
        write_json(out / "coverage-diff.json", coverage)
        result["coverage"] = "coverage-diff.json"
        required_graph_passed = True
        dispatch_passed = True
        dispatch_spec = config.get("observed_dispatch")
        if ("required_pinned_coverage" in config or dispatch_spec) and (
                not pins or "edges.u32le" not in result["pinned_graph"]):
            raise ValueError("coverage and dispatch checks need pinned instruction and edge files")
        if pins:
            expected_edges = {(edge["from"], edge["to"]) for row in rows
                              for edge in row["original"]["direct_calls"] if edge["to"] is not None}
            required_pcs, required_edges = (), set()
            observed_pairs = set()
            if "required_pinned_coverage" in config and (not verifier or build_ok):
                requirements = json.loads(resolve(config["required_pinned_coverage"], variables).read_bytes())
                if requirements["image_sha256"] != result["images"]["original"]["sha256"]:
                    raise ValueError("required pinned coverage belongs to a different image")
                required_pcs = sorted(set(requirements["instruction_vas"]))
                required_edges = {tuple(edge) for edge in requirements["direct_edges"]}
                if not required_pcs:
                    raise ValueError("required pinned coverage has no instruction addresses")
            if dispatch_spec and (not verifier or build_ok):
                manifest = json.loads(resolve(dispatch_spec["manifest"], variables).read_bytes())
                trace = json.loads(resolve(dispatch_spec["trace"], variables).read_bytes())
                if ({manifest["image_sha256"], trace["image_sha256"]} != {result["images"]["original"]["sha256"]}):
                    raise ValueError("dispatch evidence belongs to a different image")
                expected_dispatch = {(row["site"], row["target"]) for row in manifest["virtual_dispatch"]}
                observed_pairs = {tuple(edge) for edge in trace["original_dispatch"]}
                if not expected_dispatch:
                    raise ValueError("dispatch manifest has no expected edges")
            pinned_kinds = graph_edges.matching_kinds(expected_edges | observed_pairs)
            matched_edges = {edge for edge in expected_edges if pinned_kinds[edge]}
            matched_required = graph_edges.matching_records(required_edges)
            for row in rows:
                row["original"]["pinned_incoming_edges"] = incoming[row["original"]["entry_va"]]
            result["direct_calls_in_pinned_graph"] = sorted(matched_edges)
            result["direct_calls_outside_pinned_graph"] = sorted(expected_edges - matched_edges)
            if required_pcs:
                missing_pcs = []
                for va in required_pcs:
                    index = bisect_left(pcs, va)
                    if index == len(pcs) or pcs[index] != va:
                        missing_pcs.append(va)
                missing_edges = sorted(required_edges - matched_required)
                required_graph_passed = not (missing_pcs or missing_edges)
                result["required_pinned_coverage"] = {"instructions": len(required_pcs), "direct_edges": len(required_edges),
                                                     "missing_instructions": missing_pcs, "missing_edges": missing_edges,
                                                     "passed": required_graph_passed}
            if dispatch_spec and (not verifier or build_ok):
                missing = sorted(expected_dispatch - observed_pairs)
                unexpected = sorted(observed_pairs - expected_dispatch)
                observed_targets = {pair: pinned_kinds[pair] for pair in observed_pairs}
                dispatch_passed = not (missing or unexpected)
                result["observed_dispatch"] = {
                    "edges": [{"site_va": source, "target_va": target, "pinned_kinds": sorted(kinds),
                               "disposition": "observed_in_pinned_graph" if kinds else "observed_outside_pinned_graph"}
                              for (source, target), kinds in sorted(observed_targets.items())],
                    "missing": missing, "unexpected": unexpected, "passed": dispatch_passed,
                }
        result["whole_pe_identity"] = None
        result["pe_layout_report"] = None
        if rebuilt and config.get("compare_whole_pe", True):
            whole = compare_pe(original.read_bytes(), rebuilt.read_bytes())
            write_json(out / "whole-pe.json", whole)
            result["whole_pe_identity"] = whole["file"]["exact"]
            result["whole_pe_report"] = "whole-pe.json"
            old, new = whole["original"], whole["candidate"]
            layout_fields = ("image_base", "entry_rva", "headers_size", "coff_timestamp", "overlay_offset")
            report = {
                "changed_header_fields": [{"field": key, "original": old[key], "rebuilt": new[key]}
                                          for key in layout_fields if old[key] != new[key]],
                "changed_directories": [{"index": index, "original": a, "rebuilt": b}
                                        for index, (a, b) in enumerate(zip(old["directories"], new["directories"]))
                                        if a != b],
                "changed_section_indices": [index for index, row in enumerate(whole["sections_by_index"])
                                            if row["original"] != row["candidate"]],
                "base_relocation_changes": {"added": len(whole["base_relocations"]["added"]),
                                            "removed": len(whole["base_relocations"]["removed"])},
            }
            write_json(out / "pe-layout.json", report)
            result["pe_layout_report"] = "pe-layout.json"

        result["behavior"] = {"status": "unverified"}
        observations = config.get("observations")
        paired = None
        if observations:
            path = resolve(observations["path"], variables)
            if path.is_file():
                observed = json.loads(path.read_bytes())
                result["behavior"] = {"status": "matched" if build_ok else "divergent",
                                      "observations": str(path.relative_to(out))}
                if "original_key" in observations and "rebuilt_key" in observations:
                    left, right = observed[observations["original_key"]], observed[observations["rebuilt_key"]]
                    paired = {"original": left, "rebuilt": right}
                    difference = first_difference(left, right)
                    result["behavior"]["first_difference"] = difference
                    if difference is not None:
                        result["behavior"]["status"] = "divergent"
                        write_json(out / "first-divergence.json", divergence_context(left, right, difference))
                        result["behavior"]["reduced_report"] = "first-divergence.json"
        lifecycle_passed = True
        if "lifecycle_contract" in config:
            if paired is None:
                raise ValueError("lifecycle contract requires paired original and rebuilt observations")
            blob = resolve(config["lifecycle_contract"], variables).read_bytes()
            lifecycle = verify_lifecycle(json.loads(blob), paired)
            lifecycle["contract_sha256"] = sha256(blob).hexdigest()
            write_json(out / "lifecycle.json", lifecycle)
            result["lifecycle"] = "lifecycle.json"
            lifecycle_passed = lifecycle["passed"]
        if "dependency_frontier" in config:
            frontier = config["dependency_frontier"]
            verified = frontier.get("fixture_verified_kinds", []) if result["behavior"]["status"] == "matched" else []
            path = resolve(frontier["manifest"], variables)
            checkpoint = (resolve(frontier["checkpoint"], variables)
                          if "checkpoint" in frontier else None)
            with pefile.PE(str(original), fast_load=True) as pe:
                report = build_frontier(tool, original, pe, result["images"]["original"]["sha256"], path, verified,
                                        out / "dependency-cfgs", pcs, graph_edges, checkpoint=checkpoint,
                                        **frontier.get("limits", {}))
            write_json(out / "dependency-frontier.json", report)
            result["dependency_frontier"] = "dependency-frontier.json"
        result["pinned_graph_preserved"] = verify_pins(pins, variables, load_pcs=False)[0] == result["pinned_graph"]
        if not verifier:
            result["unresolved"].append("No reconstruction verifier or candidate was supplied.")
        success = (result["pinned_graph_preserved"] and required_graph_passed and dispatch_passed and
                   lifecycle_passed and coverage["passed"] and
                   (not verifier or (build_ok and result["behavior"]["status"] == "matched")))
        if config.get("require_whole_pe_identity"):
            success = success and result["whole_pe_identity"] is True
        if success and cached_payload and not hit:
            publish(cache_dir, *cached_payload)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, pefile.PEFormatError) as error:
        result["error"] = str(error)
        success = False
    result["batch_passed"] = success
    if not success:
        try:
            result["replay"] = replay_bundle(out, recipe, config, variables, result)
        except (OSError, ValueError, KeyError) as error:
            result["replay_error"] = str(error)
    write_json(out / "batch-report.json", result)
    return success


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "out", "ctest", "build-tree"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("recipes", nargs="+", type=Path)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--checkpoint", type=Path, help="assemble and verify a checkpoint after the batch gates pass")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cache = args.cache_dir.resolve() if args.cache_dir else None
    compiler = toolchain() if cache else None
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
    results = []
    targets = planned_incoming_targets(args.recipes)
    for index, recipe in enumerate(args.recipes):
        path = out / f"batch-{index + 1}"
        passed = run_batch(args.tool.resolve(), recipe.resolve(), path, cache, compiler, targets)
        results.append({"report": str(path.relative_to(out) / "batch-report.json"), "passed": passed})
    suite_argv = [str(args.ctest), "--test-dir", str(args.build_tree), "--output-on-failure", "-j", "1",
                  "--no-tests=error", "--repeat", "until-pass:3"]
    with (out / "verification-mode.log").open("wb") as log:
        try:
            suite = subprocess.run(suite_argv, stdout=log, stderr=subprocess.STDOUT, timeout=240)
            suite_code = suite.returncode
        except (OSError, subprocess.TimeoutExpired) as error:
            log.write(str(error).encode("utf-8", errors="replace"))
            suite_code = None
    suite_log = (out / "verification-mode.log").read_text(encoding="utf-8", errors="replace")
    suite_passed = suite_code == 0 and "100% tests passed out of 22" in suite_log
    if not suite_passed:
        write_json(out / "verification-replay.json", {"argv": suite_argv, "cwd": str(Path.cwd()),
                                                     "exit_code": suite_code, "log": "verification-mode.log"})
    report = {"batches": results, "verification_mode_passed": suite_passed,
              "verification_mode_log": "verification-mode.log"}
    summary = out / "report.json"
    write_json(summary, report)
    success = suite_passed and all(row["passed"] for row in results)
    if args.checkpoint and success:
        spec = json.loads(args.checkpoint.read_bytes())
        variables = {"out": str(out), "recipe": str(args.checkpoint.resolve().parent)}
        variables.update({f"batch_{index + 1}": str(out / f"batch-{index + 1}") for index in range(len(results))})
        script = Path(__file__).resolve().with_name("promote_recovered_checkpoint.py")
        argv = [sys.executable, "-B", str(script), "--batch-report", str(summary), "--out", str(out / "checkpoint")]
        for name in ("cmake", "ninja", "startup", "c-initializers", "cpp-initializers", "game-handoff",
                     "platform-initializer", "lifetime-initializers", "shared-manager-initializer", "clock-initializer",
                     "object-initializers", "lookup-initializers", "pool-initializers", "bucket-initializers",
                     "resource-initializers", "registry-initializers", "composite-initializers",
                     "copy-registry-initializers", "release-crc-initializers", "image-buffer-initializers", "config-initializers",
                     "tree-pool-initializers", "record-pool-initializers", "registry-variants", "derived-registry",
                     "startup-reserve-pool", "prime-bucket-table", "inline-registry", "x87-lifecycle",
                     "value-factory-registry", "startup-triplets", "base-registry-group", "lock-cleanup-startup",
                     "binding-range-startup", "mixed-frontier-startup", "reset-tree-startup", "paired-pool-startup", "registry-math-startup",
                     "owned-cell-startup", "composite-manager-startup", "ordered-lock-registry-startup", "triplet-registry-startup",
                     "pointer-registry-startup", "mixed-pool-registry-startup", "reference-timer-startup", "scalar-registry-startup",
                     "vc80-string-startup", "repeat-composite-startup", "registry-before-lock-startup", "settings-registry-startup",
                     "string-cleanup-startup", "registry-triplet-frontier", "game-soot-startup", "event-handoff", "owned-settings-triple", "event-adjacent-registry",
                     "following-pool-startup", "following-base-rows", "small-startup-pool", "post-small-pool", "post-cleanup-registry",
                     "deferred-registry-factory", "fallback-string-tree", "nonlinear-registry", "late-registry-vector", "token-list-startup", "after-list-registry", "simd-defaults-startup", "after-simd-registry",
                     "release-cell-startup", "between-release-first", "between-release-second", "after-release-registry", "collision-startup", "before-collision-registry", "havok-reflection", "registry-bound-factory",
                     "havok-reflection-mixed", "startup-pools-tls", "tail-startup-lock", "havok-reflection-late", "tail-token-records", "late-deferred-registry-factory", "shared-config-factory",
                     "original-image", "embedded-image",
                     "final-startup-scalars", "between-lock-registry", "post-scalar-lock-registry", "havok-member-lookup", "alternate-text-factory", "nested-text-factory", "startup-records-modes", "post-three-slot-registry", "shared-live-registry", "late-startup-token-lock", "post-6330-registry", "post-6570-registry", "shared-post-6570-registry", "token-vector-tail",
                     "soot-instance-startup", "post-6700-split-registry", "shared-post-6700-registry", "simd-tls-bridge", "expanded-havok-reflection", "expanded-havok-members", "configuration-factory-runtime",
                     "interleaved-havok-reflection", "expanded-havok-member-storage", "havok-table-handoff", "tls-mutable-handoff", "mixed-type-info-handoff", "havok-shared-patches", "ordered-havok-handoff"):
            if name in spec:
                argv.extend((f"--{name}", str(resolve(spec[name], variables))))
        if spec.get("replay-cleanup") is True:
            argv.append("--replay-cleanup")
        with (out / "checkpoint.log").open("wb") as log:
            try:
                status = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=400).returncode
            except (OSError, subprocess.TimeoutExpired) as error:
                log.write(str(error).encode("utf-8", errors="replace"))
                status = None
        promotion = out / "checkpoint/promotion.json"
        success = status == 0 and promotion.is_file() and json.loads(promotion.read_bytes()).get("promoted") is True
        if not success:
            write_json(out / "checkpoint-replay.json", {"argv": argv, "cwd": str(Path.cwd()),
                                                        "exit_code": status, "log": "checkpoint.log"})
        report["checkpoint"] = {"passed": success, "log": "checkpoint.log",
                                "promotion": "checkpoint/promotion.json" if promotion.is_file() else None}
        write_json(summary, report)
    print(f"{sum(row['passed'] for row in results)}/{len(results)} batches passed; "
          f"Verification Mode {'passed' if suite_passed else 'failed'}. Report: {out / 'report.json'}")
    return int(not success)


if __name__ == "__main__":
    raise SystemExit(main())
