"""Manifest-driven CMake project generator for verified declarative reconstruction profiles.

Consumes one or more `win2win.reconstruction-profile.v1` JSON profiles bound to
the same target PE SHA-256 and generates a clean, deterministic CMake project
building all recovered C++ modules into a `win2win_recovered_modules` library
alongside a SHA-bound `checkpoint-manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil

SCHEMA = "win2win.reconstruction-profile.v1"
MANIFEST_SCHEMA = "win2win.declarative-checkpoint.v1"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_project(profile_paths: list[Path], out_dir: Path, project_name: str) -> dict:
    if not profile_paths:
        raise ValueError("at least one --profile is required")

    out_dir = out_dir.resolve()
    src_root = out_dir / "src"
    src_root.mkdir(parents=True, exist_ok=True)

    image_sha: str | None = None
    modules: list[dict] = []
    cmake_sources: list[str] = []
    cmake_include_dirs: list[str] = []
    all_slots: list[dict] = []

    for profile_path in sorted(p.resolve() for p in profile_paths):
        raw = profile_path.read_bytes()
        profile = json.loads(raw)
        if profile.get("schema") != SCHEMA:
            raise ValueError(f"{profile_path}: expected schema {SCHEMA!r}")
        sha = profile["image_sha256"]
        if image_sha is None:
            image_sha = sha
        elif image_sha != sha:
            raise ValueError(f"{profile_path}: image_sha256 mismatch ({sha} != {image_sha})")

        mod_name = profile["name"]
        mod_dir = src_root / mod_name
        mod_dir.mkdir(parents=True, exist_ok=True)
        cmake_include_dirs.append(f"${{CMAKE_CURRENT_SOURCE_DIR}}/src/{mod_name}")

        prof_dir = profile_path.parent
        copied_files: list[dict] = []
        # Copy all headers and non-fixture implementation files for the library.
        fixture_names = {"fixture_entry.cpp"}
        build_sources = profile.get("build", {}).get("sources", [])
        lib_sources = [s for s in build_sources if Path(s).name not in fixture_names]
        headers = sorted(p.name for p in prof_dir.glob("*.hpp")) + sorted(p.name for p in prof_dir.glob("*.h"))

        for rel in [*headers, *lib_sources]:
            src_file = prof_dir / rel
            dst_file = mod_dir / Path(rel).name
            shutil.copyfile(src_file, dst_file)
            copied_files.append({"file": f"src/{mod_name}/{dst_file.name}", "sha256": digest(dst_file.read_bytes())})
            if dst_file.suffix.lower() in (".cpp", ".c"):
                cmake_sources.append(f"src/{mod_name}/{dst_file.name}")

        slots = profile.get("ordered_slots", [])
        all_slots.extend(slots)
        modules.append(
            {
                "name": mod_name,
                "profile_sha256": digest(raw),
                "ordered_slot_count": len(slots),
                "region_count": len(profile.get("regions", {})),
                "files": copied_files,
            }
        )

    cmake_lines = [
        "cmake_minimum_required(VERSION 3.20)",
        f"project({project_name} LANGUAGES CXX)",
        "set(CMAKE_CXX_STANDARD 20)",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
        "",
        "add_library(win2win_recovered_modules STATIC",
        *(f"  {src}" for src in cmake_sources),
        ")",
        "target_include_directories(win2win_recovered_modules PUBLIC",
        *(f"  {inc}" for inc in cmake_include_dirs),
        ")",
        "if(MSVC)",
        "  target_compile_options(win2win_recovered_modules PRIVATE /W4 /EHsc /MP /wd4324)",
        "endif()",
        "",
    ]
    (out_dir / "CMakeLists.txt").write_text("\n".join(cmake_lines), encoding="utf-8")

    manifest = {
        "schema": MANIFEST_SCHEMA,
        "project": project_name,
        "image_sha256": image_sha,
        "module_count": len(modules),
        "ordered_slot_count": len(all_slots),
        "modules": modules,
        "ordered_slots": all_slots,
    }
    (out_dir / "checkpoint-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="append", default=[], type=Path)
    parser.add_argument("--profiles-dir", type=Path)
    parser.add_argument("--project-name", default="Win2WinRecoveredCheckpoint")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    profiles = list(args.profile)
    if args.profiles_dir is not None:
        profiles.extend(sorted(args.profiles_dir.glob("*/profile.json")))
    manifest = generate_project(profiles, args.out, args.project_name)
    print(
        f"Generated declarative checkpoint '{manifest['project']}': "
        f"{manifest['module_count']} modules, {manifest['ordered_slot_count']} ordered slots."
    )


if __name__ == "__main__":
    main()
