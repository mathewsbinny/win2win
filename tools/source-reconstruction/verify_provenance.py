#!/usr/bin/env python3
"""Target-agnostic clean-room and SHA-256 provenance enforcer for Win2Win.

Enforces three repository-wide guarantees (schema ``win2win.provenance-audit.v1``):

1. Zero copyrighted binaries or game assets in tracked files:
   - Rejects forbidden binary/asset extensions (executables, DLLs, game archives,
     media/textures, debug symbols, dumps, object/library files).
   - Rejects files with PE (``MZ`` + ``PE\\0\\0``) or ELF (``\\x7fELF``) magic bytes
     regardless of extension.
2. Strict SHA-256 input provenance binding across all reconstruction profiles:
   - Every ``profile.json`` declares a valid 64-hex ``image_sha256``.
   - Every region declares a valid 64-hex ``sha256`` and valid hex ``start``/``end``
     bounds with ``start < end``.
   - Optional validation of hybrid hook manifests (e.g. ``*_hooks.json``):
     ``image_sha256`` matches audited profiles, and every hook declares a valid
     hex VA (``target_va`` or ``va``) and 10-hex 5-byte prefix
     (``expected_prefix_hex`` or ``expected_prefix``).
3. Structured reproducibility manifest (``win2win.provenance-audit.v1``) with
   exit code 0 if and only if zero violations are found.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "win2win.provenance-audit.v1"

FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset(
    {
        # Windows / native executables, libraries, drivers, installers
        ".exe",
        ".dll",
        ".sys",
        ".ocx",
        ".scr",
        ".cpl",
        ".drv",
        ".com",
        ".msi",
        ".msp",
        ".so",
        ".dylib",
        ".elf",
        # Game archives, containers, packages, optical images
        ".fbrb",
        ".bik",
        ".bik2",
        ".bk2",
        ".cab",
        ".pak",
        ".wad",
        ".bsa",
        ".ba2",
        ".vpk",
        ".gcf",
        ".ncf",
        ".mpq",
        ".arc",
        ".big",
        ".viv",
        ".cas",
        ".cat",
        ".sb",
        ".toc",
        ".iso",
        ".img",
        # Audio / video assets
        ".mp3",
        ".wav",
        ".ogg",
        ".flac",
        ".wma",
        ".xma",
        ".avi",
        ".mp4",
        ".mkv",
        ".wmv",
        ".mov",
        # Textures / raw binary art assets
        ".dds",
        ".tga",
        ".bmp",
        ".psd",
        ".ktx",
        ".pvr",
        # Debug symbols, crash dumps, compiled binary artifacts
        ".pdb",
        ".bin",
        ".dmp",
        ".mdmp",
        ".hdmp",
        ".obj",
        ".o",
        ".lib",
        ".a",
        ".exp",
        ".ilk",
        ".pch",
        ".idb",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_VA_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_HEX10_RE = re.compile(r"^[0-9a-fA-F]{10}$")
_ZERO_SHA256 = "0" * 64


def is_valid_sha256(value: Any) -> bool:
    """Return True if value is a non-placeholder 64-character hex SHA-256."""
    if not isinstance(value, str):
        return False
    if not _HEX64_RE.match(value):
        return False
    if value.lower() == _ZERO_SHA256:
        return False
    return True


def parse_hex_bound(value: Any) -> int | None:
    """Parse a hex string (``0x...``) or non-negative integer VA bound."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and _HEX_VA_RE.match(value):
        return int(value, 16)
    return None


def detect_binary_magic(file_path: Path) -> str | None:
    """Detect PE (``MZ`` + ``PE\\0\\0``) or ELF (``\\x7fELF``) magic bytes."""
    try:
        with file_path.open("rb") as fh:
            head = fh.read(4096)
            if len(head) < 4:
                return None
            if head[:4] == b"\x7fELF":
                return "ELF magic (\\x7fELF)"
            if head[:2] == b"MZ":
                if len(head) >= 64:
                    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
                    if 0 < e_lfanew <= 64 * 1024 * 1024:
                        if e_lfanew + 4 <= len(head):
                            if head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                                return f"PE magic (MZ + PE\\0\\0 at 0x{e_lfanew:x})"
                        else:
                            fh.seek(e_lfanew)
                            sig = fh.read(4)
                            if sig == b"PE\x00\x00":
                                return f"PE magic (MZ + PE\\0\\0 at 0x{e_lfanew:x})"
                if b"PE\x00\x00" in head:
                    return "PE magic (MZ + PE\\0\\0 in header)"
    except OSError:
        return None
    return None


def _list_git_files(repo_root: Path) -> list[Path] | None:
    """Return tracked files via ``git ls-files -z``, or None if unavailable."""
    if not (repo_root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(repo_root),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None

    files: list[Path] = []
    for raw in proc.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        full = repo_root / rel
        if full.is_file():
            files.append(full)
    return files


def _walk_directory_files(repo_root: Path) -> list[Path]:
    """Walk all files under repo_root, skipping ``.git`` metadata."""
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if full.is_file():
                files.append(full)
    return files


def scan_files(
    repo_root: Path,
    scan_mode: str = "auto",
) -> tuple[str, int, list[dict[str, str]]]:
    """Scan tracked or directory files for forbidden extensions and binary magic."""
    if scan_mode not in {"auto", "git", "walk"}:
        raise ValueError(f"Unsupported scan_mode: {scan_mode}")

    used_mode = scan_mode
    files: list[Path] | None = None
    if scan_mode in {"auto", "git"}:
        files = _list_git_files(repo_root)
        if files is not None:
            used_mode = "git"
        elif scan_mode == "git":
            raise RuntimeError(
                f"git ls-files failed or .git not found in {repo_root}"
            )
    if files is None:
        files = _walk_directory_files(repo_root)
        used_mode = "walk"

    violations: list[dict[str, str]] = []
    for file_path in files:
        try:
            rel_path = file_path.relative_to(repo_root).as_posix()
        except ValueError:
            rel_path = file_path.as_posix()

        ext = file_path.suffix.lower()
        if ext in FORBIDDEN_EXTENSIONS:
            violations.append(
                {
                    "path": rel_path,
                    "reason": "forbidden_extension",
                    "detail": f"Forbidden binary/asset extension '{ext}'",
                }
            )
            continue

        magic = detect_binary_magic(file_path)
        if magic is not None:
            violations.append(
                {
                    "path": rel_path,
                    "reason": "forbidden_binary_magic",
                    "detail": magic,
                }
            )

    return used_mode, len(files), violations


def audit_profiles(
    repo_root: Path,
    profiles_dir: Path,
) -> tuple[int, int, set[str], list[dict[str, str]]]:
    """Validate SHA-256 input provenance across all ``*/profile.json`` files."""
    if not profiles_dir.is_dir():
        return 0, 0, set(), []

    profile_paths = sorted(profiles_dir.glob("*/profile.json"))
    unique_shas: set[str] = set()
    violations: list[dict[str, str]] = []
    regions_audited = 0

    for profile_path in profile_paths:
        try:
            rel_profile = profile_path.relative_to(repo_root).as_posix()
        except ValueError:
            rel_profile = profile_path.as_posix()

        try:
            data = json.loads(profile_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            violations.append(
                {
                    "profile": rel_profile,
                    "reason": "invalid_json",
                    "detail": str(exc),
                }
            )
            continue

        if not isinstance(data, dict):
            violations.append(
                {
                    "profile": rel_profile,
                    "reason": "invalid_profile_root",
                    "detail": "profile.json root must be a JSON object",
                }
            )
            continue

        image_sha = data.get("image_sha256")
        if not is_valid_sha256(image_sha):
            violations.append(
                {
                    "profile": rel_profile,
                    "reason": "invalid_image_sha256",
                    "detail": f"Missing or invalid 64-hex image_sha256: {image_sha!r}",
                }
            )
        else:
            unique_shas.add(image_sha.lower())

        regions = data.get("regions")
        if isinstance(regions, dict):
            region_items: list[tuple[str, Any]] = list(regions.items())
        elif isinstance(regions, list):
            region_items = [(str(idx), item) for idx, item in enumerate(regions)]
        else:
            violations.append(
                {
                    "profile": rel_profile,
                    "reason": "invalid_regions",
                    "detail": "Missing or invalid 'regions' mapping/list",
                }
            )
            continue

        if not region_items:
            violations.append(
                {
                    "profile": rel_profile,
                    "reason": "empty_regions",
                    "detail": "Profile declares zero regions",
                }
            )
            continue

        for region_name, region in region_items:
            regions_audited += 1
            if not isinstance(region, dict):
                violations.append(
                    {
                        "profile": rel_profile,
                        "reason": "invalid_region_entry",
                        "detail": f"Region {region_name!r} is not a JSON object",
                    }
                )
                continue

            r_sha = region.get("sha256")
            if not is_valid_sha256(r_sha):
                violations.append(
                    {
                        "profile": rel_profile,
                        "reason": "invalid_region_sha256",
                        "detail": f"Region {region_name!r} has invalid sha256: {r_sha!r}",
                    }
                )

            start_raw = region.get("start")
            end_raw = region.get("end")
            start_val = parse_hex_bound(start_raw)
            end_val = parse_hex_bound(end_raw)
            if start_val is None or end_val is None:
                violations.append(
                    {
                        "profile": rel_profile,
                        "reason": "invalid_region_bounds",
                        "detail": (
                            f"Region {region_name!r} has invalid start/end: "
                            f"start={start_raw!r}, end={end_raw!r}"
                        ),
                    }
                )
            elif start_val >= end_val:
                violations.append(
                    {
                        "profile": rel_profile,
                        "reason": "invalid_region_bounds",
                        "detail": (
                            f"Region {region_name!r} has start >= end: "
                            f"start={start_raw!r}, end={end_raw!r}"
                        ),
                    }
                )

    return len(profile_paths), regions_audited, unique_shas, violations


def discover_hook_manifests(
    repo_root: Path,
    explicit_manifests: list[Path] | None = None,
) -> list[Path]:
    """Discover hook manifests to audit (explicit or default hybrid_loader locations)."""
    if explicit_manifests:
        return list(explicit_manifests)

    candidates: list[Path] = []
    for rel_dir in (
        Path("tools") / "source-reconstruction" / "hybrid_loader",
        Path("hybrid_loader"),
    ):
        d = repo_root / rel_dir
        if d.is_dir():
            candidates.extend(sorted(d.glob("*_hooks.json")))
    return candidates


def audit_hook_manifests(
    repo_root: Path,
    manifests: list[Path],
    profile_shas: set[str],
) -> tuple[int, int, list[dict[str, str]]]:
    """Validate hook manifests for image_sha256 binding, hex VA, and 5-byte prefix."""
    hooks_audited = 0
    violations: list[dict[str, str]] = []

    for manifest_path in manifests:
        try:
            rel_manifest = manifest_path.relative_to(repo_root).as_posix()
        except ValueError:
            rel_manifest = manifest_path.as_posix()

        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            violations.append(
                {
                    "manifest": rel_manifest,
                    "hook": "<manifest>",
                    "reason": "invalid_json",
                    "detail": str(exc),
                }
            )
            continue

        if not isinstance(data, dict):
            violations.append(
                {
                    "manifest": rel_manifest,
                    "hook": "<manifest>",
                    "reason": "invalid_manifest_root",
                    "detail": "Hook manifest root must be a JSON object",
                }
            )
            continue

        m_sha = data.get("image_sha256")
        if not is_valid_sha256(m_sha):
            violations.append(
                {
                    "manifest": rel_manifest,
                    "hook": "<manifest>",
                    "reason": "invalid_image_sha256",
                    "detail": f"Missing or invalid 64-hex image_sha256: {m_sha!r}",
                }
            )
        elif profile_shas and m_sha.lower() not in profile_shas:
            violations.append(
                {
                    "manifest": rel_manifest,
                    "hook": "<manifest>",
                    "reason": "image_sha256_mismatch",
                    "detail": (
                        f"Manifest image_sha256 {m_sha.lower()!r} does not match "
                        f"any audited profile binding {sorted(profile_shas)!r}"
                    ),
                }
            )

        hooks = data.get("hooks")
        if not isinstance(hooks, list):
            violations.append(
                {
                    "manifest": rel_manifest,
                    "hook": "<manifest>",
                    "reason": "invalid_hooks_list",
                    "detail": "Hook manifest 'hooks' field must be a list",
                }
            )
            continue

        for idx, hook in enumerate(hooks):
            hooks_audited += 1
            if not isinstance(hook, dict):
                violations.append(
                    {
                        "manifest": rel_manifest,
                        "hook": f"#{idx}",
                        "reason": "invalid_hook_entry",
                        "detail": "Hook entry must be a JSON object",
                    }
                )
                continue

            hook_name = str(hook.get("name", f"#{idx}"))
            va = hook.get("target_va", hook.get("va"))
            if not isinstance(va, str) or not _HEX_VA_RE.match(va):
                violations.append(
                    {
                        "manifest": rel_manifest,
                        "hook": hook_name,
                        "reason": "invalid_hook_va",
                        "detail": f"Invalid hex target_va/va: {va!r}",
                    }
                )

            prefix = hook.get("expected_prefix_hex", hook.get("expected_prefix"))
            if not isinstance(prefix, str) or not _HEX10_RE.match(prefix):
                violations.append(
                    {
                        "manifest": rel_manifest,
                        "hook": hook_name,
                        "reason": "invalid_expected_prefix",
                        "detail": f"Expected 10-hex 5-byte prefix, got: {prefix!r}",
                    }
                )

    return len(manifests), hooks_audited, violations


def audit_repository(
    repo_root: Path,
    *,
    profiles_dir: Path | None = None,
    hook_manifests: list[Path] | None = None,
    check_hooks: bool = True,
    scan_mode: str = "auto",
) -> dict[str, Any]:
    """Run the full clean-room & provenance audit and return the manifest dict."""
    resolved_root = repo_root.resolve()
    resolved_profiles = (
        profiles_dir.resolve()
        if profiles_dir is not None
        else (resolved_root / "tools" / "source-reconstruction" / "profiles")
    )

    used_mode, tracked_files_checked, forbidden_files = scan_files(
        resolved_root,
        scan_mode=scan_mode,
    )
    profiles_audited, regions_audited, unique_shas, profile_violations = audit_profiles(
        resolved_root,
        resolved_profiles,
    )

    hook_manifests_audited = 0
    hooks_audited = 0
    hook_violations: list[dict[str, str]] = []
    if check_hooks:
        manifests = discover_hook_manifests(resolved_root, hook_manifests)
        (
            hook_manifests_audited,
            hooks_audited,
            hook_violations,
        ) = audit_hook_manifests(resolved_root, manifests, unique_shas)

    total_violations = (
        len(forbidden_files) + len(profile_violations) + len(hook_violations)
    )
    passed = total_violations == 0

    return {
        "schema": REPORT_SCHEMA,
        "status": "passed" if passed else "failed",
        "verdict": "PASS" if passed else "FAIL",
        "repo_root": str(resolved_root),
        "scan_mode": used_mode,
        "tracked_files_checked": tracked_files_checked,
        "forbidden_files_found": len(forbidden_files),
        "forbidden_files": forbidden_files,
        "profiles_audited": profiles_audited,
        "regions_audited": regions_audited,
        "unique_image_sha256": sorted(unique_shas),
        "profile_violations": profile_violations,
        "hook_manifests_audited": hook_manifests_audited,
        "hooks_audited": hooks_audited,
        "hook_violations": hook_violations,
        "total_violations": total_violations,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Enforce clean-room repository hygiene and SHA-256 input provenance "
            "across Win2Win profiles and hybrid hook manifests."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent.parent,
        help="Repository root directory to audit (default: Win2Win repo root).",
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=None,
        help="Override profiles directory (default: <repo-root>/tools/source-reconstruction/profiles).",
    )
    parser.add_argument(
        "--hooks-manifest",
        type=Path,
        action="append",
        default=None,
        help="Explicit hybrid hook manifest JSON file(s) to validate.",
    )
    parser.add_argument(
        "--no-check-hooks",
        action="store_true",
        help="Skip hybrid hook manifest validation.",
    )
    parser.add_argument(
        "--scan-mode",
        choices=("auto", "git", "walk"),
        default="auto",
        help="File discovery mode: auto (git ls-files if .git exists else walk), git, or walk.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path to write the win2win.provenance-audit.v1 JSON report.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress JSON output on stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    report = audit_repository(
        args.repo_root,
        profiles_dir=args.profiles_dir,
        hook_manifests=args.hooks_manifest,
        check_hooks=not args.no_check_hooks,
        scan_mode=args.scan_mode,
    )

    rendered = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")

    if not args.quiet:
        print(rendered)

    return 0 if report["total_violations"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
