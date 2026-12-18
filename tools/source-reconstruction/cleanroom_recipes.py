#!/usr/bin/env python3
"""DMCA-Safe Clean-Room Profile & Hook Recipe Architecture for Win2Win.

Provides four core capabilities (zero third-party dependencies):

1. Full-Tree Clean-Room Audit (``audit`` / ``--audit``):
   Scans tracked ``.json``, ``.inc``, ``.cpp``, and ``.hpp`` files across
   ``tools/source-reconstruction/profiles/``,
   ``tools/source-reconstruction/hybrid_loader/``, and the rest of the repo for:
   - ``code_hex`` machine-code bytes in JSON profiles
   - 5-byte function prefixes in JSON hook manifests (``expected_prefix_hex`` /
     ``prefix_hex``) and C++ ``*_hooks.inc`` / ``.cpp`` descriptor tables
   - Game-derived reconstructed C++ source files (``profiles/*/*.cpp``,
     ``*.hpp``, ``fixture_entry.cpp``, ``bfbc2_*_hooks.inc``)
   Emits a ``win2win.cleanroom-audit.v1`` JSON report + concise human summary.

2. Clean-Room SHA-Bound Target Recipe Exporter (``export-recipe`` / ``--export-recipe``):
   Converts a reconstruction profile (``profile.json``) and/or hook manifest
   (``bfbc2_hooks.json``) into a 100% DMCA-clean ``win2win.target-recipe.v1``
   JSON containing ZERO ``code_hex`` bytes, ZERO ``prefix_hex`` bytes, and ZERO
   copyrighted source — only target PE SHA-256, VAs, sizes, region SHA-256s,
   calling conventions, symbolic names, struct hints, and test scenario seeds.

3. Local PE-Bound Materializer (``materialize`` / ``--materialize``):
   Takes a ``win2win.target-recipe.v1`` recipe and the user's legally owned PE
   executable, verifies exact PE SHA-256 match (fail-closed on mismatch), maps
   VAs to file offsets via the PE section table, extracts exact ``code_hex`` and
   5-byte ``expected_prefix_hex`` bytes directly from the PE, and reconstructs
   bit-exact local ``profile.json`` and/or ``hooks.json``.

4. Backup-First Private Pack Exporter (``export-private-pack`` / ``--export-private-pack``):
   Strictly read-only on the source repository. Copies all flagged game-derived
   files into ``<dest_dir>/files/``, writes and SHA-256-verifies
   ``<dest_dir>/pack_manifest.json``, and prints the exact one-time
   ``git filter-repo`` command for scrubbing historical commits before a public
   release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import Any, Sequence

AUDIT_SCHEMA = "win2win.cleanroom-audit.v1"
RECIPE_SCHEMA = "win2win.target-recipe.v1"
PACK_MANIFEST_SCHEMA = "win2win.private-pack-manifest.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"
HOOKS_SCHEMA = "win2win.hybrid-hook-manifest.v1"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

SCAN_EXTENSIONS: frozenset[str] = frozenset({".json", ".inc", ".cpp", ".hpp"})
SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "build", "generated", "__pycache__", ".pytest_cache", ".mypy_cache"}
)

# Forbidden binary byte keys that must never appear in clean-room recipes.
FORBIDDEN_RECIPE_KEYS: frozenset[str] = frozenset(
    {
        "code_hex",
        "prefix_hex",
        "expected_prefix_hex",
        "expected_prefix",
        "bytes_hex",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_EVEN_RE = re.compile(r"^[0-9a-fA-F]+$")
# Matches 5-byte C++ initializer lists like {0x33u, 0xc0u, 0x56u, 0x8bu, 0xf1u}
_CPP_PREFIX5_RE = re.compile(
    r"\{\s*0x[0-9a-fA-F]{2}[uU]?\s*,"
    r"\s*0x[0-9a-fA-F]{2}[uU]?\s*,"
    r"\s*0x[0-9a-fA-F]{2}[uU]?\s*,"
    r"\s*0x[0-9a-fA-F]{2}[uU]?\s*,"
    r"\s*0x[0-9a-fA-F]{2}[uU]?\s*\}"
)
# Context indicator for 5-byte prefix lines outside hybrid_loader/ to avoid
# false positives on unrelated synthetic x86 unit tests in tests/.
_HOOK_PREFIX_CONTEXT_RE = re.compile(
    r"(?:expected_prefix|prefix_hex|target_va|hook_|0x0[0-9a-fA-F]{7}[uU]?)",
    re.IGNORECASE,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_va(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError:
            return None
    return None


def _format_va(va: int) -> str:
    return f"0x{va:08x}"


def _hex_byte_len(val: Any) -> int:
    if not isinstance(val, str):
        return 0
    s = val.strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    s = re.sub(r"\s+", "", s)
    if not s or (len(s) % 2) != 0 or not _HEX_EVEN_RE.match(s):
        return 0
    return len(s) // 2


def _classify_bucket(rel_posix: str) -> str:
    low = rel_posix.lower()
    if (
        low.startswith("tools/source-reconstruction/profiles/")
        or low.startswith("profiles/")
    ):
        return "profiles"
    if (
        low.startswith("tools/source-reconstruction/hybrid_loader/")
        or low.startswith("hybrid_loader/")
    ):
        return "hybrid_loader"
    return "other"


def _collect_candidate_files(root: Path) -> list[Path]:
    """Return tracked files (if inside git repo) or walked files under root."""
    git_dir = root / ".git"
    if git_dir.exists():
        try:
            out = subprocess.check_output(
                ["git", "ls-files", "-z"],
                cwd=str(root),
                stderr=subprocess.DEVNULL,
            )
            paths: list[Path] = []
            for raw in out.split(b"\x00"):
                if not raw:
                    continue
                rel = raw.decode("utf-8", errors="replace")
                p = root / rel
                if p.is_file() and p.suffix.lower() in SCAN_EXTENSIONS:
                    paths.append(p)
            paths.sort()
            return paths
        except (OSError, subprocess.CalledProcessError):
            pass

    paths = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        paths.append(p)
    paths.sort()
    return paths


def _scan_json_object(obj: Any) -> tuple[int, int, int, int]:
    """Recursively count (code_hex_entries, code_hex_bytes, prefix_entries, prefix_bytes)."""
    code_entries = 0
    code_bytes = 0
    prefix_entries = 0
    prefix_bytes = 0

    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k == "code_hex" and isinstance(v, str):
                    blen = _hex_byte_len(v)
                    if blen > 0:
                        code_entries += 1
                        code_bytes += blen
                elif k in ("expected_prefix_hex", "prefix_hex", "expected_prefix") and isinstance(v, str):
                    blen = _hex_byte_len(v)
                    if blen > 0:
                        prefix_entries += 1
                        prefix_bytes += blen
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return code_entries, code_bytes, prefix_entries, prefix_bytes


def _profile_dir_is_pe_bound(profile_dir: Path, cache: dict[Path, bool]) -> bool:
    if profile_dir in cache:
        return cache[profile_dir]
    pj = profile_dir / "profile.json"
    bound = False
    if pj.is_file():
        try:
            data = json.loads(pj.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                sha = data.get("image_sha256")
                if isinstance(sha, str) and _HEX64_RE.match(sha):
                    bound = True
        except (OSError, json.JSONDecodeError):
            bound = False
    cache[profile_dir] = bound
    return bound


def audit_repository(root: Path = REPO_ROOT) -> dict[str, Any]:
    """Run full-tree clean-room audit and return win2win.cleanroom-audit.v1 dict."""
    root = root.resolve()
    files = _collect_candidate_files(root)

    def _empty_bucket() -> dict[str, int]:
        return {
            "flagged_files": 0,
            "code_hex_entries": 0,
            "code_hex_bytes": 0,
            "prefix_entries": 0,
            "prefix_bytes": 0,
            "reconstructed_source_files": 0,
        }

    breakdown: dict[str, dict[str, int]] = {
        "profiles": _empty_bucket(),
        "hybrid_loader": _empty_bucket(),
        "other": _empty_bucket(),
    }
    flagged_files: list[dict[str, Any]] = []
    pe_bound_cache: dict[Path, bool] = {}

    total_code_entries = 0
    total_code_bytes = 0
    total_prefix_entries = 0
    total_prefix_bytes = 0
    total_recon_sources = 0

    for path in files:
        rel_posix = path.relative_to(root).as_posix()
        bucket = _classify_bucket(rel_posix)
        suffix = path.suffix.lower()

        code_entries = 0
        code_bytes = 0
        prefix_entries = 0
        prefix_bytes = 0
        is_recon_source = False
        reasons: list[str] = []

        if suffix == ".json":
            try:
                raw_text = path.read_text(encoding="utf-8")
            except OSError:
                continue
            # Fast pre-check before JSON parse on large files.
            if (
                "code_hex" in raw_text
                or "prefix_hex" in raw_text
                or "expected_prefix" in raw_text
            ):
                try:
                    parsed = json.loads(raw_text)
                except json.JSONDecodeError:
                    parsed = None
                if parsed is not None:
                    (
                        code_entries,
                        code_bytes,
                        prefix_entries,
                        prefix_bytes,
                    ) = _scan_json_object(parsed)
                    if code_entries > 0:
                        reasons.append(
                            f"code_hex ({code_entries} entries, {code_bytes} bytes)"
                        )
                    if prefix_entries > 0:
                        reasons.append(
                            f"prefix_hex ({prefix_entries} entries, {prefix_bytes} bytes)"
                        )
        else:
            # .inc, .cpp, .hpp
            try:
                raw_text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            if bucket == "hybrid_loader":
                matches = _CPP_PREFIX5_RE.findall(raw_text)
            else:
                matches = [
                    m
                    for line in raw_text.splitlines()
                    if _HOOK_PREFIX_CONTEXT_RE.search(line)
                    for m in _CPP_PREFIX5_RE.findall(line)
                ]
            if matches:
                prefix_entries = len(matches)
                prefix_bytes = prefix_entries * 5
                reasons.append(
                    f"cpp_5byte_prefix ({prefix_entries} entries, {prefix_bytes} bytes)"
                )

            if bucket == "profiles" and suffix in (".cpp", ".hpp"):
                if _profile_dir_is_pe_bound(path.parent, pe_bound_cache):
                    is_recon_source = True
                    reasons.append("pe_bound_reconstructed_source")
            elif bucket == "hybrid_loader" and suffix == ".inc" and path.name.lower().endswith("_hooks.inc"):
                is_recon_source = True
                reasons.append("game_derived_hook_include")

        if reasons:
            b = breakdown[bucket]
            b["flagged_files"] += 1
            b["code_hex_entries"] += code_entries
            b["code_hex_bytes"] += code_bytes
            b["prefix_entries"] += prefix_entries
            b["prefix_bytes"] += prefix_bytes
            if is_recon_source:
                b["reconstructed_source_files"] += 1

            total_code_entries += code_entries
            total_code_bytes += code_bytes
            total_prefix_entries += prefix_entries
            total_prefix_bytes += prefix_bytes
            if is_recon_source:
                total_recon_sources += 1

            flagged_files.append(
                {
                    "path": rel_posix,
                    "bucket": bucket,
                    "reasons": reasons,
                    "code_hex_entries": code_entries,
                    "code_hex_bytes": code_bytes,
                    "prefix_entries": prefix_entries,
                    "prefix_bytes": prefix_bytes,
                    "reconstructed_source": is_recon_source,
                }
            )

    return {
        "schema": AUDIT_SCHEMA,
        "root": str(root),
        "clean": len(flagged_files) == 0,
        "summary": {
            "files_scanned": len(files),
            "total_flagged_files": len(flagged_files),
            "code_hex_entries": total_code_entries,
            "code_hex_bytes": total_code_bytes,
            "prefix_entries": total_prefix_entries,
            "prefix_bytes": total_prefix_bytes,
            "reconstructed_source_files": total_recon_sources,
        },
        "breakdown": breakdown,
        "flagged_files": flagged_files,
    }


def format_audit_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    bd = report["breakdown"]
    status = "CLEAN" if report["clean"] else "FLAGGED"
    lines = [
        f"Win2Win Clean-Room Audit [{status}] (schema: {report['schema']})",
        f"  Root          : {report['root']}",
        f"  Files scanned : {s['files_scanned']:,}",
        f"  Flagged files : {s['total_flagged_files']:,}",
        f"  code_hex      : {s['code_hex_entries']:,} entries ({s['code_hex_bytes']:,} bytes)",
        f"  5-byte prefix : {s['prefix_entries']:,} entries ({s['prefix_bytes']:,} bytes)",
        f"  Recon sources : {s['reconstructed_source_files']:,} files",
        "  Breakdown     :",
    ]
    for bucket_name in ("profiles", "hybrid_loader", "other"):
        b = bd[bucket_name]
        lines.append(
            f"    - {bucket_name:<13}: {b['flagged_files']:,} files | "
            f"code_hex={b['code_hex_bytes']:,}B ({b['code_hex_entries']:,}) | "
            f"prefixes={b['prefix_entries']:,} | "
            f"recon_src={b['reconstructed_source_files']:,}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# PE32 / PE32+ Reader (Zero-dependency, RVA -> File Offset)
# ---------------------------------------------------------------------------


class PEImage:
    """Minimal zero-dependency PE32/PE32+ image reader for VA-to-file-offset extraction."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = _sha256_bytes(self.data)

        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise ValueError(f"Not a valid PE file (missing MZ header): {path}")

        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if pe_off + 24 > len(self.data) or self.data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"Not a valid PE file (missing PE\\0\\0 signature): {path}")

        num_sections = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        opt_off = pe_off + 24
        if opt_off + opt_size > len(self.data) or opt_size < 2:
            raise ValueError(f"Truncated PE optional header: {path}")

        magic = struct.unpack_from("<H", self.data, opt_off)[0]
        if magic == 0x10B:
            # PE32
            if opt_size < 32:
                raise ValueError(f"Truncated PE32 optional header: {path}")
            self.image_base = struct.unpack_from("<I", self.data, opt_off + 28)[0]
            self.is_pe64 = False
        elif magic == 0x20B:
            # PE32+
            if opt_size < 32:
                raise ValueError(f"Truncated PE32+ optional header: {path}")
            self.image_base = struct.unpack_from("<Q", self.data, opt_off + 24)[0]
            self.is_pe64 = True
        else:
            raise ValueError(f"Unsupported PE optional header magic 0x{magic:x}: {path}")

        sec_table_off = opt_off + opt_size
        self.sections: list[tuple[int, int, int, int]] = []
        for idx in range(num_sections):
            entry_off = sec_table_off + idx * 40
            if entry_off + 40 > len(self.data):
                raise ValueError(f"Truncated PE section table at section {idx}: {path}")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", self.data, entry_off + 8)
            self.sections.append((vaddr, vsize, rptr, rsize))

    def va_to_offset(self, va: int) -> int | None:
        rva = va - self.image_base
        if rva < 0:
            return None
        for vaddr, vsize, rptr, rsize in self.sections:
            span = max(vsize, rsize)
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta < rsize:
                    return rptr + delta
                return None
        return None

    def read_va(self, va: int, size: int) -> bytes:
        if size < 0:
            raise ValueError(f"Negative read size {size} for VA {_format_va(va)}")
        if size == 0:
            return b""
        off = self.va_to_offset(va)
        if off is None or off + size > len(self.data):
            raise ValueError(
                f"VA {_format_va(va)} (size {size}) is not mapped in raw PE sections of {self.path.name}"
            )
        return self.data[off : off + size]


# ---------------------------------------------------------------------------
# Clean-Room Recipe Exporter (win2win.target-recipe.v1)
# ---------------------------------------------------------------------------


def _strip_forbidden_keys(obj: Any) -> Any:
    """Recursively deep-copy JSON-like structure, removing all binary byte fields."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if k in FORBIDDEN_RECIPE_KEYS:
                continue
            cleaned[k] = _strip_forbidden_keys(v)
        return cleaned
    if isinstance(obj, list):
        return [_strip_forbidden_keys(item) for item in obj]
    return obj


def _assert_recipe_clean(recipe: dict[str, Any]) -> None:
    """Fail-closed guard ensuring zero code_hex / prefix_hex keys exist in recipe."""
    ce, cb, pe, pb = _scan_json_object(recipe)
    if ce or cb or pe or pb:
        raise AssertionError(
            f"Clean-room invariant violated: recipe still contains "
            f"code_hex=({ce},{cb}B) prefix=({pe},{pb}B)"
        )


def export_recipe(
    *,
    profile_path: Path | None = None,
    hooks_path: Path | None = None,
    target_name: str | None = None,
    hooks_limit: int = 0,
) -> dict[str, Any]:
    """Export a 100% DMCA-clean win2win.target-recipe.v1 from profile and/or hooks."""
    if profile_path is None and hooks_path is None:
        raise ValueError("At least one of profile_path or hooks_path must be provided.")

    profile_data: dict[str, Any] | None = None
    hooks_data: dict[str, Any] | None = None

    if profile_path is not None:
        profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
        if not isinstance(profile_data, dict):
            raise ValueError(f"Profile JSON must be an object: {profile_path}")

    if hooks_path is not None:
        hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
        if not isinstance(hooks_data, dict):
            raise ValueError(f"Hooks JSON must be an object: {hooks_path}")

    sha_profile = profile_data.get("image_sha256") if profile_data else None
    sha_hooks = hooks_data.get("image_sha256") if hooks_data else None

    if sha_profile and sha_hooks and sha_profile.lower() != sha_hooks.lower():
        raise ValueError(
            f"Target PE SHA-256 mismatch between profile ({sha_profile}) and hooks ({sha_hooks})."
        )

    target_sha = (sha_profile or sha_hooks or "").lower()
    if not _HEX64_RE.match(target_sha):
        raise ValueError(
            f"Valid 64-hex image_sha256 is required to export a SHA-bound recipe (got {target_sha!r})."
        )

    resolved_target_name = (
        target_name
        or (hooks_data.get("target") if hooks_data else None)
        or (profile_data.get("target") if profile_data else None)
        or "target.exe"
    )
    preferred_base = (
        (hooks_data.get("preferred_image_base") if hooks_data else None)
        or (profile_data.get("preferred_image_base") if profile_data else None)
        or "0x00400000"
    )

    recipe: dict[str, Any] = {
        "schema": RECIPE_SCHEMA,
        "target_name": resolved_target_name,
        "target_pe_sha256": target_sha,
        "preferred_image_base": preferred_base,
    }

    if profile_data is not None:
        recipe["profile_name"] = profile_data.get("name", profile_path.parent.name if profile_path else "unnamed")

        # Clean regions: VA, end_va, size, sha256, plus symbolic/calling-conv/struct hints (ZERO code_hex).
        clean_regions: dict[str, dict[str, Any]] = {}
        raw_regions = profile_data.get("regions", {})
        if isinstance(raw_regions, dict):
            for rname, rmeta in raw_regions.items():
                if not isinstance(rmeta, dict):
                    continue
                start_va = _parse_va(rmeta.get("start") or rmeta.get("va"))
                end_va = _parse_va(rmeta.get("end") or rmeta.get("end_va"))
                size = rmeta.get("size")
                if size is None and start_va is not None and end_va is not None:
                    size = end_va - start_va
                if end_va is None and start_va is not None and isinstance(size, int):
                    end_va = start_va + size
                entry: dict[str, Any] = {
                    "va": _format_va(start_va) if start_va is not None else rmeta.get("start"),
                    "end_va": _format_va(end_va) if end_va is not None else rmeta.get("end"),
                    "size": int(size) if isinstance(size, int) else 0,
                }
                if "sha256" in rmeta:
                    entry["sha256"] = rmeta["sha256"]
                for meta_key in (
                    "calling_convention",
                    "symbol_name",
                    "struct_hints",
                    "notes",
                ):
                    if meta_key in rmeta:
                        entry[meta_key] = _strip_forbidden_keys(rmeta[meta_key])
                clean_regions[rname] = entry
        recipe["regions"] = clean_regions

        # Preserve non-copyrighted metadata & test scenario seeds with all binary fields stripped.
        for field in (
            "data_regions",
            "ordered_slots",
            "imports",
            "globals",
            "buffers",
            "stubs",
            "struct_hints",
            "scenarios",
            "extract",
        ):
            if field in profile_data:
                recipe[field] = _strip_forbidden_keys(profile_data[field])

        # Preserve only entry_symbol from build (never embed copyrighted source files).
        if isinstance(profile_data.get("build"), dict):
            build_meta: dict[str, Any] = {}
            if "entry_symbol" in profile_data["build"]:
                build_meta["entry_symbol"] = profile_data["build"]["entry_symbol"]
            if build_meta:
                recipe["build"] = build_meta

    if hooks_data is not None:
        raw_hooks = hooks_data.get("hooks", [])
        if hooks_limit > 0:
            raw_hooks = raw_hooks[:hooks_limit]
        clean_hooks: list[dict[str, Any]] = []
        for h in raw_hooks:
            if not isinstance(h, dict):
                continue
            prefix_raw = (
                h.get("expected_prefix_hex")
                or h.get("prefix_hex")
                or h.get("expected_prefix")
            )
            prefix_len = _hex_byte_len(prefix_raw) if prefix_raw else 5
            if prefix_len <= 0:
                prefix_len = 5
            clean_h: dict[str, Any] = {
                "name": h.get("name", ""),
                "target_va": h.get("target_va") or h.get("va"),
                "prefix_len": prefix_len,
            }
            for opt_key in ("module", "calling_convention", "verified_profile"):
                if opt_key in h:
                    clean_h[opt_key] = h[opt_key]
            clean_hooks.append(clean_h)
        recipe["hooks"] = clean_hooks

    _assert_recipe_clean(recipe)
    return recipe


# ---------------------------------------------------------------------------
# Local PE-Bound Materializer
# ---------------------------------------------------------------------------


def materialize_recipe(
    *,
    recipe: dict[str, Any],
    pe_path: Path,
    include_region_code_hex: bool = True,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Verify PE SHA-256 (fail-closed) and materialize local profile.json and/or hooks.json."""
    if recipe.get("schema") != RECIPE_SCHEMA:
        raise ValueError(
            f"Unsupported recipe schema {recipe.get('schema')!r} (expected {RECIPE_SCHEMA!r})."
        )

    expected_sha = str(recipe.get("target_pe_sha256", "")).lower()
    if not _HEX64_RE.match(expected_sha):
        raise ValueError(f"Recipe has invalid target_pe_sha256: {expected_sha!r}")

    pe = PEImage(pe_path)
    if pe.sha256.lower() != expected_sha:
        raise ValueError(
            f"PE SHA-256 mismatch (fail-closed): expected {expected_sha}, "
            f"got {pe.sha256.lower()} for {pe_path}"
        )

    materialized_profile: dict[str, Any] | None = None
    materialized_hooks: dict[str, Any] | None = None

    if "regions" in recipe:
        regions_out: dict[str, dict[str, Any]] = {}
        for rname, rmeta in recipe["regions"].items():
            start_va = _parse_va(rmeta.get("va") or rmeta.get("start"))
            size = rmeta.get("size")
            end_va = _parse_va(rmeta.get("end_va") or rmeta.get("end"))
            if start_va is None:
                raise ValueError(f"Region {rname!r} missing valid start VA.")
            if size is None and end_va is not None:
                size = end_va - start_va
            if end_va is None and isinstance(size, int):
                end_va = start_va + size
            if not isinstance(size, int) or size < 0 or end_va is None:
                raise ValueError(f"Region {rname!r} missing valid size/end_va.")

            raw_bytes = pe.read_va(start_va, size)
            actual_rsha = _sha256_bytes(raw_bytes)
            expected_rsha = rmeta.get("sha256")
            if expected_rsha and actual_rsha.lower() != str(expected_rsha).lower():
                raise ValueError(
                    f"Region {rname!r} SHA-256 mismatch at {_format_va(start_va)}: "
                    f"expected {expected_rsha}, got {actual_rsha}"
                )

            region_entry: dict[str, Any] = {
                "start": _format_va(start_va),
                "end": _format_va(end_va),
                "sha256": actual_rsha,
            }
            if include_region_code_hex:
                region_entry["code_hex"] = raw_bytes.hex()
            for meta_key in (
                "calling_convention",
                "symbol_name",
                "struct_hints",
                "notes",
            ):
                if meta_key in rmeta:
                    region_entry[meta_key] = rmeta[meta_key]
            regions_out[rname] = region_entry

        materialized_profile = {
            "schema": PROFILE_SCHEMA,
            "name": recipe.get("profile_name", "materialized_profile"),
            "image_sha256": pe.sha256.lower(),
            "regions": regions_out,
        }
        for field in (
            "data_regions",
            "ordered_slots",
            "imports",
            "globals",
            "buffers",
            "stubs",
            "struct_hints",
            "scenarios",
            "extract",
            "build",
        ):
            if field in recipe:
                materialized_profile[field] = recipe[field]

    if "hooks" in recipe:
        hooks_out: list[dict[str, Any]] = []
        for h in recipe["hooks"]:
            va = _parse_va(h.get("target_va"))
            if va is None:
                raise ValueError(f"Hook {h.get('name')!r} missing valid target_va.")
            prefix_len = int(h.get("prefix_len", 5))
            prefix_bytes = pe.read_va(va, prefix_len)
            entry: dict[str, Any] = {
                "name": h.get("name", ""),
            }
            if "module" in h:
                entry["module"] = h["module"]
            entry["target_va"] = _format_va(va)
            entry["expected_prefix_hex"] = prefix_bytes.hex()
            if "calling_convention" in h:
                entry["calling_convention"] = h["calling_convention"]
            if "verified_profile" in h:
                entry["verified_profile"] = h["verified_profile"]
            hooks_out.append(entry)

        materialized_hooks = {
            "schema": HOOKS_SCHEMA,
            "target": recipe.get("target_name", pe_path.name),
            "image_sha256": pe.sha256.lower(),
            "preferred_image_base": recipe.get(
                "preferred_image_base", _format_va(pe.image_base)
            ),
            "hooks": hooks_out,
        }

    return materialized_profile, materialized_hooks


# ---------------------------------------------------------------------------
# Backup-First Private Pack Exporter (Strictly Read-Only on Source Repo)
# ---------------------------------------------------------------------------


def _build_git_filter_repo_command(flagged_files: list[dict[str, Any]]) -> str:
    """Build exact one-time git filter-repo command to scrub game-derived history."""
    paths: list[str] = []
    has_profiles = any(f["bucket"] == "profiles" for f in flagged_files)
    if has_profiles:
        # Detect prefix (tools/source-reconstruction/profiles/ vs profiles/)
        sample = next(f["path"] for f in flagged_files if f["bucket"] == "profiles")
        if sample.startswith("tools/source-reconstruction/profiles/"):
            paths.append("--path tools/source-reconstruction/profiles/")
        else:
            paths.append("--path profiles/")

    hybrid_incs = [
        f["path"]
        for f in flagged_files
        if f["bucket"] == "hybrid_loader" and f["path"].endswith("_hooks.inc")
    ]
    if hybrid_incs:
        if hybrid_incs[0].startswith("tools/source-reconstruction/hybrid_loader/"):
            paths.append("--path-glob 'tools/source-reconstruction/hybrid_loader/*_hooks.inc'")
        else:
            paths.append("--path-glob 'hybrid_loader/*_hooks.inc'")

    for f in flagged_files:
        p = f["path"]
        if f["bucket"] == "profiles":
            continue
        if f["bucket"] == "hybrid_loader" and p.endswith("_hooks.inc"):
            continue
        paths.append(f"--path {p}")

    if not paths:
        return "# Repository is already clean; no git filter-repo scrub required."
    return "git filter-repo --invert-paths " + " ".join(paths)


def export_private_pack(
    *,
    dest_dir: Path,
    root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Copy all flagged game-derived files into dest_dir and SHA-256-verify them.

    Strictly read-only on ``root`` — never deletes or modifies any source files.
    """
    root = root.resolve()
    dest_dir = dest_dir.resolve()
    audit = audit_repository(root=root)

    files_root = dest_dir / "files"
    files_root.mkdir(parents=True, exist_ok=True)

    manifest_entries: list[dict[str, Any]] = []
    total_bytes = 0

    for item in audit["flagged_files"]:
        rel_posix = item["path"]
        src_path = root / rel_posix
        dst_path = files_root / rel_posix
        dst_path.parent.mkdir(parents=True, exist_ok=True)

        src_sha = _sha256_file(src_path)
        shutil.copy2(src_path, dst_path)
        dst_sha = _sha256_file(dst_path)

        if src_sha != dst_sha:
            raise RuntimeError(
                f"SHA-256 verification failed after copy for {rel_posix}: "
                f"src={src_sha} dst={dst_sha}"
            )

        size_bytes = dst_path.stat().st_size
        total_bytes += size_bytes
        manifest_entries.append(
            {
                "relative_path": rel_posix,
                "bucket": item["bucket"],
                "size_bytes": size_bytes,
                "sha256": dst_sha,
                "reasons": item["reasons"],
            }
        )

    filter_cmd = _build_git_filter_repo_command(audit["flagged_files"])
    manifest: dict[str, Any] = {
        "schema": PACK_MANIFEST_SCHEMA,
        "source_root": str(root),
        "destination": str(dest_dir),
        "file_count": len(manifest_entries),
        "total_bytes": total_bytes,
        "verified_all_sha256": True,
        "audit_summary": audit["summary"],
        "audit_breakdown": audit["breakdown"],
        "git_filter_repo_command": filter_cmd,
        "files": manifest_entries,
    }

    manifest_path = dest_dir / "pack_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    """Allow both subcommand form ('audit') and flag form ('--audit')."""
    args = list(argv)
    if not args:
        return args
    flag_map = {
        "--audit": "audit",
        "--export-recipe": "export-recipe",
        "--materialize": "materialize",
        "--export-private-pack": "export-private-pack",
    }
    if args[0] in flag_map:
        args[0] = flag_map[args[0]]
    return args


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cleanroom_recipes.py",
        description="DMCA-Safe Clean-Room Audit, SHA-Bound Recipe Export/Materialization, and Private Pack Exporter.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser(
        "audit",
        help="Scan repo for code_hex bytes, 5-byte prefixes, and PE-bound reconstructed sources.",
    )
    p_audit.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository or directory root to scan (default: repo root).",
    )
    p_audit.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write full win2win.cleanroom-audit.v1 JSON report.",
    )
    p_audit.add_argument(
        "--json",
        action="store_true",
        help="Print JSON report to stdout instead of human summary.",
    )
    p_audit.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any clean-room violations are found.",
    )

    # export-recipe
    p_exp = sub.add_parser(
        "export-recipe",
        help="Export a 100% DMCA-clean win2win.target-recipe.v1 JSON (zero code_hex / prefix_hex).",
    )
    p_exp.add_argument(
        "--profile",
        type=Path,
        default=None,
        help="Path to input profile.json.",
    )
    p_exp.add_argument(
        "--hooks",
        type=Path,
        default=None,
        help="Path to input hooks manifest JSON (e.g. bfbc2_hooks.json).",
    )
    p_exp.add_argument(
        "--target-name",
        type=str,
        default=None,
        help="Optional target executable name (e.g. BFBC2Game.exe).",
    )
    p_exp.add_argument(
        "--hooks-limit",
        type=int,
        default=0,
        help="Optional cap on number of hooks exported (0 = all).",
    )
    p_exp.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output recipe JSON path (prints to stdout if omitted).",
    )

    # materialize
    p_mat = sub.add_parser(
        "materialize",
        help="Verify PE SHA-256 (fail-closed) and materialize local profile.json / hooks.json from recipe.",
    )
    p_mat.add_argument(
        "--recipe",
        type=Path,
        required=True,
        help="Path to win2win.target-recipe.v1 JSON.",
    )
    p_mat.add_argument(
        "--pe",
        type=Path,
        required=True,
        help="Path to user's legally owned target PE executable.",
    )
    p_mat.add_argument(
        "--out-profile",
        type=Path,
        default=None,
        help="Output path for materialized profile.json.",
    )
    p_mat.add_argument(
        "--out-hooks",
        type=Path,
        default=None,
        help="Output path for materialized hooks.json.",
    )
    p_mat.add_argument(
        "--no-region-code-hex",
        action="store_true",
        help="Omit code_hex from materialized profile regions (verify region SHA-256 only).",
    )

    # export-private-pack
    p_pack = sub.add_parser(
        "export-private-pack",
        help="Copy all flagged game-derived files into dest_dir with SHA-256 manifest (read-only on repo).",
    )
    p_pack.add_argument(
        "dest_dir",
        type=Path,
        help="Destination directory for private backup pack.",
    )
    p_pack.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="Repository or directory root to back up (default: repo root).",
    )
    p_pack.add_argument(
        "--json",
        action="store_true",
        help="Print pack manifest JSON to stdout.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = sys.argv[1:] if argv is None else list(argv)
    args = build_parser().parse_args(_normalize_argv(raw_args))

    if args.command == "audit":
        report = audit_repository(root=args.root)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(format_audit_summary(report))
        if args.strict and not report["clean"]:
            return 1
        return 0

    if args.command == "export-recipe":
        try:
            recipe = export_recipe(
                profile_path=args.profile,
                hooks_path=args.hooks,
                target_name=args.target_name,
                hooks_limit=args.hooks_limit,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"cleanroom export-recipe error: {exc}", file=sys.stderr)
            return 1
        text = json.dumps(recipe, indent=2) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
            print(
                f"Exported clean-room recipe ({RECIPE_SCHEMA}) -> {args.output} "
                f"(regions={len(recipe.get('regions', {}))}, hooks={len(recipe.get('hooks', []))})"
            )
        else:
            print(text, end="")
        return 0

    if args.command == "materialize":
        try:
            recipe = json.loads(args.recipe.read_text(encoding="utf-8"))
            prof, hooks = materialize_recipe(
                recipe=recipe,
                pe_path=args.pe,
                include_region_code_hex=not args.no_region_code_hex,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"cleanroom materialize error: {exc}", file=sys.stderr)
            return 1

        if args.out_profile is not None:
            if prof is None:
                print(
                    "cleanroom materialize error: recipe contains no profile regions.",
                    file=sys.stderr,
                )
                return 1
            args.out_profile.parent.mkdir(parents=True, exist_ok=True)
            args.out_profile.write_text(json.dumps(prof, indent=2) + "\n", encoding="utf-8")

        if args.out_hooks is not None:
            if hooks is None:
                print(
                    "cleanroom materialize error: recipe contains no hooks.",
                    file=sys.stderr,
                )
                return 1
            args.out_hooks.parent.mkdir(parents=True, exist_ok=True)
            args.out_hooks.write_text(json.dumps(hooks, indent=2) + "\n", encoding="utf-8")

        print(
            f"Materialized recipe from {args.pe.name} "
            f"(sha256={recipe['target_pe_sha256'][:16]}..., "
            f"regions={len(prof['regions']) if prof else 0}, "
            f"hooks={len(hooks['hooks']) if hooks else 0})"
        )
        return 0

    if args.command == "export-private-pack":
        try:
            manifest = export_private_pack(dest_dir=args.dest_dir, root=args.root)
        except (OSError, RuntimeError) as exc:
            print(f"cleanroom export-private-pack error: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(manifest, indent=2))
        else:
            print(
                f"Exported private pack -> {manifest['destination']} "
                f"({manifest['file_count']:,} files, {manifest['total_bytes']:,} bytes, "
                f"all SHA-256 verified)"
            )
            print(f"Manifest: {Path(manifest['destination']) / 'pack_manifest.json'}")
            print("One-time history scrub command (run only after verifying backup):")
            print(f"  {manifest['git_filter_repo_command']}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
