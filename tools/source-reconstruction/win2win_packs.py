#!/usr/bin/env python3
"""Clean-room compiler, CRT, framework, and middleware signature pack registry & scanner.

Provides:
- Pack loading, strict clean-room schema validation, listing, and merging
  (``load_pack``, ``load_all_packs``, ``validate_pack``, ``merge_packs``).
- Fast O(N) artifact scanner (``scan_artifacts_with_packs``) matching DLL imports,
  imported symbols, RTTI class names, strings, and normalized mnemonic skeletons
  using O(1) exact hash tables and combined C-speed prefilter regexes.
- Zero-dependency PE32/PE32+ scanner (``scan_pe_with_packs``) built on
  ``safe_pe_parser.SafePE``.
- CLI interface: ``--list``, ``--validate``, ``--scan-pe <exe>``, ``--packs <csv>``,
  ``--report-out <json>``, ``--help``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import fnmatch
import hashlib
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

PACK_SCHEMA = "win2win.signature-pack.v1"
SCAN_SCHEMA = "win2win.pack-scan.v1"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_PACKS_DIR = REPO_ROOT / "packs"

SIGNATURE_CHANNELS: tuple[str, ...] = (
    "dll_imports",
    "symbol_imports",
    "rtti_patterns",
    "string_markers",
    "skeleton_patterns",
)

ALLOWED_CATEGORIES: frozenset[str] = frozenset(
    {"compiler_crt", "framework", "middleware", "engine", "custom"}
)
ALLOWED_ECOSYSTEM_KINDS: frozenset[str] = frozenset(
    {"compiler", "crt", "framework", "middleware", "engine", "library"}
)
ALLOWED_MATCH_MODES: frozenset[str] = frozenset(
    {"exact", "glob", "substring", "regex"}
)
# Clean-room invariant: binary machine-code keys are strictly forbidden in packs.
FORBIDDEN_PACK_KEYS: frozenset[str] = frozenset(
    {
        "code_hex",
        "prefix_hex",
        "expected_prefix_hex",
        "expected_prefix",
        "bytes_hex",
    }
)

_PACK_ID_RE = re.compile(r"^[a-z0-9_]+$")
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{4,256}")
_UTF16_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,128}")
_WS_RE = re.compile(r"\s+")


class PackValidationError(ValueError):
    """Raised when a signature pack violates schema or clean-room invariants."""


def _normalize_skeleton(text: str) -> str:
    """Normalize whitespace and casing for mnemonic-skeleton matching."""
    return _WS_RE.sub(" ", text.strip().lower())


def _find_forbidden_keys(obj: Any, path: str = "$") -> list[str]:
    """Recursively locate any forbidden binary-byte keys inside a JSON object."""
    found: list[str] = []
    stack: list[tuple[str, Any]] = [(path, obj)]
    while stack:
        cur_path, cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                child_path = f"{cur_path}.{k}"
                if k in FORBIDDEN_PACK_KEYS:
                    found.append(child_path)
                elif isinstance(v, (dict, list)):
                    stack.append((child_path, v))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                if isinstance(item, (dict, list)):
                    stack.append((f"{cur_path}[{idx}]", item))
    return found


def validate_pack(
    pack: Mapping[str, Any], *, source_name: str = "<pack>"
) -> list[str]:
    """Validate a signature pack dict against ``win2win.signature-pack.v1``.

    Returns a list of validation error strings (empty list means valid).
    """
    errors: list[str] = []
    if not isinstance(pack, Mapping):
        return [f"{source_name}: pack root must be a JSON object"]

    # 1. Clean-room invariant check
    forbidden = _find_forbidden_keys(pack)
    for fpath in forbidden:
        errors.append(
            f"{source_name}: forbidden binary key at {fpath} (violates clean-room rule)"
        )

    if pack.get("clean_room") is not True:
        errors.append(f"{source_name}: 'clean_room' must be boolean true")

    # 2. Required top-level metadata
    if pack.get("schema") != PACK_SCHEMA:
        errors.append(
            f"{source_name}: unsupported schema {pack.get('schema')!r} "
            f"(expected {PACK_SCHEMA!r})"
        )

    pack_id = pack.get("pack_id")
    if not isinstance(pack_id, str) or not _PACK_ID_RE.match(pack_id):
        errors.append(
            f"{source_name}: 'pack_id' must be a non-empty snake_case string"
        )

    for req_str in ("name", "version", "description"):
        val = pack.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{source_name}: missing or empty '{req_str}'")

    category = pack.get("category")
    if category not in ALLOWED_CATEGORIES:
        errors.append(
            f"{source_name}: invalid category {category!r} "
            f"(allowed: {sorted(ALLOWED_CATEGORIES)})"
        )

    ecosystems = pack.get("ecosystems")
    if not isinstance(ecosystems, list) or not ecosystems:
        errors.append(f"{source_name}: 'ecosystems' must be a non-empty list")
        return errors

    seen_eco_ids: set[str] = set()
    for idx, eco in enumerate(ecosystems):
        epfx = f"{source_name}: ecosystems[{idx}]"
        if not isinstance(eco, Mapping):
            errors.append(f"{epfx} must be an object")
            continue

        eco_id = eco.get("id")
        if not isinstance(eco_id, str) or not _PACK_ID_RE.match(eco_id):
            errors.append(f"{epfx}.id must be a non-empty snake_case string")
        elif eco_id in seen_eco_ids:
            errors.append(f"{epfx}.id duplicate ecosystem id {eco_id!r}")
        else:
            seen_eco_ids.add(eco_id)

        if not isinstance(eco.get("name"), str) or not eco["name"].strip():
            errors.append(f"{epfx}.name must be a non-empty string")

        kind = eco.get("kind")
        if kind not in ALLOWED_ECOSYSTEM_KINDS:
            errors.append(
                f"{epfx}.kind invalid {kind!r} (allowed: {sorted(ALLOWED_ECOSYSTEM_KINDS)})"
            )

        ccs = eco.get("calling_conventions")
        if not isinstance(ccs, list) or not all(
            isinstance(c, str) and c.strip() for c in ccs
        ):
            errors.append(
                f"{epfx}.calling_conventions must be a list of non-empty strings"
            )

        sigs = eco.get("signatures")
        if not isinstance(sigs, Mapping):
            errors.append(f"{epfx}.signatures must be an object")
            continue

        total_rules = 0
        for ch_name, ch_rules in sigs.items():
            if ch_name not in SIGNATURE_CHANNELS:
                errors.append(
                    f"{epfx}.signatures unknown channel {ch_name!r} "
                    f"(allowed: {list(SIGNATURE_CHANNELS)})"
                )
                continue
            if not isinstance(ch_rules, list):
                errors.append(f"{epfx}.signatures.{ch_name} must be a list")
                continue
            for r_idx, rule in enumerate(ch_rules):
                rpfx = f"{epfx}.signatures.{ch_name}[{r_idx}]"
                if not isinstance(rule, Mapping):
                    errors.append(f"{rpfx} must be an object")
                    continue
                pat = rule.get("pattern")
                mode = rule.get("match")
                weight = rule.get("weight")
                label = rule.get("label")
                if not isinstance(pat, str) or not pat:
                    errors.append(f"{rpfx}.pattern must be a non-empty string")
                if mode not in ALLOWED_MATCH_MODES:
                    errors.append(
                        f"{rpfx}.match invalid {mode!r} "
                        f"(allowed: {sorted(ALLOWED_MATCH_MODES)})"
                    )
                elif mode == "regex" and isinstance(pat, str):
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        errors.append(f"{rpfx}.pattern invalid regex: {exc}")
                if (
                    isinstance(weight, bool)
                    or not isinstance(weight, (int, float))
                    or not (0.0 < float(weight) <= 2.0)
                ):
                    errors.append(
                        f"{rpfx}.weight must be a number in (0.0, 2.0]"
                    )
                if not isinstance(label, str) or not label.strip():
                    errors.append(f"{rpfx}.label must be a non-empty string")
                total_rules += 1

        if total_rules == 0:
            errors.append(f"{epfx} must define at least one signature rule")

        for hint_key in ("library_hints", "struct_hints"):
            hints = eco.get(hint_key, [])
            if not isinstance(hints, list) or not all(
                isinstance(h, Mapping) for h in hints
            ):
                errors.append(f"{epfx}.{hint_key} must be a list of objects")

    return errors


def load_pack(path: Path | str, *, validate: bool = True) -> dict[str, Any]:
    """Load a single ``win2win.signature-pack.v1`` JSON file."""
    pack_path = Path(path)
    try:
        raw = json.loads(pack_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PackValidationError(f"Failed to load pack {pack_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise PackValidationError(f"Pack {pack_path} root must be a JSON object")

    if validate:
        errs = validate_pack(raw, source_name=pack_path.name)
        if errs:
            raise PackValidationError("; ".join(errs))
    return raw


def discover_pack_files(packs_dir: Path | str | None = None) -> list[Path]:
    """Return sorted ``*.json`` pack files in ``packs_dir``."""
    base = Path(packs_dir) if packs_dir is not None else DEFAULT_PACKS_DIR
    if not base.is_dir():
        return []
    return sorted(p for p in base.glob("*.json") if p.is_file())


def load_all_packs(
    packs_dir: Path | str | None = None,
    *,
    pack_ids: Sequence[str] | None = None,
    validate: bool = True,
) -> list[dict[str, Any]]:
    """Load all (or selected) signature packs from ``packs_dir`` or explicit paths."""
    base = Path(packs_dir) if packs_dir is not None else DEFAULT_PACKS_DIR
    loaded: list[dict[str, Any]] = []

    if pack_ids:
        requested = [p.strip() for p in pack_ids if p and p.strip()]
        available_by_id: dict[str, Path] = {}
        for fp in discover_pack_files(base):
            available_by_id[fp.stem.lower()] = fp

        seen_paths: set[Path] = set()
        for item in requested:
            cand = Path(item)
            if cand.is_file():
                resolved = cand.resolve()
            elif item.lower() in available_by_id:
                resolved = available_by_id[item.lower()].resolve()
            elif (base / f"{item}.json").is_file():
                resolved = (base / f"{item}.json").resolve()
            else:
                raise PackValidationError(
                    f"Unknown pack {item!r} (available: {sorted(available_by_id)})"
                )
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                loaded.append(load_pack(resolved, validate=validate))
        return loaded

    for fp in discover_pack_files(base):
        loaded.append(load_pack(fp, validate=validate))
    return loaded


def merge_packs(packs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Merge multiple validated packs into a single combined pack view."""
    merged_ecosystems: list[dict[str, Any]] = []
    seen_eco_ids: set[str] = set()
    source_pack_ids: list[str] = []

    for pack in packs:
        pid = str(pack.get("pack_id", "unknown"))
        source_pack_ids.append(pid)
        for eco in pack.get("ecosystems", []):
            eco_id = str(eco["id"])
            if eco_id in seen_eco_ids:
                raise PackValidationError(
                    f"Duplicate ecosystem id {eco_id!r} while merging packs {source_pack_ids}"
                )
            seen_eco_ids.add(eco_id)
            eco_copy = dict(eco)
            eco_copy["_pack_id"] = pid
            merged_ecosystems.append(eco_copy)

    return {
        "schema": PACK_SCHEMA,
        "pack_id": "merged",
        "name": "Merged Signature Packs",
        "version": "1.0.0",
        "category": "custom",
        "clean_room": True,
        "description": f"Merged view of packs: {', '.join(source_pack_ids)}",
        "source_packs": source_pack_ids,
        "ecosystems": merged_ecosystems,
    }


# ---------------------------------------------------------------------------
# Fast O(N) Compiled Pack Index & Artifact Scanner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _CompiledRule:
    rule_idx: int
    ecosystem_id: str
    channel: str
    pattern: str
    match_mode: str
    weight: float
    label: str
    regex: re.Pattern[str] | None = None
    substring: str | None = None


class PackIndex:
    """Pre-compiled O(N) matcher index over one or more signature packs."""

    def __init__(self, packs: Sequence[Mapping[str, Any]]) -> None:
        merged = merge_packs(packs)
        self.pack_ids: tuple[str, ...] = tuple(merged["source_packs"])
        self.ecosystems: dict[str, dict[str, Any]] = {
            eco["id"]: eco for eco in merged["ecosystems"]
        }

        # Exact hash tables per channel: key -> list[_CompiledRule]
        self._exact: dict[str, dict[str, list[_CompiledRule]]] = {
            ch: {} for ch in SIGNATURE_CHANNELS
        }
        # Non-exact rules per channel + single combined fast-reject regex
        self._scan_rules: dict[str, list[_CompiledRule]] = {
            ch: [] for ch in SIGNATURE_CHANNELS
        }
        self._prefilter_re: dict[str, re.Pattern[str] | None] = {
            ch: None for ch in SIGNATURE_CHANNELS
        }

        rule_counter = 0
        prefilter_parts: dict[str, list[str]] = {
            ch: [] for ch in SIGNATURE_CHANNELS
        }

        for eco_id, eco in self.ecosystems.items():
            sigs = eco.get("signatures", {})
            for ch in SIGNATURE_CHANNELS:
                is_ci = ch in ("dll_imports", "skeleton_patterns")
                flags = re.IGNORECASE if is_ci else 0
                for raw_rule in sigs.get(ch, []):
                    pat = str(raw_rule["pattern"])
                    mode = str(raw_rule["match"])
                    weight = float(raw_rule["weight"])
                    label = str(raw_rule["label"])
                    rule_counter += 1

                    if mode == "exact":
                        key = (
                            _normalize_skeleton(pat)
                            if ch == "skeleton_patterns"
                            else (pat.lower() if is_ci else pat)
                        )
                        crule = _CompiledRule(
                            rule_idx=rule_counter,
                            ecosystem_id=eco_id,
                            channel=ch,
                            pattern=pat,
                            match_mode=mode,
                            weight=weight,
                            label=label,
                        )
                        self._exact[ch].setdefault(key, []).append(crule)
                    elif mode == "substring":
                        needle = (
                            _normalize_skeleton(pat)
                            if ch == "skeleton_patterns"
                            else (pat.lower() if is_ci else pat)
                        )
                        crule = _CompiledRule(
                            rule_idx=rule_counter,
                            ecosystem_id=eco_id,
                            channel=ch,
                            pattern=pat,
                            match_mode=mode,
                            weight=weight,
                            label=label,
                            substring=needle,
                        )
                        self._scan_rules[ch].append(crule)
                        prefilter_parts[ch].append(re.escape(needle))
                    elif mode == "glob":
                        glob_pat = pat.lower() if is_ci else pat
                        rx_str = fnmatch.translate(glob_pat)
                        rx = re.compile(rx_str, flags)
                        crule = _CompiledRule(
                            rule_idx=rule_counter,
                            ecosystem_id=eco_id,
                            channel=ch,
                            pattern=pat,
                            match_mode=mode,
                            weight=weight,
                            label=label,
                            regex=rx,
                        )
                        self._scan_rules[ch].append(crule)
                        prefilter_parts[ch].append(f"(?:{rx_str})")
                    elif mode == "regex":
                        rx = re.compile(pat, flags)
                        crule = _CompiledRule(
                            rule_idx=rule_counter,
                            ecosystem_id=eco_id,
                            channel=ch,
                            pattern=pat,
                            match_mode=mode,
                            weight=weight,
                            label=label,
                            regex=rx,
                        )
                        self._scan_rules[ch].append(crule)
                        prefilter_parts[ch].append(f"(?:{pat})")

        for ch in SIGNATURE_CHANNELS:
            parts = prefilter_parts[ch]
            if parts:
                is_ci = ch in ("dll_imports", "skeleton_patterns")
                flags = re.IGNORECASE if is_ci else 0
                self._prefilter_re[ch] = re.compile("|".join(parts), flags)

    def _match_channel(
        self,
        channel: str,
        items: Sequence[str],
        hits: dict[tuple[str, str, int], tuple[_CompiledRule, str]],
    ) -> None:
        exact_map = self._exact[channel]
        scan_rules = self._scan_rules[channel]
        prefilter = self._prefilter_re[channel]
        is_ci = channel in ("dll_imports", "skeleton_patterns")
        is_skel = channel == "skeleton_patterns"

        for raw_item in items:
            if not raw_item:
                continue
            item = _normalize_skeleton(raw_item) if is_skel else raw_item
            lookup_key = item.lower() if (is_ci and not is_skel) else item

            # O(1) exact hash lookup
            exact_hits = exact_map.get(lookup_key)
            if exact_hits:
                for rule in exact_hits:
                    hkey = (rule.ecosystem_id, channel, rule.rule_idx)
                    if hkey not in hits:
                        hits[hkey] = (rule, raw_item)

            # Single-pass C-speed prefilter for substring/glob/regex rules
            if prefilter is not None and prefilter.search(lookup_key):
                for rule in scan_rules:
                    hkey = (rule.ecosystem_id, channel, rule.rule_idx)
                    if hkey in hits:
                        continue
                    if rule.substring is not None:
                        if rule.substring in lookup_key:
                            hits[hkey] = (rule, raw_item)
                    elif rule.regex is not None and rule.regex.search(lookup_key):
                        hits[hkey] = (rule, raw_item)

    def scan(
        self,
        *,
        dll_imports: Sequence[str] = (),
        symbol_imports: Sequence[str] = (),
        rtti_names: Sequence[str] = (),
        strings: Sequence[str] = (),
        skeletons: Sequence[str] = (),
        min_confidence: float = 0.0,
        target_label: str = "<artifacts>",
    ) -> dict[str, Any]:
        """Run an O(N) scan over normalized artifact lists."""
        hits: dict[tuple[str, str, int], tuple[_CompiledRule, str]] = {}

        self._match_channel("dll_imports", dll_imports, hits)
        self._match_channel("symbol_imports", symbol_imports, hits)
        self._match_channel("rtti_patterns", rtti_names, hits)
        self._match_channel("string_markers", strings, hits)
        self._match_channel("skeleton_patterns", skeletons, hits)

        # Group unique rule hits by ecosystem
        by_eco: dict[str, list[tuple[_CompiledRule, str]]] = {}
        for (_eco_id, _ch, _ridx), pair in hits.items():
            by_eco.setdefault(pair[0].ecosystem_id, []).append(pair)

        detected: list[dict[str, Any]] = []
        cc_scores: dict[str, float] = {}
        cc_sources: dict[str, list[str]] = {}
        all_lib_hints: list[dict[str, Any]] = []
        all_struct_hints: list[dict[str, Any]] = []
        seen_lib_keys: set[tuple[str, str]] = set()
        seen_struct_keys: set[str] = set()

        for eco_id, pairs in by_eco.items():
            eco = self.ecosystems[eco_id]
            raw_score = sum(rule.weight for rule, _ in pairs)
            channels = sorted({rule.channel for rule, _ in pairs})
            effective_score = raw_score + 0.08 * max(0, len(channels) - 1)
            confidence = round(1.0 - math.exp(-effective_score * 1.35), 4)
            if confidence < min_confidence:
                continue

            match_entries = [
                {
                    "channel": rule.channel,
                    "label": rule.label,
                    "pattern": rule.pattern,
                    "match": rule.match_mode,
                    "weight": rule.weight,
                    "evidence": evidence,
                }
                for rule, evidence in sorted(
                    pairs, key=lambda p: (-p[0].weight, p[0].channel, p[0].label)
                )
            ]

            lib_hints = list(eco.get("library_hints", []))
            struct_hints = list(eco.get("struct_hints", []))
            detected.append(
                {
                    "ecosystem_id": eco_id,
                    "name": eco["name"],
                    "pack_id": eco.get("_pack_id", ""),
                    "kind": eco["kind"],
                    "confidence": confidence,
                    "raw_score": round(raw_score, 4),
                    "matched_channels": channels,
                    "matches": match_entries,
                    "calling_conventions": list(eco.get("calling_conventions", [])),
                    "abi_notes": eco.get("abi_notes", ""),
                    "library_hints": lib_hints,
                    "struct_hints": struct_hints,
                }
            )

            # Aggregate calling convention confidence (higher rank for primary convention)
            eco_ccs = list(eco.get("calling_conventions", []))
            for idx, cc in enumerate(eco_ccs):
                decay = 1.0 if idx == 0 else (0.85 if idx == 1 else 0.7)
                contrib = confidence * decay
                if contrib > cc_scores.get(cc, 0.0):
                    cc_scores[cc] = contrib
                cc_sources.setdefault(cc, [])
                if eco_id not in cc_sources[cc]:
                    cc_sources[cc].append(eco_id)

            for lh in lib_hints:
                lk = (str(lh.get("symbol", "")), str(lh.get("calling_convention", "")))
                if lk not in seen_lib_keys:
                    seen_lib_keys.add(lk)
                    entry = dict(lh)
                    entry["ecosystem_id"] = eco_id
                    all_lib_hints.append(entry)

            for sh in struct_hints:
                sk = str(sh.get("name", ""))
                if sk and sk not in seen_struct_keys:
                    seen_struct_keys.add(sk)
                    entry = dict(sh)
                    entry["ecosystem_id"] = eco_id
                    all_struct_hints.append(entry)

        detected.sort(
            key=lambda d: (-d["confidence"], -d["raw_score"], d["ecosystem_id"])
        )

        inferred_ccs = [
            {
                "convention": cc,
                "confidence": round(score, 4),
                "sources": sorted(cc_sources[cc]),
            }
            for cc, score in sorted(
                cc_scores.items(), key=lambda kv: (-kv[1], kv[0])
            )
        ]

        return {
            "schema": SCAN_SCHEMA,
            "target": target_label,
            "packs_loaded": list(self.pack_ids),
            "input_counts": {
                "import_dlls": len(dll_imports),
                "import_symbols": len(symbol_imports),
                "rtti_names": len(rtti_names),
                "strings": len(strings),
                "skeletons": len(skeletons),
            },
            "ecosystems": detected,
            "inferred_calling_conventions": inferred_ccs,
            "library_hints": all_lib_hints,
            "struct_hints": all_struct_hints,
        }


def _normalize_imports(
    imports: Sequence[str] | Mapping[str, Sequence[str]] | None,
) -> tuple[list[str], list[str]]:
    """Normalize import input (mapping or flat list) into (dll_list, symbol_list)."""
    dlls: list[str] = []
    symbols: list[str] = []
    if not imports:
        return dlls, symbols

    if isinstance(imports, Mapping):
        for dll_name, sym_list in imports.items():
            if isinstance(dll_name, str) and dll_name.strip():
                dlls.append(dll_name.strip())
            if sym_list:
                for sym in sym_list:
                    if isinstance(sym, str) and sym.strip():
                        symbols.append(sym.strip())
        return dlls, symbols

    for entry in imports:
        if not isinstance(entry, str):
            continue
        s = entry.strip()
        if not s:
            continue
        if "!" in s:
            dll_part, sym_part = s.split("!", 1)
            if dll_part.strip():
                dlls.append(dll_part.strip())
            if sym_part.strip():
                symbols.append(sym_part.strip())
        elif s.lower().endswith((".dll", ".bpl", ".ocx", ".drv", ".sys")):
            dlls.append(s)
        else:
            symbols.append(s)
    return dlls, symbols


def scan_artifacts_with_packs(
    *,
    imports: Sequence[str] | Mapping[str, Sequence[str]] | None = None,
    rtti_names: Sequence[str] | None = None,
    strings: Sequence[str] | None = None,
    skeletons: Sequence[str] | None = None,
    packs: Sequence[Mapping[str, Any]] | None = None,
    pack_ids: Sequence[str] | None = None,
    packs_dir: Path | str | None = None,
    min_confidence: float = 0.0,
    target_label: str = "<artifacts>",
) -> dict[str, Any]:
    """Scan imports, RTTI names, strings, and mnemonic skeletons with clean-room packs."""
    active_packs = (
        list(packs)
        if packs is not None
        else load_all_packs(packs_dir, pack_ids=pack_ids, validate=True)
    )
    index = PackIndex(active_packs)
    dll_list, sym_list = _normalize_imports(imports)
    return index.scan(
        dll_imports=dll_list,
        symbol_imports=sym_list,
        rtti_names=list(rtti_names) if rtti_names else (),
        strings=list(strings) if strings else (),
        skeletons=list(skeletons) if skeletons else (),
        min_confidence=min_confidence,
        target_label=target_label,
    )


def _extract_pe_strings(data: bytes, *, max_strings: int = 200000) -> list[str]:
    """Extract bounded unique printable ASCII and UTF-16LE strings from PE bytes."""
    seen: set[str] = set()
    out: list[str] = []

    for m in _ASCII_STR_RE.finditer(data):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out

    for m in _UTF16_STR_RE.finditer(data):
        s = m.group(0).decode("utf-16le", errors="ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out

    return out


def _import_safe_pe() -> Any:
    """Import SafePE from sibling safe_pe_parser.py regardless of sys.path."""
    this_dir = str(Path(__file__).resolve().parent)
    if this_dir not in sys.path:
        sys.path.insert(0, this_dir)
    import safe_pe_parser  # type: ignore[import-not-found]

    return safe_pe_parser


def scan_pe_with_packs(
    pe_path: Path | str,
    *,
    packs: Sequence[Mapping[str, Any]] | None = None,
    pack_ids: Sequence[str] | None = None,
    packs_dir: Path | str | None = None,
    min_confidence: float = 0.0,
    max_strings: int = 200000,
) -> dict[str, Any]:
    """Safely parse a PE32/PE32+ file and scan it against clean-room signature packs."""
    path = Path(pe_path)
    raw_bytes = path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    safe_pe_mod = _import_safe_pe()
    pe = safe_pe_mod.SafePE(raw_bytes, source_path=str(path))

    import_map: dict[str, list[str]] = {}
    try:
        for desc in pe.parse_imports():
            syms = [s.name for s in desc.symbols if s.name]
            import_map.setdefault(desc.dll_name, []).extend(syms)
    except safe_pe_mod.SafePEError:
        pass

    export_names: list[str] = []
    try:
        exports = pe.parse_exports()
        if exports is not None:
            for sym in exports.symbols:
                if sym.name:
                    export_names.append(sym.name)
    except safe_pe_mod.SafePEError:
        pass

    rtti_names: list[str] = []
    seen_rtti: set[str] = set()
    try:
        for loc in pe.scan_rtti():
            if loc.type_name and loc.type_name not in seen_rtti:
                seen_rtti.add(loc.type_name)
                rtti_names.append(loc.type_name)
            for base in loc.base_classes:
                if base.type_name and base.type_name not in seen_rtti:
                    seen_rtti.add(base.type_name)
                    rtti_names.append(base.type_name)
    except safe_pe_mod.SafePEError:
        pass

    # Extract strings from readable PE sections (or entire buffer if no sections)
    chunks: list[bytes] = []
    for sec in pe.sections:
        if sec.size_of_raw_data > 0:
            start = sec.pointer_to_raw_data
            end = start + sec.size_of_raw_data
            chunks.append(raw_bytes[start:end])
    extracted_strings = _extract_pe_strings(
        b"\x00".join(chunks) if chunks else raw_bytes, max_strings=max_strings
    )

    if export_names:
        import_map.setdefault("<exports>", []).extend(export_names)

    report = scan_artifacts_with_packs(
        imports=import_map,
        rtti_names=rtti_names,
        strings=extracted_strings,
        packs=packs,
        pack_ids=pack_ids,
        packs_dir=packs_dir,
        min_confidence=min_confidence,
        target_label=path.name,
    )
    report["pe_info"] = {
        "path": str(path),
        "sha256": sha256,
        "format": "PE32+" if pe.is_pe32_plus else "PE32",
        "image_base": f"0x{pe.image_base:08x}",
        "num_sections": len(pe.sections),
    }
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _format_scan_summary(report: dict[str, Any]) -> str:
    lines = [
        f"Win2Win Pack Scan ({report['schema']}) - Target: {report['target']}",
        f"  Packs loaded : {', '.join(report['packs_loaded'])}",
        f"  Ecosystems   : {len(report['ecosystems'])} detected",
    ]
    for eco in report["ecosystems"]:
        ccs = ", ".join(eco["calling_conventions"]) or "n/a"
        lines.append(
            f"    - {eco['ecosystem_id']:<18} conf={eco['confidence']:.3f} "
            f"[{eco['kind']}] ({eco['name']}) | ABI: {ccs}"
        )
    if report["inferred_calling_conventions"]:
        top_ccs = ", ".join(
            f"{c['convention']}({c['confidence']:.2f})"
            for c in report["inferred_calling_conventions"][:5]
        )
        lines.append(f"  Inferred ABI : {top_ccs}")
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win2win_packs",
        description=(
            "Win2Win Clean-Room Signature & Type Pack Registry and PE/Artifact Scanner "
            "(schema: win2win.signature-pack.v1 / win2win.pack-scan.v1)."
        ),
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all available clean-room signature packs and their ecosystems.",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate signature packs against schema and clean-room invariants.",
    )
    parser.add_argument(
        "--scan-pe",
        metavar="EXE",
        help="Scan a PE32/PE32+ binary against clean-room signature packs.",
    )
    parser.add_argument(
        "--packs",
        metavar="CSV",
        help="Comma-separated list of pack IDs or JSON paths (default: all packs in packs/).",
    )
    parser.add_argument(
        "--packs-dir",
        metavar="DIR",
        help=f"Directory containing *.json signature packs (default: {DEFAULT_PACKS_DIR}).",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.0,
        help="Minimum confidence threshold [0.0, 1.0] for reported ecosystems.",
    )
    parser.add_argument(
        "--report-out",
        metavar="JSON",
        help="Write JSON output report to the specified file path.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    pack_ids = (
        [p.strip() for p in args.packs.split(",") if p.strip()]
        if args.packs
        else None
    )
    packs_dir = Path(args.packs_dir) if args.packs_dir else DEFAULT_PACKS_DIR

    if not (args.list or args.validate or args.scan_pe):
        parser.print_help()
        return 0

    if args.validate:
        files = discover_pack_files(packs_dir)
        if pack_ids:
            # Resolve selected pack files
            selected: list[Path] = []
            by_stem = {p.stem.lower(): p for p in files}
            for item in pack_ids:
                cand = Path(item)
                if cand.is_file():
                    selected.append(cand)
                elif item.lower() in by_stem:
                    selected.append(by_stem[item.lower()])
                else:
                    print(f"ERROR: pack not found: {item}", file=sys.stderr)
                    return 2
            files = selected

        all_errors: dict[str, list[str]] = {}
        validated_count = 0
        for fp in files:
            try:
                raw = json.loads(fp.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                all_errors[fp.name] = [f"JSON parse error: {exc}"]
                continue
            errs = validate_pack(raw, source_name=fp.name)
            if errs:
                all_errors[fp.name] = errs
            else:
                validated_count += 1

        summary = {
            "schema": "win2win.pack-validation.v1",
            "packs_dir": str(packs_dir),
            "packs_checked": len(files),
            "packs_valid": validated_count,
            "valid": len(all_errors) == 0 and len(files) > 0,
            "errors": all_errors,
        }
        if args.report_out:
            Path(args.report_out).write_text(
                json.dumps(summary, indent=2) + "\n", encoding="utf-8"
            )
        if summary["valid"]:
            print(
                f"OK: {validated_count}/{len(files)} signature packs passed schema & clean-room validation."
            )
            return 0
        print(
            f"FAILED: {len(all_errors)} pack(s) failed validation (checked {len(files)}).",
            file=sys.stderr,
        )
        for fname, errs in all_errors.items():
            for e in errs:
                print(f"  - {fname}: {e}", file=sys.stderr)
        return 1

    if args.list:
        packs = load_all_packs(packs_dir, pack_ids=pack_ids, validate=True)
        listing = []
        for p in packs:
            eco_ids = [e["id"] for e in p["ecosystems"]]
            listing.append(
                {
                    "pack_id": p["pack_id"],
                    "name": p["name"],
                    "version": p["version"],
                    "category": p["category"],
                    "ecosystem_count": len(eco_ids),
                    "ecosystems": eco_ids,
                }
            )
            print(
                f"{p['pack_id']:<18} v{p['version']} [{p['category']}] "
                f"({len(eco_ids)} ecosystems): {', '.join(eco_ids)}"
            )
        if args.report_out:
            Path(args.report_out).write_text(
                json.dumps({"packs": listing}, indent=2) + "\n", encoding="utf-8"
            )
        return 0

    if args.scan_pe:
        report = scan_pe_with_packs(
            args.scan_pe,
            pack_ids=pack_ids,
            packs_dir=packs_dir,
            min_confidence=args.min_confidence,
        )
        print(_format_scan_summary(report))
        if args.report_out:
            Path(args.report_out).write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
