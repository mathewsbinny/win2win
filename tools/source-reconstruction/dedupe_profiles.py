#!/usr/bin/env python3
"""Clean-Room Zero-Overlap Corpus Deduplicator for Win2Win Source Reconstruction.

Audits a `profiles/` directory (read-only) for:
  - Exact start-VA duplicates (same `start` VA across or within profiles)
  - Exact `[start, end)` range duplicates
  - Strict `[start, end)` range containment (inner slice/block inside a larger outer function)
  - Partial `[start, end)` range overlaps

Computes a deterministic canonical winner per overlapping group (preferring
larger outer function span, then higher-fidelity profile family such as
`engine_ghidra_giant_*` / `frostbite_*` > `engine_ghidra_medium_*` >
`engine_bulk_cfg_*` > `engine_bulk_callgraph_*` > `engine_bulk_leaves_*`, then
lexicographical `(profile_name, region_name)`), and can emit:
  - `--audit-json <out>`: read-only `win2win.profile-dedupe-audit.v1` report
  - `--emit-clean-manifest <out>`: deduplicated `win2win.clean-corpus-manifest.v1`
    manifest with mathematically verified 0 overlaps for standalone linking.

This tool NEVER modifies any profile files in-place.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import fnmatch
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

AUDIT_SCHEMA_VERSION = "win2win.profile-dedupe-audit.v1"
MANIFEST_SCHEMA_VERSION = "win2win.clean-corpus-manifest.v1"
DEFAULT_PROFILES_ROOT = Path(__file__).resolve().parent / "profiles"


@dataclass(frozen=True)
class RegionRecord:
    """A single verified code region `[start, end)` from a profile's `profile.json`."""

    profile_name: str
    profile_dir: Path
    region_name: str
    start: int
    end: int
    sha256: str = ""

    @property
    def span(self) -> int:
        return max(0, self.end - self.start)

    @property
    def fidelity_tier(self) -> int:
        return profile_fidelity_tier(self.profile_name)

    def priority_key(self) -> tuple[int, int, int, str, str]:
        """Sort key where smaller tuple = higher canonical priority."""
        return (
            -self.span,
            -self.fidelity_tier,
            self.start,
            self.profile_name,
            self.region_name,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile_name,
            "region": self.region_name,
            "start": f"0x{self.start:08x}",
            "end": f"0x{self.end:08x}",
            "span_bytes": self.span,
            "fidelity_tier": self.fidelity_tier,
            "sha256": self.sha256,
        }


def profile_fidelity_tier(profile_name: str) -> int:
    """Return a deterministic fidelity tier score for a profile family.

    Higher score = higher reconstruction fidelity:
      - 80: `engine_ghidra_giant_*`, `frostbite_*` (hand-curated domain modules),
            `havok_*`, `startup_*`, `thread_handle_table`
      - 75: `frostbite_called_blockers_*`
      - 70: `engine_ghidra_medium_*`, other `engine_ghidra_*`
      - 60: `rtti_bulk_*`
      - 55: `engine_bulk_cfg_giant_*`, `engine_bulk_cfg_ltcg_*`
      - 50: `engine_bulk_cfg_*`
      - 40: `engine_bulk_callgraph_*`
      - 30: `engine_bulk_leaves_*`
      - 20: other / uncategorized profiles
    """
    name = profile_name.lower()
    if name.startswith("engine_ghidra_giant_"):
        return 80
    if name.startswith("frostbite_called_blockers_"):
        return 75
    if name.startswith(("frostbite_", "havok_", "startup_")) or name == "thread_handle_table":
        return 80
    if name.startswith("engine_ghidra_medium_"):
        return 70
    if name.startswith("engine_ghidra_"):
        return 68
    if name.startswith("rtti_bulk_"):
        return 60
    if name.startswith(("engine_bulk_cfg_giant_", "engine_bulk_cfg_ltcg_")):
        return 55
    if name.startswith("engine_bulk_cfg_"):
        return 50
    if name.startswith("engine_bulk_callgraph_"):
        return 40
    if name.startswith("engine_bulk_leaves_"):
        return 30
    return 20


def _parse_va(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    raise ValueError(f"Unsupported VA value: {raw!r}")


def classify_pair_overlap(a: RegionRecord, b: RegionRecord) -> str | None:
    """Classify the interval relationship between `a` and `b`.

    Returns:
      - `None` if `[a.start, a.end)` and `[b.start, b.end)` are disjoint.
      - `"exact_duplicate"` if `a.start == b.start and a.end == b.end`.
      - `"containment"` if one strictly contains the other (including same-start
        with different end, or inner block inside an outer function).
      - `"partial_overlap"` if they overlap without containment.
    """
    if a.end <= b.start or b.end <= a.start:
        return None
    if a.start == b.start and a.end == b.end:
        return "exact_duplicate"
    if (a.start <= b.start and a.end >= b.end) or (b.start <= a.start and b.end >= a.end):
        return "containment"
    return "partial_overlap"


def discover_profile_dirs(
    profiles_dir: Path,
    explicit_profiles: Sequence[str] | None = None,
    exclude_globs: Sequence[str] | None = None,
    exclude_regexes: Sequence[str] | None = None,
) -> list[Path]:
    """Discover profile directories containing `profile.json` under `profiles_dir`."""
    root = Path(profiles_dir).resolve()
    if explicit_profiles:
        dirs: list[Path] = []
        for spec in explicit_profiles:
            cand = Path(spec)
            if not cand.is_dir():
                cand = root / spec
            if not cand.is_dir():
                raise FileNotFoundError(f"Profile directory not found: {spec}")
            dirs.append(cand.resolve())
        dirs = sorted(dict.fromkeys(dirs), key=lambda p: p.name)
    else:
        if not root.is_dir():
            raise FileNotFoundError(f"Profiles directory not found: {profiles_dir}")
        dirs = sorted(
            (p.resolve() for p in root.iterdir() if p.is_dir() and (p / "profile.json").is_file()),
            key=lambda p: p.name,
        )

    globs = list(exclude_globs or ())
    regexes = [re.compile(pat) for pat in (exclude_regexes or ())]
    if globs or regexes:
        filtered: list[Path] = []
        for d in dirs:
            name = d.name
            if any(fnmatch.fnmatchcase(name, g) for g in globs):
                continue
            if any(rx.search(name) for rx in regexes):
                continue
            filtered.append(d)
        dirs = filtered
    return dirs


def load_profile_regions(profile_dirs: Sequence[Path]) -> tuple[list[RegionRecord], list[dict[str, Any]]]:
    """Load all `[start, end)` regions from each profile's `profile.json`.

    Returns `(records, skipped_invalid)` where `skipped_invalid` records any
    malformed or zero-length region entries encountered.
    """
    records: list[RegionRecord] = []
    skipped_invalid: list[dict[str, Any]] = []

    for pdir in profile_dirs:
        pj = pdir / "profile.json"
        if not pj.is_file():
            continue
        data = json.loads(pj.read_text(encoding="utf-8"))
        regions = data.get("regions", {})
        if not isinstance(regions, dict):
            skipped_invalid.append({"profile": pdir.name, "reason": "regions_not_dict"})
            continue
        for region_name, rinfo in sorted(regions.items()):
            if not isinstance(rinfo, dict) or "start" not in rinfo or "end" not in rinfo:
                skipped_invalid.append(
                    {"profile": pdir.name, "region": region_name, "reason": "missing_start_or_end"}
                )
                continue
            try:
                start = _parse_va(rinfo["start"])
                end = _parse_va(rinfo["end"])
            except (TypeError, ValueError) as exc:
                skipped_invalid.append(
                    {"profile": pdir.name, "region": region_name, "reason": f"bad_va: {exc}"}
                )
                continue
            if end <= start:
                skipped_invalid.append(
                    {
                        "profile": pdir.name,
                        "region": region_name,
                        "start": f"0x{start:08x}",
                        "end": f"0x{end:08x}",
                        "reason": "non_positive_span",
                    }
                )
                continue
            records.append(
                RegionRecord(
                    profile_name=pdir.name,
                    profile_dir=pdir,
                    region_name=str(region_name),
                    start=start,
                    end=end,
                    sha256=str(rinfo.get("sha256", "")),
                )
            )
    return records, skipped_invalid


def _group_overlapping_intervals(records: Sequence[RegionRecord]) -> list[list[RegionRecord]]:
    """Sweep-line grouping of `[start, end)` intervals into connected overlap clusters.

    Runs in O(N log N) time. Two intervals `[s1, e1)` and `[s2, e2)` are in the
    same cluster iff there is a chain of strictly overlapping intervals connecting
    them (`max(s_i, s_j) < min(e_i, e_j)`). Adjacent intervals (`e1 == s2`) are
    NOT overlapping.
    """
    if not records:
        return []
    ordered = sorted(records, key=lambda r: (r.start, -r.end, r.profile_name, r.region_name))
    groups: list[list[RegionRecord]] = []
    cur_group: list[RegionRecord] = [ordered[0]]
    cur_max_end = ordered[0].end

    for rec in ordered[1:]:
        if rec.start < cur_max_end:
            cur_group.append(rec)
            if rec.end > cur_max_end:
                cur_max_end = rec.end
        else:
            groups.append(cur_group)
            cur_group = [rec]
            cur_max_end = rec.end
    groups.append(cur_group)
    return groups


def verify_zero_overlaps(records: Sequence[RegionRecord]) -> dict[str, Any]:
    """Independently verify that `records` contains 0 overlapping intervals."""
    ordered = sorted(records, key=lambda r: (r.start, r.end, r.profile_name, r.region_name))
    exact_dups = 0
    containments = 0
    partials = 0
    prev: RegionRecord | None = None
    for rec in ordered:
        if prev is not None and rec.start < prev.end:
            kind = classify_pair_overlap(prev, rec)
            if kind == "exact_duplicate":
                exact_dups += 1
            elif kind == "containment":
                containments += 1
            elif kind == "partial_overlap":
                partials += 1
        if prev is None or rec.end > prev.end:
            prev = rec
    total = exact_dups + containments + partials
    return {
        "zero_overlap_verified": total == 0,
        "overlap_count": total,
        "exact_duplicate_count": exact_dups,
        "containment_count": containments,
        "partial_overlap_count": partials,
    }


def analyze_corpus(
    profile_dirs: Sequence[Path],
    *,
    profiles_root: Path | None = None,
    max_group_details: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Audit all regions across `profile_dirs` and compute a zero-overlap clean manifest.

    Returns `(audit_report, clean_manifest)`.
    """
    records, skipped_invalid = load_profile_regions(profile_dirs)
    clusters = _group_overlapping_intervals(records)

    kept_records: list[RegionRecord] = []
    suppressed_entries: list[dict[str, Any]] = []
    overlap_groups_report: list[dict[str, Any]] = []

    pairwise_counts: Counter[str] = Counter()
    group_kind_counts: Counter[str] = Counter()
    suppressed_by_reason: Counter[str] = Counter()
    profile_pair_overlaps: Counter[tuple[str, str]] = Counter()
    intra_profile_overlap_pairs = 0
    cross_profile_overlap_pairs = 0
    same_start_va_pairs = 0

    # Exact start-VA duplicate accounting
    by_start_va: dict[int, list[RegionRecord]] = defaultdict(list)
    for rec in records:
        by_start_va[rec.start].append(rec)
    duplicate_start_vas = {va: lst for va, lst in by_start_va.items() if len(lst) > 1}
    extra_start_va_copies = sum(len(lst) - 1 for lst in duplicate_start_vas.values())

    for group_idx, cluster in enumerate(clusters):
        if len(cluster) == 1:
            kept_records.append(cluster[0])
            continue

        # Pairwise classification within this connected overlap cluster.
        # Sort by start so we only check actually overlapping pairs.
        cluster_by_start = sorted(cluster, key=lambda r: (r.start, -r.end, r.profile_name, r.region_name))
        group_pair_kinds: set[str] = set()
        group_same_start = False
        for i, a in enumerate(cluster_by_start):
            for j in range(i + 1, len(cluster_by_start)):
                b = cluster_by_start[j]
                if b.start >= a.end:
                    break
                kind = classify_pair_overlap(a, b)
                if kind is None:
                    continue
                pairwise_counts[kind] += 1
                group_pair_kinds.add(kind)
                if a.start == b.start:
                    same_start_va_pairs += 1
                    group_same_start = True
                if a.profile_name == b.profile_name:
                    intra_profile_overlap_pairs += 1
                else:
                    cross_profile_overlap_pairs += 1
                    pair_key = tuple(sorted((a.profile_name, b.profile_name)))
                    profile_pair_overlaps[pair_key] += 1

        if len(group_pair_kinds) == 1:
            group_classification = next(iter(group_pair_kinds))
        elif len(group_pair_kinds) > 1:
            group_classification = "mixed"
        else:
            group_classification = "none"
        group_kind_counts[group_classification] += 1

        # Greedy deterministic canonical winner selection (independent set).
        ranked = sorted(cluster, key=lambda r: r.priority_key())
        winners: list[RegionRecord] = []
        losers: list[dict[str, Any]] = []

        for cand in ranked:
            blocker: RegionRecord | None = None
            blocker_kind: str | None = None
            for w in winners:
                kind = classify_pair_overlap(w, cand)
                if kind is not None:
                    blocker = w
                    blocker_kind = kind
                    break
            if blocker is None:
                winners.append(cand)
            else:
                assert blocker_kind is not None
                suppressed_by_reason[blocker_kind] += 1
                loser_entry = {
                    "suppressed": cand.to_dict(),
                    "winner": blocker.to_dict(),
                    "reason": blocker_kind,
                    "same_start_va": cand.start == blocker.start,
                    "intra_profile": cand.profile_name == blocker.profile_name,
                }
                losers.append(loser_entry)
                suppressed_entries.append(loser_entry)

        kept_records.extend(winners)

        if max_group_details is None or len(overlap_groups_report) < max_group_details:
            overlap_groups_report.append(
                {
                    "group_id": group_idx,
                    "classification": group_classification,
                    "pair_kinds": sorted(group_pair_kinds),
                    "has_same_start_va": group_same_start,
                    "span_start": f"0x{min(r.start for r in cluster):08x}",
                    "span_end": f"0x{max(r.end for r in cluster):08x}",
                    "member_count": len(cluster),
                    "winners": [w.to_dict() for w in winners],
                    "suppressed": losers,
                }
            )

    kept_records.sort(key=lambda r: (r.start, r.end, r.profile_name, r.region_name))
    zero_check = verify_zero_overlaps(kept_records)
    if not zero_check["zero_overlap_verified"]:
        raise RuntimeError(f"Internal error: deduplicated corpus still has overlaps: {zero_check}")

    # Per-profile breakdown for clean manifest & audit summary
    all_profile_names = [p.name for p in profile_dirs]
    kept_by_profile: dict[str, list[RegionRecord]] = defaultdict(list)
    total_by_profile: Counter[str] = Counter()
    for rec in records:
        total_by_profile[rec.profile_name] += 1
    for rec in kept_records:
        kept_by_profile[rec.profile_name].append(rec)

    manifest_profiles: list[dict[str, Any]] = []
    fully_suppressed_profiles: list[str] = []
    for pdir in profile_dirs:
        pname = pdir.name
        kept_list = kept_by_profile.get(pname, [])
        orig_count = total_by_profile.get(pname, 0)
        supp_count = orig_count - len(kept_list)
        if orig_count > 0 and not kept_list:
            fully_suppressed_profiles.append(pname)
        if kept_list:
            manifest_profiles.append(
                {
                    "profile": pname,
                    "profile_dir": str(pdir),
                    "fidelity_tier": profile_fidelity_tier(pname),
                    "original_region_count": orig_count,
                    "kept_region_count": len(kept_list),
                    "suppressed_region_count": supp_count,
                    "kept_regions": [r.to_dict() for r in kept_list],
                }
            )

    top_overlapping_profile_pairs = [
        {"profile_a": a, "profile_b": b, "overlap_pairs": cnt}
        for (a, b), cnt in profile_pair_overlaps.most_common(50)
    ]

    summary = {
        "profiles_scanned": len(all_profile_names),
        "total_regions": len(records),
        "skipped_invalid_regions": len(skipped_invalid),
        "unique_start_vas": len(by_start_va),
        "duplicate_start_va_groups": len(duplicate_start_vas),
        "duplicate_start_va_extra_regions": extra_start_va_copies,
        "overlap_groups": sum(group_kind_counts.values()),
        "group_classifications": {
            "exact_duplicate": group_kind_counts.get("exact_duplicate", 0),
            "containment": group_kind_counts.get("containment", 0),
            "partial_overlap": group_kind_counts.get("partial_overlap", 0),
            "mixed": group_kind_counts.get("mixed", 0),
        },
        "pairwise_overlaps": {
            "total": sum(pairwise_counts.values()),
            "exact_duplicate": pairwise_counts.get("exact_duplicate", 0),
            "containment": pairwise_counts.get("containment", 0),
            "partial_overlap": pairwise_counts.get("partial_overlap", 0),
            "same_start_va_pairs": same_start_va_pairs,
            "cross_profile_pairs": cross_profile_overlap_pairs,
            "intra_profile_pairs": intra_profile_overlap_pairs,
        },
        "canonical_kept_regions": len(kept_records),
        "suppressed_regions": len(suppressed_entries),
        "suppressed_by_reason": {
            "exact_duplicate": suppressed_by_reason.get("exact_duplicate", 0),
            "containment": suppressed_by_reason.get("containment", 0),
            "partial_overlap": suppressed_by_reason.get("partial_overlap", 0),
        },
        "active_profiles_after_dedupe": len(manifest_profiles),
        "fully_suppressed_profiles": len(fully_suppressed_profiles),
        "total_kept_code_bytes": sum(r.span for r in kept_records),
        "clean_corpus_zero_overlap_verified": zero_check["zero_overlap_verified"],
    }

    audit_report: dict[str, Any] = {
        "schema": AUDIT_SCHEMA_VERSION,
        "profiles_root": str(profiles_root.resolve()) if profiles_root else "",
        "summary": summary,
        "fully_suppressed_profiles": fully_suppressed_profiles,
        "top_overlapping_profile_pairs": top_overlapping_profile_pairs,
        "skipped_invalid_regions": skipped_invalid,
        "overlap_groups": overlap_groups_report,
    }

    clean_manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA_VERSION,
        "profiles_root": str(profiles_root.resolve()) if profiles_root else "",
        "summary": summary,
        "verification": zero_check,
        "active_profile_names": [p["profile"] for p in manifest_profiles],
        "fully_suppressed_profiles": fully_suppressed_profiles,
        "profiles": manifest_profiles,
        "kept_symbols": [r.to_dict() for r in kept_records],
    }

    return audit_report, clean_manifest


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Audit Win2Win reconstructed profiles for exact start-VA duplicates, "
            "range containment, and partial overlaps, and emit a deterministic "
            "zero-overlap clean manifest."
        )
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_ROOT,
        help="Root directory containing reconstructed profile subdirectories.",
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        metavar="PROFILE_DIR",
        help="Optional explicit profile directories or names under --profiles-dir.",
    )
    parser.add_argument(
        "--exclude-glob",
        action="append",
        dest="exclude_globs",
        default=[],
        help="Exclude profile directories matching this fnmatch glob (repeatable).",
    )
    parser.add_argument(
        "--exclude-regex",
        action="append",
        dest="exclude_regexes",
        default=[],
        help="Exclude profile directories matching this regex (repeatable).",
    )
    parser.add_argument(
        "--audit-json",
        type=Path,
        default=None,
        help="Write read-only win2win.profile-dedupe-audit.v1 JSON report to this path.",
    )
    parser.add_argument(
        "--emit-clean-manifest",
        type=Path,
        default=None,
        help="Write zero-overlap win2win.clean-corpus-manifest.v1 JSON manifest to this path.",
    )
    parser.add_argument(
        "--max-group-details",
        type=int,
        default=None,
        help="Optional cap on detailed overlap_groups emitted into --audit-json (summary always exact).",
    )
    parser.add_argument(
        "--fail-on-overlaps",
        action="store_true",
        default=False,
        help="Return exit code 1 if any overlaps are detected.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    profile_dirs = discover_profile_dirs(
        args.profiles_dir,
        explicit_profiles=args.profiles,
        exclude_globs=args.exclude_globs,
        exclude_regexes=args.exclude_regexes,
    )
    audit_report, clean_manifest = analyze_corpus(
        profile_dirs,
        profiles_root=args.profiles_dir,
        max_group_details=args.max_group_details,
    )

    if args.audit_json is not None:
        args.audit_json.parent.mkdir(parents=True, exist_ok=True)
        args.audit_json.write_text(json.dumps(audit_report, indent=2) + "\n", encoding="utf-8")

    if args.emit_clean_manifest is not None:
        args.emit_clean_manifest.parent.mkdir(parents=True, exist_ok=True)
        args.emit_clean_manifest.write_text(
            json.dumps(clean_manifest, indent=2) + "\n", encoding="utf-8"
        )

    print(json.dumps(audit_report["summary"], indent=2))
    if args.fail_on_overlaps and audit_report["summary"]["overlap_groups"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
