"""Derived SQLite Program Database for Win2Win Source Reconstruction.

Builds a fast, derived, read-only SQLite index (schema ``win2win.program-db.v1``)
from ``tools/source-reconstruction/profiles/*/profile.json``, recovered ``.hpp``
and ``.cpp`` sources, and optional ``win2win.hybrid-telemetry.v1`` JSON logs.

CLI commands:
    --build --profiles-dir ... --out ... [--telemetry ...] [--json]
    --summary --db ... [--json]
    --hot-unrecovered --db ... [--limit 50] [--json]
    --overlap-check --db ... [--json]
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

DB_SCHEMA = "win2win.program-db.v1"
TELEMETRY_SCHEMA = "win2win.hybrid-telemetry.v1"
DEFAULT_PROFILES_DIR = Path(__file__).resolve().parent / "profiles"

_HEX_VA_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{6,8})$")
_VA_SUFFIX_RE = re.compile(r"_([0-9a-fA-F]{8})$")
_CG_FAMILY_RE = re.compile(r"^cg_(.+)_[0-9a-fA-F]{8}$")
_LEAF_COMMENT_RE = re.compile(
    r"//\s*0x([0-9a-fA-F]{6,8})\s*\(([a-zA-Z0-9_]+)"
)
_COMMENT_VA_RE = re.compile(r"//\s*0x([0-9a-fA-F]{6,8})\s*:")

# Matches single- or multi-line C++ function definitions in recovered .cpp files.
_FUNC_DEF_RE = re.compile(
    r"^(?:__declspec\([^)]*\)\s+)?"
    r"(?:(?:const\s+)?[\w:]+(?:\s*[*&])?\s+)+"
    r"(?:(?:__cdecl|__stdcall|__fastcall|__thiscall)\s+)?"
    r"((?:recovered_|bulk_leaf_|fb_|hk|granny_|kaim_|snd_|cg_|sub_)\w+)\s*"
    r"\([^;{}]*?\)\s*\{",
    re.M,
)

# Matches ops->invoke_callee(0x...u, ...)
_INVOKE_CALLEE_RE = re.compile(
    r"ops->invoke_callee\(\s*0x([0-9a-fA-F]+)u?\s*(?:,\s*)?"
)
_INVOKE_VCALL_RE = re.compile(r"ops->invoke_vcall\(")

# Matches ops->read_* / ops->write_* / ops->read_vptr / ptr_read / ptr_write
_OPS_MEM_RE = re.compile(
    r"(?:ops->)?(read_u8|read_u16|read_i16|read_u32|read_u64|read_f32|read_f64|"
    r"write_u8|write_u16|write_i16|write_u32|write_u64|write_f32|write_f64|"
    r"read_vptr|ptr_read|ptr_write)\s*\(\s*"
)

# Matches self->words[N] with optional shift/mask or assignment
_SELF_WORD_BYTE_SHIFT_RE = re.compile(
    r"\(\s*self->words\[(\d+)u?\]\s*>>\s*(\d+)u?\s*\)\s*&\s*0x([0-9a-fA-F]+)u?"
)
_SELF_WORD_MASK_RE = re.compile(
    r"self->words\[(\d+)u?\]\s*&\s*0x([0-9a-fA-F]+)u?"
)
_SELF_WORD_WRITE_RE = re.compile(
    r"self->words\[(\d+)u?\]\s*=\s*([^;]+);"
)
_SELF_WORD_READ_RE = re.compile(
    r"self->words\[(\d+)u?\]"
)
_SELF_VTABLE_RE = re.compile(r"self->vtable_va\b")

# Base expression parsers for address arguments like:
#   self_va
#   self_va + 0x18u
#   static_cast<std::uint32_t>(self_va + 0x18u)
#   static_cast<std::uint32_t>(arg0 + 0x7Cu)
_STATIC_CAST_WRAP_RE = re.compile(
    r"^static_cast<[^>]+>\s*\((.+)\)$"
)
_BASE_OFFSET_RE = re.compile(
    r"^(self_va|this_va|self|arg\d+|call_ret_\d+|tmp_\d+|src_va|dst_va|va)\s*"
    r"(?:([+-])\s*(?:0x([0-9a-fA-F]+)|(\d+))u?)?$"
)

_MEM_OP_META: dict[str, tuple[str, int, str]] = {
    "read_u8": ("read", 1, "uint8_t"),
    "write_u8": ("write", 1, "uint8_t"),
    "read_u16": ("read", 2, "uint16_t"),
    "write_u16": ("write", 2, "uint16_t"),
    "read_i16": ("read", 2, "int16_t"),
    "write_i16": ("write", 2, "int16_t"),
    "read_u32": ("read", 4, "uint32_t"),
    "write_u32": ("write", 4, "uint32_t"),
    "read_u64": ("read", 8, "uint64_t"),
    "write_u64": ("write", 8, "uint64_t"),
    "read_f32": ("read", 4, "float"),
    "write_f32": ("write", 4, "float"),
    "read_f64": ("read", 8, "double"),
    "write_f64": ("write", 8, "double"),
    "read_vptr": ("read", 4, "vtable_ptr"),
    "ptr_read": ("read", 4, "void*"),
    "ptr_write": ("write", 4, "void*"),
}


def parse_va(value: Any) -> int | None:
    """Parse an integer or hex-string virtual address, returning None if invalid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.lower().startswith("0x"):
            try:
                va = int(text, 16)
                return va if va > 0 else None
            except ValueError:
                return None
        if text.isdigit():
            va = int(text, 10)
            return va if va > 0 else None
        m = _HEX_VA_RE.match(text)
        if m:
            va = int(m.group(1), 16)
            return va if va > 0 else None
    return None


def format_va(va: int) -> str:
    return f"0x{va:08x}"


def _read_balanced_arg(text: str, pos: int) -> str:
    """Read a C++ call argument starting at `pos` up to the next top-level `,` or `)`."""
    depth = 0
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        elif ch == "\n" and depth == 0:
            break
        i += 1
    return text[pos:i].strip()


def _unwrap_cast(expr: str) -> str:
    s = expr.strip()
    while True:
        if s.startswith("(") and s.endswith(")"):
            inner = s[1:-1].strip()
            # Only unwrap balanced outer parens
            depth = 0
            balanced = True
            for ch in inner:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth < 0:
                        balanced = False
                        break
            if balanced and depth == 0:
                s = inner
                continue
        m = _STATIC_CAST_WRAP_RE.match(s)
        if m:
            s = m.group(1).strip()
            continue
        break
    return s


def _parse_base_offset(expr: str) -> tuple[str, int] | None:
    """Parse an address expression into (base_kind, offset) or None."""
    clean = _unwrap_cast(expr)
    m = _BASE_OFFSET_RE.match(clean)
    if not m:
        return None
    raw_base = m.group(1)
    sign = m.group(2)
    hex_off = m.group(3)
    dec_off = m.group(4)

    if raw_base in ("self_va", "this_va", "self"):
        base_kind = "self"
    elif raw_base.startswith("arg"):
        base_kind = raw_base
    elif raw_base.startswith("call_ret_"):
        base_kind = "call_ret"
    else:
        base_kind = "local"

    offset = 0
    if hex_off is not None:
        offset = int(hex_off, 16)
    elif dec_off is not None:
        offset = int(dec_off, 10)
    if sign == "-":
        offset = -offset
    return base_kind, offset


def _parse_self_offset_for_callee(this_expr: str | None) -> int | None:
    """If a callee's this_va argument is self_va (+ offset), return offset."""
    if not this_expr:
        return None
    parsed = _parse_base_offset(this_expr)
    if parsed is None:
        return None
    base_kind, offset = parsed
    if base_kind == "self" and offset >= 0:
        return offset
    return None


def _infer_family(region_name: str, profile_name: str, comment_family: str | None) -> str:
    if comment_family:
        return comment_family
    m = _CG_FAMILY_RE.match(region_name)
    if m:
        return m.group(1)
    if region_name.startswith("bulk_leaf_"):
        return "bulk_leaf"
    # Strip trailing _<8hex> if present
    stripped = _VA_SUFFIX_RE.sub("", region_name)
    if stripped and stripped != region_name:
        return stripped
    # Hand-recovered Frostbite/Kaim/Havok regions: group by prefix or profile
    if "_" in region_name:
        prefix = region_name.split("_", 1)[0]
        if prefix in ("kaim", "fb", "hk", "granny", "snd", "rtti"):
            return f"{prefix}_{profile_name}"
    return profile_name


def _extract_field_accesses(
    body: str,
    family: str,
) -> list[tuple[str, int, int, str, str]]:
    """Extract (base_kind, offset, width, op, inferred_type) tuples from a C++ function body."""
    accesses: list[tuple[str, int, int, str, str]] = []
    seen: set[tuple[str, int, int, str, str]] = set()

    def _add(base_kind: str, offset: int, width: int, op: str, inferred_type: str) -> None:
        if offset < 0:
            return
        key = (base_kind, offset, width, op, inferred_type)
        if key not in seen:
            seen.add(key)
            accesses.append(key)

    # 1. ops->read_*/write_*/read_vptr/ptr_read/ptr_write
    for m in _OPS_MEM_RE.finditer(body):
        method = m.group(1)
        addr_expr = _read_balanced_arg(body, m.end())
        op_kind, width, inferred_type = _MEM_OP_META[method]
        parsed = _parse_base_offset(addr_expr)
        if parsed is None:
            continue
        base_kind, offset = parsed
        _add(base_kind, offset, width, op_kind, inferred_type)

    # 2. self->vtable_va
    if _SELF_VTABLE_RE.search(body):
        op_kind = "write" if re.search(r"self->vtable_va\s*=", body) else "read"
        _add("self", 0, 4, op_kind, "vtable_ptr")

    # Track word indices already classified by narrower shift/mask or write
    handled_word_reads: set[int] = set()

    # 3. (self->words[N] >> shift) & mask
    for m in _SELF_WORD_BYTE_SHIFT_RE.finditer(body):
        word_idx = int(m.group(1))
        shift = int(m.group(2))
        mask = int(m.group(3), 16)
        byte_off = word_idx * 4 + (shift // 8)
        if mask <= 0xFF:
            _add("self", byte_off, 1, "read", "uint8_t")
        elif mask <= 0xFFFF:
            _add("self", byte_off, 2, "read", "uint16_t")
        else:
            _add("self", word_idx * 4, 4, "read", "uint32_t")
        handled_word_reads.add(word_idx)

    # 4. self->words[N] & mask
    for m in _SELF_WORD_MASK_RE.finditer(body):
        word_idx = int(m.group(1))
        mask = int(m.group(2), 16)
        if mask <= 0xFF:
            _add("self", word_idx * 4, 1, "read", "uint8_t")
            handled_word_reads.add(word_idx)
        elif mask <= 0xFFFF:
            _add("self", word_idx * 4, 2, "read", "uint16_t")
            handled_word_reads.add(word_idx)

    # 5. self->words[N] = rhs;
    is_vtable_family = ("vtable" in family.lower()) or ("ctor" in family.lower()) or ("dtor" in family.lower())
    for m in _SELF_WORD_WRITE_RE.finditer(body):
        word_idx = int(m.group(1))
        rhs = m.group(2).strip()
        byte_off = word_idx * 4
        inferred = "uint32_t"
        if byte_off == 0 and is_vtable_family:
            # Non-zero constant or vtable symbol written to +0x00 in ctor/dtor
            if rhs not in ("0u", "0", "0x00000000u", "0x0u"):
                inferred = "vtable_ptr"
        _add("self", byte_off, 4, "write", inferred)
        handled_word_reads.add(word_idx)

    # 6. self->words[N] passed as pointer (this_va in invoke_callee or read_vptr)
    ptr_word_indices: set[int] = set()
    for pm in re.finditer(
        r"(?:ops->invoke_callee\([^,]+,\s*self->words\[(\d+)u?\]|"
        r"ops->read_vptr\(\s*self->words\[(\d+)u?\]\s*\))",
        body,
    ):
        idx_s = pm.group(1) or pm.group(2)
        if idx_s is not None:
            w = int(idx_s)
            ptr_word_indices.add(w)
            _add("self", w * 4, 4, "read", "void*")

    # 7. Remaining self->words[N] reads
    for m in _SELF_WORD_READ_RE.finditer(body):
        word_idx = int(m.group(1))
        if word_idx in handled_word_reads or word_idx in ptr_word_indices:
            continue
        _add("self", word_idx * 4, 4, "read", "uint32_t")

    return accesses


def load_telemetry_hits(telemetry_paths: list[Path]) -> Counter[int]:
    """Load live hit counts per target VA from one or more hybrid-telemetry JSON files."""
    hits: Counter[int] = Counter()
    for path in telemetry_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != TELEMETRY_SCHEMA:
            raise ValueError(
                f"{path}: expected schema {TELEMETRY_SCHEMA!r}, got "
                f"{data.get('schema') if isinstance(data, dict) else type(data).__name__!r}"
            )
        for hook in data.get("hooks", []):
            if not isinstance(hook, dict):
                continue
            va = parse_va(hook.get("target_va"))
            if va is None:
                continue
            h = hook.get("hits", 0)
            if isinstance(h, (int, float)) and not isinstance(h, bool) and int(h) > 0:
                hits[va] += int(h)
    return hits


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE profiles (
            name TEXT PRIMARY KEY,
            dir_name TEXT NOT NULL,
            schema TEXT,
            image_sha256 TEXT,
            function_count INTEGER NOT NULL DEFAULT 0,
            has_cpp INTEGER NOT NULL DEFAULT 0,
            has_hpp INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE functions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            va INTEGER NOT NULL,
            end_va INTEGER,
            size INTEGER,
            profile TEXT NOT NULL,
            region_name TEXT NOT NULL,
            symbol TEXT,
            family TEXT,
            is_leaf INTEGER NOT NULL DEFAULT 0,
            live_hits INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE callees (
            caller_va INTEGER NOT NULL,
            callee_va INTEGER NOT NULL,
            call_kind TEXT NOT NULL DEFAULT 'direct',
            self_offset INTEGER,
            count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (caller_va, callee_va, call_kind)
        );

        CREATE TABLE field_accesses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            func_va INTEGER NOT NULL,
            base_kind TEXT NOT NULL,
            offset INTEGER NOT NULL,
            width INTEGER NOT NULL,
            op TEXT NOT NULL,
            inferred_type TEXT NOT NULL
        );
        """
    )


def _create_indexes(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE INDEX idx_functions_va ON functions(va);
        CREATE INDEX idx_functions_va_end ON functions(va, end_va);
        CREATE INDEX idx_functions_profile ON functions(profile);
        CREATE INDEX idx_functions_family ON functions(family);
        CREATE INDEX idx_functions_is_leaf ON functions(is_leaf);
        CREATE INDEX idx_callees_caller ON callees(caller_va);
        CREATE INDEX idx_callees_callee ON callees(callee_va);
        CREATE INDEX idx_field_accesses_func ON field_accesses(func_va);
        CREATE INDEX idx_field_accesses_base_off ON field_accesses(base_kind, offset);
        """
    )


def build_program_db(
    profiles_dir: Path,
    out_path: Path,
    telemetry_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Build the derived SQLite program database and return build stats."""
    if not profiles_dir.exists():
        raise FileNotFoundError(f"Profiles directory not found: {profiles_dir}")

    live_hits_by_va: Counter[int] = Counter()
    if telemetry_paths:
        live_hits_by_va = load_telemetry_hits(telemetry_paths)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()

    conn = sqlite3.connect(str(out_path))
    try:
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA journal_mode = MEMORY")
        conn.execute("PRAGMA temp_store = MEMORY")
        _create_schema(conn)

        profile_rows: list[tuple[Any, ...]] = []
        function_rows: list[tuple[Any, ...]] = []
        callee_counts: dict[tuple[int, int, str], list[Any]] = {}
        field_rows: list[tuple[int, str, int, int, str, str]] = []

        for prof_json in sorted(profiles_dir.glob("*/profile.json")):
            prof_dir = prof_json.parent
            dir_name = prof_dir.name
            try:
                data = json.loads(prof_json.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue

            prof_name = str(data.get("name") or dir_name)
            prof_schema = str(data.get("schema") or "")
            image_sha256 = str(data.get("image_sha256") or "")

            cpp_files = [p for p in sorted(prof_dir.glob("*.cpp")) if p.name != "fixture_entry.cpp"]
            hpp_files = sorted(prof_dir.glob("*.hpp"))

            regions = data.get("regions", {})
            region_by_va: dict[int, tuple[str, int, int | None]] = {}
            va_by_region: dict[str, int] = {}
            if isinstance(regions, dict):
                for rname, rmeta in regions.items():
                    if not isinstance(rmeta, dict):
                        continue
                    sva = parse_va(rmeta.get("start"))
                    eva = parse_va(rmeta.get("end"))
                    if sva is None:
                        continue
                    region_by_va[sva] = (rname, sva, eva)
                    va_by_region[rname] = sva

            # Parse .cpp files for symbol names, leaf comments, callees, and field accesses
            symbol_by_va: dict[int, str] = {}
            comment_family_by_va: dict[int, str] = {}
            has_calls_by_va: dict[int, bool] = {}

            for cpp_file in cpp_files:
                try:
                    text = cpp_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                # Pre-index bulk_leaf comments: // 0x00531420 (return_this_field_u8, ...)
                for lm in _LEAF_COMMENT_RE.finditer(text):
                    cva = int(lm.group(1), 16)
                    comment_family_by_va[cva] = lm.group(2)

                matches = list(_FUNC_DEF_RE.finditer(text))
                for idx, m in enumerate(matches):
                    fn_name = m.group(1)
                    body_start = m.end()
                    body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
                    body = text[body_start:body_end]

                    # Resolve VA for this function
                    fn_va: int | None = None
                    if fn_name in va_by_region:
                        fn_va = va_by_region[fn_name]
                    if fn_va is None:
                        m_suf = _VA_SUFFIX_RE.search(fn_name)
                        if m_suf:
                            fn_va = int(m_suf.group(1), 16)
                    if fn_va is None and fn_name.startswith("recovered_"):
                        stripped = fn_name[len("recovered_"):]
                        if stripped in va_by_region:
                            fn_va = va_by_region[stripped]
                    if fn_va is None:
                        # Check preceding comment line for `// 0x00EFDB10:`
                        lookback = text[max(0, m.start() - 240):m.start()]
                        cm_list = list(_COMMENT_VA_RE.finditer(lookback))
                        if cm_list:
                            fn_va = int(cm_list[-1].group(1), 16)
                    if fn_va is None:
                        continue

                    symbol_by_va[fn_va] = fn_name
                    rinfo = region_by_va.get(fn_va)
                    rname = rinfo[0] if rinfo else fn_name
                    family = _infer_family(rname, dir_name, comment_family_by_va.get(fn_va))

                    # Callees
                    made_call = False
                    for cm in _INVOKE_CALLEE_RE.finditer(body):
                        callee_va = int(cm.group(1), 16)
                        if callee_va <= 0:
                            continue
                        made_call = True
                        this_expr = _read_balanced_arg(body, cm.end())
                        self_off = _parse_self_offset_for_callee(this_expr)
                        ckey = (fn_va, callee_va, "direct")
                        entry = callee_counts.get(ckey)
                        if entry is None:
                            callee_counts[ckey] = [1, self_off]
                        else:
                            entry[0] += 1
                            if entry[1] is None and self_off is not None:
                                entry[1] = self_off

                    if _INVOKE_VCALL_RE.search(body):
                        made_call = True

                    has_calls_by_va[fn_va] = has_calls_by_va.get(fn_va, False) or made_call

                    # Field accesses
                    for base_kind, offset, width, op, inferred_type in _extract_field_accesses(body, family):
                        field_rows.append((fn_va, base_kind, offset, width, op, inferred_type))

            # Emit function rows for every region in profile.json
            prof_func_count = 0
            for sva, (rname, start_va, end_va) in region_by_va.items():
                size = (end_va - start_va) if (end_va is not None and end_va >= start_va) else None
                symbol = symbol_by_va.get(sva)
                family = _infer_family(rname, dir_name, comment_family_by_va.get(sva))
                if sva in has_calls_by_va:
                    is_leaf = 0 if has_calls_by_va[sva] else 1
                else:
                    is_leaf = 1 if ("leaves" in dir_name or rname.startswith("bulk_leaf_")) else 0
                hits = int(live_hits_by_va.get(sva, 0))
                function_rows.append(
                    (start_va, end_va, size, dir_name, rname, symbol, family, is_leaf, hits)
                )
                prof_func_count += 1

            profile_rows.append(
                (
                    dir_name,
                    prof_name,
                    prof_schema,
                    image_sha256,
                    prof_func_count,
                    1 if cpp_files else 0,
                    1 if hpp_files else 0,
                )
            )

        conn.executemany(
            "INSERT INTO profiles (name, dir_name, schema, image_sha256, function_count, has_cpp, has_hpp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            profile_rows,
        )
        conn.executemany(
            "INSERT INTO functions (va, end_va, size, profile, region_name, symbol, family, is_leaf, live_hits) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            function_rows,
        )
        conn.executemany(
            "INSERT INTO callees (caller_va, callee_va, call_kind, self_offset, count) "
            "VALUES (?, ?, ?, ?, ?)",
            [
                (caller_va, callee_va, call_kind, vals[1], vals[0])
                for (caller_va, callee_va, call_kind), vals in callee_counts.items()
            ],
        )
        conn.executemany(
            "INSERT INTO field_accesses (func_va, base_kind, offset, width, op, inferred_type) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            field_rows,
        )

        _create_indexes(conn)

        unique_vas = conn.execute("SELECT COUNT(DISTINCT va) FROM functions").fetchone()[0]
        meta_rows = [
            ("schema", DB_SCHEMA),
            ("built_at_utc", datetime.now(timezone.utc).isoformat()),
            ("profiles_dir", str(profiles_dir.resolve())),
            ("telemetry_files", json.dumps([str(p.resolve()) for p in (telemetry_paths or [])])),
            ("total_profiles", str(len(profile_rows))),
            ("total_functions", str(len(function_rows))),
            ("unique_vas", str(unique_vas)),
            ("total_callee_edges", str(len(callee_counts))),
            ("total_field_accesses", str(len(field_rows))),
        ]
        conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", meta_rows)
        conn.commit()

        return {
            "schema": DB_SCHEMA,
            "db_path": str(out_path.resolve()),
            "total_profiles": len(profile_rows),
            "total_functions": len(function_rows),
            "unique_vas": unique_vas,
            "total_callee_edges": len(callee_counts),
            "total_field_accesses": len(field_rows),
        }
    finally:
        conn.close()


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.exists():
        raise FileNotFoundError(f"Database not found: {db_path}")
    uri = db_path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def find_overlaps(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Detect exact duplicate VAs and overlapping [va, end_va) ranges across profiles."""
    rows = conn.execute(
        "SELECT va, end_va, profile, region_name FROM functions ORDER BY va ASC, end_va ASC"
    ).fetchall()

    overlaps: list[dict[str, Any]] = []
    # Sweep line: track the active interval with the largest end_va seen so far
    active_va: int | None = None
    active_end: int | None = None
    active_prof: str = ""
    active_reg: str = ""

    for row in rows:
        va = int(row["va"])
        end_va = int(row["end_va"]) if row["end_va"] is not None else va + 1
        prof = str(row["profile"])
        reg = str(row["region_name"])

        if active_va is not None:
            if va == active_va:
                overlaps.append(
                    {
                        "kind": "duplicate_va",
                        "va": format_va(va),
                        "first": {"profile": active_prof, "region": active_reg, "start": format_va(active_va), "end": format_va(active_end or active_va)},
                        "second": {"profile": prof, "region": reg, "start": format_va(va), "end": format_va(end_va)},
                    }
                )
            elif active_end is not None and va < active_end:
                overlaps.append(
                    {
                        "kind": "range_overlap",
                        "va": format_va(va),
                        "first": {"profile": active_prof, "region": active_reg, "start": format_va(active_va), "end": format_va(active_end)},
                        "second": {"profile": prof, "region": reg, "start": format_va(va), "end": format_va(end_va)},
                    }
                )

        if active_end is None or end_va > active_end:
            active_va = va
            active_end = end_va
            active_prof = prof
            active_reg = reg

    return overlaps


def query_summary(db_path: Path, *, top_n: int = 15) -> dict[str, Any]:
    """Return summary statistics from a program_db SQLite file."""
    conn = _open_readonly(db_path)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        total_profiles = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
        total_functions = conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        unique_vas = conn.execute("SELECT COUNT(DISTINCT va) FROM functions").fetchone()[0]
        leaf_count = conn.execute("SELECT COUNT(*) FROM functions WHERE is_leaf = 1").fetchone()[0]
        non_leaf_count = total_functions - leaf_count
        total_callee_edges = conn.execute("SELECT COUNT(*) FROM callees").fetchone()[0]
        total_field_accesses = conn.execute("SELECT COUNT(*) FROM field_accesses").fetchone()[0]
        total_live_hits = conn.execute("SELECT COALESCE(SUM(live_hits), 0) FROM functions").fetchone()[0]

        overlaps = find_overlaps(conn)

        top_families = [
            {"family": r["family"], "count": int(r["cnt"])}
            for r in conn.execute(
                "SELECT family, COUNT(*) AS cnt FROM functions GROUP BY family ORDER BY cnt DESC, family ASC LIMIT ?",
                (top_n,),
            )
        ]

        top_callees = [
            {
                "callee_va": format_va(int(r["callee_va"])),
                "caller_count": int(r["caller_cnt"]),
                "total_call_sites": int(r["total_sites"]),
                "is_recovered": bool(r["is_rec"]),
            }
            for r in conn.execute(
                """
                SELECT
                    c.callee_va,
                    COUNT(DISTINCT c.caller_va) AS caller_cnt,
                    SUM(c.count) AS total_sites,
                    EXISTS(SELECT 1 FROM functions f WHERE f.va = c.callee_va) AS is_rec
                FROM callees c
                GROUP BY c.callee_va
                ORDER BY caller_cnt DESC, total_sites DESC, c.callee_va ASC
                LIMIT ?
                """,
                (top_n,),
            )
        ]

        return {
            "schema": meta.get("schema", DB_SCHEMA),
            "db_path": str(db_path.resolve()),
            "total_profiles": total_profiles,
            "total_functions": total_functions,
            "unique_vas": unique_vas,
            "overlap_count": len(overlaps),
            "leaf_functions": leaf_count,
            "non_leaf_functions": non_leaf_count,
            "total_callee_edges": total_callee_edges,
            "total_field_accesses": total_field_accesses,
            "total_live_hits": total_live_hits,
            "top_families": top_families,
            "top_callees": top_callees,
        }
    finally:
        conn.close()


def query_hot_unrecovered(db_path: Path, *, limit: int = 50) -> dict[str, Any]:
    """Return the most-called unrecovered callee VAs across the recovered call graph."""
    conn = _open_readonly(db_path)
    try:
        rows = conn.execute(
            """
            SELECT
                c.callee_va,
                COUNT(DISTINCT c.caller_va) AS caller_count,
                SUM(c.count) AS total_call_sites
            FROM callees c
            WHERE NOT EXISTS (SELECT 1 FROM functions f WHERE f.va = c.callee_va)
            GROUP BY c.callee_va
            ORDER BY caller_count DESC, total_call_sites DESC, c.callee_va ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        total_unrecovered = conn.execute(
            """
            SELECT COUNT(DISTINCT c.callee_va)
            FROM callees c
            WHERE NOT EXISTS (SELECT 1 FROM functions f WHERE f.va = c.callee_va)
            """
        ).fetchone()[0]

        items: list[dict[str, Any]] = []
        for r in rows:
            cva = int(r["callee_va"])
            sample_rows = conn.execute(
                """
                SELECT c.caller_va, f.profile, f.region_name
                FROM callees c
                LEFT JOIN functions f ON f.va = c.caller_va
                WHERE c.callee_va = ?
                GROUP BY c.caller_va
                ORDER BY c.count DESC, c.caller_va ASC
                LIMIT 3
                """,
                (cva,),
            ).fetchall()
            items.append(
                {
                    "callee_va": format_va(cva),
                    "caller_count": int(r["caller_count"]),
                    "total_call_sites": int(r["total_call_sites"]),
                    "sample_callers": [
                        {
                            "caller_va": format_va(int(sr["caller_va"])),
                            "profile": sr["profile"],
                            "region_name": sr["region_name"],
                        }
                        for sr in sample_rows
                    ],
                }
            )

        return {
            "schema": DB_SCHEMA,
            "db_path": str(db_path.resolve()),
            "total_unrecovered_callees": int(total_unrecovered),
            "limit": limit,
            "hot_unrecovered": items,
        }
    finally:
        conn.close()


def query_overlap_check(db_path: Path) -> dict[str, Any]:
    """Run VA overlap check against the program database."""
    conn = _open_readonly(db_path)
    try:
        overlaps = find_overlaps(conn)
        return {
            "schema": DB_SCHEMA,
            "db_path": str(db_path.resolve()),
            "clean": len(overlaps) == 0,
            "overlap_count": len(overlaps),
            "overlaps": overlaps,
        }
    finally:
        conn.close()


def _print_summary_human(summary: dict[str, Any]) -> None:
    print(f"Win2Win Program DB Summary ({summary['schema']})")
    print(f"  DB:               {summary['db_path']}")
    print(f"  Profiles:         {summary['total_profiles']}")
    print(f"  Functions:        {summary['total_functions']} (unique VAs: {summary['unique_vas']})")
    print(f"  Overlaps:         {summary['overlap_count']}")
    print(f"  Leaf / Non-leaf:  {summary['leaf_functions']} / {summary['non_leaf_functions']}")
    print(f"  Callee edges:     {summary['total_callee_edges']}")
    print(f"  Field accesses:   {summary['total_field_accesses']}")
    print(f"  Live hits:        {summary['total_live_hits']}")
    print("  Top families:")
    for fam in summary["top_families"][:10]:
        print(f"    - {fam['family']}: {fam['count']}")
    print("  Top callees:")
    for cal in summary["top_callees"][:10]:
        status = "recovered" if cal["is_recovered"] else "UNRECOVERED"
        print(
            f"    - {cal['callee_va']}: {cal['caller_count']} callers "
            f"({cal['total_call_sites']} sites) [{status}]"
        )


def _print_hot_unrecovered_human(result: dict[str, Any]) -> None:
    print(
        f"Hot Unrecovered Callees (showing {len(result['hot_unrecovered'])} "
        f"of {result['total_unrecovered_callees']}):"
    )
    for item in result["hot_unrecovered"]:
        print(
            f"  {item['callee_va']}  callers={item['caller_count']:>4d}  "
            f"sites={item['total_call_sites']:>4d}"
        )


def _print_overlap_human(result: dict[str, Any]) -> None:
    if result["clean"]:
        print(f"OK: 0 VA overlaps detected in {result['db_path']}")
    else:
        print(f"FAIL: {result['overlap_count']} VA overlap(s) detected in {result['db_path']}:")
        for ov in result["overlaps"][:25]:
            a = ov["first"]
            b = ov["second"]
            print(
                f"  [{ov['kind']}] {ov['va']}: "
                f"{a['profile']}:{a['region']} ({a['start']}..{a['end']}) vs "
                f"{b['profile']}:{b['region']} ({b['start']}..{b['end']})"
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Win2Win Derived SQLite Program Database (win2win.program-db.v1)."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true", help="Build SQLite DB from profiles/")
    mode.add_argument("--summary", action="store_true", help="Print DB summary statistics")
    mode.add_argument(
        "--hot-unrecovered",
        action="store_true",
        help="List most-called unrecovered callee VAs",
    )
    mode.add_argument(
        "--overlap-check",
        action="store_true",
        help="Check for VA overlaps across profiles (exits non-zero if any exist)",
    )

    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory containing reconstruction profile subdirectories",
    )
    parser.add_argument("--out", type=Path, help="Output SQLite database path (for --build)")
    parser.add_argument("--db", type=Path, help="Existing SQLite database path (for query commands)")
    parser.add_argument(
        "--telemetry",
        type=Path,
        action="append",
        default=[],
        help="Optional win2win.hybrid-telemetry.v1 JSON file(s) (repeatable)",
    )
    parser.add_argument("--limit", type=int, default=50, help="Result limit for --hot-unrecovered")
    parser.add_argument("--top", type=int, default=15, help="Top-N families/callees for --summary")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.build:
        if args.out is None:
            parser.error("--build requires --out <path.sqlite>")
        stats = build_program_db(
            profiles_dir=args.profiles_dir,
            out_path=args.out,
            telemetry_paths=args.telemetry,
        )
        if args.json:
            print(json.dumps(stats, indent=2))
        else:
            print(
                f"Built {stats['db_path']} ({stats['schema']}): "
                f"{stats['total_profiles']} profiles, {stats['total_functions']} functions "
                f"({stats['unique_vas']} unique VAs), {stats['total_callee_edges']} callee edges, "
                f"{stats['total_field_accesses']} field accesses."
            )
        return 0

    if args.db is None:
        parser.error("Query commands (--summary, --hot-unrecovered, --overlap-check) require --db <path.sqlite>")

    if args.summary:
        summary = query_summary(args.db, top_n=args.top)
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            _print_summary_human(summary)
        return 0

    if args.hot_unrecovered:
        result = query_hot_unrecovered(args.db, limit=args.limit)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_hot_unrecovered_human(result)
        return 0

    if args.overlap_check:
        result = query_overlap_check(args.db)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_overlap_human(result)
        return 0 if result["clean"] else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
