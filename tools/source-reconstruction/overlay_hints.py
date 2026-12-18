"""Clean version-controlled Overlay / Hint Layer for Win2Win source reconstruction.

Schema: ``win2win.overlay-hints.v1``

Stores human and AI refinements by virtual address (VA) and struct name in
``targets/<app>/overrides/hints.json`` so automated lifters can regenerate C++
profiles cleanly without ever overwriting manual refinements.

Overlay JSON structure::

    {
      "schema": "win2win.overlay-hints.v1",
      "target": "bfbc2",
      "description": "Human/AI verified symbol and layout refinements",
      "functions": {
        "0x004029a0": {
          "name": "fb_vec3_dot",
          "calling_convention": "__cdecl",
          "return_type": "float",
          "comment": "Frostbite Vec3 dot product",
          "body_override_file": "bodies/fb_vec3_dot.inl"
        }
      },
      "structs": {
        "FrostbiteRttiSphereConstraint32": {
          "comment": "Kaim::CSphereConstraint 32-bit layout",
          "fields": {
            "0x14": { "name": "radius", "type": "float" }
          }
        }
      }
    }
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any

SCHEMA = "win2win.overlay-hints.v1"

VALID_CALLING_CONVENTIONS: frozenset[str] = frozenset(
    {"__cdecl", "__stdcall", "__thiscall", "__fastcall", "__vectorcall"}
)

CPP_KEYWORDS: frozenset[str] = frozenset(
    {
        "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
        "bool", "break", "case", "catch", "char", "char8_t", "char16_t",
        "char32_t", "class", "compl", "concept", "const", "consteval",
        "constexpr", "constinit", "const_cast", "continue", "co_await",
        "co_return", "co_yield", "decltype", "default", "delete", "do",
        "double", "dynamic_cast", "else", "enum", "explicit", "export",
        "extern", "false", "float", "for", "friend", "goto", "if", "inline",
        "int", "long", "mutable", "namespace", "new", "noexcept", "not",
        "not_eq", "nullptr", "operator", "or", "or_eq", "private", "protected",
        "public", "register", "reinterpret_cast", "requires", "return", "short",
        "signed", "sizeof", "static", "static_assert", "static_cast", "struct",
        "switch", "template", "this", "thread_local", "throw", "true", "try",
        "typedef", "typeid", "typename", "union", "unsigned", "using",
        "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
    }
)

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEX_VA_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,16}$")
_OFFSET_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")

# Tokenizes C++ into strings, char literals, comments, identifiers, or other text.
_CPP_TOKEN_RE = re.compile(
    r'(?P<string>"(?:\\.|[^"\\])*")'
    r"|(?P<char>'(?:\\.|[^'\\])*')"
    r"|(?P<line_comment>//[^\r\n]*)"
    r"|(?P<block_comment>/\*[\s\S]*?\*/)"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
)

_FUNC_DECL_RE_TMPL = (
    r"(?P<prefix>^[ \t]*)"
    r"(?P<ret>(?:[\w:<>]+(?:\s*[*&]+)?\s+)+?)"
    r"(?P<cc>(?:__cdecl|__stdcall|__thiscall|__fastcall|__vectorcall)\s+)?"
    r"(?P<name>{name})"
    r"(?P<params>\s*\([^;{{}}]*\))"
    r"(?P<trail>[ \t]*(?:const[ \t]*)?)"
    r"(?P<delim>\{{|;)"
)


def is_valid_cpp_identifier(name: Any) -> bool:
    return isinstance(name, str) and bool(_IDENT_RE.match(name)) and name not in CPP_KEYWORDS


def parse_va(value: Any) -> int | None:
    """Parse a hex string (e.g. '0x0044cc10') or positive int VA."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        text = value.strip()
        if _HEX_VA_RE.match(text):
            va = int(text, 16)
            return va if va > 0 else None
    return None


def format_va(va: int) -> str:
    return f"0x{va & 0xFFFFFFFF:08x}"


def parse_offset(value: Any) -> int | None:
    """Parse a non-negative struct field byte offset ('0x18' or '24' or int)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        text = value.strip()
        if _OFFSET_RE.match(text):
            return int(text, 0)
    return None


def format_offset(offset: int) -> str:
    return f"0x{offset:x}"


def validate_hints(
    data: Any,
    *,
    base_dir: Path | None = None,
    check_override_files: bool = False,
) -> list[str]:
    """Validate a ``win2win.overlay-hints.v1`` document.

    Returns a list of human-readable error strings (empty list means valid).
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["Hints document must be a JSON object"]

    if data.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA!r}, got {data.get('schema')!r}")

    if "target" in data and (not isinstance(data["target"], str) or not data["target"].strip()):
        errors.append("target must be a non-empty string if provided")

    functions = data.get("functions", {})
    if not isinstance(functions, dict):
        errors.append("functions must be a JSON object")
    else:
        for va_key, entry in functions.items():
            va = parse_va(va_key)
            if va is None:
                errors.append(f"functions[{va_key!r}]: invalid hex virtual address")
                continue
            if not isinstance(entry, dict):
                errors.append(f"functions[{va_key}]: entry must be a JSON object")
                continue
            if "name" in entry:
                if not is_valid_cpp_identifier(entry["name"]):
                    errors.append(
                        f"functions[{va_key}].name: {entry['name']!r} is not a valid C++ identifier"
                    )
            if "original_name" in entry:
                if not is_valid_cpp_identifier(entry["original_name"]):
                    errors.append(
                        f"functions[{va_key}].original_name: {entry['original_name']!r} is not a valid C++ identifier"
                    )
            if "calling_convention" in entry:
                cc = entry["calling_convention"]
                if not isinstance(cc, str) or cc not in VALID_CALLING_CONVENTIONS:
                    errors.append(
                        f"functions[{va_key}].calling_convention: {cc!r} not in {sorted(VALID_CALLING_CONVENTIONS)}"
                    )
            if "return_type" in entry:
                rt = entry["return_type"]
                if not isinstance(rt, str) or not rt.strip():
                    errors.append(f"functions[{va_key}].return_type: must be a non-empty string")
            if "comment" in entry and not isinstance(entry["comment"], str):
                errors.append(f"functions[{va_key}].comment: must be a string")
            if "body_override_file" in entry:
                bof = entry["body_override_file"]
                if not isinstance(bof, str) or not bof.strip():
                    errors.append(
                        f"functions[{va_key}].body_override_file: must be a non-empty path string"
                    )
                elif check_override_files:
                    p = Path(bof)
                    if not p.is_absolute() and base_dir is not None:
                        p = base_dir / p
                    if not p.is_file():
                        errors.append(
                            f"functions[{va_key}].body_override_file: file not found at {p}"
                        )

    structs = data.get("structs", {})
    if not isinstance(structs, dict):
        errors.append("structs must be a JSON object")
    else:
        for struct_name, spec in structs.items():
            if not is_valid_cpp_identifier(struct_name):
                errors.append(f"structs[{struct_name!r}]: invalid C++ struct identifier")
                continue
            if not isinstance(spec, dict):
                errors.append(f"structs[{struct_name}]: entry must be a JSON object")
                continue
            if "comment" in spec and not isinstance(spec["comment"], str):
                errors.append(f"structs[{struct_name}].comment: must be a string")
            fields = spec.get("fields", {})
            if not isinstance(fields, dict):
                errors.append(f"structs[{struct_name}].fields: must be a JSON object")
                continue
            seen_names: set[str] = set()
            for off_key, fspec in fields.items():
                off = parse_offset(off_key)
                if off is None:
                    errors.append(
                        f"structs[{struct_name}].fields[{off_key!r}]: invalid byte offset"
                    )
                    continue
                if not isinstance(fspec, dict):
                    errors.append(
                        f"structs[{struct_name}].fields[{off_key}]: entry must be a JSON object"
                    )
                    continue
                fname = fspec.get("name")
                if not is_valid_cpp_identifier(fname):
                    errors.append(
                        f"structs[{struct_name}].fields[{off_key}].name: {fname!r} is not a valid C++ identifier"
                    )
                else:
                    if fname in seen_names:
                        errors.append(
                            f"structs[{struct_name}].fields[{off_key}].name: duplicate field name {fname!r}"
                        )
                    seen_names.add(fname)
                ftype = fspec.get("type")
                if not isinstance(ftype, str) or not ftype.strip():
                    errors.append(
                        f"structs[{struct_name}].fields[{off_key}].type: must be a non-empty string"
                    )
                if "original_name" in fspec and not is_valid_cpp_identifier(fspec["original_name"]):
                    errors.append(
                        f"structs[{struct_name}].fields[{off_key}].original_name: invalid C++ identifier"
                    )
                if "comment" in fspec and not isinstance(fspec["comment"], str):
                    errors.append(
                        f"structs[{struct_name}].fields[{off_key}].comment: must be a string"
                    )

    return errors


def normalize_hints(data: dict[str, Any]) -> dict[str, Any]:
    """Return a normalized copy with canonical lowercase 8-digit hex VAs and hex offsets."""
    out: dict[str, Any] = {
        "schema": SCHEMA,
    }
    for key in ("target", "description", "image_sha256"):
        if key in data:
            out[key] = data[key]

    norm_funcs: dict[str, dict[str, Any]] = {}
    for va_key, entry in data.get("functions", {}).items():
        va = parse_va(va_key)
        if va is None:
            continue
        norm_funcs[format_va(va)] = dict(entry)
    out["functions"] = norm_funcs

    norm_structs: dict[str, dict[str, Any]] = {}
    for sname, spec in data.get("structs", {}).items():
        sc = {k: v for k, v in spec.items() if k != "fields"}
        norm_fields: dict[str, dict[str, Any]] = {}
        for off_key, fspec in spec.get("fields", {}).items():
            off = parse_offset(off_key)
            if off is None:
                continue
            norm_fields[format_offset(off)] = dict(fspec)
        sc["fields"] = norm_fields
        norm_structs[sname] = sc
    out["structs"] = norm_structs
    return out


def load_hints(path: Path | str, *, check_override_files: bool = False) -> dict[str, Any]:
    """Load, validate, and normalize a ``win2win.overlay-hints.v1`` JSON file."""
    hints_path = Path(path)
    raw = json.loads(hints_path.read_text(encoding="utf-8"))
    errors = validate_hints(
        raw, base_dir=hints_path.parent, check_override_files=check_override_files
    )
    if errors:
        raise ValueError(f"Invalid overlay hints in {hints_path}: " + "; ".join(errors))
    return normalize_hints(raw)


def replace_cpp_identifiers(text: str, rename_map: dict[str, str]) -> tuple[str, int]:
    """Safely rename whole C++ identifiers outside strings, char literals, and comments."""
    if not rename_map:
        return text, 0
    count = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal count
        ident = match.group("ident")
        if ident is not None and ident in rename_map:
            count += 1
            return rename_map[ident]
        return match.group(0)

    return _CPP_TOKEN_RE.sub(_sub, text), count


def _find_matching_brace(text: str, open_brace_idx: int) -> int:
    """Find matching '}' for '{' at open_brace_idx, skipping strings and comments."""
    depth = 0
    i = open_brace_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"' or ch == "'":
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _discover_function_symbol_for_va(
    va: int,
    hint: dict[str, Any],
    profile_data: dict[str, Any] | None,
    source_texts: dict[str, str],
) -> tuple[str | None, str | None]:
    """Resolve (cpp_func_name, profile_region_name) for a given VA."""
    va_hex_lower = f"{va & 0xFFFFFFFF:08x}"
    region_name: str | None = None

    if profile_data and isinstance(profile_data.get("regions"), dict):
        for rname, reg in profile_data["regions"].items():
            if not isinstance(reg, dict):
                continue
            rstart = parse_va(reg.get("start"))
            if rstart == va:
                region_name = rname
                break

    if hint.get("original_name"):
        orig = hint["original_name"]
        for txt in source_texts.values():
            if re.search(rf"\b{re.escape(orig)}\b", txt):
                return orig, region_name

    # Look for a function definition whose name ends with _<va_hex> or contains region_name.
    func_def_re = re.compile(
        r"^[ \t]*(?:[\w:<>]+(?:\s*[*&]+)?\s+)+(?:(?:__cdecl|__stdcall|__thiscall|__fastcall|__vectorcall)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:const\s*)?\{",
        re.M,
    )
    candidates: list[str] = []
    for fname, txt in source_texts.items():
        if fname == "fixture_entry.cpp":
            continue
        for m in func_def_re.finditer(txt):
            fn = m.group(1)
            fn_lower = fn.lower()
            if fn_lower.endswith(f"_{va_hex_lower}"):
                return fn, region_name
            if region_name and (fn == region_name or fn == f"recovered_{region_name}"):
                return fn, region_name
            # Check comment immediately preceding the function for the VA
            line_start = txt.rfind("\n", 0, m.start())
            prev_end = max(0, line_start)
            prev_start = max(0, txt.rfind("\n", 0, max(0, prev_end - 1)))
            prev_line = txt[prev_start:prev_end].lower()
            if f"0x{va_hex_lower}" in prev_line:
                candidates.append(fn)

    if candidates:
        return candidates[0], region_name

    # Fallback: check if hint["name"] already exists in sources (idempotent re-apply)
    if hint.get("name"):
        hname = hint["name"]
        for fname, txt in source_texts.items():
            if fname == "fixture_entry.cpp":
                continue
            if re.search(rf"\b{re.escape(hname)}\b", txt):
                return hname, region_name

    return None, region_name


def _apply_signature_and_comment_and_body(
    text: str,
    func_name: str,
    va_hex: str,
    hint: dict[str, Any],
    body_override_code: str | None,
) -> tuple[str, bool, bool]:
    """Apply comment, return_type, calling_convention, and optional body override.

    Returns (updated_text, signature_or_comment_changed, body_overridden).
    """
    pattern = re.compile(_FUNC_DECL_RE_TMPL.format(name=re.escape(func_name)), re.M)
    sig_changed = False
    body_overridden = False
    result = text
    offset_delta = 0

    matches = list(pattern.finditer(text))
    for m in matches:
        start = m.start() + offset_delta
        end = m.end() + offset_delta
        delim = m.group("delim")
        prefix = m.group("prefix")
        ret = m.group("ret")
        cc = m.group("cc") or ""
        params = m.group("params")
        trail = m.group("trail")

        new_ret = f"{hint['return_type'].strip()} " if hint.get("return_type") else ret
        new_cc = f"{hint['calling_convention'].strip()} " if hint.get("calling_convention") else cc
        new_header = f"{prefix}{new_ret}{new_cc}{func_name}{params}{trail}{delim}"

        # Inject comment above declaration/definition if provided and not already present
        comment_prefix = ""
        if hint.get("comment"):
            marker = f"// [overlay-hint {va_hex}] {hint['comment']}"
            # Check preceding line
            line_start = result.rfind("\n", 0, start)
            prev_line_end = 0 if line_start == -1 else line_start
            prev_line_start = result.rfind("\n", 0, max(0, prev_line_end - 1))
            prev_line = result[0 if prev_line_start == -1 else prev_line_start + 1 : prev_line_end].strip()
            if prev_line != marker:
                comment_prefix = f"{prefix}{marker}\n"
                sig_changed = True

        if new_header != m.group(0):
            sig_changed = True

        replacement = comment_prefix + new_header

        # If this is a definition ('{') and we have a body override, replace the body
        if delim == "{" and body_override_code is not None:
            open_brace_idx = end - 1
            close_brace_idx = _find_matching_brace(result, open_brace_idx)
            if close_brace_idx != -1:
                indented_body = "\n".join(
                    (f"{prefix}    {line}" if line.strip() else "")
                    for line in body_override_code.strip("\r\n").splitlines()
                )
                full_replacement = (
                    f"{replacement}\n"
                    f"{prefix}    // [overlay-body {va_hex}]\n"
                    f"{indented_body}\n"
                    f"{prefix}}}"
                )
                old_len = (close_brace_idx + 1) - start
                result = result[:start] + full_replacement + result[close_brace_idx + 1 :]
                offset_delta += len(full_replacement) - old_len
                body_overridden = True
                continue

        old_len = end - start
        result = result[:start] + replacement + result[end:]
        offset_delta += len(replacement) - old_len

    return result, sig_changed, body_overridden


def _apply_struct_hints(
    source_texts: dict[str, str],
    structs_hints: dict[str, dict[str, Any]],
) -> tuple[dict[str, str], int, int]:
    """Apply struct field renames/retypes/comments across profile sources.

    Returns (updated_texts, structs_updated, fields_updated).
    """
    structs_updated = 0
    fields_updated = 0
    field_rename_map: dict[str, str] = {}

    struct_decl_re_tmpl = r"(struct\s+{sname}\s*\{{)"

    for sname, spec in structs_hints.items():
        fields = spec.get("fields", {})
        if not fields:
            continue
        struct_matched = False

        for fname, txt in list(source_texts.items()):
            m = re.search(struct_decl_re_tmpl.format(sname=re.escape(sname)), txt)
            if not m:
                continue
            open_brace = m.end() - 1
            close_brace = _find_matching_brace(txt, open_brace)
            if close_brace == -1:
                continue

            struct_matched = True
            body = txt[open_brace + 1 : close_brace]
            new_body = body

            for off_hex, fspec in fields.items():
                off_val = parse_offset(off_hex)
                if off_val is None:
                    continue
                target_name = fspec["name"]
                target_type = fspec["type"]
                comment_suffix = f" // {fspec['comment']}" if fspec.get("comment") else ""

                # Match candidate field by explicit original_name or conventional offset names
                candidate_names: list[str] = []
                if fspec.get("original_name"):
                    candidate_names.append(fspec["original_name"])
                candidate_names.extend(
                    [
                        f"field_{off_val:x}",
                        f"field_{off_val:02x}",
                        f"field_{off_val:X}",
                        f"field_{off_val:02X}",
                        f"unk_{off_val:x}",
                        f"unk_{off_val:02x}",
                        f"reserved_{off_val:x}",
                        f"reserved_{off_val:02x}",
                        target_name,
                    ]
                )

                replaced_field = False
                for cname in candidate_names:
                    field_re = re.compile(
                        rf"(^[ \t]*)([^;\r\n]+?\s+)({re.escape(cname)})(\s*(?:\[[^\]]+\])?\s*;)([^\r\n]*)",
                        re.M,
                    )
                    fm = field_re.search(new_body)
                    if fm:
                        indent = fm.group(1)
                        array_and_semi = fm.group(4)
                        new_line = f"{indent}{target_type} {target_name}{array_and_semi}{comment_suffix}"
                        new_body = new_body[: fm.start()] + new_line + new_body[fm.end() :]
                        if cname != target_name:
                            field_rename_map[cname] = target_name
                        fields_updated += 1
                        replaced_field = True
                        break

                if not replaced_field:
                    marker = f"// [overlay-field +{off_hex}] {target_type} {target_name}{comment_suffix}"
                    if marker not in new_body:
                        new_body = new_body.rstrip("\r\n") + f"\n    {marker}\n"
                        fields_updated += 1

            # Optional struct-level comment
            prefix_insert = ""
            if spec.get("comment"):
                smarker = f"// [overlay-struct {sname}] {spec['comment']}"
                before = txt[: m.start()]
                if smarker not in before.splitlines()[-2:] if before.splitlines() else True:
                    prefix_insert = f"{smarker}\n"

            source_texts[fname] = (
                txt[: m.start()]
                + prefix_insert
                + txt[m.start() : open_brace + 1]
                + new_body
                + txt[close_brace:]
            )

        if struct_matched:
            structs_updated += 1

    # Propagate field renames safely across all source files
    if field_rename_map:
        for fname in list(source_texts.keys()):
            source_texts[fname], _ = replace_cpp_identifiers(source_texts[fname], field_rename_map)

    return source_texts, structs_updated, fields_updated


def merge_hints_into_profile_sources(
    src_dir: Path | str,
    out_dir: Path | str,
    hints: dict[str, Any],
    *,
    hints_base_dir: Path | None = None,
) -> dict[str, Any]:
    """Non-destructively apply overlay hints onto a generated profile directory.

    Copies ``src_dir`` into ``out_dir`` (leaving ``src_dir`` completely untouched
    when ``src_dir != out_dir``) and applies function/struct hints to ``.hpp``,
    ``.cpp``, ``fixture_entry.cpp``, and ``profile.json``.
    """
    src_path = Path(src_dir).resolve()
    out_path = Path(out_dir).resolve()
    if not src_path.is_dir():
        raise FileNotFoundError(f"Source profile directory does not exist: {src_path}")

    errors = validate_hints(hints, base_dir=hints_base_dir, check_override_files=False)
    if errors:
        raise ValueError("Invalid overlay hints: " + "; ".join(errors))
    norm = normalize_hints(hints)

    if out_path != src_path:
        if out_path.exists():
            shutil.rmtree(out_path)
        shutil.copytree(src_path, out_path)

    # Load all C++ files and profile.json in out_path
    cpp_files = sorted(
        p for p in out_path.iterdir() if p.is_file() and p.suffix in {".hpp", ".h", ".cpp", ".cc"}
    )
    source_texts: dict[str, str] = {
        p.name: p.read_text(encoding="utf-8") for p in cpp_files
    }

    profile_json_path = out_path / "profile.json"
    profile_data: dict[str, Any] | None = None
    if profile_json_path.is_file():
        profile_data = json.loads(profile_json_path.read_text(encoding="utf-8"))

    functions_matched = 0
    functions_renamed = 0
    bodies_overridden = 0
    rename_map: dict[str, str] = {}
    region_rename_map: dict[str, str] = {}
    matched_entries: list[tuple[str, str, dict[str, Any]]] = []

    for va_hex, hint in norm.get("functions", {}).items():
        va = parse_va(va_hex)
        if va is None:
            continue
        cpp_name, region_name = _discover_function_symbol_for_va(
            va, hint, profile_data, source_texts
        )
        if cpp_name is None:
            continue
        functions_matched += 1
        target_name = hint.get("name") or cpp_name
        if target_name != cpp_name:
            rename_map[cpp_name] = target_name
            functions_renamed += 1
        if region_name and hint.get("name") and hint["name"] != region_name:
            region_rename_map[region_name] = hint["name"]
        matched_entries.append((va_hex, target_name, hint))

    # 1. Apply whole-identifier renames across all C++ files
    if rename_map:
        for fname in list(source_texts.keys()):
            source_texts[fname], _ = replace_cpp_identifiers(source_texts[fname], rename_map)

    # 2. Apply signature, comment, and body overrides
    for va_hex, target_name, hint in matched_entries:
        body_code: str | None = None
        if hint.get("body_override_file"):
            bof = Path(hint["body_override_file"])
            if not bof.is_absolute() and hints_base_dir is not None:
                bof = hints_base_dir / bof
            if bof.is_file():
                body_code = bof.read_text(encoding="utf-8")
            else:
                raise FileNotFoundError(
                    f"body_override_file for {va_hex} not found: {bof}"
                )

        for fname in list(source_texts.keys()):
            if fname == "fixture_entry.cpp":
                continue
            updated, _, did_body = _apply_signature_and_comment_and_body(
                source_texts[fname], target_name, va_hex, hint, body_code
            )
            source_texts[fname] = updated
            if did_body:
                bodies_overridden += 1

    # 3. Apply struct field hints
    source_texts, structs_updated, fields_updated = _apply_struct_hints(
        source_texts, norm.get("structs", {})
    )

    # 4. Update profile.json region keys if renamed
    if profile_data is not None and region_rename_map and isinstance(profile_data.get("regions"), dict):
        new_regions: dict[str, Any] = {}
        for rname, rspec in profile_data["regions"].items():
            new_key = region_rename_map.get(rname, rname)
            new_regions[new_key] = rspec
        profile_data["regions"] = new_regions
        profile_json_path.write_text(
            json.dumps(profile_data, indent=2) + "\n", encoding="utf-8"
        )

    # 5. Write back updated C++ files
    files_written: list[str] = []
    for fname, content in source_texts.items():
        target = out_path / fname
        target.write_text(content, encoding="utf-8")
        files_written.append(fname)

    return {
        "schema": SCHEMA,
        "src_dir": str(src_path),
        "out_dir": str(out_path),
        "functions_matched": functions_matched,
        "functions_renamed": functions_renamed,
        "bodies_overridden": bodies_overridden,
        "structs_updated": structs_updated,
        "fields_updated": fields_updated,
        "rename_map": rename_map,
        "files_written": files_written,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate or non-destructively apply Win2Win overlay hints."
    )
    parser.add_argument("--hints", required=True, help="Path to hints.json (win2win.overlay-hints.v1)")
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate hints.json and exit 0 on success or 1 on error",
    )
    parser.add_argument(
        "--check-override-files",
        action="store_true",
        help="Verify that all body_override_file paths exist on disk",
    )
    parser.add_argument("--src-dir", help="Generated profile source directory")
    parser.add_argument("--out-dir", help="Output directory for merged profile sources")
    args = parser.parse_args(argv)

    hints_path = Path(args.hints)
    try:
        hints = load_hints(hints_path, check_override_files=args.check_override_files)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.validate_only or not args.src_dir:
        print(
            json.dumps(
                {
                    "status": "valid",
                    "schema": SCHEMA,
                    "functions": len(hints.get("functions", {})),
                    "structs": len(hints.get("structs", {})),
                },
                indent=2,
            )
        )
        return 0

    out_dir = Path(args.out_dir) if args.out_dir else Path(args.src_dir)
    summary = merge_hints_into_profile_sources(
        Path(args.src_dir),
        out_dir,
        hints,
        hints_base_dir=hints_path.parent,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
