"""Generalized Ghidra headless module recovery adapter for Win2Win.

Consumes a declarative `win2win.module-recovery-plan.v1` JSON plan, invokes
Ghidra's `RecoverModule.java` (reusing a persistent Ghidra project when
available), emits a Phase-2-ready C++ header (`<module>.hpp`) with i386 layout
`static_assert` checks, emits decompiled candidate source
(`<module>_candidates.cpp`) preserving multi-block control flow, writes a
structured `recovery-report.json`, and optionally runs `run_profile.py` as a
behavioral verification gate.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE / "ghidra"
SCHEMA = "win2win.module-recovery-plan.v1"
REPORT_SCHEMA = "win2win.module-recovery-report.v1"

VALID_CALLING_CONVENTIONS = ("__cdecl", "__stdcall", "__thiscall", "__fastcall")
CC_MACRO = {
    "__cdecl": "WIN2WIN_CC_CDECL",
    "__stdcall": "WIN2WIN_CC_STDCALL",
    "__thiscall": "WIN2WIN_CC_THISCALL",
    "__fastcall": "WIN2WIN_CC_FASTCALL",
}

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
NAMESPACE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

CPP_PRIMITIVE_TYPES = {
    "void": "void",
    "bool": "bool",
    "char": "char",
    "signed char": "std::int8_t",
    "int8_t": "std::int8_t",
    "i8": "std::int8_t",
    "schar": "std::int8_t",
    "unsigned char": "std::uint8_t",
    "uint8_t": "std::uint8_t",
    "u8": "std::uint8_t",
    "byte": "std::uint8_t",
    "uchar": "std::uint8_t",
    "short": "std::int16_t",
    "short int": "std::int16_t",
    "int16_t": "std::int16_t",
    "i16": "std::int16_t",
    "unsigned short": "std::uint16_t",
    "unsigned short int": "std::uint16_t",
    "uint16_t": "std::uint16_t",
    "u16": "std::uint16_t",
    "ushort": "std::uint16_t",
    "int": "std::int32_t",
    "signed": "std::int32_t",
    "signed int": "std::int32_t",
    "long": "std::int32_t",
    "long int": "std::int32_t",
    "int32_t": "std::int32_t",
    "i32": "std::int32_t",
    "unsigned": "std::uint32_t",
    "unsigned int": "std::uint32_t",
    "unsigned long": "std::uint32_t",
    "unsigned long int": "std::uint32_t",
    "uint32_t": "std::uint32_t",
    "u32": "std::uint32_t",
    "uint": "std::uint32_t",
    "dword": "std::uint32_t",
    "long long": "std::int64_t",
    "long long int": "std::int64_t",
    "int64_t": "std::int64_t",
    "i64": "std::int64_t",
    "unsigned long long": "std::uint64_t",
    "unsigned long long int": "std::uint64_t",
    "uint64_t": "std::uint64_t",
    "u64": "std::uint64_t",
    "qword": "std::uint64_t",
    "float": "float",
    "f32": "float",
    "double": "double",
    "f64": "double",
}

KIND_TO_CPP = {
    "bool": "bool",
    "char": "char",
    "i8": "std::int8_t",
    "int8": "std::int8_t",
    "schar": "std::int8_t",
    "u8": "std::uint8_t",
    "uint8": "std::uint8_t",
    "byte": "std::uint8_t",
    "uchar": "std::uint8_t",
    "i16": "std::int16_t",
    "int16": "std::int16_t",
    "short": "std::int16_t",
    "u16": "std::uint16_t",
    "uint16": "std::uint16_t",
    "ushort": "std::uint16_t",
    "i32": "std::int32_t",
    "int32": "std::int32_t",
    "int": "std::int32_t",
    "u32": "std::uint32_t",
    "uint32": "std::uint32_t",
    "uint": "std::uint32_t",
    "vtable": "std::uint32_t",
    "i64": "std::int64_t",
    "int64": "std::int64_t",
    "u64": "std::uint64_t",
    "uint64": "std::uint64_t",
    "f32": "float",
    "float": "float",
    "f64": "double",
    "double": "double",
    "pointer": "void*",
    "ptr": "void*",
}


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def parse_int(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"expected integer, got boolean {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value.strip(), 0)
    raise ValueError(f"expected integer or hex string, got {type(value).__name__}")


def normalize_vtable_symbols(raw: dict | list | None) -> list[dict]:
    if not raw:
        return []
    result: list[dict] = []
    if isinstance(raw, dict):
        for key, spec in raw.items():
            require(isinstance(spec, dict), f"vtable_symbols[{key!r}] must be an object")
            cls = spec.get("class") or str(key).split("::")[0]
            addr = parse_int(spec["address"])
            symbol = spec.get("symbol") or f"guest_vtable_{cls}"
            result.append({"class": cls, "address": addr, "symbol": symbol})
    elif isinstance(raw, list):
        for idx, spec in enumerate(raw):
            require(isinstance(spec, dict), f"vtable_symbols[{idx}] must be an object")
            cls = spec["class"]
            addr = parse_int(spec["address"])
            symbol = spec.get("symbol") or f"guest_vtable_{cls}"
            result.append({"class": cls, "address": addr, "symbol": symbol})
    else:
        raise ValueError("vtable_symbols must be a JSON object or array")
    return result


def normalize_globals(raw: dict | list | None) -> list[dict]:
    if not raw:
        return []
    result: list[dict] = []
    if isinstance(raw, dict):
        for name, spec in raw.items():
            require(isinstance(spec, dict), f"globals[{name!r}] must be an object")
            result.append({
                "name": name,
                "address": parse_int(spec["address"]),
                "type": spec.get("type", "uint32_t"),
            })
    elif isinstance(raw, list):
        for idx, spec in enumerate(raw):
            require(isinstance(spec, dict), f"globals[{idx}] must be an object")
            result.append({
                "name": spec["name"],
                "address": parse_int(spec["address"]),
                "type": spec.get("type", "uint32_t"),
            })
    else:
        raise ValueError("globals must be a JSON object or array")
    return result


def validate_plan(plan: dict) -> None:
    require(isinstance(plan, dict), "plan must be a JSON object")
    require(plan.get("schema") == SCHEMA, f"expected plan schema {SCHEMA!r}, got {plan.get('schema')!r}")

    module = plan.get("module")
    require(isinstance(module, str) and bool(IDENT_RE.fullmatch(module)),
            f"plan.module must be a valid C identifier, got {module!r}")

    image_sha256 = plan.get("image_sha256")
    require(isinstance(image_sha256, str) and bool(SHA256_RE.fullmatch(image_sha256)),
            "plan.image_sha256 must be a 64-character hex SHA-256 digest")

    namespace = plan.get("namespace")
    if namespace is not None and namespace != "":
        require(isinstance(namespace, str) and bool(NAMESPACE_RE.fullmatch(namespace)),
                f"plan.namespace must be a valid C++ namespace, got {namespace!r}")

    structs = plan.get("structs", [])
    require(isinstance(structs, list), "plan.structs must be a list")
    seen_structs: set[str] = set()
    for idx, struct_spec in enumerate(structs):
        require(isinstance(struct_spec, dict), f"plan.structs[{idx}] must be an object")
        sname = struct_spec.get("name")
        require(isinstance(sname, str) and bool(IDENT_RE.fullmatch(sname)),
                f"struct[{idx}].name must be a valid identifier, got {sname!r}")
        require(sname not in seen_structs, f"duplicate struct name: {sname}")
        seen_structs.add(sname)

        ssize = parse_int(struct_spec["size"])
        require(ssize > 0, f"struct {sname}: size must be positive")
        align = parse_int(struct_spec.get("align", 4))
        require(align > 0 and (align & (align - 1)) == 0,
                f"struct {sname}: align must be a positive power of two, got {align}")

        fields = struct_spec.get("fields", [])
        require(isinstance(fields, list), f"struct {sname}: fields must be a list")
        seen_fields: set[str] = set()
        spans: list[tuple[int, int, str]] = []
        for fidx, field in enumerate(fields):
            require(isinstance(field, dict), f"struct {sname}.fields[{fidx}] must be an object")
            fname = field.get("name")
            require(isinstance(fname, str) and bool(IDENT_RE.fullmatch(fname)),
                    f"struct {sname}: invalid field name {fname!r}")
            require(fname not in seen_fields, f"struct {sname}: duplicate field name {fname}")
            seen_fields.add(fname)
            offset = parse_int(field["offset"])
            fsize = parse_int(field["size"])
            require(offset >= 0, f"struct {sname}.{fname}: offset must be non-negative")
            require(fsize > 0, f"struct {sname}.{fname}: size must be positive")
            require(offset + fsize <= ssize,
                    f"struct {sname}.{fname}: range [{offset}, {offset + fsize}) exceeds struct size {ssize}")
            require(bool(field.get("kind") or field.get("type")),
                    f"struct {sname}.{fname}: must specify 'kind' or 'type'")
            spans.append((offset, offset + fsize, fname))

        spans.sort(key=lambda item: item[0])
        for (start_a, end_a, name_a), (start_b, _end_b, name_b) in zip(spans, spans[1:]):
            require(end_a <= start_b,
                    f"struct {sname}: overlapping fields {name_a} ([{start_a}, {end_a})) and {name_b} (at {start_b})")

    for vt in normalize_vtable_symbols(plan.get("vtable_symbols")):
        require(isinstance(vt["class"], str) and bool(IDENT_RE.fullmatch(vt["class"])),
                f"invalid vtable class name {vt['class']!r}")
        require(vt["address"] >= 0, f"vtable {vt['class']}: address must be non-negative")

    seen_globals: set[str] = set()
    for glb in normalize_globals(plan.get("globals")):
        require(isinstance(glb["name"], str) and bool(IDENT_RE.fullmatch(glb["name"])),
                f"invalid global name {glb['name']!r}")
        require(glb["name"] not in seen_globals, f"duplicate global name: {glb['name']}")
        seen_globals.add(glb["name"])
        require(glb["address"] >= 0, f"global {glb['name']}: address must be non-negative")

    functions = plan.get("functions")
    require(isinstance(functions, list) and len(functions) > 0,
            "plan.functions must be a non-empty list")
    seen_entries: set[int] = set()
    seen_fn_names: set[str] = set()
    for idx, fn in enumerate(functions):
        require(isinstance(fn, dict), f"plan.functions[{idx}] must be an object")
        entry = parse_int(fn["entry"])
        require(entry >= 0, f"functions[{idx}]: entry must be non-negative")
        require(entry not in seen_entries, f"duplicate function entry {entry:#x}")
        seen_entries.add(entry)

        size = parse_int(fn["bytes"])
        require(size > 0, f"functions[{idx}]: bytes must be positive")

        fname = fn.get("name")
        require(isinstance(fname, str) and bool(IDENT_RE.fullmatch(fname)),
                f"functions[{idx}]: invalid function name {fname!r}")
        require(fname not in seen_fn_names, f"duplicate function name: {fname}")
        seen_fn_names.add(fname)

        cc = fn.get("calling_convention")
        require(cc in VALID_CALLING_CONVENTIONS,
                f"function {fname}: calling_convention must be one of {VALID_CALLING_CONVENTIONS}, got {cc!r}")

        ret_type = fn.get("return_type")
        require(isinstance(ret_type, str) and bool(ret_type.strip()),
                f"function {fname}: return_type must be a non-empty string")

        params = fn.get("params", [])
        require(isinstance(params, list), f"function {fname}: params must be a list")
        seen_params: set[str] = set()
        for pidx, param in enumerate(params):
            require(isinstance(param, dict), f"function {fname}.params[{pidx}] must be an object")
            pname = param.get("name")
            ptype = param.get("type")
            require(isinstance(pname, str) and bool(IDENT_RE.fullmatch(pname)),
                    f"function {fname}: invalid param name {pname!r}")
            require(pname not in seen_params, f"function {fname}: duplicate param name {pname}")
            seen_params.add(pname)
            require(isinstance(ptype, str) and bool(ptype.strip()),
                    f"function {fname}.{pname}: param type must be a non-empty string")

        for call in fn.get("direct_calls", ()):
            src = parse_int(call["source"])
            tgt = parse_int(call["target"])
            require(entry <= src < entry + size,
                    f"function {fname}: direct_call source {src:#x} outside [{entry:#x}, {entry + size:#x})")
            require(tgt >= 0, f"function {fname}: direct_call target must be non-negative")


def format_cpp_type(raw_type: str) -> str:
    text = raw_type.strip()
    is_const = False
    if text.startswith("const "):
        is_const = True
        text = text[6:].strip()
    if text.startswith("struct "):
        text = text[7:].strip()

    pointer_suffix = ""
    while text.endswith("*"):
        pointer_suffix += "*"
        text = text[:-1].strip()

    if text.startswith("std::"):
        base_key = text[5:].strip().lower()
        mapped = CPP_PRIMITIVE_TYPES.get(base_key, text)
    else:
        base_key = re.sub(r"\s+", " ", text).lower()
        mapped = CPP_PRIMITIVE_TYPES.get(base_key, text)

    prefix = "const " if is_const else ""
    return f"{prefix}{mapped}{pointer_suffix}"


def format_field_declaration(field: dict) -> str:
    name = field["name"]
    size = parse_int(field["size"])
    kind = str(field.get("kind", "")).strip().lower()
    explicit_type = field.get("type")

    if kind == "opaque":
        return f"std::uint8_t {name}[{size}];"
    if explicit_type:
        return f"{format_cpp_type(str(explicit_type))} {name};"
    if kind in KIND_TO_CPP:
        return f"{KIND_TO_CPP[kind]} {name};"

    width_type = {1: "std::uint8_t", 2: "std::uint16_t", 4: "std::uint32_t", 8: "std::uint64_t"}.get(size)
    if width_type:
        return f"{width_type} {name};"
    return f"std::uint8_t {name}[{size}];"


def generate_header(plan: dict) -> str:
    lines: list[str] = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "#if defined(_MSC_VER) && defined(_M_IX86)",
        "#define WIN2WIN_CC_CDECL __cdecl",
        "#define WIN2WIN_CC_STDCALL __stdcall",
        "#define WIN2WIN_CC_THISCALL __thiscall",
        "#define WIN2WIN_CC_FASTCALL __fastcall",
        "#else",
        "#define WIN2WIN_CC_CDECL",
        "#define WIN2WIN_CC_STDCALL",
        "#define WIN2WIN_CC_THISCALL",
        "#define WIN2WIN_CC_FASTCALL",
        "#endif",
        "",
    ]

    namespace = plan.get("namespace") or ""
    if namespace:
        lines.append(f"namespace {namespace} {{")
        lines.append("")

    structs = plan.get("structs", [])
    vtables = normalize_vtable_symbols(plan.get("vtable_symbols"))
    vtable_by_class = {vt["class"]: vt for vt in vtables}
    struct_names = {s["name"] for s in structs}

    if structs:
        for s in structs:
            lines.append(f"struct {s['name']};")
        lines.append("")

    for s in structs:
        sname = s["name"]
        ssize = parse_int(s["size"])
        lines.append(f"struct {sname} {{")
        if sname in vtable_by_class:
            vt_addr = vtable_by_class[sname]["address"]
            lines.append(f"    static constexpr std::uint32_t guest_vtable = 0x{vt_addr:08x};")
            lines.append("")

        fields = sorted(s.get("fields", []), key=lambda f: parse_int(f["offset"]))
        cursor = 0
        for field in fields:
            offset = parse_int(field["offset"])
            fsize = parse_int(field["size"])
            if offset > cursor:
                lines.append(f"    std::uint8_t _pad_{cursor:x}[{offset - cursor}];")
            lines.append(f"    {format_field_declaration(field)}")
            cursor = offset + fsize
        if cursor < ssize:
            lines.append(f"    std::uint8_t _pad_tail[{ssize - cursor}];")
        lines.append("};")
        lines.append("")

    standalone_vtables = [vt for vt in vtables if vt["class"] not in struct_names]
    if standalone_vtables:
        for vt in standalone_vtables:
            lines.append(f"inline constexpr std::uint32_t {vt['symbol']} = 0x{vt['address']:08x};")
        lines.append("")

    globals_list = normalize_globals(plan.get("globals"))
    if globals_list:
        for glb in globals_list:
            lines.append(f"inline constexpr std::uint32_t guest_global_{glb['name']} = 0x{glb['address']:08x};")
        lines.append("")

    if structs:
        lines.append("#if defined(_M_IX86) || defined(__i386__)")
        for s in structs:
            sname = s["name"]
            ssize = parse_int(s["size"])
            align = parse_int(s.get("align", 4))
            lines.append(f"static_assert(sizeof({sname}) == {ssize} && alignof({sname}) == {align});")
            for field in sorted(s.get("fields", []), key=lambda f: parse_int(f["offset"])):
                offset = parse_int(field["offset"])
                lines.append(f"static_assert(offsetof({sname}, {field['name']}) == {offset});")
        lines.append("#endif")
        lines.append("")

    for fn in plan["functions"]:
        entry = parse_int(fn["entry"])
        size = parse_int(fn["bytes"])
        ret = format_cpp_type(fn["return_type"])
        cc_macro = CC_MACRO[fn["calling_convention"]]
        params_str = ", ".join(
            f"{format_cpp_type(p['type'])} {p['name']}" for p in fn.get("params", [])
        )
        lines.append(f"// guest: 0x{entry:08x} (bytes: {size}, cc: {fn['calling_convention']})")
        lines.append(f"{ret} {cc_macro} {fn['name']}({params_str});")
        lines.append("")

    if namespace:
        lines.append(f"}} // namespace {namespace}")
        lines.append("")

    return "\n".join(lines)


def generate_candidates_cpp(plan: dict, candidates: list[dict]) -> str:
    module = plan["module"]
    namespace = plan.get("namespace") or ""
    by_entry = {parse_int(row["entry"]): row for row in candidates}

    lines: list[str] = [
        f"// Auto-generated decompiler candidates for module '{module}'.",
        f"// Source image SHA-256: {plan['image_sha256'].lower()}",
        f'#include "{module}.hpp"',
        "",
    ]
    if namespace:
        lines.append(f"namespace {namespace} {{")
        lines.append("")

    for fn in plan["functions"]:
        entry = parse_int(fn["entry"])
        size = parse_int(fn["bytes"])
        candidate = by_entry.get(entry)
        lines.append(f"// ============================================================================")
        lines.append(f"// Function: {fn['name']} | guest: 0x{entry:08x} | bytes: {size} | cc: {fn['calling_convention']}")
        if candidate is None:
            lines.append("// Status: missing from decompiler report")
            lines.append("#if 0")
            lines.append("// Decompiler omitted this entry.")
            lines.append("#endif")
            lines.append("")
            continue

        if candidate.get("signature"):
            lines.append(f"// Ghidra signature: {candidate['signature']}")
        if candidate.get("decompiled") and candidate.get("candidate_c"):
            body = str(candidate["candidate_c"]).replace("\r\n", "\n").strip()
            lines.append("// Status: decompiled")
            lines.append(body)
        else:
            reason = candidate.get("reason") or "decompilation failed"
            lines.append(f"// Status: failed ({reason})")
            lines.append("#if 0")
            lines.append(f"// Decompilation failed: {reason}")
            lines.append("#endif")
        lines.append("")

    if namespace:
        lines.append(f"}} // namespace {namespace}")
        lines.append("")

    return "\n".join(lines)


def resolve_headless(headless_arg: Path | None) -> Path:
    if headless_arg is not None:
        return headless_arg.resolve()
    ghidra_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if ghidra_dir:
        exe_name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
        candidate = Path(ghidra_dir) / "support" / exe_name
        if candidate.is_file():
            return candidate.resolve()
    for name in ("analyzeHeadless.bat", "analyzeHeadless"):
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    raise FileNotFoundError(
        "Could not locate Ghidra analyzeHeadless; pass --headless <path> or set GHIDRA_INSTALL_DIR"
    )


def default_project_name(original: Path, image_sha256: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", original.stem) or "target"
    return f"{stem}-{image_sha256[:12].lower()}"


def build_headless_command(
    headless: Path,
    project_dir: Path,
    project_name: str,
    original: Path,
    plan_path: Path,
    report_path: Path,
    scripts_dir: Path = SCRIPTS,
) -> tuple[list[str], str]:
    gpr_path = project_dir / f"{project_name}.gpr"
    if gpr_path.is_file():
        mode = "process"
        target_args = ["-process", original.name]
    else:
        mode = "import"
        target_args = ["-import", str(original)]

    cmd = [
        str(headless),
        str(project_dir),
        project_name,
        *target_args,
        "-noanalysis",
        "-scriptPath",
        str(scripts_dir),
        "-postScript",
        "RecoverModule.java",
        str(plan_path),
        str(report_path),
    ]
    return cmd, mode


def run_verify_profile(profile_path: Path, original: Path, verify_out: Path) -> dict:
    cmd = [
        sys.executable,
        "-B",
        str(HERE / "run_profile.py"),
        "--profile",
        str(profile_path.resolve()),
        "--image",
        str(original),
        "--out",
        str(verify_out),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    report_path = verify_out / "profile-report.json"
    result: dict = {
        "profile": str(profile_path.resolve()),
        "exit_code": proc.returncode,
        "status": "passed" if proc.returncode == 0 else "failed",
    }
    if report_path.is_file():
        report_bytes = report_path.read_bytes()
        parsed = json.loads(report_bytes)
        result["report_path"] = str(report_path)
        result["report_sha256"] = digest(report_bytes)
        result["behavior_matches"] = bool(parsed.get("behavior_matches"))
        if not result["behavior_matches"]:
            result["status"] = "failed"
    if proc.returncode != 0 and proc.stderr.strip():
        result["stderr"] = proc.stderr.strip()
    return result


def recover_module(
    plan_path: Path,
    original_path: Path,
    out_dir: Path,
    headless_path: Path | None = None,
    project_dir: Path | None = None,
    verify_profile: Path | None = None,
    timeout: int = 300,
) -> tuple[dict, int]:
    plan_bytes = plan_path.read_bytes()
    plan = json.loads(plan_bytes)
    validate_plan(plan)

    original = original_path.resolve()
    actual_sha = digest(original.read_bytes())
    expected_sha = plan["image_sha256"].lower()
    require(
        actual_sha == expected_sha,
        f"target PE SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
    )

    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)

    plan_copy = out / "module-recovery-plan.json"
    plan_copy.write_bytes(plan_bytes)
    decompiler_report_path = out / "decompiler.json"

    headless = resolve_headless(headless_path)
    if project_dir is not None:
        effective_project_dir = project_dir.resolve()
        effective_project_dir.mkdir(parents=True, exist_ok=True)
    else:
        effective_project_dir = out / "analysis"
        effective_project_dir.mkdir(parents=True, exist_ok=True)

    project_name = default_project_name(original, expected_sha)
    cmd, project_mode = build_headless_command(
        headless=headless,
        project_dir=effective_project_dir,
        project_name=project_name,
        original=original,
        plan_path=plan_copy,
        report_path=decompiler_report_path,
    )

    with (out / "ghidra.log").open("wb") as log:
        subprocess.run(cmd, cwd=out, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=timeout)

    require(
        decompiler_report_path.is_file(),
        f"Ghidra did not produce {decompiler_report_path.name}. See {out / 'ghidra.log'}",
    )
    decompiler_bytes = decompiler_report_path.read_bytes()
    analysis = json.loads(decompiler_bytes)
    require(
        str(analysis.get("image_sha256", "")).lower() == expected_sha,
        "Ghidra decompiler report image_sha256 does not match plan",
    )

    candidates = analysis.get("candidates", [])
    expected_entries = [parse_int(fn["entry"]) for fn in plan["functions"]]
    actual_entries = [parse_int(row["entry"]) for row in candidates]
    require(
        actual_entries == expected_entries,
        f"Ghidra candidate entries {actual_entries} do not match plan entries {expected_entries}",
    )

    module_name = plan["module"]
    header_filename = f"{module_name}.hpp"
    candidates_filename = f"{module_name}_candidates.cpp"

    header_text = generate_header(plan)
    candidates_text = generate_candidates_cpp(plan, candidates)
    (out / header_filename).write_text(header_text, encoding="utf-8")
    (out / candidates_filename).write_text(candidates_text, encoding="utf-8")

    per_function = []
    decompiled_count = 0
    failed_count = 0
    for fn, row in zip(plan["functions"], candidates, strict=True):
        ok = bool(row.get("decompiled")) and bool(row.get("candidate_c"))
        if ok:
            decompiled_count += 1
        else:
            failed_count += 1
        per_function.append({
            "entry": parse_int(fn["entry"]),
            "name": fn["name"],
            "calling_convention": fn["calling_convention"],
            "signature": row.get("signature"),
            "status": "decompiled" if ok else "failed",
            "reason": None if ok else (row.get("reason") or "decompilation failed"),
        })

    report_data: dict = {
        "schema": REPORT_SCHEMA,
        "module": module_name,
        "image_sha256": expected_sha,
        "plan_sha256": digest(plan_bytes),
        "decompiler_report_sha256": digest(decompiler_bytes),
        "tool_version": analysis.get("tool_version", "unknown"),
        "project_mode": project_mode,
        "header": header_filename,
        "candidates_source": candidates_filename,
        "function_count": len(plan["functions"]),
        "decompiled_count": decompiled_count,
        "failed_count": failed_count,
        "functions": per_function,
    }

    exit_code = 0
    if verify_profile is not None:
        verification = run_verify_profile(verify_profile, original, out / "verify-profile")
        report_data["verification"] = verification
        if verification["status"] != "passed":
            exit_code = 1

    (out / "recovery-report.json").write_text(
        json.dumps(report_data, indent=2) + "\n",
        encoding="utf-8",
    )
    return report_data, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path, help="Path to win2win.module-recovery-plan.v1 JSON")
    parser.add_argument("--original", required=True, type=Path, help="Path to target Win32 PE binary")
    parser.add_argument("--out", required=True, type=Path, help="Output directory for generated header, candidates, and reports")
    parser.add_argument("--headless", type=Path, default=None, help="Path to Ghidra analyzeHeadless(.bat)")
    parser.add_argument("--project-dir", type=Path, default=None, help="Persistent Ghidra project directory to reuse across runs")
    parser.add_argument("--verify-profile", type=Path, default=None, help="Optional win2win.reconstruction-profile.v1 JSON for run_profile.py")
    parser.add_argument("--timeout", type=int, default=300, help="Ghidra headless timeout in seconds")
    args = parser.parse_args(argv)

    report_data, exit_code = recover_module(
        plan_path=args.plan,
        original_path=args.original,
        out_dir=args.out,
        headless_path=args.headless,
        project_dir=args.project_dir,
        verify_profile=args.verify_profile,
        timeout=args.timeout,
    )
    print(
        f"Module '{report_data['module']}': decompiled {report_data['decompiled_count']}/"
        f"{report_data['function_count']} functions (failed={report_data['failed_count']}, "
        f"project_mode={report_data['project_mode']})."
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
