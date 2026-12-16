"""Reproduce the authored Phase 2 pointer-width pilot with local Clang tooling."""

import argparse
import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from hashlib import file_digest, sha256
from pathlib import Path

import pefile

FIXTURES = Path(__file__).resolve().parent / "fixtures/native_address_rewrite"
I386 = "i686-pc-windows-msvc"
AMD64 = "x86_64-pc-windows-msvc"
HOST = 'clang::annotate("w2w.host-address")'
GUEST = 'clang::annotate("w2w.guest-word")'
LAYOUT = 'clang::annotate("w2w.guest-layout")'


def require(predicate, message):
    if not predicate:
        raise ValueError(message)


def walk(node) -> Iterator[dict]:
    yield node
    for child in node.get("inner", []):
        yield from walk(child)


def select(nodes, kind, name=None):
    found = [
        node
        for node in nodes
        if node["kind"] == kind and (name is None or node.get("name") == name)
    ]
    require(len(found) == 1, f"expected one {kind} for {name or 'this scope'}")
    return found[0]


def source_range(node):
    start, end = (node["range"][limit] for limit in ("begin", "end"))
    require(
        "offset" in start and "offset" in end, "rejecting macro or non-file AST range"
    )
    return start["offset"], end["offset"] + end["tokLen"]


def annotation(source, node):
    begin, end = source_range(select(node["inner"], "AnnotateAttr"))
    return source[begin:end].decode("ascii")


def constant(ast, name):
    entry = select(walk(ast), "EnumConstantDecl", name)
    return int(select(walk(entry), "ConstantExpr")["value"])


def exact_token(source, limit, spelling):
    begin, end = limit
    matches = list(
        re.finditer(rb"\b" + spelling.encode("ascii") + rb"\b", source[begin:end])
    )
    require(len(matches) == 1, f"expected one editable token {spelling}")
    hit = matches[0]
    return begin + hit.start(), begin + hit.end()


def classify_cast(source, ast, name):
    function = select(ast["inner"], "FunctionDecl", name)
    policy = annotation(source, function)
    cast = select(walk(function), "CXXReinterpretCastExpr")
    require(
        cast.get("castKind") == "PointerToIntegral",
        "expected an explicit pointer-to-integer cast",
    )
    operand = cast["inner"][0]
    evidence = {
        "annotation": policy,
        "classification": cast["castKind"],
        "source_type": operand["type"]["qualType"],
        "destination_type": cast["type"]["qualType"],
        "canonical_destination_type": cast["type"]["desugaredQualType"],
        "function_type": function["type"]["qualType"],
    }
    if policy != HOST:
        return {
            "decision": "reject",
            "reason": "no host-address width contract",
            "ast": evidence,
        }, []
    parameter = select(function["inner"], "ParmVarDecl")
    body = select(function["inner"], "CompoundStmt")
    require(
        function.get("storageClass") == "static"
        and not function.get("previousDecl")
        and body["inner"] == [select(body["inner"], "ReturnStmt")]
        and body["inner"][0]["inner"] == [cast],
        "only a translation-unit-local, direct-return leaf is supported",
    )
    reference = select(walk(operand), "DeclRefExpr")
    require(
        reference["referencedDecl"]["id"] == parameter["id"],
        "the cast must use the declared pointer parameter directly",
    )
    require(
        not any(
            node.get("referencedDecl", {}).get("id") == function["id"]
            for node in walk(ast)
        ),
        "the translation unit has an unresolved consumer of the old return width",
    )
    require(
        evidence["source_type"].endswith("*")
        and evidence["destination_type"] == "Word32"
        and evidence["canonical_destination_type"] == "unsigned int"
        and constant(ast, "address_word_size") == 4,
        "input word width does not match the authored x86 source contract",
    )
    # Clang owns both candidate regions. Token matching only selects the
    # spelling to edit within those already verified, non-macro source spans.
    spells = [
        exact_token(
            source, (source_range(function)[0], function["loc"]["offset"]), "Word32"
        ),
        exact_token(source, source_range(cast), "Word32"),
    ]
    return {
        "decision": "rewrite",
        "reason": "annotated opaque host address with no other local consumers",
        "ast": evidence,
        "edits": [
            {"offset": start, "length": end - start, "replacement": "NativeAddress"}
            for start, end in spells
        ],
    }, spells


def clang_ast(clang, target, source, out, should_pass=True):
    command = [
        str(clang),
        f"--target={target}",
        "-std=c++17",
        "-Werror=pointer-to-int-cast",
        "-fsyntax-only",
        "-Xclang",
        "-ast-dump=json",
        str(source),
    ]
    result = subprocess.run(command, check=False, capture_output=True, timeout=30)
    (out / f"{source.stem}-{target}.ast.json").write_bytes(result.stdout)
    (out / f"{source.stem}-{target}.diagnostics.txt").write_bytes(result.stderr)
    if should_pass:
        result.check_returncode()
        return json.loads(result.stdout)
    require(result.returncode != 0, "Clang unexpectedly allowed the pointer narrowing")
    require(
        b"-Werror,-Wpointer-to-int-cast" in result.stderr,
        "Clang rejected the case for an unexpected reason",
    )
    return result.returncode


def qualify_layout(source, i386, amd64):
    records = [
        select(
            [node for node in ast["inner"] if node.get("completeDefinition")],
            "CXXRecordDecl",
            "GuestPacket",
        )
        for ast in (i386, amd64)
    ]
    require(
        all(annotation(source, record) == LAYOUT for record in records),
        "missing guest-layout policy",
    )
    fields = [select(record["inner"], "FieldDecl", "link") for record in records]
    require(
        all(field["type"]["qualType"].endswith("*") for field in fields),
        "expected native pointer layout dependency",
    )
    measured = {
        target: {
            "size": constant(ast, "packet_size"),
            "link_offset": constant(ast, "packet_link_offset"),
        }
        for target, ast in [(I386, i386), (AMD64, amd64)]
    }
    require(
        measured[I386] == {"size": 8, "link_offset": 4},
        "unexpected authored x86 layout",
    )
    require(
        measured[AMD64] == {"size": 16, "link_offset": 8},
        "unexpected authored x64 layout",
    )
    return {
        "decision": "reject",
        "reason": "guest-layout annotation and a pointer-bearing field with divergent target layouts",
        "measured": measured,
        "field_type": fields[0]["type"]["qualType"],
    }


def probe(clang, target, out, original=False):
    bits = 32 if target == I386 else 64
    exe = out / f"native-{bits}-{'original' if original else 'rewritten'}.exe"
    command = [
        str(clang),
        f"--target={target}",
        "-std=c++17",
        "-O2",
        "-fuse-ld=lld",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        str(out),
        str(FIXTURES / "native_probe.cpp"),
        "-o",
        str(exe),
    ]
    if original:
        command.append("-DORIGINAL_I386")
    subprocess.run(command, cwd=out, check=True, timeout=120)
    with pefile.PE(str(exe)) as image:
        machine = image.FILE_HEADER.Machine
        pe_magic = image.OPTIONAL_HEADER.Magic
        imports = sorted(
            entry.dll.decode("ascii") for entry in image.DIRECTORY_ENTRY_IMPORT
        )
    expected_pe = (0x14C, 0x10B) if target == I386 else (0x8664, 0x20B)
    require(
        (machine, pe_magic) == expected_pe, f"unexpected native PE target for {target}"
    )
    completed = subprocess.run(
        [str(exe)], capture_output=True, check=True, text=True, timeout=10
    )
    result = json.loads(completed.stdout)
    expected = {
        "pointer_bytes": bits // 8,
        "sample_address": "0x7123" if bits == 32 else "0x100001234",
        "local_round_trip": True,
        "sample_round_trip": True,
        "null_round_trip": True,
    }
    require(result == expected, f"native {bits}-bit probe diverged")
    return {
        "target": target,
        "observation": result,
        "pe_machine": hex(machine),
        "pe_magic": hex(pe_magic),
        "imports": imports,
        "exe_sha256": sha256(exe.read_bytes()).hexdigest(),
    }


def find_clang(explicit):
    if explicit is not None:
        return explicit.resolve() if explicit.is_file() else None
    located = shutil.which("clang++")
    if located is not None:
        return Path(located).resolve()
    for variable in ("ProgramW6432", "ProgramFiles"):
        if program_files := os.environ.get(variable):
            compiler = Path(program_files) / "LLVM" / "bin" / "clang++.exe"
            if compiler.is_file():
                return compiler.resolve()
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--clang",
        type=Path,
        help="path to clang++; default: discover a local installation",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("build/native-address-rewrite"),
        help="new output directory (default: build/native-address-rewrite)",
    )
    args = parser.parse_args()
    clang = find_clang(args.clang)
    if clang is None:
        parser.error(
            "clang++ was not found. Pass --clang with the path to a local installation."
        )
    out = args.out.resolve()
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        parser.error(f"output directory already exists: {out}")

    accepted = FIXTURES / "accepted-input.cpp"
    narrowing = FIXTURES / "rejected-narrowing.cpp"
    layout = FIXTURES / "rejected-layout.cpp"
    source = accepted.read_bytes()
    original = clang_ast(clang, I386, accepted, out)
    safe, edits = classify_cast(source, original, "capture_host_address")
    require(
        safe["decision"] == "rewrite" and len(edits) == 2, "safe rewrite was rejected"
    )

    fixed, fixed_edits = classify_cast(
        narrowing.read_bytes(),
        clang_ast(clang, I386, narrowing, out),
        "encode_guest_word",
    )
    require(
        fixed["decision"] == "reject"
        and not fixed_edits
        and fixed["ast"]["annotation"] == GUEST,
        "fixed guest pointer narrowing must remain rejected",
    )
    fixed["x64_clang_exit"] = clang_ast(clang, AMD64, narrowing, out, should_pass=False)
    fixed_layout = qualify_layout(
        layout.read_bytes(),
        clang_ast(clang, I386, layout, out),
        clang_ast(clang, AMD64, layout, out),
    )

    candidate = out / "accepted-rewritten.cpp"
    rewritten = source
    for start, end in sorted(edits, reverse=True):
        rewritten = rewritten[:start] + b"NativeAddress" + rewritten[end:]
    candidate.write_bytes(rewritten)
    safe["generated_source_sha256"] = sha256(rewritten).hexdigest()
    safe["target_evidence"] = {}
    for target, width in ((I386, 4), (AMD64, 8)):
        ast = clang_ast(clang, target, candidate, out)
        function = select(ast["inner"], "FunctionDecl", "capture_host_address")
        cast = select(walk(function), "CXXReinterpretCastExpr")
        require(
            cast["castKind"] == "PointerToIntegral"
            and cast["type"]["qualType"] == "NativeAddress"
            and constant(ast, "address_word_size") == width,
            "generated address representation does not match the Clang target",
        )
        safe["target_evidence"][target] = {
            "width": width,
            "cast_type": cast["type"]["desugaredQualType"],
            "mangled_name": function["mangledName"],
        }
    require(
        safe["target_evidence"][I386]["mangled_name"]
        == select(original["inner"], "FunctionDecl", "capture_host_address")[
            "mangledName"
        ],
        "generated x86 symbol differs from the original",
    )

    baseline = probe(clang, I386, out, original=True)
    x86 = probe(clang, I386, out)
    x64 = probe(clang, AMD64, out)
    require(
        baseline["observation"] == x86["observation"],
        "rewritten x86 native observation changed",
    )
    raw_version = subprocess.check_output(
        [str(clang), "--version"], text=True, timeout=10
    )
    with clang.open("rb") as binary:
        tool_sha256 = file_digest(binary, "sha256").hexdigest()
    report = {
        "schema": "win2win.native-address-rewrite.v1",
        "toolchain": raw_version.splitlines()[0],
        "toolchain_sha256": tool_sha256,
        "fixture_sha256": {
            p.name: sha256(p.read_bytes()).hexdigest()
            for p in (accepted, narrowing, layout)
        },
        "accepted": safe,
        "rejected_pointer_narrowing": fixed,
        "rejected_native_layout": fixed_layout,
        "native_probes": {
            "original_x86": baseline,
            "rewritten_x86": x86,
            "rewritten_x64": x64,
        },
    }
    receipt = out / "native-address-rewrite.json"
    receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"Verified a Clang AST width rewrite, two rejection controls, and three native probes. {receipt}"
    )


if __name__ == "__main__":
    main()
