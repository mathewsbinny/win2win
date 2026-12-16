"""Cross-check real recovered formatter and resource source types using Clang."""

import argparse
import json
import re
import shutil
import subprocess
from hashlib import file_digest, sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
I386 = "i686-pc-windows-msvc"
WIN64 = "x86_64-pc-windows-msvc"
RESOURCE = "resource_object"
FORMATTER = "registration_format"


def tree(node):
    yield node
    for child in node.get("inner", []):
        yield from tree(child)


def one(nodes, kind, name=None):
    matches = [
        node
        for node in nodes
        if node.get("kind") == kind and (name is None or node.get("name") == name)
    ]
    if len(matches) != 1:
        raise ValueError(f"expected one {kind} {name or ''}, got {len(matches)}")
    return matches[0]


def clang_command(clang, target, fixtures):
    return [
        str(clang),
        f"--target={target}",
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-Werror=pointer-to-int-cast",
        *(f"-I{directory}" for directory in fixtures),
    ]


def compile_ast(clang, target, fixtures, name, out):
    output = out / (name.replace("::", "-") + ".ast.json")
    with output.open("wb") as file:
        subprocess.run(
            clang_command(clang, target, fixtures)
            + [
                "-fsyntax-only",
                "-Xclang",
                "-ast-dump=json",
                "-Xclang",
                f"-ast-dump-filter={name}",
                str(HERE / "audit_tu.cpp"),
            ],
            stdout=file,
            check=True,
            timeout=60,
        )
    # The name filter writes separate top-level JSON objects.
    text = output.read_text(encoding="utf-8").lstrip()
    decoder = json.JSONDecoder()
    all_nodes = []
    while text:
        root, end = decoder.raw_decode(text)
        all_nodes.extend(tree(root))
        text = text[end:].lstrip()
    return all_nodes


def ast_type(node):
    declared = node["type"]["qualType"]
    return {
        "spelling": declared,
        "canonical": node["type"].get("desugaredQualType", declared),
    }


def record(nodes, name):
    return one((n for n in nodes if n.get("completeDefinition")), "CXXRecordDecl", name)


def fields(nodes, name):
    return {
        node["name"]: ast_type(node)
        for node in record(nodes, name)["inner"]
        if node.get("kind") == "FieldDecl"
    }


def enum_values(nodes):
    constants = one(nodes, "EnumDecl", "AuditLayout")
    return {
        child["name"]: int(one(tree(child), "ConstantExpr")["value"])
        for child in constants["inner"]
    }


def resource_types(nodes, layout, manifest):
    base = fields(nodes, "ResourceBase32")
    outer = fields(nodes, "ResourceObject32")
    members = {
        "vtable_address": ("vtable", base),
        "cleared_word": ("word", base),
        "cleared_halfword": ("halfword", base),
        "constructor_argument": ("argument", base),
        "cleared_byte": ("byte", outer),
        "opaque_tail": ("tail", outer),
    }
    output = {}
    for field in manifest["fields"]:
        name = field["name"]
        key, declared = members[name]
        output[name] = {
            **declared[name],
            "classification": field["kind"],
            "size": layout[f"resource_{key}_size"],
            "offset": layout[f"resource_{key}_offset"]
            + (layout["resource_base_offset"] if declared is base else 0),
            "expected_size": field["size"],
            "expected_offset": field["offset"],
        }
    return output


def assigned_value(definition, name):
    writes = [
        child["inner"][1]
        for child in tree(definition)
        if child.get("kind") == "BinaryOperator"
        and child.get("opcode") == "="
        and child["inner"][0].get("kind") == "MemberExpr"
        and child["inner"][0].get("name") == name
    ]
    if len(writes) != 1:
        raise ValueError(f"expected one recovered write to {name}, got {len(writes)}")
    return writes[0]


def constructor_writes(nodes, definition, cls):
    guest_vtable = one(record(nodes, cls)["inner"], "VarDecl", "guest_vtable")
    vtable_value = assigned_value(definition, "vtable_address")
    reference = one(tree(vtable_value), "DeclRefExpr")["referencedDecl"]
    if (
        reference["id"] != guest_vtable["id"]
        or ast_type(vtable_value)["spelling"] != "std::uint32_t"
    ):
        raise ValueError(
            f"{cls} initializer stopped storing its fixed guest vtable word"
        )
    assignments = {
        "vtable_address": {
            "symbol": f"{cls}::guest_vtable",
            "value_type": ast_type(vtable_value),
        }
    }
    if cls == "ResourceBase32":
        field_value = assigned_value(definition, "constructor_argument")
        reference = one(tree(field_value), "DeclRefExpr")["referencedDecl"]
        if (
            field_value["kind"] != "CXXStaticCastExpr"
            or not any(
                child.get("castKind") == "IntegralCast" for child in tree(field_value)
            )
            or ast_type(field_value)["spelling"] != "std::uint16_t"
            or ast_type(reference)["spelling"] != "std::uint32_t"
            or reference["name"] != "argument"
        ):
            raise ValueError(
                "constructor_argument truncation is no longer the explicit fixed-width projection"
            )
        assignments["constructor_argument"] = {
            "from": ast_type(reference),
            "to": ast_type(field_value),
            "conversion": "explicit scalar low-16-bit projection",
        }
    return assignments


def abi_evidence(nodes, target, fixture_nodes, ir):
    evidence = {}
    for cls in ("ResourceBase32", "ResourceObject32"):
        definition = one(
            (
                node
                for node in nodes
                if node.get("mangledName", "").startswith(f"?initialize@{cls}@")
                and any(child.get("kind") == "CompoundStmt" for child in node["inner"])
            ),
            "CXXMethodDecl",
            "initialize",
        )
        signature = next(
            line
            for line in ir.splitlines()
            if line.startswith("define ") and definition["mangledName"] in line
        )
        if ("x86_thiscallcc" in signature) != (target == I386):
            raise ValueError(f"{cls}::initialize: unexpected LLVM calling convention")
        returned = one(tree(definition), "ReturnStmt")
        self_pointer = one(tree(returned), "CXXThisExpr")
        argument = one(definition["inner"], "ParmVarDecl")
        if (
            ast_type(self_pointer)["canonical"] != f"win2win::recovered::{cls} *"
            or ast_type(argument)["spelling"] != "std::uint32_t"
        ):
            raise ValueError(
                f"{cls}::initialize: pointer and argument evidence changed"
            )
        evidence[cls] = {
            "ast_method_type": ast_type(definition),
            "implicit_self_and_return": ast_type(self_pointer),
            "argument": ast_type(argument),
            "writes": constructor_writes(nodes, definition, cls),
            "ir_definition": signature.strip(),
            "classification": "host this and return pointers; fixed-width scalar argument",
        }
    template = one(nodes, "FunctionTemplateDecl", "format_registration_id")
    original = next(
        node for node in template["inner"] if node.get("kind") == "FunctionDecl"
    )
    boundary = one(fixture_nodes, "FunctionDecl", "w2w_audited_formatter")
    return {
        "resource_methods": evidence,
        "formatter_source_boundary": {
            "template_type": ast_type(original),
            "parameters": {
                param["name"]: ast_type(param)
                for param in original["inner"]
                if param.get("kind") == "ParmVarDecl"
            },
            "authored_probe_type": ast_type(boundary),
            "authored_probe_ir": next(
                line.strip()
                for line in ir.splitlines()
                if line.startswith("define ")
                and re.search(r"@_?w2w_audited_formatter\(", line)
            ),
            "scope": "source template and authored instantiation probe",
        },
    }


def inspect(clang, target, fixtures, out, manifest, *, capture_abi=True):
    out.mkdir(parents=True)
    nodes = compile_ast(clang, target, fixtures, "win2win::recovered", out)
    layout = enum_values(compile_ast(clang, target, fixtures, "w2w_source_audit", out))
    members = resource_types(nodes, layout, manifest["object"])
    buffers = {
        name: {
            **ast_type(one(nodes, "TypeAliasDecl", name)),
            "classification": "fixed byte array",
            "size": layout[f"formatter_{key}_size"],
            "alignment": layout[f"formatter_{key}_alignment"],
            "element_size": layout[f"formatter_{key}_element_size"],
        }
        for name, key in (("RegistrationSeed", "seed"), ("RegistrationId", "id"))
    }
    constants = {}
    for cls in ("ResourceBase32", "ResourceObject32"):
        variable = one(record(nodes, cls)["inner"], "VarDecl", "guest_vtable")
        constants[f"{cls}::guest_vtable"] = {
            "type": ast_type(variable),
            "value": int(one(tree(variable), "IntegerLiteral")["value"]),
        }
    errors = [
        {"field": field, "reason": "guest layout changed", **data}
        for field, data in members.items()
        if (data["size"], data["offset"])
        != (data["expected_size"], data["expected_offset"])
    ]
    if (layout["resource_object_size"], layout["resource_object_alignment"]) != (
        manifest["object"]["size"],
        manifest["object"]["alignment"],
    ):
        errors.append(
            {
                "field": "ResourceObject32",
                "reason": "guest record size or alignment changed",
                "size": layout["resource_object_size"],
                "alignment": layout["resource_object_alignment"],
            }
        )
    for name, count in (("RegistrationSeed", 8), ("RegistrationId", 16)):
        if (buffers[name]["size"], buffers[name]["element_size"]) != (count, 1):
            errors.append(
                {
                    "field": name,
                    "reason": "fixed byte-array representation changed",
                    **buffers[name],
                }
            )

    report = {
        "layout_ast": layout,
        "resource_fields": members,
        "vtable_constants": constants,
        "formatter_clock": {
            name: {
                **types,
                "classification": "internal boolean"
                if name == "initialized"
                else "fixed-width scalar",
                "offset": layout[f"formatter_{name}_offset"],
                "size": layout[f"formatter_{name}_size"],
            }
            for name, types in fields(nodes, "RegistrationClock").items()
        },
        "formatter_buffers": buffers,
        "violations": errors,
    }
    if capture_abi:
        ir_path = out / "source.ll"
        subprocess.run(
            clang_command(clang, target, fixtures)
            + [
                "-S",
                "-emit-llvm",
                str(HERE / "audit_tu.cpp"),
                "-o",
                str(ir_path),
            ],
            check=True,
            timeout=60,
        )
        report.update(
            abi_evidence(
                nodes,
                target,
                compile_ast(clang, target, fixtures, "w2w_audited_formatter", out),
                ir_path.read_text(encoding="utf-8"),
            )
        )
    return report


def change_one(path, before, after):
    contents = path.read_text(encoding="utf-8")
    if contents.count(before) != 1:
        raise ValueError(f"expected one authored-mutation anchor in {path}")
    path.write_text(contents.replace(before, after), encoding="utf-8")


def rejection_cases(clang, fixtures, out, manifest):
    resource_copy = out / "guest-vtable-control" / RESOURCE
    shutil.copytree(fixtures[0], resource_copy)
    change_one(
        resource_copy / "resource_object.hpp",
        "std::uint32_t vtable_address;",
        "std::uintptr_t vtable_address;",
    )
    guest = inspect(
        clang,
        WIN64,
        [resource_copy, fixtures[1]],
        out / "bad-guest-vtable",
        manifest,
        capture_abi=False,
    )["violations"]
    if not any(
        error["field"] == "vtable_address" and error["size"] == 8 for error in guest
    ):
        raise ValueError("unsafe guest-vtable widening escaped its layout control")

    formatter_copy = out / "fixed-byte-control" / FORMATTER
    shutil.copytree(fixtures[1], formatter_copy)
    change_one(
        formatter_copy / "registration_format.hpp",
        "using RegistrationSeed = std::array<std::uint8_t, 8>;",
        "using RegistrationSeed = std::array<std::uint32_t, 8>;",
    )
    fixed = inspect(
        clang,
        WIN64,
        [fixtures[0], formatter_copy],
        out / "bad-formatter-buffer",
        manifest,
        capture_abi=False,
    )["violations"]
    if not any(
        error["field"] == "RegistrationSeed" and error["size"] == 32 for error in fixed
    ):
        raise ValueError(
            "unsafe RegistrationSeed widening escaped its byte-array control"
        )

    narrowing = subprocess.run(
        clang_command(clang, WIN64, fixtures)
        + ["-fsyntax-only", str(HERE / "narrow_host_pointer.cpp")],
        capture_output=True,
        check=False,
        timeout=60,
    )
    (out / "bad-host-narrowing.diagnostics.txt").write_bytes(narrowing.stderr)
    if (
        narrowing.returncode == 0
        or b"-Werror,-Wpointer-to-int-cast" not in narrowing.stderr
    ):
        raise ValueError("the Win64 host pointer narrowing diagnostic was not observed")
    return {
        "widen_guest_vtable_word": {"status": "rejected", "violations": guest},
        "widen_formatter_seed_elements": {"status": "rejected", "violations": fixed},
        "narrow_native_resource_pointer": {
            "status": "rejected",
            "clang_exit": narrowing.returncode,
            "diagnostic": "pointer-to-int-cast",
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo", type=Path, default=HERE.parents[2], help="source checkout to audit"
    )
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    repo, clang, out = (
        args.repo.resolve(),
        args.clang.resolve(strict=True),
        args.out.resolve(),
    )
    out.mkdir(parents=True)
    tool = repo / "tools/source-reconstruction/fixtures"
    fixtures = [tool / RESOURCE, tool / FORMATTER]
    paths = [
        fixtures[0] / name
        for name in (
            "resource_object.hpp",
            "resource_object.cpp",
            "resource_object.json",
        )
    ]
    paths.append(fixtures[1] / "registration_format.hpp")
    source_hashes = {
        path.relative_to(repo).as_posix(): sha256(path.read_bytes()).hexdigest()
        for path in paths
    }
    manifest = json.loads(paths[2].read_bytes())
    targets = {
        target: inspect(clang, target, fixtures, out / target, manifest)
        for target in (I386, WIN64)
    }
    for target, evidence in targets.items():
        if evidence["violations"]:
            raise ValueError(
                f"{target} checked-in fields fail the recovered contract: {evidence['violations']}"
            )
        if any(
            evidence["vtable_constants"][symbol]["value"] != row["address"]
            for symbol, row in manifest["vtable_symbols"].items()
        ):
            raise ValueError(
                f"{target} source guest-vtable constants differ from recovery evidence"
            )
    if [target["layout_ast"]["pointer_bytes"] for target in targets.values()] != [4, 8]:
        raise ValueError("compiler did not produce both target pointer widths")
    for field in ("formatter_clock", "resource_fields"):
        if targets[I386][field] != targets[WIN64][field]:
            raise ValueError(f"{field} changed across targets")
    controls = rejection_cases(clang, fixtures, out, manifest)
    if any(
        sha256((repo / name).read_bytes()).hexdigest() != digest
        for name, digest in source_hashes.items()
    ):
        raise ValueError("audited source changed during compilation")
    with clang.open("rb") as executable:
        compiler_sha256 = file_digest(executable, "sha256").hexdigest()
    report = {
        "schema": "win2win.phase2.recovered-source-type-audit.v1",
        "source_sha256": source_hashes,
        "compiler_sha256": compiler_sha256,
        "toolchain": subprocess.check_output(
            [str(clang), "--version"], text=True, timeout=10
        ).splitlines()[0],
        "scope": "checked-in C++ and authored compilation probes",
        "resource_recovery_contract": {
            "schema": manifest["schema"],
            "original_abi": manifest["abi"],
        },
        "targets": targets,
        "rejected_controls": controls,
        "open": [
            "Ownership, lifetime, and complete caller/consumer coverage require separate evidence.",
            "Native resource adapter internals and native class/vtable layout are outside these sources.",
            "The formatter C bridge is an authored instantiation probe.",
        ],
    }
    output = out / "recovered-source-type-audit.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"Verified source field and ABI evidence on both Clang targets and rejected {len(controls)} controls. {output}"
    )


if __name__ == "__main__":
    main()
