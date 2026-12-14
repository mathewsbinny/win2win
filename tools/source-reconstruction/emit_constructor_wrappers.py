"""Emit reusable Win32 constructor dispatch only for verified callee contracts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import pefile

from export_leaf import read_code
from export_cpp_initializers import CONSTRUCTOR, constructor_dependencies
from export_startup_guard import relative


TYPES = {"u32": "DWORD", "i32": "LONG", "pointer": "void*", "const_pointer": "const void*"}


def prove_return(pe, cfg, callee, cleanup_bytes):
    if cfg["entry"] != callee or cfg["budget_exhausted"]:
        raise ValueError("callee CFG is incomplete or rooted elsewhere")
    functions = {row["address"]: row for row in cfg["instructions"]}
    edges = {}
    for edge in cfg["edges"]:
        edges.setdefault(edge["from"], []).append(edge)
    pending = [callee]
    visited = set()
    returns = []
    while pending:
        pc = pending.pop()
        if pc in visited:
            continue
        visited.add(pc)
        instruction = functions.get(pc)
        if instruction is None:
            raise ValueError(f"{pc:#x}: missing intra-procedure instruction")
        actual = bytes.fromhex(instruction["bytes"])
        if read_code(pe, pc, len(actual), exact=True) != actual:
            raise ValueError(f"{pc:#x}: CFG bytes differ from the verified image")
        if instruction["mnemonic"] == "ret":
            expected = b"\xc3" if cleanup_bytes == 0 else b"\xc2" + cleanup_bytes.to_bytes(2, "little")
            if actual != expected:
                raise ValueError(f"{pc:#x}: stack cleanup differs from the verified signature")
            returns.append(pc)
            continue
        outgoing = edges.get(pc, ())
        if any(edge["kind"].startswith("jump") and edge["to"] is None for edge in outgoing):
            raise ValueError(f"{pc:#x}: unproved indirect exit")
        next_pcs = [edge["to"] for edge in outgoing
                    if edge["kind"] in {"fallthrough", "branch_taken", "branch_not_taken",
                                        "call_continuation", "jump_direct"} and edge["to"] is not None]
        if not next_pcs:
            raise ValueError(f"{pc:#x}: missing intra-procedure continuation")
        pending.extend(next_pcs)
    if not returns:
        raise ValueError("callee has no verified return")
    return sorted(returns)


def load_contracts(pe, manifest, path):
    entries = json.loads(path.read_bytes())
    if entries["image_sha256"] != manifest["image_sha256"]:
        raise ValueError("ABI contracts refer to another image")
    accepted = {}
    rejected = []
    for contract in entries["callees"]:
        callee = int(contract["va"], 0)
        try:
            kinds = contract["parameters"]
            if contract["calling_convention"] != "thiscall" or len(kinds) > 16 or any(kind not in TYPES for kind in kinds):
                raise ValueError("unsupported constructor ABI")
            if callee in accepted:
                raise ValueError("duplicate callee contract")
            observation_path = path.parent / contract["fixture_behavior"]
            observed = json.loads(observation_path.read_bytes())
            if (observed.get("native_matches_emulation") is not True or observed.get("native_launches", 0) < 1
                    or observed.get("original") != observed.get("rebuilt") or not observed.get("original")
                    or not all(observed.get(key) == expected for key, expected in (
                        ("callee_va", callee), ("image_sha256", manifest["image_sha256"]),
                        ("calling_convention", "thiscall"), ("parameters", kinds)))):
                raise ValueError("independent fixture has no passing comparison for this callee and ABI")
            cfg_path = path.parent / contract["cfg"]
            cfg = json.loads(cfg_path.read_bytes())
            returns = prove_return(pe, cfg, callee, len(kinds) * 4)
            accepted[callee] = {"parameters": kinds, "returns": returns,
                                "fixture_sha256": sha256(observation_path.read_bytes()).hexdigest(),
                                "cfg_sha256": sha256(cfg_path.read_bytes()).hexdigest()}
        except (OSError, ValueError, KeyError) as error:
            rejected.append({"callee_va": callee, "reason": str(error)})
    return accepted, rejected


def verify_wrapper_inputs(pe, plan, contracts):
    registrar = plan.get("cleanup_registrar_va")
    if registrar is None:
        registrar = next((row["atexit_wrapper_va"] for row in plan["ordered_slots"]
                          if row["kind"] == "prepare_main_arguments"), None)
    for row in plan["ordered_slots"]:
        if row["kind"] != "constructor_then_cleanup" or row["constructor_va"] not in contracts:
            continue
        entry = row["target_va"]
        match = CONSTRUCTOR.match(read_code(pe, entry, 64))
        if match is None or relative(match, "register", entry) != registrar:
            raise ValueError(f"{entry:#x}: constructor wrapper or cleanup registrar differs")
        observed = constructor_dependencies(pe, match, entry)
        if any(observed[name] != row[name] for name in ("constructor_va", "object_va", "cleanup_va", "stack_words")):
            raise ValueError(f"{entry:#x}: wrapper operands differ from the ordered manifest")


HEADER = """#pragma once
#include <windows.h>

using Win2WinCleanupCallback = void (__cdecl*)();
using Win2WinResolvedConstructor = void (*)();

struct Win2WinConstructorBindings {
    Win2WinResolvedConstructor (__cdecl* constructor)(DWORD original_va);
    void* (__cdecl* object)(DWORD original_va);
    const void* (__cdecl* const_data)(DWORD original_va);
    Win2WinCleanupCallback (__cdecl* cleanup)(DWORD original_va);
    int (__cdecl* register_cleanup)(Win2WinCleanupCallback);
};

bool __cdecl recovered_dispatch_constructor(DWORD slot, const Win2WinConstructorBindings&);
"""


def render(rows, contracts):
    text = ['#include "constructor_wrappers.hpp"', "",
            "bool __cdecl recovered_dispatch_constructor(DWORD slot, const Win2WinConstructorBindings& bindings) {",
            "    switch (slot) {"]
    emitted = []
    unresolved = []
    for row in rows:
        if row["kind"] != "constructor_then_cleanup":
            continue
        va = row["constructor_va"]
        contract = contracts.get(va)
        words = row["stack_words"]
        slot = row["slot_va"]
        if contract is None or len(contract["parameters"]) != len(words):
            reason = "no verified callee ABI" if contract is None else "stack arguments disagree with verified callee ABI"
            unresolved.append({"slot_va": slot, "callee_va": va, "reason": reason})
            continue
        types = ", ".join(["void*", *(TYPES[kind] for kind in contract["parameters"])])
        values = []
        setup = []
        requirements = ["target", "receiver", "cleanup"]
        for index, (word, kind) in enumerate(zip(words, contract["parameters"], strict=True)):
            if kind in ("pointer", "const_pointer"):
                resolve = "object" if kind == "pointer" else "const_data"
                name = f"argument_{index}"
                setup.append(f"        auto {name} = {f'bindings.{resolve}({word:#x}u)' if word else 'nullptr'};")
                if word:
                    requirements.append(name)
                values.append(name)
            elif kind == "i32":
                signed = word if word < 0x80000000 else word - 0x100000000
                values.append(f"static_cast<LONG>({signed}ll)")
            else:
                values.append(f"{word:#x}u")
        text += [
            f"    case {slot:#x}u: {{",
            f"        using Constructor = void (__thiscall*)({types});",
            f"        const auto target = bindings.constructor({va:#x}u);",
            f"        auto* receiver = bindings.object({row['object_va']:#x}u);",
            f"        const auto cleanup = bindings.cleanup({row['cleanup_va']:#x}u);",
            *setup,
            f"        if (!({' && '.join(requirements)})) return false;",
            f"        reinterpret_cast<Constructor>(target)({', '.join(['receiver', *values])});",
            "        bindings.register_cleanup(cleanup);",
            "        return true;",
            "    }",
        ]
        emitted.append({"slot_va": slot, "callee_va": va, "constructor_entry_va": row["target_va"]})
    text += ["    default:", "        return false;", "    }", "}"]
    return "\n".join(text) + "\n", emitted, unresolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "manifest", "contracts", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        payload = args.image.read_bytes()
        plan = json.loads(args.manifest.read_bytes())
        if sha256(payload).hexdigest() != plan["image_sha256"]:
            raise ValueError("constructor manifest and input image differ")
        with pefile.PE(data=payload, fast_load=True) as pe:
            contracts, rejected = load_contracts(pe, plan, args.contracts)
            verify_wrapper_inputs(pe, plan, contracts)
        source, emitted, unresolved = render(plan["ordered_slots"], contracts)
        args.out.mkdir(parents=True, exist_ok=False)
        (args.out / "constructor_wrappers.hpp").write_text(HEADER, encoding="utf-8")
        (args.out / "constructor_wrappers.cpp").write_text(source, encoding="utf-8")
        (args.out / "constructor-wrappers.json").write_text(json.dumps({
            "image_sha256": plan["image_sha256"], "verified_contracts": contracts, "rejected_contracts": rejected,
            "emitted": emitted, "unresolved": unresolved,
        }, indent=2) + "\n", encoding="utf-8")
    except (OSError, KeyError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Emitted {len(emitted)} constructor wrappers; {len(unresolved)} remain open.")


if __name__ == "__main__":
    main()
