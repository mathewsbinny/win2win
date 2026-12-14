"""Recover observed MSVC x86 SEH4 scope records from a bounded CFG."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_EBP, X86_REG_FS

from export_leaf import read_code


INLINE = re.compile(rb"\x55\x8b\xec\x6a\xfe\x68(.{4})\x68(.{4})\x64\xa1\0\0\0\0", re.S)
CALLER = re.compile(rb"(\x6a.|\x68.{4})\x68(.{4})\xe8(.{4})", re.S)
HELPER = re.compile(rb"\x68(.{4})\x64\xff\x35\0\0\0\0", re.S)


def u32(data):
    return struct.unpack("<I", data)[0]


def fs_link_sites(decoder, code, start, *, stop_at_return=False):
    sites = []
    for instruction in decoder.disasm(code, start):
        if stop_at_return and instruction.mnemonic == "ret":
            break
        operands = instruction.operands
        if instruction.mnemonic == "mov" and operands:
            target = operands[0]
            if (target.type == X86_OP_MEM and target.mem.segment == X86_REG_FS
                    and not (target.mem.base or target.mem.index or target.mem.disp) and target.size == 4):
                sites.append(instruction.address)
    return sites


def registration(pe, decoder, entry):
    code = read_code(pe, entry, 96)
    inline = INLINE.match(code)
    if inline:
        scope, handler = map(u32, inline.groups())
        sites = fs_link_sites(decoder, code, entry, stop_at_return=True)
        layout = {"kind": "inline", "entry": entry, "handler": handler, "scope_table": scope}
    else:
        caller = CALLER.match(code)
        if not caller:
            raise ValueError(f"{entry:#x}: unrecognized SEH4 registration prefix")
        argument, scope_bytes, delta = caller.groups()
        helper_va = entry + caller.end() + struct.unpack("<i", delta)[0]
        helper_code = read_code(pe, helper_va, 128)
        helper = HELPER.match(helper_code)
        if not helper:
            raise ValueError(f"{helper_va:#x}: unrecognized called SEH4 helper")
        sites = fs_link_sites(decoder, helper_code, helper_va, stop_at_return=True)
        reserve = int.from_bytes(argument[1:], "little", signed=True)
        if reserve < 0:
            raise ValueError("negative SEH4 frame reservation")
        layout = {"kind": "called", "entry": entry, "helper": helper_va, "stack_reservation": reserve,
                  "handler": u32(helper[1]), "scope_table": u32(scope_bytes)}
    if not sites:
        raise ValueError("registration prefix has no decoded FS:[0] write")
    read_code(pe, layout["handler"], 1, exact=True)
    layout["chain_write"] = sites[0]
    return layout


def state_writes(pe, decoder, cfg, entry, end):
    states = []
    decoded = {}
    for row in cfg["instructions"]:
        pc = row["address"]
        if not entry <= pc < end:
            continue
        data = bytes.fromhex(row["bytes"])
        if read_code(pe, pc, len(data), exact=True) != data:
            raise ValueError(f"{pc:#x}: supplied graph bytes differ from the PE")
        instruction = next(decoder.disasm(data, pc, count=1), None)
        if instruction is None or instruction.size != len(data):
            raise ValueError(f"{pc:#x}: supplied graph disagrees with the decoder")
        decoded[pc] = instruction

    for block in cfg["blocks"]:
        zero_registers = {}
        for pc in block["instructions"]:
            instruction = decoded.get(pc)
            if instruction is None:
                zero_registers.clear()
                continue
            ops = instruction.operands
            if instruction.mnemonic == "mov" and len(ops) == 2:
                destination, value = ops
                if (destination.type == X86_OP_MEM and destination.size == 4
                        and destination.mem.base == X86_REG_EBP and destination.mem.disp == -4
                        and not (destination.mem.segment or destination.mem.index)):
                    if value.type == X86_OP_IMM:
                        level = struct.unpack("<i", struct.pack("<I", value.imm & 0xffffffff))[0]
                        if -2 <= level < 64:
                            states.append({"instruction_va": pc, "scope": level, "source": "immediate"})
                    elif value.type == X86_OP_REG and value.reg in zero_registers:
                        states.append({"instruction_va": pc, "scope": 0, "source": "zero_register",
                                       "definition_va": zero_registers[value.reg]})
            # An intervening subregister write can change an otherwise known zero.
            # Preserve evidence only across instructions without an explicit or implicit
            # general-purpose register write, except for the register that XOR now defines.
            _, written = instruction.regs_access()
            if any(instruction.reg_name(reg) != "eflags" for reg in written):
                zero_registers.clear()
            if (instruction.mnemonic == "xor" and len(ops) == 2
                    and all(op.type == X86_OP_REG and op.size == 4 for op in ops)
                    and ops[0].reg == ops[1].reg):
                zero_registers[ops[0].reg] = pc
    return sorted(states, key=lambda row: row["instruction_va"])


def recover(pe, cfg, entry, end):
    if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
        raise ValueError("expected i386 PE32")
    if cfg["entry"] != entry or not entry < end <= entry + 65536:
        raise ValueError("expected a bounded CFG rooted at the supplied function entry")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    layout = registration(pe, decoder, entry)
    writes = state_writes(pe, decoder, cfg, entry, end)
    observed = {row["scope"] for row in writes if row["scope"] >= 0}
    if not observed:
        raise ValueError("no nonnegative scope levels in the supplied normal CFG")
    count = max(observed) + 1
    rva = layout["scope_table"] - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    size = 16 + count * 12
    if (section is None or not section.Characteristics & 0x40000000 or section.Characteristics & 0x20000000
            or rva - section.VirtualAddress + size > min(section.SizeOfRawData, section.Misc_VirtualSize)):
        raise ValueError("observed scope records exceed readable file-backed data")
    table = pe.get_data(rva, size)
    if len(table) != size:
        raise ValueError("truncated SEH4 scope table")
    header = struct.unpack_from("<iiii", table)
    graph_pcs = {row["address"] for row in cfg["instructions"]}
    scopes = []
    for index, (parent, filter_va, action_va) in enumerate(struct.iter_unpack("<iII", table[16:])):
        if not (parent == -2 or 0 <= parent < index) or not action_va:
            raise ValueError(f"scope {index}: unproved enclosing scope or missing action")
        targets = (filter_va, action_va) if filter_va else (action_va,)
        for address in targets:
            read_code(pe, address, 1, exact=True)
        scopes.append({"index": index, "observed_scope_write": index in observed, "enclosing_scope": parent,
                       "kind": "except" if filter_va else "finally",
                       "filter_va": filter_va or None, "action_va": action_va,
                       "not_in_normal_cfg": [address for address in targets if address not in graph_pcs],
                       "outside_function_window": [address for address in targets if not entry <= address < end]})
    return {"schema": "win2win.x86-seh4-scopes.v1", "registration": layout,
            "function_window": [entry, end], "normal_cfg_budget_exhausted": cfg["budget_exhausted"],
            "cookie_offsets": dict(zip(("gs_cookie", "gs_xor", "eh_cookie", "eh_xor"), header, strict=True)),
            "scope_writes": writes, "observed_table_prefix": scopes, "extent": "through_highest_observed_scope"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "cfg", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("entry", "end"):
        parser.add_argument(f"--{name}", type=lambda s: int(s, 0), required=True)
    args = parser.parse_args()
    try:
        image = args.image.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            report = recover(pe, json.loads(args.cfg.read_bytes()), args.entry, args.end)
        report["image_sha256"] = hashlib.sha256(image).hexdigest()
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
