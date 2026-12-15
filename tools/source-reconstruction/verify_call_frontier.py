"""Compare original and rebuilt PE32 prefixes at a declared call or through a near return."""

import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
import pefile
from unicorn import (Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                     UC_MEM_WRITE, UC_MODE_32, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE)
from unicorn import x86_const

from compare_bytes import RelocationIndex, compare
from compare_pe import compare_relocations
from export_leaf import read_code
from run_reconstruction_batch import first_difference


REGISTERS = {name: getattr(x86_const, f"UC_X86_REG_{name.upper()}") for name in
             ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eflags")}
SCHEMA = "win2win.call-frontier-input.v1"
PAGE = 0x1000


def page(address):
    return address & -PAGE


@dataclass(frozen=True)
class Replay:
    prefix: bytes
    terminal: bytes
    relocations: Counter
    observation: dict
    executed: bytes
    instruction_vas: list[int]


def code_ranges(pe, entry, terminal, terminal_size, raw):
    if raw is None:
        raw = [{"start": entry, "end": terminal + terminal_size}]
    if not raw:
        raise ValueError("expected at least one executable range")
    ranges = [(row["start"], row["end"]) for row in raw]
    if any(type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= 0x100000000
           for lo, hi in ranges):
        raise ValueError("expected nonempty executable ranges inside the guest address space")
    ordered = sorted(ranges)
    if any(a_hi > b_lo for (_, a_hi), (b_lo, _) in zip(ordered, ordered[1:])):
        raise ValueError("overlapping executable ranges")
    if ranges[0][0] != entry:
        raise ValueError("the first executable range must begin at the entry")
    if not any(lo <= terminal < hi == terminal + terminal_size for lo, hi in ranges):
        raise ValueError("the terminal instruction must end its executable range")
    return [(lo, hi, read_code(pe, lo, hi - lo, exact=True)) for lo, hi in ranges]



def check_indirect_slot(instruction, slot, register=None):
    if instruction is None or instruction.mnemonic != "call" or len(instruction.operands) != 1:
        raise ValueError("expected an indirect near call")
    if type(slot) is not int or not 0 <= slot <= 0xfffffffc:
        raise ValueError("expected a 32-bit indirect slot address")
    operand = instruction.operands[0]
    if register is not None:
        if (type(register) is not str or register not in REGISTERS or register == "eflags"
                or operand.type != X86_OP_REG
                or operand.size != 4 or instruction.reg_name(operand.reg) != register):
            raise ValueError(f"call at {instruction.address:#x} does not match its declared target register")
    elif (operand.type != X86_OP_MEM or operand.size != 4 or operand.mem.base or operand.mem.index
          or operand.mem.segment or (operand.mem.disp & 0xffffffff) != slot):
        raise ValueError(f"call at {instruction.address:#x} does not match its declared indirect slot")


def stdcall_models(pe, decoder, side, terminal, regions):
    models, stubs = [], {}
    for row in side.get("stdcall_returns", []):
        call, slot, target = (row[name] for name in ("call", "slot", "target"))
        arguments = row["arguments"]
        if (type(call) is not int or not 0 <= call <= 0xffffffff or call == terminal
                or type(target) is not int or not 0 <= target <= 0xfffffffd
                or not isinstance(arguments, list) or len(arguments) > 0x3fff
                or any(type(arg) is not int or not 0 <= arg <= 0xffffffff for arg in arguments)
                or ("eax" in row and (type(row["eax"]) is not int or not 0 <= row["eax"] <= 0xffffffff))):
            raise ValueError("invalid modeled stdcall return")
        instruction = next(decoder.disasm(read_code(pe, call, 15), call, 1), None)
        check_indirect_slot(instruction, slot, row.get("register"))
        resume = call + instruction.size
        if not any(lo <= call and resume <= hi for lo, hi, _ in regions):
            raise ValueError(f"modeled call at {call:#x} lies outside the executable ranges")
        stub = b"\xc2" + pack("<H", 4 * len(arguments))
        existing = stubs.get(target)
        if existing is not None and existing != stub:
            raise ValueError(f"conflicting stack cleanup at modeled target {target:#x}")
        stubs[target] = stub
        models.append((row, resume))
    targets = sorted(stubs)
    if any(left + len(stubs[left]) > right for left, right in zip(targets, targets[1:])):
        raise ValueError("overlapping modeled stdcall stubs")
    return models, stubs

def replay(pe, side, state, spans, budget):
    is_return = "return" in side
    key = "return" if is_return else "call"
    entry, terminal, target = (side[name] for name in ("entry", key, "target"))
    if not all(type(at) is int and 0 <= at <= 0xffffffff for at in (entry, terminal, target)):
        raise ValueError("expected 32-bit entry, terminal and target addresses")
    if (is_return and ("call" in side or "slot" in side or "register" in side or target == terminal)) or (not is_return and entry == terminal):
        raise ValueError("inconsistent terminal instruction contract")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    instruction = next(decoder.disasm(read_code(pe, terminal, 15), terminal, 1), None)
    slot = side.get("slot")
    register_target = side.get("register")
    if is_return:
        if instruction is None or instruction.bytes[0] not in (0xc2, 0xc3) or instruction.mnemonic != "ret":
            raise ValueError(f"expected an unprefixed near return at {terminal:#x}")
    else:
        if instruction is None or instruction.mnemonic != "call" or len(instruction.operands) != 1:
            raise ValueError(f"expected a near call at {terminal:#x}")
        operand = instruction.operands[0]
        if slot is None and register_target is None:
            if operand.type != X86_OP_IMM or (operand.imm & 0xffffffff) != target:
                raise ValueError(f"call at {terminal:#x} does not match its declared direct target")
            read_code(pe, target, 1, exact=True)
        else:
            check_indirect_slot(instruction, slot, register_target)
    regions = code_ranges(pe, entry, terminal, instruction.size, side.get("ranges"))
    code_pages = {at for lo, hi, _ in regions for at in range(page(lo), page(hi - 1) + PAGE, PAGE)}
    models, stubs = stdcall_models(pe, decoder, side, terminal, regions)
    stub_pages = {at for target, stub in stubs.items()
                  for at in range(page(target), page(target + len(stub) - 1) + PAGE, PAGE)}
    if code_pages & stub_pages:
        raise ValueError("modeled stdcall target overlaps a PE code page")
    code_pages.update(stub_pages)
    machine = Uc(UC_ARCH_X86, UC_MODE_32)
    for at in sorted(code_pages):
        machine.mem_map(at, PAGE)
    for lo, _, data in regions:
        machine.mem_write(lo, data)
    for stub_address, stub in stubs.items():
        machine.mem_write(stub_address, stub)
    for at in sorted(code_pages):
        machine.mem_protect(at, PAGE, UC_PROT_READ | UC_PROT_EXEC)
    mapped, reserved, declared = set(), set(), set()
    deferred = {}

    def activate(address, data):
        declared.update(range(address, address + len(data)))
        for at in range(page(address), page(address + len(data) - 1) + PAGE, PAGE):
            if at not in mapped:
                machine.mem_map(at, PAGE, UC_PROT_READ | UC_PROT_WRITE)
                mapped.add(at)
        machine.mem_write(address, data)

    for address, data, after_model in spans:
        addresses = set(range(address, address + len(data)))
        if reserved.intersection(addresses) or any(page(at) in code_pages for at in addresses):
            raise ValueError("overlapping replay inputs or input overlapping executable code")
        reserved.update(addresses)
        if after_model > len(models):
            raise ValueError("memory activation refers to an undeclared modeled return")
        if after_model:
            deferred.setdefault(after_model, []).append((address, data))
        else:
            activate(address, data)
    for name, register in REGISTERS.items():
        machine.reg_write(register, state[name])
    writes = []
    instruction_vas = []
    stopped = False
    executed = bytearray()
    pending = None
    model_sites = {row["call"] for row, _ in models}
    modeled_calls = []

    def read_words(cpu, address, count, label):
        if any(at not in declared for at in range(address, address + 4 * count)):
            raise ValueError(f"undeclared {label} at {address:#x}")
        raw = bytes(cpu.mem_read(address, 4 * count)) if count else b""
        return [int.from_bytes(raw[i:i + 4], "little") for i in range(0, len(raw), 4)]

    def step(cpu, address, size, _):
        nonlocal pending, stopped
        if pending is not None:
            row, resume = pending
            if address != row["target"]:
                raise ValueError(f"modeled call at {row['call']:#x} did not reach its target")
            stack = cpu.reg_read(REGISTERS["esp"])
            if read_words(cpu, stack, 1, "modeled return address") != [resume]:
                raise ValueError(f"unexpected return address for modeled call at {row['call']:#x}")
            if "eax" in row:
                cpu.reg_write(REGISTERS["eax"], row["eax"])
            modeled_calls.append({"arguments": row["arguments"], "eax": cpu.reg_read(REGISTERS["eax"])})
            pending = None
            for at, data in deferred.get(len(modeled_calls), ()):
                activate(at, data)
            return
        if address in stubs:
            raise ValueError(f"undeclared transfer to modeled target at {address:#x}")
        if address == terminal:
            stopped = True
            cpu.emu_stop()
        elif len(instruction_vas) == budget:
            cpu.emu_stop()
        else:
            for lo, hi, data in regions:
                if lo <= address and address + size <= hi:
                    offset = address - lo
                    instruction_vas.append(address)
                    executed.extend(data[offset:offset + size])
                    if address in model_sites:
                        index = len(modeled_calls)
                        if index == len(models) or models[index][0]["call"] != address:
                            raise ValueError(f"modeled call at {address:#x} ran out of order")
                        row, resume = models[index]
                        stack = cpu.reg_read(REGISTERS["esp"])
                        if read_words(cpu, row["slot"], 1, "modeled indirect slot") != [row["target"]]:
                            raise ValueError(f"unexpected slot value at modeled call {address:#x}")
                        register = row.get("register")
                        if register is not None and cpu.reg_read(REGISTERS[register]) != row["target"]:
                            raise ValueError(f"unexpected target register value at modeled call {address:#x}")
                        if read_words(cpu, stack, len(row["arguments"]), "modeled arguments") != row["arguments"]:
                            raise ValueError(f"unexpected arguments at modeled call {address:#x}")
                        pending = row, resume
                    return
            raise ValueError(f"execution left the declared executable ranges at {address:#x}")

    def access(cpu, kind, address, size, value, _):
        if any(at not in declared for at in range(address, address + size)):
            raise ValueError(f"undeclared prefix memory access at {address:#x}")
        if kind == UC_MEM_WRITE:
            before = bytes(cpu.mem_read(address, size)).hex()
            after = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little").hex()
            writes.append({"address": address, "before": before, "after": after})

    code_hook = machine.hook_add(UC_HOOK_CODE, step)
    machine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    machine.emu_start(entry, 0, count=budget + len(models) + 1)
    if not stopped or (is_return and len(instruction_vas) == budget):
        raise ValueError(f"instruction budget exhausted before executing the declared {key}" if is_return
                         else "instruction budget exhausted before the declared call")
    if len(modeled_calls) != len(models):
        raise ValueError("a declared modeled call did not execute")
    if is_return:
        stack = machine.reg_read(REGISTERS["esp"])
        if any(at not in declared for at in range(stack, stack + 4)):
            raise ValueError(f"undeclared return address at {stack:#x}")
        destination = int.from_bytes(machine.mem_read(stack, 4), "little")
        if destination != target:
            raise ValueError(f"return at {terminal:#x} targets {destination:#x}, expected {target:#x}")
        machine.hook_del(code_hook)
        machine.emu_start(terminal, target, count=1)
        if machine.reg_read(x86_const.UC_X86_REG_EIP) != target:
            raise ValueError(f"return at {terminal:#x} did not reach {target:#x}")
        instruction_vas.append(terminal)
        executed.extend(instruction.bytes)
    elif slot is not None:
        if any(at not in declared for at in range(slot, slot + 4)):
            raise ValueError(f"undeclared indirect slot at {slot:#x}")
        resolved = int.from_bytes(machine.mem_read(slot, 4), "little")
        if resolved != target:
            raise ValueError(f"indirect slot at {slot:#x} contains {resolved:#x}, expected {target:#x}")
        if register_target is not None and machine.reg_read(REGISTERS[register_target]) != target:
            raise ValueError(f"unexpected target register value at call {terminal:#x}")
    observation = {"registers": {name: machine.reg_read(reg) for name, reg in REGISTERS.items()},
                   "writes": writes, "memory": [bytes(machine.mem_read(at, len(data))).hex() for at, data, _ in spans]}
    if models:
        observation["modeled_calls"] = modeled_calls
    prefix = bytearray()
    relocations = Counter()
    index = RelocationIndex(pe)
    for lo, hi, data in regions:
        length = terminal - lo if lo <= terminal < hi else hi - lo
        relocations.update({(len(prefix) + offset, kind): count
                            for (offset, kind), count in index.function_entries(lo, length).items()})
        prefix.extend(data[:length])
    return Replay(bytes(prefix), bytes(instruction.bytes), relocations, observation, bytes(executed), instruction_vas)


def verify(contract, original, rebuilt):
    if contract.get("schema") != SCHEMA:
        raise ValueError("unsupported call-frontier contract")
    budget = contract.get("instruction_budget", 256)
    if type(budget) is not int or budget < 1:
        raise ValueError("expected a positive instruction budget")
    registers = contract["registers"]
    if set(registers) != set(REGISTERS) or any(type(v) is not int or not 0 <= v <= 0xffffffff
                                               for v in registers.values()):
        raise ValueError("expected a complete 32-bit general register and flags input")
    spans = [(row["address"], bytes.fromhex(row["bytes"]), row.get("after_model", 0))
             for row in contract["memory_inputs"]]
    if any(not data or type(at) is not int or not 0 <= at < at + len(data) <= 0x100000000
           or type(after_model) is not int or after_model < 0 for at, data, after_model in spans):
        raise ValueError("expected nonempty input bytes with valid addresses and activation ordinals")

    if ("return" in contract["original"]) != ("return" in contract["rebuilt"]):
        raise ValueError("both images must use the same terminal instruction kind")
    kind = "return" if "return" in contract["original"] else "call"
    rows, blobs = {}, {}
    for name, image in (("original", original), ("rebuilt", rebuilt)):
        blob = image.read_bytes()
        blobs[name] = blob
        spec = contract[name]
        if sha256(blob).hexdigest() != spec["sha256"]:
            raise ValueError(f"{name} PE differs from the contract hash")
        with pefile.PE(data=blob, fast_load=True) as pe:
            if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
                raise ValueError("expected i386 PE32 images")
            rows[name] = replay(pe, spec, registers, spans, budget)

    old, new = rows["original"], rows["rebuilt"]
    original_observation, rebuilt_observation = old.observation, new.observation
    difference = first_difference(original_observation["writes"], rebuilt_observation["writes"], "/writes")
    difference = difference or first_difference(original_observation, rebuilt_observation)
    return {
        "schema": "win2win.call-frontier-verification.v1",
        "behavior_matches": difference is None,
        "first_difference": difference,
        "prefix_bytes": compare(old.prefix, new.prefix, contract["original"]["entry"], contract["rebuilt"]["entry"],
                                f"prefix ending before the declared {kind}"),
        "executed_bytes": compare(old.executed, new.executed, contract["original"]["entry"], contract["rebuilt"]["entry"],
                                  f"executed instructions {'through' if kind == 'return' else 'before'} the declared {kind}"),
        f"{kind}_bytes": compare(old.terminal, new.terminal, contract["original"][kind], contract["rebuilt"][kind],
                              f"{kind} at the stop"),
        "relocations": compare_relocations(old.relocations, new.relocations),
        "whole_pe_identity": blobs["original"] == blobs["rebuilt"],
        "original": original_observation,
        "rebuilt": rebuilt_observation,
        "inputs": {name: dict(contract[name], steps=len(row.instruction_vas), instruction_vas=row.instruction_vas)
                   for name, row in rows.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("original", "rebuilt", "contract", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--report-only", action="store_true",
                        help="let the reconstruction batch evaluate the paired observations")
    args = parser.parse_args()
    raw = args.contract.read_bytes()
    result = verify(json.loads(raw), args.original, args.rebuilt)
    result["contract_sha256"] = sha256(raw).hexdigest()
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return int(not args.report_only and not result["behavior_matches"])


if __name__ == "__main__":
    raise SystemExit(main())
