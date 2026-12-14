"""Recover bounded integer startup control flow from decoded i386 instructions."""

from dataclasses import dataclass, replace

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (
    X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_EAX, X86_REG_EBP, X86_REG_EBX,
    X86_REG_EDI, X86_REG_ESI, X86_REG_ESP, X86_REG_FS,
)

from export_leaf import read_code


NONVOLATILE = {X86_REG_EBX: "ebx", X86_REG_ESI: "esi", X86_REG_EDI: "edi"}
REGISTERS = {X86_REG_EAX: "eax", **NONVOLATILE}
LOCAL_OUTPUT_IMPORTS = {
    "GetSystemTimeAsFileTime": ("FILETIME", "dwLowDateTime", "dwHighDateTime", False),
    "QueryPerformanceCounter": ("LARGE_INTEGER", "LowPart", "HighPart", True),
}


@dataclass(frozen=True)
class State:
    pushed: int = 0
    cleanup: int = 0
    known: frozenset = frozenset()
    zero: bool = False
    frame: int = 0
    locals_count: int = 0
    initialized: int = 0
    saved: tuple = ()
    eax_address: int | None = None
    output_arg: int | None = None

    def merge(self, other):
        address = self.eax_address if self.eax_address == other.eax_address else None
        combined = replace(self, known=self.known & other.known, zero=self.zero and other.zero,
                           initialized=self.initialized & other.initialized, eax_address=address)
        if combined != replace(other, known=combined.known, zero=combined.zero,
                               initialized=combined.initialized, eax_address=address):
            return None
        return combined


def recover_flow(pe, entry, recover_target, import_at, data_at, check_relocation, *, entry_point=False):
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    pending = [(entry, State())]
    states, decoded, edges = {}, {}, []
    arity = max_slots = max_locals = 0
    returns = set()
    data = {}
    terminated = False
    while pending:
        pc, state = pending.pop()
        if pc in states:
            state = states[pc].merge(state)
            if state is None:
                raise ValueError(f"{pc:#x}: incompatible stack or register state at branch join")
            if state == states[pc]:
                continue
        elif len(states) >= 256:
            raise ValueError(f"{entry:#x}: startup routine exceeds 256 instructions")
        insn = next(decoder.disasm(read_code(pe, pc, 15), pc, count=1), None)
        if insn is None:
            raise ValueError(f"{pc:#x}: could not decode executable instruction")
        states[pc] = state
        mnemonic, ops = insn.mnemonic, insn.operands
        pushed, cleanup, zero, frame = state.pushed, state.cleanup, state.zero, state.frame
        known, saved = set(state.known), state.saved
        eax_address, output_arg = state.eax_address, state.output_arg
        locals_count, initialized = state.locals_count, state.initialized
        allowed_relocation = None
        statements, successors = [], [pc + insn.size]

        def fail(reason):
            raise ValueError(f"{pc:#x}: {reason} ({mnemonic} {insn.op_str})")

        if any(insn.prefix):
            if any(op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS
                   and not (op.mem.base or op.mem.index) and op.mem.disp == 0 for op in ops):
                fail("x86 SEH registration chain requires a recovered exception frame")
            fail("instruction prefix requires additional machine-state modeling")

        def reg(op, register):
            return op.type == X86_OP_REG and op.reg == register and op.size == 4

        def integer_register(op):
            return op.reg if op.type == X86_OP_REG and op.size == 4 and op.reg in REGISTERS else None

        def write_register(register):
            nonlocal eax_address
            if register in NONVOLATILE and register not in saved:
                fail("nonvolatile register write without a preserved caller value")
            if register == X86_REG_EAX:
                eax_address = None
            known.add(register)

        def frame_local(op):
            if (op.type == X86_OP_MEM and op.size == 4 and frame == 2 and op.mem.base == X86_REG_EBP
                    and not op.mem.index and not op.mem.segment
                    and -4 * locals_count <= op.mem.disp < 0 and op.mem.disp % 4 == 0):
                return -op.mem.disp // 4 - 1
            return None

        def absolute(op):
            return (op.type == X86_OP_MEM and op.size == 4 and not
                    (op.mem.base or op.mem.index or op.mem.segment))

        def cell(op, writable=False):
            nonlocal allowed_relocation
            address = op.mem.disp & 0xffffffff
            cell_info = data_at(address)
            if writable and not cell_info["writable"]:
                fail("write to read-only data")
            data[address] = cell_info
            allowed_relocation = pc + insn.disp_offset
            return f"data_{address:08x}"

        def value(op):
            nonlocal arity
            if op.type == X86_OP_IMM:
                return f"{op.imm & 0xffffffff:#010x}u"
            register = integer_register(op)
            if register in known:
                return REGISTERS[register]
            local = frame_local(op)
            if local is not None and initialized & (1 << local):
                return f"locals[{local}]"
            if absolute(op):
                return cell(op)
            if (op.type == X86_OP_MEM and op.size == 4 and op.mem.base in (X86_REG_ESP, X86_REG_EBP)
                    and not op.mem.index and not op.mem.segment and op.mem.disp >= 0
                    and op.mem.disp % 4 == 0):
                word = op.mem.disp // 4
                if op.mem.base == X86_REG_EBP:
                    index = word - 2 if frame == 2 else -1
                else:
                    if word < pushed:
                        return f"slots[{pushed - 1 - word}]"
                    index = word - pushed - len(saved) - 1 - int(frame == 2) - locals_count
                if not entry_point and 0 <= index < 16:
                    arity = max(arity, index + 1)
                    return f"arg{index}"
            fail("unsupported or unproved operand")

        if cleanup and not (mnemonic == "add" and len(ops) == 2 and reg(ops[0], X86_REG_ESP)):
            fail("cdecl call must be followed by exact caller cleanup")
        if output_arg is not None and mnemonic != "call":
            fail("typed frame pointer must be consumed by its import call")
        frame_setup = (mnemonic == "mov" and len(ops) == 2 and reg(ops[0], X86_REG_EBP)
                       and reg(ops[1], X86_REG_ESP))
        if frame == 1 and not frame_setup:
            fail("saved frame pointer must be followed by canonical frame setup")
        if frame == 3 and mnemonic != "ret":
            fail("frame teardown must be followed by return")
        if not entry_point and pc == entry and mnemonic == "push" and len(ops) == 1 and reg(ops[0], X86_REG_EBP):
            frame = 1
        elif frame_setup and frame == 1:
            frame = 2
        elif (mnemonic == "push" and len(ops) == 1 and not pushed and ops[0].type == X86_OP_REG
              and ops[0].size == 4 and ops[0].reg in NONVOLATILE
              and ops[0].reg not in saved and ops[0].reg not in known):
            saved += (ops[0].reg,)
        elif (mnemonic == "pop" and len(ops) == 1 and not pushed and saved and reg(ops[0], saved[-1])):
            known.discard(saved[-1])
            saved = saved[:-1]
        elif mnemonic == "pop":
            if not (frame == 2 and not pushed and not saved and not locals_count
                    and len(ops) == 1 and reg(ops[0], X86_REG_EBP)):
                fail("register restore does not match the saved frame")
            frame = 3
        elif frame == 2 and not pushed and not saved and mnemonic == "leave":
            frame = 3
            locals_count = initialized = 0
        elif (mnemonic == "sub" and len(ops) == 2 and reg(ops[0], X86_REG_ESP)
              and frame == 2 and not pushed and not saved and not locals_count and ops[1].type == X86_OP_IMM
              and 4 <= ops[1].imm <= 256 and ops[1].imm % 4 == 0):
            locals_count = ops[1].imm // 4
            max_locals = max(max_locals, locals_count)
            zero = False
        elif mnemonic == "mov" and len(ops) == 2 and (local := frame_local(ops[0])) is not None:
            statements.append(f"locals[{local}] = {value(ops[1])};")
            initialized |= 1 << local
        elif (mnemonic == "and" and len(ops) == 2 and (local := frame_local(ops[0])) is not None
              and ops[1].type == X86_OP_IMM and ops[1].imm == 0):
            statements.extend((f"locals[{local}] = 0;", "zero = true;"))
            initialized |= 1 << local
            zero = True
        elif mnemonic == "mov" and len(ops) == 2 and absolute(ops[0]):
            statements.append(f"{cell(ops[0], writable=True)} = {value(ops[1])};")
        elif mnemonic == "mov" and len(ops) == 2 and (register := integer_register(ops[0])) is not None:
            statements.append(f"{REGISTERS[register]} = {value(ops[1])};")
            write_register(register)
        elif (mnemonic == "lea" and len(ops) == 2 and reg(ops[0], X86_REG_EAX)
              and (local := frame_local(ops[1])) is not None):
            known.discard(X86_REG_EAX)
            eax_address = local
        elif mnemonic == "not" and len(ops) == 1 and (register := integer_register(ops[0])) in known:
            statements.append(f"{REGISTERS[register]} = ~{REGISTERS[register]};")
        elif (mnemonic in ("add", "sub", "xor", "and", "or", "shl") and len(ops) == 2
              and (register := integer_register(ops[0])) is not None):
            name = REGISTERS[register]
            if mnemonic == "xor" and reg(ops[1], register):
                statements.append(f"{name} = 0;")
            elif mnemonic == "shl":
                if register not in known or ops[1].type != X86_OP_IMM or not 1 <= (ops[1].imm & 31) <= 31:
                    fail("shift count or input is unproved")
                statements.append(f"{name} <<= {ops[1].imm & 31};")
            elif register in known:
                operator = {"add": "+", "sub": "-", "xor": "^", "and": "&", "or": "|"}[mnemonic]
                statements.append(f"{name} {operator}= {value(ops[1])};")
            else:
                fail("arithmetic reads an unproved register value")
            statements.append(f"zero = {name} == 0;")
            write_register(register)
            zero = True
        elif mnemonic in ("cmp", "test") and len(ops) == 2 and all(op.size == 4 for op in ops):
            left, right = map(value, ops)
            statements.append(f"zero = {left} == {right};" if mnemonic == "cmp" else
                              f"zero = ({left} & {right}) == 0;")
            zero = True
        elif mnemonic == "push" and len(ops) == 1 and ops[0].size == 4 and pushed < 16:
            if reg(ops[0], X86_REG_EAX) and eax_address is not None:
                if pushed:
                    fail("typed frame pointer requires a single out argument")
                output_arg = eax_address
            else:
                statements.append(f"slots[{pushed}] = {value(ops[0])};")
            pushed += 1
            max_slots = max(max_slots, pushed)
        elif mnemonic == "add" and len(ops) == 2 and reg(ops[0], X86_REG_ESP):
            if not cleanup or ops[1].type != X86_OP_IMM or ops[1].imm != cleanup * 4:
                fail("stack adjustment is not proved caller cleanup")
            pushed -= cleanup
            cleanup = 0
            zero = False
        elif mnemonic == "call" and len(ops) == 1:
            op = ops[0]
            api = None
            if op.type == X86_OP_IMM:
                callee = op.imm & 0xffffffff
                signature = recover_target(callee)
                name = f"fn_{callee:08x}"
                edges.append({"from": pc, "to": callee, "kind": "call"})
            elif absolute(op):
                callee = op.mem.disp & 0xffffffff
                signature, api = import_at(callee)
                allowed_relocation = pc + insn.disp_offset
                name = f"::{api}"
                edges.append({"from": pc, "to": callee, "kind": "iat", "symbol": api})
            else:
                fail("unresolved indirect call")
            count, convention, noreturn = signature
            if pushed != count:
                fail(f"call requires {count} proved stack arguments, found {pushed}")
            output_type = LOCAL_OUTPUT_IMPORTS.get(api)
            if output_type:
                if output_arg is None or output_arg < 1 or output_arg >= locals_count:
                    fail("out argument requires two consecutive dwords inside the frame")
                c_type, low, high, returns_value = output_type
                assignment = "eax = " if returns_value else ""
                statements.extend(("{", f"    {c_type} output{{}};",
                                   f"    {assignment}{name}(&output);",
                                   f"    locals[{output_arg}] = static_cast<std::uint32_t>(output.{low});",
                                   f"    locals[{output_arg - 1}] = static_cast<std::uint32_t>(output.{high});",
                                   "}"))
                # FILETIME writes both words. On the supported Win32 hosts, QPC succeeds
                # with a valid buffer and likewise supplies both words.
                initialized |= 3 << (output_arg - 1)
                pushed, output_arg, eax_address, zero = 0, None, None, False
                if returns_value:
                    known.add(X86_REG_EAX)
                else:
                    known.discard(X86_REG_EAX)
            elif output_arg is not None:
                fail("unproved frame pointer escape")
            elif noreturn:
                if not entry_point:
                    fail("nonreturning call outside the PE entry routine")
                call = f"{name}(slots[0]);"
                statements.extend((call, "__assume(0);"))
                successors = []
                terminated = True
            else:
                arguments = ", ".join(f"slots[{i}]" for i in reversed(range(count)))
                call = f"{name}({arguments});"
                statements.append("eax = " + call)
                if convention == "stdcall":
                    pushed = 0
                else:
                    cleanup = count
                write_register(X86_REG_EAX)
                zero = False
        elif mnemonic in ("je", "jne", "jmp") and len(ops) == 1 and ops[0].type == X86_OP_IMM:
            destination = ops[0].imm & 0xffffffff
            entry_handoff = (entry_point and mnemonic == "jmp" and destination < entry <= pc
                             and not (frame or pushed or cleanup or saved))
            if destination <= pc and not entry_handoff:
                fail("backward control flow is outside the supported startup scope")
            if mnemonic == "jmp":
                successors = [destination]
            else:
                if not zero:
                    fail("branch reads unproved zero flag")
                test = "zero" if mnemonic == "je" else "!zero"
                statements.append(f"if ({test}) goto loc_{destination:08x};")
                successors.append(destination)
        elif mnemonic == "ret" and (not ops or (len(ops) == 1 and ops[0].type == X86_OP_IMM)):
            if entry_point or pushed or saved or X86_REG_EAX not in known or frame in (1, 2):
                fail("return requires a proved result and balanced callable stack")
            amount = ops[0].imm if ops else 0
            if amount < 0 or amount % 4:
                fail("unsupported return stack adjustment")
            returns.add(amount)
            statements.append("return eax;")
            successors = []
        else:
            fail("unsupported startup instruction")
        check_relocation(pc, pc + insn.size, allowed_relocation)
        if successors:
            if entry_point and pc < entry and any(destination >= entry for destination in successors):
                fail("startup handoff returns to the entry wrapper")
            statements.append(f"goto loc_{successors[0]:08x};")
            pending.extend((destination, State(pushed, cleanup, frozenset(known), zero, frame,
                                               locals_count, initialized, saved, eax_address, output_arg))
                           for destination in successors)
        decoded[pc] = {"va": pc, "bytes": insn.bytes.hex(), "text": f"{mnemonic} {insn.op_str}".strip(),
                       "statements": statements, "successors": successors}
    edges.extend({"from": pc, "to": destination, "kind": "flow"}
                 for pc, row in decoded.items() for destination in row["successors"])

    rows = [row for _, row in sorted(decoded.items())]
    if any(left["va"] + len(left["bytes"]) // 2 > right["va"] for left, right in zip(rows, rows[1:])):
        raise ValueError(f"{entry:#x}: control transfer overlaps another instruction")
    if entry_point:
        if not terminated:
            raise ValueError(f"{entry:#x}: PE entry requires a supported terminating import")
        amount = 0
    else:
        if len(returns) != 1:
            raise ValueError(f"{entry:#x}: inconsistent callee stack cleanup")
        amount = returns.pop()
        if amount and amount != arity * 4:
            raise ValueError(f"{entry:#x}: callee cleanup disagrees with stack argument reads")
    return {"kind": "decoded-flow", "arity": arity, "convention": "stdcall" if amount else "cdecl",
            "noreturn": entry_point, "slots": max_slots, "locals": max_locals, "instructions": rows,
            "edges": list({(e["from"], e["to"], e["kind"]): e for e in edges}.values()),
            "x86_bytes": "".join(row["bytes"] for row in rows), "data": list(data.values())}
