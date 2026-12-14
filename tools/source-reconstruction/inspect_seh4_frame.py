"""Verify the stack contract of a called MSVC x86 SEH4 frame."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

from export_call_chain import read_relocations
from export_leaf import read_code
from inspect_seh4 import registration, u32


PROLOGUE = re.compile(
    rb"\x68(?P<handler>.{4})\x64\xff\x35\0\0\0\0"
    rb"\x8b\x44\x24\x10\x89\x6c\x24\x10\x8d\x6c\x24\x10\x2b\xe0"
    rb"\x53\x56\x57\xa1(?P<cookie>.{4})\x31\x45\xfc\x33\xc5\x50"
    rb"\x89\x65\xe8\xff\x75\xf8\x8b\x45\xfc\xc7\x45\xfc\xfe\xff\xff\xff"
    rb"\x89\x45\xf8\x8d\x45\xf0\x64\xa3\0\0\0\0\xc3", re.S)
EPILOGUE = bytes.fromhex("8b4df064890d00000000595f5f5e5b8be55d51c3")


def recover(pe, caller, epilogue):
    if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
        raise ValueError("expected i386 PE32")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    layout = registration(pe, decoder, caller)
    reserve = layout.get("stack_reservation", 0)
    if layout["kind"] != "called" or not 12 <= reserve <= 4096 or reserve % 4:
        raise ValueError("expected a bounded, aligned called SEH4 frame")
    helper = layout["helper"]
    match = PROLOGUE.match(read_code(pe, helper, 128))
    if match is None or read_code(pe, epilogue, len(EPILOGUE), exact=True) != EPILOGUE:
        raise ValueError("unsupported SEH4 prologue or epilogue shape")
    base = pe.OPTIONAL_HEADER.ImageBase
    cookie = u32(match["cookie"])
    section = pe.get_section_by_rva(cookie - base)
    section_offset = cookie - base - section.VirtualAddress if section is not None else -1
    if (section is None or section.Characteristics & 0x20000000 or
            not section.Characteristics & 0x40000000 or
            not 0 <= section_offset <= min(section.SizeOfRawData, section.Misc_VirtualSize) - 4):
        raise ValueError("SEH4 cookie must be in file-backed readable data")
    highlow = {rva + base for rva, kind in read_relocations(pe) if kind == 3}
    operands = [helper + match.start(group) for group in ("handler", "cookie")]
    return {
        "schema": "win2win.x86-seh4-frame.v1",
        "registration": layout,
        "epilogue_va": epilogue,
        "cookie_va": cookie,
        "frame_slots_from_ebp": {
            "previous_ebp": 0,
            "scope_level": -4,
            "encoded_scope_table": -8,
            "handler": -12,
            "previous_exception_chain": -16,
            "saved_stack_pointer": -24,
            "saved_ebx": -20 - reserve,
            "saved_esi": -24 - reserve,
            "saved_edi": -28 - reserve,
            "frame_cookie": -32 - reserve,
        },
        "prologue_body_esp_from_ebp": -32 - reserve,
        "epilogue_restored_esp_from_entry": 0,
        "prologue_highlow_operand_vas": [va for va in operands if va in highlow],
        "prologue_instruction_vas": [insn.address for insn in decoder.disasm(match[0], helper)],
        "epilogue_instruction_vas": [insn.address for insn in decoder.disasm(EPILOGUE, epilogue)],
        "verification_scope": "registration and normal epilogue; Windows exception dispatch is open",
    }, match[0]


def verify_model(proof, prologue):
    from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_EDI,
                                   UC_X86_REG_EIP, UC_X86_REG_ESI, UC_X86_REG_ESP)

    layout = proof["registration"]
    helper, epilogue = layout["helper"], proof["epilogue_va"]
    stack_base = 0x30000000
    data = {}
    for index, previous_chain in enumerate((0xffffffff, 0x30002700, 0x30001240, 0x30000120)):
        # Unicorn's flat 32-bit FS base is zero. Address zero models just the chain head.
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        uc.mem_map(0, 4096)
        uc.mem_map(stack_base, 0x4000)
        mapped = set()
        for address, payload in ((helper, prologue), (epilogue, EPILOGUE), (proof["cookie_va"], bytes(4))):
            for page in range(address & -4096, ((address + len(payload) - 1) & -4096) + 4096, 4096):
                if page not in mapped:
                    uc.mem_map(page, 4096)
                    mapped.add(page)
            uc.mem_write(address, payload)
        stack = stack_base + 0x3e00 - index * 0x100
        frame = stack - 4
        cookie = 0xbb40e64e ^ (index * 0x100091)
        sentinel = 0x20000000
        regs = {UC_X86_REG_EBP: stack_base + 0x3f00, UC_X86_REG_EBX: 0x12345678 + index,
                UC_X86_REG_ESI: 0x87654321 - index, UC_X86_REG_EDI: 0x18040922 ^ index}

        def write(address, value):
            uc.mem_write(address, struct.pack("<I", value))

        def read(address):
            return u32(bytes(uc.mem_read(address, 4)))

        write(0, previous_chain)
        write(proof["cookie_va"], cookie)
        uc.mem_write(stack - 12, struct.pack("<III", sentinel, layout["scope_table"], layout["stack_reservation"]))
        for reg, value in regs.items():
            uc.reg_write(reg, value)
        uc.reg_write(UC_X86_REG_ESP, stack - 12)
        uc.emu_start(helper, sentinel, count=64)
        body_esp = frame + proof["prologue_body_esp_from_ebp"]
        expected_slots = {
            "previous_ebp": regs[UC_X86_REG_EBP], "scope_level": 0xfffffffe,
            "encoded_scope_table": layout["scope_table"] ^ cookie, "handler": layout["handler"],
            "previous_exception_chain": previous_chain, "saved_stack_pointer": body_esp,
            "saved_ebx": regs[UC_X86_REG_EBX], "saved_esi": regs[UC_X86_REG_ESI],
            "saved_edi": regs[UC_X86_REG_EDI], "frame_cookie": frame ^ cookie,
        }
        slots = {name: read(frame + offset) for name, offset in proof["frame_slots_from_ebp"].items()}
        if (slots != expected_slots or uc.reg_read(UC_X86_REG_EIP) != sentinel or
                uc.reg_read(UC_X86_REG_EBP) != frame or
                uc.reg_read(UC_X86_REG_ESP) != body_esp or read(0) != frame - 16):
            raise ValueError(f"case {index}: model differs from emulated registration")
        uc.reg_write(UC_X86_REG_EAX, index + 42)
        for reg in (UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI):
            uc.reg_write(reg, 0xaaaaaaaa)
        write(body_esp - 4, sentinel)
        uc.reg_write(UC_X86_REG_ESP, body_esp - 4)
        uc.emu_start(epilogue, sentinel, count=64)
        if (read(0) != previous_chain or uc.reg_read(UC_X86_REG_EIP) != sentinel or
                uc.reg_read(UC_X86_REG_ESP) != stack or
                uc.reg_read(UC_X86_REG_EAX) != index + 42 or
                any(uc.reg_read(reg) != value for reg, value in regs.items())):
            raise ValueError(f"case {index}: model differs from emulated epilogue")
        data[index] = {"previous_chain": previous_chain, "body_ebp": frame, "body_esp": body_esp,
                       "restored_esp": stack, "frame_slots": slots}
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("caller", "epilogue"):
        parser.add_argument(f"--{name}", required=True, type=lambda text: int(text, 0))
    parser.add_argument("--verify-with-unicorn", action="store_true")
    args = parser.parse_args()
    try:
        image = args.image.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            result, prologue = recover(pe, args.caller, args.epilogue)
        result["image_sha256"] = hashlib.sha256(image).hexdigest()
        if args.verify_with_unicorn:
            result["registration_and_epilogue_model_checks"] = verify_model(result, prologue)
        with args.out.open("x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
