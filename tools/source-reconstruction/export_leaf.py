"""Recover C++ for selected i386 leaf functions and optionally compile a replay PE."""

import argparse
from bisect import bisect_left
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import pefile

from compare_pe import base_relocations


def decode_leaf(code):
    # mov eax, imm32; ret
    if len(code) >= 6 and code[0] == 0xb8 and code[5] == 0xc3:
        return "constant", struct.unpack_from("<I", code, 1)[0], code[:6]
    # mov eax, [ecx + disp8]; ret, or the disp32 form
    if len(code) >= 4 and code[:2] == b"\x8b\x41" and code[3] == 0xc3:
        return "field", struct.unpack_from("<b", code, 2)[0], code[:4]
    if len(code) >= 7 and code[:2] == b"\x8b\x81" and code[6] == 0xc3:
        return "field", struct.unpack_from("<i", code, 2)[0], code[:7]
    if code.startswith(b"\x8b\x01\xc3"):
        return "field", 0, code[:3]
    raise ValueError("unsupported leaf instruction sequence")


SOURCE_READ_LIMIT = 27
CONDITIONAL_SCALAR_KIND = "select_scalar_by_branch"
NULL_GUARDED_POINTER_KIND = "load_null_guarded_pointer"
RECIPROCAL_DIFFERENCE_KIND = "divide_signed_dword_difference"
RECIPROCAL_DIFFERENCE_READ_LIMIT = 39
REPEATED_FILL_KIND = "fill_dwords_from_stack_seed"
RECEIVER_COMPARE_KIND = "compare_receiver_fields_then_load"
RECEIVER_BIT_SELECT_KIND = "select_by_masked_receiver_bits"
RECEIVER_MASKED_LOAD_KIND = "load_shifted_receiver_bits"
RECEIVER_DIRTY_STATE_KIND = "set_receiver_state_and_dirty_flags"
RECEIVER_BIT_SELECT_READ_LIMIT = 40
RECEIVER_COMPARE_READ_LIMIT = 56
ORDERED_RECEIVER_COPY_KIND = "copy_ordered_receiver_dwords"
ORDERED_RECEIVER_COPY_READ_LIMIT = 56
REALIGNED_X87_COPY_KIND = "copy_realigned_x87_dwords"
REALIGNED_X87_COPY_READ_LIMIT = 50
REALIGNED_FRAME = b"\x55\x8b\xec\x83\xe4\xf0"
REALIGNED_FRAME_ARGUMENT = b"\x8b\x45\x08"
REALIGNED_FRAME_RETURN = b"\x8b\xe5\x5d\xc2\x04\x00"

STACK_COMPARE_KIND = "compare_stack_pointer_dwords"
INDEXED_ADDRESS_KIND = "indexed_address"
INDEXED_RECEIVER_KIND = "indexed_receiver_access"
STACK_DWORD_COPY_KIND = "copy_stack_dwords_to_pointer"
STACK_BOOL_KIND = "normalize_stack_byte"
ORDERED_STACK_RECEIVER_KIND = "copy_ordered_stack_args_to_receiver"
STACK_RECEIVER_READ_LIMIT = 72
STACK_TRANSFER_KIND = "store_stack_scalar_bits"
X87_LOAD_KIND = "load_x87_scalar"
X87_CONSTANT_KIND = "load_x87_constant"
FIXED_STACK_STORE_KIND = "write_stack_values_to_fixed_data"
FIXED_STACK_STORE_READ_LIMIT = 56
FIXED_ADDRESS_LOAD_KIND = "load_fixed_address_scalar"
ARGUMENT_INIT_KIND = "initialize_receiver_from_ordered_arguments"
ARGUMENT_INIT_READ_LIMIT = 64
RECEIVER_FIELDS_INIT_KIND = "initialize_receiver_fields"
FIXED_DESCRIPTOR_STORE_KIND = "store_fixed_descriptor_pointer"
FIXED_ADDRESS_KINDS = {FIXED_ADDRESS_LOAD_KIND, FIXED_DESCRIPTOR_STORE_KIND}
NARROW_POINTER_LOAD_KIND = "load_narrow_through_pointer"
INLINE_DESCRIPTOR_KIND = "construct_inline_descriptor"
INTERLEAVED_PAIR_KIND = "copy_interleaved_pointer_pair"
POINTER_PUBLICATION_KIND = "publish_pointer_range"
SCALAR_ADD_KIND = "add_scalar_values"
SCALED_RECEIVER_ADD_KIND = "add_scaled_index_to_receiver"
SCALED_UPDATE_KIND = "add_scaled_index_to_pointer"
STACK_REMAINDER_KIND = "unsigned_stack_remainder"
PAIR_STORE_KIND = "store_two_stack_values_return_receiver"
STACK_SWAP_KIND = "swap_stack_pointer_dwords"
STACK_SLOT_KIND = "return_stack_slot"
FRAME_ZERO_LOW8_KIND = "framed_zero_low8"
FRAMED_SSE_TRANSFER_KIND = "transfer_framed_sse_vector"
FRAMED_SSE_READ_LIMIT = 32
FRAMED_SCALAR_KIND = "framed_scalar_leaf"
SCALAR_SUBTRACT_KIND = "subtract_scalar_dwords"
STACK_COMPARE_CONDITIONS = {
    0x92: "setb", 0x93: "setae", 0x94: "sete", 0x95: "setne",
    0x96: "setbe", 0x97: "seta", 0x9c: "setl", 0x9d: "setge",
    0x9e: "setle", 0x9f: "setg",
}

STATE_LEAF_KINDS = {"atomic_increment_field", "test_field_zero"}
IMMEDIATE_STORE_KINDS = {"store_immediate_field", "store_immediate_return_receiver", "store_immediate_stack_pointer"}
POINTER_KINDS = {"field_address", "dereference_stack_pointer", "dereference_field_pointer"}
SUBTRACT_SHIFT_KINDS = {"subtract_shift_stack", "subtract_shift_fields"}
BYTE_RESULT_KINDS = {"constant_low8", "zero_low8", "field_low8", FRAME_ZERO_LOW8_KIND}
FIELD_TYPES = {
    "field_low8": ("std::uint8_t", 1),
    "field": ("std::uint32_t", 4),
    "field_unsigned8": ("std::uint8_t", 1),
    "field_unsigned16": ("std::uint16_t", 2),
    "field_signed8": ("std::int8_t", 1),
    "field_signed16": ("std::int16_t", 2),
}
EXTENDING_LOADS = {
    0xb6: "field_unsigned8",
    0xb7: "field_unsigned16",
    0xbe: "field_signed8",
    0xbf: "field_signed16",
}


def decode_plain_source_leaf(code):
    if code.startswith(b"\xc3"):
        return "empty", 0, code[:1]
    if code.startswith((b"\x31\xc0\xc3", b"\x33\xc0\xc3")):
        return "zero", 0, code[:3]
    if code.startswith((b"\x8b\xc1\xc3", b"\x89\xc8\xc3")):
        return "return_ecx", 0, code[:3]
    if code.startswith(b"\x8b\x44\x24\x04\xc3"):
        return "return_stack_argument", 0, code[:5]
    if len(code) >= 3 and code[2] == 0xc3:
        if code[0] == 0xb0:
            return "constant_low8", code[1], code[:3]
        if code[:2] in (b"\x30\xc0", b"\x32\xc0"):
            return "zero_low8", 0, code[:3]
    if code.startswith(b"\x8a\x01\xc3"):
        return "field_low8", 0, code[:3]
    if len(code) >= 4 and code[:2] == b"\x8a\x41" and code[3] == 0xc3:
        return "field_low8", struct.unpack_from("<b", code, 2)[0], code[:4]
    if len(code) >= 7 and code[:2] == b"\x8a\x81" and code[6] == 0xc3:
        return "field_low8", struct.unpack_from("<i", code, 2)[0], code[:7]
    if len(code) >= 4 and code[0] == 0x0f and code[1] in EXTENDING_LOADS:
        kind = EXTENDING_LOADS[code[1]]
        if code[2:4] == b"\x01\xc3":
            return kind, 0, code[:4]
        if len(code) >= 5 and code[2] == 0x41 and code[4] == 0xc3:
            return kind, struct.unpack_from("<b", code, 3)[0], code[:5]
        if len(code) >= 8 and code[2] == 0x81 and code[7] == 0xc3:
            return kind, struct.unpack_from("<i", code, 3)[0], code[:8]
    return decode_leaf(code)


def decode_base_displacement(code, position, opcode, base):
    if len(code) < position + 2 or code[position] != opcode:
        return None
    width = {base: 0, 0x40 | base: 1, 0x80 | base: 4}.get(code[position + 1])
    if width is None or len(code) < position + 2 + width:
        return None
    end = position + 2 + width
    return int.from_bytes(code[position + 2:end], "little", signed=True), end


def decode_subtract_shift_leaf(code):
    # mov eax, [esp+8]; sub eax, [esp+4] or the equivalent two ECX-based loads.
    if code.startswith(b"\x8b\x44\x24\x08\x2b\x44\x24\x04"):
        kind = "subtract_shift_stack"
        operands = {"minuend": 8, "subtrahend": 4}
        position = 8
    else:
        first = decode_base_displacement(code, 0, 0x8b, 1)
        if first is None:
            return None
        minuend, position = first
        second = decode_base_displacement(code, position, 0x2b, 1)
        if second is None:
            return None
        subtrahend, position = second
        kind = "subtract_shift_fields"
        operands = {"minuend": minuend, "subtrahend": subtrahend}
    if code.startswith(b"\xd1\xf8\xc3", position):
        shift, end = 1, position + 3
    elif (len(code) >= position + 4 and code.startswith(b"\xc1\xf8", position)
          and 2 <= code[position + 2] <= 31 and code[position + 3] == 0xc3):
        shift, end = code[position + 2], position + 4
    else:
        return None
    operands["shift"] = shift
    return kind, operands, code[:end], 0


def decode_stack_load(code, destination=0, opcode=0x8b):
    prefix = bytes((opcode, 0x44 | (destination << 3), 0x24))
    if code.startswith(prefix) and len(code) >= 4 and 4 <= code[3] <= 124 and code[3] % 4 == 0:
        return code[3], 4
    return None


def decode_near_return(code, offset, stack_argument=0):
    if code.startswith(b"\xc3", offset):
        return offset + 1, 0
    if len(code) >= offset + 3 and code[offset] == 0xc2:
        cleanup = int.from_bytes(code[offset + 1:offset + 3], "little")
        if cleanup <= 128 and cleanup % 4 == 0 and (cleanup == 0 or cleanup >= stack_argument):
            return offset + 3, cleanup
    return None


def decode_framed_sse_transfer_leaf(code):
    if not code.startswith(REALIGNED_FRAME):
        return None
    position = len(REALIGNED_FRAME)
    if code.startswith(REALIGNED_FRAME_ARGUMENT, position):
        position += len(REALIGNED_FRAME_ARGUMENT)
        if code.startswith(b"\x0f\x28\x00\x0f", position):
            operation = "store"
            field = decode_base_displacement(code, position + 4, 0x29, 1)
        elif code.startswith(b"\x0f", position):
            operation = "load"
            field = decode_base_displacement(code, position + 1, 0x28, 1)
        else:
            return None
        if field is None:
            return None
        offset, position = field
        if offset % 16:
            return None
        if operation == "load":
            if not code.startswith(b"\x0f\x29\x00", position):
                return None
            position += 3
    elif code.startswith(b"\xf3\x0f", position):
        operation = "broadcast"
        field = decode_base_displacement(code, position + 2, 0x10, 1)
        if field is None:
            return None
        offset, position = field
        suffix = REALIGNED_FRAME_ARGUMENT + b"\x0f\xc6\xc0\x00\x0f\x29\x00"
        if not code.startswith(suffix, position):
            return None
        position += len(suffix)
    else:
        return None
    if not code.startswith(REALIGNED_FRAME_RETURN, position):
        return None
    end = position + len(REALIGNED_FRAME_RETURN)
    return FRAMED_SSE_TRANSFER_KIND, {"operation": operation, "offset": offset}, code[:end], 4


def decode_framed_scalar_leaf(code):
    if not code.startswith((b"\x55\x8b\xec", b"\x55\x89\xe5")):
        return None
    position = 3
    args = []
    operand = {"mode": "empty"}
    if code[position:position + 2] in (b"\x31\xc0", b"\x33\xc0"):
        position += 2
        operand["mode"] = "zero"
    elif code.startswith(b"\xb8", position) and len(code) >= position + 5:
        operand = dict(mode="constant", value=int.from_bytes(code[position + 1:position + 5], "little"))
        position += 5
    else:
        load = decode_base_displacement(code, position, 0x8b, 5)
        if load is not None:
            field, position = load
            args = [field - 4]
            operand["mode"] = "argument"
            indirect = decode_base_displacement(code, position, 0x8b, 0)
            second = decode_base_displacement(code, position, 0x8b, 13)
            if indirect is not None:
                operand["offset"], position = indirect
                operand["mode"] = "load"
            elif second is not None:
                source, position = second
                store = decode_base_displacement(code, position, 0x89, 8)
                if store is None or source == field:
                    return None
                operand["offset"], position = store
                args.append(source - 4)
                operand["mode"] = "store"
    if code[position:position + 1] not in (b"\x5d", b"\xc9"):
        return None
    if any(not 4 <= slot <= 124 or slot % 4 for slot in args):
        return None
    ret = decode_near_return(code, position + 1, max(args, default=0))
    if ret is None:
        return None
    length, cleanup = ret
    operand["slots"] = args
    return FRAMED_SCALAR_KIND, operand, code[:length], cleanup


def decode_scalar_subtract_leaf(code):
    first = decode_stack_load(code)
    receiver = False
    if first is None:
        field = decode_base_displacement(code, 0, 0x8b, 1)
        if field is None:
            return None
        left, end = field
        right = decode_base_displacement(code, end, 0x2b, 1)
        if right is None:
            return None
        field, end = right
        operand = dict(mode="receiver_fields", slots=[], fields=[left, field])
        receiver = True
    else:
        first_slot, position = first
        right = decode_stack_load(code[position:], opcode=0x2b)
        receiver_store = decode_base_displacement(code, position, 0x29, 1)
        if right is not None:
            slot, width = right
            end = position + width
            operand = dict(mode="stack", slots=[first_slot, slot], fields=[])
        elif receiver_store is not None:
            offset, end = receiver_store
            operand = dict(mode="receiver_store", slots=[first_slot], fields=[offset])
            receiver = True
        else:
            right = decode_stack_load(code[position:], destination=1)
            if right is None:
                return None
            slot, width = right
            stack_store = decode_base_displacement(code, position + width, 0x29, 8)
            if stack_store is None or slot == first_slot:
                return None
            offset, end = stack_store
            operand = dict(mode="stack_store", slots=[first_slot, slot], fields=[offset])
    ret = decode_near_return(code, end, max(operand["slots"], default=0))
    if ret is None or (operand["mode"] == "receiver_store" and not ret[1]):
        return None
    length, cleanup = ret
    operand["receiver"] = receiver
    return SCALAR_SUBTRACT_KIND, operand, code[:length], cleanup


def decode_receiver_fields_init_leaf(code):
    if not code.startswith((b"\x8b\xc1", b"\x89\xc8")):
        return None
    position, ecx, slot = 2, "receiver", 0
    if code[position:position + 2] in (b"\x33\xc9", b"\x31\xc9"):
        ecx, position = "zero", position + 2
    elif len(code) >= position + 4 and code.startswith(b"\x8b\x4c\x24", position):
        slot = code[position + 3]
        if not 4 <= slot <= 124 or slot % 4:
            return None
        ecx, position = "stack", position + 4

    stores = []
    while position < len(code) and len(stores) < 5:
        opcode = code[position]
        if opcode == 0xc7:
            decoded = decode_base_displacement(code, position, opcode, 0)
            if decoded is None:
                return None
            offset, position = decoded
            if len(code) < position + 4:
                return None
            value = int.from_bytes(code[position:position + 4], "little")
            stores.append({"offset": offset, "width": 4, "immediate": value})
            position += 4
        elif (opcode == 0x89 and ecx != "receiver") or (opcode == 0x88 and ecx == "zero"):
            decoded = decode_base_displacement(code, position, opcode, 0x08)
            if decoded is None:
                return None
            offset, position = decoded
            stores.append({"offset": offset, "width": 4 if opcode == 0x89 else 1})
        else:
            break

    tail = decode_near_return(code, position, slot)
    if len(stores) < 2 or tail is None or bool(tail[1]) != bool(slot):
        return None
    length, cleanup = tail
    operand = {"ecx": ecx, "stack_slot": slot, "stores": stores}
    return RECEIVER_FIELDS_INIT_KIND, operand, code[:length], cleanup


def decode_receiver_argument_init_leaf(code):
    first = decode_stack_load(code, destination=2)
    if first is None or code[4:6] not in (b"\x8b\xc1", b"\x89\xc8"):
        return None
    slot, position = first[0], 6
    operations = [{"load": 2, "slot": slot}]
    origins = {2: slot}
    next_mask = {}
    used_slots, stores = set(), set()
    while position < len(code) and len(operations) < 18:
        if code[position] == 0xc2:
            break
        if code[position] == 0x8b:
            destination = 1 if code[position + 1:position + 2] == b"\x4c" else 2
            load = decode_stack_load(code[position:], destination=destination)
            if load is None:
                return None
            slot, width = load
            origins[destination] = slot
            next_mask.pop(destination, None)
            operations.append({"load": destination, "slot": slot})
            position += width
            continue
        if code[position:position + 2] in (b"\x33\xc9", b"\x31\xc9"):
            origins[1] = 0
            next_mask.pop(1, None)
            operations.append({"zero": 1})
            position += 2
            continue
        if code.startswith(b"\x81\xc9", position) and position + 6 <= len(code) and origins.get(1):
            mask = int.from_bytes(code[position + 2:position + 6], "little")
            next_mask[1] = next_mask.get(1, 0) | mask
            operations.append({"or": 1, "mask": mask})
            position += 6
            continue
        if code[position] == 0xc7:
            store = decode_base_displacement(code, position, 0xc7, 0)
            if store is None or store[1] + 4 > len(code):
                return None
            offset, position = store
            value = int.from_bytes(code[position:position + 4], "little")
            operations.append({"store": offset, "immediate": value})
            position += 4
        elif code[position] == 0x89:
            source = 1 if len(code) > position + 1 and code[position + 1] & 0x38 == 8 else 2
            store = decode_base_displacement(code, position, 0x89, source << 3)
            if store is None or source not in origins:
                return None
            offset, position = store
            slot = origins[source]
            if slot:
                used_slots.add(slot)
            operations.append({"store": offset, "source": source, "slot": slot, "mask": next_mask.get(source, 0)})
        else:
            return None
        if offset < -0x4000 or offset > 0x4000 or offset % 4 or offset in stores:
            return None
        stores.add(offset)

    arguments = {op["slot"] for op in operations if "load" in op}
    tail = decode_near_return(code, position, max(arguments))
    if tail is None or tail[1] != max(arguments) or len(arguments) < 3 or arguments != used_slots:
        return None
    length, cleanup = tail
    return ARGUMENT_INIT_KIND, {"operations": operations}, code[:length], cleanup


def decode_immediate_store_leaf(code):
    stack_load = decode_stack_load(code)
    if stack_load is not None:
        stack_argument, position = stack_load
        kind, base = "store_immediate_stack_pointer", 0
    elif code.startswith((b"\x8b\xc1", b"\x89\xc8")):
        stack_argument, position = 0, 2
        kind, base = "store_immediate_return_receiver", 0
    else:
        stack_argument, position = 0, 0
        kind, base = "store_immediate_field", 1
    if len(code) <= position:
        return None
    opcode = code[position]
    width = {0xc6: 1, 0xc7: 4}.get(opcode)
    if width is None:
        return None
    memory = decode_base_displacement(code, position, opcode, base)
    if memory is None:
        return None
    displacement, immediate = memory
    ret = decode_near_return(code, immediate + width, stack_argument)
    if ret is None:
        return None
    end, cleanup = ret
    operand = {"offset": displacement, "width": width, "value": int.from_bytes(code[immediate:immediate + width], "little")}
    if stack_argument:
        operand["stack_argument"] = stack_argument
    return kind, operand, code[:end], cleanup


def decode_pointer_leaf(code):
    if code.startswith(b"\x8d"):
        first = decode_base_displacement(code, 0, 0x8d, 1)
        kind = "field_address"
    else:
        first = decode_stack_load(code)
        if first is None:
            first = decode_base_displacement(code, 0, 0x8b, 1)
            kind = "dereference_field_pointer"
        else:
            kind = "dereference_stack_pointer"
    if first is None:
        return None
    displacement, end = first
    operands = {"source": displacement}
    if kind != "field_address":
        second = decode_base_displacement(code, end, 0x8b, 0)
        if second is None:
            return None
        operands["target"], end = second
    ret = decode_near_return(code, end, displacement if kind == "dereference_stack_pointer" else 0)
    if ret is None:
        return None
    end, cleanup = ret
    return kind, operands, code[:end], cleanup


def decode_narrow_pointer_load_leaf(code):
    stack = decode_stack_load(code)
    first = stack or decode_base_displacement(code, 0, 0x8b, 1)
    if first is None:
        return None
    source, position = first
    offsets = [] if stack else [source]
    for _ in range(3):
        pointer = decode_base_displacement(code, position, 0x8b, 0)
        if pointer is None:
            break
        displacement, position = pointer
        offsets.append(displacement)

    mode, width = "partial", 1
    load = decode_base_displacement(code, position, 0x8a, 0)
    if load is None and code[position:position + 1] == b"\x0f" and len(code) > position + 1:
        extension = {0xb6: ("zero", 1), 0xb7: ("zero", 2),
                     0xbe: ("sign", 1), 0xbf: ("sign", 2)}.get(code[position + 1])
        if extension is not None:
            mode, width = extension
            load = decode_base_displacement(code, position + 1, code[position + 1], 0)
    if load is None:
        return None
    field, end = load
    slot = source if stack else 0
    ret = decode_near_return(code, end, slot)
    if ret is None:
        return None
    length, cleanup = ret
    operand = dict(mode=mode, width=width, offsets=offsets, field=field, stack_slot=slot)
    return NARROW_POINTER_LOAD_KIND, operand, code[:length], cleanup


def decode_state_leaf(code):
    # Zero the result, compare an ECX-relative dword with zero, then set AL.
    if code.startswith((b"\x31\xc0", b"\x33\xc0")):
        memory = decode_base_displacement(code, 2, 0x39, 1)
        if memory is not None:
            offset, end = memory
            condition = {b"\x0f\x94\xc0": "equal", b"\x0f\x95\xc0": "not_equal"}.get(code[end:end + 3])
            ret = decode_near_return(code, end + 3) if condition is not None else None
            if ret is not None:
                length, cleanup = ret
                operand = {"offset": offset, "condition": condition}
                return "test_field_zero", operand, code[:length], cleanup

    # Optional ADD ECX, then MOV EAX,1; LOCK XADD [ECX],EAX; INC EAX.
    offset, start = 0, 0
    if len(code) >= 2 and code[1] == 0xc1:
        width = {0x83: 1, 0x81: 4}.get(code[0])
        if width is not None:
            start = 2 + width
            offset = int.from_bytes(code[2:start], "little", signed=True)
            if offset % 4 or (width == 4 and -128 <= offset <= 127):
                return None
    if code.startswith(b"\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x01\x40", start):
        ret = decode_near_return(code, start + 10)
        if ret is not None:
            length, cleanup = ret
            operand = {"offset": offset, "adjusted": start != 0}
            return "atomic_increment_field", operand, code[:length], cleanup
    return None


def decode_stack_compare_leaf(code):
    left = decode_stack_load(code)
    if left is None or not code.startswith(b"\x8b\x08\x8b\x54\x24", 4) or len(code) < 17:
        return None
    left_slot = left[0]
    right_slot = code[9]
    if right_slot == left_slot or not 4 <= right_slot <= 124 or right_slot % 4:
        return None
    operand = {"left_slot": left_slot, "right_slot": right_slot}
    if code.startswith(b"\x3b\x0a\x1b\xc0\xf7\xd8", 10):
        operand.update(condition="setb", encoding="sbb_neg")
        ret_offset = 16
    elif (len(code) >= 18 and code[10] in (0x31, 0x33)
          and code[11:15] == b"\xc0\x3b\x0a\x0f" and code[16] == 0xc0):
        condition = STACK_COMPARE_CONDITIONS.get(code[15])
        if condition is None:
            return None
        operand.update(condition=condition, encoding="setcc", zero_opcode=code[10])
        ret_offset = 17
    else:
        return None
    ret = decode_near_return(code, ret_offset, max(left_slot, right_slot))
    if ret is None:
        return None
    length, cleanup = ret
    return STACK_COMPARE_KIND, operand, code[:length], cleanup


def decode_inline_descriptor_leaf(code):
    if not code.startswith(b"\x8b\x54\x24\x04") or code[4:6] not in (b"\x8b\xc1", b"\x89\xc8"):
        return None
    location = decode_base_displacement(code, 6, 0x8d, 0x08)
    if location is None:
        return None
    displacement, position = location
    if not code.startswith(b"\x89\x08\x89\x50\x04\xc7\x40\x08", position):
        return None
    immediate = position + 8
    end = immediate + 4
    if not code.startswith(b"\xc2\x04\x00", end):
        return None
    tag = int.from_bytes(code[immediate:end], "little")
    if not tag & 0x80000000:
        return None
    return INLINE_DESCRIPTOR_KIND, {"displacement": displacement, "tag": tag}, code[:end + 3], 4


def decode_interleaved_pair_leaf(code):
    if not code.startswith(b"\x8b\x44\x24\x04"):
        return None
    # Both load/store pairs must remain interleaved. The stores can alias their source buffer.
    operations = ((0x8b, 0x10), (0x89, 0x11), (0x8b, 0x00), (0x89, 0x01))
    offsets = []
    position = 4
    for opcode, base in operations:
        decoded = decode_base_displacement(code, position, opcode, base)
        if decoded is None:
            return None
        offset, position = decoded
        offsets.append(offset)
    first_source, first_target, second_source, second_target = offsets
    if (abs(first_source - second_source) < 4 or abs(first_target - second_target) < 4
            or not code.startswith(b"\xc2\x04\x00", position)):
        return None
    operands = {"source_offsets": [first_source, second_source], "target_offsets": [first_target, second_target]}
    return INTERLEAVED_PAIR_KIND, operands, code[:position + 3], 4


def decode_pair_store_leaf(code):
    if code.startswith(b"\x8b\x54\x24\x08\x8b\xc1\x8b\x4c\x24\x04"):
        reversed_arguments = False
    elif code.startswith(b"\x8b\x54\x24\x04\x8b\xc1\x8b\x4c\x24\x08"):
        reversed_arguments = True
    else:
        return None
    first = decode_base_displacement(code, 10, 0x89, 0x08)
    if first is None:
        return None
    offset_a, position = first
    second = decode_base_displacement(code, position, 0x89, 0x10)
    if second is None:
        return None
    offset_b, position = second
    if abs(offset_a - offset_b) < 4 or not code.startswith(b"\xc2\x08\x00", position):
        return None
    operands = {"first": offset_a, "second": offset_b}
    if reversed_arguments:
        operands["reversed_arguments"] = True
    return PAIR_STORE_KIND, operands, code[:position + 3], 8


def decode_indexed_address_leaf(code):
    index = decode_stack_load(code)
    if index is None:
        return None
    slot, position = index
    start = position
    base_load = decode_base_displacement(code, position, 0x8b, 0x09)
    if base_load is not None:
        field, position = base_load
    else:
        field = None
    multiplier = 1
    if len(code) >= position + 3 and code[position:position + 2] == b"\x8d\x04" and code[position + 2] & 0x3f == 0:
        multiplier += 1 << (code[position + 2] >> 6)
        position += 3
    elif code[position:position + 2] in (b"\x69\xc0", b"\x6b\xc0"):
        width = 4 if code[position] == 0x69 else 1
        if len(code) < position + 2 + width:
            return None
        multiplier = int.from_bytes(code[position + 2:position + 2 + width], "little", signed=True)
        position += 2 + width
    if code.startswith(b"\xd1\xe0", position):
        multiplier *= 2
        position += 2
    elif (len(code) >= position + 3 and code.startswith(b"\xc1\xe0", position)
          and 1 <= code[position + 2] <= 31):
        multiplier <<= code[position + 2]
        position += 3
    add = decode_base_displacement(code, position, 0x03, 1)
    if add is not None and base_load is None:
        field, position = add
    elif len(code) >= position + 3 and code[position:position + 2] == b"\x8d\x04" and code[position + 2] & 0x3f == 1:
        multiplier <<= code[position + 2] >> 6
        position += 3
    else:
        return None
    ret = decode_near_return(code, position, slot)
    if ret is None or ret[1] == 0:
        return None
    length, cleanup = ret
    operand = {"index_slot": slot, "multiplier": multiplier & 0xffffffff, "field": field,
               "address_instructions": code[start:position].hex()}
    return INDEXED_ADDRESS_KIND, operand, code[:length], cleanup


def decode_leaf_sib(code, position):
    """Decode a SIB operand using only EAX, ECX and EDX."""
    if len(code) < position + 3:
        return None
    modrm, sib = code[position + 1:position + 3]
    mode, destination = modrm >> 6, (modrm >> 3) & 7
    base, index = sib & 7, (sib >> 3) & 7
    if mode == 3 or modrm & 7 != 4 or destination > 2 or index > 2:
        return None
    if mode == 0 and base == 5:
        base, width = None, 4
    elif base <= 2:
        width = (0, 1, 4)[mode]
    else:
        return None
    end = position + 3 + width
    if len(code) < end:
        return None
    displacement = int.from_bytes(code[position + 3:end], "little", signed=True)
    return destination, base, index, 1 << (sib >> 6), displacement, end


def decode_indexed_receiver_leaf(code):
    """Prove the final address is receiver + index * stride + displacement."""
    receiver = (0, 1, 0)
    stack_index = (1, 0, 0)
    zero = (0, 0, 0)
    registers = {1: receiver}
    fields = []
    first = decode_stack_load(code)
    if first is not None:
        slot, position = first
        registers[0] = stack_index
    else:
        first = decode_base_displacement(code, 0, 0x8b, 1)
        if first is None:
            return None
        field, position = first
        index = decode_stack_load(code[position:], destination=1)
        if index is None:
            return None
        slot, width = index
        position += width
        fields.append(field)
        registers = {0: receiver, 1: stack_index}

    for _ in range(6):
        if len(code) < position + 2:
            return None
        opcode, modrm = code[position:position + 2]
        sib = decode_leaf_sib(code, position) if opcode in (0x8b, 0x8d) else None
        if sib is not None:
            destination, base, index, scale, displacement, end = sib
            left = zero if base is None else registers.get(base)
            right = registers.get(index)
            if left is None or right is None:
                return None
            stride, coefficient, constant = (a + scale * b for a, b in zip(left, right))
            ret = decode_near_return(code, end, slot) if destination == 0 else None
            if ret is not None and ret[1] and coefficient == 1 and stride & 0xffffffff:
                length, cleanup = ret
                operand = dict(index_slot=slot, fields=fields, stride=stride & 0xffffffff,
                               displacement=(constant + displacement) & 0xffffffff,
                               load=opcode == 0x8b)
                return INDEXED_RECEIVER_KIND, operand, code[:length], cleanup
            if opcode != 0x8d or destination == 1:
                return None
            registers[destination] = (stride, coefficient, constant + displacement)
            position = end
            continue
        if opcode == 0x8b and modrm >> 6 != 3:
            source, destination = modrm & 7, (modrm >> 3) & 7
            field = decode_base_displacement(code, position, opcode, modrm & 0x3f)
            if (field is None or destination > 2 or registers.get(source) != receiver
                    or len(fields) >= 2):
                return None
            displacement, position = field
            fields.append(displacement)
            registers = {key: value for key, value in registers.items() if value[1] == 0}
            registers[destination] = receiver
            continue
        destination, source = (modrm >> 3) & 7, modrm & 7
        if modrm >> 6 != 3:
            return None
        if opcode in (0x89, 0x29):
            destination, source = source, destination
        if opcode in (0x8b, 0x89, 0x2b, 0x29) and destination in (0, 2) and source in registers:
            value = registers[source]
            if opcode in (0x2b, 0x29):
                if destination not in registers:
                    return None
                value = tuple(a - b for a, b in zip(registers[destination], value))
            registers[destination] = value
            position += 2
            continue
        if opcode in (0xd1, 0xc1) and modrm in (0xe0, 0xe2) and source in registers:
            end = position + (2 if opcode == 0xd1 else 3)
            if len(code) < end:
                return None
            shift = 1 if opcode == 0xd1 else code[end - 1] & 31
            registers[source] = tuple(value << shift for value in registers[source])
            position = end
            continue
        if opcode in (0x69, 0x6b) and destination in (0, 2) and source in registers:
            end = position + (6 if opcode == 0x69 else 3)
            if len(code) < end:
                return None
            immediate = int.from_bytes(code[position + 2:end], "little", signed=True)
            registers[destination] = tuple(value * immediate for value in registers[source])
            position = end
            continue
        return None
    return None


def decode_unsigned_remainder_leaf(code):
    load = decode_stack_load(code)
    if load is None:
        return None
    dividend, position = load
    dereference = decode_base_displacement(code, position, 0x8b, 0)
    if dereference is None:
        field = None
    else:
        field, position = dereference
    if (len(code) < position + 9 or code[position:position + 2] not in (b"\x31\xd2", b"\x33\xd2")
        or code[position + 2:position + 5] != b"\xf7\x74\x24"
        or code[position + 6:position + 8] not in (b"\x8b\xc2", b"\x89\xd0")):
        return None
    divisor = code[position + 5]
    if not 4 <= divisor <= 124 or divisor % 4 or divisor == dividend:
        return None
    ret = decode_near_return(code, position + 8, max(dividend, divisor))
    if ret is None:
        return None
    length, cleanup = ret
    operand = {"dividend_slot": dividend, "divisor_slot": divisor, "field": field,
               "remainder_instructions": code[4:position + 8].hex(), "div_offset": position + 2}
    return STACK_REMAINDER_KIND, operand, code[:length], cleanup


def decode_stack_boolean_leaf(code):
    cleared, stored = None, None
    if code.startswith((b"\x33\xc0", b"\x31\xc0")):
        arg = decode_stack_load(code[2:], opcode=0x38)
        if arg is None:
            return None
        slot, position = arg[0], arg[1] + 2
        clear = decode_base_displacement(code, position, 0xc7, 1)
        if clear is not None:
            cleared, position = clear
            if not code.startswith(b"\x00" * 4, position):
                return None
            position += 4
        if not code.startswith(b"\x0f\x95\xc0", position):
            return None
        position += 3
        store = decode_base_displacement(code, position, 0x89, 1)
        if store is not None:
            stored, position = store
            base, step = 0, 1
        elif cleared is None and code.startswith(b"\x8d\x04", position) and position + 7 <= len(code):
            sib = code[position + 2]
            if sib & 0x3f != 5:
                return None
            step = 1 << (sib >> 6)
            base = int.from_bytes(code[position + 3:position + 7], "little")
            position += 7
        else:
            return None
    else:
        arg = decode_stack_load(code, opcode=0x8a)
        if arg is None:
            return None
        slot, position = arg
        if (not code.startswith(b"\xf6\xd8\x1b\xc0\x83\xe0", position)
                or code[position + 7:position + 9] != b"\x83\xc0"
                or position + 10 > len(code)):
            return None
        step = int.from_bytes(code[position + 6:position + 7], "little", signed=True)
        base = int.from_bytes(code[position + 9:position + 10], "little", signed=True)
        position += 10
    tail = decode_near_return(code, position, slot)
    if tail is None or (stored is not None and not tail[1]):
        return None
    size, cleanup = tail
    operand = dict(slot=slot, receiver=stored is not None, cleared=cleared, stored=stored, base=base, step=step)
    return STACK_BOOL_KIND, operand, code[:size], cleanup


def decode_ordered_stack_receiver_leaf(code):
    position = 0
    operations, origins, pending = [], {}, set()
    offsets, slots = set(), set()
    load_after_store = False
    while len(operations) < 16 and position + 2 <= len(code):
        if code[position] == 0x8b:
            register = (code[position + 1] >> 3) & 7
            load = decode_stack_load(code[position:], destination=register) if register in (0, 2) else None
            if load is None or register in pending:
                return None
            slot, width = load
            operations.append({"load": register, "slot": slot})
            origins[register] = slot
            pending.add(register)
            slots.add(slot)
            load_after_store |= bool(offsets)
            position += width
        elif code[position] == 0x89:
            register = (code[position + 1] >> 3) & 7
            if register not in origins:
                return None
            store = decode_base_displacement(code, position, 0x89, (register << 3) | 1)
            if store is None:
                return None
            offset, position = store
            if offset in offsets or not -0x4000 <= offset <= 0x4000:
                return None
            offsets.add(offset)
            pending.discard(register)
            operations.append({"store": offset, "register": register, "slot": origins[register]})
        else:
            break
    if not load_after_store or len(slots) < 2 or 0 not in origins or pending:
        return None
    tail = decode_near_return(code, position, max(slots))
    if tail is None or not tail[1]:
        return None
    size, cleanup = tail
    return ORDERED_STACK_RECEIVER_KIND, dict(operations=operations, return_slot=origins[0]), code[:size], cleanup


def decode_stack_dword_copy_leaf(code):
    # Load the volatile registers before any store, even when the destination aliases the stack.
    loads = {}
    position = 0
    while len(code) >= position + 4:
        register = (code[position + 1] >> 3) & 7
        if register > 2:
            break
        load = decode_stack_load(code[position:], destination=register)
        if load is None:
            break
        slot, width = load
        if register in loads or slot in loads.values():
            return None
        loads[register] = slot
        position += width
    if len(loads) < 2 or 0 not in loads:
        return None

    stores = []
    base = None
    while len(code) >= position + 2 and code[position] == 0x89:
        modrm = code[position + 1]
        receiver, source = modrm & 7, (modrm >> 3) & 7
        if (len(stores) == 2 or receiver not in (0, 1) or source not in loads or receiver == source
                or (base is not None and receiver != base)):
            return None
        decoded = decode_base_displacement(code, position, 0x89, (source << 3) | receiver)
        if decoded is None:
            return None
        offset, position = decoded
        base = receiver
        stores.append((source, offset))
    if not stores:
        return None

    tail = decode_near_return(code, position, max(loads.values()))
    if tail is None:
        return None
    length, cleanup = tail
    receiver_arg = base == 1 and 1 not in loads
    if receiver_arg and not cleanup:
        return None  # No ECX-plus-stack caller-cleanup bridge in the source emitter.
    operand = {"loads": list(loads.items()), "stores": stores, "base": base, "receiver": receiver_arg}
    return STACK_DWORD_COPY_KIND, operand, code[:length], cleanup


def decode_stack_transfer_leaf(code):
    if code.startswith(b"\x8a\x44\x24") and len(code) >= 4:
        source,position,width=code[3],4,1
        store=decode_base_displacement(code,position,0x88,1)
    elif code.startswith(b"\xf3\x0f\x10\x44\x24") and len(code) >= 8:
        source,position,width=code[5],6,4
        store=decode_base_displacement(code,position+2,0x11,1) if code[position:position+2]==b"\xf3\x0f" else None
    else:
        return None
    if store is None or not 4 <= source <= 124 or source % 4:
        return None
    displacement,end=store
    ret=decode_near_return(code,end,source)
    if ret is None or ret[1]==0:
        return None
    length,cleanup=ret
    operand=dict(source_slot=source,offset=displacement,width=width,transfer=code[:end].hex())
    return STACK_TRANSFER_KIND,operand,code[:length],cleanup


def decode_pointer_publication_leaf(code):
    # First publish the stack pointer, then load through it. Those locations may alias.
    if (not code.startswith(b"\x8b\x44\x24\x04\x89\x41\x0c\x8b\x00\x89\x41\x04\x05")
            or not code.startswith(b"\x89\x41\x08\xc2\x04\x00", 17)):
        return None
    extent = int.from_bytes(code[13:17], "little")
    return POINTER_PUBLICATION_KIND, extent, code[:23], 4


def decode_scalar_add_leaf(code):
    first=decode_stack_load(code)
    if first is None:
        first=decode_base_displacement(code,0,0x8b,1)
        if first is None:
            return None
        field,position=first
        first_slot=0
    else:
        first_slot,position=first
        field=None
    second_slot=0
    constant=None
    if (first_slot and len(code) >= position+6 and code.startswith(b"\x8b\x4c\x24",position)
            and code[position+4:position+6] in (b"\x03\xc1",b"\x01\xc8")):
        second_slot=code[position+3]
        if not 4<=second_slot<=124 or second_slot%4 or second_slot==first_slot:
            return None
        end=position+6
    else:
        if code.startswith(b"\x05",position):
            width,imm=4,position+1
        elif code.startswith(b"\x81\xc0",position):
            width,imm=4,position+2
        elif code.startswith(b"\x83\xc0",position):
            width,imm=1,position+2
        else:
            return None
        end=imm+width
        if len(code)<end:
            return None
        constant=int.from_bytes(code[imm:end],"little",signed=True)
    ret = decode_near_return(code, end, max(first_slot, second_slot))
    if ret is None:
        return None
    length, cleanup = ret
    operand = dict(field=field, first_slot=first_slot, second_slot=second_slot,
                   constant=constant, calculation=code[:end].hex())
    return SCALAR_ADD_KIND,operand,code[:length],cleanup


def decode_register_scale(code, position, register):
    shift = 0xe0 | register
    if code.startswith(bytes((0xd1, shift)), position):
        return 2, position + 2
    if (len(code) >= position + 3 and code.startswith(bytes((0xc1, shift)), position)
            and 1 <= code[position + 2] <= 31):
        return 1 << code[position + 2], position + 3

    if len(code) < position + 2 or code[position + 1] != (0xc0 | register << 3 | register):
        return None
    width = {0x69: 4, 0x6b: 1}.get(code[position])
    immediate = position + 2
    if width is None or len(code) < immediate + width:
        return None
    end = immediate + width
    return int.from_bytes(code[immediate:end], "little", signed=True) & 0xffffffff, end


def decode_stack_pointer_add_leaf(code):
    eax_prefix = b"\x8b\x44\x24"
    ecx_prefix = b"\x8b\x4c\x24"
    if len(code) >= 8 and code.startswith(eax_prefix) and code.startswith(ecx_prefix, 4):
        pointer_slot, index_slot = code[3], code[7]
    elif code.startswith(ecx_prefix) and code.startswith(eax_prefix, 4) and len(code) >= 8:
        pointer_slot, index_slot = code[7], code[3]
    else:
        return None

    if (pointer_slot == index_slot or not all(4 <= slot <= 124 and slot % 4 == 0
                                                for slot in (pointer_slot, index_slot))):
        return None
    scale, position = decode_register_scale(code, 8, 1) or (1, 8)
    store = decode_base_displacement(code, position, 0x01, 8)
    if store is None:
        return None
    offset, end = store
    tail = decode_near_return(code, end, max(pointer_slot, index_slot))
    if tail is None:
        return None
    length, cleanup = tail
    operands = {"pointer_slot": pointer_slot, "index_slot": index_slot, "target_offset": offset,
                "multiplier": scale, "calculation": code[:end].hex()}
    return SCALED_UPDATE_KIND, operands, code[:length], cleanup


def decode_scaled_receiver_add_leaf(code):
    index = decode_stack_load(code)
    if index is None:
        return None
    slot, position = index
    pointer_load = decode_base_displacement(code, position, 0x8b, 9)
    pointer_offset = None
    if pointer_load is not None:
        pointer_offset, position = pointer_load
    scale = decode_register_scale(code, position, 0)
    if scale is None:
        return None
    multiplier, position = scale
    value_offset = None
    if code[position:position + 2] in (b"\x03\xc1", b"\x01\xc8"):
        end = position + 2
    else:
        relative = decode_base_displacement(code, position, 0x03, 1)
        if relative is None:
            return None
        value_offset, end = relative
    tail = decode_near_return(code, end, slot)
    if tail is None or tail[1] == 0:
        return None
    length, cleanup = tail
    operands = {"index_slot": slot, "multiplier": multiplier, "pointer_offset": pointer_offset,
                "value_offset": value_offset}
    return SCALED_RECEIVER_ADD_KIND, operands, code[:length], cleanup


def decode_scaled_update_leaf(code):
    first=decode_stack_load(code)
    if first is None:
        return None
    index_slot,position=first
    if (len(code)>=position+7 and code[position:position+2]==b"\x8d\x0c"
        and code[position+2]&0x3f==5 and code[position+3:position+7]==b"\0"*4):
        multiplier=1 << (code[position+2]>>6)
        position+=7
    elif len(code)>=position+3 and code[position:position+2]==b"\x8d\x0c" and code[position+2]&0x3f==0:
        multiplier=1+(1 << (code[position+2]>>6))
        position+=3
    else:
        return None
    second=decode_stack_load(code[position:])
    if second is None:
        return None
    pointer_slot,width=second
    if pointer_slot==index_slot:
        return None
    position+=width
    for _ in range(3):
        if code[position:position+2] not in (b"\x03\xc9",b"\x01\xc9"):
            break
        multiplier*=2
        position+=2
    if not code.startswith(b"\x01\x08",position):
        return None
    end=position+2
    ret=decode_near_return(code,end,max(index_slot,pointer_slot))
    if ret is None:
        return None
    length,cleanup=ret
    operand=dict(index_slot=index_slot,pointer_slot=pointer_slot,multiplier=multiplier,calculation=code[:end].hex())
    return SCALED_UPDATE_KIND,operand,code[:length],cleanup


def decode_x87_load_leaf(code):
    position = slot = 0
    base = 1  # ECX carries the receiver unless a stack pointer is loaded.
    offsets = []
    stack = decode_stack_load(code)
    if stack is not None:
        slot, position = stack
        base = 0
    scale = 0
    if stack is not None and len(code) >= position + 3 and code[position + 2] & 0x3f == 1:
        # FLD [ECX + EAX*scale + displacement] uses the stack value as an index.
        disp_width = {0x04: 0, 0x44: 1, 0x84: 4}.get(code[position + 1])
        if disp_width is not None and len(code) >= position + 3 + disp_width:
            scale = 1 << (code[position + 2] >> 6)
            end = position + 3 + disp_width
            load = int.from_bytes(code[position + 3:end], "little", signed=True), end
    if not scale:
        for _ in range(3):
            if len(code) <= position + 1 or code[position] != 0x8b:
                break
            destination = (code[position + 1] >> 3) & 7
            if destination > 2:
                return None
            pointer = decode_base_displacement(code, position, 0x8b, (destination << 3) | base)
            if pointer is None:
                return None
            offset, position = pointer
            offsets.append(offset)
            base = destination
        if len(code) <= position:
            return None
        load = decode_base_displacement(code, position, code[position], base)
        if load is None:
            return None
    width = {0xd9: 4, 0xdd: 8}.get(code[position])
    if width is None:
        return None
    field, end = load
    ret = decode_near_return(code, end, slot)
    if ret is None or (scale and ret[1] == 0):
        return None
    length, cleanup = ret
    operand = dict(width=width, stack_slot=slot, scale=scale, offsets=offsets, field=field,
                   instructions=code[:end].hex(), receiver=not slot or bool(scale))
    return X87_LOAD_KIND, operand, code[:length], cleanup


def decode_fixed_stack_store_leaf(code):
    position = 0
    operations = []
    loaded = {}
    store_count = 0
    load_count = 0
    stack_registers = {0x44: 0, 0x4c: 1, 0x54: 2}
    for _ in range(7):
        if position >= len(code):
            return None
        opcode = code[position]
        if (len(code) >= position + 4 and opcode in (0x8a, 0x8b) and code[position + 2] == 0x24
                and code[position + 1] in stack_registers):
            register, slot = stack_registers[code[position + 1]], code[position + 3]
            if not 4 <= slot <= 124 or slot % 4 or load_count == 3:
                return None
            width = 4 if opcode == 0x8b else 1
            operations.append({"load": register, "slot": slot, "width": width})
            loaded[register] = width
            load_count += 1
            position += 4
            continue

        if opcode in (0xa2, 0xa3):
            register, width, address = 0, 4 if opcode == 0xa3 else 1, position + 1
        elif (opcode in (0x88, 0x89) and len(code) >= position + 2
              and code[position + 1] in (0x05, 0x0d, 0x15)):
            register, width, address = (code[position + 1] >> 3) & 7, 4 if opcode == 0x89 else 1, position + 2
        elif code.startswith(b"\xc7\x05", position):
            register, width, address = None, 4, position + 2
        else:
            break

        end = address + 4
        if (store_count == 4 or len(code) < end
                or (register is not None and loaded.get(register, 0) < width)
                or (register is None and (not store_count or code[end:end + 4] != b"\0" * 4))):
            return None
        target = int.from_bytes(code[address:end], "little")
        operations.append({"store": register, "target_va": target, "width": width})
        store_count += 1
        position = end + (4 if register is None else 0)

    if not store_count or not load_count:
        return None
    maximum_slot = max(op["slot"] for op in operations if "load" in op)
    tail = decode_near_return(code, position, maximum_slot)
    if tail is None:
        return None
    length, cleanup = tail
    operands = {"operations": operations, "maximum_slot": maximum_slot}
    return FIXED_STACK_STORE_KIND, operands, code[:length], cleanup


def decode_fixed_address_load_leaf(code):
    if code.startswith(b"\xa1"):
        position, result, width = 1, "eax", 4
    else:
        encoding = {b"\x8b\x05": ("eax", 4), b"\xd9\x05": ("st0", 4), b"\xdd\x05": ("st0", 8)}.get(bytes(code[:2]))
        if encoding is None:
            return None
        result, width = encoding
        position = 2
    ret = decode_near_return(code, position + 4)
    if ret is None:
        return None
    length, cleanup = ret
    target = int.from_bytes(code[position:position + 4], "little")
    operand = dict(target_va=target, result=result, width=width)
    return FIXED_ADDRESS_LOAD_KIND, operand, code[:length], cleanup


def decode_fixed_descriptor_store_leaf(code):
    stack = decode_stack_load(code)
    if stack is None:
        return None
    slot, position = stack
    receiver = decode_base_displacement(code, position, 0x8b, 0x09)
    if receiver is None:
        return None
    state_field, position = receiver
    first_store = decode_base_displacement(code, position, 0xc7, 0)
    if first_store is None:
        return None
    pointer_field, immediate = first_store
    second_store = decode_base_displacement(code, immediate + 4, 0x89, 0x08)
    if second_store is None:
        return None
    value_field, end = second_store
    ret = decode_near_return(code, end, slot)
    if ret is None or not ret[1] or abs(pointer_field - value_field) < 4:
        return None
    target = int.from_bytes(code[immediate:immediate + 4], "little")
    length, cleanup = ret
    operand = dict(target_va=target, width=4, stack_slot=slot, state_field=state_field,
                   pointer_field=pointer_field, value_field=value_field)
    return FIXED_DESCRIPTOR_STORE_KIND, operand, code[:length], cleanup


def decode_conditional_predicate(code):
    position = 0
    stack = decode_stack_load(code)
    receiver = decode_base_displacement(code, 0, 0x8b, 1)
    initial_eax = stack is not None or receiver is not None
    source = None
    if stack is not None:
        slot, position = stack
        source = ("stack", slot)
    elif receiver is not None:
        field, position = receiver
        source = ("receiver", field)

    pair = code[position:position + 2]
    if initial_eax:
        if pair in (b"\x85\xc0", b"\x84\xc0"):
            width = 4 if pair[0] == 0x85 else 1
            return source, initial_eax, "test", width, (1 << (width * 8)) - 1, position + 2
        opcode = code[position:position + 1]
        if opcode in (b"\x3d", b"\x3c", b"\xa9", b"\xa8"):
            width = 4 if opcode in (b"\x3d", b"\xa9") else 1
            size, start = width, position + 1
            operation = "compare" if opcode in (b"\x3d", b"\x3c") else "test"
        elif pair in (b"\x80\xf8", b"\x81\xf8", b"\x83\xf8"):
            width = 1 if pair[0] == 0x80 else 4
            size, start = 4 if pair[0] == 0x81 else 1, position + 2
            operation = "compare"
        else:
            return None
    else:
        if len(pair) != 2:
            return None
        opcode, modrm = pair
        operation, width, size, digit = {
            0x80: ("compare", 1, 1, 7), 0x81: ("compare", 4, 4, 7), 0x83: ("compare", 4, 1, 7),
            0xf6: ("test", 1, 1, 0), 0xf7: ("test", 4, 4, 0),
        }.get(opcode, (None, 0, 0, None))
        if operation is None or (modrm >> 3) & 7 != digit:
            return None
        memory = decode_base_displacement(code, 0, opcode, (digit << 3) | 1)
        if memory is not None:
            field, start = memory
            source = ("receiver", field)
        elif modrm == (0x44 | (digit << 3)) and len(code) >= 4 and code[2] == 0x24:
            slot = code[3]
            if not 4 <= slot <= 124 or slot % 4:
                return None
            source, start = ("stack", slot), 4
        else:
            return None
    end = start + size
    if len(code) < end:
        return None
    constant = int.from_bytes(code[start:end], "little", signed=operation == "compare" and size < width)
    return source, initial_eax, operation, width, constant & ((1 << (width * 8)) - 1), end


def decode_conditional_arm(code, position, slot, initial_eax):
    action, constant = "identity", 0
    pair = code[position:position + 2]
    if code.startswith(b"\xb8", position) and len(code) >= position + 5:
        action = "constant"
        constant = int.from_bytes(code[position + 1:position + 5], "little")
        position += 5
    elif pair in (b"\x31\xc0", b"\x33\xc0"):
        action = "xor_zero"
        position += 2
    elif initial_eax and pair in (b"\x03\xc0", b"\x01\xc0"):
        action = "double"
        position += 2
    elif initial_eax and len(pair) == 2:
        immediate = None
        if pair[0] in (0x05, 0x2d):
            action = "add" if pair[0] == 0x05 else "subtract"
            immediate = position + 1
            width = 4
        elif pair[0] in (0x81, 0x83) and pair[1] in (0xc0, 0xe8):
            action = "add" if pair[1] == 0xc0 else "subtract"
            immediate = position + 2
            width = 4 if pair[0] == 0x81 else 1
        if immediate is not None:
            position = immediate + width
            if len(code) < position:
                return None
            constant = int.from_bytes(code[immediate:position], "little", signed=True) & 0xffffffff
        else:
            lea = decode_base_displacement(code, position, 0x8d, 0)
            if lea is not None:
                action = "address"
                constant, position = lea
    ret = decode_near_return(code, position, slot)
    if ret is None or (action == "identity" and not initial_eax):
        return None
    end, cleanup = ret
    return dict(action=action, constant=constant, return_offset=position), end, cleanup


def decode_conditional_scalar_leaf(code):
    decoded = decode_conditional_predicate(code)
    if decoded is None:
        return None
    source, initial_eax, operation, width, constant, branch = decoded
    opcode = code[branch:branch + 2]
    if len(opcode) != 2:
        return None
    if 0x70 <= opcode[0] <= 0x7f:
        condition, disp_start, end = opcode[0] & 15, branch + 1, branch + 2
    elif opcode[0] == 0x0f and 0x80 <= opcode[1] <= 0x8f and len(code) >= branch + 6:
        condition, disp_start, end = opcode[1] & 15, branch + 2, branch + 6
    else:
        return None
    target = end + int.from_bytes(code[disp_start:end], "little", signed=True)
    if not end < target < len(code):
        return None
    receiver = source[0] == "receiver"
    slot = 0 if receiver else source[1]
    fallthrough = decode_conditional_arm(code, end, slot, initial_eax)
    if fallthrough is None:
        return None
    before, before_end, cleanup = fallthrough
    if target not in (before_end, before["return_offset"]):
        return None
    taken = decode_conditional_arm(code, target, slot, initial_eax)
    if taken is None or taken[2] != cleanup:
        return None
    after, length, _ = taken
    operand = dict(receiver=receiver, displacement=source[1], initial_eax=initial_eax,
                   predicate=operation, width=width, constant=constant, condition=condition,
                   branch_offset=branch, fallthrough_offset=end, taken_offset=target,
                   fallthrough=before, taken=after)
    return CONDITIONAL_SCALAR_KIND, operand, code[:length], cleanup


def decode_null_guarded_pointer_leaf(code):
    first = decode_base_displacement(code, 0, 0x8b, 1)
    if first is None:
        return None
    field, position = first
    offsets, guards = [field], []
    for _ in range(3):
        if not code.startswith(b"\x85\xc0", position):
            break
        condition = position + 2
        if code.startswith(b"\x74", condition) and len(code) >= condition + 2:
            start, end = condition + 1, condition + 2
        elif code.startswith(b"\x0f\x84", condition) and len(code) >= condition + 6:
            start, end = condition + 2, condition + 6
        else:
            return None
        target = end + int.from_bytes(code[start:end], "little", signed=True)
        if not end < target < len(code):
            return None
        guards.append(dict(load_index=len(offsets)-1, test_offset=position, branch_offset=condition,
                           fallthrough_offset=end, taken_offset=target))
        position = end
        indirect = decode_base_displacement(code, position, 0x8b, 0)
        if indirect is None:
            break
        field, position = indirect
        offsets.append(field)
    if not guards or len(offsets) < 2:
        return None
    arm = decode_conditional_arm(code, position, 0, True)
    if arm is None:
        return None
    success, failure_start, cleanup = arm
    if success["action"] not in ("identity", "add", "subtract", "address"):
        return None
    if any(guard["taken_offset"] != failure_start for guard in guards):
        return None
    null_arm = decode_conditional_arm(code, failure_start, 0, False)
    if null_arm is None:
        return None
    failure, length, null_cleanup = null_arm
    if null_cleanup != cleanup or failure["action"] not in ("xor_zero", "constant") or failure["constant"]:
        return None
    operand = dict(offsets=offsets, guards=guards, success=success, failure=failure)
    return NULL_GUARDED_POINTER_KIND, operand, code[:length], cleanup


def decode_repeated_fill_leaf(code):
    count = decode_stack_load(code, destination=1)
    if count is None or not code.startswith(b"\x85\xc9", count[1]):
        return None
    count_slot, position = count
    position += 2
    seed = decode_stack_load(code[position:])
    if seed is None:
        return None
    seed_slot, width = seed
    seed_load = decode_base_displacement(code, position + width, 0x8b, 0)
    if seed_load is None:
        return None
    seed_offset, branch = seed_load
    opcode = code[branch:branch + 2]
    if len(opcode) == 2 and opcode[0] in (0x74, 0x76):
        start, end = branch + 1, branch + 2
    elif opcode in (b"\x0f\x84", b"\x0f\x86") and len(code) >= branch + 6:
        start, end = branch + 2, branch + 6
    else:
        return None
    target = end + int.from_bytes(code[start:end], "little", signed=True)
    if not code.startswith(b"\x57", end):
        return None
    destination = decode_stack_load(code[end + 1:], destination=7)
    if destination is None:
        return None
    biased_slot, width = destination
    dest_slot = biased_slot - 4  # PUSH EDI moves the same stack argument by one dword.
    fill = end + 1 + width
    if dest_slot < 4 or len({count_slot, seed_slot, dest_slot}) != 3 or target != fill + 3:
        return None
    if not code.startswith(b"\xf3\xab\x5f", fill):
        return None
    ret = decode_near_return(code, target, max(count_slot, seed_slot, dest_slot))
    if ret is None:
        return None
    length, cleanup = ret
    operand = dict(count_slot=count_slot, seed_slot=seed_slot, destination_slot=dest_slot,
                   seed_offset=seed_offset, branch_offset=branch, fallthrough_offset=end,
                   taken_offset=target, fill_offset=fill)
    return REPEATED_FILL_KIND, operand, code[:length], cleanup


def decode_receiver_compare_arm(code, position):
    if len(code) >= position + 2 and code[position] in (0x81, 0x83) and code[position + 1] in (0xc1, 0xe9):
        operation = "add" if code[position + 1] == 0xc1 else "subtract"
        width = 4 if code[position] == 0x81 else 1
        end = position + 2 + width
        if len(code) < end:
            return None
        immediate = int.from_bytes(code[position + 2:end], "little", signed=True)
        pointer = decode_base_displacement(code, end, 0x8b, 9)
        if pointer is None:
            return None
        field, end = pointer
        address = decode_base_displacement(code, end, 0x8d, 1)
        if address is None:
            return None
        displacement, end = address
        ret = decode_near_return(code, end)
        if ret is None:
            return None
        length, cleanup = ret
        return dict(action="indirect_address", operation=operation, immediate=immediate,
                    pointer_field=field, address_offset=displacement, return_offset=end), length, cleanup
    scalar = decode_conditional_arm(code, position, 0, True)
    if scalar is None or scalar[0]["action"] not in ("identity", "add", "subtract", "address", "constant", "xor_zero"):
        return None
    return scalar


def decode_receiver_compare_leaf(code):
    left = decode_base_displacement(code, 0, 0x8b, 1)
    if left is None:
        return None
    lhs, position = left
    right = decode_base_displacement(code, position, 0x8b, 17)
    writes_edx = right is not None
    if writes_edx:
        rhs, position = right
        if code[position:position + 2] not in (b"\x3b\xc2", b"\x39\xd0"):
            return None
        position += 2
    else:
        right = decode_base_displacement(code, position, 0x3b, 1)
        if right is None:
            return None
        rhs, position = right
    load_context = decode_base_displacement(code, position, 0x8b, 9)
    if load_context is None:
        return None
    context, branch = load_context
    fields = sorted((lhs, rhs, context))
    if any(right - left < 4 for left, right in zip(fields, fields[1:])):
        return None
    opcode = code[branch:branch + 2]
    if len(opcode) == 2 and opcode[0] in (0x74, 0x75):
        condition, start, end = opcode[0] & 15, branch + 1, branch + 2
    elif opcode in (b"\x0f\x84", b"\x0f\x85") and len(code) >= branch + 6:
        condition, start, end = opcode[1] & 15, branch + 2, branch + 6
    else:
        return None
    target = end + int.from_bytes(code[start:end], "little", signed=True)
    if not end < target < len(code):
        return None
    fallthrough = decode_receiver_compare_arm(code, end)
    if fallthrough is None:
        return None
    before, before_end, cleanup = fallthrough
    if target != before_end:
        return None
    taken = decode_receiver_compare_arm(code, target)
    if taken is None or taken[2] != cleanup:
        return None
    after, length, _ = taken
    if sum(arm["action"] == "indirect_address" for arm in (before, after)) != 1:
        return None
    operand = dict(left_field=lhs, right_field=rhs, context_field=context, writes_edx=writes_edx,
                   condition=condition, branch_offset=branch, fallthrough_offset=end, taken_offset=target,
                   fallthrough=before, taken=after)
    return RECEIVER_COMPARE_KIND, operand, code[:length], cleanup


def decode_receiver_masked_load_leaf(code):
    load = decode_base_displacement(code, 0, 0x8b, 1)
    if load is None:
        return None
    field, position = load
    shift = 0
    if code.startswith(b"\xd1\xe8", position):
        shift, position = 1, position + 2
    elif code.startswith(b"\xc1\xe8", position):
        operand = code[position + 2:position + 3]
        if not operand or not 1 <= operand[0] <= 31:
            return None
        shift, position = operand[0], position + 3
    if code.startswith(b"\x83\xe0", position) and position + 3 < len(code):
        mask, position = code[position + 2], position + 3
        if mask >= 128:
            return None
    elif code.startswith(b"\x25", position) and position + 5 < len(code):
        mask = int.from_bytes(code[position + 1:position + 5], "little")
        position += 5
    else:
        return None
    if mask == 0 or not code.startswith(b"\xc3", position):
        return None
    return RECEIVER_MASKED_LOAD_KIND, dict(field=field, shift=shift, mask=mask), code[:position + 1], 0


def decode_receiver_dirty_state_leaf(code):
    if not code.startswith(b"\xb8") or len(code) < 18:
        return None
    state = int.from_bytes(code[1:5], "little")
    if not 0 < state <= 0xffff:
        return None
    compared = decode_base_displacement(code, 5, 0x39, 1)
    if compared is None:
        return None
    field, branch = compared
    if not code.startswith(b"\x74", branch) or code[branch + 2:branch + 4] != b"\x66\x81":
        return None
    dirty = decode_base_displacement(code, branch + 3, 0x81, 9)
    if dirty is None:
        return None
    flags, immediate = dirty
    store = decode_base_displacement(code, immediate + 2, 0x89, 1)
    if store is None:
        return None
    stored_field, ret = store
    if (stored_field != field or code[branch + 1] != ret - branch - 2
            or not code.startswith(b"\xc3", ret)):
        return None
    mask = int.from_bytes(code[immediate:immediate + 2], "little")
    if not mask:
        return None
    operand = dict(field=field, flags=flags, mask=mask, state=state, branch=branch)
    return RECEIVER_DIRTY_STATE_KIND, operand, code[:ret + 1], 0


def decode_receiver_bit_select_leaf(code):
    field_load = decode_base_displacement(code, 0, 0x8b, 1)
    if field_load is None:
        return None
    field, position = field_load
    if not -0x4000 <= field <= 0x4000 or len(code) < position + 34:
        return None
    tail = code[position:position + 34]
    if (tail[:4] != b"\x8b\xc8\x81\xe1" or tail[8:10] != b"\x81\xf9"
            or tail[14:18] != b"\x75\x0f\xc1\xe8" or tail[19:22] != b"\xf6\xd0\xa8"
            or tail[23:26] != b"\x75\x06\xb8" or tail[30:] != b"\xc3\x33\xc0\xc3"):
        return None
    mask = int.from_bytes(tail[4:8], "little")
    tag = int.from_bytes(tail[10:14], "little")
    shift, test = tail[18], tail[22]
    if not (0x80 <= mask < 0xffffff80 and 0x80 <= tag < 0xffffff80
            and not tag & ~mask and 2 <= shift <= 31 and test):
        return None
    success = int.from_bytes(tail[26:30], "little")
    if not success:
        return None
    operand = dict(field=field, mask=mask, tag=tag, shift=shift, test=test, success=success,
                   success_return=position + 30, failure_return=position + 33)
    return RECEIVER_BIT_SELECT_KIND, operand, code[:position + 34], 0


def decode_reciprocal_difference_leaf(code):
    # Signed reciprocal division of a wrapping subtraction, with a final
    # sign correction. The saved ESI variant uses a negative multiplier.
    starts = (
        ("stack", 1, 0),
        ("receiver", 2, 0),
        ("receiver", 6, 1),
    )
    for source, register, prefix in starts:
        if prefix and not code.startswith(b"\x56"):
            continue
        if source == "stack":
            first = decode_stack_load(code, destination=register)
            if first is None:
                continue
            minuend, position = first
            second = decode_stack_load(code[position:], destination=register, opcode=0x2b)
            if second is None:
                continue
            subtrahend, length = second
            position += length
        else:
            address_mode = register << 3 | 1
            first = decode_base_displacement(code, prefix, 0x8b, address_mode)
            if first is None:
                continue
            minuend, position = first
            second = decode_base_displacement(code, position, 0x2b, address_mode)
            if second is None:
                continue
            subtrahend, position = second
        break
    else:
        return None

    if (minuend == subtrahend or abs(minuend - subtrahend) < 4 or
            len(code) < position + 7 or code[position] != 0xb8 or
            code[position + 5:position + 7] != bytes((0xf7, 0xe8 | register))):
        return None
    multiplier = int.from_bytes(code[position + 1:position + 5], "little")
    position += 7
    compensate = multiplier >= 0x80000000
    if compensate:
        if register == 2 or not code.startswith(bytes((0x03, 0xd0 | register)), position):
            return None
        position += 2
    if code.startswith(b"\xd1\xfa", position):
        shift, position = 1, position + 2
    elif code.startswith(b"\xc1\xfa", position) and len(code) > position + 2:
        shift, position = code[position + 2], position + 3
        if not 1 <= shift <= 31:
            return None
    else:
        return None
    suffix = b"\x8b\xc2\xc1\xe8\x1f\x03\xc2" + (b"\x5e" if prefix else b"") + b"\xc3"
    if not code.startswith(suffix, position):
        return None

    # A positive rounded-up reciprocal m/K yields the same quotient for
    # every signed dword if the excess at magnitude 2**31 is below 1/d.
    scale = 1 << (32 + shift)
    if not multiplier:
        return None
    divisor = (scale + multiplier // 2) // multiplier
    excess = multiplier * divisor - scale
    max_magnitude = 1 << 31
    bound = excess * max_magnitude
    if not 1 < divisor < max_magnitude or not 0 < bound <= scale:
        return None
    if bound == scale and max_magnitude % divisor == divisor - 1:
        return None
    operand = dict(source=source, minuend=minuend, subtrahend=subtrahend, divisor=divisor,
                   multiplier=multiplier, shift=shift, compensate=compensate, scratch_register=register)
    return RECIPROCAL_DIFFERENCE_KIND, operand, code[:position + len(suffix)], 0


def decode_ordered_receiver_copy_leaf(code):
    destination = decode_stack_load(code)
    if destination is None:
        return None
    slot, position = destination
    operations = []
    pending = set()
    receiver_live = True
    stores = 0
    for _ in range(12):
        if len(code) < position + 2:
            break
        opcode, modrm = code[position:position + 2]
        register = (modrm >> 3) & 7
        if register not in (1, 2):
            break
        if opcode == 0x8b and receiver_live and register not in pending:
            address = decode_base_displacement(code, position, opcode, (register << 3) | 1)
            if address is None:
                break
            displacement, position = address
            operations.append(dict(operation="load", register=register, offset=displacement))
            pending.add(register)
            receiver_live = register != 1
        elif opcode == 0x89 and register in pending:
            address = decode_base_displacement(code, position, opcode, register << 3)
            if address is None:
                break
            displacement, position = address
            operations.append(dict(operation="store", register=register, offset=displacement))
            pending.remove(register)
            stores += 1
        else:
            break
    ret = decode_near_return(code, position, slot)
    if ret is None or not ret[1] or stores < 2 or pending:
        return None
    length, cleanup = ret
    return ORDERED_RECEIVER_COPY_KIND, dict(stack_slot=slot, operations=operations), code[:length], cleanup


def decode_realigned_x87_copy_leaf(code):
    if not code.startswith((REALIGNED_FRAME + REALIGNED_FRAME_ARGUMENT)):
        return None
    position = len((REALIGNED_FRAME + REALIGNED_FRAME_ARGUMENT))
    destination = None
    for lane in range(4):
        load = decode_base_displacement(code, position, 0xd9, 0x00)
        if load is None or load[0] != 4 * lane:
            return None
        store = decode_base_displacement(code, load[1], 0xd9, 0x19)
        if store is None:
            return None
        displacement, position = store
        if destination is None:
            destination = displacement
        if displacement != destination + 4 * lane:
            return None
        if lane >= 2 and code.startswith(REALIGNED_FRAME_RETURN, position):
            end = position + len(REALIGNED_FRAME_RETURN)
            return REALIGNED_X87_COPY_KIND, {"destination_offset": destination, "lanes": lane + 1}, code[:end], 4
    return None


def decode_source_leaf(code):
    """Decode a scalar leaf and its observable callee stack cleanup."""
    x87_copy = decode_realigned_x87_copy_leaf(code)
    if x87_copy is not None:
        return x87_copy
    if code.startswith((b"\xd9\xe8", b"\xd9\xee")):
        ret = decode_near_return(code, 2)
        if ret is not None:
            length, cleanup = ret
            return X87_CONSTANT_KIND, int(code[1] == 0xe8), code[:length], cleanup
    narrow = decode_narrow_pointer_load_leaf(code)
    if narrow is not None:
        return narrow
    x87 = decode_x87_load_leaf(code)
    if x87 is not None:
        return x87
    for decoder in (decode_stack_transfer_leaf, decode_scaled_update_leaf, decode_stack_pointer_add_leaf,
                    decode_scaled_receiver_add_leaf, decode_scalar_add_leaf):
        scalar=decoder(code)
        if scalar is not None:
            return scalar
    publication = decode_pointer_publication_leaf(code)
    if publication is not None:
        return publication
    ordered_stack = decode_ordered_stack_receiver_leaf(code)
    if ordered_stack is not None:
        return ordered_stack
    stack_boolean = decode_stack_boolean_leaf(code)
    if stack_boolean is not None:
        return stack_boolean
    stack_copy = decode_stack_dword_copy_leaf(code)
    if stack_copy is not None:
        return stack_copy
    indexed = decode_indexed_address_leaf(code)
    if indexed is None:
        indexed = decode_indexed_receiver_leaf(code)
    if indexed is not None:
        return indexed
    remainder = decode_unsigned_remainder_leaf(code)
    if remainder is not None:
        return remainder
    for decoder in (decode_inline_descriptor_leaf, decode_interleaved_pair_leaf):
        construction = decoder(code)
        if construction is not None:
            return construction
    stores = decode_pair_store_leaf(code)
    if stores is not None:
        return stores
    swap = b"\x8b\x54\x24\x08\x8b\x44\x24\x04\x8b\x08\x56\x8b\x32\x89\x30\x89\x0a\x5e\xc3"
    if code.startswith(swap):
        return STACK_SWAP_KIND, 0, swap, 0
    if (code.startswith((b"\x55\x8b\xec", b"\x55\x89\xe5"))
            and code[3:5] in (b"\x30\xc0", b"\x32\xc0") and code[5:7] == b"\x5d\xc3"):
        return FRAME_ZERO_LOW8_KIND, 0, code[:7], 0
    framed = decode_framed_scalar_leaf(code)
    if framed is not None:
        return framed
    stack = decode_stack_load(code)
    if stack is not None and stack[0] != 4:
        position = stack[1]
        ret = decode_near_return(code, position, stack[0])
        if ret is not None:
            length, cleanup = ret
            return STACK_SLOT_KIND, stack[0], code[:length], cleanup
    stack_compare = decode_stack_compare_leaf(code)
    if stack_compare is not None:
        return stack_compare
    state_leaf = decode_state_leaf(code)
    if state_leaf is not None:
        return state_leaf
    receiver_fields = decode_receiver_fields_init_leaf(code)
    if receiver_fields is not None:
        return receiver_fields
    immediate_store = decode_immediate_store_leaf(code)
    if immediate_store is not None:
        return immediate_store
    pointer = decode_pointer_leaf(code)
    if pointer is not None:
        return pointer
    subtract_shift = decode_subtract_shift_leaf(code)
    if subtract_shift is not None:
        return subtract_shift
    subtract = decode_scalar_subtract_leaf(code)
    if subtract is not None:
        return subtract
    # mov eax, [esp+4]; mov [eax], ecx; ret 4
    if code.startswith(b"\x8b\x44\x24\x04\x89\x08\xc2\x04\x00"):
        return "store_ecx_to_stack_pointer", 0, code[:9], 4
    # mov eax, [esp+4]; add ecx, signed immediate; mov [eax], ecx; ret 4
    if code.startswith(b"\x8b\x44\x24\x04") and code[5:6] == b"\xc1":
        width = {0x83: 1, 0x81: 4}.get(code[4])
        if width is not None:
            end = 6 + width
            if code.startswith(b"\x89\x08\xc2\x04\x00", end):
                adjustment = int.from_bytes(code[6:end], "little", signed=True)
                if width == 1 or not -128 <= adjustment <= 127:
                    return "store_adjusted_ecx_to_stack_pointer", adjustment, code[:end + 5], 4
    # mov eax, [esp+4]; mov [ecx + displacement], eax; ret 4
    if len(code) >= 6 and code.startswith(b"\x8b\x44\x24\x04\x89"):
        width = {0x01: 0, 0x41: 1, 0x81: 4}.get(code[5])
        if width is not None:
            end = 6 + width
            if code.startswith(b"\xc2\x04\x00", end):
                displacement = int.from_bytes(code[6:end], "little", signed=True)
                return "store_stack_value_to_field", displacement, code[:end + 3], 4
    try:
        kind, operand, body = decode_plain_source_leaf(code)
    except ValueError:
        pass
    else:
        return kind, operand, body, 0

    # A C2 inside an immediate or displacement is not a return boundary.
    # Accept it only after an independently supported, complete prefix.
    for end in range(min(8, len(code) - 2)):
        if code[end] != 0xc2:
            continue
        stack_bytes = struct.unpack_from("<H", code, end + 1)[0]
        if stack_bytes > 128 or stack_bytes % 4:
            continue
        try:
            kind, operand, decoded = decode_plain_source_leaf(code[:end] + b"\xc3")
        except ValueError:
            continue
        if len(decoded) == end + 1:
            return kind, operand, code[:end + 3], stack_bytes
    fixed_store = decode_fixed_stack_store_leaf(code)
    if fixed_store is not None:
        return fixed_store
    fixed_load = decode_fixed_address_load_leaf(code)
    if fixed_load is not None:
        return fixed_load
    fixed_store = decode_fixed_descriptor_store_leaf(code)
    if fixed_store is not None:
        return fixed_store
    conditional = decode_conditional_scalar_leaf(code)
    if conditional is not None:
        return conditional
    guarded = decode_null_guarded_pointer_leaf(code)
    if guarded is not None:
        return guarded
    reciprocal = decode_reciprocal_difference_leaf(code)
    if reciprocal is not None:
        return reciprocal
    argument_init = decode_receiver_argument_init_leaf(code)
    if argument_init is not None:
        return argument_init
    sse_transfer = decode_framed_sse_transfer_leaf(code)
    if sse_transfer is not None:
        return sse_transfer
    repeated_fill = decode_repeated_fill_leaf(code)
    if repeated_fill is not None:
        return repeated_fill
    receiver_state = decode_receiver_masked_load_leaf(code) or decode_receiver_dirty_state_leaf(code)
    if receiver_state is not None:
        return receiver_state
    receiver_bit_select = decode_receiver_bit_select_leaf(code)
    if receiver_bit_select is not None:
        return receiver_bit_select
    receiver_compare = decode_receiver_compare_leaf(code)
    if receiver_compare is not None:
        return receiver_compare
    ordered_copy = decode_ordered_receiver_copy_leaf(code)
    if ordered_copy is not None:
        return ordered_copy
    raise ValueError("unsupported leaf instruction sequence")

def read_code(pe, entry, size, *, exact=False):
    if size <= 0:
        raise ValueError('function body size must be positive')
    rva = entry - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    if section is None or not section.Characteristics & 0x20000000:
        raise ValueError(f"{entry:#x}: entry is outside an executable section")
    offset = rva - section.VirtualAddress
    if not 0 <= offset < section.SizeOfRawData:
        raise ValueError(f"{entry:#x}: entry has no file-backed instructions")
    remaining = section.SizeOfRawData - offset
    data = pe.get_data(rva, min(size, remaining))
    if exact and len(data) != size:
        raise ValueError(f"{entry:#x}: body extends beyond file-backed instructions")
    return data


@lru_cache(maxsize=1)
def relocation_sites(pe):
    return sorted({rva for rva, _ in base_relocations(pe)})


def qualify_fixed_data_operand(pe, entry, operand, operation, allow_fixed_addresses):
    if not allow_fixed_addresses:
        raise ValueError(f"{entry:#x}: {operation} requires --allow-fixed-addresses")
    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
    if not pe.FILE_HEADER.Characteristics & 1 or directory.VirtualAddress or directory.Size:
        raise ValueError(f"{entry:#x}: {operation} requires a relocation-stripped input image")
    rva = operand["target_va"] - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva) if rva >= 0 else None
    if (section is None or not section.Characteristics & 0x40000000 or section.Characteristics & 0x20000000
            or operand["target_va"] + operand["width"] > 0x100000000
            or rva + operand["width"] > section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData)
            or rva + operand["width"] > pe.OPTIONAL_HEADER.SizeOfImage):
        raise ValueError(f"{entry:#x}: {operation} does not point into readable image data")
    operand["image_base"] = pe.OPTIONAL_HEADER.ImageBase
    operand["writable"] = bool(section.Characteristics & 0x80000000)


def recover(pe, entry, *, allow_fixed_addresses=False):
    code = read_code(pe, entry, SOURCE_READ_LIMIT)
    try:
        kind, operand, code, stack_bytes = decode_source_leaf(code)
    except ValueError as error:
        extended = None
        if len(code) == SOURCE_READ_LIMIT:
            if code.startswith((REALIGNED_FRAME + REALIGNED_FRAME_ARGUMENT)):
                extended = decode_realigned_x87_copy_leaf(read_code(pe, entry, REALIGNED_X87_COPY_READ_LIMIT))
            if code[:1] in (b"\x8a", b"\x8b") and code[2:3] == b"\x24":
                if decode_stack_load(code) is not None:
                    window = read_code(pe, entry, max(FIXED_STACK_STORE_READ_LIMIT, ORDERED_RECEIVER_COPY_READ_LIMIT))
                    extended = (decode_fixed_stack_store_leaf(window[:FIXED_STACK_STORE_READ_LIMIT])
                                or decode_ordered_receiver_copy_leaf(window[:ORDERED_RECEIVER_COPY_READ_LIMIT]))
                else:
                    extended = decode_fixed_stack_store_leaf(read_code(pe, entry, FIXED_STACK_STORE_READ_LIMIT))
            if extended is None and decode_base_displacement(code, 0, 0x8b, 1) is not None:
                extended = (decode_receiver_compare_leaf(read_code(pe, entry, RECEIVER_COMPARE_READ_LIMIT))
                            or decode_receiver_bit_select_leaf(read_code(pe, entry, RECEIVER_BIT_SELECT_READ_LIMIT)))
            if (extended is None and (code.startswith(b"\x56\x8b")
                    or decode_base_displacement(code, 0, 0x8b, 0x11) is not None
                    or decode_stack_load(code, destination=1) is not None)):
                extended = decode_reciprocal_difference_leaf(read_code(pe, entry, RECIPROCAL_DIFFERENCE_READ_LIMIT))
            if (extended is None and code.startswith(b"\x8b\x54\x24")
                    and code[4:6] in (b"\x8b\xc1", b"\x89\xc8")):
                extended = decode_receiver_argument_init_leaf(read_code(pe, entry, ARGUMENT_INIT_READ_LIMIT))
            if extended is None and code.startswith(REALIGNED_FRAME + b"\xf3\x0f"):
                extended = decode_framed_sse_transfer_leaf(read_code(pe, entry, FRAMED_SSE_READ_LIMIT))
        if extended is None and len(code) == SOURCE_READ_LIMIT:
            if code[:3] in (b"\x8b\x44\x24", b"\x8b\x54\x24"):
                extended = decode_ordered_stack_receiver_leaf(read_code(pe, entry, STACK_RECEIVER_READ_LIMIT))
            elif code[:5] in (b"\x33\xc0\x38\x44\x24", b"\x31\xc0\x38\x44\x24"):
                extended = decode_stack_boolean_leaf(read_code(pe, entry, 40))
        if extended is None:
            raise ValueError(f"{entry:#x}: {error}") from error
        kind, operand, code, stack_bytes = extended
    if kind == FIXED_STACK_STORE_KIND:
        for op in operand["operations"]:
            if "store" in op:
                qualify_fixed_data_operand(pe, entry, op, "fixed stack store", allow_fixed_addresses)
                if not op["writable"]:
                    raise ValueError(f"{entry:#x}: fixed stack store requires writable image data")
    if kind in FIXED_ADDRESS_KINDS:
        operation = "absolute load" if kind == FIXED_ADDRESS_LOAD_KIND else "descriptor pointer store"
        qualify_fixed_data_operand(pe, entry, operand, operation, allow_fixed_addresses)
    if kind in (ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND):
        image_base = pe.OPTIONAL_HEADER.ImageBase
        image_limit = image_base + pe.OPTIONAL_HEADER.SizeOfImage
        fixed = []
        stores = operand["stores"] if kind == RECEIVER_FIELDS_INIT_KIND else operand["operations"]
        for index, store in enumerate(stores):
            value = store.get("immediate")
            if value is not None and image_base <= value < image_limit:
                candidate = {"target_va": value, "width": 1, "store_index": index}
                qualify_fixed_data_operand(pe, entry, candidate, "receiver initialization pointer", allow_fixed_addresses)
                fixed.append(candidate)
        operand["fixed_data_operands"] = fixed
    if kind in IMMEDIATE_STORE_KINDS or kind in (INLINE_DESCRIPTOR_KIND, ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND,
                                                   FIXED_STACK_STORE_KIND):
        rva = entry - pe.OPTIONAL_HEADER.ImageBase
        sites = relocation_sites(pe)
        position = bisect_left(sites, rva - 3)
        if position < len(sites) and sites[position] < rva + len(code):
            raise ValueError(f"{entry:#x}: immediate store intersects a base relocation")
    if kind in (STACK_COMPARE_KIND, PAIR_STORE_KIND, STACK_SWAP_KIND, STACK_SLOT_KIND,
                FRAME_ZERO_LOW8_KIND, INDEXED_ADDRESS_KIND, INDEXED_RECEIVER_KIND, STACK_REMAINDER_KIND, STACK_TRANSFER_KIND,
                SCALAR_ADD_KIND, SCALED_UPDATE_KIND, X87_LOAD_KIND, NARROW_POINTER_LOAD_KIND, STACK_DWORD_COPY_KIND,
                POINTER_PUBLICATION_KIND, INTERLEAVED_PAIR_KIND, SCALED_RECEIVER_ADD_KIND,
                FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, X87_CONSTANT_KIND, CONDITIONAL_SCALAR_KIND,
                NULL_GUARDED_POINTER_KIND, REPEATED_FILL_KIND, RECEIVER_COMPARE_KIND, RECIPROCAL_DIFFERENCE_KIND,
                ORDERED_RECEIVER_COPY_KIND, FRAMED_SSE_TRANSFER_KIND, REALIGNED_X87_COPY_KIND, RECEIVER_BIT_SELECT_KIND,
                RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND, STACK_BOOL_KIND, ORDERED_STACK_RECEIVER_KIND):
        sites = relocation_sites(pe)
        rva = entry - pe.OPTIONAL_HEADER.ImageBase
        extends_before_entry = kind in (INDEXED_RECEIVER_KIND, STACK_DWORD_COPY_KIND, INTERLEAVED_PAIR_KIND)
        extends_before_entry |= kind == PAIR_STORE_KIND and operand.get("reversed_arguments", False)
        extends_before_entry |= kind == SCALED_RECEIVER_ADD_KIND or (
            kind == SCALED_UPDATE_KIND and "target_offset" in operand)
        extends_before_entry |= kind in (FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, X87_CONSTANT_KIND,
                                          CONDITIONAL_SCALAR_KIND, NULL_GUARDED_POINTER_KIND, REPEATED_FILL_KIND,
                                          RECEIVER_COMPARE_KIND, RECIPROCAL_DIFFERENCE_KIND, ORDERED_RECEIVER_COPY_KIND,
                                          FRAMED_SSE_TRANSFER_KIND, REALIGNED_X87_COPY_KIND, RECEIVER_BIT_SELECT_KIND,
                                          RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND,
                                          STACK_BOOL_KIND, ORDERED_STACK_RECEIVER_KIND)
        position = bisect_left(sites, rva - 3 if extends_before_entry else rva)
        if position < len(sites) and sites[position] < rva + len(code):
            raise ValueError(f"{entry:#x}: scalar leaf intersects a base relocation")
    routine = {"original_va": f"{entry:#x}", "symbol": f"leaf_{entry:08x}",
            "kind": kind, "operand": operand, "x86_bytes": code.hex(),
            "stack_bytes": stack_bytes, "return_va": entry + len(code) - (1 if code[-1] == 0xc3 else 3)}
    if kind in (CONDITIONAL_SCALAR_KIND, RECEIVER_COMPARE_KIND):
        routine["return_vas"] = sorted({entry + arm["return_offset"] for arm in (operand["fallthrough"], operand["taken"])})
    if kind == RECEIVER_BIT_SELECT_KIND:
        routine["return_vas"] = [entry + operand[key] for key in ("success_return", "failure_return")]
    if kind == NULL_GUARDED_POINTER_KIND:
        routine["return_vas"] = [entry + operand[arm]["return_offset"] for arm in ("success", "failure")]
    return routine


def fixed_data_replay(operand, fixture_base, bits):
    width = operand["width"]
    lines = [
        f"        const std::uint{width * 8}_t input_bits = {bits};",
        f"        constexpr std::uintptr_t target = {operand['target_va']:#x}u;",
    ]
    if fixture_base is None:
        lines.extend([
            "        SYSTEM_INFO info{};",
            "        GetSystemInfo(&info);",
            "        auto* reservation = reinterpret_cast<void*>(target - target % info.dwAllocationGranularity);",
            "        const auto span = target - reinterpret_cast<std::uintptr_t>(reservation) + sizeof input_bits;",
            "        if (!reservation) return 3;",
            "        auto* mapping = VirtualAlloc(reservation, span, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);",
            "        if (!mapping || mapping != reservation) {",
            "            std::fprintf(stderr, \"fixed data address %08x unavailable (Win32 %lu)\\n\",",
            "                         static_cast<unsigned>(target), GetLastError());",
            "            return 3;",
            "        }",
        ])
    else:
        lines.extend([
            f"        if (reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr)) != {fixture_base:#x}u) return 3;",
            "        const auto begin = reinterpret_cast<std::uintptr_t>(fixed_data_fixture);",
            "        if (target < begin || target - begin > sizeof fixed_data_fixture - sizeof input_bits) return 3;",
        ])
    lines.append("        std::memcpy(reinterpret_cast<void*>(target), &input_bits, sizeof input_bits);")
    if not operand["writable"]:
        lines.extend([
            "        DWORD old_protection;",
            "        if (!VirtualProtect(reinterpret_cast<void*>(target), sizeof input_bits, PAGE_READONLY, &old_protection)) return 3;",
        ])
    return lines


def fixed_initializer_replay(operands, fixture_base):
    # These stores publish an address without touching the pointee.
    targets = sorted({item["target_va"] for item in operands})
    if fixture_base is None or not targets:
        return [], []
    prepare = [
        f"        if (reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr)) != {fixture_base:#x}u) return 3;",
        "        const auto begin = reinterpret_cast<std::uintptr_t>(fixed_data_fixture);",
    ]
    for target in targets:
        prepare.append(f"        if ({target:#x}u < begin || {target:#x}u - begin >= sizeof fixed_data_fixture) return 3;")
    checks = []
    for index, target in enumerate(targets):
        marker = f"static_cast<std::uint8_t>(field ^ {index + 1}u)"
        prepare.append(f"        *reinterpret_cast<std::uint8_t*>({target:#x}u) = {marker};")
        checks.append(f"        if (*reinterpret_cast<const std::uint8_t*>({target:#x}u) != {marker}) return 3;")
    return prepare, checks


def fixed_store_replay(operations, arguments, fixture_base):
    stores = [op for op in operations if "store" in op]
    lines = []
    if fixture_base is not None:
        lines.extend([
            f"        if (reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr)) != {fixture_base:#x}u) return 3;",
            "        const auto begin = reinterpret_cast<std::uintptr_t>(fixed_data_fixture);",
        ])
        for op in stores:
            target, width = op["target_va"], op["width"]
            lines.append(f"        if ({target:#x}u < begin || {target:#x}u - begin > sizeof fixed_data_fixture - {width}) return 3;")
    else:
        lines.extend([
            "        SYSTEM_INFO info{};",
            "        GetSystemInfo(&info);",
            "        if (info.dwAllocationGranularity != 0x10000u) return 3;",
        ])
        ranges = []
        for op in sorted(stores, key=lambda item: item["target_va"]):
            target, width = op["target_va"], op["width"]
            first, end = target & ~0xffff, (target + width + 0xffff) & ~0xffff
            if ranges and first <= ranges[-1][1]:
                ranges[-1][1] = max(ranges[-1][1], end)
            else:
                ranges.append([first, end])
        for index, (first, end) in enumerate(ranges):
            lines.extend([
                f"        auto* const range_{index} = reinterpret_cast<void*>({first:#x}u);",
                f"        if (!range_{index} || VirtualAlloc(range_{index}, {end-first:#x}u, MEM_RESERVE | MEM_COMMIT,",
                f"            PAGE_READWRITE) != range_{index}) return 3;",
            ])

    register_values = {}
    expected_bytes = {}
    for op in operations:
        if "load" in op:
            register_values[op["load"]] = arguments[op["slot"] // 4 - 1]
        else:
            value = register_values[op["store"]] if op["store"] is not None else "0u"
            for index in range(op["width"]):
                expected_bytes[op["target_va"] + index] = f"static_cast<std::uint8_t>(({value}) >> {index*8})"
    checks = []
    for address, value in sorted(expected_bytes.items()):
        lines.append(f"        *reinterpret_cast<std::uint8_t*>({address:#x}u) = static_cast<std::uint8_t>(~{value});")
        checks.append(f"        if (*reinterpret_cast<const std::uint8_t*>({address:#x}u) != {value}) return 3;")
    return lines, checks


def ordered_copy_replay(operations, call):
    sources = [op["offset"] for op in operations if op["operation"] == "load"]
    targets = [op["offset"] for op in operations if op["operation"] == "store"]
    disjoint = max(sources) + 20 - min(targets)
    overlap = sources[1] - targets[0]
    low = min(0, min(sources), disjoint, overlap, disjoint + min(targets), overlap + min(targets))
    high = max(0, max(sources), disjoint, overlap, disjoint + max(targets), overlap + max(targets)) + 4
    span = high - low
    if span > 65536:
        return ["        return 3;"]
    replay = [
        "        const auto compare_copy = [&](std::size_t destination_index) {",
        f"            unsigned char actual[{span}], expected[{span}];",
        "            for (std::size_t i = 0; i < sizeof actual; ++i)",
        "                actual[i] = static_cast<unsigned char>((i + 29u) * 137u + (field >> (8u * (i % 4u))));",
        "            std::memcpy(expected, actual, sizeof actual);",
        f"            const auto* receiver = actual + {-low};",
        f"            const auto* expected_receiver = expected + {-low};",
        "            auto* destination = actual + destination_index;",
        "            auto* expected_destination = expected + destination_index;",
        "            std::uint32_t ecx = 0, edx = 0;",
    ]
    for op in operations:
        name = "ecx" if op["register"] == 1 else "edx"
        offset = op["offset"]
        if op["operation"] == "load":
            replay.append(f"            std::memcpy(&{name}, expected_receiver + ({offset}), sizeof {name});")
        else:
            replay.append(f"            std::memcpy(expected_destination + ({offset}), &{name}, sizeof {name});")
    replay.extend([
        f"            return {call} == reinterpret_cast<std::uintptr_t>(destination) &&",
        "                   std::memcmp(actual, expected, sizeof actual) == 0;",
        "        };",
        f"        if (!compare_copy({disjoint - low}) || !compare_copy({overlap - low})) return 3;",
        "        return print_result(field);",
    ])
    return replay


def emit(out, routines, digest, *, fixed_data_fixture_base=None):
    declarations = ['#pragma once', '#include <cstdint>', '']
    bodies = ['#include "leaves.hpp"', '#include <cstring>', '']
    fixed_operands = [routine["operand"] for routine in routines if routine["kind"] in FIXED_ADDRESS_KINDS]
    fixed_operands.extend(op for routine in routines if routine["kind"] == FIXED_STACK_STORE_KIND
                          for op in routine["operand"]["operations"] if "store" in op)
    fixture_storage = []
    if fixed_data_fixture_base is not None:
        fixed_operands.extend(item for routine in routines if routine["kind"] in (ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND)
                              for item in routine["operand"]["fixed_data_operands"])
        if not 0x10000 <= fixed_data_fixture_base < 0x80000000 or fixed_data_fixture_base % 0x10000:
            raise ValueError("the fixed-data fixture base must be a 64 KiB-aligned Win32 image address")
        if not fixed_operands or fixed_data_fixture_base >= min(op["target_va"] for op in fixed_operands):
            raise ValueError("the fixed-data fixture base must precede its absolute data targets")
        limit = max(op["target_va"] + op["width"] for op in fixed_operands)
        size = (limit - fixed_data_fixture_base + 0xfff) & ~0xfff
        fixture_storage = [f"alignas(4096) static unsigned char fixed_data_fixture[{size:#x}];", '']
    replay = [
        '#include "leaves.hpp"', '#include <charconv>', '#include <cstdio>',
        '#include <cstring>', '#include <string_view>',
        *(['#include <windows.h>'] if fixed_operands else []),
        *(['#include <vector>'] if any(routine["kind"] in (STACK_DWORD_COPY_KIND, REALIGNED_X87_COPY_KIND)
                                       for routine in routines) else []), '',
        'static_assert(sizeof(void*) == 4, "Compile this replay as Win32");', '',
        *fixture_storage,
        'int main(int argc, char** argv) {',
        '    if (argc != 3) return 2;',
        '    const std::string_view symbol = argv[1];',
        '    const std::string_view input = argv[2];',
        '    std::uint32_t field;',
        '    const auto parsed = std::from_chars(input.data(), input.data() + input.size(), field, 16);',
        '    if (parsed.ec != std::errc{} || parsed.ptr != input.data() + input.size()) return 2;',
        '    const auto print_result = [](std::uint32_t result) {',
        '        return std::printf("%08x\\n", static_cast<unsigned>(result)) < 0 ? 1 : 0;',
        '    };',
    ]
    for routine in routines:
        symbol, operand, kind = routine["symbol"], routine["operand"], routine["kind"]
        stack_slots = routine.get("stack_bytes", 0) // 4
        parameters, arguments = [], []
        replay_setup = []
        adjusted_pointer = kind == "store_adjusted_ecx_to_stack_pointer"
        pointer_store = adjusted_pointer or kind == "store_ecx_to_stack_pointer"
        naked = False
        replay_fits = True
        cdecl = kind == "return_stack_argument"
        convention = "__cdecl" if cdecl or kind in ("empty", "subtract_shift_stack") else "__fastcall"
        if pointer_store:
            parameters.extend(["std::uint32_t value", "std::uint32_t", "std::uint32_t* destination"])
            arguments.extend(["field", "0u", "&stored"])
            stack_slots -= 1
            if adjusted_pointer:
                # Preserve the ADD's ECX and EFLAGS effects for callers that observe them.
                naked = True
                body = [
                    "    __asm {",
                    "        mov eax, [esp + 4]",
                    f"        add ecx, {operand}",
                    "        mov [eax], ecx",
                    "        ret 4",
                    "    }",
                ]
            else:
                body = [
                    "    *destination = value;",
                    "    return reinterpret_cast<std::uintptr_t>(destination);",
                ]
        elif kind == "store_stack_value_to_field":
            parameters.extend(["void* context", "std::uint32_t", "std::uint32_t value"])
            field_offset, context_offset = max(operand, 0), max(-operand, 0)
            arguments.extend([f"storage + {context_offset}", "0u", "field"])
            stack_slots -= 1
            body = [
                f"    std::memcpy(static_cast<unsigned char*>(context) + ({operand}), &value, sizeof value);",
                "    return value;",
            ]
            replay_setup = [f"        unsigned char storage[{field_offset + context_offset + 4}]{{}};"]
        elif kind == FRAMED_SSE_TRANSFER_KIND:
            naked = True
            parameters = ["void*", "std::uint32_t", "void*"]
            arguments = ["receiver", "0u", "argument"]
            stack_slots = 0
            offset = operand["offset"]
            operation = operand["operation"]
            size = 4 if operation == "broadcast" else 16
            low, high = min(offset, 0), max(offset + size, 1)
            start = (offset - low + 15) & ~15
            origin = start - offset
            replay_fits = high - low <= 65536
            replay_setup = [
                f"        alignas(16) unsigned char receiver_storage[{max(origin + 1, start + size)}]{{}};",
                "        alignas(16) std::uint32_t argument[4]{};",
                f"        auto* receiver = receiver_storage + {origin};",
                f"        auto* vector_field = receiver_storage + {start};",
                "        const std::uint32_t values[] = {field, field ^ 0x80000000u, ~field, field ^ 0x31415926u};",
            ]
            if operation == "store":
                replay_setup.append("        std::memcpy(argument, values, sizeof values);")
            else:
                replay_setup.append(f"        std::memcpy(vector_field, values, {size});")
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {",
                    "        // Preserve the aligned load/store, XMM0, and frame-alignment flag updates.",
                    *raw, "    }"]
        elif kind == ARGUMENT_INIT_KIND:
            naked = True
            parameters = ["void*", "std::uint32_t"] + ["std::uint32_t"] * stack_slots
            values = [f"(field ^ {index * 0x51a7e3d9 & 0xffffffff:#x}u)" for index in range(stack_slots)]
            arguments = ["receiver", "0u", *values]
            stack_slots = 0
            stores = [op for op in operand["operations"] if "store" in op]
            low = min(0, *(op["store"] for op in stores))
            high = max(1, *(op["store"] + 4 for op in stores))
            replay_setup, fixed_checks = fixed_initializer_replay(operand["fixed_data_operands"], fixed_data_fixture_base)
            replay_setup.extend([
                f"        unsigned char storage[{high - low}]{{}}, expected[{high - low}]{{}};",
                f"        auto* receiver = storage + {-low};",
            ])
            for index, store in enumerate(stores):
                if "immediate" in store:
                    value = f"{store['immediate']:#x}u"
                elif store["slot"]:
                    value = f"{values[store['slot'] // 4 - 1]} | {store['mask']:#x}u"
                else:
                    value = "0u"
                replay_setup.extend([
                    f"        const std::uint32_t word_{index} = {value};",
                    f"        std::memcpy(expected + {store['store'] - low}, &word_{index}, sizeof word_{index});",
                ])
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Keep stack reads, register updates and receiver writes in their decoded order.", *raw, "    }"]
        elif kind == RECEIVER_FIELDS_INIT_KIND:
            naked = True
            parameters, arguments = ["void* receiver"], ["receiver"]
            slot = operand["stack_slot"]
            if slot:
                parameters.extend(["std::uint32_t"] * (stack_slots + 1))
                arguments.extend(["0u"] * (stack_slots + 1))
                arguments[1 + slot // 4] = "field"
            stack_slots = 0
            stores = operand["stores"]
            low = min(0, *(store["offset"] for store in stores))
            high = max(1, *(store["offset"] + store["width"] for store in stores))
            replay_fits = high - low <= 65536
            if replay_fits:
                fixed = operand["fixed_data_operands"]
                replay_setup, fixed_checks = fixed_initializer_replay(fixed, fixed_data_fixture_base)
                replay_setup.extend([
                    f"        unsigned char storage[{high - low}]{{}}, expected[{high - low}]{{}};",
                    f"        auto* receiver = storage + {-low};",
                ])
                for index, store in enumerate(stores):
                    width = store["width"]
                    if "immediate" in store:
                        value = f"{store['immediate']:#x}u"
                    else:
                        value = "field" if slot else "0u"
                    replay_setup.extend([
                        f"        const std::uint{width * 8}_t stored_{index} = {value};",
                        f"        std::memcpy(expected + {store['offset'] - low}, &stored_{index}, sizeof stored_{index});",
                    ])
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve field ordering, immediate encodings and the original flags.", *raw, "    }"]
        elif kind == INLINE_DESCRIPTOR_KIND:
            naked = True
            parameters = ["void* receiver", "std::uint32_t", "std::uint32_t"]
            arguments = ["receiver", "0u", "field"]
            stack_slots = 0
            body = ["    __asm {", "        // LEA preserves flags and publishes the in-object address.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])], "    }"]
        elif kind == INTERLEAVED_PAIR_KIND:
            naked = True
            parameters = ["void* receiver", "std::uint32_t", "const void* source"]
            arguments = ["target", "0u", "source"]
            stack_slots = 0
            body = ["    __asm {", "        // Keep the first store before the second source read.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])], "    }"]
            sa, sb = operand["source_offsets"]
            da, db = operand["target_offsets"]
            overlap_bias = da - sb
            low = min(0, sa, sb, overlap_bias, overlap_bias + sa, overlap_bias + sb, da, db)
            high = max(0, sa, sb, overlap_bias, overlap_bias + sa, overlap_bias + sb, da, db) + 4
            replay_fits = high - low <= 65536
            if replay_fits:
                width = high - low
                replay_setup = [
                    f"        unsigned char source_storage[{width}]{{}}, target_storage[{width}]{{}};",
                    f"        auto* source = source_storage + {-low};",
                    f"        auto* target = target_storage + {-low};",
                    "        const auto second = ~field;",
                    f"        std::memcpy(source_storage + {sa-low}, &field, sizeof field);",
                    f"        std::memcpy(source_storage + {sb-low}, &second, sizeof second);",
                ]
        elif kind == PAIR_STORE_KIND:
            naked = True
            parameters = ["void* receiver", "std::uint32_t", "std::uint32_t", "std::uint32_t"]
            arguments = ["receiver", "0u", "field", "second"]
            stack_slots = 0
            first, second = operand["first"], operand["second"]
            ecx_slot, edx_slot = (8, 4) if operand.get("reversed_arguments") else (4, 8)
            lo, hi = min(0, first, second), max(0, first + 4, second + 4)
            replay_fits = hi - lo <= 65536
            replay_setup = [
                f"        unsigned char storage[{hi - lo}]{{}};",
                f"        auto* receiver = storage + {-lo};",
                "        const std::uint32_t second = ~field;",
            ]
            body = [
                "    __asm {",
                f"        mov edx, [esp + {edx_slot}]",
                "        mov eax, ecx",
                f"        mov ecx, [esp + {ecx_slot}]",
                f"        mov [eax{first:+d}], ecx",
                f"        mov [eax{second:+d}], edx",
                "        ret 8",
                "    }",
            ]
        elif kind == STACK_SWAP_KIND:
            naked = True
            convention = "__cdecl"
            parameters = ["std::uint32_t*", "std::uint32_t*"]
            arguments = ["&left", "&right"]
            body = [
                "    __asm {",
                "        mov edx, [esp + 8]",
                "        mov eax, [esp + 4]",
                "        mov ecx, [eax]",
                "        push esi",
                "        mov esi, [edx]",
                "        mov [eax], esi",
                "        mov [edx], ecx",
                "        pop esi",
                "        _emit 0xc3",
                "    }",
            ]
        elif kind == STACK_SLOT_KIND:
            naked = True
            convention = "__stdcall" if stack_slots else "__cdecl"
            count = max(stack_slots, operand // 4)
            parameters = ["std::uint32_t"] * count
            arguments = ["0u"] * count
            arguments[operand // 4 - 1] = "field"
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", f"        mov eax, [esp + {operand}]", ret, "    }"]
            stack_slots = 0
        elif kind == NARROW_POINTER_LOAD_KIND:
            naked = True
            slot = operand["stack_slot"]
            count = max(stack_slots, slot // 4)
            if slot:
                convention = "__stdcall" if stack_slots else "__cdecl"
                parameters = ["std::uint32_t"] * count
                arguments = ["0u"] * count
                parameters[slot // 4 - 1] = "const void*"
                arguments[slot // 4 - 1] = "context"
            else:
                parameters = ["const void* context"]
                arguments = ["context"]
                if count:
                    parameters += ["std::uint32_t"] * (count + 1)
                    arguments += ["0u"] * (count + 1)
            stack_slots = 0
            width = operand["width"]
            replay_setup = [
                f"        const auto input_bits = static_cast<std::uint{width * 8}_t>(field);",
                f"        const auto target = reinterpret_cast<std::uintptr_t>(&input_bits) - {operand['field'] & 0xffffffff:#x}u;",
                "        auto context_value = target;",
            ]
            for index, offset in enumerate(reversed(operand["offsets"])):
                replay_setup.extend([
                    f"        const auto pointer_{index} = context_value;",
                    f"        context_value = reinterpret_cast<std::uintptr_t>(&pointer_{index}) - {offset & 0xffffffff:#x}u;",
                ])
            replay_setup.append("        const auto* context = reinterpret_cast<const void*>(context_value);")
            raw = [f"        _emit {value:#x}" for value in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve displacement widths, flags and all EAX bits.", *raw, "    }"]
        elif kind == FIXED_DESCRIPTOR_STORE_KIND:
            naked = True
            parameters = ["const void* receiver", "std::uint32_t", *(["std::uint32_t"] * stack_slots)]
            arguments = ["receiver", "0u", *(["0u"] * stack_slots)]
            index = 1 + operand["stack_slot"] // 4
            parameters[index] = "void* destination"
            arguments[index] = "destination"
            stack_slots = 0
            pointer_offset, value_offset = operand["pointer_field"], operand["value_field"]
            lower = min(0, pointer_offset, value_offset)
            upper = max(0, pointer_offset, value_offset) + 4
            replay_fits = upper - lower <= 65536
            if replay_fits:
                pointer_index, value_index = pointer_offset - lower, value_offset - lower
                state_bias = operand["state_field"] & 0xffffffff
                replay_setup = [
                    *fixed_data_replay(operand, fixed_data_fixture_base, "~field"),
                    f"        unsigned char storage[{upper - lower}]{{}};",
                    f"        auto* destination = storage + {-lower};",
                    f"        auto* receiver = reinterpret_cast<const void*>(reinterpret_cast<std::uintptr_t>(&field) - {state_bias:#x}u);",
                    "        const auto check_stores = [&]() {",
                    "            std::uintptr_t descriptor;",
                    "            std::uint32_t stored, marker;",
                    f"            std::memcpy(&descriptor, storage + {pointer_index}, sizeof descriptor);",
                    f"            std::memcpy(&stored, storage + {value_index}, sizeof stored);",
                    "            if (descriptor != target || stored != field) return false;",
                    "            std::memcpy(&marker, reinterpret_cast<const void*>(descriptor), sizeof marker);",
                    "            return marker == input_bits;",
                    "        };",
                ]
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Publish the fixed pointer after reading the receiver field.", *raw, "    }"]
        elif kind == FIXED_STACK_STORE_KIND:
            naked = True
            convention = "__stdcall" if stack_slots else "__cdecl"
            count = max(stack_slots, operand["maximum_slot"] // 4)
            parameters = ["std::uint32_t"] * count
            arguments = ["field" if slot == 0 else f"(field ^ {slot * 0x31415926 & 0xffffffff:#x}u)"
                         for slot in range(count)]
            stack_slots = 0
            replay_setup, fixed_store_checks = fixed_store_replay(
                operand["operations"], arguments, fixed_data_fixture_base)
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve the fixed destinations, partial registers and store order.", *raw, "    }"]
        elif kind == FIXED_ADDRESS_LOAD_KIND:
            naked = True
            convention = "__stdcall" if stack_slots else "__cdecl"
            parameters = ["std::uint32_t"] * stack_slots
            arguments = ["0u"] * stack_slots
            stack_slots = 0
            width = operand["width"]
            bits = "field" if width == 4 else "static_cast<std::uint64_t>(field) << 32"
            replay_setup = fixed_data_replay(operand, fixed_data_fixture_base, bits)
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // This load requires the original data virtual address.", *raw, "    }"]
        elif kind == REALIGNED_X87_COPY_KIND:
            naked = True
            parameters = ["void* receiver", "std::uint32_t", "const void* source"]
            arguments = ["receiver", "0u", "source"]
            stack_slots = 0
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve x87 conversion, ordering, and frame effects.", *raw, "    }"]
        elif kind == ORDERED_RECEIVER_COPY_KIND:
            naked = True
            parameters = ["const void* receiver", "std::uint32_t", *(["std::uint32_t"] * stack_slots)]
            arguments = ["receiver", "0u", *(["0u"] * stack_slots)]
            slot = 1 + operand["stack_slot"] // 4
            parameters[slot] = "void* destination"
            arguments[slot] = "destination"
            stack_slots = 0
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Each original load or store can observe the previous writes.", *raw, "    }"]
        elif kind in (RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND):
            naked = True
            parameters = ["void* receiver"]
            arguments = ["receiver"]
            field = operand["field"]
            flags = operand.get("flags", field)
            start = min(0, field, flags)
            end = max(0, field + 4, flags + 2)
            replay_fits = end - start <= 65536
            replay_setup = [
                f"        unsigned char storage[{end - start}]{{}};",
                f"        auto* receiver = storage + {-start};",
                f"        std::memcpy(storage + {field - start}, &field, sizeof field);",
            ]
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Retain partial writes, defined flags and original branch encodings.",
                    *raw, "    }"]
        elif kind == RECEIVER_BIT_SELECT_KIND:
            naked = True
            parameters = ["const void* receiver"]
            arguments = ["receiver"]
            field = operand["field"]
            start = min(0, field)
            replay_setup = [
                f"        unsigned char storage[{max(0, field) - start + 4}]{{}};",
                f"        const auto* receiver = storage + {-start};",
                f"        std::memcpy(storage + {field - start}, &field, sizeof field);",
            ]
            body = [
                "    __asm {",
                f"        mov eax, dword ptr [ecx {field:+d}]",
                "        mov ecx, eax",
                f"        and ecx, {operand['mask']:#x}",
                f"        cmp ecx, {operand['tag']:#x}",
                "        jne reject",
                f"        shr eax, {operand['shift']}",
                "        not al",
                f"        test al, {operand['test']:#x}",
                "        jne reject",
                f"        mov eax, {operand['success']:#x}",
                "        ret",
                "    reject:",
                "        xor eax, eax",
                "        ret",
                "    }",
            ]
        elif kind == RECEIVER_COMPARE_KIND:
            naked = True
            parameters = ["const void* receiver"]
            arguments = ["receiver"]
            if stack_slots:
                parameters.extend(["std::uint32_t"] * (stack_slots + 1))
                arguments.extend(["0u"] * (stack_slots + 1))
            stack_slots = 0
            fields = [operand[key] for key in ("left_field", "right_field", "context_field")]
            low, high = min(0, *fields), max(0, *fields) + 4
            replay_fits = high - low <= 65536
            if replay_fits:
                left, right, context = (field - low for field in fields)
                arm = next(operand[name] for name in ("taken", "fallthrough")
                           if operand[name]["action"] == "indirect_address")
                delta = arm["immediate"] if arm["operation"] == "add" else -arm["immediate"]
                bias = (delta + arm["pointer_field"]) & 0xffffffff
                replay_setup = [
                    f"        unsigned char storage[{high - low}]{{}};",
                    f"        const auto* receiver = storage + {-low};",
                    "        const std::uint32_t rhs = (field & 1u) ? ~field : field;",
                    "        const std::uint32_t pointee = field ^ 0x87654321u;",
                    f"        const auto context = reinterpret_cast<std::uintptr_t>(&pointee) - {bias:#x}u;",
                    f"        std::memcpy(storage + {left}, &field, sizeof field);",
                    f"        std::memcpy(storage + {right}, &rhs, sizeof rhs);",
                    f"        std::memcpy(storage + {context}, &context, sizeof context);",
                ]
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve the compare flags across the unconditional context load.", *raw, "    }"]
        elif kind == RECIPROCAL_DIFFERENCE_KIND:
            naked = True
            minuend = operand["minuend"]
            subtrahend = operand["subtrahend"]
            right_value = "(field ^ 0x9e3779b9u)"
            if operand["source"] == "receiver":
                parameters = ["const void*"]
                arguments = ["receiver"]
                first = min(0, minuend, subtrahend)
                end = max(0, minuend + 4, subtrahend + 4)
                replay_fits = end - first <= 65536
                replay_setup = [
                    f"        const std::uint32_t right = {right_value};",
                    f"        std::uint8_t storage[{end - first}]{{}};",
                    f"        std::memcpy(storage + {minuend - first}, &field, sizeof field);",
                    f"        std::memcpy(storage + {subtrahend - first}, &right, sizeof right);",
                    f"        const void* receiver = storage + {-first};",
                ]
            else:
                convention = "__cdecl"
                count = max(minuend, subtrahend) // 4
                parameters = ["std::uint32_t"] * count
                arguments = ["0u"] * count
                arguments[minuend // 4 - 1] = "field"
                arguments[subtrahend // 4 - 1] = "right"
                replay_setup = [f"        const std::uint32_t right = {right_value};"]
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {",
                    f"        // Subtract with dword wrap, then divide by {operand['divisor']} with truncation toward zero.",
                    *raw, "    }"]
        elif kind == REPEATED_FILL_KIND:
            naked = True
            count_index = operand["count_slot"] // 4 - 1
            seed_index = operand["seed_slot"] // 4 - 1
            destination_index = operand["destination_slot"] // 4 - 1
            count = max(stack_slots, max(count_index, seed_index, destination_index) + 1)
            convention = "__stdcall" if stack_slots else "__cdecl"
            parameters = ["std::uint32_t"] * count
            parameters[seed_index] = "const void*"
            parameters[destination_index] = "void*"
            arguments = ["0u"] * count
            arguments[seed_index] = "seed"
            arguments[destination_index] = "destination"
            stack_slots = 0
            replay_setup = [
                "        std::uint32_t words[5] = {1u, 2u, 3u, 4u, 5u};",
                "        auto* destination = &words[1];",
                f"        const auto* seed = reinterpret_cast<const void*>(reinterpret_cast<std::uintptr_t>(&field) - {operand['seed_offset'] & 0xffffffff:#x}u);",
            ]
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Read the seed before the zero-count branch and retain the caller's direction flag.", *raw, "    }"]
        elif kind == NULL_GUARDED_POINTER_KIND:
            naked = True
            parameters = ["const void* receiver"]
            arguments = ["receiver"]
            if stack_slots:
                parameters.extend(["std::uint32_t"] * (stack_slots + 1))
                arguments.extend(["0u"] * (stack_slots + 1))
            stack_slots = 0
            offsets = operand["offsets"]
            replay_setup = [f"        auto base = reinterpret_cast<std::uintptr_t>(&field) - {offsets[-1] & 0xffffffff:#x}u;"]
            for index, offset in enumerate(reversed(offsets[:-1])):
                value = "field ? base : 0u" if index == len(offsets) - 2 else "base"
                replay_setup.extend([
                    f"        const auto link_{index} = {value};",
                    f"        base = reinterpret_cast<std::uintptr_t>(&link_{index}) - {offset & 0xffffffff:#x}u;",
                ])
            replay_setup.append("        const auto* receiver = reinterpret_cast<const void*>(base);")
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Keep each pointer test before the guarded dereference.", *raw, "    }"]
        elif kind == CONDITIONAL_SCALAR_KIND:
            naked = True
            slot = 0 if operand["receiver"] else operand["displacement"]
            count = max(stack_slots, slot // 4)
            parameters = ["std::uint32_t"] * count
            arguments = ["0u"] * count
            if operand["receiver"]:
                convention = "__fastcall"
                parameters.insert(0, "const void* receiver")
                arguments.insert(0, "receiver")
                if count:
                    parameters.insert(1, "std::uint32_t")
                    arguments.insert(1, "0u")
                replay_setup = [
                    f"        const auto* receiver = reinterpret_cast<const void*>(reinterpret_cast<std::uintptr_t>(&field) - {operand['displacement'] & 0xffffffff:#x}u);",
                ]
            else:
                convention = "__stdcall" if stack_slots else "__cdecl"
                arguments[slot // 4 - 1] = "field"
            stack_slots = 0
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Both branch targets and their original returns are inside this body.", *raw, "    }"]
        elif kind in (FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, X87_CONSTANT_KIND):
            naked = True
            slots = [] if kind == X87_CONSTANT_KIND else operand["slots"]
            mode = None if kind == X87_CONSTANT_KIND else operand["mode"]
            count = max(stack_slots, max(slots, default=0) // 4)
            parameters = ["std::uint32_t"] * count
            arguments = ["0u"] * count
            convention = "__stdcall" if stack_slots else "__cdecl"
            stack_slots = 0
            if kind == FRAMED_SCALAR_KIND and slots:
                argument = slots[0] // 4 - 1
                if mode == "argument":
                    arguments[argument] = "field"
                else:
                    parameters[argument] = "void*"
                    arguments[argument] = "address"
                    replay_setup = [
                        "        std::uint32_t word = field;",
                        f"        auto* address = reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(&word) - {operand['offset'] & 0xffffffff:#x}u);",
                    ]
                    if mode == "store":
                        arguments[slots[1] // 4 - 1] = "~field"
            elif kind == SCALAR_SUBTRACT_KIND:
                fields = operand["fields"]
                if mode == "stack":
                    arguments[slots[0] // 4 - 1] = "field"
                    arguments[slots[1] // 4 - 1] = "0x80000000u"
                elif mode in ("stack_store", "receiver_store"):
                    replay_setup = [
                        "        std::uint32_t word = 0x80000000u;",
                        f"        auto* address = reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(&word) - {fields[0] & 0xffffffff:#x}u);",
                    ]
                    if mode == "stack_store":
                        parameters[slots[0] // 4 - 1] = "void*"
                        arguments[slots[0] // 4 - 1] = "address"
                        arguments[slots[1] // 4 - 1] = "field"
                    else:
                        arguments[slots[0] // 4 - 1] = "field"
                else:
                    low, high = min(0, *fields), max(0, *fields) + 4
                    replay_fits = high - low <= 65536
                    if replay_fits:
                        first, second = (offset - low for offset in fields)
                        replay_setup = [
                            f"        unsigned char storage[{high - low}]{{}};",
                            f"        auto* address = storage + {-low};",
                            "        const std::uint32_t rhs = 0x80000000u;",
                            f"        std::memcpy(storage + {first}, &field, sizeof field);",
                            f"        std::memcpy(storage + {second}, &rhs, sizeof rhs);",
                        ]
                if operand["receiver"]:
                    convention = "__fastcall"
                    parameters = ["void* receiver", *(["std::uint32_t"] if count else []), *parameters]
                    arguments = ["address", *(["0u"] if count else []), *arguments]
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve the exact register, flags and stack effects.", *raw, "    }"]
        elif kind == X87_LOAD_KIND:
            naked = True
            receiver = operand["receiver"]
            slot = operand["stack_slot"]
            scale = operand["scale"]
            width = operand["width"]
            convention = "__fastcall" if receiver else "__stdcall" if stack_slots else "__cdecl"
            count = max(stack_slots, slot // 4)
            positions = ["std::uint32_t"] * count
            values = ["0u"] * count
            if slot:
                if scale:
                    values[slot // 4 - 1] = "2u"
                else:
                    positions[slot // 4 - 1] = "const void*"
                    values[slot // 4 - 1] = "context"
            if receiver:
                parameters = ["const void* context"]
                arguments = ["context"]
                if count:
                    parameters.append("std::uint32_t")
                    arguments.append("0u")
            parameters.extend(positions)
            arguments.extend(values)
            stack_slots = 0
            bits = "field" if width == 4 else "static_cast<std::uint64_t>(field) << 32"
            bias = (operand["field"] + 2 * scale) & 0xffffffff
            replay_setup = [
                f"        const std::uint{width * 8}_t input_bits = {bits};",
                f"        auto context_value = reinterpret_cast<std::uintptr_t>(&input_bits) - {bias:#x}u;",
            ]
            for index, offset in enumerate(reversed(operand["offsets"])):
                replay_setup.extend([
                    f"        const auto pointer_{index} = context_value;",
                    f"        context_value = reinterpret_cast<std::uintptr_t>(&pointer_{index}) - {offset & 0xffffffff:#x}u;",
                ])
            replay_setup.append("        const auto* context = reinterpret_cast<const void*>(context_value);")
            raw = [f"        _emit {value:#x}" for value in bytes.fromhex(operand["instructions"])]
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", "        // Preserve x87 load and address calculation encodings.", *raw, ret, "    }"]
        elif kind == POINTER_PUBLICATION_KIND:
            naked = True
            parameters = ["void* receiver", "std::uint32_t", "const void* source"]
            arguments = ["receiver", "0u", "&field"]
            stack_slots = 0
            add = bytes.fromhex(routine["x86_bytes"])[12:17]
            body = [
                "    __asm {",
                "        mov eax, [esp + 4]",
                "        mov [ecx + 12], eax",
                "        mov eax, [eax]",
                "        mov [ecx + 4], eax",
                "        // ADD flags are visible to the caller. Preserve the accumulator encoding.",
                *[f"        _emit {byte:#x}" for byte in add],
                "        mov [ecx + 8], eax",
                "        ret 4",
                "    }",
            ]
        elif kind in (STACK_BOOL_KIND, ORDERED_STACK_RECEIVER_KIND):
            naked = True
            receiver = operand["receiver"] if kind == STACK_BOOL_KIND else True
            convention = "__fastcall" if receiver else "__stdcall" if stack_slots else "__cdecl"
            slots = max(stack_slots, operand.get("slot", 0) // 4)
            parameters = ["std::uint32_t"] * slots
            if kind == STACK_BOOL_KIND:
                arguments = ["0u"] * slots
                arguments[operand["slot"] // 4 - 1] = "field"
                offsets = [offset for offset in (operand["cleared"], operand["stored"]) if offset is not None]
            else:
                arguments = [f"(field ^ {slot * 0x31415926 & 0xffffffff:#x}u)" for slot in range(slots)]
                offsets = [op["store"] for op in operand["operations"] if "store" in op]
            if receiver:
                parameters = ["void* receiver", "std::uint32_t", *parameters]
                arguments = ["receiver", "0u", *arguments]
                low, high = min(0, *offsets), max(0, *offsets) + 4
                replay_fits = high - low <= 65536
                replay_setup = [f"        unsigned char actual[{high - low}]{{}}, expected[{high - low}]{{}};",
                                f"        void* receiver = actual + {-low};",
                                "        std::memset(actual, 0xad, sizeof actual);",
                                "        std::memcpy(expected, actual, sizeof actual);"]
            stack_slots = 0
            body = ["    __asm {", "        // Preserve argument reads and writes in their decoded order.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])], "    }"]
        elif kind == STACK_DWORD_COPY_KIND:
            naked = True
            receiver = operand["receiver"]
            convention = "__fastcall" if receiver else "__stdcall" if stack_slots else "__cdecl"
            loads = dict(operand["loads"])
            stores = operand["stores"]
            slots = max(stack_slots, max(loads.values()) // 4)
            parameters = ["std::uint32_t"] * slots
            arguments = [f"(field ^ {slot * 0x31415926 & 0xffffffff:#x}u)" for slot in range(slots)]
            base = operand["base"]
            if receiver:
                parameters = ["void* destination", "std::uint32_t", *parameters]
                arguments = ["destination", "0u", *arguments]
            else:
                parameters[loads[base] // 4 - 1] = "void* destination"
                arguments[loads[base] // 4 - 1] = "destination"
            low = min(0, *(offset for _, offset in stores))
            high = max(0, *(offset for _, offset in stores)) + 4
            replay_fits = high - low <= 2 * 1024 * 1024
            if replay_fits:
                width = high - low
                expected_ret = ("reinterpret_cast<std::uintptr_t>(destination)" if base == 0 else
                                arguments[loads[0] // 4 - 1 + (2 if receiver else 0)])
                replay_setup = [
                    f"        std::vector<unsigned char> actual({width}), expected({width});",
                    f"        void* destination = actual.data() + {-low};",
                    f"        const std::uint32_t expected_return = {expected_ret};",
                ]
                for index, (source, offset) in enumerate(stores):
                    value = arguments[loads[source] // 4 - 1 + (2 if receiver else 0)]
                    replay_setup.extend([
                        f"        const std::uint32_t copied_{index} = {value};",
                        f"        std::memcpy(expected.data() + {offset - low}, &copied_{index}, sizeof copied_{index});",
                    ])
            stack_slots = 0
            body = ["    __asm {", "        // Keep each MOV and the near return in its original order.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])],
                    "    }"]
        elif kind == SCALED_RECEIVER_ADD_KIND:
            naked = True
            parameters = ["const void* receiver", "std::uint32_t", *["std::uint32_t"] * stack_slots]
            arguments = ["receiver", "0u", *["0u"] * stack_slots]
            arguments[1 + operand["index_slot"] // 4] = "field"
            stack_slots = 0
            offset = operand["value_offset"]
            if offset is None:
                replay_setup = ["        std::uintptr_t address = 0x80000000u;"]
            else:
                replay_setup = [
                    "        const std::uint32_t value = 0x80000000u;",
                    f"        auto address = reinterpret_cast<std::uintptr_t>(&value) - {offset & 0xffffffff:#x}u;",
                ]
            offset = operand["pointer_offset"]
            if offset is not None:
                replay_setup.extend([
                    "        const auto pointer = address;",
                    f"        address = reinterpret_cast<std::uintptr_t>(&pointer) - {offset & 0xffffffff:#x}u;",
                ])
            replay_setup.append("        const auto* receiver = reinterpret_cast<const void*>(address);")
            body = ["    __asm {", "        // Preserve the scaled expression's registers and final ADD flags.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])], "    }"]
        elif kind in (STACK_TRANSFER_KIND, SCALAR_ADD_KIND, SCALED_UPDATE_KIND):
            naked = True
            field = operand.get("field")
            first_slot = operand.get("first_slot", 0)
            second_slot = operand.get("second_slot", 0)
            receiver_leaf = kind == STACK_TRANSFER_KIND or field is not None
            convention = "__fastcall" if receiver_leaf else "__stdcall" if stack_slots else "__cdecl"
            first = operand.get("source_slot", first_slot)
            if kind == SCALED_UPDATE_KIND:
                first, second_slot = operand["index_slot"], operand["pointer_slot"]
            count = max(stack_slots, first // 4, second_slot // 4)
            formal = ["std::uint32_t"] * count
            values = ["0u"] * count
            replay_setup = []
            if first:
                values[first // 4 - 1] = "field"
            if second_slot:
                values[second_slot // 4 - 1] = "0x80000000u"
            if kind == SCALED_UPDATE_KIND:
                formal[second_slot // 4 - 1] = "std::uint32_t* destination"
                values[second_slot // 4 - 1] = "&word"
                replay_setup = ["        std::uint32_t word = 0x80000000u;"]
                offset = operand.get("target_offset", 0)
                if offset:
                    values[second_slot // 4 - 1] = "destination"
                    replay_setup.extend([
                        f"        const auto address = reinterpret_cast<std::uintptr_t>(&word) - {offset & 0xffffffff:#x}u;",
                        "        auto* destination = reinterpret_cast<std::uint32_t*>(address);",
                    ])
            if receiver_leaf:
                offset = operand["offset"] if kind == STACK_TRANSFER_KIND else field
                width = operand.get("width",4)
                parameters.append("void* context")
                arguments.append("context")
                replay_setup = [
                    f"        unsigned char storage[{width}]{{}};",
                    "        const auto cell = reinterpret_cast<std::uintptr_t>(storage);",
                    f"        auto* context = reinterpret_cast<void*>(cell - {offset & 0xffffffff:#x}u);",
                ]
                if kind == SCALAR_ADD_KIND:
                    replay_setup.append("        std::memcpy(storage, &field, sizeof field);")
                if count:
                    parameters.append("std::uint32_t")
                    arguments.append("0u")
            parameters.extend(formal)
            arguments.extend(values)
            stack_slots = 0
            encoded = bytes.fromhex(operand["transfer" if kind == STACK_TRANSFER_KIND else "calculation"])
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", "        // Preserve the verified scalar instruction encodings.",
                    *[f"        _emit {value:#x}" for value in encoded], ret, "    }"]
        elif kind == INDEXED_RECEIVER_KIND:
            naked = True
            parameters = ["std::uintptr_t base", "std::uint32_t"] + ["std::uint32_t"] * stack_slots
            arguments = ["base", "0u"] + ["0u"] * stack_slots
            arguments[1 + operand["index_slot"] // 4] = "field"
            stack_slots = 0
            target = "reinterpret_cast<std::uintptr_t>(&field)" if operand["load"] else "0x8000a000u"
            replay_setup = [
                f"        const std::uintptr_t target = {target};",
                f"        auto base = target - (field * {operand['stride']:#x}u + {operand['displacement']:#x}u);",
            ]
            for index, offset in enumerate(reversed(operand["fields"])):
                replay_setup.extend([
                    f"        const auto pointer_{index} = base;",
                    f"        base = reinterpret_cast<std::uintptr_t>(&pointer_{index}) - {offset & 0xffffffff:#x}u;",
                ])
            raw = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])]
            body = ["    __asm {", "        // Preserve the indexed calculation, register state and flags.", *raw, "    }"]
        elif kind in (INDEXED_ADDRESS_KIND, STACK_REMAINDER_KIND):
            naked = True
            indexed = kind == INDEXED_ADDRESS_KIND
            first_slot = operand["index_slot" if indexed else "dividend_slot"]
            other_slot = 0 if indexed else operand["divisor_slot"]
            field_offset = operand["field"]
            convention = "__fastcall" if indexed else "__stdcall" if stack_slots else "__cdecl"
            count = max(stack_slots, first_slot // 4, other_slot // 4)
            positions = ["std::uint32_t"] * count
            values = ["0u"] * count
            values[first_slot // 4 - 1] = "field"
            if other_slot:
                values[other_slot // 4 - 1] = "3u"
            field_reference = None
            if field_offset is not None:
                bias = max(-field_offset, 0)
                cell = max(field_offset, 0)
                replay_fits = abs(field_offset) <= 65536
                replay_setup = [
                    f"        unsigned char storage[{abs(field_offset) + 4}]{{}};",
                    f"        auto* context = storage + {bias};",
                ]
                field_reference = "const void* context"
                field_value = "0x8000a000u" if indexed else "field"
                if indexed:
                    replay_setup.append("        const std::uint32_t base = 0x8000a000u;")
                    field_value = "base"
                replay_setup.append(f"        std::memcpy(storage + {cell}, &{field_value}, sizeof(std::uint32_t));")
            if indexed:
                parameters = [field_reference or "std::uint32_t base", "std::uint32_t"]
                arguments = ["context" if field_reference else "0x8000a000u", "0u"]
            elif field_reference:
                positions[first_slot // 4 - 1] = field_reference
                values[first_slot // 4 - 1] = "context"
            parameters.extend(positions)
            arguments.extend(values)
            stack_slots = 0
            encoded = bytes.fromhex(operand["address_instructions" if indexed else "remainder_instructions"])
            calculation = "indexed address arithmetic" if indexed else "unsigned division and remainder"
            raw = [f"        _emit {value:#x}" for value in encoded]
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = [
                "    __asm {",
                f"        mov eax, [esp + {first_slot}]",
                f"        // Preserve the encodings and register effects of the {calculation}.",
                *raw,
                ret,
                "    }",
            ]
        elif kind == STACK_COMPARE_KIND:
            naked = True
            convention = "__stdcall" if stack_slots else "__cdecl"
            left_slot, right_slot = operand["left_slot"], operand["right_slot"]
            count = max(stack_slots, left_slot // 4, right_slot // 4)
            parameters.extend(["std::uint32_t"] * count)
            arguments.extend(["0u"] * count)
            for slot, value in ((left_slot, "&field"), (right_slot, "&right")):
                parameters[slot // 4 - 1] = "const std::uint32_t*"
                arguments[slot // 4 - 1] = value
            stack_slots = 0
            replay_setup = ["        const std::uint32_t right = 0x80000000u;"]
            if routine["x86_bytes"].endswith("c3"):
                ret = "        _emit 0xc3"
            elif routine["stack_bytes"]:
                ret = f"        ret {routine['stack_bytes']}"
            else:
                ret = "        ret 0"
            compare = "        cmp ecx, [edx]"
            if operand["encoding"] == "sbb_neg":
                result = [compare, "        _emit 0x1b  // sbb eax, eax", "        _emit 0xc0", "        neg eax"]
            else:
                result = [f"        _emit {operand['zero_opcode']:#x}  // xor eax, eax",
                          "        _emit 0xc0", compare, f"        {operand['condition']} al"]
            body = [
                "    __asm {",
                f"        mov eax, [esp + {left_slot}]",
                "        mov ecx, [eax]",
                f"        mov edx, [esp + {right_slot}]",
                *result,
                ret,
                "    }",
            ]
        elif kind in SUBTRACT_SHIFT_KINDS:
            naked = True
            minuend, subtrahend, shift = (operand[key] for key in ("minuend", "subtrahend", "shift"))
            if kind == "subtract_shift_stack":
                parameters.extend(["std::uint32_t", "std::uint32_t"])
                arguments.extend(["0x80000000u", "field"])
                base = "esp"
            else:
                parameters.append("const void* context")
                lo = min(0, minuend, subtrahend)
                hi = max(0, minuend + 4, subtrahend + 4)
                replay_fits = hi - lo <= 65536
                arguments.append(f"storage + {-lo}")
                replay_setup = [
                    f"        unsigned char storage[{hi - lo}]{{}};",
                    "        const std::uint32_t start = 0x80000000u;",
                    f"        std::memcpy(storage + {subtrahend - lo}, &start, sizeof start);",
                    f"        std::memcpy(storage + {minuend - lo}, &field, sizeof field);",
                ]
                base = "ecx"
            body = [
                "    __asm {",
                f"        mov eax, [{base}{minuend:+d}]",
                f"        sub eax, [{base}{subtrahend:+d}]",
                f"        sar eax, {shift}",
                "        _emit 0xc3",
                "    }",
            ]
        elif kind in STATE_LEAF_KINDS:
            naked = True
            offset = operand["offset"]
            context_bias = max(-offset, 0)
            cell_index = max(offset, 0)
            replay_fits = abs(offset) <= 65536
            parameters.append("void* context")
            arguments.append(f"storage + {context_bias}")
            replay_setup = [
                f"        alignas(std::uint32_t) unsigned char storage[{abs(offset) + 4}]{{}};",
                f"        std::memcpy(storage + {cell_index}, &field, sizeof field);",
            ]
            if kind == "atomic_increment_field":
                instructions = [f"        add ecx, {offset}"] if operand["adjusted"] else []
                instructions.extend(["        mov eax, 1", "        lock xadd [ecx], eax", "        inc eax"])
            else:
                zero_opcode = routine["x86_bytes"][:2]
                condition = "sete" if operand["condition"] == "equal" else "setne"
                instructions = [f"        _emit 0x{zero_opcode}  // xor eax, eax", "        _emit 0xc0",
                                f"        cmp [ecx{offset:+d}], eax", f"        {condition} al"]
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", *instructions, ret, "    }"]
        elif kind in IMMEDIATE_STORE_KINDS:
            naked = True
            offset, width, value = (operand[key] for key in ("offset", "width", "value"))
            immediate_bias = max(-offset, 0)
            immediate_index = max(offset, 0)
            replay_fits = abs(offset) <= 65536
            replay_setup = [
                f"        unsigned char storage[{abs(offset) + width}]{{}};",
                f"        auto* destination = storage + {immediate_bias};",
                f"        std::memset(storage + {immediate_index}, {((value & 0xff) ^ 0xff)}, {width});",
            ]
            if kind == "store_immediate_stack_pointer":
                source_offset = operand["stack_argument"]
                convention = "__stdcall" if stack_slots else "__cdecl"
                parameter_count = max(stack_slots, source_offset // 4)
                parameters.extend(["std::uint32_t"] * parameter_count)
                arguments.extend(["0u"] * parameter_count)
                parameters[source_offset // 4 - 1] = "void* destination"
                arguments[source_offset // 4 - 1] = "destination"
                stack_slots = 0
                instructions = [f"        mov eax, [esp+{source_offset}]"]
                base = "eax"
            else:
                parameters.append("void* destination")
                arguments.append("destination")
                instructions = []
                base = "ecx"
                if kind == "store_immediate_return_receiver":
                    first, second = routine["x86_bytes"][:2], routine["x86_bytes"][2:4]
                    instructions = [f"        _emit 0x{first}  // mov eax, ecx", f"        _emit 0x{second}"]
                    base = "eax"
            size = "byte" if width == 1 else "dword"
            instructions.append(f"        mov {size} ptr [{base}{offset:+d}], {value:#x}")
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", *instructions, ret, "    }"]
        elif kind in POINTER_KINDS:
            naked = True
            source_offset = operand["source"]
            if kind == "field_address":
                parameters.append("const void* context")
                arguments.append("reinterpret_cast<const void*>(static_cast<std::uintptr_t>(field))")
                instructions = [f"        lea eax, [ecx{source_offset:+d}]"]
            else:
                target_offset = operand["target"]
                target_bias = max(-target_offset, 0)
                target_index = max(target_offset, 0)
                replay_fits = abs(target_offset) <= 65536
                replay_setup = [
                    f"        unsigned char target[{abs(target_offset) + 4}]{{}};",
                    f"        auto* pointer = target + {target_bias};",
                    f"        std::memcpy(target + {target_index}, &field, sizeof field);",
                ]
                if kind == "dereference_stack_pointer":
                    convention = "__stdcall" if stack_slots else "__cdecl"
                    parameter_count = max(stack_slots, source_offset // 4)
                    parameters.extend(["std::uint32_t"] * parameter_count)
                    arguments.extend(["0u"] * parameter_count)
                    parameters[source_offset // 4 - 1] = "const void* pointer"
                    arguments[source_offset // 4 - 1] = "pointer"
                    stack_slots = 0
                    base = "esp"
                else:
                    context_bias = max(-source_offset, 0)
                    source_index = max(source_offset, 0)
                    replay_fits = replay_fits and abs(source_offset) <= 65536
                    replay_setup.extend([
                        f"        unsigned char receiver[{abs(source_offset) + 4}]{{}};",
                        f"        std::memcpy(receiver + {source_index}, &pointer, sizeof pointer);",
                    ])
                    parameters.append("const void* context")
                    arguments.append(f"receiver + {context_bias}")
                    base = "ecx"
                instructions = [f"        mov eax, [{base}{source_offset:+d}]",
                                f"        mov eax, [eax{target_offset:+d}]"]
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", *instructions, ret, "    }"]
        elif cdecl or kind == "return_ecx":
            parameters.append("std::uint32_t value")
            arguments.append("field")
            body = ["    return value;"]
        elif kind in FIELD_TYPES:
            scalar_type, width = FIELD_TYPES[kind]
            parameters.append("const void* context")
            arguments.append(f"storage + {max(-operand, 0)}")
            body = [
                f"    {scalar_type} value;",
                f"    std::memcpy(&value, static_cast<const unsigned char*>(context) + ({operand}), sizeof value);",
                "    return static_cast<std::uint32_t>(value);",
            ]
            field, context = max(operand, 0), max(-operand, 0)
            replay_setup = [
                f"        unsigned char storage[{field + context + width}]{{}};",
                f"        std::memcpy(storage + {field}, &field, {width});",
            ]
        elif kind == "empty":
            body = []
        else:
            body = [f"    return {operand:#010x}u;"]
        if stack_slots:
            if cdecl:
                stack_slots -= 1  # The forwarded first argument already occupies a stack slot.
            elif parameters:
                # A register leaf ignores EDX. Reserve that register so the
                # remaining ABI slots are on the stack and the callee pops them.
                parameters.append("std::uint32_t")
                arguments.append("0u")
            if cdecl or not parameters:
                convention = "__stdcall"
            parameters.extend(["std::uint32_t"] * stack_slots)
            arguments.extend(["0u"] * stack_slots)
        if kind in BYTE_RESULT_KINDS:
            # A C++ computation may zero-extend AL or change flags. Keep the partial-register instruction.
            naked = True
            if kind == "constant_low8":
                instructions = [f"        mov al, {operand:#x}"]
            elif kind == "zero_low8":
                opcode = routine["x86_bytes"][:2]
                instructions = [f"        _emit 0x{opcode}  // xor al, al", "        _emit 0xc0"]
            elif kind == FRAME_ZERO_LOW8_KIND:
                frame = routine["x86_bytes"][2:6]
                opcode = routine["x86_bytes"][6:8]
                instructions = ["        push ebp", f"        _emit 0x{frame[:2]}  // mov ebp, esp",
                                f"        _emit 0x{frame[2:]}", f"        _emit 0x{opcode}  // xor al, al",
                                "        _emit 0xc0", "        pop ebp"]
            else:
                instructions = [f"        mov al, byte ptr [ecx{operand:+d}]"]
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", *instructions, ret, "    }"]
            result_type = "std::uint8_t"
        elif kind == X87_LOAD_KIND or (kind == FIXED_ADDRESS_LOAD_KIND and operand["result"] == "st0"):
            result_type = "float" if operand["width"] == 4 else "double"
        elif kind == X87_CONSTANT_KIND:
            result_type = "double"
        elif kind == REALIGNED_X87_COPY_KIND or (kind == FRAMED_SCALAR_KIND and operand["mode"] == "empty"):
            result_type = "void"
        else:
            result_type = "void" if kind in ("empty", "store_immediate_field", STACK_SWAP_KIND, STACK_TRANSFER_KIND, SCALED_UPDATE_KIND) else "std::uint32_t"
        signature = f'{result_type} {convention} {symbol}({", ".join(parameters)})'
        declaration = f'extern "C" {signature}'
        call = f'{symbol}({", ".join(arguments)})'
        if pointer_store:
            case = [
                f"        const std::uint32_t expected = field + ({operand:#x}u);",
                "        std::uint32_t stored = ~expected;",
                f"        const auto destination = {call};",
                "        if (destination != reinterpret_cast<std::uintptr_t>(&stored) || stored != expected) return 3;",
                "        return print_result(stored);",
            ]
        elif not replay_fits or ((kind in FIELD_TYPES or kind == "store_stack_value_to_field")
                                 and abs(operand) > 65536):
            case = ["        return 3;"]  # The exported function still accepts caller-supplied storage.
        elif kind == NARROW_POINTER_LOAD_KIND and operand["mode"] == "partial":
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                "        if ((result & 0xffffff00u) != (target & 0xffffff00u)) return 3;",
                "        return print_result(result & 0xffu);",
            ]
        elif kind == FIXED_STACK_STORE_KIND:
            case = [
                *replay_setup,
                f"        static_cast<void>({call});",
                *fixed_store_checks,
                "        return print_result(field);",
            ]
        elif kind == FIXED_DESCRIPTOR_STORE_KIND:
            case = [
                *replay_setup,
                f"        if ({call} != reinterpret_cast<std::uintptr_t>(destination) || !check_stores()) return 3;",
                f"        std::memcpy(storage + {pointer_index}, &field, sizeof field);",
                f"        receiver = reinterpret_cast<const void*>(reinterpret_cast<std::uintptr_t>(storage + {pointer_index}) - {state_bias:#x}u);",
                f"        if ({call} != reinterpret_cast<std::uintptr_t>(destination) || !check_stores()) return 3;",
                "        return print_result(field);",
            ]
        elif kind == REALIGNED_X87_COPY_KIND:
            example_offset = operand["destination_offset"]
            lane_count = operand["lanes"]
            lower, upper = min(0, example_offset), max(0, example_offset + lane_count * 4)
            if upper - lower <= 1024 * 1024:
                case = [
                    f"        std::vector<unsigned char> actual({upper - lower + 32}, 0x5a);",
                    "        auto expected = actual;",
                    f"        auto* receiver = actual.data() + {16 - lower};",
                    f"        std::uint32_t source[{lane_count}]{{}};",
                    "        for (unsigned i = 0; i < sizeof(source) / sizeof(*source); ++i)",
                    "            source[i] = 0x3f000000u | ((field + i) & 0x007fffffu);",
                    f"        std::memcpy(expected.data() + {16 - lower + example_offset}, source, sizeof source);",
                    f"        {call};",
                    "        if (actual != expected) return 3;",
                    "        return print_result(source[0]);",
                ]
            else:
                case = ["        return 4;"]
        elif kind == RECEIVER_DIRTY_STATE_KIND:
            field_index = operand["field"] - start
            flag_index = operand["flags"] - start
            case = [*replay_setup,
                    "        unsigned char expected[sizeof storage];",
                    "        std::memcpy(expected, storage, sizeof storage);",
                    f"        const std::uint32_t state = {operand['state']:#x}u;",
                    "        if (field != state) {",
                    "            std::uint16_t dirty;",
                    f"            std::memcpy(&dirty, expected + {flag_index}, sizeof dirty);",
                    f"            dirty |= {operand['mask']:#x}u;",
                    f"            std::memcpy(expected + {flag_index}, &dirty, sizeof dirty);",
                    f"            std::memcpy(expected + {field_index}, &state, sizeof state);",
                    "        }",
                    f"        const auto result = {call};",
                    "        if (result != state || std::memcmp(storage, expected, sizeof storage)) return 3;",
                    "        return print_result(result);"]
        elif kind == ORDERED_RECEIVER_COPY_KIND:
            case = ordered_copy_replay(operand["operations"], call)
        elif kind == FRAMED_SCALAR_KIND and operand["mode"] == "empty":
            case = [f"        {call};", "        return print_result(0u);"]
        elif kind == FRAMED_SCALAR_KIND and operand["mode"] == "store":
            case = [*replay_setup,
                    f"        if ({call} != reinterpret_cast<std::uintptr_t>(address) || word != ~field) return 3;",
                    "        return print_result(word);"]
        elif kind == SCALAR_SUBTRACT_KIND and operand["mode"] in ("stack_store", "receiver_store"):
            case = [*replay_setup, f"        {call};", "        return print_result(word);"]
        elif kind == X87_CONSTANT_KIND:
            case = [f"        return print_result(static_cast<std::uint32_t>({call}));"]
        elif kind == RECIPROCAL_DIFFERENCE_KIND:
            case = [
                *replay_setup,
                "        const std::uint32_t difference = field - right;",
                "        std::int32_t signed_difference;",
                "        std::memcpy(&signed_difference, &difference, sizeof difference);",
                f"        if ({call} != static_cast<std::uint32_t>(signed_difference / {operand['divisor']})) return 3;",
                "        return print_result(difference);",
            ]
        elif kind == REPEATED_FILL_KIND:
            arguments[count_index] = "3u"
            fill_call = f'{symbol}({", ".join(arguments)})'
            case = [
                *replay_setup,
                f"        if ({call} != field || words[0] != 1 || words[1] != 2 || words[2] != 3 ||",
                "            words[3] != 4 || words[4] != 5) return 3;",
                f"        if ({fill_call} != field || words[0] != 1 || words[1] != field || words[2] != field ||",
                "            words[3] != field || words[4] != 5) return 3;",
                "        return print_result(field);",
            ]
        elif kind == X87_LOAD_KIND or (kind == FIXED_ADDRESS_LOAD_KIND and operand["result"] == "st0"):
            width = operand["width"]
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                f"        std::uint{width * 8}_t result_bits = 0;",
                "        std::memcpy(&result_bits, &result, sizeof result_bits);",
            ]
            if width == 4:
                case.append("        return print_result(result_bits);")
            else:
                case.append('        return std::printf("%016llx\\n", static_cast<unsigned long long>(result_bits)) < 0 ? 1 : 0;')
        elif kind == POINTER_PUBLICATION_KIND:
            case = [
                "        std::uint32_t receiver[4] = {0x9e3779b9u, 0u, 0u, 0u};",
                f"        const auto expected = field + {operand:#x}u;",
                f"        if ({call} != expected || receiver[0] != 0x9e3779b9u ||",
                "            receiver[1] != field || receiver[2] != expected ||",
                "            receiver[3] != reinterpret_cast<std::uintptr_t>(&field)) return 3;",
                "        auto* alias = &receiver[3];",
                "        const auto published = reinterpret_cast<std::uintptr_t>(alias);",
                f"        const auto alias_expected = published + {operand:#x}u;",
                f"        if ({symbol}(receiver, 0u, alias) != alias_expected ||",
                "            receiver[0] != 0x9e3779b9u || receiver[1] != published ||",
                "            receiver[2] != alias_expected || receiver[3] != published) return 3;",
                "        return print_result(expected);",
            ]
        elif kind == SCALED_RECEIVER_ADD_KIND:
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                f"        if (result != 0x80000000u + field * {operand['multiplier']:#x}u) return 3;",
                "        return print_result(result);",
            ]
        elif kind == SCALED_UPDATE_KIND:
            case = [
                *replay_setup,
                f"        {call};",
                f"        if (word != 0x80000000u + field * {operand['multiplier']:#x}u) return 3;",
                "        return print_result(word);",
            ]
        elif kind == STACK_BOOL_KIND:
            normalized = "static_cast<std::uint32_t>((field & 0xffu) != 0)"
            case = [*replay_setup, f"        const auto bit = {normalized};"]
            if operand["receiver"]:
                if operand["cleared"] is not None:
                    case.append(f"        std::memset(expected + {operand['cleared'] - low}, 0, 4);")
                case.extend([f"        std::memcpy(expected + {operand['stored'] - low}, &bit, sizeof bit);",
                             f"        const auto result = {call};",
                             "        if (result != bit || std::memcmp(actual, expected, sizeof actual)) return 3;",
                             "        return print_result(result);"])
            else:
                base, step = (operand[key] & 0xffffffff for key in ("base", "step"))
                case.extend([f"        const auto result = {call};",
                             f"        if (result != {base:#x}u + bit * {step:#x}u) return 3;",
                             "        return print_result(result);"])
        elif kind == ORDERED_STACK_RECEIVER_KIND:
            case = [*replay_setup]
            for i, op in enumerate(operand["operations"]):
                if "store" in op:
                    argument = arguments[1 + op["slot"] // 4]
                    case.extend([f"        const std::uint32_t word_{i} = {argument};",
                                 f"        std::memcpy(expected + {op['store'] - low}, &word_{i}, sizeof word_{i});"])
            expected_return = arguments[1 + operand["return_slot"] // 4]
            case.extend([f"        const auto result = {call};",
                         f"        if (result != {expected_return} || std::memcmp(actual, expected, sizeof actual)) return 3;",
                         "        return print_result(result);"])
        elif kind == STACK_DWORD_COPY_KIND:
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                "        if (result != expected_return || actual != expected) return 3;",
                "        return print_result(field);",
            ]
        elif kind == STACK_TRANSFER_KIND:
            case = [
                *replay_setup,
                f"        {call};",
                "        std::uint32_t value = 0;",
                f"        std::memcpy(&value, storage, {operand['width']});",
                "        return print_result(value);",
            ]
        elif kind == FRAMED_SSE_TRANSFER_KIND:
            case = [
                *replay_setup,
                f"        if ({call} != reinterpret_cast<std::uintptr_t>(argument)) return 3;",
            ]
            if operation == "broadcast":
                case.append("        if (argument[0] != field || argument[1] != field ||"
                            " argument[2] != field || argument[3] != field) return 3;")
            else:
                actual = "vector_field" if operation == "store" else "argument"
                case.append(f"        if (std::memcmp({actual}, values, sizeof values)) return 3;")
            case.append("        return print_result(field);")
        elif kind in (ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND):
            case = [
                *replay_setup,
                f"        if ({call} != reinterpret_cast<std::uintptr_t>(receiver) ||",
                "            std::memcmp(storage, expected, sizeof storage)) return 3;",
                *fixed_checks,
                "        return print_result(field);",
            ]
        elif kind == INLINE_DESCRIPTOR_KIND:
            displacement = operand["displacement"] & 0xffffffff
            case = [
                "        std::uint32_t receiver[4] = {0u, 0u, 0u, 0x5a5a5a5au};",
                "        const auto base = reinterpret_cast<std::uintptr_t>(receiver);",
                f"        if ({call} != base || receiver[0] != base + {displacement:#x}u ||",
                f"            receiver[1] != field || receiver[2] != {operand['tag']:#x}u ||",
                "            receiver[3] != 0x5a5a5a5au) return 3;",
                "        return print_result(field);",
            ]
        elif kind == INTERLEAVED_PAIR_KIND:
            case = [
                *replay_setup,
                "        std::uint32_t first_value, second_value;",
                f"        if ({call} != second) return 3;",
                f"        std::memcpy(&first_value, target_storage + {da-low}, sizeof first_value);",
                f"        std::memcpy(&second_value, target_storage + {db-low}, sizeof second_value);",
                "        if (first_value != field || second_value != second) return 3;",
                f"        source = target_storage + {overlap_bias-low};",
                f"        std::memcpy(target_storage + {overlap_bias+sa-low}, &field, sizeof field);",
                f"        std::memcpy(target_storage + {overlap_bias+sb-low}, &second, sizeof second);",
                f"        if ({call} != field) return 3;",
                f"        std::memcpy(&first_value, target_storage + {da-low}, sizeof first_value);",
                f"        std::memcpy(&second_value, target_storage + {db-low}, sizeof second_value);",
                "        if (first_value != field || second_value != field) return 3;",
                "        return print_result(field);",
            ]
        elif kind == PAIR_STORE_KIND:
            expected_first, expected_second = ("second", "field") if operand.get("reversed_arguments") else ("field", "second")
            case = [
                *replay_setup,
                f"        if ({call} != reinterpret_cast<std::uintptr_t>(receiver)) return 3;",
                "        std::uint32_t first_value, second_value;",
                f"        std::memcpy(&first_value, receiver + ({first}), sizeof first_value);",
                f"        std::memcpy(&second_value, receiver + ({second}), sizeof second_value);",
                f"        if (first_value != {expected_first} || second_value != {expected_second}) return 3;",
                "        return print_result(field);",
            ]
        elif kind == STACK_SWAP_KIND:
            case = [
                "        std::uint32_t left = field, right = ~field;",
                f"        {call};",
                "        if (left != ~field || right != field) return 3;",
                "        return print_result(left);",
            ]
        elif kind == "store_stack_value_to_field":
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                "        std::uint32_t stored;",
                f"        std::memcpy(&stored, storage + {field_offset}, sizeof stored);",
                "        if (stored != field || result != field) return 3;",
                "        return print_result(stored);",
            ]
        elif kind == "atomic_increment_field":
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                "        std::uint32_t stored;",
                f"        std::memcpy(&stored, storage + {cell_index}, sizeof stored);",
                "        if (result != field + 1u || stored != result) return 3;",
                "        return print_result(result);",
            ]
        elif kind in IMMEDIATE_STORE_KINDS:
            case = [*replay_setup]
            if result_type == "void":
                case.append(f"        {call};")
            else:
                case.append(f"        if ({call} != reinterpret_cast<std::uintptr_t>(destination)) return 3;")
            case.extend([
                "        std::uint32_t stored = 0;",
                f"        std::memcpy(&stored, storage + {immediate_index}, {width});",
                f"        if (stored != {value:#x}u) return 3;",
                "        return print_result(stored);",
            ])
        elif kind == "empty":
            case = [f"        {call};", "        return print_result(0u);"]
        else:
            case = [*replay_setup, f"        return print_result({call});"]
        declarations.append(declaration + ";")
        if kind == "empty" and routine["x86_bytes"] == "c3":
            # MSVC can encode even the inline RET mnemonic as RET imm16 0.
            naked = True
            body = ["    __asm _emit 0xc3  // near return without stack cleanup"]
        definition = f'extern "C" __declspec(naked) {signature}' if naked else declaration
        bodies.extend([definition + " {", *body, "}", ""])
        replay.extend([f'    if (symbol == "{symbol}") {{', *case, "    }"])
    replay.extend(["    return 2;", "}"])
    out.mkdir(parents=True, exist_ok=False)
    for name, lines in (("leaves.hpp", declarations), ("leaves.cpp", bodies), ("main.cpp", replay)):
        (out / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = {"schema": "win2win.win32-source.v1", "machine": "i386",
                "original_sha256": digest, "sources": ["leaves.cpp", "main.cpp"], "routines": routines}
    if fixed_data_fixture_base is not None:
        manifest["fixed_data_fixture_base"] = fixed_data_fixture_base
    (out / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--entry", action="append", default=[], type=lambda value: int(value, 0),
                        help="original virtual address; repeat for multiple leaves")
    parser.add_argument("--named-entry", action="append", default=[], metavar="NAME=VA",
                        help="emit a leaf under a supplied C identifier")
    parser.add_argument("--out", required=True, type=Path, help="new project directory")
    parser.add_argument("--build", action="store_true", help="compile replay.exe with MSVC x86")
    parser.add_argument("--allow-fixed-addresses", action="store_true",
                        help="allow absolute data operands from a relocation-stripped input PE")
    parser.add_argument("--fixed-data-fixture-base", type=lambda value: int(value, 0),
                        help="reserve synthetic replay data inside a fixture PE linked at this address")
    args = parser.parse_args()
    if not args.entry and not args.named_entry:
        parser.error("supply --entry or --named-entry")
    try:
        entries = dict.fromkeys(args.entry)
        for item in args.named_entry:
            name, separator, value = item.partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise ValueError(f"invalid named entry {item!r}")
            address = int(value, 0)
            if address in entries:
                raise ValueError(f"duplicate entry address {address:#x}")
            entries[address] = name
        image = args.input.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            routines = []
            for entry, name in entries.items():
                routine = recover(pe, entry, allow_fixed_addresses=args.allow_fixed_addresses)
                if name is not None:
                    routine["symbol"] = name
                routines.append(routine)
        if len({routine["symbol"] for routine in routines}) != len(routines):
            raise ValueError("duplicate emitted symbol")
        fixture_base = args.fixed_data_fixture_base
        emit(args.out, routines, hashlib.sha256(image).hexdigest(), fixed_data_fixture_base=fixture_base)
        if args.build:
            build = Path(__file__).with_name("build_win32.py")
            placement = ["--fixed-base", hex(fixture_base)] if fixture_base is not None else []
            subprocess.run([sys.executable, "-B", build, args.out / "leaves.cpp",
                            args.out / "main.cpp", "--out", args.out / "replay.exe", "--map", *placement], check=True)
    except (OSError, ValueError, pefile.PEFormatError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(args.out / "source-manifest.json")


if __name__ == "__main__":
    main()
