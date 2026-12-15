"""Emit source and native replay drivers from qualified i386 leaf descriptions."""

import json

from leaf_decode import (
    ARGUMENT_INIT_KIND,
    BYTE_RESULT_KINDS,
    CONDITIONAL_SCALAR_KIND,
    FIELD_TYPES,
    FIXED_ADDRESS_KINDS,
    FIXED_ADDRESS_LOAD_KIND,
    FIXED_DESCRIPTOR_STORE_KIND,
    FIXED_STACK_STORE_KIND,
    FRAMED_SCALAR_KIND,
    FRAMED_SSE_SHUFFLE_KIND,
    FRAMED_SSE_TRANSFER_KIND,
    FRAME_ZERO_LOW8_KIND,
    IMMEDIATE_STORE_KINDS,
    INDEXED_ADDRESS_KIND,
    INDEXED_RECEIVER_KIND,
    INLINE_DESCRIPTOR_KIND,
    INTERLEAVED_PAIR_KIND,
    NARROW_POINTER_LOAD_KIND,
    NULL_GUARDED_POINTER_KIND,
    ORDERED_DWORD_SWAP_KIND,
    ORDERED_RECEIVER_COPY_KIND,
    ORDERED_STACK_RECEIVER_KIND,
    PAIR_STORE_KIND,
    POINTER_KINDS,
    POINTER_PUBLICATION_KIND,
    REALIGNED_X87_COPY_KIND,
    RECEIVER_BIT_SELECT_KIND,
    RECEIVER_BYTE_BIT_KIND,
    RECEIVER_COMPARE_KIND,
    RECEIVER_DIRTY_STATE_KIND,
    RECEIVER_FIELDS_INIT_KIND,
    RECEIVER_MASKED_LOAD_KIND,
    RECIPROCAL_DIFFERENCE_KIND,
    REPEATED_FILL_KIND,
    SCALAR_ADD_KIND,
    SCALAR_SUBTRACT_KIND,
    SCALED_RECEIVER_ADD_KIND,
    SCALED_UPDATE_KIND,
    STACK_BOOL_KIND,
    STACK_COMPARE_KIND,
    STACK_DWORD_COPY_KIND,
    STACK_REMAINDER_KIND,
    STACK_SLOT_KIND,
    STACK_SWAP_KIND,
    STACK_SSE_COPY_KIND,
    STACK_TRANSFER_KIND,
    STATE_LEAF_KINDS,
    SUBTRACT_SHIFT_KINDS,
    X87_CONSTANT_KIND,
    X87_LOAD_KIND,
)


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


def ordered_swap_replay(operand, call):
    lines = [
        "        const auto load = [](const unsigned char* p) {",
        "            std::uint32_t word;",
        "            std::memcpy(&word, p, sizeof word);",
        "            return word;",
        "        };",
        "        const auto store = [](unsigned char* p, std::uint32_t word) {",
        "            std::memcpy(p, &word, sizeof word);",
        "        };",
        "        const auto check = [&](std::size_t offset) {",
        "            unsigned char actual[64], expected[64];",
        "            for (std::size_t i = 0; i < sizeof actual; ++i)",
        "                actual[i] = static_cast<unsigned char>((i * 137u) ^ (field >> (i % 24u)));",
        "            std::memcpy(expected, actual, sizeof actual);",
        "            auto* left = actual + 8;",
        "            auto* right = actual + offset;",
        "            auto* expected_left = expected + 8;",
        "            auto* expected_right = expected + offset;",
    ]
    if operand["receiver"]:
        for offset in operand["offsets"]:
            lines.extend([
                f"            const auto left_{offset} = load(expected_left + {offset});",
                f"            const auto right_{offset} = load(expected_right + {offset});",
                f"            store(expected_left + {offset}, right_{offset});",
                f"            store(expected_right + {offset}, left_{offset});",
            ])
    else:
        lines.extend([
            "            const auto left_0 = load(expected_left);",
            "            const auto left_4 = load(expected_left + 4);",
            "            store(expected_left, load(expected_right));",
            "            store(expected_left + 4, load(expected_right + 4));",
            "            store(expected_right + 4, left_4);",
            "            store(expected_right, left_0);",
        ])
    lines.extend([
        f"            {call};",
        "            return std::memcmp(actual, expected, sizeof actual) == 0;",
        "        };",
        "        if (!check(32) || !check(8) || !check(12) || !check(4) || !check(9)) return 3;",
        "        return print_result(field);",
    ])
    return lines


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


def fixed_data_operands(routines, *, include_published_pointers=False):
    operands = [routine["operand"] for routine in routines if routine["kind"] in FIXED_ADDRESS_KINDS]
    operands.extend(op for routine in routines if routine["kind"] == FIXED_STACK_STORE_KIND
                    for op in routine["operand"]["operations"] if "store" in op)
    if include_published_pointers:
        operands.extend(item for routine in routines if routine["kind"] in (ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND)
                        for item in routine["operand"]["fixed_data_operands"])
    return operands


def validate_fixed_fixture_base(base):
    if not 0x10000 <= base < 0x80000000 or base % 0x10000:
        raise ValueError("the fixed-data fixture base must be a 64 KiB-aligned Win32 image address")


def emit(out, routines, digest, *, fixed_data_fixture_base=None):
    declarations = ['#pragma once', '#include <cstdint>']
    if any(routine["kind"] == FRAMED_SSE_SHUFFLE_KIND and not routine["operand"]["receiver"]
           for routine in routines):
        declarations.append('#include <xmmintrin.h>')
    declarations.append('')
    bodies = ['#include "leaves.hpp"', '#include <cstring>', '']
    fixed_operands = fixed_data_operands(routines, include_published_pointers=fixed_data_fixture_base is not None)
    fixture_storage = []
    if fixed_data_fixture_base is not None:
        validate_fixed_fixture_base(fixed_data_fixture_base)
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
        elif kind == FRAMED_SSE_SHUFFLE_KIND:
            naked = True
            control = operand["control"]
            lanes = ", ".join(f"values[{(control >> (lane * 2)) & 3}]" for lane in range(4))
            replay_setup = [
                "        alignas(16) const std::uint32_t values[4] = {field, field ^ 0x80000000u, ~field, field ^ 0x31415926u};",
                f"        const std::uint32_t expected[4] = {{{lanes}}};",
                "        alignas(16) std::uint32_t result[4]{};",
            ]
            if operand["receiver"]:
                parameters = ["const void*", "std::uint32_t", "void*"]
                arguments = ["receiver", "0u", "result"]
                offset = operand["offset"]
                origin, field_offset = max(-offset, 0), max(offset, 0)
                replay_fits = abs(offset) <= 65520
                replay_setup.extend([
                    f"        alignas(16) unsigned char storage[{max(origin + 1, field_offset + 16)}]{{}};",
                    f"        auto* receiver = storage + {origin};",
                    f"        auto* vector_field = storage + {field_offset};",
                    "        std::memcpy(vector_field, values, sizeof values);",
                ])
            else:
                convention = "__cdecl"
                parameters = ["const void*"]
                arguments = ["values"]
            stack_slots = 0
            body = ["    __asm {", "        // Preserve the aligned load and original SHUFPS selector.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])], "    }"]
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
        elif kind == ORDERED_DWORD_SWAP_KIND:
            naked = True
            count = max(stack_slots, operand.get("left_slot", 0) // 4, operand["right_slot"] // 4)
            parameters, arguments = ["std::uint32_t"] * count, ["0u"] * count
            right = operand["right_slot"] // 4 - 1
            parameters[right], arguments[right] = "void*", "right"
            if operand["receiver"]:
                parameters[:0], arguments[:0] = ["void*", "std::uint32_t"], ["left", "0u"]
            else:
                convention = "__stdcall" if stack_slots else "__cdecl"
                left = operand["left_slot"] // 4 - 1
                parameters[left], arguments[left] = "void*", "left"
            stack_slots = 0
            body = ["    __asm {", "        // Preserve the original access order for overlapping ranges.",
                    *[f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])], "    }"]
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
            bits = {1: "static_cast<std::uint8_t>(field)", 4: "field",
                    8: "static_cast<std::uint64_t>(field) << 32"}[width]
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
        elif kind == STACK_SSE_COPY_KIND:
            naked = True
            convention = "__stdcall" if stack_slots else "__cdecl"
            count = max(stack_slots, operand["pointer_slot"] // 4, operand["source_slot"] // 4)
            pointer_index = operand["pointer_slot"] // 4 - 1
            source_index = operand["source_slot"] // 4 - 1
            parameters = ["std::uint32_t"] * count
            arguments = ["0u"] * count
            parameters[pointer_index] = "void* destination"
            parameters[source_index] = "std::uint32_t scalar_bits"
            arguments[pointer_index] = "destination"
            arguments[source_index] = "field"
            stack_slots = 0
            offset = operand["offset"] & 0xffffffff
            replay_setup = [
                "        unsigned char storage[12], expected[12];",
                "        std::memset(storage, 0xa5, sizeof storage);",
                "        std::memcpy(expected, storage, sizeof expected);",
                "        std::memcpy(expected + 4, &field, sizeof field);",
                f"        auto* destination = reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(storage + 4) - {offset:#x}u);",
            ]
            body = ["    __asm {",
                    *[f"        _emit {value:#x}" for value in bytes.fromhex(routine["x86_bytes"])], "    }"]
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
        elif kind == RECEIVER_BYTE_BIT_KIND:
            offset = operand["offset"]
            parameters.append("const void* context")
            arguments.append(f"storage + {max(-offset, 0)}")
            replay_fits = abs(offset) <= 65536
            replay_setup = [
                f"        std::uint8_t storage[{abs(offset) + 1}]{{}};",
                f"        storage[{max(offset, 0)}] = static_cast<std::uint8_t>(field);",
            ]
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
            elif kind == RECEIVER_BYTE_BIT_KIND:
                instructions = [f"        _emit {byte:#x}" for byte in bytes.fromhex(routine["x86_bytes"])[:-1]]
            else:
                instructions = [f"        mov al, byte ptr [ecx{operand:+d}]"]
            ret = "        _emit 0xc3" if routine["x86_bytes"].endswith("c3") else f"        ret {routine['stack_bytes']}"
            body = ["    __asm {", *instructions, ret, "    }"]
            result_type = "std::uint8_t"
        elif kind == FIXED_ADDRESS_LOAD_KIND and operand["result"] == "al":
            result_type = "std::uint8_t"
        elif kind == X87_LOAD_KIND or (kind == FIXED_ADDRESS_LOAD_KIND and operand["result"] == "st0"):
            result_type = "float" if operand["width"] == 4 else "double"
        elif kind == STACK_SSE_COPY_KIND:
            result_type = "std::uintptr_t"
        elif kind == FRAMED_SSE_SHUFFLE_KIND:
            result_type = "std::uintptr_t" if operand["receiver"] else "__m128"
        elif kind == X87_CONSTANT_KIND:
            result_type = "double"
        elif kind == REALIGNED_X87_COPY_KIND or (kind == FRAMED_SCALAR_KIND and operand["mode"] == "empty"):
            result_type = "void"
        else:
            result_type = "void" if kind in ("empty", "store_immediate_field", STACK_SWAP_KIND, ORDERED_DWORD_SWAP_KIND,
                                             STACK_TRANSFER_KIND, SCALED_UPDATE_KIND) else "std::uint32_t"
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
        elif kind == RECEIVER_BYTE_BIT_KIND:
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                f"        if (result != ((field >> {operand['shift']}) & 1u)) return 3;",
                "        return print_result(result);",
            ]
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
        elif kind == FIXED_ADDRESS_LOAD_KIND and operand["result"] == "al":
            case = [
                *replay_setup,
                f"        const auto result = {call};",
                "        if (result != static_cast<std::uint8_t>(field)) return 3;",
                "        return print_result(result);",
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
        elif kind == STACK_SSE_COPY_KIND:
            case = [
                *replay_setup,
                f"        if ({call} != reinterpret_cast<std::uintptr_t>(destination) ||",
                "            std::memcmp(storage, expected, sizeof storage)) return 3;",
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
        elif kind == FRAMED_SSE_SHUFFLE_KIND:
            case = [*replay_setup]
            if operand["receiver"]:
                case.extend([
                    f"        if ({call} != reinterpret_cast<std::uintptr_t>(result)) return 3;",
                    "        if (std::memcmp(result, expected, sizeof expected) ||",
                    "            std::memcmp(vector_field, values, sizeof values)) return 3;",
                    f"        if ({symbol}(receiver, 0u, vector_field) != reinterpret_cast<std::uintptr_t>(vector_field) ||",
                    "            std::memcmp(vector_field, expected, sizeof expected)) return 3;",
                ])
            else:
                case.extend([
                    f"        const __m128 shuffled = {call};",
                    "        std::memcpy(result, &shuffled, sizeof result);",
                    "        if (std::memcmp(result, expected, sizeof expected)) return 3;",
                ])
            case.append("        return print_result(field);")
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
        elif kind == ORDERED_DWORD_SWAP_KIND:
            case = ordered_swap_replay(operand, call)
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
