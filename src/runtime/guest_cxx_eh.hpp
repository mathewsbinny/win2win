namespace vc80_cxx {
constexpr U32 exception_code = 0xe06d7363u;
constexpr U32 throw_magic = 0x19930520u;
constexpr U32 func_magic = 0x19930522u;
constexpr U32 no_state = UINT32_MAX;
constexpr U32 scalar_type = 1;
constexpr U32 max_entries = 1024;

struct Function {
    U32 state_count, unwind_map, try_count, try_map;
};

Function read_function(Process& process, U32 address) {
    auto& memory = process.memory;
    memory.check(address, 36, Memory::Read);
    if ((memory.load(address, 32) & 0x1fffffffu) != func_magic ||
        memory.load(address + 28, 32) || (memory.load(address + 32, 32) & ~1u))
        fault(process, "unsupported VC80 C++ FuncInfo flags or version");
    const Function function{memory.load(address + 4, 32), memory.load(address + 8, 32),
                            memory.load(address + 12, 32), memory.load(address + 16, 32)};
    if (function.state_count > max_entries || function.try_count > max_entries)
        fault(process, "VC80 C++ metadata exceeds supported bounds");
    if (function.state_count) memory.check(function.unwind_map, function.state_count * 8, Memory::Read);
    if (function.try_count) memory.check(function.try_map, function.try_count * 20, Memory::Read);
    return function;
}

void unwind(Process& process, Function function, U32 frame, U32 end) {
    auto& memory = process.memory;
    for (U32 count = 0; !process.exited(); ++count) {
        const auto state = memory.load(frame + 8, 32);
        if (state == end) return;
        if (state >= function.state_count || count >= function.state_count)
            fault(process, "invalid VC80 C++ unwind state");
        const auto entry = function.unwind_map + state * 8;
        const auto next = memory.load(entry, 32), action = memory.load(entry + 4, 32);
        if (next != no_state && next >= state) fault(process, "VC80 C++ unwind state does not descend");
        memory.store(frame + 8, next, 32);
        if (action) {
            memory.check(action, 1, Memory::Execute);
            (void)process.callback(action, {}, false, frame + 12, Process::SehSetup{action, 0});
        }
    }
}

struct CatchableType {
    U32 descriptor, displacement, size, copy;
};

struct ThrownObject {
    U32 object, destructor, type_list, count, size;
};

CatchableType read_catchable(Process& process, U32 type) {
    auto& memory = process.memory;
    memory.check(type, 28, Memory::Read);
    const auto attributes = memory.load(type, 32);
    const auto descriptor = memory.load(type + 4, 32), displacement = memory.load(type + 8, 32);
    const auto size = memory.load(type + 20, 32), copy = memory.load(type + 24, 32);
    if ((attributes & ~scalar_type) || memory.load(type + 12, 32) != no_state || memory.load(type + 16, 32))
        fault(process, "VC80 C++ virtual bases or special catchable types are unsupported");
    if (!size || size > (1u << 20) || (attributes == scalar_type && (copy || size > 16)))
        fault(process, "invalid VC80 C++ catchable size or copy metadata");
    memory.check(descriptor, 9, Memory::Read);
    if (copy) memory.check(copy, 1, Memory::Execute);
    return {descriptor, displacement, size, copy};
}

ThrownObject read_throw(Process& process, U32 object, U32 info) {
    auto& memory = process.memory;
    if (!object || !info) fault(process, "VC80 C++ rethrow is unsupported");
    memory.check(info, 16, Memory::Read);
    if (memory.load(info, 32) || memory.load(info + 8, 32))
        fault(process, "VC80 C++ qualified or forward-compatible throw metadata is unsupported");
    const auto destructor = memory.load(info + 4, 32);
    if (destructor) memory.check(destructor, 1, Memory::Execute);
    const auto array = memory.load(info + 12, 32);
    const auto count = memory.load(array, 32);
    if (!count || count > max_entries) fault(process, "invalid VC80 C++ catchable type count");
    memory.check(array, 4 + count * 4, Memory::Read);
    const auto first = memory.load(array + 4, 32);
    const auto complete = read_catchable(process, first);
    if (complete.displacement) fault(process, "invalid VC80 C++ complete object displacement");
    memory.check(object, complete.size, Memory::Read);
    return {object, destructor, array + 4, count, complete.size};
}

std::optional<CatchableType> find_catchable(Process& process, ThrownObject object, U32 type) {
    auto& memory = process.memory;
    const auto requested = process.read_string(crt_string_address(type,8),4096);
    std::optional<CatchableType> match;
    for (U32 index = 0; index < object.count; ++index) {
        const auto entry = memory.load(object.type_list + index * 4, 32);
        memory.check(entry, 28, Memory::Read);
        const auto descriptor = memory.load(entry + 4, 32);
        if (descriptor != type && process.read_string(crt_string_address(descriptor,8),4096) != requested)
            continue;
        if (match) fault(process, "ambiguous VC80 C++ catchable type");
        match = read_catchable(process, entry);
        if (std::uint64_t(match->displacement) + match->size > object.size)
            fault(process, "VC80 C++ base lies outside the complete thrown object");
    }
    return match;
}

void construct_catch(Process& process, U32 frame, U32 displacement, U32 attributes,
                     ThrownObject object, CatchableType type) {
    constexpr U32 const_reference = 9;
    if (attributes != 0 && attributes != const_reference)
        fault(process, "unverified VC80 C++ catch qualifiers");
    if (!displacement) return;

    const auto width = attributes == const_reference ? U32(sizeof(U32)) : type.size;
    const auto target = std::int64_t(frame) + 12 + std::bit_cast<std::int32_t>(displacement);
    if (target < 0 || target > UINT32_MAX || !stack(process).includes(U32(target), width))
        fault(process, "VC80 C++ catch local is outside the guest stack");
    const auto destination = U32(target), source = object.object + type.displacement;
    process.memory.check(destination, width, Memory::Write);
    if (attributes == const_reference) {
        process.memory.store(destination, source, 32);
    } else if (type.copy) {
        const std::array<U32,1> args{source};
        (void)process.callback(type.copy, args, true, {}, Process::SehSetup{0, destination});
    } else {
        std::vector<std::uint8_t> bytes(type.size);
        process.memory.copy_out(source, bytes);
        process.memory.copy_in(destination, bytes);
    }
}

U32 frame_handler(Process& process) {
    const auto exception = process.argument(0), frame = process.argument(1);
    const auto context = process.argument(2), dispatcher = process.argument(3);
    const auto info = process.cpu.r[EAX];
    auto& memory = process.memory;
    memory.check(exception, exception_size, Memory::Read);
    const auto flags = memory.load(exception + 4, 32);
    if (!(flags & unwind_flags) && memory.load(exception, 32) != exception_code)
        return continue_search;
    const auto active_stack = stack(process);
    if (frame < 4) fault(process, "invalid VC80 C++ frame");
    validate_frame(process, active_stack, frame - 4, 20);
    const auto function = read_function(process, info);
    if (flags & unwind_flags) {
        unwind(process, function, frame, no_state);
        return continue_search;
    }
    if (!function.try_count) return continue_search;
    if (memory.load(exception + 16, 32) != 3 || memory.load(exception + 20, 32) != throw_magic)
        fault(process, "unsupported VC80 C++ exception record");
    const auto state = memory.load(frame + 8, 32);
    if (state == no_state) return continue_search;
    if (state >= function.state_count) fault(process, "VC80 C++ try state is outside the unwind table");
    const auto thrown = read_throw(process, memory.load(exception + 24, 32), memory.load(exception + 28, 32));

    for (U32 index = 0; index < function.try_count; ++index) {
        const auto entry = function.try_map + index * 20;
        const auto first = memory.load(entry, 32), last = memory.load(entry + 4, 32);
        if (first > last || last >= function.state_count)
            fault(process, "malformed VC80 C++ try range");
        if (state < first || state > last) continue;
        const auto catch_state = last + 1;
        if (catch_state >= function.state_count || memory.load(entry + 8, 32) < catch_state)
            fault(process, "malformed VC80 C++ catch state");
        const auto count = memory.load(entry + 12, 32), handlers = memory.load(entry + 16, 32);
        if (count > max_entries) fault(process, "VC80 C++ catch count exceeds supported bounds");
        memory.check(handlers, count * 16, Memory::Read);
        for (U32 match = 0; match < count; ++match) {
            const auto row = handlers + match * 16;
            const auto attributes = memory.load(row, 32), type = memory.load(row + 4, 32);
            const auto displacement = memory.load(row + 8, 32), action = memory.load(row + 12, 32);
            std::optional<CatchableType> catchable;
            if (type) {
                catchable = find_catchable(process, thrown, type);
                if (!catchable) continue;
            } else if (attributes & ~64u) {
                fault(process, "unsupported VC80 C++ catch-all flags");
            }


            auto& thread = *process.guest_thread_settings(guest_thread_handle);
            if (!thread.seh_dispatch_active) fault(process, "VC80 C++ catch requires active guest dispatch");
            const auto saved_stack = memory.load(frame - 4, 32);
            if (!active_stack.includes(saved_stack, 4) || saved_stack >= frame ||
                (thread.seh_callback_boundary && frame >= thread.seh_callback_boundary))
                fault(process, "VC80 C++ catch crosses the current guest stack boundary");
            memory.check(action, 1, Memory::Execute);
            if (catchable) {
                construct_catch(process, frame, displacement, attributes, thrown, *catchable);
                if (process.exited()) return continue_search;
            }
            seh4::unwind_inner_frames(process, frame, context, dispatcher);
            if (process.exited()) return continue_search;
            unwind(process, function, frame, first);
            if (process.exited()) return continue_search;
            memory.store(frame + 8, catch_state, 32);
            const auto target = process.callback(action, {}, false, frame + 12, Process::SehSetup{action, 0});
            if (process.exited()) return continue_search;
            memory.check(target, 1, Memory::Execute);
            if (thrown.destructor) {
                (void)process.callback(thrown.destructor, {}, false, {}, Process::SehSetup{0, thrown.object});
                if (process.exited()) return continue_search;
            }
            throw Process::SehResume{target, saved_stack, frame + 12, 0};
        }
    }
    return continue_search;
}

U32 throw_exception(Process& process) {
    const auto object = process.argument(0), info = process.argument(1);
    (void)read_throw(process, object, info);
    const std::array<U32,3> arguments{throw_magic, object, info};
    return dispatch_exception(process, exception_code, noncontinuable, arguments);
}
} // namespace vc80_cxx
