namespace seh4 {
constexpr U32 end_scope = 0xfffffffeu;
constexpr U32 record_unwinding = 2;
constexpr U32 status_unwind = 0xc0000027u;
constexpr U32 cpp_exception = 0xe06d7363u;

struct Frame {
    U32 registration, table, check_cookie;

    U32 ebp() const { return registration + 16; }
    U32 level(Process& process) const { return process.memory.load(registration + 12, 32); }
};

struct Scope {
    U32 parent, filter, handler;
};

U32 frame_offset(Process& process, Frame frame, U32 offset) {
    const auto address = std::int64_t(frame.ebp()) + std::bit_cast<std::int32_t>(offset);
    if (address < 0 || address > UINT32_MAX || !stack(process).includes(U32(address), 4))
        fault(process, "VC80 Handler4 cookie outside the active guest stack");
    return U32(address);
}

void validate_cookies(Process& process, Frame frame) {
    for (U32 pair = 0; pair < 16; pair += 8) {
        const auto cookie_offset = process.memory.load(frame.table + pair, 32);
        if (pair == 0 && cookie_offset == end_scope) continue;
        const auto xor_offset = process.memory.load(frame.table + pair + 4, 32);
        const auto cookie = process.memory.load(frame_offset(process, frame, cookie_offset), 32)
                            ^ frame_offset(process, frame, xor_offset);
        (void)process.callback(frame.check_cookie, {}, false, {}, Process::SehSetup{0, cookie});
        if (process.exited()) return;
    }
}

Scope scope(Process& process, Frame frame, U32 level) {
    const auto entry = std::uint64_t(frame.table) + 16 + std::uint64_t(level) * 12;
    if (entry + 12 > 0x100000000ull) fault(process, "invalid VC80 Handler4 scope table");
    const auto address = U32(entry);
    process.memory.check(address, 12, Memory::Read);
    const auto parent = process.memory.load(address, 32);
    if (parent != end_scope && parent >= level) fault(process, "malformed VC80 Handler4 parent scope");
    return {parent, process.memory.load(address + 4, 32), process.memory.load(address + 8, 32)};
}

void local_unwind(Process& process, Frame frame, U32 target) {
    for (unsigned visited = 0; !process.exited(); ++visited) {
        const auto level = frame.level(process);
        if (level == target) return;
        if (level == end_scope || visited == chain_limit) fault(process, "invalid VC80 Handler4 unwind target");
        const auto entry = scope(process, frame, level);
        process.memory.store(frame.registration + 12, entry.parent, 32);
        if (entry.filter == 0) {
            process.memory.check(entry.handler, 1, Memory::Execute);
            // The x86 termination funclet receives AbnormalTermination in ECX.
            (void)process.callback(entry.handler, {}, false, frame.ebp(), Process::SehSetup{entry.handler, 1});
        }
    }
}

void unwind_inner_frames(Process& process, U32 target, U32 context, U32 dispatcher) {
    const auto active_stack = stack(process);
    auto& memory = process.memory;
    const auto chain = process.cpu.fs_base;
    const Scratch unwind_record(process, exception_size);
    memory.store(unwind_record.address, status_unwind, 32);
    memory.store(unwind_record.address + 4, record_unwinding, 32);
    memory.store(unwind_record.address + 12, process.cpu.eip, 32);

    for (unsigned visited = 0; !process.exited(); ++visited) {
        const auto frame = memory.load(chain, 32);
        if (frame == target) return;
        if (visited == chain_limit || frame > target) fault(process, "VC80 Handler4 unwind target is not on the active chain");
        validate_frame(process, active_stack, frame, 8);
        const auto next = memory.load(frame, 32), handler = memory.load(frame + 4, 32);
        if (next <= frame || next > target || !handler) fault(process, "malformed VC80 Handler4 unwind chain");
        const std::array<U32, 4> args{unwind_record.address, frame, context, dispatcher};
        if (process.callback(handler, args, false) != continue_search && !process.exited())
            fault(process, "nested or collided VC80 Handler4 unwind");
        if (memory.load(chain, 32) != frame) fault(process, "modified VC80 Handler4 unwind chain");
        memory.store(chain, next, 32);
    }
}

U32 dispatch(Process& process) {
    const auto cookie = process.argument(0), check_cookie = process.argument(1);
    const auto exception = process.argument(2), registration = process.argument(3);
    const auto context = process.argument(4), dispatcher = process.argument(5);
    auto& memory = process.memory;
    memory.check(exception, exception_size, Memory::Read);
    memory.check(context, context_size, Memory::Read);
    if (registration < 8) fault(process, "invalid VC80 Handler4 registration");
    validate_frame(process, stack(process), registration - 8, 28);
    const Frame frame{registration, memory.load(registration + 8, 32) ^ memory.load(cookie, 32), check_cookie};
    memory.check(frame.table, 16, Memory::Read);
    memory.check(check_cookie, 1, Memory::Execute);
    validate_cookies(process, frame);
    if (process.exited()) return continue_search;

    if (memory.load(exception + 4, 32) & unwind_flags) {
        if (frame.level(process) != end_scope) {
            local_unwind(process, frame, end_scope);
            if (!process.exited()) validate_cookies(process, frame);
        }
        return continue_search;
    }

    const auto location = registration - 4;
    const auto prior = memory.load(location, 32);
    const Scratch pointers(process, 8);
    memory.store(pointers.address, exception, 32);
    memory.store(pointers.address + 4, context, 32);
    memory.store(location, pointers.address, 32);
    struct RestorePointers {
        Memory& memory;
        U32 location, value;
        ~RestorePointers() { memory.store(location, value, 32); }
    } restore{memory, location, prior};
    bool called_filter = false;
    for (U32 level = frame.level(process), visited = 0; level != end_scope; ++visited) {
        if (visited == chain_limit) fault(process, "VC80 Handler4 scope chain limit");
        const auto entry = scope(process, frame, level);
        if (entry.filter) {
            memory.check(entry.filter, 1, Memory::Execute);
            const auto decision = std::bit_cast<std::int32_t>(process.callback(
                entry.filter, {}, false, frame.ebp(), Process::SehSetup{0, entry.filter}));
            if (process.exited()) return continue_search;
            called_filter = true;
            if (decision < 0) {
                validate_cookies(process, frame);
                return continue_execution;
            }
            if (decision > 0) {
                if (memory.load(exception, 32) == cpp_exception)
                    fault(process, "VC80 Handler4 C++ exception object destruction is unsupported");
                auto& thread = *process.guest_thread_settings(guest_thread_handle);
                if (!thread.seh_dispatch_active)
                    fault(process, "VC80 Handler4 landing requires an active RaiseException");
                const auto active_stack = stack(process);
                const auto resume_stack = memory.load(registration - 8, 32);
                if (!active_stack.includes(resume_stack, 4) || resume_stack >= registration ||
                    (thread.seh_callback_boundary && registration >= thread.seh_callback_boundary))
                    fault(process, "VC80 Handler4 landing crosses the current guest stack boundary");
                memory.check(entry.handler, 3, Memory::Execute);
                // Compiler-produced Handler4 landing pads reestablish the saved ESP before their body.
                if (memory.load(entry.handler, 16) != 0x658bu || memory.load(entry.handler + 2, 8) != 0xe8u)
                    fault(process, "unrecognized VC80 Handler4 landing stack prolog");
                unwind_inner_frames(process, registration, context, dispatcher);
                if (process.exited()) return continue_search;
                local_unwind(process, frame, level);
                if (process.exited()) return continue_search;
                memory.store(registration + 12, entry.parent, 32);
                validate_cookies(process, frame);
                if (process.exited()) return continue_search;
                throw Process::SehResume{entry.handler, resume_stack, frame.ebp(), location};
            }
        }
        level = entry.parent;
    }
    if (called_filter) validate_cookies(process, frame);
    return continue_search;
}
} // namespace seh4
