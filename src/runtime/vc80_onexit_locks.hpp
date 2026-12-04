namespace vc80_onexit_locks {
constexpr const char* dll = "msvcr80.dll";
constexpr U32 lock_count = 36, lock_size = 24, exit_lock = 8;

U32 lock_address(Process& process, U32 number) {
    if (number >= lock_count)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "VC80 CRT lock number is outside the native lock table");
    auto& base = process.state().crt_lock_base;
    if (!base) {
        base = process.allocate_bytes(lock_count * lock_size);
        for (U32 i = 0; i < lock_count; ++i)
            initialize_critical_section(process, base + i * lock_size);
    }
    return base + number * lock_size;
}

U32 append_callback(Process& process, U32 callback, U32 begin_pointer, U32 end_pointer) {
    process.memory.check(begin_pointer, 4, Memory::Read | Memory::Write);
    process.memory.check(end_pointer, 4, Memory::Read | Memory::Write);
    const auto begin = process.memory.load(begin_pointer, 32);
    const auto end = process.memory.load(end_pointer, 32);
    const auto& blocks = process.state().heaps.at(crt_heap(process)).blocks;
    const auto block = blocks.find(begin);
    if (block == blocks.end() || end < begin || (end - begin) % 4 || end - begin > block->second)
        throw GuestFault(FaultKind::memory, begin, "invalid VC80 DLL on-exit table");

    const auto used = end - begin;
    const auto capacity = block->second;
    U32 destination = begin;
    if (capacity - used < 4) {
        const auto growth = std::min<U32>(capacity, 2048);
        if (growth && capacity <= 0xffffffe0u - growth)
            destination = crt_reallocate(process, begin, capacity + growth);
        else
            destination = 0;
        if (!destination && capacity <= 0xffffffd0u)
            destination = crt_reallocate(process, begin, capacity + 16);
        if (!destination) {
            process.memory.store(process.guest_errno_address(), ENOMEM, 32);
            return 0;
        }
    }
    process.memory.store(destination + used, callback, 32);
    process.memory.store(begin_pointer, destination, 32);
    process.memory.store(end_pointer, destination + used + 4, 32);
    return callback;
}

U32 register_dll_callback(Process& process) {
    const auto callback = process.argument(0);
    const auto begin = process.argument(1);
    const auto end = process.argument(2);
    const auto address = lock_address(process, exit_lock);
    return enter_critical_section_at(process, address, [&process, address, callback, begin, end] {
        try {
            const auto result = append_callback(process, callback, begin, end);
            leave_critical_section(process, address);
            return result;
        } catch (...) {
            leave_critical_section(process, address);
            throw;
        }
    });
}

void install(Process& process) {
    process.register_api(dll, "__dllonexit", 3, register_dll_callback, true);
    process.register_api(dll, "_lock", 1, [](Process& guest) {
        return enter_critical_section_at(guest, lock_address(guest, guest.argument(0)), [] { return 0u; });
    }, true);
    process.register_api(dll, "_unlock", 1, [](Process& guest) {
        leave_critical_section(guest, lock_address(guest, guest.argument(0)));
        return 0;
    }, true);
    process.register_api(dll, "_crt_debugger_hook", 1, [](Process& guest) {
        // VC80 zeroes a private word. The exported call is the debugger's breakpoint target.
        guest.state().crt_debugger_hook_dummy = 0;
        return guest.cpu.r[EAX];
    }, true);
}
}
