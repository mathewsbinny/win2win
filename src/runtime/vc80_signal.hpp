namespace vc80_signal {
constexpr const char* dll = "msvcr80.dll";
constexpr U32 default_action = 0, ignore_action = 1, query_action = 2, execute_handler_action = 5;
constexpr U32 continue_execution = 0xffffffffu, continue_search = 0, execute_handler = 1;
constexpr U32 floating_signal = 8, fpecode_offset = 4;

struct ExceptionAction {
    U32 code, signal, floating_reason;
};
constexpr std::array<ExceptionAction, 10> exception_actions{{
    {0xc0000005u, 11, 0},        // Access violation
    {0xc000001du, 4, 0},         // Illegal instruction
    {0xc0000096u, 4, 0},         // Privileged instruction
    {0xc000008du, 8, 0x82},      // Denormal operand
    {0xc000008eu, 8, 0x83},      // Divide by zero
    {0xc000008fu, 8, 0x86},      // Inexact result
    {0xc0000090u, 8, 0x81},      // Invalid operation
    {0xc0000091u, 8, 0x84},      // Overflow
    {0xc0000092u, 8, 0x8a},      // Stack check
    {0xc0000093u, 8, 0x85},      // Underflow
}};

auto& thread_actions(Process& process) {
    return process.guest_thread_settings(guest_thread_handle)->crt_fault_signals;
}

U32* global_action(Process& process, U32 signal) {
    auto& actions = process.state().crt_process_signals;
    switch (signal) {
    case 2: return &actions[0];                  // SIGINT
    case 6: case 22: return &actions[1];         // SIGABRT and its legacy alias
    case 15: return &actions[2];                 // SIGTERM
    case 21: return &actions[3];                 // SIGBREAK
    default: return nullptr;
    }
}

U32 set_signal(Process& process) {
    const auto number = process.argument(0);
    const auto handler = process.argument(1);
    if (handler != 3 && handler != 4) {
        if (auto* action = global_action(process, number))
            return handler == query_action ? *action : std::exchange(*action, handler);

        auto& actions = thread_actions(process);
        const auto first = std::find_if(exception_actions.begin(), exception_actions.end(),
                                        [number](const auto& action) { return action.signal == number; });
        if (first != exception_actions.end()) {
            const auto prior = actions[std::size_t(first - exception_actions.begin())];
            if (handler != query_action)
                for (auto item = first; item != exception_actions.end() && item->signal == number; ++item)
                    actions[std::size_t(item - exception_actions.begin())] = handler;
            return prior;
        }
    }
    if (number != 1 && number != 3 && number != 13 && number != 16 && number != 17)
        (void)crt_invalid_parameter(process, EINVAL);
    return 0xffffffffu;
}

U32 exception_filter(Process& process) {
    const auto code = process.argument(0);
    const auto item = std::find_if(exception_actions.begin(), exception_actions.end(),
                                   [code](const auto& action) { return action.code == code; });
    if (item == exception_actions.end()) return continue_search;
    auto& actions = thread_actions(process);
    const auto index = std::size_t(item - exception_actions.begin());
    const auto handler = actions[index];
    if (handler == default_action) return continue_search;
    if (handler == ignore_action) return continue_execution;
    if (handler == execute_handler_action) {
        actions[index] = default_action;
        return execute_handler;
    }

    const auto slot = process.guest_crt_signal_context_address();
    const auto previous_context = process.memory.load(slot, 32);
    const bool floating = item->signal == floating_signal;
    const auto previous_fpecode = process.memory.load(slot + fpecode_offset, 32);
    process.memory.store(slot, process.argument(1), 32);
    actions[index] = default_action;
    if (floating) {
        for (std::size_t i = 0; i < actions.size(); ++i)
            if (exception_actions[i].signal == floating_signal) actions[i] = default_action;
        process.memory.store(slot + fpecode_offset, item->floating_reason, 32);
    }

    const std::array<U32, 2> args{item->signal, item->floating_reason};
    const auto restore = [&] {
        process.memory.store(slot, previous_context, 32);
        if (floating) process.memory.store(slot + fpecode_offset, previous_fpecode, 32);
    };
    try {
        (void)process.callback(handler, std::span(args).first(floating ? 2 : 1), false);
    } catch (...) {
        restore();
        throw;
    }
    restore();
    return continue_execution;
}

void install(Process& process) {
    process.register_api(dll, "signal", 2, set_signal, true);
    process.register_api(dll, "_XcptFilter", 2, exception_filter, true);
    process.register_api(dll, "__pxcptinfoptrs", 0, [](Process& guest) {
        return guest.guest_crt_signal_context_address();
    }, true);
    process.register_api(dll, "__fpecode", 0, [](Process& guest) {
        return guest.guest_crt_signal_context_address() + fpecode_offset;
    }, true);
}
}
