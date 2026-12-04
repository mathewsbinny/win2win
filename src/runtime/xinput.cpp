#include "win2win/process.hpp"
#include "xinput_host.hpp"

#ifdef _WIN32
namespace wr {
namespace {
static_assert(sizeof(XINPUT_STATE) == 16 && offsetof(XINPUT_STATE, Gamepad) == 4);
static_assert(sizeof(XINPUT_VIBRATION) == 4);
static_assert(sizeof(XINPUT_CAPABILITIES) == 20 && offsetof(XINPUT_CAPABILITIES, Vibration) == 16);

struct NativeXInput {
    HMODULE module = ::LoadLibraryExW(L"xinput1_3.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    XInputHost host;

    NativeXInput() {
        if (!module) module = ::LoadLibraryExW(L"xinput1_4.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module) return;
        host.get_state = reinterpret_cast<decltype(host.get_state)>(::GetProcAddress(module, "XInputGetState"));
        host.set_state = reinterpret_cast<decltype(host.set_state)>(::GetProcAddress(module, "XInputSetState"));
        host.get_capabilities = reinterpret_cast<decltype(host.get_capabilities)>(::GetProcAddress(module, "XInputGetCapabilities"));
    }

    ~NativeXInput() { if (module) ::FreeLibrary(module); }
};

template<class T, class Fill>
U32 write_state(Process& process, U32 address, const Fill& fill) {
    if (!address) return ERROR_BAD_ARGUMENTS;
    process.memory.check(address, sizeof(T), Memory::Write);
    T value{};
    const auto status = fill(&value);
    if (status == ERROR_SUCCESS)
        process.memory.copy_in(address, {reinterpret_cast<const std::uint8_t*>(&value), sizeof(value)});
    return status;
}

template<class Connect>
void register_xinput(Process& process, const std::string& library, const char* ordinal, const char* name, unsigned count, const Connect& connect) {
    process.register_api(library, ordinal, count, connect);
    process.register_api(library, name, count, connect);
}
}

void install_xinput_host(Process& process, const std::string& library, XInputHost host) {
    register_xinput(process, library, "#2", "XInputGetState", 2, [host](Process& p) -> U32 {
        if (!host.get_state) return ERROR_MOD_NOT_FOUND;
        return write_state<XINPUT_STATE>(p, p.argument(1), [&](XINPUT_STATE* state) {
            return host.get_state(p.argument(0), state);
        });
    });
    register_xinput(process, library, "#3", "XInputSetState", 2, [host](Process& p) -> U32 {
        if (!host.set_state) return ERROR_MOD_NOT_FOUND;
        const auto address = p.argument(1);
        if (!address) return ERROR_BAD_ARGUMENTS;
        XINPUT_VIBRATION input{};
        p.memory.copy_out(address, {reinterpret_cast<std::uint8_t*>(&input), sizeof(input)});
        auto vibration = input;
        const auto status = host.set_state(p.argument(0), &vibration);
        if (status == ERROR_SUCCESS &&
            (input.wLeftMotorSpeed != vibration.wLeftMotorSpeed ||
             input.wRightMotorSpeed != vibration.wRightMotorSpeed))
            p.memory.copy_in(address, {reinterpret_cast<const std::uint8_t*>(&vibration), sizeof(vibration)});
        return status;
    });
    register_xinput(process, library, "#4", "XInputGetCapabilities", 3, [host](Process& p) -> U32 {
        if (!host.get_capabilities) return ERROR_MOD_NOT_FOUND;
        return write_state<XINPUT_CAPABILITIES>(p, p.argument(2), [&](XINPUT_CAPABILITIES* caps) {
            return host.get_capabilities(p.argument(0), p.argument(1), caps);
        });
    });
}

void install_xinput(Process& process) {
    static const NativeXInput runtime;
    install_xinput_host(process, "xinput1_3.dll", runtime.host);
}
}
#else
namespace wr {
void install_xinput(Process&) {}
}
#endif
