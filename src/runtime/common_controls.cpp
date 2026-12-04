#include "win2win/process.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace wr {
namespace {
struct NativeCommonControls {
    HMODULE module = ::LoadLibraryExW(L"comctl32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    using Initialize = void (WINAPI*)();
    Initialize initialize = module ? reinterpret_cast<Initialize>(
        ::GetProcAddress(module, "InitCommonControls")) : nullptr;

    ~NativeCommonControls() { if (module) ::FreeLibrary(module); }
};
}

void install_common_controls(Process& process) {
    process.register_api("comctl32.dll", "#17", 0, [](Process& guest) {
        static const NativeCommonControls runtime;
        if (!runtime.initialize)
            throw GuestFault(FaultKind::unsupported, guest.cpu.eip, "native InitCommonControls is unavailable");
        runtime.initialize();
        return 0u;
    });
}
}
#else
namespace wr {
void install_common_controls(Process&) {}
}
#endif
