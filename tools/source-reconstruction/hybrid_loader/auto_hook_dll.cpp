#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "hybrid_detour.hpp"

#include <cstdint>

using win2win::hybrid::DetourRegistry;
using win2win::hybrid::HookSpec;

namespace {

DetourRegistry g_registry;
int g_work_hook = -1;
char g_telemetry_path[MAX_PATH]{};

extern "C" std::uint32_t __cdecl recovered_target_work(std::uint32_t x) {
    g_registry.record_hit(g_work_hook);
    return ((x ^ 0x22222222u) * 5u) + 13u;
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE /*hinst*/, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        GetEnvironmentVariableA("WIN2WIN_HYBRID_TELEMETRY", g_telemetry_path, MAX_PATH);
        HMODULE host = GetModuleHandleA(nullptr);
        FARPROC target = host ? GetProcAddress(host, "target_work") : nullptr;
        if (!target) {
            return FALSE;
        }
        const auto target_va = reinterpret_cast<std::uintptr_t>(target);
        const auto* prefix = reinterpret_cast<const std::uint8_t*>(target_va);
        HookSpec spec{"target_work", target_va, reinterpret_cast<void*>(&recovered_target_work), prefix, 5u};
        g_work_hook = g_registry.install(spec);
        return g_work_hook >= 0 ? TRUE : FALSE;
    }
    if (reason == DLL_PROCESS_DETACH) {
        if (g_telemetry_path[0] != '\0') {
            g_registry.write_telemetry_json(g_telemetry_path);
        }
        g_registry.uninstall_all();
    }
    return TRUE;
}
