#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "hybrid_detour.hpp"

#include <cstdint>

using win2win::hybrid::DetourRegistry;
using win2win::hybrid::HookSpec;

namespace {

DetourRegistry g_registry;
int g_compute_hook = -1;

extern "C" std::uint32_t __cdecl recovered_compute(std::uint32_t x) {
    g_registry.record_hit(g_compute_hook);
    return ((x ^ 0x11111111u) * 3u) + 7u;
}

} // namespace

extern "C" __declspec(dllexport) int __cdecl w2w_hybrid_attach(
    std::uintptr_t target_va,
    const char* /*telemetry_path*/) {
    // 1. Fail-closed check: mismatched expected prefix must be rejected without patching.
    const std::uint8_t bad_prefix[4] = {0xCCu, 0xCCu, 0xCCu, 0xCCu};
    HookSpec bad_spec{"bad_prefix_control", target_va, reinterpret_cast<void*>(&recovered_compute),
                      bad_prefix, sizeof(bad_prefix)};
    if (g_registry.install(bad_spec) != -1) {
        return 10;
    }

    // 2. Capture exact verified 5-byte prefix and install live detour.
    const auto* actual_prefix = reinterpret_cast<const std::uint8_t*>(target_va);
    HookSpec good_spec{"original_compute", target_va, reinterpret_cast<void*>(&recovered_compute),
                       actual_prefix, 5u};
    g_compute_hook = g_registry.install(good_spec);
    if (g_compute_hook < 0) {
        return 11;
    }
    return 0;
}

extern "C" __declspec(dllexport) int __cdecl w2w_hybrid_detach(const char* telemetry_path) {
    if (!g_registry.write_telemetry_json(telemetry_path)) {
        return 12;
    }
    g_registry.uninstall_all();
    return 0;
}
