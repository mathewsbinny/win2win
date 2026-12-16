#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>

// Authored Win32 x86 host executable representing an "original" game binary.
// Exports nothing; passes its internal function addresses to the recovered DLL.

extern "C" __declspec(noinline) std::uint32_t __cdecl original_compute(std::uint32_t x) {
    // Enough prologue/body bytes (>= 5) for an x86 E9 detour.
    volatile std::uint32_t acc = x ^ 0x11111111u;
    acc = (acc * 3u) + 7u;
    return acc;
}

extern "C" __declspec(noinline) std::uint32_t __cdecl original_fallback(std::uint32_t x) {
    volatile std::uint32_t acc = x + 0x40u;
    return acc;
}

using AttachFn = int(__cdecl*)(std::uintptr_t target_va, const char* telemetry_path);
using DetachFn = int(__cdecl*)(const char* telemetry_path);

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: test_host.exe <recovered.dll> <telemetry.json>\n");
        return 2;
    }

    // 1. Baseline original behavior before hooking.
    const std::uint32_t before = original_compute(10u);
    const std::uint32_t fb_before = original_fallback(5u);

    HMODULE mod = LoadLibraryA(argv[1]);
    if (!mod) {
        std::fprintf(stderr, "LoadLibraryA failed (%lu)\n", GetLastError());
        return 3;
    }
    auto attach = reinterpret_cast<AttachFn>(GetProcAddress(mod, "w2w_hybrid_attach"));
    auto detach = reinterpret_cast<DetachFn>(GetProcAddress(mod, "w2w_hybrid_detach"));
    if (!attach || !detach) {
        std::fprintf(stderr, "missing hybrid exports\n");
        return 4;
    }

    const auto target = reinterpret_cast<std::uintptr_t>(&original_compute);
    if (attach(target, argv[2]) != 0) {
        std::fprintf(stderr, "w2w_hybrid_attach failed\n");
        return 5;
    }

    // 2. Call the hooked function 4 times and fallback 2 times.
    std::uint32_t during = 0;
    for (std::uint32_t i = 0; i < 4u; ++i) {
        during = original_compute(10u);
    }
    const std::uint32_t fb_during = original_fallback(5u) + original_fallback(6u);

    // 3. Emit telemetry while active, then uninstall detours cleanly.
    if (detach(argv[2]) != 0) {
        std::fprintf(stderr, "w2w_hybrid_detach failed\n");
        return 6;
    }
    FreeLibrary(mod);

    // 4. Confirm original bytes were restored cleanly.
    const std::uint32_t after = original_compute(10u);
    if (before != during || before != after || fb_before != 0x45u || fb_during != 0x8Bu) {
        std::fprintf(stderr, "mismatch: before=%u during=%u after=%u fb=%u/%u\n",
                     before, during, after, fb_before, fb_during);
        return 7;
    }
    std::printf("OK before=%u during=%u after=%u\n", before, during, after);
    return 0;
}
