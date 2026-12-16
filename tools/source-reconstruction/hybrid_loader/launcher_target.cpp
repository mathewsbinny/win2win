#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstdio>

// Unmodified target executable: has zero knowledge of any hybrid DLL.
extern "C" __declspec(dllexport) __declspec(noinline) std::uint32_t __cdecl target_work(std::uint32_t x) {
    volatile std::uint32_t acc = x ^ 0x22222222u;
    acc = (acc * 5u) + 13u;
    return acc;
}

int main() {
    std::uint32_t total = 0;
    for (std::uint32_t i = 0; i < 5u; ++i) {
        total += target_work(i + 1u);
    }
    const std::uint32_t expected =
        (((1u ^ 0x22222222u) * 5u) + 13u) +
        (((2u ^ 0x22222222u) * 5u) + 13u) +
        (((3u ^ 0x22222222u) * 5u) + 13u) +
        (((4u ^ 0x22222222u) * 5u) + 13u) +
        (((5u ^ 0x22222222u) * 5u) + 13u);
    if (total != expected) {
        std::fprintf(stderr, "mismatch: got %u expected %u\n", total, expected);
        return 1;
    }
    std::printf("TARGET_OK total=%u\n", total);
    return 0;
}
