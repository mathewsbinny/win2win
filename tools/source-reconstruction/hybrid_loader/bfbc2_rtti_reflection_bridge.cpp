#include "frostbite_rtti_and_reflection.hpp"

#include <cstdint>

extern "C" void w2w_bfbc2_record_hook_hit(int hook_index) noexcept;

namespace {

std::uint8_t bridge_guest_read_u8(void*, std::uint32_t va) noexcept {
    return *reinterpret_cast<const std::uint8_t*>(static_cast<std::uintptr_t>(va));
}

std::uint16_t bridge_guest_read_u16(void*, std::uint32_t va) noexcept {
    return *reinterpret_cast<const std::uint16_t*>(static_cast<std::uintptr_t>(va));
}

std::uint32_t bridge_guest_read_u32(void*, std::uint32_t va) noexcept {
    return *reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(va));
}

void bridge_guest_write_u8(void*, std::uint32_t va, std::uint8_t value) noexcept {
    *reinterpret_cast<std::uint8_t*>(static_cast<std::uintptr_t>(va)) = value;
}

void bridge_guest_write_u16(void*, std::uint32_t va, std::uint16_t value) noexcept {
    *reinterpret_cast<std::uint16_t*>(static_cast<std::uintptr_t>(va)) = value;
}

void bridge_guest_write_u32(void*, std::uint32_t va, std::uint32_t value) noexcept {
    *reinterpret_cast<std::uint32_t*>(static_cast<std::uintptr_t>(va)) = value;
}

const win2win::recovered::FrostbiteRttiRuntimeOps g_rtti_reflection_ops{
    nullptr,
    &bridge_guest_read_u8,
    &bridge_guest_read_u16,
    &bridge_guest_read_u32,
    &bridge_guest_write_u8,
    &bridge_guest_write_u16,
    &bridge_guest_write_u32,
};

} // namespace

#define W2W_FROSTBITE_RTTI_REFLECTION_TRAMPOLINES
#include "bfbc2_frostbite_rtti_reflection_hooks.inc"
#undef W2W_FROSTBITE_RTTI_REFLECTION_TRAMPOLINES

extern "C" int w2w_rtti_reflection_self_test() noexcept {
    if (win2win::recovered::fb_rtti_hex_nibble_decode('A') != 10 ||
        win2win::recovered::fb_rtti_hex_nibble_decode('f') != 15 ||
        win2win::recovered::fb_rtti_hex_nibble_decode('9') != 9) {
        return 89;
    }
    return 0;
}
