#pragma once

#include <cstddef>
#include <cstdint>

namespace win2win::recovered {

struct ResourceBase32 {
    static constexpr std::uint32_t guest_vtable = 0x01411330;

    std::uint32_t vtable_address;
    std::uint32_t cleared_word;
    std::uint16_t cleared_halfword;
    std::uint16_t constructor_argument;

    ResourceBase32* initialize(std::uint32_t argument);
};

struct ResourceObject32 {
    static constexpr std::uint32_t guest_vtable = 0x01412d20;

    ResourceBase32 base;
    std::uint8_t cleared_byte;
    std::uint8_t opaque_tail[3];

    ResourceObject32* initialize(std::uint32_t argument);
};

#if defined(_M_IX86) || defined(__i386__)
static_assert(sizeof(ResourceBase32) == 12 && alignof(ResourceBase32) == 4);
static_assert(offsetof(ResourceBase32, vtable_address) == 0);
static_assert(offsetof(ResourceBase32, cleared_word) == 4);
static_assert(offsetof(ResourceBase32, cleared_halfword) == 8);
static_assert(offsetof(ResourceBase32, constructor_argument) == 10);
static_assert(sizeof(ResourceObject32) == 16 && alignof(ResourceObject32) == 4);
static_assert(offsetof(ResourceObject32, base) == 0);
static_assert(offsetof(ResourceObject32, cleared_byte) == 12);
static_assert(offsetof(ResourceObject32, opaque_tail) == 13);
#endif

} // namespace win2win::recovered
