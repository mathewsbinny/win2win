#include "resource64_bridge.h"
#include "resource_object.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>

#if !defined(_M_X64)
#error The resource consumer requires a native Windows AMD64 target.
#endif

struct Win2WinResource64 {
    std::uint16_t constructor_argument;
    std::array<std::uint8_t, 3> opaque_tail;
};

namespace {
struct GuestAddress32 {
    std::uint32_t bits;
};

static_assert(sizeof(Win2WinResource64*) == 8);
static_assert(sizeof(GuestAddress32) == 4);
constexpr GuestAddress32 type_record{win2win::recovered::ResourceObject32::guest_vtable};
constexpr std::size_t constructor_argument_offset = 10;
constexpr std::size_t opaque_tail_offset = 13;

void write_le(std::uint8_t* output, std::uint32_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i)
        output[i] = static_cast<std::uint8_t>(value >> (i * 8));
}
} // namespace

extern "C" Win2WinResource64* w2w_resource64_create(
    const std::uint8_t* input, std::size_t size, std::uint32_t argument) {
    if (!input || size != WIN2WIN_RESOURCE32_IMAGE_SIZE) return nullptr;
    return new (std::nothrow) Win2WinResource64{
        static_cast<std::uint16_t>(argument),
        {input[opaque_tail_offset], input[opaque_tail_offset + 1], input[opaque_tail_offset + 2]},
    };
}

extern "C" int w2w_resource64_export(
    const Win2WinResource64* object, std::uint8_t* output, std::size_t size) {
    if (!object || !output || size != WIN2WIN_RESOURCE32_IMAGE_SIZE) return 0;
    std::fill_n(output, WIN2WIN_RESOURCE32_IMAGE_SIZE, std::uint8_t{0});
    write_le(output, type_record.bits, sizeof(type_record.bits));
    write_le(output + constructor_argument_offset, object->constructor_argument,
             sizeof(object->constructor_argument));
    std::copy(object->opaque_tail.begin(), object->opaque_tail.end(), output + opaque_tail_offset);
    return 1;
}

extern "C" void w2w_resource64_destroy(Win2WinResource64* object) {
    delete object;
}
