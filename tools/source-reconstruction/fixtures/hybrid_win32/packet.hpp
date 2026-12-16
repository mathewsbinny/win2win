#pragma once

#include <cstddef>
#include <cstdint>

struct Packet32 {
    std::uint32_t encoded;
    std::uint32_t checksum;
    std::uint16_t low_word;
    std::uint16_t opaque;

    Packet32* initialize(std::uint32_t input);
    Packet32* initialize_fields(std::uint32_t input);
};

static_assert(sizeof(Packet32) == 12 && alignof(Packet32) == 4);
static_assert(offsetof(Packet32, encoded) == 0);
static_assert(offsetof(Packet32, checksum) == 4);
static_assert(offsetof(Packet32, low_word) == 8);
static_assert(offsetof(Packet32, opaque) == 10);
