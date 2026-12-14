#pragma once
#include <cstdint>

struct FixtureContext {
    std::uint32_t padding[14];
    std::uint32_t value;
};
