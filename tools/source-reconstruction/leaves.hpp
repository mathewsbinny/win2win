#pragma once
#include <array>
#include <cstdint>

namespace replay {
std::uint32_t fixed_value();

struct FieldReader {
    std::array<std::uint8_t, 0x38> prefix{};
    std::uint32_t value{};
    std::uint32_t read() const;
};

struct alignas(16) Record {
    std::array<std::uint8_t, 12> payload;
    std::uint32_t tag;
};

struct alignas(16) LookupTable {
    std::array<std::uint8_t, 640> bytes{};
    void expand(const std::uint16_t* offsets, std::int32_t count, Record* output) const;
};
}
