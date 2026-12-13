#include "leaves.hpp"
#include <cstddef>
#include <cstring>

namespace replay {
static_assert(offsetof(FieldReader, value) == 0x38);
static_assert(sizeof(Record) == 16 && offsetof(Record, tag) == 12);

std::uint32_t fixed_value() { return 0x25; }
std::uint32_t FieldReader::read() const { return value; }

void LookupTable::expand(const std::uint16_t* offsets, std::int32_t count, Record* output) const {
    for (std::int32_t i = 0; i < count; ++i) {
        const auto offset = offsets[i];
        std::memcpy(output[i].payload.data(), bytes.data() + 32 + offset, 12);
        output[i].tag = 0x3f000000u | offset;
    }
}
}
