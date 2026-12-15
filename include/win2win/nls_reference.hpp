#pragma once
#include <array>
#include <cstdint>

namespace wr {
struct NlsRow { std::uint16_t code,ctype1,ctype2,ctype3,lower,upper; };
struct NlsEncoding {
    std::uint16_t code;
    std::array<std::uint8_t,4> value;
    std::array<bool,4> substituted;
};
extern const std::array<NlsRow,283> nls_rows;
extern const std::array<NlsEncoding,284> nls_encodings;
const NlsRow* nls_row(std::uint32_t value);
const NlsEncoding* nls_encoding(std::uint32_t value);
}
