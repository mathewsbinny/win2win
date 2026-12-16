#include "packet.hpp"

__declspec(noinline) Packet32* Packet32::initialize_fields(std::uint32_t input) {
    low_word = static_cast<std::uint16_t>(input);
    encoded = input ^ 0x5a5aa5a5u;
    return this;
}

__declspec(noinline) Packet32* Packet32::initialize(std::uint32_t input) {
    initialize_fields(input);
    checksum = (encoded << 7) | (encoded >> 25);
    return this;
}
