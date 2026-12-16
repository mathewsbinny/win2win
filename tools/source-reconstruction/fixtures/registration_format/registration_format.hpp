#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace win2win::recovered {

struct RegistrationClock {
    std::uint64_t previous{};
    std::uint16_t adjustment{};
    bool initialized{};
};

using RegistrationSeed = std::array<std::uint8_t, 8>;
using RegistrationId = std::array<std::uint8_t, 16>;

template<class ReadFileTime>
RegistrationId format_registration_id(RegistrationClock& clock, const RegistrationSeed& seed,
                                      ReadFileTime read_filetime) {
    constexpr std::uint64_t epoch_offset = 0x00146bf33e42c000;
    constexpr std::uint16_t retry_limit = 0x400;
    const auto read_timestamp = [&] { return read_filetime() + epoch_offset; };
    if (!clock.initialized) {
        clock.previous = read_timestamp();
        clock.adjustment = retry_limit;
        clock.initialized = true;
    }
    auto timestamp = read_timestamp();
    while (timestamp <= clock.previous && clock.adjustment >= retry_limit)
        timestamp = read_timestamp();

    if (timestamp > clock.previous)
        clock.adjustment = 0;
    else
        ++clock.adjustment;
    clock.previous = timestamp;
    timestamp += clock.adjustment;

    RegistrationId result{};
    for (std::size_t i = 0; i < 6; ++i)
        result[i] = static_cast<std::uint8_t>(timestamp >> (i * 8));
    result[6] = static_cast<std::uint8_t>(timestamp >> 48);
    result[7] = static_cast<std::uint8_t>(((timestamp >> 56) & 0x0f) | 0x10);
    result[8] = static_cast<std::uint8_t>((seed[7] & 0x3f) | 0x80);
    result[9] = seed[6];
    for (std::size_t i = 0; i < 6; ++i)
        result[10 + i] = seed[i];
    return result;
}

} // namespace win2win::recovered
