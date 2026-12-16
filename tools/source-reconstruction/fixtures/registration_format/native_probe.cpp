#include "registration_format.hpp"

#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
std::uint64_t hex(std::string_view value) {
    std::uint64_t result{};
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, result, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != end)
        throw std::invalid_argument("expected an unsigned hexadecimal value");
    return result;
}
}

int main(int argc, char** argv) {
    using namespace win2win::recovered;
    if (argc < 6) return 2;
    try {
        RegistrationSeed seed{};
        const std::string_view encoded = argv[1];
        if (encoded.size() != seed.size() * 2) return 2;
        for (std::size_t i = 0; i < seed.size(); ++i)
            seed[i] = static_cast<std::uint8_t>(hex(encoded.substr(i * 2, 2)));
        const auto initialized = hex(argv[2]);
        const auto adjustment = hex(argv[4]);
        if (initialized > 1 || adjustment > 0xffff) return 2;
        RegistrationClock clock{hex(argv[3]), static_cast<std::uint16_t>(adjustment), initialized != 0};
        std::vector<std::uint64_t> samples;
        for (int i = 5; i < argc; ++i) samples.push_back(hex(argv[i]));
        std::size_t used = 0;
        const auto data = format_registration_id(clock, seed, [&] { return samples.at(used++); });
        if (used != samples.size()) return 3;
        std::printf("{\"output\":\"");
        for (const auto byte : data) std::printf("%02x", static_cast<unsigned>(byte));
        std::printf("\",\"previous\":\"%016" PRIx64 "\",\"adjustment\":%u,\"initialized\":%s,\"reads\":%zu}\n",
                    clock.previous, static_cast<unsigned>(clock.adjustment), clock.initialized ? "true" : "false", used);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 4;
    }
}
