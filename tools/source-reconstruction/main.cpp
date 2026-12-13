#include "leaves.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>

static_assert(sizeof(void*) == 4, "Compile this replay as Win32");

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    const auto count = std::strtol(argv[1], nullptr, 0);
    const auto seed = std::strtoul(argv[2], nullptr, 0);
    if (count < -2 || count > 16) return 2;
    replay::FieldReader reader;
    reader.value = std::strtoul(argv[3], nullptr, 0);
    replay::LookupTable table;
    for (std::size_t i = 0; i < table.bytes.size(); ++i)
        table.bytes[i] = static_cast<std::uint8_t>((i * 73) ^ (seed >> (i & 7)));
    std::array<std::uint16_t, 16> offsets{};
    for (std::size_t i = 0; i < offsets.size(); ++i)
        offsets[i] = static_cast<std::uint16_t>(((i * 13 + seed) & 31) * 16);
    std::array<replay::Record, 17> output;
    std::memset(output.data(), 0xa5, sizeof output);
    table.expand(offsets.data(), count, output.data());
    const auto* bytes = reinterpret_cast<const unsigned char*>(output.data());
    std::printf("%08lx %08lx ", static_cast<unsigned long>(replay::fixed_value()),
                static_cast<unsigned long>(reader.read()));
    for (std::size_t i = 0; i < sizeof output; ++i) std::printf("%02x", unsigned(bytes[i]));
    std::putchar('\n');
    return 0;
}
