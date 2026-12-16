#include "resource64_bridge.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string_view>

namespace {
using Image = std::array<std::uint8_t, WIN2WIN_RESOURCE32_IMAGE_SIZE>;
using ResourceOwner = std::unique_ptr<Win2WinResource64, decltype(&w2w_resource64_destroy)>;

ResourceOwner create(const Image& input, std::uint32_t argument) {
    return ResourceOwner(w2w_resource64_create(input.data(), input.size(), argument),
                         w2w_resource64_destroy);
}

bool read_hex(std::string_view text, std::uint32_t& result) {
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, result, 16);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

bool read_image(std::string_view text, Image& image) {
    if (text.size() != image.size() * 2) return false;
    for (std::size_t i = 0; i < image.size(); ++i) {
        std::uint32_t byte{};
        if (!read_hex(text.substr(i * 2, 2), byte)) return false;
        image[i] = static_cast<std::uint8_t>(byte);
    }
    return true;
}

bool self_test() {
    Image input{};
    Image second_input{};
    input[13] = 0xa1;
    input[14] = 0xb2;
    input[15] = 0xc3;
    second_input[13] = 0xfa;
    const auto copied_input = input;
    auto first = create(input, 0x1234beef);
    const auto second = create(second_input, 0x12345678);
    const bool independent_owners = first && second && first.get() != second.get();
    if (!independent_owners) return false;

    input.fill(0);
    Image exported{};
    const bool retains_input_snapshot =
        w2w_resource64_export(first.get(), exported.data(), exported.size()) == 1 &&
        std::equal(exported.begin() + 13, exported.end(), copied_input.begin() + 13);
    const auto snapshot = exported;
    exported.fill(0xff);
    const bool independent_copy_out =
        w2w_resource64_export(first.get(), exported.data(), exported.size()) == 1 && exported == snapshot;

    std::array<std::uint8_t, WIN2WIN_RESOURCE32_IMAGE_SIZE + 1> guarded{};
    guarded.fill(0x69);
    const auto pristine = guarded;
    const bool rejects_invalid_buffers =
        !w2w_resource64_create(nullptr, input.size(), 0) &&
        !w2w_resource64_create(input.data(), input.size() - 1, 0) &&
        !w2w_resource64_create(input.data(), input.size() + 1, 0) &&
        !w2w_resource64_export(nullptr, guarded.data(), input.size()) && guarded == pristine &&
        !w2w_resource64_export(first.get(), nullptr, input.size()) &&
        !w2w_resource64_export(first.get(), guarded.data(), input.size() - 1) && guarded == pristine &&
        !w2w_resource64_export(first.get(), guarded.data(), guarded.size()) && guarded == pristine;
    const bool exact_output_extent =
        w2w_resource64_export(first.get(), guarded.data(), input.size()) == 1 &&
        std::equal(snapshot.begin(), snapshot.end(), guarded.begin()) &&
        guarded.back() == pristine.back();

    Image second_before{};
    if (!w2w_resource64_export(second.get(), second_before.data(), second_before.size())) return false;
    first.reset();
    w2w_resource64_destroy(nullptr);
    Image second_after{};
    const bool surviving_owner =
        w2w_resource64_export(second.get(), second_after.data(), second_after.size()) == 1 &&
        second_after == second_before && second_after[13] == second_input[13];
    return retains_input_snapshot && independent_copy_out && rejects_invalid_buffers &&
           exact_output_extent && surviving_owner;
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--self-test") {
        if (!self_test()) return 3;
        std::puts("{\"input_snapshot\":true,\"copy_out\":true,\"independent_owners\":true,"
                  "\"independent_destruction\":true,\"bad_buffers_rejected\":true,\"output_bounds\":true}");
        return 0;
    }
    std::uint32_t argument{};
    Image input{};
    if (argc != 3 || !read_hex(argv[1], argument) || !read_image(argv[2], input)) return 2;
    const auto owner = create(input, argument);
    Image output{};
    if (!owner || !w2w_resource64_export(owner.get(), output.data(), output.size())) return 3;
    std::printf("{\"object\":\"");
    for (const auto byte : output) std::printf("%02x", static_cast<unsigned>(byte));
    const auto host_pointer = reinterpret_cast<std::uintptr_t>(owner.get());
    std::printf("\",\"pointer_bits\":%zu,\"host_pointer_above_u32\":%s}\n", sizeof(host_pointer) * 8,
                host_pointer > UINT32_MAX ? "true" : "false");
}
