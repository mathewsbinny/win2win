#pragma once
#include "win2win/core.hpp"
#include "win2win/runtime.hpp"
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace wr {
class Process;

struct HotspotMatch {
    std::string name;
    std::string category;
    U32 guest_va{};
};

struct HotspotRule {
    std::string name;
    std::string category;
    std::function<std::vector<HotspotMatch>(Process&, const Image&, std::span<const LiftedImage>)> install;
};

U32 native_adler32(U32 adler, const std::uint8_t* data, std::size_t len) noexcept;
U32 native_crc32(U32 crc, const std::uint8_t* data, std::size_t len) noexcept;

struct NativeInflateResult {
    bool ok{false};
    std::size_t consumed{};
    std::size_t produced{};
    U32 adler{1u};
};
NativeInflateResult native_zlib_decompress(const std::uint8_t* src, std::size_t src_len,
                                           std::uint8_t* dst, std::size_t dst_cap) noexcept;

class HotspotRegistry {
public:
    HotspotRegistry();
    void register_rule(HotspotRule rule);
    std::vector<HotspotMatch> apply(Process& process, const Image& image,
                                    std::span<const LiftedImage> lifted) const;

private:
    std::vector<HotspotRule> rules_;
};

} // namespace wr
