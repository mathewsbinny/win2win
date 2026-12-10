#pragma once
#include "win2win/core.hpp"
#include "win2win/runtime.hpp"
#include <functional>
#include <map>
#include <memory>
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

enum class NativeInflateStatus : int {
    Ok = 0,
    StreamEnd = 1,
    DataError = -3,
    BufError = -5,
};

class NativeZlibStream {
public:
    NativeZlibStream();
    ~NativeZlibStream();
    NativeZlibStream(NativeZlibStream&&) noexcept;
    NativeZlibStream& operator=(NativeZlibStream&&) noexcept;

    void reset() noexcept;
    NativeInflateStatus step(const std::uint8_t* src, std::size_t src_len,
                             std::uint8_t* dst, std::size_t dst_cap,
                             std::size_t& consumed, std::size_t& produced) noexcept;
    U32 adler() const noexcept;
    bool done() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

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
