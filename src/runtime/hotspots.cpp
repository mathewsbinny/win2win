#include "win2win/hotspots.hpp"
#include "win2win/process.hpp"
#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>

namespace wr {

namespace {

const std::array<U32, 256>& crc32_table() noexcept {
    static const auto table = [] {
        std::array<U32, 256> t{};
        for (U32 i = 0; i < 256u; ++i) {
            U32 c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
            t[i] = c;
        }
        return t;
    }();
    return table;
}

bool env_flag(const char* name) {
    const char* v = std::getenv(name);
    return v && v[0] == '1' && v[1] == '\0';
}

bool install_adler32_hook(Process& process, U32 va) {
    process.register_guest_hook(va, [](Process& proc) -> bool {
        const U32 adler = proc.memory.load(proc.cpu.r[ESP] + 4u, 32);
        const U32 buf = proc.memory.load(proc.cpu.r[ESP] + 8u, 32);
        const U32 len = proc.memory.load(proc.cpu.r[ESP] + 12u, 32);
        if (!buf) {
            proc.return_from_guest_hook(1u, 0u);
            return true;
        }
        if (len == 0u) {
            proc.return_from_guest_hook(adler, 0u);
            return true;
        }
        U32 res = adler;
        if (proc.memory.flat_range_readable(buf, len)) {
            res = native_adler32(adler, proc.memory.flat_base() + buf, len);
        } else {
            std::vector<std::uint8_t> tmp(len);
            proc.memory.copy_out(buf, tmp);
            res = native_adler32(adler, tmp.data(), tmp.size());
        }
        proc.return_from_guest_hook(res, 0u);
        return true;
    });
    return true;
}

bool install_crc32_hook(Process& process, U32 va) {
    process.register_guest_hook(va, [](Process& proc) -> bool {
        const U32 crc = proc.memory.load(proc.cpu.r[ESP] + 4u, 32);
        const U32 buf = proc.memory.load(proc.cpu.r[ESP] + 8u, 32);
        const U32 len = proc.memory.load(proc.cpu.r[ESP] + 12u, 32);
        if (!buf) {
            proc.return_from_guest_hook(0u, 0u);
            return true;
        }
        if (len == 0u) {
            proc.return_from_guest_hook(crc, 0u);
            return true;
        }
        U32 res = crc;
        if (proc.memory.flat_range_readable(buf, len)) {
            res = native_crc32(crc, proc.memory.flat_base() + buf, len);
        } else {
            std::vector<std::uint8_t> tmp(len);
            proc.memory.copy_out(buf, tmp);
            res = native_crc32(crc, tmp.data(), tmp.size());
        }
        proc.return_from_guest_hook(res, 0u);
        return true;
    });
    return true;
}

// Find a function prologue (0xcc/0x90/0xc3 boundary) shortly before a signature offset.
std::optional<U32> find_enclosing_prologue(const Image& image, const Section& sec, std::size_t hit_off) {
    const std::size_t start = hit_off > 384 ? hit_off - 384 : 0;
    const std::size_t raw_base = sec.raw_offset;
    for (std::size_t off = hit_off; off > start; --off) {
        if ((off & 15u) != 0) continue;
        if (raw_base + off >= image.bytes.size()) continue;
        if (off > 0) {
            const std::uint8_t prev = image.bytes[raw_base + off - 1];
            if (prev != 0xcc && prev != 0x90 && prev != 0xc3) continue;
        }
        const std::uint8_t b0 = image.bytes[raw_base + off];
        if (b0 == 0x55 || b0 == 0x53 || b0 == 0x56 || b0 == 0x57 || b0 == 0x8b || b0 == 0x83 || b0 == 0x81) {
            return image.base + sec.rva + U32(off);
        }
    }
    return std::nullopt;
}

std::optional<U32> scan_zlib_adler32(const Image& image) {
    // Standard zlib adler32 contains both BASE=65521 (0x0000fff1) and NMAX=5552 (0x000015b0).
    constexpr std::uint8_t kBase[4] = {0xf1, 0xff, 0x00, 0x00};
    constexpr std::uint8_t kNmax[4] = {0xb0, 0x15, 0x00, 0x00};
    for (const auto& sec : image.sections) {
        if (!(sec.characteristics & 0x20000000u) || sec.raw_size < 64) continue;
        const std::size_t raw_end = std::min<std::size_t>(image.bytes.size(), std::size_t(sec.raw_offset) + sec.raw_size);
        if (raw_end <= sec.raw_offset + 64) continue;
        const auto* data = image.bytes.data() + sec.raw_offset;
        const std::size_t len = raw_end - sec.raw_offset;
        for (std::size_t off = 0; off + 4 <= len; ++off) {
            if (std::memcmp(data + off, kNmax, 4) != 0) continue;
            const std::size_t w0 = off > 256 ? off - 256 : 0;
            const std::size_t w1 = std::min(len, off + 512);
            bool found_base = false;
            for (std::size_t j = w0; j + 4 <= w1; ++j) {
                if (std::memcmp(data + j, kBase, 4) == 0) { found_base = true; break; }
            }
            if (!found_base) continue;
            if (const auto va = find_enclosing_prologue(image, sec, off)) return va;
        }
    }
    return std::nullopt;
}

} // namespace

U32 native_adler32(U32 adler, const std::uint8_t* data, std::size_t len) noexcept {
    constexpr U32 kBase = 65521u;
    constexpr std::size_t kNmax = 5552u;
    U32 s1 = adler & 0xffffu;
    U32 s2 = (adler >> 16) & 0xffffu;
    if (!data) return 1u;
    while (len > 0) {
        std::size_t chunk = len < kNmax ? len : kNmax;
        len -= chunk;
        while (chunk >= 16) {
            for (int i = 0; i < 16; ++i) { s1 += data[i]; s2 += s1; }
            data += 16;
            chunk -= 16;
        }
        while (chunk--) { s1 += *data++; s2 += s1; }
        s1 %= kBase;
        s2 %= kBase;
    }
    return (s2 << 16) | s1;
}

U32 native_crc32(U32 crc, const std::uint8_t* data, std::size_t len) noexcept {
    if (!data) return 0u;
    const auto& t = crc32_table();
    U32 c = crc ^ 0xffffffffu;
    for (std::size_t i = 0; i < len; ++i) c = t[(c ^ data[i]) & 0xffu] ^ (c >> 8);
    return c ^ 0xffffffffu;
}

HotspotRegistry::HotspotRegistry() {
    // 1. Bink fast-intro skip (opt-in via --fast-bink or WIN2WIN_FAST_BINK=1).
    register_rule({
        "bink_fast_skip",
        "bink",
        [](Process& proc, const Image&, std::span<const LiftedImage> lifted) -> std::vector<HotspotMatch> {
            std::vector<HotspotMatch> installed;
            if (!proc.options.fast_bink && !env_flag("WIN2WIN_FAST_BINK")) return installed;
            auto find_bink_export = [&](const char* sym) -> U32 {
                for (const auto& mod : lifted) {
                    if (mod.name != "binkw32.dll") continue;
                    const auto it = mod.image.export_symbols.find(sym);
                    if (it != mod.image.export_symbols.end() && it->second.executable)
                        return it->second.address;
                }
                return 0u;
            };
            if (const U32 va = find_bink_export("_BinkWait@4")) {
                proc.register_guest_hook(va, [](Process& p) -> bool { p.return_from_guest_hook(0u, 1u); return true; });
                installed.push_back({"bink_wait", "bink", va});
            }
            if (const U32 va = find_bink_export("_BinkDoFrame@4")) {
                proc.register_guest_hook(va, [](Process& p) -> bool { p.return_from_guest_hook(0u, 1u); return true; });
                installed.push_back({"bink_do_frame", "bink", va});
            }
            if (const U32 va = find_bink_export("_BinkNextFrame@4")) {
                proc.register_guest_hook(va, [](Process& p) -> bool {
                    const U32 hbink = p.memory.load(p.cpu.r[ESP] + 4u, 32);
                    if (hbink) {
                        const U32 total_frames = p.memory.load(hbink + 8u, 32);
                        if (total_frames) p.memory.store(hbink + 12u, total_frames, 32);
                    }
                    p.return_from_guest_hook(0u, 1u);
                    return true;
                });
                installed.push_back({"bink_next_frame", "bink", va});
            }
            return installed;
        }
    });

    // 2. zlib checksum hotspots (opt-in via --fast-zlib or WIN2WIN_FAST_ZLIB=1, or explicit --hotspot overrides).
    register_rule({
        "zlib_checksums",
        "zlib",
        [](Process& proc, const Image& image, std::span<const LiftedImage>) -> std::vector<HotspotMatch> {
            std::vector<HotspotMatch> installed;
            const bool enabled = proc.options.fast_zlib || env_flag("WIN2WIN_FAST_ZLIB");
            if (const auto it = proc.options.hotspot_overrides.find("adler32"); it != proc.options.hotspot_overrides.end()) {
                install_adler32_hook(proc, it->second);
                installed.push_back({"zlib_adler32", "zlib", it->second});
            } else if (enabled) {
                if (const auto va = scan_zlib_adler32(image)) {
                    install_adler32_hook(proc, *va);
                    installed.push_back({"zlib_adler32", "zlib", *va});
                }
            }
            if (const auto it = proc.options.hotspot_overrides.find("crc32"); it != proc.options.hotspot_overrides.end()) {
                install_crc32_hook(proc, it->second);
                installed.push_back({"zlib_crc32", "zlib", it->second});
            }
            return installed;
        }
    });
}

void HotspotRegistry::register_rule(HotspotRule rule) {
    rules_.push_back(std::move(rule));
}

std::vector<HotspotMatch> HotspotRegistry::apply(Process& process, const Image& image,
                                                 std::span<const LiftedImage> lifted) const {
    std::vector<HotspotMatch> all;
    for (const auto& rule : rules_) {
        auto matches = rule.install(process, image, lifted);
        all.insert(all.end(), std::make_move_iterator(matches.begin()), std::make_move_iterator(matches.end()));
    }
    return all;
}

} // namespace wr
