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

bool install_inflate_hook(Process& process, U32 va) {
    // Handles one-shot cdecl inflate(z_streamp strm, int flush) when flush==Z_FINISH (4)
    // and the stream starts cleanly at total_in==0, total_out==0 with a valid zlib header.
    // All other calls (streaming chunks, raw deflate, preset dict, insufficient outbuf)
    // return false to transparently fall through to the original lifted x86 inflate().
    process.register_guest_hook(va, [](Process& proc) -> bool {
        const U32 strm = proc.memory.load(proc.cpu.r[ESP] + 4u, 32);
        const U32 flush = proc.memory.load(proc.cpu.r[ESP] + 8u, 32);
        if (!strm || flush != 4u) return false; // Z_FINISH == 4
        if (!proc.memory.flat_range_writable(strm, 56u)) return false;
        const U32 next_in = proc.memory.load(strm + 0u, 32);
        const U32 avail_in = proc.memory.load(strm + 4u, 32);
        const U32 total_in = proc.memory.load(strm + 8u, 32);
        const U32 next_out = proc.memory.load(strm + 12u, 32);
        const U32 avail_out = proc.memory.load(strm + 16u, 32);
        const U32 total_out = proc.memory.load(strm + 20u, 32);
        if (total_in != 0u || total_out != 0u || !next_in || !next_out || avail_in < 6u || avail_out == 0u)
            return false;
        if (!proc.memory.flat_range_readable(next_in, avail_in) ||
            !proc.memory.flat_range_writable(next_out, avail_out))
            return false;
        const auto res = native_zlib_decompress(
            proc.memory.flat_base() + next_in, avail_in,
            proc.memory.flat_base() + next_out, avail_out);
        if (!res.ok) return false;
        proc.memory.store(strm + 0u, next_in + U32(res.consumed), 32);
        proc.memory.store(strm + 4u, avail_in - U32(res.consumed), 32);
        proc.memory.store(strm + 8u, U32(res.consumed), 32);
        proc.memory.store(strm + 12u, next_out + U32(res.produced), 32);
        proc.memory.store(strm + 16u, avail_out - U32(res.produced), 32);
        proc.memory.store(strm + 20u, U32(res.produced), 32);
        proc.memory.store(strm + 48u, res.adler, 32);
        proc.return_from_guest_hook(1u, 0u); // Z_STREAM_END == 1
        return true;
    });
    return true;
}

// Find a function prologue (0xcc/0x90/0xc3 boundary) shortly before a signature offset.
std::optional<U32> find_enclosing_prologue(const Image& image, const Section& sec, std::size_t hit_off, std::size_t max_back = 384) {
    const std::size_t start = hit_off > max_back ? hit_off - max_back : 0;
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

std::optional<U32> find_rdata_string_va(const Image& image, std::string_view needle) {
    for (const auto& sec : image.sections) {
        if ((sec.characteristics & 0x20000000u) || sec.raw_size < needle.size() + 1) continue;
        const std::size_t raw_end = std::min<std::size_t>(image.bytes.size(), std::size_t(sec.raw_offset) + sec.raw_size);
        if (raw_end <= sec.raw_offset + needle.size()) continue;
        const auto* data = reinterpret_cast<const char*>(image.bytes.data() + sec.raw_offset);
        const std::size_t len = raw_end - sec.raw_offset;
        const std::string_view hay(data, len);
        std::size_t pos = 0;
        while ((pos = hay.find(needle, pos)) != std::string_view::npos) {
            const bool end_nul = (pos + needle.size() < len && data[pos + needle.size()] == '\0');
            const bool start_ok = (pos == 0 || data[pos - 1] == '\0');
            if (end_nul && start_ok) return image.base + sec.rva + U32(pos);
            ++pos;
        }
    }
    return std::nullopt;
}

std::optional<U32> scan_zlib_inflate(const Image& image) {
    // Standard zlib 1.2.x inflate() references both "invalid block type" and "incorrect data check"
    // (or "invalid stored block lengths") within the same ~8 KiB function body.
    const auto s1 = find_rdata_string_va(image, "invalid block type");
    auto s2 = find_rdata_string_va(image, "incorrect data check");
    if (!s2) s2 = find_rdata_string_va(image, "invalid stored block lengths");
    if (!s1 || !s2) return std::nullopt;
    const std::uint8_t b1[4] = {std::uint8_t(*s1), std::uint8_t(*s1 >> 8), std::uint8_t(*s1 >> 16), std::uint8_t(*s1 >> 24)};
    const std::uint8_t b2[4] = {std::uint8_t(*s2), std::uint8_t(*s2 >> 8), std::uint8_t(*s2 >> 16), std::uint8_t(*s2 >> 24)};
    for (const auto& sec : image.sections) {
        if (!(sec.characteristics & 0x20000000u) || sec.raw_size < 128) continue;
        const std::size_t raw_end = std::min<std::size_t>(image.bytes.size(), std::size_t(sec.raw_offset) + sec.raw_size);
        if (raw_end <= sec.raw_offset + 128) continue;
        const auto* data = image.bytes.data() + sec.raw_offset;
        const std::size_t len = raw_end - sec.raw_offset;
        for (std::size_t off = 0; off + 4 <= len; ++off) {
            if (std::memcmp(data + off, b1, 4) != 0) continue;
            const std::size_t w0 = off > 8192 ? off - 8192 : 0;
            const std::size_t w1 = std::min(len, off + 8192);
            bool found_s2 = false;
            for (std::size_t j = w0; j + 4 <= w1; ++j) {
                if (std::memcmp(data + j, b2, 4) == 0) { found_s2 = true; break; }
            }
            if (!found_s2) continue;
            if (const auto va = find_enclosing_prologue(image, sec, off, 4096)) return va;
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

NativeInflateResult native_zlib_decompress(const std::uint8_t* src, std::size_t src_len,
                                           std::uint8_t* dst, std::size_t dst_cap) noexcept {
    NativeInflateResult fail{};
    if (!src || !dst || src_len < 6u) return fail;
    const unsigned cmf = src[0], flg = src[1];
    if ((cmf & 0x0fu) != 8u || (cmf >> 4) > 7u || (((cmf << 8) | flg) % 31u) != 0u || (flg & 0x20u))
        return fail;

    struct BitReader {
        const std::uint8_t* data;
        std::size_t size, pos{2};
        std::uint32_t bitbuf{0};
        int bitcnt{0};
        bool eof{false};
        int bits(int need) noexcept {
            std::uint32_t val = bitbuf;
            while (bitcnt < need) {
                if (pos >= size) { eof = true; return 0; }
                val |= std::uint32_t(data[pos++]) << bitcnt;
                bitcnt += 8;
            }
            bitbuf = val >> need;
            bitcnt -= need;
            return int(val & ((1u << need) - 1u));
        }
        void align_byte() noexcept { bitbuf = 0; bitcnt = 0; }
    } br{src, src_len};

    struct HuffTable {
        std::array<std::int16_t, 16> count{};
        std::array<std::int16_t, 320> symbol{};
        bool build(const std::int16_t* lengths, int n) noexcept {
            count.fill(0);
            for (int i = 0; i < n; ++i) {
                if (lengths[i] < 0 || lengths[i] > 15) return false;
                ++count[lengths[i]];
            }
            if (count[0] == n) return true;
            int left = 1;
            for (int len = 1; len <= 15; ++len) {
                left <<= 1;
                left -= count[len];
                if (left < 0) return false;
            }
            std::array<std::int16_t, 16> offs{};
            offs[1] = 0;
            for (int len = 1; len < 15; ++len) offs[len + 1] = std::int16_t(offs[len] + count[len]);
            for (int sym = 0; sym < n; ++sym) {
                if (lengths[sym] != 0) symbol[offs[lengths[sym]]++] = std::int16_t(sym);
            }
            return true;
        }
        int decode(BitReader& r) const noexcept {
            int code = 0, first = 0, index = 0;
            for (int len = 1; len <= 15; ++len) {
                code |= r.bits(1);
                if (r.eof) return -1;
                const int c = count[len];
                if (code - c < first) return symbol[index + (code - first)];
                index += c;
                first = (first + c) << 1;
                code <<= 1;
            }
            return -1;
        }
    };

    static constexpr std::int16_t kLenBase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static constexpr std::int16_t kLenExt[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static constexpr std::int16_t kDistBase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    static constexpr std::int16_t kDistExt[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
    static constexpr int kOrder[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};

    std::size_t out_pos = 0;
    auto decode_codes = [&](const HuffTable& litlen, const HuffTable& dist) noexcept -> bool {
        for (;;) {
            const int sym = litlen.decode(br);
            if (sym < 0) return false;
            if (sym < 256) {
                if (out_pos >= dst_cap) return false;
                dst[out_pos++] = std::uint8_t(sym);
            } else if (sym == 256) {
                return true;
            } else {
                const int li = sym - 257;
                if (li >= 29) return false;
                const std::size_t length = std::size_t(kLenBase[li] + br.bits(kLenExt[li]));
                const int di = dist.decode(br);
                if (di < 0 || di >= 30 || br.eof) return false;
                const std::size_t distance = std::size_t(kDistBase[di] + br.bits(kDistExt[di]));
                if (br.eof || distance == 0 || distance > out_pos || out_pos + length > dst_cap) return false;
                for (std::size_t k = 0; k < length; ++k) dst[out_pos + k] = dst[out_pos + k - distance];
                out_pos += length;
            }
        }
    };

    HuffTable litlen{}, dist{}, clen{};
    int last = 0;
    do {
        last = br.bits(1);
        const int type = br.bits(2);
        if (br.eof) return fail;
        if (type == 0) {
            br.align_byte();
            if (br.pos + 4 > br.size) return fail;
            const std::uint16_t len = std::uint16_t(br.data[br.pos]) | (std::uint16_t(br.data[br.pos + 1]) << 8);
            const std::uint16_t nlen = std::uint16_t(br.data[br.pos + 2]) | (std::uint16_t(br.data[br.pos + 3]) << 8);
            br.pos += 4;
            if (len != std::uint16_t(~nlen) || br.pos + len > br.size || out_pos + len > dst_cap) return fail;
            std::memcpy(dst + out_pos, br.data + br.pos, len);
            br.pos += len;
            out_pos += len;
        } else if (type == 1) {
            std::array<std::int16_t, 288> ll{};
            std::array<std::int16_t, 30> dl{};
            for (int i = 0; i <= 143; ++i) ll[i] = 8;
            for (int i = 144; i <= 255; ++i) ll[i] = 9;
            for (int i = 256; i <= 279; ++i) ll[i] = 7;
            for (int i = 280; i <= 287; ++i) ll[i] = 8;
            dl.fill(5);
            if (!litlen.build(ll.data(), 288) || !dist.build(dl.data(), 30)) return fail;
            if (!decode_codes(litlen, dist)) return fail;
        } else if (type == 2) {
            const int nlen = br.bits(5) + 257;
            const int ndist = br.bits(5) + 1;
            const int ncode = br.bits(4) + 4;
            if (br.eof || nlen > 286 || ndist > 30) return fail;
            std::array<std::int16_t, 320> lengths{};
            for (int i = 0; i < ncode; ++i) lengths[kOrder[i]] = std::int16_t(br.bits(3));
            for (int i = ncode; i < 19; ++i) lengths[kOrder[i]] = 0;
            if (br.eof || !clen.build(lengths.data(), 19)) return fail;
            int idx = 0;
            while (idx < nlen + ndist) {
                const int sym = clen.decode(br);
                if (sym < 0) return fail;
                if (sym < 16) {
                    lengths[idx++] = std::int16_t(sym);
                } else {
                    std::int16_t val = 0;
                    int rep = 0;
                    if (sym == 16) {
                        if (idx == 0) return fail;
                        val = lengths[idx - 1];
                        rep = 3 + br.bits(2);
                    } else if (sym == 17) {
                        rep = 3 + br.bits(3);
                    } else {
                        rep = 11 + br.bits(7);
                    }
                    if (br.eof || idx + rep > nlen + ndist) return fail;
                    while (rep--) lengths[idx++] = val;
                }
            }
            if (lengths[256] == 0) return fail;
            if (!litlen.build(lengths.data(), nlen) || !dist.build(lengths.data() + nlen, ndist)) return fail;
            if (!decode_codes(litlen, dist)) return fail;
        } else {
            return fail;
        }
    } while (!last);

    br.align_byte();
    if (br.pos + 4 > br.size) return fail;
    const U32 expected_adler = (U32(br.data[br.pos]) << 24) | (U32(br.data[br.pos + 1]) << 16) |
                               (U32(br.data[br.pos + 2]) << 8) | U32(br.data[br.pos + 3]);
    br.pos += 4;
    const U32 actual_adler = native_adler32(1u, dst, out_pos);
    if (actual_adler != expected_adler) return fail;
    return {true, br.pos, out_pos, actual_adler};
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
            if (const auto it = proc.options.hotspot_overrides.find("inflate"); it != proc.options.hotspot_overrides.end()) {
                install_inflate_hook(proc, it->second);
                installed.push_back({"zlib_inflate", "zlib", it->second});
            } else if (enabled) {
                if (const auto va = scan_zlib_inflate(image)) {
                    install_inflate_hook(proc, *va);
                    installed.push_back({"zlib_inflate", "zlib", *va});
                }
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
