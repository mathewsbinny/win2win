#include "win2win/hotspots.hpp"
#include "win2win/process.hpp"
#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>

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
    // Handles both one-shot (Z_FINISH) and streaming (Z_NO_FLUSH / Z_SYNC_FLUSH / Z_FINISH)
    // cdecl inflate(z_streamp strm, int flush) for RFC 1950 zlib streams.
    // Non-zlib / preset-dict / raw-deflate streams return false to transparently fall through
    // to the original lifted x86 inflate().
    struct StreamTable {
        std::mutex mu;
        std::unordered_map<U32, std::shared_ptr<NativeZlibStream>> streams;
    };
    auto table = std::make_shared<StreamTable>();
    process.register_guest_hook(va, [table](Process& proc) -> bool {
        const U32 strm = proc.memory.load(proc.cpu.r[ESP] + 4u, 32);
        const U32 flush = proc.memory.load(proc.cpu.r[ESP] + 8u, 32);
        (void)flush;
        if (!strm) return false;
        if (!proc.memory.flat_range_writable(strm, 56u)) return false;
        const U32 next_in = proc.memory.load(strm + 0u, 32);
        const U32 avail_in = proc.memory.load(strm + 4u, 32);
        const U32 total_in = proc.memory.load(strm + 8u, 32);
        const U32 next_out = proc.memory.load(strm + 12u, 32);
        const U32 avail_out = proc.memory.load(strm + 16u, 32);
        const U32 total_out = proc.memory.load(strm + 20u, 32);

        std::shared_ptr<NativeZlibStream> stream;
        if (total_in == 0u && total_out == 0u) {
            if (!next_in || avail_in < 2u) {
                std::lock_guard lk(table->mu);
                table->streams.erase(strm);
                return false;
            }
            const unsigned cmf = proc.memory.load(next_in, 8);
            const unsigned flg = proc.memory.load(next_in + 1u, 8);
            if ((cmf & 0x0fu) != 8u || (cmf >> 4) > 7u || (((cmf << 8) | flg) % 31u) != 0u || (flg & 0x20u)) {
                std::lock_guard lk(table->mu);
                table->streams.erase(strm);
                return false;
            }
            stream = std::make_shared<NativeZlibStream>();
            std::lock_guard lk(table->mu);
            if (table->streams.size() >= 256u) table->streams.clear();
            table->streams[strm] = stream;
        } else {
            std::lock_guard lk(table->mu);
            const auto it = table->streams.find(strm);
            if (it == table->streams.end()) return false;
            stream = it->second;
        }

        const bool in_flat = (avail_in == 0u) || (next_in && proc.memory.flat_range_readable(next_in, avail_in));
        const bool out_flat = (avail_out == 0u) || (next_out && proc.memory.flat_range_writable(next_out, avail_out));
        std::vector<std::uint8_t> tmp_in, tmp_out;
        const std::uint8_t* in_ptr = nullptr;
        std::uint8_t* out_ptr = nullptr;
        if (avail_in > 0u) {
            if (in_flat) {
                in_ptr = proc.memory.flat_base() + next_in;
            } else {
                tmp_in.resize(avail_in);
                proc.memory.copy_out(next_in, tmp_in);
                in_ptr = tmp_in.data();
            }
        }
        if (avail_out > 0u) {
            if (out_flat) {
                out_ptr = proc.memory.flat_base() + next_out;
            } else {
                tmp_out.resize(avail_out);
                out_ptr = tmp_out.data();
            }
        }

        std::size_t consumed = 0, produced = 0;
        const auto st = stream->step(in_ptr, avail_in, out_ptr, avail_out, consumed, produced);
        if (!out_flat && produced > 0u) {
            proc.memory.copy_in(next_out, std::span(tmp_out.data(), produced));
        }
        proc.memory.store(strm + 0u, next_in + U32(consumed), 32);
        proc.memory.store(strm + 4u, avail_in - U32(consumed), 32);
        proc.memory.store(strm + 8u, total_in + U32(consumed), 32);
        proc.memory.store(strm + 12u, next_out + U32(produced), 32);
        proc.memory.store(strm + 16u, avail_out - U32(produced), 32);
        proc.memory.store(strm + 20u, total_out + U32(produced), 32);
        proc.memory.store(strm + 48u, stream->adler(), 32);

        if (st == NativeInflateStatus::StreamEnd || st == NativeInflateStatus::DataError) {
            std::lock_guard lk(table->mu);
            table->streams.erase(strm);
        }
        proc.return_from_guest_hook(U32(static_cast<std::int32_t>(st)), 0u);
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

namespace {

struct FastHuffTable {
    static constexpr int kFastBits = 9;
    static constexpr int kFastSize = 1 << kFastBits;
    std::array<std::int16_t, 16> count{};
    std::array<std::int16_t, 320> symbol{};
    // fast[rev_bits]: (sym << 4) | len, or 0 if code length > kFastBits or invalid.
    std::array<std::uint16_t, kFastSize> fast{};

    bool build(const std::int16_t* lengths, int n) noexcept {
        count.fill(0);
        fast.fill(0);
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
        // Populate 9-bit bit-reversed fast lookup table for codes of length 1..9.
        int code = 0;
        int idx = 0;
        for (int len = 1; len <= kFastBits; ++len) {
            for (int c = 0; c < count[len]; ++c) {
                const int sym = symbol[idx++];
                // Reverse lowest `len` bits of `code`.
                int rev = 0;
                for (int b = 0; b < len; ++b) rev = (rev << 1) | ((code >> b) & 1);
                const std::uint16_t entry = std::uint16_t((sym << 4) | len);
                const int step = 1 << len;
                for (int slot = rev; slot < kFastSize; slot += step) fast[slot] = entry;
                ++code;
            }
            code <<= 1;
        }
        return true;
    }

    // Returns >= 0 for decoded symbol, -1 for need-more-input, -2 for invalid code.
    int decode(std::uint64_t& bitbuf, int& bitcnt) const noexcept {
        if (bitcnt >= 1) {
            const std::uint16_t e = fast[bitbuf & (kFastSize - 1)];
            if (e) {
                const int len = e & 0xf;
                if (bitcnt >= len) {
                    bitbuf >>= len;
                    bitcnt -= len;
                    return e >> 4;
                }
                return -1; // need more input
            }
        }
        // Slow path for 10..15 bit codes (or incomplete fast entry): peek without mutating until complete.
        std::uint64_t b = bitbuf;
        int bc = bitcnt;
        int code = 0, first = 0, index = 0;
        for (int len = 1; len <= 15; ++len) {
            if (bc < 1) return -1;
            code |= int(b & 1u);
            b >>= 1;
            --bc;
            const int c = count[len];
            if (code - c < first) {
                bitbuf = b;
                bitcnt = bc;
                return symbol[index + (code - first)];
            }
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        return -2;
    }
};

constexpr std::int16_t kLenBase[29] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
constexpr std::int16_t kLenExt[29] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
constexpr std::int16_t kDistBase[30] = {
    1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
constexpr std::int16_t kDistExt[30] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
constexpr int kCodeOrder[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};

} // namespace

struct NativeZlibStream::Impl {
    enum class Phase {
        Header,
        BlockHeader,
        StoredLen,
        StoredCopy,
        DynHeader,
        DynCodeLens,
        DynTreeLens,
        DecodeSym,
        DecodeLenExt,
        DecodeDist,
        DecodeDistExt,
        CopyMatch,
        Adler,
        Done,
        Error,
    };

    Phase phase{Phase::Header};
    std::uint64_t bitbuf{0};
    int bitcnt{0};
    int last_block{0};
    U32 adler_val{1u};

    // Stored block / dynamic header scratch
    std::uint8_t hdr_buf[4]{};
    int hdr_pos{0};
    std::size_t stored_rem{0};

    int nlen{0}, ndist{0}, ncode{0}, tree_idx{0};
    std::array<std::int16_t, 320> lengths{};
    FastHuffTable litlen{}, dist{}, clen{};

    // Active match state
    int cur_sym{0};
    std::size_t match_len{0};
    std::size_t match_dist{0};

    // 32 KiB sliding window
    std::array<std::uint8_t, 32768> window{};
    std::size_t win_pos{0};
    std::size_t win_filled{0};

    void reset() noexcept {
        phase = Phase::Header;
        bitbuf = 0;
        bitcnt = 0;
        last_block = 0;
        adler_val = 1u;
        hdr_pos = 0;
        stored_rem = 0;
        nlen = ndist = ncode = tree_idx = 0;
        cur_sym = 0;
        match_len = match_dist = 0;
        win_pos = 0;
        win_filled = 0;
    }

    static void fill_bits(std::uint64_t& bitbuf, int& bitcnt,
                          const std::uint8_t*& in, const std::uint8_t* in_end, int need) noexcept {
        while (bitcnt < need && in < in_end) {
            bitbuf |= std::uint64_t(*in++) << bitcnt;
            bitcnt += 8;
        }
    }

    bool read_aligned_byte(std::uint8_t& out_b, const std::uint8_t*& in, const std::uint8_t* in_end) noexcept {
        if (bitcnt >= 8) {
            out_b = std::uint8_t(bitbuf & 0xffu);
            bitbuf >>= 8;
            bitcnt -= 8;
            return true;
        }
        if (in < in_end) {
            out_b = *in++;
            return true;
        }
        return false;
    }

    void build_fixed_tables() noexcept {
        std::array<std::int16_t, 288> ll{};
        std::array<std::int16_t, 30> dl{};
        for (int i = 0; i <= 143; ++i) ll[i] = 8;
        for (int i = 144; i <= 255; ++i) ll[i] = 9;
        for (int i = 256; i <= 279; ++i) ll[i] = 7;
        for (int i = 280; i <= 287; ++i) ll[i] = 8;
        dl.fill(5);
        litlen.build(ll.data(), 288);
        dist.build(dl.data(), 30);
    }

    NativeInflateStatus step(const std::uint8_t* src, std::size_t src_len,
                             std::uint8_t* dst, std::size_t dst_cap,
                             std::size_t& consumed, std::size_t& produced) noexcept {
        consumed = 0;
        produced = 0;
        if (phase == Phase::Done) return NativeInflateStatus::StreamEnd;
        if (phase == Phase::Error) return NativeInflateStatus::DataError;

        const std::uint8_t* in = src;
        const std::uint8_t* const in_end = src + src_len;
        std::uint8_t* out = dst;
        std::uint8_t* const out_end = dst + dst_cap;

        auto finish = [&](NativeInflateStatus st) noexcept {
            consumed = std::size_t(in - src);
            produced = std::size_t(out - dst);
            if (produced > 0) adler_val = native_adler32(adler_val, dst, produced);
            if (st == NativeInflateStatus::Ok && consumed == 0 && produced == 0)
                return NativeInflateStatus::BufError;
            return st;
        };

        for (;;) {
            switch (phase) {
            case Phase::Header: {
                while (hdr_pos < 2 && in < in_end) hdr_buf[hdr_pos++] = *in++;
                if (hdr_pos < 2) return finish(NativeInflateStatus::Ok);
                const unsigned cmf = hdr_buf[0], flg = hdr_buf[1];
                if ((cmf & 0x0fu) != 8u || (cmf >> 4) > 7u || (((cmf << 8) | flg) % 31u) != 0u || (flg & 0x20u)) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                hdr_pos = 0;
                phase = Phase::BlockHeader;
                break;
            }
            case Phase::BlockHeader: {
                fill_bits(bitbuf, bitcnt, in, in_end, 3);
                if (bitcnt < 3) return finish(NativeInflateStatus::Ok);
                last_block = int(bitbuf & 1u);
                const int type = int((bitbuf >> 1) & 3u);
                bitbuf >>= 3;
                bitcnt -= 3;
                if (type == 0) {
                    const int drop = bitcnt & 7;
                    bitbuf >>= drop;
                    bitcnt -= drop;
                    hdr_pos = 0;
                    phase = Phase::StoredLen;
                } else if (type == 1) {
                    build_fixed_tables();
                    phase = Phase::DecodeSym;
                } else if (type == 2) {
                    phase = Phase::DynHeader;
                } else {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                break;
            }
            case Phase::StoredLen: {
                while (hdr_pos < 4) {
                    std::uint8_t b = 0;
                    if (!read_aligned_byte(b, in, in_end)) return finish(NativeInflateStatus::Ok);
                    hdr_buf[hdr_pos++] = b;
                }
                const std::uint16_t len = std::uint16_t(hdr_buf[0]) | (std::uint16_t(hdr_buf[1]) << 8);
                const std::uint16_t nlen_v = std::uint16_t(hdr_buf[2]) | (std::uint16_t(hdr_buf[3]) << 8);
                if (len != std::uint16_t(~nlen_v)) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                stored_rem = len;
                hdr_pos = 0;
                phase = Phase::StoredCopy;
                break;
            }
            case Phase::StoredCopy: {
                while (stored_rem > 0 && out < out_end) {
                    std::uint8_t b = 0;
                    if (!read_aligned_byte(b, in, in_end)) return finish(NativeInflateStatus::Ok);
                    *out++ = b;
                    window[win_pos] = b;
                    win_pos = (win_pos + 1u) & 32767u;
                    if (win_filled < 32768u) ++win_filled;
                    --stored_rem;
                }
                if (stored_rem > 0) return finish(NativeInflateStatus::Ok);
                if (last_block) {
                    const int drop = bitcnt & 7;
                    bitbuf >>= drop;
                    bitcnt -= drop;
                    hdr_pos = 0;
                    phase = Phase::Adler;
                } else {
                    phase = Phase::BlockHeader;
                }
                break;
            }
            case Phase::DynHeader: {
                fill_bits(bitbuf, bitcnt, in, in_end, 14);
                if (bitcnt < 14) return finish(NativeInflateStatus::Ok);
                nlen = int(bitbuf & 31u) + 257;
                ndist = int((bitbuf >> 5) & 31u) + 1;
                ncode = int((bitbuf >> 10) & 15u) + 4;
                bitbuf >>= 14;
                bitcnt -= 14;
                if (nlen > 286 || ndist > 30) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                lengths.fill(0);
                tree_idx = 0;
                phase = Phase::DynCodeLens;
                break;
            }
            case Phase::DynCodeLens: {
                while (tree_idx < ncode) {
                    fill_bits(bitbuf, bitcnt, in, in_end, 3);
                    if (bitcnt < 3) return finish(NativeInflateStatus::Ok);
                    lengths[kCodeOrder[tree_idx++]] = std::int16_t(bitbuf & 7u);
                    bitbuf >>= 3;
                    bitcnt -= 3;
                }
                if (!clen.build(lengths.data(), 19)) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                lengths.fill(0);
                tree_idx = 0;
                phase = Phase::DynTreeLens;
                break;
            }
            case Phase::DynTreeLens: {
                while (tree_idx < nlen + ndist) {
                    fill_bits(bitbuf, bitcnt, in, in_end, 15);
                    std::uint64_t saved_buf = bitbuf;
                    int saved_cnt = bitcnt;
                    const int sym = clen.decode(bitbuf, bitcnt);
                    if (sym == -1) return finish(NativeInflateStatus::Ok);
                    if (sym < 0) {
                        phase = Phase::Error;
                        return finish(NativeInflateStatus::DataError);
                    }
                    if (sym < 16) {
                        lengths[tree_idx++] = std::int16_t(sym);
                    } else {
                        const int ext_bits = (sym == 16) ? 2 : (sym == 17 ? 3 : 7);
                        fill_bits(bitbuf, bitcnt, in, in_end, ext_bits);
                        if (bitcnt < ext_bits) {
                            bitbuf = saved_buf;
                            bitcnt = saved_cnt;
                            return finish(NativeInflateStatus::Ok);
                        }
                        std::int16_t val = 0;
                        int rep = 0;
                        if (sym == 16) {
                            if (tree_idx == 0) { phase = Phase::Error; return finish(NativeInflateStatus::DataError); }
                            val = lengths[tree_idx - 1];
                            rep = 3 + int(bitbuf & 3u);
                        } else if (sym == 17) {
                            rep = 3 + int(bitbuf & 7u);
                        } else {
                            rep = 11 + int(bitbuf & 127u);
                        }
                        bitbuf >>= ext_bits;
                        bitcnt -= ext_bits;
                        if (tree_idx + rep > nlen + ndist) {
                            phase = Phase::Error;
                            return finish(NativeInflateStatus::DataError);
                        }
                        while (rep--) lengths[tree_idx++] = val;
                    }
                }
                if (lengths[256] == 0 ||
                    !litlen.build(lengths.data(), nlen) ||
                    !dist.build(lengths.data() + nlen, ndist)) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                phase = Phase::DecodeSym;
                break;
            }
            case Phase::DecodeSym: {
                for (;;) {
                    fill_bits(bitbuf, bitcnt, in, in_end, 15);
                    const std::uint64_t saved_buf = bitbuf;
                    const int saved_cnt = bitcnt;
                    const int sym = litlen.decode(bitbuf, bitcnt);
                    if (sym == -1) return finish(NativeInflateStatus::Ok);
                    if (sym < 0) {
                        phase = Phase::Error;
                        return finish(NativeInflateStatus::DataError);
                    }
                    if (sym < 256) {
                        if (out >= out_end) {
                            bitbuf = saved_buf;
                            bitcnt = saved_cnt;
                            return finish(NativeInflateStatus::Ok);
                        }
                        *out++ = std::uint8_t(sym);
                        window[win_pos] = std::uint8_t(sym);
                        win_pos = (win_pos + 1u) & 32767u;
                        if (win_filled < 32768u) ++win_filled;
                        continue;
                    }
                    if (sym == 256) {
                        if (last_block) {
                            const int drop = bitcnt & 7;
                            bitbuf >>= drop;
                            bitcnt -= drop;
                            hdr_pos = 0;
                            phase = Phase::Adler;
                        } else {
                            phase = Phase::BlockHeader;
                        }
                        break;
                    }
                    const int li = sym - 257;
                    if (li >= 29) {
                        phase = Phase::Error;
                        return finish(NativeInflateStatus::DataError);
                    }
                    cur_sym = li;
                    phase = Phase::DecodeLenExt;
                    break;
                }
                break;
            }
            case Phase::DecodeLenExt: {
                const int ext = kLenExt[cur_sym];
                fill_bits(bitbuf, bitcnt, in, in_end, ext);
                if (bitcnt < ext) return finish(NativeInflateStatus::Ok);
                match_len = std::size_t(kLenBase[cur_sym] + int(bitbuf & ((1u << ext) - 1u)));
                bitbuf >>= ext;
                bitcnt -= ext;
                phase = Phase::DecodeDist;
                break;
            }
            case Phase::DecodeDist: {
                fill_bits(bitbuf, bitcnt, in, in_end, 15);
                const int di = dist.decode(bitbuf, bitcnt);
                if (di == -1) return finish(NativeInflateStatus::Ok);
                if (di < 0 || di >= 30) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                cur_sym = di;
                phase = Phase::DecodeDistExt;
                break;
            }
            case Phase::DecodeDistExt: {
                const int ext = kDistExt[cur_sym];
                fill_bits(bitbuf, bitcnt, in, in_end, ext);
                if (bitcnt < ext) return finish(NativeInflateStatus::Ok);
                match_dist = std::size_t(kDistBase[cur_sym] + int(bitbuf & ((1u << ext) - 1u)));
                bitbuf >>= ext;
                bitcnt -= ext;
                if (match_dist == 0 || match_dist > win_filled) {
                    phase = Phase::Error;
                    return finish(NativeInflateStatus::DataError);
                }
                phase = Phase::CopyMatch;
                break;
            }
            case Phase::CopyMatch: {
                while (match_len > 0 && out < out_end) {
                    const std::uint8_t b = window[(win_pos - match_dist) & 32767u];
                    *out++ = b;
                    window[win_pos] = b;
                    win_pos = (win_pos + 1u) & 32767u;
                    if (win_filled < 32768u) ++win_filled;
                    --match_len;
                }
                if (match_len > 0) return finish(NativeInflateStatus::Ok);
                phase = Phase::DecodeSym;
                break;
            }
            case Phase::Adler: {
                while (hdr_pos < 4) {
                    std::uint8_t b = 0;
                    if (!read_aligned_byte(b, in, in_end)) return finish(NativeInflateStatus::Ok);
                    hdr_buf[hdr_pos++] = b;
                }
                // Flush pending adler over newly produced bytes before comparing!
                produced = std::size_t(out - dst);
                if (produced > 0) {
                    adler_val = native_adler32(adler_val, dst, produced);
                    out = dst; // prevent double-adler in finish()
                }
                const U32 expected_adler = (U32(hdr_buf[0]) << 24) | (U32(hdr_buf[1]) << 16) |
                                           (U32(hdr_buf[2]) << 8) | U32(hdr_buf[3]);
                consumed = std::size_t(in - src);
                if (adler_val != expected_adler) {
                    phase = Phase::Error;
                    return NativeInflateStatus::DataError;
                }
                phase = Phase::Done;
                return NativeInflateStatus::StreamEnd;
            }
            case Phase::Done:
                return finish(NativeInflateStatus::StreamEnd);
            case Phase::Error:
                return finish(NativeInflateStatus::DataError);
            }
        }
    }
};

NativeZlibStream::NativeZlibStream() : impl_(std::make_unique<Impl>()) {}
NativeZlibStream::~NativeZlibStream() = default;
NativeZlibStream::NativeZlibStream(NativeZlibStream&&) noexcept = default;
NativeZlibStream& NativeZlibStream::operator=(NativeZlibStream&&) noexcept = default;

void NativeZlibStream::reset() noexcept { impl_->reset(); }
NativeInflateStatus NativeZlibStream::step(const std::uint8_t* src, std::size_t src_len,
                                           std::uint8_t* dst, std::size_t dst_cap,
                                           std::size_t& consumed, std::size_t& produced) noexcept {
    return impl_->step(src, src_len, dst, dst_cap, consumed, produced);
}
U32 NativeZlibStream::adler() const noexcept { return impl_->adler_val; }
bool NativeZlibStream::done() const noexcept { return impl_->phase == Impl::Phase::Done; }

NativeInflateResult native_zlib_decompress(const std::uint8_t* src, std::size_t src_len,
                                           std::uint8_t* dst, std::size_t dst_cap) noexcept {
    NativeZlibStream strm;
    std::size_t consumed = 0, produced = 0;
    const auto st = strm.step(src, src_len, dst, dst_cap, consumed, produced);
    if (st != NativeInflateStatus::StreamEnd) return {};
    return {true, consumed, produced, strm.adler()};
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
