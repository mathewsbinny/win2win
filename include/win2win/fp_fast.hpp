#pragma once
#include "win2win/integer.hpp"
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>

namespace wr {

// Opt-in fast inline IEEE-754 double x87 helpers (--fast-x87).
// Keeps FpState in exact FXSAVE binary format (logical ST(0)..ST(7) at bytes[32 + 16*i],
// FSW at bytes[2..3], abridged FTW at bytes[4]) so rare transcendentals/control ops
// can seamlessly fall back to exact 80-bit MASM x87_execute at any instruction boundary.

inline double f87_f80_to_f64(const std::uint8_t* p) noexcept {
    std::uint64_t sig{};
    std::uint16_t exp_sign{};
    std::memcpy(&sig, p, 8);
    std::memcpy(&exp_sign, p + 8, 2);
    const std::uint64_t sign = std::uint64_t(exp_sign >> 15) << 63;
    const int exp80 = int(exp_sign & 0x7fffu);
    if (exp80 == 0) {
        if (sig == 0) return std::bit_cast<double>(sign);
        // Subnormal 80-bit -> underflows to signed 0.0 in double
        return std::bit_cast<double>(sign);
    }
    if (exp80 == 0x7fff) {
        if ((sig & 0x7fffffffffffffffull) == 0)
            return std::bit_cast<double>(sign | 0x7ff0000000000000ull); // +/-Inf
        return std::bit_cast<double>(sign | 0x7ff8000000000000ull | ((sig >> 11) & 0x0007ffffffffffffull)); // NaN
    }
    const int exp64 = exp80 - 16383 + 1023;
    if (exp64 >= 0x7ff) return std::bit_cast<double>(sign | 0x7ff0000000000000ull);
    if (exp64 <= 0) {
        if (exp64 < -52) return std::bit_cast<double>(sign);
        const int shift = 11 + (1 - exp64);
        const std::uint64_t frac = (shift < 64) ? (sig >> shift) : 0ull;
        return std::bit_cast<double>(sign | frac);
    }
    // Round-to-nearest-even from 64-bit significand (bit 63 explicit 1) to 52-bit fraction.
    const std::uint64_t frac = (sig >> 11) & 0x000fffffffffffffull;
    const std::uint64_t rem = sig & 0x7ffu;
    std::uint64_t bits = sign | (std::uint64_t(exp64) << 52) | frac;
    if (rem > 0x400u || (rem == 0x400u && (bits & 1u))) ++bits;
    return std::bit_cast<double>(bits);
}

inline void f87_f64_to_f80(double v, std::uint8_t* p) noexcept {
    const std::uint64_t bits = std::bit_cast<std::uint64_t>(v);
    const std::uint16_t sign = std::uint16_t((bits >> 48) & 0x8000u);
    const int exp64 = int((bits >> 52) & 0x7ffu);
    const std::uint64_t frac = bits & 0x000fffffffffffffull;
    std::uint64_t sig = 0;
    std::uint16_t exp_sign = sign;
    if (exp64 == 0) {
        if (frac != 0) {
            // Subnormal double -> normalize into 80-bit normal!
            std::uint64_t f = frac;
            int e = 16383 - 1022;
            while ((f & 0x0010000000000000ull) == 0) { f <<= 1; --e; }
            sig = f << 11;
            exp_sign = std::uint16_t(sign | std::uint16_t(e));
        }
    } else if (exp64 == 0x7ff) {
        exp_sign = std::uint16_t(sign | 0x7fffu);
        sig = (frac == 0) ? 0x8000000000000000ull : (0xc000000000000000ull | (frac << 11));
    } else {
        exp_sign = std::uint16_t(sign | std::uint16_t(exp64 - 1023 + 16383));
        sig = 0x8000000000000000ull | (frac << 11);
    }
    std::memcpy(p, &sig, 8);
    std::memcpy(p + 8, &exp_sign, 2);
}

inline double f87_get(const FpState& fp, unsigned i) noexcept {
    return f87_f80_to_f64(fp.bytes.data() + 32u + (i & 7u) * 16u);
}

inline void f87_set(FpState& fp, unsigned i, double v) noexcept {
    f87_f64_to_f80(v, fp.bytes.data() + 32u + (i & 7u) * 16u);
}

inline void f87_push(FpState& fp, double v) noexcept {
    const std::uint16_t fsw = fp.get16(2);
    const unsigned new_top = (((fsw >> 11) & 7u) - 1u) & 7u;
    std::memmove(fp.bytes.data() + 48u, fp.bytes.data() + 32u, 7u * 16u);
    f87_f64_to_f80(v, fp.bytes.data() + 32u);
    fp.put16(2, std::uint16_t((fsw & ~0x3800u) | (new_top << 11)));
    fp.bytes[4] |= std::uint8_t(1u << new_top);
}

inline void f87_pop(FpState& fp) noexcept {
    const std::uint16_t fsw = fp.get16(2);
    const unsigned old_top = (fsw >> 11) & 7u;
    const unsigned new_top = (old_top + 1u) & 7u;
    fp.bytes[4] &= std::uint8_t(~(1u << old_top));
    std::memmove(fp.bytes.data() + 32u, fp.bytes.data() + 48u, 7u * 16u);
    fp.put16(2, std::uint16_t((fsw & ~0x3800u) | (new_top << 11)));
}

inline double f87_load_f32(FlatMem& fm, U32 ea) {
    const U32 bits = fm.load(ea, 32);
    return double(std::bit_cast<float>(bits));
}

inline double f87_load_f64(FlatMem& fm, U32 ea) {
    const std::uint64_t lo = fm.load(ea, 32);
    const std::uint64_t hi = fm.load(ea + 4u, 32);
    return std::bit_cast<double>(lo | (hi << 32));
}

inline void f87_store_f32(FlatMem& fm, U32 ea, double v) {
    const float f = float(v);
    fm.store(ea, std::bit_cast<U32>(f), 32);
}

inline void f87_store_f64(FlatMem& fm, U32 ea, double v) {
    const std::uint64_t bits = std::bit_cast<std::uint64_t>(v);
    fm.store(ea, U32(bits), 32);
    fm.store(ea + 4u, U32(bits >> 32), 32);
}

inline std::int32_t f87_round_i32(const FpState& fp, double v) noexcept {
    if (std::isnan(v) || v < -2147483648.0 || v >= 2147483648.0) return std::int32_t(0x80000000u);
    const unsigned rc = (fp.get16(0) >> 10) & 3u;
    double r = v;
    if (rc == 0u) r = std::nearbyint(v);
    else if (rc == 1u) r = std::floor(v);
    else if (rc == 2u) r = std::ceil(v);
    else r = std::trunc(v);
    if (r < -2147483648.0 || r >= 2147483648.0) return std::int32_t(0x80000000u);
    return std::int32_t(r);
}

inline void f87_xchg(FpState& fp, unsigned i) noexcept {
    if ((i & 7u) == 0u) return;
    std::uint8_t tmp[16];
    std::uint8_t* a = fp.bytes.data() + 32u;
    std::uint8_t* b = fp.bytes.data() + 32u + (i & 7u) * 16u;
    std::memcpy(tmp, a, 16);
    std::memcpy(a, b, 16);
    std::memcpy(b, tmp, 16);
}

inline void f87_com_fsw(FpState& fp, double a, double b) noexcept {
    std::uint16_t fsw = std::uint16_t(fp.get16(2) & ~0x4500u); // clear C3(14), C2(10), C0(8)
    if (std::isnan(a) || std::isnan(b)) fsw |= 0x4500u;
    else if (a < b) fsw |= 0x0100u;
    else if (a == b) fsw |= 0x4000u;
    fp.put16(2, fsw);
}

inline void f87_comi(FastCpu& s, double a, double b) noexcept {
    U32 f = s.flags & ~(ZF | PF | CF | OF | SF | AF);
    if (std::isnan(a) || std::isnan(b)) f |= (ZF | PF | CF);
    else if (a < b) f |= CF;
    else if (a == b) f |= ZF;
    s.flags = f;
    s.defined_flags |= (ZF | PF | CF | OF | SF | AF);
}

} // namespace wr
