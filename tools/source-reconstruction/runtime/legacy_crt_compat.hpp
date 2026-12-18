#pragma once
// Win2Win Legacy MSVCR80 (2005-2010) -> Modern MSVC UCRT Compatibility Layer.
//
// Solves two classic 32-bit -> 64-bit / MSVCR80 -> UCRT boundary hazards:
//   1. Legacy 32-bit time_t (_USE_32BIT_TIME_T) wire/struct layout preservation.
//   2. Cross-DLL FILE* & CRT heap isolation behind opaque C ABI handles so a
//      legacy binary DLL and a modern-MSVC rebuilt .exe never corrupt each
//      other's CRT structures.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <new>

namespace win2win::crt {

// Wire-exact 32-bit time_t matching MSVC 8.0 _USE_32BIT_TIME_T layouts.
using time32_t = std::int32_t;
static_assert(sizeof(time32_t) == 4, "w2w::crt::time32_t must remain 32-bit on all architectures");

struct Tm32 {
    std::int32_t tm_sec;
    std::int32_t tm_min;
    std::int32_t tm_hour;
    std::int32_t tm_mday;
    std::int32_t tm_mon;
    std::int32_t tm_year;
    std::int32_t tm_wday;
    std::int32_t tm_yday;
    std::int32_t tm_isdst;
};
static_assert(sizeof(Tm32) == 36, "w2w::crt::Tm32 must match Win32 struct tm layout (36 bytes)");

inline std::time_t time32_to_time64(time32_t t32) noexcept {
    return static_cast<std::time_t>(t32);
}

inline time32_t time64_to_time32(std::time_t t64) noexcept {
    if (t64 < static_cast<std::time_t>(INT32_MIN)) {
        return INT32_MIN;
    }
    if (t64 > static_cast<std::time_t>(INT32_MAX)) {
        return INT32_MAX;
    }
    return static_cast<time32_t>(t64);
}

inline Tm32 from_std_tm(const std::tm& src) noexcept {
    Tm32 dst{};
    dst.tm_sec = src.tm_sec;
    dst.tm_min = src.tm_min;
    dst.tm_hour = src.tm_hour;
    dst.tm_mday = src.tm_mday;
    dst.tm_mon = src.tm_mon;
    dst.tm_year = src.tm_year;
    dst.tm_wday = src.tm_wday;
    dst.tm_yday = src.tm_yday;
    dst.tm_isdst = src.tm_isdst;
    return dst;
}

// Opaque handle isolating FILE* across modern UCRT / legacy MSVCR80 boundaries.
struct LegacyFileHandle {
    std::uint32_t magic;
    std::FILE* fp;
};

constexpr std::uint32_t kLegacyFileMagic = 0x57324648u; // 'W2FH'

inline LegacyFileHandle* legacy_fopen(const char* path, const char* mode) noexcept {
    if (!path || !mode) {
        return nullptr;
    }
    std::FILE* fp = nullptr;
#if defined(_MSC_VER)
    if (fopen_s(&fp, path, mode) != 0 || !fp) {
        return nullptr;
    }
#else
    fp = std::fopen(path, mode);
    if (!fp) {
        return nullptr;
    }
#endif
    auto* handle = new (std::nothrow) LegacyFileHandle{kLegacyFileMagic, fp};
    if (!handle) {
        std::fclose(fp);
        return nullptr;
    }
    return handle;
}

inline std::size_t legacy_fread(void* dst, std::size_t elem_size, std::size_t count, LegacyFileHandle* h) noexcept {
    if (!h || h->magic != kLegacyFileMagic || !h->fp || !dst) {
        return 0u;
    }
    return std::fread(dst, elem_size, count, h->fp);
}

inline std::size_t legacy_fwrite(const void* src, std::size_t elem_size, std::size_t count, LegacyFileHandle* h) noexcept {
    if (!h || h->magic != kLegacyFileMagic || !h->fp || !src) {
        return 0u;
    }
    return std::fwrite(src, elem_size, count, h->fp);
}

inline int legacy_fclose(LegacyFileHandle* h) noexcept {
    if (!h || h->magic != kLegacyFileMagic) {
        return EOF;
    }
    int rc = h->fp ? std::fclose(h->fp) : 0;
    h->magic = 0u;
    h->fp = nullptr;
    delete h;
    return rc;
}

} // namespace win2win::crt
