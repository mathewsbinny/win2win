#pragma once

// Clean-room header-only C++20 modern runtime shims for Win2Win.
// Zero external dependencies; designed to compile cleanly under MSVC /W4 /WX /std:c++20
// as well as GCC/Clang C++20 on POSIX platforms.

#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

namespace win2win::modern {

// ---------------------------------------------------------------------------
// 1. Safe CRT String Helpers & Bounded Stack Allocator
// ---------------------------------------------------------------------------

struct SafeStringResult {
    std::size_t written = 0;   // Characters in dst excluding null terminator.
    bool truncated = false;    // True if source/output was clipped or dst invalid.

    constexpr explicit operator bool() const noexcept { return !truncated; }
};

inline SafeStringResult safe_strcpy(char* dst, std::size_t dst_cap, const char* src) noexcept {
    if (dst == nullptr || dst_cap == 0) {
        return {0, true};
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return {0, false};
    }

    const std::size_t max_chars = dst_cap - 1;
    std::size_t i = 0;
    while (i < max_chars && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return {i, src[i] != '\0'};
}

inline SafeStringResult safe_strcat(char* dst, std::size_t dst_cap, const char* src) noexcept {
    if (dst == nullptr || dst_cap == 0) {
        return {0, true};
    }

    // Locate existing null terminator without reading past dst_cap.
    std::size_t dst_len = 0;
    while (dst_len < dst_cap && dst[dst_len] != '\0') {
        ++dst_len;
    }
    if (dst_len == dst_cap) {
        dst[dst_cap - 1] = '\0';
        return {dst_cap - 1, true};
    }

    if (src == nullptr) {
        return {dst_len, false};
    }

    const std::size_t max_append = (dst_cap - 1) - dst_len;
    std::size_t copied = 0;
    while (copied < max_append && src[copied] != '\0') {
        dst[dst_len + copied] = src[copied];
        ++copied;
    }
    dst[dst_len + copied] = '\0';
    return {dst_len + copied, src[copied] != '\0'};
}

inline SafeStringResult safe_vsnprintf(
    char* dst,
    std::size_t dst_cap,
    const char* fmt,
    std::va_list args
) noexcept {
    if (dst == nullptr || dst_cap == 0) {
        return {0, true};
    }
    if (fmt == nullptr) {
        dst[0] = '\0';
        return {0, true};
    }

    const int rc = std::vsnprintf(dst, dst_cap, fmt, args);
    if (rc < 0) {
        dst[0] = '\0';
        return {0, true};
    }

    const auto needed = static_cast<std::size_t>(rc);
    if (needed >= dst_cap) {
        dst[dst_cap - 1] = '\0';
        return {dst_cap - 1, true};
    }

    dst[needed] = '\0';
    return {needed, false};
}

inline SafeStringResult safe_snprintf(
    char* dst,
    std::size_t dst_cap,
    const char* fmt,
    ...
) noexcept {
    std::va_list args;
    va_start(args, fmt);
    const SafeStringResult result = safe_vsnprintf(dst, dst_cap, fmt, args);
    va_end(args);
    return result;
}

template <std::size_t StackBytes = 4096>
class BoundedStackAlloc {
public:
    explicit BoundedStackAlloc(std::size_t size_bytes, bool zero_init = false)
        : size_(size_bytes) {
        if (size_bytes <= StackBytes) {
            ptr_ = stack_buf_;
            used_heap_ = false;
        } else {
            heap_buf_ = std::make_unique<std::byte[]>(size_bytes);
            ptr_ = heap_buf_.get();
            used_heap_ = true;
        }
        if (zero_init && size_bytes > 0) {
            std::memset(ptr_, 0, size_bytes);
        }
    }

    ~BoundedStackAlloc() = default;

    BoundedStackAlloc(const BoundedStackAlloc&) = delete;
    BoundedStackAlloc& operator=(const BoundedStackAlloc&) = delete;
    BoundedStackAlloc(BoundedStackAlloc&&) = delete;
    BoundedStackAlloc& operator=(BoundedStackAlloc&&) = delete;

    [[nodiscard]] void* data() noexcept { return ptr_; }
    [[nodiscard]] const void* data() const noexcept { return ptr_; }

    [[nodiscard]] std::byte* bytes() noexcept { return ptr_; }
    [[nodiscard]] const std::byte* bytes() const noexcept { return ptr_; }

    template <typename T>
    [[nodiscard]] T* as() noexcept {
        return reinterpret_cast<T*>(ptr_);
    }

    template <typename T>
    [[nodiscard]] const T* as() const noexcept {
        return reinterpret_cast<const T*>(ptr_);
    }

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool used_heap() const noexcept { return used_heap_; }
    [[nodiscard]] static constexpr std::size_t stack_capacity() noexcept { return StackBytes; }

private:
    static constexpr std::size_t kInlineSize = StackBytes > 0 ? StackBytes : 1;

    alignas(std::max_align_t) std::byte stack_buf_[kInlineSize];
    std::unique_ptr<std::byte[]> heap_buf_;
    std::byte* ptr_ = nullptr;
    std::size_t size_ = 0;
    bool used_heap_ = false;
};

// ---------------------------------------------------------------------------
// 2. Y2038 64-bit Time Helpers
// ---------------------------------------------------------------------------

[[nodiscard]] inline std::int64_t time64_now() noexcept {
    const auto now = std::chrono::system_clock::now();
    const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch());
    return static_cast<std::int64_t>(secs.count());
}

[[nodiscard]] inline constexpr std::int64_t make_utc_time64(
    int year,
    int month,
    int day,
    int hour = 0,
    int min = 0,
    int sec = 0
) noexcept {
    // Proleptic Gregorian civil date -> days since 1970-01-01 (Howard Hinnant's algorithm).
    std::int64_t y = static_cast<std::int64_t>(year);
    const auto m = static_cast<std::uint64_t>(month);
    const auto d = static_cast<std::uint64_t>(day);

    y -= (m <= 2u) ? 1 : 0;
    const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
    const auto yoe = static_cast<std::uint64_t>(y - era * 400);              // [0, 399]
    const std::uint64_t mp = (m > 2u) ? (m - 3u) : (m + 9u);                 // [0, 11]
    const std::uint64_t doy = (153u * mp + 2u) / 5u + d - 1u;                // [0, 365]
    const std::uint64_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;      // [0, 146096]
    const std::int64_t days = era * 146097 + static_cast<std::int64_t>(doe) - 719468;

    return days * 86400LL
         + static_cast<std::int64_t>(hour) * 3600LL
         + static_cast<std::int64_t>(min) * 60LL
         + static_cast<std::int64_t>(sec);
}

// ---------------------------------------------------------------------------
// 3. >4 GB Large-File Helpers
// ---------------------------------------------------------------------------

[[nodiscard]] inline bool seek64(std::FILE* f, std::int64_t offset, int origin) noexcept {
    if (f == nullptr) {
        return false;
    }
#if defined(_WIN32)
    return ::_fseeki64(f, offset, origin) == 0;
#else
    return ::fseeko(f, static_cast<off_t>(offset), origin) == 0;
#endif
}

[[nodiscard]] inline std::int64_t tell64(std::FILE* f) noexcept {
    if (f == nullptr) {
        return -1;
    }
#if defined(_WIN32)
    return static_cast<std::int64_t>(::_ftelli64(f));
#else
    return static_cast<std::int64_t>(::ftello(f));
#endif
}

// ---------------------------------------------------------------------------
// 4. UTF-8 / \\?\ Long-Path Unicode Helpers
// ---------------------------------------------------------------------------

namespace detail {

inline void append_codepoint_wide(std::wstring& out, std::uint32_t cp) {
    if (cp <= 0xFFFFu) {
        out.push_back(static_cast<wchar_t>(cp));
        return;
    }
    if constexpr (sizeof(wchar_t) == 2) {
        const std::uint32_t v = cp - 0x10000u;
        out.push_back(static_cast<wchar_t>(0xD800u + (v >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00u + (v & 0x3FFu)));
    } else {
        out.push_back(static_cast<wchar_t>(cp));
    }
}

[[nodiscard]] inline constexpr bool is_ascii_alpha_wide(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

}  // namespace detail

[[nodiscard]] inline std::wstring utf8_to_wide(std::string_view utf8) {
    constexpr std::uint32_t kReplacement = 0xFFFDu;

    std::wstring out;
    out.reserve(utf8.size());

    const std::size_t n = utf8.size();
    std::size_t i = 0;
    while (i < n) {
        const auto b0 = static_cast<std::uint8_t>(utf8[i]);

        if (b0 < 0x80u) {
            out.push_back(static_cast<wchar_t>(b0));
            ++i;
            continue;
        }

        if ((b0 & 0xE0u) == 0xC0u) {
            if (i + 1 < n) {
                const auto b1 = static_cast<std::uint8_t>(utf8[i + 1]);
                if ((b1 & 0xC0u) == 0x80u) {
                    const std::uint32_t cp =
                        (static_cast<std::uint32_t>(b0 & 0x1Fu) << 6) |
                        static_cast<std::uint32_t>(b1 & 0x3Fu);
                    if (cp >= 0x80u) {
                        detail::append_codepoint_wide(out, cp);
                        i += 2;
                        continue;
                    }
                }
            }
            detail::append_codepoint_wide(out, kReplacement);
            ++i;
            continue;
        }

        if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2 < n) {
                const auto b1 = static_cast<std::uint8_t>(utf8[i + 1]);
                const auto b2 = static_cast<std::uint8_t>(utf8[i + 2]);
                if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                    const std::uint32_t cp =
                        (static_cast<std::uint32_t>(b0 & 0x0Fu) << 12) |
                        (static_cast<std::uint32_t>(b1 & 0x3Fu) << 6) |
                        static_cast<std::uint32_t>(b2 & 0x3Fu);
                    if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                        detail::append_codepoint_wide(out, cp);
                        i += 3;
                        continue;
                    }
                }
            }
            detail::append_codepoint_wide(out, kReplacement);
            ++i;
            continue;
        }

        if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3 < n) {
                const auto b1 = static_cast<std::uint8_t>(utf8[i + 1]);
                const auto b2 = static_cast<std::uint8_t>(utf8[i + 2]);
                const auto b3 = static_cast<std::uint8_t>(utf8[i + 3]);
                if ((b1 & 0xC0u) == 0x80u &&
                    (b2 & 0xC0u) == 0x80u &&
                    (b3 & 0xC0u) == 0x80u) {
                    const std::uint32_t cp =
                        (static_cast<std::uint32_t>(b0 & 0x07u) << 18) |
                        (static_cast<std::uint32_t>(b1 & 0x3Fu) << 12) |
                        (static_cast<std::uint32_t>(b2 & 0x3Fu) << 6) |
                        static_cast<std::uint32_t>(b3 & 0x3Fu);
                    if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                        detail::append_codepoint_wide(out, cp);
                        i += 4;
                        continue;
                    }
                }
            }
            detail::append_codepoint_wide(out, kReplacement);
            ++i;
            continue;
        }

        detail::append_codepoint_wide(out, kReplacement);
        ++i;
    }

    return out;
}

[[nodiscard]] inline std::wstring utf8_to_wide_longpath(std::string_view utf8) {
    constexpr std::size_t kWin32MaxPath = 260;

    std::wstring wide = utf8_to_wide(utf8);
    if (wide.empty()) {
        return wide;
    }

    std::replace(wide.begin(), wide.end(), L'/', L'\\');

    // Preserve already-extended or device-namespace paths (including \\?\UNC\...).
    if (wide.size() >= 4 &&
        wide[0] == L'\\' &&
        wide[1] == L'\\' &&
        (wide[2] == L'?' || wide[2] == L'.') &&
        wide[3] == L'\\') {
        return wide;
    }

    if (wide.size() >= kWin32MaxPath) {
        // Absolute drive-letter path: e.g. C:\...
        if (wide.size() >= 3 &&
            detail::is_ascii_alpha_wide(wide[0]) &&
            wide[1] == L':' &&
            wide[2] == L'\\') {
            return std::wstring(L"\\\\?\\") + wide;
        }

        // UNC path: \\server\share\... -> \\?\UNC\server\share\...
        if (wide.size() >= 2 && wide[0] == L'\\' && wide[1] == L'\\') {
            return std::wstring(L"\\\\?\\UNC\\") + wide.substr(2);
        }
    }

    return wide;
}

}  // namespace win2win::modern
