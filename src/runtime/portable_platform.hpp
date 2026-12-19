#pragma once

#include <cstddef>
#include <cstdint>

// ---------------------------------------------------------------------------
// Compile-time OS detection
// ---------------------------------------------------------------------------
#if defined(_WIN32)
#define WIN2WIN_OS_WINDOWS 1
#else
#define WIN2WIN_OS_WINDOWS 0
#endif

#if defined(__linux__)
#define WIN2WIN_OS_LINUX 1
#else
#define WIN2WIN_OS_LINUX 0
#endif

#if defined(__APPLE__)
#define WIN2WIN_OS_MACOS 1
#else
#define WIN2WIN_OS_MACOS 0
#endif

// ---------------------------------------------------------------------------
// Compile-time architecture detection
// ---------------------------------------------------------------------------
#if defined(_M_X64) || defined(_M_AMD64) || defined(__x86_64__) || defined(__amd64__)
#define WIN2WIN_ARCH_X64 1
#else
#define WIN2WIN_ARCH_X64 0
#endif

#if defined(_M_ARM64) || defined(__aarch64__)
#define WIN2WIN_ARCH_ARM64 1
#else
#define WIN2WIN_ARCH_ARM64 0
#endif

#if defined(_M_IX86) || defined(__i386__)
#define WIN2WIN_ARCH_X86 1
#else
#define WIN2WIN_ARCH_X86 0
#endif

namespace win2win::platform {

enum class OsKind : std::uint32_t {
    Unknown = 0,
    Windows = 1,
    Linux = 2,
    MacOS = 3,
};

enum class ArchKind : std::uint32_t {
    Unknown = 0,
    X86 = 1,
    X64 = 2,
    Arm64 = 3,
};

enum class GraphicsBackendKind : std::uint32_t {
    Unknown = 0,
    D3D11 = 1,
    VulkanSDL3 = 2,
    MetalSDL3 = 3,
};

struct PlatformInfo {
    OsKind os = OsKind::Unknown;
    ArchKind arch = ArchKind::Unknown;
    GraphicsBackendKind default_graphics_backend = GraphicsBackendKind::Unknown;
    const char* os_name = "Unknown";
    const char* arch_name = "unknown";
    std::size_t pointer_size_bytes = sizeof(void*);
    std::size_t page_size_bytes = 4096;
    bool supports_above_4gb_va = (sizeof(void*) >= 8);
};

// Queries static and runtime platform characteristics (OS, arch, page size, default backend).
PlatformInfo query_platform_info() noexcept;

// Human-readable names for platform enums.
const char* os_name(OsKind kind) noexcept;
const char* arch_name(ArchKind kind) noexcept;
const char* graphics_backend_name(GraphicsBackendKind kind) noexcept;

// Page-granular virtual memory allocation.
// When top_down_above_4gb is true on 64-bit platforms, requests an allocation
// above the 4 GiB boundary (e.g. MEM_TOP_DOWN on Win64 or high VA hint on POSIX).
void* alloc_pages(std::size_t bytes, bool top_down_above_4gb = false) noexcept;
bool free_pages(void* ptr, std::size_t bytes) noexcept;

// Non-copyable, non-movable OS-backed mutual exclusion primitive.
// Uses opaque aligned storage to avoid leaking OS headers into portable code.
class Mutex {
public:
    Mutex() noexcept;
    ~Mutex() noexcept;

    Mutex(const Mutex&) = delete;
    Mutex& operator=(const Mutex&) = delete;
    Mutex(Mutex&&) = delete;
    Mutex& operator=(Mutex&&) = delete;

    void lock() noexcept;
    bool try_lock() noexcept;
    void unlock() noexcept;

private:
    alignas(std::max_align_t) std::uint8_t storage_[64]{};
};

// RAII lock guard for win2win::platform::Mutex.
class ScopedLock {
public:
    explicit ScopedLock(Mutex& mutex) noexcept : mutex_(mutex) {
        mutex_.lock();
    }

    ~ScopedLock() noexcept {
        mutex_.unlock();
    }

    ScopedLock(const ScopedLock&) = delete;
    ScopedLock& operator=(const ScopedLock&) = delete;
    ScopedLock(ScopedLock&&) = delete;
    ScopedLock& operator=(ScopedLock&&) = delete;

private:
    Mutex& mutex_;
};

// Monotonic high-resolution clock in nanoseconds.
std::uint64_t monotonic_time_ns() noexcept;

// Opaque thread-local storage slot handle.
inline constexpr std::uint64_t kInvalidTlsSlotId = ~std::uint64_t{0};

struct TlsSlot {
    std::uint64_t id = kInvalidTlsSlotId;

    constexpr bool is_valid() const noexcept {
        return id != kInvalidTlsSlotId;
    }

    explicit constexpr operator bool() const noexcept {
        return is_valid();
    }
};

TlsSlot tls_alloc() noexcept;
void* tls_get(TlsSlot slot) noexcept;
bool tls_set(TlsSlot slot, void* value) noexcept;
void tls_free(TlsSlot slot) noexcept;

// Portable window/swapchain surface descriptor for graphics backend bring-up.
struct GraphicsSurfaceDesc {
    GraphicsBackendKind backend = GraphicsBackendKind::Unknown;
    void* native_window = nullptr;
    void* native_display = nullptr;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint32_t refresh_hz = 60;
    bool vsync = true;
    bool fullscreen = false;
};

} // namespace win2win::platform
