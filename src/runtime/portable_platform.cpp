#include "portable_platform.hpp"

#include <new>

#if WIN2WIN_OS_WINDOWS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#if WIN2WIN_OS_LINUX
#include <time.h>
#elif WIN2WIN_OS_MACOS
#include <mach/mach_time.h>
#endif
#else
#error "Unsupported target OS for win2win::platform"
#endif

namespace win2win::platform {

namespace {

constexpr OsKind compile_time_os() noexcept {
#if WIN2WIN_OS_WINDOWS
    return OsKind::Windows;
#elif WIN2WIN_OS_LINUX
    return OsKind::Linux;
#elif WIN2WIN_OS_MACOS
    return OsKind::MacOS;
#else
    return OsKind::Unknown;
#endif
}

constexpr ArchKind compile_time_arch() noexcept {
#if WIN2WIN_ARCH_X64
    return ArchKind::X64;
#elif WIN2WIN_ARCH_ARM64
    return ArchKind::Arm64;
#elif WIN2WIN_ARCH_X86
    return ArchKind::X86;
#else
    return ArchKind::Unknown;
#endif
}

constexpr GraphicsBackendKind compile_time_default_backend() noexcept {
#if WIN2WIN_OS_WINDOWS
    return GraphicsBackendKind::D3D11;
#elif WIN2WIN_OS_LINUX
    return GraphicsBackendKind::VulkanSDL3;
#elif WIN2WIN_OS_MACOS
    return GraphicsBackendKind::MetalSDL3;
#else
    return GraphicsBackendKind::Unknown;
#endif
}

std::size_t query_page_size() noexcept {
#if WIN2WIN_OS_WINDOWS
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    return si.dwPageSize != 0 ? static_cast<std::size_t>(si.dwPageSize) : 4096u;
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    const long sz = sysconf(_SC_PAGESIZE);
    return sz > 0 ? static_cast<std::size_t>(sz) : 4096u;
#endif
}

#if WIN2WIN_OS_WINDOWS
using NativeMutex = CRITICAL_SECTION;
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
using NativeMutex = pthread_mutex_t;
#endif

NativeMutex* native_mutex_ptr(std::uint8_t (&storage)[64]) noexcept {
    static_assert(sizeof(NativeMutex) <= sizeof(storage),
                  "Mutex opaque storage is too small for NativeMutex");
    static_assert(alignof(NativeMutex) <= alignof(std::max_align_t),
                  "Mutex opaque storage alignment is insufficient for NativeMutex");
    return std::launder(reinterpret_cast<NativeMutex*>(storage));
}

#if WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
std::size_t align_up_to_page(std::size_t bytes) noexcept {
    const std::size_t page = query_page_size();
    const std::size_t rem = bytes % page;
    return rem == 0 ? bytes : (bytes + (page - rem));
}
#endif

} // namespace

const char* os_name(OsKind kind) noexcept {
    switch (kind) {
    case OsKind::Windows:
        return "Windows";
    case OsKind::Linux:
        return "Linux";
    case OsKind::MacOS:
        return "macOS";
    case OsKind::Unknown:
    default:
        return "Unknown";
    }
}

const char* arch_name(ArchKind kind) noexcept {
    switch (kind) {
    case ArchKind::X86:
        return "x86";
    case ArchKind::X64:
        return "x64";
    case ArchKind::Arm64:
        return "arm64";
    case ArchKind::Unknown:
    default:
        return "unknown";
    }
}

const char* graphics_backend_name(GraphicsBackendKind kind) noexcept {
    switch (kind) {
    case GraphicsBackendKind::D3D11:
        return "D3D11";
    case GraphicsBackendKind::VulkanSDL3:
        return "VulkanSDL3";
    case GraphicsBackendKind::MetalSDL3:
        return "MetalSDL3";
    case GraphicsBackendKind::Unknown:
    default:
        return "Unknown";
    }
}

PlatformInfo query_platform_info() noexcept {
    PlatformInfo info{};
    info.os = compile_time_os();
    info.arch = compile_time_arch();
    info.default_graphics_backend = compile_time_default_backend();
    info.os_name = os_name(info.os);
    info.arch_name = arch_name(info.arch);
    info.pointer_size_bytes = sizeof(void*);
    info.page_size_bytes = query_page_size();
    info.supports_above_4gb_va = (sizeof(void*) >= 8);
    return info;
}

void* alloc_pages(std::size_t bytes, bool top_down_above_4gb) noexcept {
    if (bytes == 0) {
        return nullptr;
    }

#if WIN2WIN_OS_WINDOWS
    DWORD alloc_flags = MEM_RESERVE | MEM_COMMIT;
    if (top_down_above_4gb) {
        if constexpr (sizeof(void*) < 8) {
            return nullptr;
        }
        alloc_flags |= MEM_TOP_DOWN;
    }
    return VirtualAlloc(nullptr, bytes, alloc_flags, PAGE_READWRITE);
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    const std::size_t aligned_bytes = align_up_to_page(bytes);
    void* hint = nullptr;
    if (top_down_above_4gb) {
        if constexpr (sizeof(void*) < 8) {
            return nullptr;
        } else {
            hint = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x0000000200000000ULL));
        }
    }
    void* ptr = mmap(hint, aligned_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) {
        return nullptr;
    }
    return ptr;
#endif
}

bool free_pages(void* ptr, std::size_t bytes) noexcept {
    if (ptr == nullptr) {
        return false;
    }

#if WIN2WIN_OS_WINDOWS
    (void)bytes;
    return VirtualFree(ptr, 0, MEM_RELEASE) != 0;
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    if (bytes == 0) {
        return false;
    }
    const std::size_t aligned_bytes = align_up_to_page(bytes);
    return munmap(ptr, aligned_bytes) == 0;
#endif
}

Mutex::Mutex() noexcept {
    NativeMutex* native = new (storage_) NativeMutex{};
#if WIN2WIN_OS_WINDOWS
    InitializeCriticalSection(native);
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    (void)pthread_mutex_init(native, nullptr);
#endif
}

Mutex::~Mutex() noexcept {
    NativeMutex* native = native_mutex_ptr(storage_);
#if WIN2WIN_OS_WINDOWS
    DeleteCriticalSection(native);
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    (void)pthread_mutex_destroy(native);
#endif
    native->~NativeMutex();
}

void Mutex::lock() noexcept {
    NativeMutex* native = native_mutex_ptr(storage_);
#if WIN2WIN_OS_WINDOWS
    EnterCriticalSection(native);
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    (void)pthread_mutex_lock(native);
#endif
}

bool Mutex::try_lock() noexcept {
    NativeMutex* native = native_mutex_ptr(storage_);
#if WIN2WIN_OS_WINDOWS
    return TryEnterCriticalSection(native) != 0;
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    return pthread_mutex_trylock(native) == 0;
#endif
}

void Mutex::unlock() noexcept {
    NativeMutex* native = native_mutex_ptr(storage_);
#if WIN2WIN_OS_WINDOWS
    LeaveCriticalSection(native);
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    (void)pthread_mutex_unlock(native);
#endif
}

std::uint64_t monotonic_time_ns() noexcept {
#if WIN2WIN_OS_WINDOWS
    static const std::uint64_t freq = []() noexcept -> std::uint64_t {
        LARGE_INTEGER li{};
        if (QueryPerformanceFrequency(&li) != 0 && li.QuadPart > 0) {
            return static_cast<std::uint64_t>(li.QuadPart);
        }
        return 1ULL;
    }();
    LARGE_INTEGER counter{};
    QueryPerformanceCounter(&counter);
    const std::uint64_t ticks = static_cast<std::uint64_t>(counter.QuadPart);
    const std::uint64_t seconds = ticks / freq;
    const std::uint64_t remainder = ticks % freq;
    return seconds * 1000000000ULL + (remainder * 1000000000ULL) / freq;
#elif WIN2WIN_OS_LINUX
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(ts.tv_nsec);
#elif WIN2WIN_OS_MACOS
    static const mach_timebase_info_data_t timebase = []() noexcept {
        mach_timebase_info_data_t info{};
        mach_timebase_info(&info);
        if (info.denom == 0) {
            info.numer = 1;
            info.denom = 1;
        }
        return info;
    }();
    const std::uint64_t ticks = mach_absolute_time();
    const std::uint64_t q = ticks / timebase.denom;
    const std::uint64_t r = ticks % timebase.denom;
    return q * timebase.numer + (r * timebase.numer) / timebase.denom;
#endif
}

TlsSlot tls_alloc() noexcept {
#if WIN2WIN_OS_WINDOWS
    const DWORD index = TlsAlloc();
    if (index == TLS_OUT_OF_INDEXES) {
        return TlsSlot{};
    }
    return TlsSlot{static_cast<std::uint64_t>(index)};
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    static_assert(sizeof(pthread_key_t) <= sizeof(std::uint64_t),
                  "pthread_key_t must fit in TlsSlot::id");
    pthread_key_t key{};
    if (pthread_key_create(&key, nullptr) != 0) {
        return TlsSlot{};
    }
    return TlsSlot{static_cast<std::uint64_t>(key)};
#endif
}

void* tls_get(TlsSlot slot) noexcept {
    if (!slot.is_valid()) {
        return nullptr;
    }
#if WIN2WIN_OS_WINDOWS
    return TlsGetValue(static_cast<DWORD>(slot.id));
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    return pthread_getspecific(static_cast<pthread_key_t>(slot.id));
#endif
}

bool tls_set(TlsSlot slot, void* value) noexcept {
    if (!slot.is_valid()) {
        return false;
    }
#if WIN2WIN_OS_WINDOWS
    return TlsSetValue(static_cast<DWORD>(slot.id), value) != 0;
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    return pthread_setspecific(static_cast<pthread_key_t>(slot.id), value) == 0;
#endif
}

void tls_free(TlsSlot slot) noexcept {
    if (!slot.is_valid()) {
        return;
    }
#if WIN2WIN_OS_WINDOWS
    (void)TlsFree(static_cast<DWORD>(slot.id));
#elif WIN2WIN_OS_LINUX || WIN2WIN_OS_MACOS
    (void)pthread_key_delete(static_cast<pthread_key_t>(slot.id));
#endif
}

} // namespace win2win::platform
