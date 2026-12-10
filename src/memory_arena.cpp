#include "win2win/memory.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <eh.h>
#else
#include <sys/mman.h>
#endif
#include <atomic>

namespace wr::detail {
namespace {
std::atomic<std::uintptr_t> g_hw_arena_base{0};
#if defined(_WIN32) && defined(WIN2WIN_HW_FAULT_MEM)
void __cdecl hw_se_translator(unsigned int code, EXCEPTION_POINTERS* ep) {
    if (code == EXCEPTION_ACCESS_VIOLATION && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        const auto base = g_hw_arena_base.load(std::memory_order_acquire);
        const auto fault_addr = static_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
        if (base && fault_addr >= base && fault_addr < base + 0x100000000ull) {
            const auto guest_va = static_cast<Memory::U32>(fault_addr - base);
            const bool is_write = ep->ExceptionRecord->ExceptionInformation[0] == 1;
            GuestFault gf(FaultKind::memory, guest_va, is_write ? "hardware flat-arena write fault" : "hardware flat-arena read fault");
            gf.memory_access = is_write ? Memory::Write : Memory::Read;
            throw gf;
        }
    }
    throw GuestFault(FaultKind::unsupported, 0u, "unhandled host structured exception");
}
#endif
}

void install_hw_fault_translator(std::uint8_t* arena_base) noexcept {
    if (arena_base) g_hw_arena_base.store(reinterpret_cast<std::uintptr_t>(arena_base), std::memory_order_release);
#if defined(_WIN32) && defined(WIN2WIN_HW_FAULT_MEM)
    thread_local bool installed = false;
    if (!installed) {
        ::_set_se_translator(hw_se_translator);
        installed = true;
    }
#endif
}
std::uint8_t* reserve_flat_arena(std::size_t bytes) noexcept {
    if constexpr (sizeof(void*) < 8) return nullptr;
#ifdef _WIN32
    void* p = ::VirtualAlloc(nullptr, bytes, MEM_RESERVE, PAGE_NOACCESS);
    return static_cast<std::uint8_t*>(p);
#else
    void* p = ::mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return p == MAP_FAILED ? nullptr : static_cast<std::uint8_t*>(p);
#endif
}

bool commit_flat_pages(std::uint8_t* addr, std::size_t bytes) noexcept {
    if (!addr || !bytes) return false;
#ifdef _WIN32
    return ::VirtualAlloc(addr, bytes, MEM_COMMIT, PAGE_READWRITE) != nullptr;
#else
    return ::mprotect(addr, bytes, PROT_READ | PROT_WRITE) == 0;
#endif
}

void decommit_flat_pages(std::uint8_t* addr, std::size_t bytes) noexcept {
    if (!addr || !bytes) return;
#ifdef _WIN32
    (void)::VirtualFree(addr, bytes, MEM_DECOMMIT);
#else
    (void)::madvise(addr, bytes, MADV_DONTNEED);
    (void)::mprotect(addr, bytes, PROT_NONE);
#endif
}

bool protect_flat_pages(std::uint8_t* addr, std::size_t bytes, unsigned permissions) noexcept {
    if (!addr || !bytes) return false;
#ifdef _WIN32
    DWORD prot = PAGE_NOACCESS;
    if (permissions & Memory::Write) prot = PAGE_READWRITE;
    else if (permissions & (Memory::Read | Memory::Execute)) prot = PAGE_READONLY;
    DWORD old_prot = 0;
    return ::VirtualProtect(addr, bytes, prot, &old_prot) != 0;
#else
    int prot = PROT_NONE;
    if (permissions & (Memory::Read | Memory::Execute)) prot |= PROT_READ;
    if (permissions & Memory::Write) prot |= PROT_WRITE;
    return ::mprotect(addr, bytes, prot) == 0;
#endif
}

void release_flat_arena(std::uint8_t* base, std::size_t bytes) noexcept {
    if (!base) return;
#ifdef _WIN32
    (void)bytes;
    (void)::VirtualFree(base, 0, MEM_RELEASE);
#else
    (void)::munmap(base, bytes);
#endif
}
}
