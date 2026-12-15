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
namespace wr::detail {
#if defined(_WIN32) && defined(WIN2WIN_HW_FAULT_MEM)
namespace {
thread_local _se_translator_function previous_translator = nullptr;

void __cdecl hw_se_translator(unsigned int code, EXCEPTION_POINTERS* ep) {
    if (code == EXCEPTION_ACCESS_VIOLATION && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        const auto& record = *ep->ExceptionRecord;
        const auto fault_address = static_cast<std::uintptr_t>(record.ExceptionInformation[1]);
        if (const auto address = HardwareFaultArena::guest_address(fault_address)) {
            const auto access = record.ExceptionInformation[0];
            const auto operation = access == 1 ? "write" : access == 8 ? "execute" : "read";
            GuestFault fault(FaultKind::memory, *address, std::string("hardware flat-arena ") + operation + " fault");
            fault.memory_access = access == 1 ? Memory::Write : access == 8 ? Memory::Execute : Memory::Read;
            throw fault;
        }
    }
    if (previous_translator) previous_translator(code, ep);
    else throw GuestFault(FaultKind::unsupported, 0u, "unhandled host structured exception");
}
}

thread_local HardwareFaultArena* HardwareFaultArena::current_ = nullptr;

HardwareFaultArena::HardwareFaultArena(std::uint8_t* base) noexcept : base_(base) {
    if (!base_) return;
    older_ = current_;
    if (older_) older_->newer_ = this;
    else previous_translator = ::_set_se_translator(hw_se_translator);
    current_ = this;
}

HardwareFaultArena::~HardwareFaultArena() {
    if (!base_) return;
    if (newer_) newer_->older_ = older_;
    else current_ = older_;
    if (older_) older_->newer_ = newer_;
    if (!current_) {
        ::_set_se_translator(previous_translator);
        previous_translator = nullptr;
    }
}

std::optional<std::uint32_t> HardwareFaultArena::guest_address(std::uintptr_t host_address) noexcept {
    for (auto* arena = current_; arena; arena = arena->older_) {
        const auto base = reinterpret_cast<std::uintptr_t>(arena->base_);
        if (host_address >= base && host_address - base < 0x100000000ull)
            return static_cast<std::uint32_t>(host_address - base);
    }
    return std::nullopt;
}
#endif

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
