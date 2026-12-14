#pragma once
#include "win2win/process.hpp"
#include <thread>

namespace wr {
void dispatch_guest_stack_overflow(Process&, const GuestFault&);

namespace detail {
std::string canonical(std::string s);
inline constexpr U32 PROCESS_RETURN=0xffffffe0;
inline constexpr U32 stack_emergency=3*Memory::PAGE;
inline U32 page_size(U32 size) {
    const auto n=(std::uint64_t(size)+4095)&~4095ull;
    if(!size || n>512ull*1024*1024)throw std::runtime_error("invalid guest allocation size");return U32(n);
}
} // namespace detail

struct Process::Worker {
    struct PendingWait {
        std::function<std::optional<U32>()> poll;
        std::uint64_t sequence{};
        U32 stack{},return_address{};
    };
    Cpu context;
    ThreadSettings settings;
    U32 id{},suspensions{},last_error{};
    U32 start_address{},creator_thread{};
    std::optional<U32> exit_code, previous_pc;
    std::optional<PendingWait> wait;
    std::vector<U32> regions;
    std::map<U32,U32> tls;
    unsigned callback_depth{};
    std::size_t aliases{};
    bool running{},attached{},finished{},handle_open{true};
    bool crt_basic{},close_crt_handle{};
    std::atomic<U32> suspensions_atomic{0};
    std::atomic<bool> exit_requested{false};
    std::thread host_thread;
};
} // namespace wr
