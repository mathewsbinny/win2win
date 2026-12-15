#pragma once

#include "win2win/process.hpp"
#include <functional>

namespace wr {
struct Win32State;

void install_sync_apis(Process& process);
void install_critical_section_ex(Process& process);
void install_slist_initializers(Process& process);
void install_slist_operations(Process& process);

[[noreturn]] void wait_budget_fault(Process& process, const char* operation, U32 limit);
U32 create_event(Process& process, U32 security, bool manual_reset, bool signaled, U32 pointer);
U32 change_event(Process& process, bool signal);
U32 wait_multiple(Process& process, bool extended);
bool close_event(Win32State& state, U32 handle);
bool close_mutex(Win32State& state, U32 token);
bool close_semaphore(Win32State& state, U32 token);

void initialize_critical_section(Process& process, U32 address);
bool try_enter_critical_section(Process& process, U32 address);
void leave_critical_section(Process& process, U32 address);
U32 enter_critical_section_at_fn(Process& process, U32 address, std::function<U32()> acquired);

template <typename OnAcquired>
inline U32 enter_critical_section_at(Process& process, U32 address, OnAcquired acquired) {
    return enter_critical_section_at_fn(process, address, std::function<U32()>(std::move(acquired)));
}
}
