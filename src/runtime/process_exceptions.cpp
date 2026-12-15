#include "process_exceptions.hpp"
#include "process_internal.hpp"
#include "win32_common.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wr {
namespace {
#include "guest_seh.hpp"
}

void install_guest_exception_apis(Process& p, const char* crt_dll) {
    p.register_api(crt_dll,"_except_handler3",4,guest_seh::except_handler3,true);
    p.register_api(crt_dll,"_except_handler4_common",6,guest_seh::seh4::dispatch,true);
    p.register_api(crt_dll,"_resetstkoflw",0,[](auto& q){return q.reset_guest_stack_guard();},true);
    p.register_api(crt_dll,"_CxxThrowException",2,guest_seh::vc80_cxx::throw_exception);
    p.register_api(crt_dll,"__CxxFrameHandler3",4,guest_seh::vc80_cxx::frame_handler,true);
    kernel(p,"RaiseException",4,guest_seh::raise_exception);
}

bool try_dispatch_stack_overflow(Process& process, const GuestFault& fault, U32 fault_pc,
                                 Process::ThreadSettings& thread) {
    auto& cpu = process.cpu;
    auto& memory = process.memory;
    const auto guard = thread.stack_guard;
    const auto stack_pointer = cpu.r[ESP];
    const auto access = fault.memory_access;
    if (fault.kind != FaultKind::memory || !guard || thread.stack_guard_consumed ||
        process.state().callback_depth || thread.seh_dispatch_active || !cpu.fs_valid ||
        !(access & (Memory::Read | Memory::Write)) || (access & Memory::Execute) ||
        fault.address < guard || fault.address - guard >= Memory::PAGE ||
        stack_pointer < guard || stack_pointer - guard >= 2 * Memory::PAGE)
        return false;

    const auto emergency = guard - U32(detail::stack_emergency - Memory::PAGE);
    memory.protect(emergency, detail::stack_emergency, Memory::Read | Memory::Write);
    memory.store(cpu.fs_base + 8, emergency, 32);
    thread.stack_guard_consumed = true;
    cpu.eip = fault_pc;
    const std::array<U32, 2> arguments{(access & Memory::Write) ? 1u : 0u, fault.address};
    (void)guest_seh::dispatch_exception(process, 0xc00000fdu, 0, arguments, false); // STATUS_STACK_OVERFLOW
    return true;
}
}
