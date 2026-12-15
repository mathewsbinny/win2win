#include "process_exceptions.hpp"
#include "guest_context.hpp"
#include "process_internal.hpp"
#include "win32_common.hpp"
#include "win2win/sse.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <new>
#include <span>
#include <string>
#include <vector>

namespace wr {
namespace {
#include "guest_seh.hpp"

U32 x87_exception_code(unsigned status) {
    if(status&1u)return (status&0x40u)?0xc0000092u:0xc0000090u;
    if(status&4u)return 0xc000008eu;
    if(status&2u)return 0xc0000090u;
    if(status&8u)return 0xc0000091u;
    if(status&16u)return 0xc0000093u;
    return 0xc000008fu;
}
}

void install_vectored_exception_apis(Process& p) {
    const auto add = [](Win32State::VectoredHandlers Win32State::* list) {
        return [list](Process& q) {
            auto& handlers=(q.state().*list).entries;
            auto& next=q.state().next_handle;
            if (next<0xe0000000u) {
                try {
                    handlers.insert(arg(q,0)?handlers.begin():handlers.end(),{next,arg(q,1)});
                    const auto handle=next;
                    next+=16;
                    return handle;
                } catch (const std::bad_alloc&) {}
            }
            q.set_error(8);
            return 0u;
        };
    };
    const auto remove = [](Win32State::VectoredHandlers Win32State::* list) {
        return [list](Process& q) {
            auto& handlers=q.state().*list;
            const auto entry=std::ranges::find(handlers.entries,arg(q,0),&Win32State::VectoredHandler::handle);
            if (entry==handlers.entries.end() || !entry->active) return 0u;
            // An in-flight walker can still be positioned on this node.
            if (handlers.dispatchers) entry->active=false;
            else handlers.entries.erase(entry);
            return 1u;
        };
    };
    kernel(p,"AddVectoredExceptionHandler",2,add(&Win32State::vectored_exceptions));
    kernel(p,"AddVectoredContinueHandler",2,add(&Win32State::vectored_continues));
    kernel(p,"RemoveVectoredExceptionHandler",1,remove(&Win32State::vectored_exceptions));
    kernel(p,"RemoveVectoredContinueHandler",1,remove(&Win32State::vectored_continues));
}

void install_guest_exception_apis(Process& p, const char* crt_dll) {
    p.register_api(crt_dll,"_except_handler3",4,guest_seh::except_handler3,true);
    p.register_api(crt_dll,"_except_handler4_common",6,guest_seh::seh4::dispatch,true);
    p.register_api(crt_dll,"_resetstkoflw",0,[](auto& q){return q.reset_guest_stack_guard();},true);
    p.register_api(crt_dll,"_CxxThrowException",2,guest_seh::vc80_cxx::throw_exception);
    p.register_api(crt_dll,"__CxxFrameHandler3",4,guest_seh::vc80_cxx::frame_handler,true);
    kernel(p,"RaiseException",4,guest_seh::raise_exception);
}

bool try_dispatch_guest_fault(Process& process, const GuestFault& fault, U32 fault_pc,
                              Process::ThreadSettings& thread) {
    auto& cpu = process.cpu;
    auto& memory = process.memory;
    const auto access = fault.memory_access;
    const bool access_violation=fault.kind==FaultKind::memory &&
        (access&(Memory::Read|Memory::Write|Memory::Execute));
    const bool integer_divide=fault.kind==FaultKind::divide && fault.divide_error.has_value();
    const bool simd_fault=fault.kind==FaultKind::floating && fault.simd_fault_mxcsr.has_value();
    const bool x87_fault=fault.kind==FaultKind::floating && fault.x87_pending_status.has_value();
    if ((!access_violation && !integer_divide && !simd_fault && !x87_fault) || process.state().callback_depth ||
        thread.seh_dispatch_active || !cpu.fs_valid)
        return false;

    const auto guard = thread.stack_guard;
    const auto stack_pointer = cpu.r[ESP];
    const bool fetching=(access&Memory::Execute)!=0;
    const U32 operation=fetching?8u:(access&Memory::Write)?1u:0u;
    const std::array<U32, 2> arguments{operation,fault.address};
    if (access_violation && !fetching && guard && !thread.stack_guard_consumed &&
        fault.address >= guard && fault.address - guard < Memory::PAGE &&
        stack_pointer >= guard && stack_pointer - guard < 2 * Memory::PAGE) {
        const auto emergency = guard - U32(detail::stack_emergency - Memory::PAGE);
        memory.protect(emergency, detail::stack_emergency, Memory::Read | Memory::Write);
        memory.store(cpu.fs_base + 8, emergency, 32);
        thread.stack_guard_consumed = true;
        cpu.eip = fault_pc;
        if (!guest_seh::walk_exception_handlers(process,0xc00000fdu,0,arguments,
                                                guest_seh::ExceptionSource::stack_overflow))
            guest_seh::fault(process,"unhandled guest stack overflow");
        return true;
    }

    if (process.state().vectored_exceptions.entries.empty() &&
        memory.load(cpu.fs_base,32)==guest_seh::end_of_chain)
        return false;
    cpu.eip = fault_pc;
    if (simd_fault) {
        const auto mxcsr=*fault.simd_fault_mxcsr;
        const auto previous=cpu.fp.get32(24);
        const U32 code=(mxcsr&~(mxcsr>>7)&7u)?0xc00002b5u:0xc00002b4u;
        const std::array<U32,2> parameters{0,mxcsr};
        cpu.fp.put32(24,mxcsr);
        if (guest_seh::walk_exception_handlers(process,code,0,parameters,
                                              guest_seh::ExceptionSource::instruction_fault))
            return true;
        cpu.fp.put32(24,previous);
        return false;
    }
    if (x87_fault) {
        const std::array<U32,1> parameters{0};
        return guest_seh::walk_exception_handlers(process,x87_exception_code(*fault.x87_pending_status),
                                                  0,parameters,guest_seh::ExceptionSource::instruction_fault).has_value();
    }
    const U32 code=access_violation?0xc0000005u:
        fault.divide_error==DivideError::zero_divisor?0xc0000094u:0xc0000095u;
    const auto parameters=access_violation?std::span<const U32>{arguments}:std::span<const U32>{};
    return guest_seh::walk_exception_handlers(process,code,0,parameters,
                                              guest_seh::ExceptionSource::instruction_fault).has_value();
}
}
