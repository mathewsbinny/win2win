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
namespace guest_seh {
using guest_context::bytes;
using guest_context::Context;
using guest_context::context_size;
using guest_context::StackBounds;

constexpr U32 end_of_chain=0xffffffffu;
constexpr U32 continue_execution=0;
constexpr U32 continue_search=1;
constexpr U32 noncontinuable=1u;
constexpr U32 unwind_flags=0x66u;
constexpr U32 context_floating_point=0x8u;
constexpr U32 context_extended_registers=0x20u;
constexpr std::size_t extended_register_offset=204;
constexpr U32 exception_size=80;
constexpr unsigned argument_limit=15;
constexpr unsigned chain_limit=1024;

[[noreturn]] void fault(Process& process,const std::string& text) {
    throw GuestFault(FaultKind::unsupported,process.cpu.eip,"guest SEH: "+text);
}

struct Scratch {
    Process& process;
    U32 address;
    explicit Scratch(Process& process,std::size_t size):process(process),address(process.allocate_bytes(size)){}
    Scratch(const Scratch&)=delete;
    Scratch& operator=(const Scratch&)=delete;
    ~Scratch(){process.memory.release(address);}
};

StackBounds stack(Process& process) {
    if(!process.cpu.fs_valid)fault(process,"missing guest TEB");
    return guest_context::read_stack_bounds(process.cpu,process.memory);
}

void validate_frame(Process& process,StackBounds stack,U32 frame,U32 size) {
    if((frame&3u) || !stack.includes(frame,size))
        fault(process,"registration outside the active guest stack");
    process.memory.check(frame,size,Memory::Read);
}

Context make_exception_context(const Cpu& cpu) {
    auto context=guest_context::integer_context(cpu);
    context[0]|=context_floating_point|context_extended_registers;
    const auto image=fxsave32_image(cpu.fp);
    context[7]=image.get16(0);
    context[8]=image.get16(2);
    context[9]=cpu.fp.full_tag();
    context[10]=image.get32(8);
    context[11]=U32(image.get16(6))<<16;
    context[12]=image.get32(16);
    auto* raw=reinterpret_cast<std::uint8_t*>(context.data());
    for(unsigned i=0;i<8;++i)
        std::copy_n(image.bytes.data()+32+16*i,10,raw+56+10*i);
    std::copy_n(image.bytes.begin(),288,raw+extended_register_offset);
    return context;
}

FpState resume_exception_fp(Process& process,const FpState& saved,const Context& edited) {
    // The Win32 x86 continuation uses the extended image when requested.
    // FloatSave is a legacy view of the same state, with no separate restore.
    if (!(edited[0]&context_extended_registers)) return saved;
    const auto* raw=reinterpret_cast<const std::uint8_t*>(edited.data());
    FpState image;
    std::copy_n(raw+extended_register_offset,288,image.bytes.begin());
    if (image.get16(12) || image.get16(20))
        fault(process,"nonzero x87 continuation selectors require a segmented guest profile");
    if (image.get32(24)&~0xffffu)
        fault(process,"reserved MXCSR bits in continuation context");

    auto restored=saved;
    restored.put16(0,image.get16(0));
    restored.put16(2,image.get16(2));
    restored.bytes[4]=image.bytes[4];
    restored.put16(6,std::uint16_t(image.get16(6)&0x7ffu));
    restored.put64(8,image.get32(8));
    restored.put64(16,image.get32(16));
    restored.put32(24,image.get32(24));
    for(unsigned i=0;i<8;++i)
        std::copy_n(image.bytes.data()+32+16*i,10,restored.bytes.data()+32+16*i);
    std::copy_n(image.bytes.data()+160,128,restored.bytes.data()+160);
    return restored;
}

bool call_vectored(Process& process, Win32State::VectoredHandlers& handlers,U32 pointers) {
    auto& thread=*process.guest_thread_settings(guest_thread_handle);
    struct DispatchScope {
        Win32State::VectoredHandlers& handlers;
        bool& active;
        bool previous;
        ~DispatchScope(){
            active=previous;
            if (!--handlers.dispatchers)
                std::erase_if(handlers.entries,[](const auto& entry){return !entry.active;});
        }
    } scope{handlers,thread.seh_vectored_active,std::exchange(thread.seh_vectored_active,true)};
    ++handlers.dispatchers;
    const std::array<U32,1> args{pointers};
    // The list retains removed nodes until traversal finishes. Appending a
    // handler makes it visible to this walk; prepending stays behind it.
    for (const auto& entry : handlers.entries) {
        if (process.exited()) break;
        if (entry.active && process.callback(entry.target,args)==0xffffffffu)
            return true; // EXCEPTION_CONTINUE_EXECUTION
    }
    return false;
}

enum class ExceptionSource { software, stack_overflow, instruction_fault, callback_retry };

U32 resume_exception(Process& process,const Cpu& saved,const Context& original,U32 context_address,
                     StackBounds active_stack,U32 initial_frame,U32 flags,ExceptionSource source) {
    if (flags&noncontinuable)
        fault(process,"attempted to continue a noncontinuable exception");
    Context edited{};
    auto& memory=process.memory;
    memory.copy_out(context_address,std::span(reinterpret_cast<std::uint8_t*>(edited.data()),sizeof(edited)));
    constexpr U32 writable_flags = STATUS_FLAGS | DF;
    auto permitted=original;
    constexpr U32 fp_flags=context_floating_point|context_extended_registers;
    permitted[0]=(original[0]&~fp_flags)|(edited[0]&fp_flags);
    std::copy(edited.begin()+7,edited.begin()+35,permitted.begin()+7); // FloatSave.
    std::copy(edited.begin()+51,edited.end(),permitted.begin()+51); // ExtendedRegisters.
    std::copy_n(edited.begin()+39,8,permitted.begin()+39); // GPRs and EIP.
    permitted[48]=(original[48]&~writable_flags)|(edited[48]&writable_flags);
    permitted[49]=edited[49]; // ESP.
    if (edited!=permitted || memory.load(saved.fs_base,32)!=initial_frame)
        fault(process,"modified continuation context or registration chain");
    // The suspended API expects the callback to return through its original frame.
    if (source==ExceptionSource::callback_retry &&
        (edited[45]!=original[45] || edited[46]!=original[46] || edited[49]!=original[49]))
        fault(process,"callback fault continuation must retry at the original instruction and stack frame");
    const auto restored_fp=resume_exception_fp(process,saved.fp,edited);
    const bool moved_pc=edited[46]!=original[46], moved_stack=edited[49]!=original[49];
    if (moved_pc || moved_stack) {
        auto pc=edited[46], esp=edited[49];
        const bool software=source==ExceptionSource::software;
        if (software) {
            if (!moved_pc) pc=memory.load(saved.r[ESP],32);
            if (!moved_stack) esp=saved.r[ESP]+20; // Return address and four RaiseException arguments.
        }
        if (!active_stack.includes(esp,0))
            fault(process,"modified continuation context or registration chain");
        try {
            memory.check(pc,1,Memory::Execute);
        } catch(const GuestFault&) {
            fault(process,"modified continuation context or registration chain");
        }
        if (software) process.redirect_api_return(pc,esp);
        else {
            process.cpu.eip=pc;
            process.cpu.r[ESP]=esp;
        }
    }
    constexpr std::array registers{EDI,ESI,EBX,EDX,ECX,EAX,EBP};
    for (std::size_t index=0; index<registers.size(); ++index)
        process.cpu.r[registers[index]]=edited[39+index];
    process.cpu.flags=edited[48];
    if constexpr (track_defined_flags)
        process.cpu.defined_flags=saved.defined_flags|((edited[48]^original[48])&STATUS_FLAGS);
    process.cpu.fp=restored_fp;
    return edited[44];
}

namespace seh4 {
constexpr U32 end_scope = 0xfffffffeu;
constexpr U32 record_unwinding = 2;
constexpr U32 status_unwind = 0xc0000027u;
constexpr U32 cpp_exception = 0xe06d7363u;

struct Frame {
    U32 registration, table, check_cookie;

    U32 ebp() const { return registration + 16; }
    U32 level(Process& process) const { return process.memory.load(registration + 12, 32); }
};

struct Scope {
    U32 parent, filter, handler;
};

U32 frame_offset(Process& process, Frame frame, U32 offset) {
    const auto address = std::int64_t(frame.ebp()) + std::bit_cast<std::int32_t>(offset);
    if (address < 0 || address > UINT32_MAX || !stack(process).includes(U32(address), 4))
        fault(process, "VC80 Handler4 cookie outside the active guest stack");
    return U32(address);
}

void validate_cookies(Process& process, Frame frame) {
    for (U32 pair = 0; pair < 16; pair += 8) {
        const auto cookie_offset = process.memory.load(frame.table + pair, 32);
        if (pair == 0 && cookie_offset == end_scope) continue;
        const auto xor_offset = process.memory.load(frame.table + pair + 4, 32);
        const auto cookie = process.memory.load(frame_offset(process, frame, cookie_offset), 32)
                            ^ frame_offset(process, frame, xor_offset);
        (void)process.callback(frame.check_cookie, {}, false, {}, Process::SehSetup{0, cookie});
        if (process.exited()) return;
    }
}

Scope scope(Process& process, Frame frame, U32 level) {
    const auto entry = std::uint64_t(frame.table) + 16 + std::uint64_t(level) * 12;
    if (entry + 12 > 0x100000000ull) fault(process, "invalid VC80 Handler4 scope table");
    const auto address = U32(entry);
    process.memory.check(address, 12, Memory::Read);
    const auto parent = process.memory.load(address, 32);
    if (parent != end_scope && parent >= level) fault(process, "malformed VC80 Handler4 parent scope");
    return {parent, process.memory.load(address + 4, 32), process.memory.load(address + 8, 32)};
}

void local_unwind(Process& process, Frame frame, U32 target) {
    for (unsigned visited = 0; !process.exited(); ++visited) {
        const auto level = frame.level(process);
        if (level == target) return;
        if (level == end_scope || visited == chain_limit) fault(process, "invalid VC80 Handler4 unwind target");
        const auto entry = scope(process, frame, level);
        process.memory.store(frame.registration + 12, entry.parent, 32);
        if (entry.filter == 0) {
            process.memory.check(entry.handler, 1, Memory::Execute);
            // The x86 termination funclet receives AbnormalTermination in ECX.
            (void)process.callback(entry.handler, {}, false, frame.ebp(), Process::SehSetup{entry.handler, 1});
        }
    }
}

void unwind_inner_frames(Process& process, U32 target, U32 context, U32 dispatcher) {
    const auto active_stack = stack(process);
    auto& memory = process.memory;
    const auto chain = process.cpu.fs_base;
    const Scratch unwind_record(process, exception_size);
    memory.store(unwind_record.address, status_unwind, 32);
    memory.store(unwind_record.address + 4, record_unwinding, 32);
    memory.store(unwind_record.address + 12, process.cpu.eip, 32);

    for (unsigned visited = 0; !process.exited(); ++visited) {
        const auto frame = memory.load(chain, 32);
        if (frame == target) return;
        if (visited == chain_limit || frame > target) fault(process, "VC80 Handler4 unwind target is not on the active chain");
        validate_frame(process, active_stack, frame, 8);
        const auto next = memory.load(frame, 32), handler = memory.load(frame + 4, 32);
        if (next <= frame || next > target || !handler) fault(process, "malformed VC80 Handler4 unwind chain");
        const std::array<U32, 4> args{unwind_record.address, frame, context, dispatcher};
        if (process.callback(handler, args, false) != continue_search && !process.exited())
            fault(process, "nested or collided VC80 Handler4 unwind");
        if (memory.load(chain, 32) != frame) fault(process, "modified VC80 Handler4 unwind chain");
        memory.store(chain, next, 32);
    }
}

U32 dispatch(Process& process) {
    const auto cookie = process.argument(0), check_cookie = process.argument(1);
    const auto exception = process.argument(2), registration = process.argument(3);
    const auto context = process.argument(4), dispatcher = process.argument(5);
    auto& memory = process.memory;
    memory.check(exception, exception_size, Memory::Read);
    memory.check(context, context_size, Memory::Read);
    if (registration < 8) fault(process, "invalid VC80 Handler4 registration");
    validate_frame(process, stack(process), registration - 8, 28);
    const Frame frame{registration, memory.load(registration + 8, 32) ^ memory.load(cookie, 32), check_cookie};
    memory.check(frame.table, 16, Memory::Read);
    memory.check(check_cookie, 1, Memory::Execute);
    validate_cookies(process, frame);
    if (process.exited()) return continue_search;

    if (memory.load(exception + 4, 32) & unwind_flags) {
        if (frame.level(process) != end_scope) {
            local_unwind(process, frame, end_scope);
            if (!process.exited()) validate_cookies(process, frame);
        }
        return continue_search;
    }

    const auto location = registration - 4;
    const auto prior = memory.load(location, 32);
    const Scratch pointers(process, 8);
    memory.store(pointers.address, exception, 32);
    memory.store(pointers.address + 4, context, 32);
    memory.store(location, pointers.address, 32);
    struct RestorePointers {
        Memory& memory;
        U32 location, value;
        ~RestorePointers() { memory.store(location, value, 32); }
    } restore{memory, location, prior};
    bool called_filter = false;
    for (U32 level = frame.level(process), visited = 0; level != end_scope; ++visited) {
        if (visited == chain_limit) fault(process, "VC80 Handler4 scope chain limit");
        const auto entry = scope(process, frame, level);
        if (entry.filter) {
            memory.check(entry.filter, 1, Memory::Execute);
            const auto decision = std::bit_cast<std::int32_t>(process.callback(
                entry.filter, {}, false, frame.ebp(), Process::SehSetup{0, entry.filter}));
            if (process.exited()) return continue_search;
            called_filter = true;
            if (decision < 0) {
                validate_cookies(process, frame);
                return continue_execution;
            }
            if (decision > 0) {
                if (memory.load(exception, 32) == cpp_exception)
                    fault(process, "VC80 Handler4 C++ exception object destruction is unsupported");
                auto& thread = *process.guest_thread_settings(guest_thread_handle);
                if (!thread.seh_dispatch_active)
                    fault(process, "VC80 Handler4 landing requires an active RaiseException");
                const auto active_stack = stack(process);
                const auto resume_stack = memory.load(registration - 8, 32);
                if (!active_stack.includes(resume_stack, 4) || resume_stack >= registration ||
                    (thread.seh_callback_boundary && registration >= thread.seh_callback_boundary))
                    fault(process, "VC80 Handler4 landing crosses the current guest stack boundary");
                memory.check(entry.handler, 3, Memory::Execute);
                // Compiler-produced Handler4 landing pads reestablish the saved ESP before their body.
                if (memory.load(entry.handler, 16) != 0x658bu || memory.load(entry.handler + 2, 8) != 0xe8u)
                    fault(process, "unrecognized VC80 Handler4 landing stack prolog");
                unwind_inner_frames(process, registration, context, dispatcher);
                if (process.exited()) return continue_search;
                local_unwind(process, frame, level);
                if (process.exited()) return continue_search;
                memory.store(registration + 12, entry.parent, 32);
                validate_cookies(process, frame);
                if (process.exited()) return continue_search;
                throw Process::SehResume{entry.handler, resume_stack, frame.ebp(), location};
            }
        }
        level = entry.parent;
    }
    if (called_filter) validate_cookies(process, frame);
    return continue_search;
}
} // namespace seh4

std::optional<U32> walk_exception_handlers(Process& process,U32 code,U32 flags,
                                          std::span<const U32> arguments,ExceptionSource source) {
    const bool software=source==ExceptionSource::software;
    auto& thread=*process.guest_thread_settings(guest_thread_handle);
    if(thread.seh_dispatch_active && !thread.seh_vectored_active)
        fault(process,"nested RaiseException from a frame handler is not supported");
    struct ResetActive {
        Process::ThreadSettings& thread;
        bool active, vectored;
        U32 boundary;
        ~ResetActive(){
            thread.seh_dispatch_active=active;
            thread.seh_vectored_active=vectored;
            thread.seh_callback_boundary=boundary;
        }
    } reset{thread,std::exchange(thread.seh_dispatch_active,true),
            std::exchange(thread.seh_vectored_active,false),
            std::exchange(thread.seh_callback_boundary,thread.callback_stack)};

    auto& memory=process.memory;
    const auto active_stack=stack(process);
    const auto saved_cpu=process.cpu;
    const auto initial_frame=memory.load(saved_cpu.fs_base,32);
    auto frame=initial_frame;
    std::array<U32,exception_size/sizeof(U32)> record{};
    record[0]=code;
    record[1]=flags;
    record[3]=saved_cpu.eip;
    record[4]=U32(arguments.size());
    std::copy(arguments.begin(),arguments.end(),record.begin()+5);

    const Scratch scratch(process,exception_size+context_size+12);
    const auto context_address=scratch.address+exception_size;
    const auto dispatcher=context_address+context_size;
    const auto original_context=make_exception_context(saved_cpu);
    memory.copy_in(scratch.address,bytes(record));
    memory.copy_in(context_address,bytes(original_context));
    memory.store(dispatcher,0,32);
    const auto vectored_pointers=dispatcher+4;
    memory.store(vectored_pointers,scratch.address,32);
    memory.store(vectored_pointers+4,context_address,32);
    auto& state=process.state();
    const auto resume=[&] {
        if (source==ExceptionSource::stack_overflow)
            fault(process,"attempted to continue a guest stack overflow");
        if (!(flags&noncontinuable)) {
            (void)call_vectored(process,state.vectored_continues,vectored_pointers);
            if (process.exited()) return 0u;
        }
        return resume_exception(process,saved_cpu,original_context,context_address,
                                active_stack,initial_frame,flags,source);
    };
    if (call_vectored(process,state.vectored_exceptions,vectored_pointers)) {
        if (process.exited()) return 0;
        return resume();
    }
    if (process.exited()) return 0;
    if (source==ExceptionSource::callback_retry) return std::nullopt;

    for(unsigned visited=0;frame!=end_of_chain;++visited) {
        if(visited==chain_limit)fault(process,"registration chain limit");
        validate_frame(process,active_stack,frame,8);
        if(frame<saved_cpu.r[ESP])fault(process,"registration precedes the active stack pointer");
        const auto next=memory.load(frame,32), handler=memory.load(frame+4,32);
        if((next!=end_of_chain && next<=frame) || !handler)
            fault(process,"malformed registration chain");
        const std::array<U32,4> handler_args{scratch.address,frame,context_address,dispatcher};
        U32 disposition;
        try {
            disposition=process.callback(handler,handler_args,false);
        } catch(const Process::SehResume& resume) {
            if(resume.pointer_slot) {
                if(resume.ebp!=frame+16 || resume.pointer_slot!=frame-4)
                    fault(process,"Handler4 landing does not match the active registration");
                const auto storage=process.guest_seh_catch_address();
                std::array<std::uint8_t, exception_size+context_size> payload{};
                memory.copy_out(scratch.address,payload);
                memory.copy_in(storage,payload);
                const auto pointers=storage+exception_size+context_size;
                memory.store(pointers,storage,32);
                memory.store(pointers+4,storage+exception_size,32);
                memory.store(resume.pointer_slot,pointers,32);
                process.cpu.r[ESI]=resume.pc;
                for(auto reg : {EBX,ECX,EDX,EDI}) process.cpu.r[reg]=0;
            } else if(resume.ebp!=frame+(resume.handler3?16u:12u)) {
                fault(process,"guest landing does not match the active registration");
            }
            process.cpu.r[EBP]=resume.ebp;
            if(software)process.redirect_api_return(resume.pc,resume.esp);
            else {
                process.cpu.eip=resume.pc;
                process.cpu.r[ESP]=resume.esp;
            }
            return 0;
        }
        if(process.exited())return 0;
        if(disposition==continue_execution) return resume();
        if(disposition!=continue_search)fault(process,"nested, collided, or invalid handler disposition");
        frame=next;
    }
    return std::nullopt;
}

U32 dispatch_exception(Process& process,U32 code,U32 flags,std::span<const U32> arguments) {
    if (const auto result=walk_exception_handlers(process,code,flags,arguments,ExceptionSource::software))
        return *result;
    fault(process,"unhandled software exception "+std::to_string(code));
}

U32 raise_exception(Process& process) {
    const auto code=process.argument(0)&~0x10000000u;
    const auto flags=process.argument(1)&noncontinuable;
    const auto pointer=process.argument(3);
    const auto count=pointer?std::min(process.argument(2),U32(argument_limit)):0;
    std::array<U32,argument_limit> arguments{};
    if(count)process.memory.copy_out(pointer,std::span(
        reinterpret_cast<std::uint8_t*>(arguments.data()),4*count));
    return dispatch_exception(process,code,flags,std::span(arguments).first(count));
}

namespace vc80_cxx {
constexpr U32 exception_code = 0xe06d7363u;
constexpr U32 throw_magic = 0x19930520u;
constexpr U32 func_magic = 0x19930522u;
constexpr U32 no_state = UINT32_MAX;
constexpr U32 scalar_type = 1;
constexpr U32 max_entries = 1024;

struct Function {
    U32 state_count, unwind_map, try_count, try_map;
};

Function read_function(Process& process, U32 address) {
    auto& memory = process.memory;
    memory.check(address, 36, Memory::Read);
    if ((memory.load(address, 32) & 0x1fffffffu) != func_magic ||
        memory.load(address + 28, 32) || (memory.load(address + 32, 32) & ~1u))
        fault(process, "unsupported VC80 C++ FuncInfo flags or version");
    const Function function{memory.load(address + 4, 32), memory.load(address + 8, 32),
                            memory.load(address + 12, 32), memory.load(address + 16, 32)};
    if (function.state_count > max_entries || function.try_count > max_entries)
        fault(process, "VC80 C++ metadata exceeds supported bounds");
    if (function.state_count) memory.check(function.unwind_map, function.state_count * 8, Memory::Read);
    if (function.try_count) memory.check(function.try_map, function.try_count * 20, Memory::Read);
    return function;
}

void unwind(Process& process, Function function, U32 frame, U32 end) {
    auto& memory = process.memory;
    for (U32 count = 0; !process.exited(); ++count) {
        const auto state = memory.load(frame + 8, 32);
        if (state == end) return;
        if (state >= function.state_count || count >= function.state_count)
            fault(process, "invalid VC80 C++ unwind state");
        const auto entry = function.unwind_map + state * 8;
        const auto next = memory.load(entry, 32), action = memory.load(entry + 4, 32);
        if (next != no_state && next >= state) fault(process, "VC80 C++ unwind state does not descend");
        memory.store(frame + 8, next, 32);
        if (action) {
            memory.check(action, 1, Memory::Execute);
            (void)process.callback(action, {}, false, frame + 12, Process::SehSetup{action, 0});
        }
    }
}

struct CatchableType {
    U32 descriptor, displacement, size, copy;
};

struct ThrownObject {
    U32 object, destructor, type_list, count, size;
};

CatchableType read_catchable(Process& process, U32 type) {
    auto& memory = process.memory;
    memory.check(type, 28, Memory::Read);
    const auto attributes = memory.load(type, 32);
    const auto descriptor = memory.load(type + 4, 32), displacement = memory.load(type + 8, 32);
    const auto size = memory.load(type + 20, 32), copy = memory.load(type + 24, 32);
    if ((attributes & ~scalar_type) || memory.load(type + 12, 32) != no_state || memory.load(type + 16, 32))
        fault(process, "VC80 C++ virtual bases or special catchable types are unsupported");
    if (!size || size > (1u << 20) || (attributes == scalar_type && (copy || size > 16)))
        fault(process, "invalid VC80 C++ catchable size or copy metadata");
    memory.check(descriptor, 9, Memory::Read);
    if (copy) memory.check(copy, 1, Memory::Execute);
    return {descriptor, displacement, size, copy};
}

ThrownObject read_throw(Process& process, U32 object, U32 info) {
    auto& memory = process.memory;
    if (!object || !info) fault(process, "VC80 C++ rethrow is unsupported");
    memory.check(info, 16, Memory::Read);
    if (memory.load(info, 32) || memory.load(info + 8, 32))
        fault(process, "VC80 C++ qualified or forward-compatible throw metadata is unsupported");
    const auto destructor = memory.load(info + 4, 32);
    if (destructor) memory.check(destructor, 1, Memory::Execute);
    const auto array = memory.load(info + 12, 32);
    const auto count = memory.load(array, 32);
    if (!count || count > max_entries) fault(process, "invalid VC80 C++ catchable type count");
    memory.check(array, 4 + count * 4, Memory::Read);
    const auto first = memory.load(array + 4, 32);
    const auto complete = read_catchable(process, first);
    if (complete.displacement) fault(process, "invalid VC80 C++ complete object displacement");
    memory.check(object, complete.size, Memory::Read);
    return {object, destructor, array + 4, count, complete.size};
}

std::optional<CatchableType> find_catchable(Process& process, ThrownObject object, U32 type) {
    auto& memory = process.memory;
    const auto requested = process.read_string(crt_string_address(type,8),4096);
    std::optional<CatchableType> match;
    for (U32 index = 0; index < object.count; ++index) {
        const auto entry = memory.load(object.type_list + index * 4, 32);
        memory.check(entry, 28, Memory::Read);
        const auto descriptor = memory.load(entry + 4, 32);
        if (descriptor != type && process.read_string(crt_string_address(descriptor,8),4096) != requested)
            continue;
        if (match) fault(process, "ambiguous VC80 C++ catchable type");
        match = read_catchable(process, entry);
        if (std::uint64_t(match->displacement) + match->size > object.size)
            fault(process, "VC80 C++ base lies outside the complete thrown object");
    }
    return match;
}

void construct_catch(Process& process, U32 frame, U32 displacement, U32 attributes,
                     ThrownObject object, CatchableType type) {
    constexpr U32 const_reference = 9;
    if (attributes != 0 && attributes != const_reference)
        fault(process, "unverified VC80 C++ catch qualifiers");
    if (!displacement) return;

    const auto width = attributes == const_reference ? U32(sizeof(U32)) : type.size;
    const auto target = std::int64_t(frame) + 12 + std::bit_cast<std::int32_t>(displacement);
    if (target < 0 || target > UINT32_MAX || !stack(process).includes(U32(target), width))
        fault(process, "VC80 C++ catch local is outside the guest stack");
    const auto destination = U32(target), source = object.object + type.displacement;
    process.memory.check(destination, width, Memory::Write);
    if (attributes == const_reference) {
        process.memory.store(destination, source, 32);
    } else if (type.copy) {
        const std::array<U32,1> args{source};
        (void)process.callback(type.copy, args, true, {}, Process::SehSetup{0, destination});
    } else {
        std::vector<std::uint8_t> bytes(type.size);
        process.memory.copy_out(source, bytes);
        process.memory.copy_in(destination, bytes);
    }
}

U32 frame_handler(Process& process) {
    const auto exception = process.argument(0), frame = process.argument(1);
    const auto context = process.argument(2), dispatcher = process.argument(3);
    const auto info = process.cpu.r[EAX];
    auto& memory = process.memory;
    memory.check(exception, exception_size, Memory::Read);
    const auto flags = memory.load(exception + 4, 32);
    if (!(flags & unwind_flags) && memory.load(exception, 32) != exception_code)
        return continue_search;
    const auto active_stack = stack(process);
    if (frame < 4) fault(process, "invalid VC80 C++ frame");
    validate_frame(process, active_stack, frame - 4, 20);
    const auto function = read_function(process, info);
    if (flags & unwind_flags) {
        unwind(process, function, frame, no_state);
        return continue_search;
    }
    if (!function.try_count) return continue_search;
    if (memory.load(exception + 16, 32) != 3 || memory.load(exception + 20, 32) != throw_magic)
        fault(process, "unsupported VC80 C++ exception record");
    const auto state = memory.load(frame + 8, 32);
    if (state == no_state) return continue_search;
    if (state >= function.state_count) fault(process, "VC80 C++ try state is outside the unwind table");
    const auto thrown = read_throw(process, memory.load(exception + 24, 32), memory.load(exception + 28, 32));

    for (U32 index = 0; index < function.try_count; ++index) {
        const auto entry = function.try_map + index * 20;
        const auto first = memory.load(entry, 32), last = memory.load(entry + 4, 32);
        if (first > last || last >= function.state_count)
            fault(process, "malformed VC80 C++ try range");
        if (state < first || state > last) continue;
        const auto catch_state = last + 1;
        if (catch_state >= function.state_count || memory.load(entry + 8, 32) < catch_state)
            fault(process, "malformed VC80 C++ catch state");
        const auto count = memory.load(entry + 12, 32), handlers = memory.load(entry + 16, 32);
        if (count > max_entries) fault(process, "VC80 C++ catch count exceeds supported bounds");
        memory.check(handlers, count * 16, Memory::Read);
        for (U32 match = 0; match < count; ++match) {
            const auto row = handlers + match * 16;
            const auto attributes = memory.load(row, 32), type = memory.load(row + 4, 32);
            const auto displacement = memory.load(row + 8, 32), action = memory.load(row + 12, 32);
            std::optional<CatchableType> catchable;
            if (type) {
                catchable = find_catchable(process, thrown, type);
                if (!catchable) continue;
            } else if (attributes & ~64u) {
                fault(process, "unsupported VC80 C++ catch-all flags");
            }


            auto& thread = *process.guest_thread_settings(guest_thread_handle);
            if (!thread.seh_dispatch_active) fault(process, "VC80 C++ catch requires active guest dispatch");
            const auto saved_stack = memory.load(frame - 4, 32);
            if (!active_stack.includes(saved_stack, 4) || saved_stack >= frame ||
                (thread.seh_callback_boundary && frame >= thread.seh_callback_boundary))
                fault(process, "VC80 C++ catch crosses the current guest stack boundary");
            memory.check(action, 1, Memory::Execute);
            if (catchable) {
                construct_catch(process, frame, displacement, attributes, thrown, *catchable);
                if (process.exited()) return continue_search;
            }
            seh4::unwind_inner_frames(process, frame, context, dispatcher);
            if (process.exited()) return continue_search;
            unwind(process, function, frame, first);
            if (process.exited()) return continue_search;
            memory.store(frame + 8, catch_state, 32);
            const auto target = process.callback(action, {}, false, frame + 12, Process::SehSetup{action, 0});
            if (process.exited()) return continue_search;
            memory.check(target, 1, Memory::Execute);
            if (thrown.destructor) {
                (void)process.callback(thrown.destructor, {}, false, {}, Process::SehSetup{0, thrown.object});
                if (process.exited()) return continue_search;
            }
            throw Process::SehResume{target, saved_stack, frame + 12, 0};
        }
    }
    return continue_search;
}

U32 throw_exception(Process& process) {
    const auto object = process.argument(0), info = process.argument(1);
    (void)read_throw(process, object, info);
    const std::array<U32,3> arguments{throw_magic, object, info};
    return dispatch_exception(process, exception_code, noncontinuable, arguments);
}
} // namespace vc80_cxx

void unwind_handler3(Process& process,U32 frame,U32 target) {
    auto& memory=process.memory;
    const auto table=memory.load(frame+8,32);
    for(unsigned visited=0;;++visited) {
        const auto level=memory.load(frame+12,32);
        if(level==target)return;
        if(level==end_of_chain || visited==chain_limit)fault(process,"invalid VC80 Handler3 unwind target");
        const auto entry=std::uint64_t(table)+std::uint64_t(level)*12;
        if(!table || entry+12>0x100000000ull)fault(process,"invalid VC80 scope table");
        memory.check(U32(entry),12,Memory::Read);
        const auto parent=memory.load(U32(entry),32),filter=memory.load(U32(entry)+4,32);
        const auto handler=memory.load(U32(entry)+8,32);
        if(parent!=end_of_chain && parent>=level)fault(process,"malformed VC80 enclosing scope");
        memory.store(frame+12,parent,32);
        if(!filter) {
            memory.check(handler,1,Memory::Execute);
            (void)process.callback(handler,{},false,frame+16,Process::SehSetup{handler,1});
            if(process.exited())return;
        }
    }
}

U32 except_handler3(Process& process) {
    const auto exception=process.argument(0),frame=process.argument(1),context=process.argument(2);
    auto& memory=process.memory;
    memory.check(exception,exception_size,Memory::Read);
    memory.check(context,context_size,Memory::Read);
    const auto active_stack=stack(process);
    if(frame<8)fault(process,"invalid VC80 registration");
    validate_frame(process,active_stack,frame-4,24);

    if(memory.load(exception+4,32)&unwind_flags) {
        unwind_handler3(process,frame,end_of_chain);
        return continue_search;
    }

    const auto table=memory.load(frame+8,32);
    auto level=memory.load(frame+12,32);
    if(level==end_of_chain)return continue_search;
    const Scratch pointers(process,8);
    memory.store(pointers.address,exception,32);
    memory.store(pointers.address+4,context,32);
    const auto location=frame-4;
    const auto prior=memory.load(location,32);
    memory.store(location,pointers.address,32);
    try {
        for(unsigned visited=0;level!=end_of_chain;++visited) {
            if(visited==chain_limit)fault(process,"VC80 scope chain limit");
            const auto entry=std::uint64_t(table)+std::uint64_t(level)*12;
            if(!table || entry+12>0x100000000ull)fault(process,"invalid VC80 scope table");
            memory.check(U32(entry),12,Memory::Read);
            const auto parent=memory.load(U32(entry),32), filter=memory.load(U32(entry)+4,32);
            if(parent!=end_of_chain && parent>=level)fault(process,"malformed VC80 enclosing scope");
            if(filter) {
                const auto decision=std::bit_cast<std::int32_t>(process.callback(filter,{},false,frame+16));
                if(process.exited())break;
                if(decision>0) {
                    auto& thread=*process.guest_thread_settings(guest_thread_handle);
                    if(!thread.seh_dispatch_active)
                        fault(process,"VC80 execute-handler requires active guest dispatch");
                    const auto resume_stack=memory.load(frame-8,32),handler=memory.load(U32(entry)+8,32);
                    if(!active_stack.includes(resume_stack,4) || resume_stack>=frame ||
                       (thread.seh_callback_boundary && frame>=thread.seh_callback_boundary))
                        fault(process,"VC80 Handler3 landing crosses the current guest stack boundary");
                    memory.check(handler,3,Memory::Execute);
                    if(memory.load(handler,16)!=0x658bu || memory.load(handler+2,8)!=0xe8u)
                        fault(process,"unrecognized VC80 Handler3 landing stack prolog");
                    seh4::unwind_inner_frames(process,frame,context,process.argument(3));
                    if(process.exited())break;
                    unwind_handler3(process,frame,level);
                    if(process.exited())break;
                    memory.store(frame+12,parent,32);
                    memory.store(location,prior,32);
                    throw Process::SehResume{handler,resume_stack,frame+16,0,true};
                }
                if(decision<0) {
                    memory.store(location,prior,32);
                    return continue_execution;
                }
            }
            level=parent;
        }
    } catch(...) {
        memory.store(location,prior,32);
        throw;
    }
    memory.store(location,prior,32);
    return continue_search;
}
} // namespace guest_seh

U32 x87_exception_code(unsigned status) {
    if(status&1u)return (status&0x40u)?0xc0000092u:0xc0000090u;
    if(status&4u)return 0xc000008eu;
    if(status&2u)return 0xc0000090u;
    if(status&8u)return 0xc0000091u;
    if(status&16u)return 0xc0000093u;
    return 0xc000008fu;
}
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
                              Process::ThreadSettings& thread, bool callback_retry) {
    auto& cpu = process.cpu;
    auto& memory = process.memory;
    const auto access = fault.memory_access;
    const bool access_violation=fault.kind==FaultKind::memory &&
        (access&(Memory::Read|Memory::Write|Memory::Execute));
    const bool integer_divide=fault.kind==FaultKind::divide && fault.divide_error.has_value();
    const bool simd_fault=fault.kind==FaultKind::floating && fault.simd_fault_mxcsr.has_value();
    const bool x87_fault=fault.kind==FaultKind::floating && fault.x87_pending_status.has_value();
    if ((!access_violation && !integer_divide && !simd_fault && !x87_fault) ||
        (process.state().callback_depth && !callback_retry) || thread.seh_dispatch_active || !cpu.fs_valid)
        return false;

    const auto guard = thread.stack_guard;
    const bool guard_access=guard && fault.address >= guard && fault.address - guard < Memory::PAGE;
    const auto stack_pointer = cpu.r[ESP];
    const bool fetching=(access&Memory::Execute)!=0;
    if (callback_retry && (!access_violation || fetching || guard_access))
        return false;
    const U32 operation=fetching?8u:(access&Memory::Write)?1u:0u;
    const std::array<U32, 2> arguments{operation,fault.address};
    if (access_violation && !fetching && guard_access && !thread.stack_guard_consumed &&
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
        (callback_retry || memory.load(cpu.fs_base,32)==guest_seh::end_of_chain))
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
    const auto source=callback_retry?guest_seh::ExceptionSource::callback_retry:
        guest_seh::ExceptionSource::instruction_fault;
    return guest_seh::walk_exception_handlers(process,code,0,parameters,source).has_value();
}
}
