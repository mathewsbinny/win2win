namespace guest_seh {
constexpr U32 end_of_chain=0xffffffffu;
constexpr U32 continue_execution=0;
constexpr U32 continue_search=1;
constexpr U32 noncontinuable=1u;
constexpr U32 unwind_flags=0x66u;
constexpr U32 context_full=0x00010007u;
constexpr U32 context_floating_point=0x8u;
constexpr U32 context_extended_registers=0x20u;
constexpr std::size_t extended_register_offset=204;
constexpr U32 context_size=716;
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

struct Stack {
    U32 lower, upper;
    bool includes(U32 address,U32 size) const {
        return address>=lower && std::uint64_t(address)+size<=upper;
    }
};

Stack stack(Process& process) {
    const auto& cpu=process.cpu;
    if(!cpu.fs_valid)fault(process,"missing guest TEB");
    process.memory.check(cpu.fs_base,12,Memory::Read);
    return {process.memory.load(cpu.fs_base+8,32),process.memory.load(cpu.fs_base+4,32)};
}

void validate_frame(Process& process,Stack stack,U32 frame,U32 size) {
    if((frame&3u) || !stack.includes(frame,size))
        fault(process,"registration outside the active guest stack");
    process.memory.check(frame,size,Memory::Read);
}

using Context=std::array<U32,context_size/sizeof(U32)>;

Context make_context(const Cpu& cpu) {
    Context context{};
    context[0]=context_full;
    context[35]=cpu.segment_selectors[SEG_GS];
    context[36]=cpu.segment_selectors[SEG_FS];
    context[37]=cpu.segment_selectors[SEG_ES];
    context[38]=cpu.segment_selectors[SEG_DS];
    context[39]=cpu.r[EDI];
    context[40]=cpu.r[ESI];
    context[41]=cpu.r[EBX];
    context[42]=cpu.r[EDX];
    context[43]=cpu.r[ECX];
    context[44]=cpu.r[EAX];
    context[45]=cpu.r[EBP];
    context[46]=cpu.eip;
    context[47]=cpu.segment_selectors[SEG_CS];
    context[48]=cpu.flags;
    context[49]=cpu.r[ESP];
    context[50]=cpu.segment_selectors[SEG_SS];
    return context;
}

Context make_exception_context(const Cpu& cpu) {
    auto context=make_context(cpu);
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

template<std::size_t N>
std::span<const std::uint8_t> bytes(const std::array<U32,N>& input) {
    return {reinterpret_cast<const std::uint8_t*>(input.data()),sizeof(input)};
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

U32 resume_exception(Process& process,const Cpu& saved,const Context& original,U32 context_address,
                     Stack active_stack,U32 initial_frame,U32 flags,bool software) {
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
    const auto restored_fp=resume_exception_fp(process,saved.fp,edited);
    const bool moved_pc=edited[46]!=original[46], moved_stack=edited[49]!=original[49];
    if (moved_pc || moved_stack) {
        auto pc=edited[46], esp=edited[49];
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
    process.cpu.defined_flags=saved.defined_flags|((edited[48]^original[48])&STATUS_FLAGS);
    process.cpu.fp=restored_fp;
    return edited[44];
}

#include "guest_seh4.hpp"

enum class ExceptionSource { software, stack_overflow, instruction_fault };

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
                                active_stack,initial_frame,flags,software);
    };
    if (call_vectored(process,state.vectored_exceptions,vectored_pointers)) {
        if (process.exited()) return 0;
        return resume();
    }
    if (process.exited()) return 0;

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

#include "guest_cxx_eh.hpp"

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
