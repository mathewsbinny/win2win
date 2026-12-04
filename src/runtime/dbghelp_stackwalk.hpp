namespace {
constexpr U32 stackframe32_size=0x108, stackframe_pc=0, stackframe_return=0x10,
    stackframe_frame=0x20, stackframe_stack=0x30, stackframe_function=0x50, stackframe_params=0x58,
    stackframe_far=0x78, stackframe_virtual=0x7c;
constexpr U32 flat_address=3, machine_i386=0x14c;
constexpr U32 context32_size=0x2cc, context_i386_control=0x00010001, context_bp=0xb4,
    context_pc=0xb8, context_sp=0xc4;

U32 guest_stackwalk(Process& process) {
    const auto fail=[&](U32 error){process.set_error(error);return 0u;};
    if(!require_process_access(process,arg(process,1),process_query|process_vm_read))return 0;
    if(arg(process,2)!=guest_thread_handle)return fail(dbghelp_invalid_handle);
    if(arg(process,0)!=machine_i386 || arg(process,5) || arg(process,6) || arg(process,7) || arg(process,8))
        return fail(dbghelp_unsupported);
    const auto output=arg(process,3),context=arg(process,4);
    if(!output || !process.cpu.fs_valid)return fail(dbghelp_invalid_parameter);

    auto& memory=process.memory;
    try {
        memory.check(output,stackframe32_size,Memory::Read|Memory::Write);
        if(context) {
            memory.check(context,context32_size,Memory::Read|Memory::Write);
            if((memory.load(context,32)&context_i386_control)!=context_i386_control)
                return fail(dbghelp_invalid_parameter);
        }
        const auto low=memory.load(process.cpu.fs_base+8,32),high=memory.load(process.cpu.fs_base+4,32);
        const auto in_stack=[&](U32 at,U32 bytes) {
            return low<high && at>=low && at<=high && bytes<=high-at;
        };
        const auto valid_address=[&](U32 offset) {
            return memory.load(output+offset+4,32)==0 && memory.load(output+offset+12,32)==flat_address;
        };
        if(!valid_address(stackframe_pc) || !valid_address(stackframe_frame) || !valid_address(stackframe_stack))
            return fail(dbghelp_unsupported);
        auto pc=memory.load(output+stackframe_pc,32),frame=memory.load(output+stackframe_frame,32);
        auto stack=memory.load(output+stackframe_stack,32);
        const bool first=memory.load(output+stackframe_virtual,32)==0;
        if(!pc || frame%4 || !in_stack(frame,24) || !in_stack(stack,4) || stack>frame)
            return fail(dbghelp_invalid_address);
        if(!first) {
            const auto caller=memory.load(frame,32);
            const auto return_address=memory.load(frame+4,32);
            if(!return_address)return fail(0);
            if(caller<=frame || caller%4 || !in_stack(caller,24))return fail(dbghelp_invalid_address);
            pc=return_address;
            stack=frame+8;
            frame=caller;
        }
        memory.check(pc,1,Memory::Execute);
        const auto return_address=memory.load(frame+4,32);
        std::array<U32,4> parameters{};
        for(U32 i=0;i<parameters.size();++i)parameters[i]=memory.load(frame+8+i*4,32);

        const auto write_address=[&](U32 offset,U32 address) {
            memory.store(output+offset,address,32);
            memory.store(output+offset+4,0,32);
            memory.store(output+offset+8,0,32);
            memory.store(output+offset+12,flat_address,32);
        };
        write_address(stackframe_pc,pc);
        write_address(stackframe_return,return_address);
        write_address(stackframe_frame,frame);
        write_address(stackframe_stack,stack);
        memory.store(output+stackframe_function,0,32);
        memory.store(output+stackframe_far,0,32);
        memory.store(output+stackframe_virtual,1,32);
        for(U32 i=0;i<parameters.size();++i) {
            memory.store(output+stackframe_params+i*8,parameters[i],32);
            memory.store(output+stackframe_params+i*8+4,(parameters[i]&0x80000000u)?0xffffffffu:0u,32);
        }
        if(context && !first) {
            memory.store(context+context_pc,pc,32);
            memory.store(context+context_bp,frame,32);
            memory.store(context+context_sp,stack,32);
        }
        process.set_error(dbghelp_invalid_address); // No function table entry for a conventional frame.
        return 1;
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::memory)throw;
        return fail(dbghelp_invalid_address);
    }
}
}
