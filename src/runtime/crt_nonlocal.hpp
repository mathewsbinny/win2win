namespace crt_nonlocal {
constexpr U32 no_registration=0xffffffffu;
constexpr U32 cookie=0x56433230u;
constexpr U32 buffer_size=64;

U32 registration(Process& process) {
    if(!process.cpu.fs_valid)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 nonlocal jump requires a guest TEB");
    return process.memory.load(process.cpu.fs_base,32);
}

U32 setjmp3(Process& process) {
    const auto buffer=process.argument(0), count=process.argument(1);
    auto& cpu=process.cpu;
    auto& memory=process.memory;
    const auto frame=registration(process);
    const auto stack=cpu.r[ESP];
    memory.check(buffer,buffer_size,Memory::Write);
    const std::array<U32,7> context{
        cpu.r[EBP],cpu.r[EBX],cpu.r[EDI],cpu.r[ESI],stack,memory.load(stack,32),frame,
    };
    U32 level=no_registration, unwind=0;
    std::array<U32,6> data{};
    unsigned data_count=0;
    if(frame!=no_registration) {
        level=memory.load(crt_string_address(frame,12),32);
        if(count)unwind=process.argument(2);
        if(count>=2)level=process.argument(3);
        data_count=count>2?std::min(count-2,U32(data.size())):0;
        for(unsigned index=0;index<data_count;++index)data[index]=process.argument(4+index);
    }
    for(unsigned index=0;index<context.size();++index)memory.store(buffer+4*index,context[index],32);
    memory.store(buffer+28,level,32);
    memory.store(buffer+32,cookie,32);
    memory.store(buffer+36,unwind,32);
    for(unsigned index=0;index<data_count;++index)memory.store(buffer+40+4*index,data[index],32);
    return 0;
}

U32 longjmp(Process& process) {
    const auto buffer=process.argument(0), value=process.argument(1);
    auto& cpu=process.cpu;
    auto& memory=process.memory;
    memory.check(buffer,buffer_size,Memory::Read);
    const auto frame=registration(process);
    if(memory.load(buffer+32,32)!=cookie)
        throw GuestFault(FaultKind::unsupported,cpu.eip,"unsupported VC80 jump-buffer version");
    if(frame!=memory.load(buffer+24,32) || memory.load(buffer+36,32) ||
       (frame!=no_registration && memory.load(crt_string_address(frame,12),32)!=memory.load(buffer+28,32)))
        throw GuestFault(FaultKind::unsupported,cpu.eip,"VC80 longjmp requires guest SEH unwind");
    const auto target=memory.load(buffer+20,32), saved_stack=memory.load(buffer+16,32);
    const auto stack_base=memory.load(cpu.fs_base+4,32), stack_limit=memory.load(cpu.fs_base+8,32);
    const auto callback_limit=process.guest_thread_settings(guest_thread_handle)->callback_stack;
    const auto upper=callback_limit?std::min(stack_base,callback_limit):stack_base;
    const auto stack=std::uint64_t(saved_stack)+4;
    if(saved_stack<stack_limit || saved_stack<cpu.r[ESP] || stack>upper)
        throw GuestFault(FaultKind::unsupported,cpu.eip,"VC80 longjmp target is outside the active guest stack");
    memory.check(target,1,Memory::Execute);
    const std::array<U32,4> registers{memory.load(buffer,32),memory.load(buffer+4,32),
        memory.load(buffer+8,32),memory.load(buffer+12,32)};
    process.redirect_api_return(target,U32(stack));
    cpu.r[EBP]=registers[0];
    cpu.r[EBX]=registers[1];
    cpu.r[EDI]=registers[2];
    cpu.r[ESI]=registers[3];
    return value?value:1u;
}
}
