namespace {
constexpr U32 dump_signature=0x504d444du, dump_version=0xa793u, dump_header_size=32, dump_directory_size=12;
constexpr U32 dump_thread_list=3, dump_module_list=4, dump_memory_list=5,
    dump_system_info=7, dump_misc_info=15;
constexpr U32 dump_thread_size=48, dump_module_size=108, dump_stack_limit=1024*1024;

class GuestDump {
    static constexpr U32 stream_count=5;
    std::vector<std::uint8_t> bytes_;
    U32 streams_{};

public:
    GuestDump():bytes_(dump_header_size+stream_count*dump_directory_size) {
        word(0,dump_signature);
        word(4,dump_version);
        word(8,stream_count);
        word(12,dump_header_size);
    }

    void word(U32 offset,U32 value) {
        for(U32 i=0;i<4;++i)bytes_.at(offset+i)=std::uint8_t(value>>(i*8));
    }

    U32 allocate(U32 size) {
        const U32 offset=(U32(bytes_.size())+3u)&~3u;
        bytes_.resize(offset+size);
        return offset;
    }

    U32 stream(U32 type,U32 size) {
        const auto offset=allocate(size);
        const auto entry=dump_header_size+streams_++*dump_directory_size;
        word(entry,type);
        word(entry+4,size);
        word(entry+8,offset);
        return offset;
    }

    std::span<std::uint8_t> data(U32 offset,U32 size) {
        return std::span(bytes_).subspan(offset,size);
    }

    std::span<const std::uint8_t> bytes() const {return bytes_;}

    U32 string(std::u16string_view text) {
        const U32 length=U32(text.size()*2);
        const auto offset=allocate(4+length+2);
        word(offset,length);
        for(U32 i=0;i<text.size();++i) {
            bytes_[offset+4+i*2]=std::uint8_t(text[i]);
            bytes_[offset+5+i*2]=std::uint8_t(text[i]>>8);
        }
        return offset;
    }
};

U32 write_guest_minidump(Process& process) {
    const auto fail=[&](U32 error){
        process.set_error(error&0x80000000u?error:0x80070000u|(error&0xffffu));
        return 0u;
    };
    if(!require_process_access(process,arg(process,0),process_vm_read|process_query))
        return fail(process.last_error);
    if(arg(process,1)!=guest_process_id)return fail(87);
    if(!process.options.allow_file_write)return fail(5);
    if(arg(process,3) || arg(process,4) || arg(process,5) || arg(process,6) ||
       process.has_live_guest_workers())return fail(50);
    const auto& files=process.state().files;
    const auto handle=files.find(arg(process,2));
    if(handle==files.end())return fail(6);
    const auto& file=handle->second;
    if(!file.write)return fail(5);
    if(!file.owned || file.type!=1 || file.path.empty() || file.pipe || file.overlapped)return fail(50);
    if(!process.cpu.fs_valid || !process.image_base)return fail(87);

    GuestDump dump;
    try {
        auto& memory=process.memory;
        const auto stack=guest_context::read_stack_bounds(process.cpu,memory);
        const auto api_stack=process.cpu.r[ESP];
        constexpr U32 api_frame_size=32;
        if(!stack.includes(api_stack,api_frame_size))return fail(487);
        const auto caller_stack=api_stack+api_frame_size;
        const auto stack_length=stack.upper-caller_stack;
        if(!stack_length || stack_length>dump_stack_limit)return fail(50);
        auto saved=guest_context::integer_context(process.cpu);
        saved[46]=memory.load(api_stack,32);
        saved[49]=caller_stack;
        memory.check(saved[46],1,Memory::Execute);

        const auto system=dump.stream(dump_system_info,56);
        // PROCESSOR_ARCHITECTURE_INTEL and a single virtual CPU.
        dump.word(system+4,guest_version[7]<<24|0x00010000u);
        dump.word(system+8,guest_version[1]);
        dump.word(system+12,guest_version[0]);
        dump.word(system+16,guest_version[2]);
        dump.word(system+20,guest_version[3]);
        const auto misc=dump.stream(dump_misc_info,24);
        dump.word(misc,24);
        dump.word(misc+4,1); // MINIDUMP_MISC1_PROCESS_ID
        dump.word(misc+8,guest_process_id);

        auto modules=process.snapshot_modules();
        std::erase_if(modules,[](const auto& module){return !module.base || !module.size;});
        if(modules.empty() || modules.size()>128)return fail(50);
        const auto list=dump.stream(dump_module_list,4+U32(modules.size())*dump_module_size);
        dump.word(list,U32(modules.size()));
        U32 index=0;
        for(const auto& module:modules) {
            const auto at=list+4+index++*dump_module_size;
            dump.word(at,module.base);
            dump.word(at+8,module.size);
            const auto name=dump.string(guest_ansi_to_wide("C:\\Win2Win\\"+module.name));
            dump.word(at+20,name);
            if(module.base!=process.image_base)continue;
            const auto& image=process.source_image();
            const auto pe_header=debug_u32(image.bytes,0x3c);
            dump.word(at+12,debug_u32(image.bytes,pe_header+88));
            dump.word(at+16,debug_u32(image.bytes,pe_header+8));
            const auto identity=pdb_identity(image);
            if(identity) {
                auto pdb=std::filesystem::path(module.name).filename();
                pdb.replace_extension(".pdb");
                const auto basename=pdb.string();
                const auto length=24+U32(basename.size())+1;
                const auto cv=dump.allocate(length);
                dump.word(cv,0x53445352u);
                std::copy(identity->signature.begin(),identity->signature.end(),dump.data(cv+4,16).begin());
                dump.word(cv+20,identity->age);
                std::copy(basename.begin(),basename.end(),dump.data(cv+24,length-24).begin());
                dump.word(at+76,length);
                dump.word(at+80,cv);
            }
        }
        const auto thread_list=dump.stream(dump_thread_list,4+dump_thread_size);
        const auto thread=thread_list+4;
        dump.word(thread_list,1);
        dump.word(thread,process.current_guest_thread_id());
        dump.word(thread+8,0x20); // NORMAL_PRIORITY_CLASS
        dump.word(thread+12,8);
        dump.word(thread+16,process.cpu.fs_base);
        const auto context=dump.allocate(guest_context::context_size);
        const auto stack_data=dump.allocate(stack_length);
        const auto raw_context=guest_context::bytes(saved);
        std::copy(raw_context.begin(),raw_context.end(),dump.data(context,guest_context::context_size).begin());
        memory.copy_out(caller_stack,dump.data(stack_data,stack_length));
        dump.word(thread+24,caller_stack);
        dump.word(thread+32,stack_length);
        dump.word(thread+36,stack_data);
        dump.word(thread+40,guest_context::context_size);
        dump.word(thread+44,context);
        const auto ranges=dump.stream(dump_memory_list,20);
        dump.word(ranges,1);
        dump.word(ranges+4,caller_stack);
        dump.word(ranges+12,stack_length);
        dump.word(ranges+16,stack_data);
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::memory)throw;
        return fail(487);
    }
    const auto bytes=dump.bytes();
#ifdef _WIN32
    const auto native=file_handle(file);
    if(::GetFileType(native)!=FILE_TYPE_DISK)return fail(50);
    LARGE_INTEGER beginning{};
    DWORD written{};
    if(!::SetFilePointerEx(native,beginning,nullptr,FILE_BEGIN) ||
       !::WriteFile(native,bytes.data(),DWORD(bytes.size()),&written,nullptr))return fail(::GetLastError());
    if(written!=bytes.size())return fail(29);
    if(!::SetEndOfFile(native))return fail(::GetLastError());
#else
    auto* stream=file.stream.get();
    if(std::fseek(stream,0,SEEK_SET)!=0 ||
       std::fwrite(bytes.data(),1,bytes.size(),stream)!=bytes.size() ||
       std::fflush(stream)!=0 || ::ftruncate(::fileno(stream),static_cast<off_t>(bytes.size()))!=0)
        return fail(file_error(errno));
#endif
    process.set_error(0);
    return 1;
}
}
