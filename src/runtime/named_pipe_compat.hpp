constexpr std::u16string_view local_pipe_prefix=u"\\\\.\\pipe\\";

bool is_local_pipe_path(std::u16string_view name) {
    if(name.size()<local_pipe_prefix.size())return false;
    const auto prefix=name.substr(0,local_pipe_prefix.size());
    const GuestOrdinalNameLess less;
    return !less(prefix,local_pipe_prefix) && !less(local_pipe_prefix,prefix);
}

#ifdef _WIN32
std::optional<bool> pipe_inherit(Process& process,U32 security) {
    if(!security)return false;
    process.memory.check(security,12,Memory::Read);
    if(process.memory.load(security,32)!=12){process.set_error(ERROR_INVALID_PARAMETER);return {};}
    if(process.memory.load(security+4,32)){process.set_error(ERROR_NOT_SUPPORTED);return {};}
    return process.memory.load(security+8,32)!=0;
}

U32 add_local_pipe(Process& process,HANDLE native,bool read,bool write,bool blocking,
                   bool inherit,std::shared_ptr<std::wstring> server_name={}) {
    std::shared_ptr<void> owner(native,[](void* handle){::CloseHandle(handle);});
    Win32State::File file;
    file.owned=true;
    file.read=read;
    file.write=write;
    file.type=FILE_TYPE_PIPE;
    file.pipe=std::make_shared<Win32State::PipeEnd>(
        Win32State::PipeEnd{std::move(owner),std::move(server_name),blocking});
    auto& state=process.state();
    const auto token=state.next_handle;
    {
        // Fast file readers take files_mu without the process API lock.
        std::unique_lock files_lock(state.files_mu);
        state.files.emplace(token,std::move(file));
    }
    state.next_handle+=16;
    if(inherit)state.handle_flags.emplace(token,inherit_flag);
    return token;
}

std::shared_ptr<Win32State::PipeEnd> local_pipe(Process& process,U32 handle) {
    const auto found=process.state().files.find(handle);
    if(found==process.state().files.end())return {};
    return found->second.pipe;
}

U32 complete_pipe_operation(Process& process,std::function<std::optional<U32>()> poll) {
    if(const auto complete=poll())return *complete;
    const auto limit=process.options.wait_budget_ms;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(limit);
    auto bounded=[&process,poll=std::move(poll),deadline,limit]() -> std::optional<U32> {
        if(std::chrono::steady_clock::now()>=deadline)
            wait_budget_fault(process,"guest named pipe operation",limit);
        return poll();
    };
    if(process.can_park_guest_worker()) {
        process.park_guest_worker(std::move(bounded));
        return 0;
    }
    while(!process.exited()) {
        if(process.is_multithreaded()) {
            if(const auto complete=bounded())return *complete;
            process.wait_multithreaded(std::min(deadline,
                std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
            continue;
        }
        if(process.schedule_guest_worker()) {
            if(const auto complete=bounded())return *complete;
            continue;
        }
        if(const auto complete=bounded())return *complete;
        std::this_thread::sleep_until(std::min(deadline,
            std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
    }
    return 0;
}

U32 open_local_pipe(Process& process,const std::u16string& name) {
    const auto access=arg(process,1),share=arg(process,2),creation=arg(process,4);
    const auto flags=arg(process,5),template_file=arg(process,6);
    const auto fail=[&](U32 error){process.set_error(error);return 0xffffffffu;};
    if(creation!=OPEN_EXISTING || share&~7u)return fail(ERROR_INVALID_PARAMETER);
    if(template_file || flags&~FILE_ATTRIBUTE_NORMAL || access&~(GENERIC_READ|GENERIC_WRITE))
        return fail(ERROR_NOT_SUPPORTED);
    if(!access)return fail(ERROR_ACCESS_DENIED);
    const auto inherit=pipe_inherit(process,arg(process,3));
    if(!inherit)return 0xffffffffu;
    const auto found=process.state().pipe_names.find(name);
    const auto host_name=found==process.state().pipe_names.end()?nullptr:found->second.lock();
    if(!host_name)return fail(ERROR_FILE_NOT_FOUND);
    // The extra attribute right is used privately to make every native I/O
    // attempt nonblocking. Guest waits are handled by the bounded scheduler.
    const auto native=::CreateFileW(host_name->c_str(),access|FILE_WRITE_ATTRIBUTES,share,
        nullptr,OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr);
    if(native==INVALID_HANDLE_VALUE)return fail(::GetLastError());
    DWORD mode=PIPE_NOWAIT|PIPE_READMODE_BYTE;
    if(!::SetNamedPipeHandleState(native,&mode,nullptr,nullptr)) {
        const auto error=::GetLastError();
        ::CloseHandle(native);
        return fail(error);
    }
    return add_local_pipe(process,native,(access&GENERIC_READ)!=0,(access&GENERIC_WRITE)!=0,true,*inherit);
}

U32 local_pipe_file_io(Process& process,bool write,U32 handle,U32 pointer,U32 size,U32 transferred,
                       std::shared_ptr<Win32State::PipeEnd> pipe) {
    std::vector<std::uint8_t> bytes(size);
    if(write)process.memory.copy_out(pointer,bytes);
    auto poll=[&process,write,handle,pointer,size,transferred,pipe=std::move(pipe),
               bytes=std::move(bytes),total=U32{}]() mutable -> std::optional<U32> {
        if(local_pipe(process,handle)!=pipe) {
            process.set_error(ERROR_INVALID_HANDLE);
            process.memory.store(transferred,0,32);
            return 0;
        }
        DWORD done=0;
        const auto success=write
            ?::WriteFile(pipe->host.get(),size?bytes.data()+total:nullptr,size-total,&done,nullptr)
            : ::ReadFile(pipe->host.get(),bytes.data(),size,&done,nullptr);
        const auto error=success?ERROR_SUCCESS: ::GetLastError();
        total+=done;
        if(pipe->blocking && ((!write && !success && error==ERROR_NO_DATA) ||
           (write && success && total<size)))return {};
        if(!write && done)process.memory.copy_in(pointer,std::span(bytes.data(),done));
        process.memory.store(transferred,total,32);
        if(!success)process.set_error(error);
        return success?1u:0u;
    };
    return complete_pipe_operation(process,std::move(poll));
}
#endif

U32 create_named_pipe(Process& process) {
#ifdef _WIN32
    const auto fail=[&](U32 error){process.set_error(error);return 0xffffffffu;};
    const auto pointer=arg(process,0),open=arg(process,1),mode=arg(process,2);
    const auto count=arg(process,3),outbound=arg(process,4),inbound=arg(process,5);
    if(!pointer)return fail(ERROR_INVALID_PARAMETER);
    const auto name=guest_text(process,pointer,false,32768);
    if(!is_local_pipe_path(name))return fail(ERROR_INVALID_NAME);
    const auto tail=std::u16string_view(name).substr(local_pipe_prefix.size());
    if(tail.empty() || name.size()>256 || tail.find(u'\\')!=tail.npos)return fail(ERROR_INVALID_NAME);
    constexpr U32 supported_open=3u|FILE_FLAG_FIRST_PIPE_INSTANCE|FILE_FLAG_WRITE_THROUGH;
    constexpr U32 supported_mode=PIPE_NOWAIT|PIPE_READMODE_MESSAGE|PIPE_TYPE_MESSAGE|PIPE_REJECT_REMOTE_CLIENTS;
    const auto direction=open&3u;
    if(!direction || !count || count>PIPE_UNLIMITED_INSTANCES || mode&~supported_mode)
        return fail(ERROR_INVALID_PARAMETER);
    if(open&~supported_open)return fail(ERROR_NOT_SUPPORTED);
    const auto inherit=pipe_inherit(process,arg(process,7));
    if(!inherit)return 0xffffffffu;
    auto& names=process.state().pipe_names;
    std::erase_if(names,[](const auto& entry){return entry.second.expired();});
    const auto existing=names.find(name);
    auto host_name=existing==names.end()?nullptr:existing->second.lock();
    const bool first=!host_name;
    if(first) {
        std::random_device entropy;
        host_name=std::make_shared<std::wstring>(L"\\\\.\\pipe\\Win2Win-");
        for(unsigned part=0;part<4;++part)*host_name+=std::to_wstring(entropy())+L"-";
    }
    const auto native=::CreateNamedPipeW(host_name->c_str(),
        open|(first?FILE_FLAG_FIRST_PIPE_INSTANCE:0u),mode|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,
        count,outbound,inbound,arg(process,6),nullptr);
    if(native==INVALID_HANDLE_VALUE)return fail(::GetLastError());
    const auto token=add_local_pipe(process,native,(direction&PIPE_ACCESS_INBOUND)!=0,
        (direction&PIPE_ACCESS_OUTBOUND)!=0,(mode&PIPE_NOWAIT)==0,*inherit,host_name);
    names.insert_or_assign(name,host_name);
    return token;
#else
    process.set_error(50);
    return 0xffffffffu;
#endif
}

U32 connect_named_pipe(Process& process) {
#ifdef _WIN32
    const auto handle=arg(process,0);
    const auto pipe=local_pipe(process,handle);
    if(!pipe || !pipe->server_name) {
        process.set_error(process.state().files.contains(handle)?ERROR_INVALID_FUNCTION:ERROR_INVALID_HANDLE);
        return 0;
    }
    if(arg(process,1)){process.set_error(ERROR_NOT_SUPPORTED);return 0;}
    return complete_pipe_operation(process,[&process,handle,pipe]() -> std::optional<U32> {
        if(local_pipe(process,handle)!=pipe){process.set_error(ERROR_INVALID_HANDLE);return 0;}
        if(::ConnectNamedPipe(pipe->host.get(),nullptr))return 1;
        const auto error=::GetLastError();
        if(pipe->blocking && error==ERROR_PIPE_LISTENING)return {};
        process.set_error(error);
        return 0;
    });
#else
    process.set_error(50);
    return 0;
#endif
}
