#ifdef _WIN32
struct CrtPipeChild {
    SpawnProcess process{SpawnHandle(nullptr)};
    PTP_TIMER timer{};
    std::atomic_bool timed_out{};

    static void CALLBACK expire(PTP_CALLBACK_INSTANCE,void* context,PTP_TIMER) {
        auto& child=*static_cast<CrtPipeChild*>(context);
        if(::WaitForSingleObject(child.process.handle.value,0)==WAIT_TIMEOUT) {
            child.timed_out=true;
            ::TerminateProcess(child.process.handle.value,2);
        }
    }

    bool set_deadline(U32 milliseconds) {
        timer=::CreateThreadpoolTimer(expire,this,nullptr);
        if(!timer)return false;
        const auto relative=std::uint64_t(-std::int64_t(milliseconds)*10000);
        FILETIME due{DWORD(relative),DWORD(relative>>32)};
        ::SetThreadpoolTimer(timer,&due,0,0);
        return true;
    }

    ~CrtPipeChild() {
        if(timer) {
            ::SetThreadpoolTimer(timer,nullptr,0,0);
            ::WaitForThreadpoolTimerCallbacks(timer,TRUE);
            ::CloseThreadpoolTimer(timer);
        }
    }
};
#endif

namespace {
U32 crt_popen(Process& process) {
    const auto fail=[&](int error){crt_stream_error(process,error);return 0u;};
    const auto command_token=process.argument(0),mode_token=process.argument(1);
    if(!command_token || !mode_token)return fail(EINVAL);
#ifdef _WIN32
    if(!process.options.guest_command_processor)return fail(ENOENT);
    std::string mode;
    try {mode=process.read_string(mode_token,16);}
    catch(const GuestFault&) {return fail(EINVAL);}
    if(mode.empty() || (mode[0]!='r' && mode[0]!='w') || mode.size()>2 ||
       (mode.size()==2 && mode[1]!='b' && mode[1]!='t'))return fail(EINVAL);
    const bool write=mode[0]=='w';
    if(mode.size()==1) {
        const auto fmode=process.state().crt_fmode;
        mode.push_back(fmode && process.memory.load(fmode,32)==0x8000?'b':'t');
    }
    std::string command;
    try {command=process.read_string(command_token,1024);}
    catch(const GuestFault&) {return fail(E2BIG);}
    if(std::any_of(command.begin(),command.end(),[](unsigned char c){return c>=128;}))return fail(EINVAL);
    const auto fd=crt_next_descriptor(process);
    if(fd==UINT32_MAX || process.state().crt_pipe_children.size()>=32)return fail(EMFILE);

    const auto& [relative_image,runner]=*process.options.guest_command_processor;
    const auto image=resolve_guest_path(process,relative_image.u16string());
    const auto line='"'+image.filename().string()+"\" /c "+command;
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES),nullptr,TRUE};
    HANDLE input{},output{};
    if(!::CreatePipe(&input,&output,&security,0))return fail(EMFILE);
    SpawnHandle read_pipe(input),write_pipe(output);
    auto& parent=write?write_pipe:read_pipe;
    auto& pipe=write?read_pipe:write_pipe;
    if(!::SetHandleInformation(parent.value,HANDLE_FLAG_INHERIT,0))return fail(EACCES);
    const SpawnHandle null_in(::CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,
                                          &security,OPEN_EXISTING,0,nullptr));
    const SpawnHandle null_out(::CreateFileW(L"NUL",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,
                                           &security,OPEN_EXISTING,0,nullptr));
    const SpawnHandle null_err(::CreateFileW(L"NUL",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,
                                           &security,OPEN_EXISTING,0,nullptr));
    if(null_in.value==INVALID_HANDLE_VALUE || null_out.value==INVALID_HANDLE_VALUE ||
       null_err.value==INVALID_HANDLE_VALUE)return fail(EACCES);
    std::array<HANDLE,3> streams{write?pipe.value:null_in.value,write?null_out.value:pipe.value,null_err.value};

    const auto descriptor=::_open_osfhandle(reinterpret_cast<std::intptr_t>(parent.value),
        (write?_O_WRONLY:_O_RDONLY)|(mode[1]=='b'?_O_BINARY:_O_TEXT)|_O_NOINHERIT);
    if(descriptor<0)return fail(errno);
    (void)parent.release();
    Win32State::CrtStream::HostFile stream(::_fdopen(descriptor,mode.c_str()),&std::fclose);
    if(!stream) {
        const auto error=errno;
        ::_close(descriptor);
        return fail(error);
    }
    const auto child=std::make_shared<CrtPipeChild>();
    if(const auto error=launch_guest_program(process,image,runner,line,child->process.handle.value,streams))
        return fail(int(error));
    if(!child->set_deadline(process.options.wait_budget_ms))return fail(EAGAIN);
    const auto token=crt_adopt_host_stream(process,std::move(stream),write?crt_file_write:crt_file_read,write,fd);
    if(!token)return 0;
    try {
        process.state().crt_pipe_children.emplace(token,child);
    } catch(...) {
        (void)crt_close_host_stream(process,token,process.state().crt_streams.at(token));
        throw;
    }
    return token;
#else
    return fail(ENOENT);
#endif
}

U32 crt_pclose(Process& process) {
    const auto fail=[&](int error){crt_stream_error(process,error);return 0xffffffffu;};
    const auto token=process.argument(0);
    if(!token)return fail(EINVAL);
#ifdef _WIN32
    auto& state=process.state();
    auto child=state.crt_pipe_children.extract(token);
    if(child.empty())return fail(ECHILD);
    const auto closed=crt_close_host_stream(process,token,state.crt_streams.at(token));
    U32 code{};
    if(const auto error=wait_guest_program(process,child.mapped()->process.handle.value,code))return fail(int(error));
    if(child.mapped()->timed_out)return fail(EAGAIN);
    return closed?0xffffffffu:code;
#else
    return fail(ECHILD);
#endif
}
}
