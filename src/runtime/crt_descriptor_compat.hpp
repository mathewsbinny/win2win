
#ifdef _WIN32
class LegacyCrtDescriptors {
    HMODULE module_=::LoadLibraryExW(L"msvcrt.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);

    template<class Function> Function load(const char* name) const {
        return module_?reinterpret_cast<Function>(::GetProcAddress(module_,name)):nullptr;
    }

public:
    using Open=int (__cdecl*)(const wchar_t*,int,...);
    using Close=int (__cdecl*)(int);
    using Errno=int* (__cdecl*)();
    const Open open=load<Open>("_wopen");
    const Close close=load<Close>("_close");
    const Errno errno_address=load<Errno>("_errno");

    ~LegacyCrtDescriptors() {
        if(module_)::FreeLibrary(module_);
    }
};

const LegacyCrtDescriptors& legacy_crt_descriptors() {
    static const LegacyCrtDescriptors backend;
    return backend;
}

U32 crt_open_descriptor(Process& process,bool wide) {
    const auto pointer=arg(process,0);
    constexpr U32 translation=_O_TEXT|_O_BINARY|_O_WTEXT|_O_U16TEXT|_O_U8TEXT;
    constexpr U32 recognized=3u|translation|_O_APPEND|_O_RANDOM|_O_SEQUENTIAL|
        _O_TEMPORARY|_O_NOINHERIT|_O_CREAT|_O_TRUNC|_O_EXCL|_O_SHORT_LIVED;
    auto flags=arg(process,1)&recognized;
    if(!pointer || (flags&3u)==3) {
        (void)crt_invalid_parameter(process,EINVAL);
        return UINT32_MAX;
    }
    auto name=guest_text(process,pointer,wide,32768);
    if(name.empty())return crt_path_status(process,ENOENT);
    const bool changes_file=(flags&3u) || (flags&(_O_CREAT|_O_TRUNC|_O_TEMPORARY));
    // Write permission is checked below once the guest path is resolved.

    std::filesystem::path path;
    try {
        path=resolve_guest_path(process,std::move(name));
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::unsupported)throw;
        return crt_path_status(process,EACCES);
    } catch(const std::filesystem::filesystem_error&) {
        return crt_path_status(process,EACCES);
    }
    if(changes_file && !guest_path_writable(process,path))return crt_path_status(process,EACCES);
    if(is_guest_root_path(process,path))return crt_path_status(process,EACCES);

    const auto& native=legacy_crt_descriptors();
    if(!native.open || !native.close || !native.errno_address)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows legacy CRT descriptor I/O unavailable");
    const auto fd=crt_next_descriptor(process);
    if(fd==UINT32_MAX)return crt_path_status(process,EMFILE);
    auto& descriptors=process.state().crt_descriptors;
    const int mode=flags&_O_CREAT?int(arg(process,2)):0;
    if(!(flags&translation)) {
        const auto fmode=process.state().crt_fmode;
        if(fmode && process.memory.load(fmode,32)==_O_BINARY)flags|=_O_BINARY;
    }
    // Host child processes must never inherit a guest's native descriptors.
    flags|=_O_NOINHERIT;
    auto slot=descriptors.try_emplace(fd).first;
    int& host_errno=*native.errno_address();
    const int saved_errno=host_errno;
    host_errno=0;
    const int result=native.open(path.c_str(),int(flags),mode);
    const int error=host_errno;
    host_errno=saved_errno;
    if(result<0) {
        descriptors.erase(slot);
        return crt_path_status(process,error?error:EACCES);
    }
    slot->second.host=result;
    slot->second.close=native.close;
    crt_stream_error(process,error);
    return fd;
}

int crt_discard_host_stream(Win32State::CrtStream& entry) {
    if(entry.pinned) {
        // Startup streams borrow their host counterpart. Logical guest
        // close cannot invalidate the host's input or report output.
        (void)entry.stream.release();
        return 0;
    }
    // _close acts below stdio and does not flush a FILE's buffered bytes.
    // Replace the FILE-owned descriptor with NUL before freeing the FILE so
    // that fclose can dispose of the host buffer without touching the file.
    const int saved_errno=errno;
    const int sink=::_wopen(L"NUL",_O_RDWR|_O_BINARY|_O_NOINHERIT);
    if(sink<0) {
        const int error=errno;
        errno=saved_errno;
        return error;
    }
    const int status=::_dup2(sink,::_fileno(entry.stream.get()));
    const int error=errno;
    ::_close(sink);
    if(!status)entry.stream.reset();
    errno=saved_errno;
    return status?(error?error:EBADF):0;
}

U32 crt_close_descriptor(Process& process) {
    const auto fd=arg(process,0);
    auto& state=process.state();
    const auto found=state.crt_descriptors.find(fd);
    if(found==state.crt_descriptors.end()) {
        (void)crt_invalid_parameter(process,EBADF);
        return UINT32_MAX;
    }
    auto& descriptor=found->second;
    if(descriptor.stream) {
        auto& stream=state.crt_streams.at(descriptor.stream);
        if(const int error=crt_discard_host_stream(stream))return crt_path_status(process,error);
        state.crt_pipe_children.erase(descriptor.stream);
        stream.descriptor=UINT32_MAX;
        stream.detached=true;
        stream.write=false;
        // The guest FILE remains allocated. Its _file field still contains
        // the closed descriptor until the caller retires the FILE.
        state.crt_descriptors.erase(found);
        return 0;
    }

    const auto& backend=legacy_crt_descriptors();
    int& host_errno=*backend.errno_address();
    const int saved_errno=host_errno;
    host_errno=0;
    const int status=descriptor.close(std::exchange(descriptor.host,-1));
    const int error=host_errno;
    host_errno=saved_errno;
    state.crt_descriptors.erase(found);
    return status?crt_path_status(process,error?error:EBADF):0;
}

void install_crt_descriptor_apis(Process& p) {
    p.register_api("msvcr80.dll","_open",2,[](auto& q){return crt_open_descriptor(q,false);},true);
    p.register_api("msvcr80.dll","_wopen",2,[](auto& q){return crt_open_descriptor(q,true);},true);
    p.register_api("msvcr80.dll","_close",1,crt_close_descriptor,true);
}
#endif
