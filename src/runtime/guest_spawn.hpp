namespace {
#ifdef _WIN32
struct SpawnHandle {
    HANDLE value{};
    explicit SpawnHandle(HANDLE handle):value(handle){}
    SpawnHandle(const SpawnHandle&)=delete;
    SpawnHandle& operator=(const SpawnHandle&)=delete;
    ~SpawnHandle(){if(value && value!=INVALID_HANDLE_VALUE)::CloseHandle(value);}
    HANDLE release(){return std::exchange(value,nullptr);}
};

struct SpawnProcess {
    SpawnHandle handle;
    ~SpawnProcess() {
        if(handle.value && ::WaitForSingleObject(handle.value,0)!=WAIT_OBJECT_0 && ::TerminateProcess(handle.value,2))
            ::WaitForSingleObject(handle.value,100);
    }
};

std::wstring host_argument(std::wstring_view argument) {
    std::wstring result(1,L'"');
    std::size_t slashes{};
    for(const auto ch:argument) {
        if(ch==L'\\') {
            ++slashes;
            continue;
        }
        result.append(ch==L'"'?slashes*2+1:slashes,L'\\');
        slashes=0;
        result.push_back(ch);
    }
    result.append(slashes*2,L'\\');
    result.push_back(L'"');
    return result;
}

std::vector<std::uint8_t> read_spawn_image(HANDLE handle) {
    constexpr LONGLONG max_size=256ll*1024*1024;
    LARGE_INTEGER length{};
    if(handle==INVALID_HANDLE_VALUE || ::GetFileType(handle)!=FILE_TYPE_DISK ||
       !::GetFileSizeEx(handle,&length) || length.QuadPart<64 || length.QuadPart>max_size)return {};
    std::vector<std::uint8_t> bytes(std::size_t(length.QuadPart),0);
    DWORD read{};
    if(!::ReadFile(handle,bytes.data(),DWORD(bytes.size()),&read,nullptr) || read!=bytes.size())return {};
    return bytes;
}

bool spawn_pe_machine(std::span<const std::uint8_t> image,U32 machine,U32 magic) {
    if(image.size()<64 || image[0]!='M' || image[1]!='Z')return false;
    DWORD pe{},signature{};
    WORD type{},layout{};
    std::memcpy(&pe,image.data()+0x3c,sizeof(pe));
    if(pe>image.size() || image.size()-pe<26)return false;
    std::memcpy(&signature,image.data()+pe,sizeof(signature));
    std::memcpy(&type,image.data()+pe+4,sizeof(type));
    std::memcpy(&layout,image.data()+pe+24,sizeof(layout));
    return signature==IMAGE_NT_SIGNATURE && type==machine && layout==magic;
}

U32 launch_guest_program(const Process& process,const std::filesystem::path& image,
                         const std::filesystem::path& configured_runner,std::string_view guest_line,
                         HANDLE& output,std::span<HANDLE> streams={}) {
    std::error_code error;
    const auto runner=std::filesystem::canonical(configured_runner,error);
    if(error || !runner.is_absolute())return ENOENT;
    const auto& root=process.options.data_root;
    if(std::mismatch(root.begin(),root.end(),runner.begin(),runner.end()).first==root.end())
        return EACCES;

    // Keep the files open without sharing write/delete access through launch.
    const SpawnHandle original(::CreateFileW(image.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
    const SpawnHandle compiled(::CreateFileW(runner.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
    if(original.value==INVALID_HANDLE_VALUE || compiled.value==INVALID_HANDLE_VALUE)return ENOENT;
    const auto pe32=read_spawn_image(original.value);
    const auto pe64=read_spawn_image(compiled.value);
    if(!spawn_pe_machine(pe32,0x14c,0x10b) || !spawn_pe_machine(pe64,0x8664,0x20b))return ENOEXEC;
    auto fingerprint=sha256(pe32);
    fingerprint.push_back('\0');
    if(std::search(pe64.begin(),pe64.end(),fingerprint.begin(),fingerprint.end())==pe64.end())return ENOEXEC;

    const std::wstring guest(guest_line.begin(),guest_line.end());
    auto command=host_argument(runner.native())+L" "+host_argument(image.native())+
                 L" --root "+host_argument(root.native())+L" --command-line "+host_argument(guest)+L" --full-exit-code";
    if(process.options.allow_file_write)command+=L" --allow-write";
    if(!process.options.profile_root.empty())
        command+=L" --profile-root "+host_argument(process.options.profile_root.native());
    if(process.options.guest_processor_count!=1)
        command+=L" --guest-processor-count "+std::to_wstring(process.options.guest_processor_count);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb=sizeof(STARTUPINFOW);
    struct Attributes {
        std::vector<std::uint8_t> bytes;
        PPROC_THREAD_ATTRIBUTE_LIST value{};
        ~Attributes(){if(value)::DeleteProcThreadAttributeList(value);}
    } attributes;
    DWORD flags=CREATE_NO_WINDOW;
    if(!streams.empty()) {
        if(streams.size()!=3)return EINVAL;
        SIZE_T size{};
        ::InitializeProcThreadAttributeList(nullptr,1,0,&size);
        if(!size)return EACCES;
        attributes.bytes.resize(size);
        const auto buffer=reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(attributes.bytes.data());
        if(!::InitializeProcThreadAttributeList(buffer,1,0,&size))return EACCES;
        attributes.value=buffer;
        if(!::UpdateProcThreadAttribute(buffer,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       streams.data(),streams.size_bytes(),nullptr,nullptr))return EACCES;
        startup.StartupInfo.cb=sizeof(startup);
        startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput=streams[0];
        startup.StartupInfo.hStdOutput=streams[1];
        startup.StartupInfo.hStdError=streams[2];
        startup.lpAttributeList=buffer;
        flags|=EXTENDED_STARTUPINFO_PRESENT;
        command+=L" --quiet-report";
    }
    PROCESS_INFORMATION child{};
    if(!::CreateProcessW(runner.c_str(),command.data(),nullptr,nullptr,!streams.empty(),flags,
                         nullptr,root.c_str(),&startup.StartupInfo,&child))return EACCES;
    const SpawnHandle thread(child.hThread);
    output=child.hProcess;
    return 0;
}

U32 wait_guest_program(Process& process,HANDLE program,U32& exit_code) {
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(process.options.wait_budget_ms);
    for(;;) {
        const auto status=::WaitForSingleObject(program,0);
        if(status==WAIT_OBJECT_0) {
            DWORD code{};
            if(!::GetExitCodeProcess(program,&code))return EACCES;
            exit_code=code;
            return 0;
        }
        if(status==WAIT_FAILED || process.exited() || std::chrono::steady_clock::now()>=deadline)
            return EAGAIN;
        if(!process.schedule_guest_worker())std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

U32 crt_spawn_wait(Process& process,const std::filesystem::path& image,const std::filesystem::path& configured_runner,
                   std::string_view guest_line) {
    const auto fail=[&](U32 error){process.memory.store(process.guest_errno_address(),error,32);return 0xffffffffu;};
    SpawnProcess program{SpawnHandle(nullptr)};
    if(const auto error=launch_guest_program(process,image,configured_runner,guest_line,program.handle.value))
        return fail(error);
    U32 code{};
    if(const auto error=wait_guest_program(process,program.handle.value,code))return fail(error);
    return code;
}
#endif

U32 crt_spawnv(Process& process) {
    const auto fail=[&](U32 error){process.memory.store(process.guest_errno_address(),error,32);return 0xffffffffu;};
    const auto mode=process.argument(0),name=process.argument(1),argv=process.argument(2);
    if(mode || !name || !argv)return fail(EINVAL);
#ifdef _WIN32
    if(process.options.guest_child_runners.empty())return fail(ENOENT);
    constexpr std::size_t max_line=1023;
    std::filesystem::path image,runner;
    std::string line;
    try {
        const auto requested=resolve_guest_path(process,guest_ansi_to_wide(process.read_string(name,32768)));
        for(const auto& [child,configured]:process.options.guest_child_runners) {
            if(resolve_guest_path(process,child.u16string())==requested) {
                image=requested;
                runner=configured;
                break;
            }
        }
    } catch(const GuestFault&) {
        return fail(ENOENT);
    }
    if(runner.empty())return fail(ENOENT);
    try {
        bool terminated=false;
        for(U32 index=0;index<=max_line;++index) {
            const auto at=std::uint64_t(argv)+index*sizeof(U32);
            if(at>UINT32_MAX)return fail(EINVAL);
            const auto pointer=process.memory.load(U32(at),32);
            if(!pointer) {
                if(!index)return fail(EINVAL);
                terminated=true;
                break;
            }
            if(index)line.push_back(' ');
            for(U32 offset=0;;++offset) {
                if(std::uint64_t(pointer)+offset>UINT32_MAX)return fail(EINVAL);
                const auto c=process.memory.load(pointer+offset,8);
                if(!c)break;
                if(c>=128)return fail(EINVAL);
                if(line.size()>=max_line)return fail(E2BIG);
                line.push_back(char(c));
            }
            if(line.size()>max_line)return fail(E2BIG);
            if(!index && line.empty())return fail(EINVAL);
        }
        if(!terminated)return fail(E2BIG);
    } catch(const GuestFault&) {
        return fail(EINVAL);
    }
    return crt_spawn_wait(process,image,runner,line);
#else
    return fail(ENOENT);
#endif
}
}
