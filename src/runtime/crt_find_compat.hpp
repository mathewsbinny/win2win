
#ifdef _WIN32
namespace crt_find {
constexpr U32 record_size=280, name_offset=20, name_capacity=260;
constexpr U32 failed=UINT32_MAX;

U32 fail(Process& process,int error) {
    crt_stream_error(process,error);
    return failed;
}

int find_error(DWORD error) {
    switch(error) {
    case ERROR_NO_MORE_FILES:
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_FILENAME_EXCED_RANGE:
        return ENOENT;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return ENOMEM;
    default:
        return EINVAL;
    }
}

std::int32_t find_time(Process& process,const FILETIME& value) {
    if(!value.dwLowDateTime && !value.dwHighDateTime)return -1;
    FILETIME local{};
    SYSTEMTIME fields{};
    if(!::FileTimeToLocalFileTime(&value,&local) || !::FileTimeToSystemTime(&local,&fields)) {
        crt_stream_error(process,EINVAL);
        return -1;
    }

    const auto normalize=crt_calendar::local_backend().mktime64;
    if(!normalize)throw GuestFault(FaultKind::unsupported,process.cpu.eip,
        "Windows legacy CRT file timestamp conversion unavailable");
    std::tm date{};
    date.tm_sec=fields.wSecond;
    date.tm_min=fields.wMinute;
    date.tm_hour=fields.wHour;
    date.tm_mday=fields.wDay;
    date.tm_mon=fields.wMonth-1;
    date.tm_year=fields.wYear-1900;
    date.tm_isdst=-1;
    return crt_file_time32(process,normalize(&date),fields.wYear);
}

void write_record(Process& process,U32 output,const WIN32_FIND_DATAW& entry) {
    std::array<std::uint8_t,name_capacity> name{};
    BOOL substituted=FALSE;
    const auto length=::WideCharToMultiByte(1252,WC_NO_BEST_FIT_CHARS,entry.cFileName,-1,
        reinterpret_cast<char*>(name.data()),int(name.size()),nullptr,&substituted);
    if(!length || substituted)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT find name outside guest CP1252 repertoire");

    const auto creation=find_time(process,entry.ftCreationTime);
    const auto access=find_time(process,entry.ftLastAccessTime);
    const auto write=find_time(process,entry.ftLastWriteTime);
    process.memory.store(output,entry.dwFileAttributes&~FILE_ATTRIBUTE_NORMAL,32);
    process.memory.store(output+4,U32(creation),32);
    process.memory.store(output+8,U32(access),32);
    process.memory.store(output+12,U32(write),32);
    process.memory.store(output+16,entry.nFileSizeLow,32);
    // VC80 copies through the name terminator, leaving the rest of the
    // caller's 260-byte name buffer intact.
    process.memory.copy_in(output+name_offset,std::span(name).first(std::size_t(length)));
}

U32 find_first(Process& process) {
    const auto pattern=arg(process,0), output=arg(process,1);
    if(!pattern || !output) {
        (void)crt_invalid_parameter(process,EINVAL);
        return failed;
    }
    auto name=guest_text(process,pattern,false,32768);
    if(name.empty())return fail(process,ENOENT);
    const auto last_separator=name.find_last_of(u"/\\");
    const auto leaf=last_separator==std::u16string::npos?0:last_separator+1;
    if(leaf==name.size())return fail(process,EINVAL);
    if(name.size()-leaf>255)return fail(process,ENOENT);

    std::filesystem::path path;
    try {
        path=resolve_guest_path(process,std::move(name));
    } catch(const std::filesystem::filesystem_error& error) {
        return fail(process,find_error(DWORD(error.code().value())));
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::unsupported)throw;
        return fail(process,EACCES);
    }

    process.memory.check(output,record_size,Memory::Write);
    WIN32_FIND_DATAW data{};
    const auto handle=::FindFirstFileW(path.c_str(),&data);
    if(handle==INVALID_HANDLE_VALUE)return fail(process,find_error(::GetLastError()));

    std::unique_ptr<void,decltype(&::FindClose)> native(handle,::FindClose);
    write_record(process,output,data);
    auto state=std::make_shared<Win32State::Find>();
    state->native=reinterpret_cast<std::uintptr_t>(handle);
    // Keep the native search owned even when allocating a guest token fails.
    state->close=[handle]{::FindClose(handle);};
    native.release();
    const auto token=process.state().next_handle;
    process.state().crt_finds.emplace(token,std::move(state));
    process.state().next_handle+=16;
    return token;
}

U32 find_next(Process& process) {
    const auto handle=process.state().crt_finds.find(arg(process,0));
    const auto output=arg(process,1);
    if(handle==process.state().crt_finds.end() || !output) {
        (void)crt_invalid_parameter(process,EINVAL);
        return failed;
    }
    process.memory.check(output,record_size,Memory::Write);
    WIN32_FIND_DATAW data{};
    if(!::FindNextFileW(reinterpret_cast<HANDLE>(handle->second->native),&data))
        return fail(process,find_error(::GetLastError()));
    write_record(process,output,data);
    return 0;
}

U32 find_close(Process& process) {
    if(!process.state().crt_finds.erase(arg(process,0)))return fail(process,EINVAL);
    return 0;
}

void install(Process& process) {
    process.register_api("msvcr80.dll","_findfirst32",2,find_first,true);
    process.register_api("msvcr80.dll","_findnext32",2,find_next,true);
    process.register_api("msvcr80.dll","_findclose",1,find_close,true);
}
}
#endif
