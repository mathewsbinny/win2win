
#ifdef _WIN32
// Path-based VC80 calls share Win2Win's virtual working directory and file policy.
class LegacyCrtPaths {
    HMODULE module_ = ::LoadLibraryExW(L"msvcrt.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);

    template<class Function>
    Function locate(const char* name) const {
        return module_?reinterpret_cast<Function>(::GetProcAddress(module_,name)):nullptr;
    }

public:
    using Path = int (__cdecl*)(const wchar_t*);
    using PathMode = int (__cdecl*)(const wchar_t*,int);
    using Paths = int (__cdecl*)(const wchar_t*,const wchar_t*);
    using Errno = int* (__cdecl*)();
    using Stat = int (__cdecl*)(const wchar_t*,struct _stat64i32*);

    const PathMode access = locate<PathMode>("_waccess");
    const PathMode chmod = locate<PathMode>("_wchmod");
    const Path mkdir = locate<Path>("_wmkdir");
    const Path unlink = locate<Path>("_wunlink");
    const Paths rename = locate<Paths>("_wrename");
    const Errno errno_address = locate<Errno>("_errno");
    const Stat stat = locate<Stat>("_wstat");

    ~LegacyCrtPaths() {
        if(module_)::FreeLibrary(module_);
    }
};

enum class CrtPathOperation { access, chmod, mkdir, unlink, rename };

U32 crt_path_status(Process& process,int error) {
    crt_stream_error(process,error);
    return error?UINT32_MAX:0;
}

bool crt_path_shared_for_delete(Process& process,const std::filesystem::path& path) {
    const auto& files=process.state().files;
    return std::none_of(files.begin(),files.end(),[&](const auto& entry) {
        return entry.second.path==path && !(entry.second.share&4);
    });
}

U32 crt_path_operation(Process& process,CrtPathOperation operation,bool unicode) {
    const auto input=arg(process,0);
    const bool access=operation==CrtPathOperation::access;
    const bool chmod=operation==CrtPathOperation::chmod;
    const bool rename=operation==CrtPathOperation::rename;
    const auto extra=(access || chmod || rename)?arg(process,1):0;
    if((access && (!input || (extra&~6u))) || (chmod && !input)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return UINT32_MAX;
    }
    if(!input || (rename && !extra))return crt_path_status(process,ENOENT);

    const auto resolve=[&](U32 address) -> std::filesystem::path {
        auto name=guest_text(process,address,unicode,32768);
        if(name.empty())return {};
        return resolve_guest_path(process,std::move(name));
    };
    std::filesystem::path path,destination;
    try {
        path=resolve(input);
        if(rename)destination=resolve(extra);
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::unsupported)throw;
        return crt_path_status(process,EACCES);
    } catch(const std::filesystem::filesystem_error&) {
        return crt_path_status(process,EACCES);
    }
    if(path.empty() || (rename && destination.empty()))return crt_path_status(process,ENOENT);
    if(!access && (!guest_path_writable(process,path) || (rename && !guest_path_writable(process,destination))))
        return crt_path_status(process,EACCES);
    if(!access && (is_guest_root_path(process,path) || (rename && is_guest_root_path(process,destination))))
        return crt_path_status(process,operation==CrtPathOperation::mkdir?EEXIST:EACCES);
    if((rename || operation==CrtPathOperation::unlink) && !crt_path_shared_for_delete(process,path))
        return crt_path_status(process,EACCES);
    if(rename && !crt_path_shared_for_delete(process,destination))
        return crt_path_status(process,EACCES);

    static const LegacyCrtPaths legacy;
    const auto invoke=[&](auto function,auto&&... arguments) {
        if(!function || !legacy.errno_address)throw GuestFault(FaultKind::unsupported,process.cpu.eip,
            "Windows legacy CRT path operation unavailable");
        int& host_errno=*legacy.errno_address();
        const auto previous=host_errno;
        const auto result=function(arguments...);
        const auto failure=host_errno;
        host_errno=previous;
        return result?crt_path_status(process,failure?failure:EACCES):0;
    };
    switch(operation) {
        case CrtPathOperation::access: return invoke(legacy.access,path.c_str(),int(extra));
        case CrtPathOperation::chmod: return invoke(legacy.chmod,path.c_str(),int(extra));
        case CrtPathOperation::mkdir: return invoke(legacy.mkdir,path.c_str());
        case CrtPathOperation::unlink: return invoke(legacy.unlink,path.c_str());
        case CrtPathOperation::rename: return invoke(legacy.rename,path.c_str(),destination.c_str());
    }
    throw std::logic_error("unknown CRT path operation");
}

std::optional<std::u16string> crt_full_guest_path(std::u16string name) {
    std::replace(name.begin(),name.end(),u'/',u'\\');
    if(name.starts_with(u"\\\\"))return {};
    if(name.size()>=2 && name[1]==u':') {
        if(name[0]!=u'C' && name[0]!=u'c')return {};
        if(name.size()<3 || name[2]!=u'\\') {
            name.erase(0,2);
            name=std::u16string(guest_working_directory)+u'\\'+name;
        }
    } else if(name.starts_with(u'\\')) {
        name=u"C:"+name;
    } else {
        name=std::u16string(guest_working_directory)+u'\\'+name;
    }
    if(name.find(u':',2)!=std::u16string::npos)return {};

    const std::wstring absolute(name.begin(),name.end());
    const DWORD size=::GetFullPathNameW(absolute.c_str(),0,nullptr,nullptr);
    if(!size || size>32768)return {};
    std::wstring result(size,L'\0');
    const DWORD length=::GetFullPathNameW(absolute.c_str(),size,result.data(),nullptr);
    if(!length || length>=size)return {};
    result.resize(length);

    // Do not expose paths outside the guest working tree. GetFullPathNameW
    // was given an absolute virtual path, so it never needs the host CWD.
    const std::wstring root(guest_working_directory.begin(),guest_working_directory.end());
    const auto root_length=int(root.size());
    if(length<U32(root_length) ||
       ::CompareStringOrdinal(result.c_str(),root_length,root.c_str(),root_length,TRUE)!=CSTR_EQUAL ||
       (length>U32(root_length) && result[root_length]!=L'\\'))return {};
    return std::u16string(result.begin(),result.end());
}

U32 crt_current_full_path(Process& process,bool full) {
    auto output=arg(process,0);
    const auto capacity=arg(process,full?2:1);
    const auto input=full?arg(process,1):0;
    const auto name=input?guest_text(process,input,false,32768):std::u16string{};
    const bool current=name.empty();
    if(output && (!capacity || (!full && capacity>INT32_MAX))) {
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    const auto path=current?std::optional(std::u16string(guest_working_directory)):
                            crt_full_guest_path(name);
    if(!path) {
        crt_stream_error(process,EACCES);
        return 0;
    }
    const auto ansi=environment_narrow(*path,1252);
    const auto required=U32(ansi.size()+1);
    if(output && capacity<required) {
        if(current)process.memory.store(output,0,8);
        crt_stream_error(process,ERANGE);
        return 0;
    }
    if(!output) {
        // With an allocated buffer, _getcwd honors a positive minimum size
        // while _fullpath ignores the supplied buffer capacity.
        const auto minimum=!full && capacity<=INT32_MAX?capacity:0;
        output=crt_allocate(process,std::max(required,minimum));
        if(!output) {
            crt_stream_error(process,ENOMEM);
            return 0;
        }
    }
    copy_path_result(process,std::string_view(ansi),output,required);
    return output;
}

std::int32_t crt_file_time32(Process& process,std::int64_t value,unsigned local_year) {
    // VC80 checks the local calendar year before storing the low 32 bits of
    // the timestamp. January 2038 instants can therefore wrap at INT32_MAX.
    if(value>=0 && local_year>=1970 && local_year<=2038)
        return std::bit_cast<std::int32_t>(U32(value));
    crt_stream_error(process,EINVAL);
    return -1;
}

std::int32_t crt_stat_time32(Process& process,std::int64_t value) {
    using namespace std::chrono;
    constexpr auto unix_epoch=sys_days{year{1970}/1/1};
    constexpr auto filetime_epoch=sys_days{year{1601}/1/1};
    constexpr auto epoch_offset=duration_cast<seconds>(unix_epoch-filetime_epoch).count();
    constexpr std::uint64_t ticks_per_second=10000000;
    if(value<0)return crt_file_time32(process,value,0);
    const auto ticks=std::uint64_t(value+epoch_offset)*ticks_per_second;
    const FILETIME file_time{DWORD(ticks),DWORD(ticks>>32)};
    FILETIME local{};
    SYSTEMTIME fields{};
    if(::FileTimeToLocalFileTime(&file_time,&local))::FileTimeToSystemTime(&local,&fields);
    return crt_file_time32(process,value,fields.wYear);
}

U32 crt_stat32(Process& process,bool unicode) {
    const auto input=arg(process,0), output=arg(process,1);
    if(!input || !output) {
        (void)crt_invalid_parameter(process,EINVAL);
        return UINT32_MAX;
    }

    auto name=guest_text(process,input,unicode,32768);
    std::replace(name.begin(),name.end(),u'\\',u'/');
    if(name.empty() || name==u"C:" || name==u"c:" || name.find_first_of(u"*?")!=std::u16string::npos)
        return crt_path_status(process,ENOENT);

    const auto normalized=std::filesystem::path(name).lexically_normal();
    const auto drive=normalized.root_name().native();
    const bool drive_root=!name.starts_with(u"//") && normalized.has_root_directory() &&
        !normalized.has_relative_path() && (drive.empty() || drive==L"C:" || drive==L"c:");
    struct _stat64i32 info{};
    if(drive_root) {
        // The legacy CRT synthesizes metadata for a drive root. Keep this
        // independent of the host data directory's position or permissions.
        std::tm date{};
        date.tm_year=80;
        date.tm_mday=1;
        date.tm_isdst=-1;
        info.st_atime=info.st_mtime=info.st_ctime=std::mktime(&date);
        info.st_mode=_S_IFDIR|0777;
        info.st_nlink=1;
    } else {
        if(name.ends_with(u'/'))return crt_path_status(process,ENOENT);
        std::filesystem::path path;
        try {
            path=resolve_guest_path(process,std::move(name));
        } catch(const GuestFault& fault) {
            if(fault.kind!=FaultKind::unsupported)throw;
            return crt_path_status(process,EACCES);
        } catch(const std::filesystem::filesystem_error&) {
            return crt_path_status(process,EACCES);
        }

        static const LegacyCrtPaths legacy;
        if(!legacy.stat || !legacy.errno_address)throw GuestFault(FaultKind::unsupported,process.cpu.eip,
            "Windows legacy CRT stat unavailable");
        int& host_errno=*legacy.errno_address();
        const int previous=host_errno;
        host_errno=0;
        const int status=legacy.stat(path.c_str(),&info);
        const int failure=host_errno;
        host_errno=previous;
        if(status)return crt_path_status(process,failure?failure:ENOENT);
    }

    constexpr U32 stat_size=36, guest_drive=2;
    auto& memory=process.memory;
    memory.check(output,stat_size,Memory::Write);
    memory.store(output,guest_drive,32);
    memory.store(output+4,info.st_ino,16);
    memory.store(output+6,info.st_mode,16);
    memory.store(output+8,U32(info.st_nlink),16);
    memory.store(output+10,U32(info.st_uid),16);
    memory.store(output+12,U32(info.st_gid),16);
    // VC80 leaves the two padding bytes at offset 14 untouched.
    memory.store(output+16,guest_drive,32);
    memory.store(output+20,(info.st_mode&_S_IFMT)==_S_IFDIR?0:U32(info.st_size),32);
    memory.store(output+24,U32(crt_stat_time32(process,info.st_atime)),32);
    memory.store(output+28,U32(crt_stat_time32(process,info.st_mtime)),32);
    memory.store(output+32,U32(crt_stat_time32(process,info.st_ctime)),32);
    return 0;
}


void install_crt_path_apis(Process& p) {
    const auto add=[&](const char* name,unsigned arguments,CrtPathOperation operation,bool unicode) {
        p.register_api("msvcr80.dll",name,arguments,[operation,unicode](auto& process) {
            return crt_path_operation(process,operation,unicode);
        },true);
    };
    add("_access",2,CrtPathOperation::access,false);
    add("_waccess",2,CrtPathOperation::access,true);
    add("_chmod",2,CrtPathOperation::chmod,false);
    add("_mkdir",1,CrtPathOperation::mkdir,false);
    add("_unlink",1,CrtPathOperation::unlink,false);
    add("_wunlink",1,CrtPathOperation::unlink,true);
    add("remove",1,CrtPathOperation::unlink,false);
    add("_wremove",1,CrtPathOperation::unlink,true);
    add("rename",2,CrtPathOperation::rename,false);
    add("_wrename",2,CrtPathOperation::rename,true);
    p.register_api("msvcr80.dll","_getcwd",2,[](auto& q){return crt_current_full_path(q,false);},true);
    p.register_api("msvcr80.dll","_fullpath",3,[](auto& q){return crt_current_full_path(q,true);},true);
    p.register_api("msvcr80.dll","_stat32",2,[](auto& q){return crt_stat32(q,false);},true);
    p.register_api("msvcr80.dll","_wstat32",2,[](auto& q){return crt_stat32(q,true);},true);
}
#endif
