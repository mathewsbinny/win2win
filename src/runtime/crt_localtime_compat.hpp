
#ifdef _WIN32
namespace crt_calendar {
#include "crt_timezone_compat.hpp"

class LocalBackend {
    HMODULE module_=::LoadLibraryExW(L"msvcrt.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);

    template<class F> F load(const char* name) const {
        return module_ ? reinterpret_cast<F>(::GetProcAddress(module_,name)) : nullptr;
    }

public:
    using LocalTime=std::tm* (__cdecl*)(const std::int64_t*);
    using MakeTime32=std::int32_t (__cdecl*)(std::tm*);
    using MakeTime64=std::int64_t (__cdecl*)(std::tm*);
    using CTime=const char* (__cdecl*)(const std::int64_t*);
    using AsciiTime=const char* (__cdecl*)(const std::tm*);
    using FormatTime=std::size_t (__cdecl*)(char*,std::size_t,const char*,const std::tm*);
    using Errno=int* (__cdecl*)();

    const LocalTime localtime64=load<LocalTime>("_localtime64");
    const MakeTime32 mktime32=load<MakeTime32>("_mktime32");
    const MakeTime64 mktime64=load<MakeTime64>("_mktime64");
    const CTime ctime64=load<CTime>("_ctime64");
    const AsciiTime asctime=load<AsciiTime>("asctime");
    const FormatTime strftime=load<FormatTime>("strftime");
    const Errno errno_address=load<Errno>("_errno");

    ~LocalBackend() {
        if(module_)::FreeLibrary(module_);
    }
};

const LocalBackend& local_backend() {
    static const LocalBackend backend;
    return backend;
}

std::tm to_host_tm(const Tm& source) {
    std::tm result{};
    result.tm_sec=source[0]; result.tm_min=source[1]; result.tm_hour=source[2];
    result.tm_mday=source[3]; result.tm_mon=source[4]; result.tm_year=source[5];
    result.tm_wday=source[6]; result.tm_yday=source[7]; result.tm_isdst=source[8];
    return result;
}

Tm to_guest_tm(const std::tm& source) {
    return {source.tm_sec,source.tm_min,source.tm_hour,source.tm_mday,source.tm_mon,
            source.tm_year,source.tm_wday,source.tm_yday,source.tm_isdst};
}

enum class LocalInput { valid, negative, invalid };

LocalInput local_input(Process& process,U32 source,bool extended,std::int64_t& time) {
    if(!source)return LocalInput::invalid;
    time=extended?std::bit_cast<std::int64_t>(read_u64(process.memory,source)):
        std::int64_t(std::bit_cast<std::int32_t>(process.memory.load(source,32)));
    if(time<0)return LocalInput::negative;
    return time>max_time64?LocalInput::invalid:LocalInput::valid;
}

U32 local_error(Process& process,LocalInput status) {
    if(status==LocalInput::invalid)return crt_invalid_parameter(process,EINVAL);
    crt_stream_error(process,EINVAL);
    return EINVAL;
}

U32 local_time(Process& process,bool extended,bool secure) {
    const U32 output=secure?arg(process,0):0;
    if(secure && !output)return local_error(process,LocalInput::invalid);

    std::int64_t seconds{};
    const auto status=local_input(process,arg(process,secure?1:0),extended,seconds);
    if(secure)process.memory.check(output,tm_size,Memory::Write);
    Tm failure{};
    failure.fill(-1);
    if(status!=LocalInput::valid) {
        if(secure)put_tm(process,output,failure);
        const auto error=local_error(process,status);
        return secure?error:0;
    }

    ensure_timezone(process);
    if(process.state().crt_timezone_override) {
        const auto destination=secure?output:process.guest_tm_address();
        put_tm(process,destination,guest_local_fields(process,seconds));
        return secure?0:destination;
    }

    const auto native=local_backend().localtime64;
    if(!native)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows local time conversion unavailable");
    const auto* fields=native(&seconds);
    if(!fields) {
        if(secure)put_tm(process,output,failure);
        const auto error=local_error(process,LocalInput::negative);
        return secure?error:0;
    }
    const auto destination=secure?output:process.guest_tm_address();
    put_tm(process,destination,to_guest_tm(*fields));
    return secure?0:destination;
}

U32 make_local_time(Process& process,bool extended) {
    const auto address=arg(process,0);
    if(!address) {
        (void)crt_invalid_parameter(process,EINVAL);
        return return_time(process,-1,extended);
    }
    auto fields=to_host_tm(read_tm(process,address));
    process.memory.check(address,tm_size,Memory::Write);
    ensure_timezone(process);
    if(process.state().crt_timezone_override) {
        const auto stamp=guest_mktime(process,fields);
        if(stamp<0 || stamp>(extended?max_time64:max_time32)) {
            crt_stream_error(process,EINVAL);
            return return_time(process,-1,extended);
        }
        put_tm(process,address,guest_local_fields(process,stamp));
        return return_time(process,stamp,extended);
    }

    const auto& native=local_backend();
    if(extended?!native.mktime64:!native.mktime32)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows local calendar conversion unavailable");
    const auto stamp=extended?native.mktime64(&fields):
        std::int64_t(native.mktime32(&fields));
    if(stamp<0 || stamp>(extended?max_time64:max_time32)) {
        crt_stream_error(process,EINVAL);
        return return_time(process,-1,extended);
    }
    put_tm(process,address,to_guest_tm(fields));
    return return_time(process,stamp,extended);
}

U32 format_local_time(Process& process) {
    std::int64_t seconds{};
    const auto status=local_input(process,arg(process,0),true,seconds);
    if(status!=LocalInput::valid) {
        (void)local_error(process,status);
        return 0;
    }
    ensure_timezone(process);
    const auto& native=local_backend();
    const char* text=nullptr;
    if(process.state().crt_timezone_override) {
        if(!native.asctime)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows calendar text formatting unavailable");
        auto fields=to_host_tm(guest_local_fields(process,seconds));
        text=native.asctime(&fields);
    }else {
        if(!native.ctime64)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows local time formatting unavailable");
        text=native.ctime64(&seconds);
    }
    if(!text) {
        crt_stream_error(process,EINVAL);
        return 0;
    }
    const auto destination=process.guest_ctime_address();
    process.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(text),26));
    return destination;
}

U32 ascii_calendar(Process& process) {
    const auto& native=local_backend();
    if(!native.asctime || !native.errno_address)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows calendar text formatting unavailable");
    const auto source=arg(process,0);
    std::tm fields{};
    if(source)fields=to_host_tm(read_tm(process,source));

    const auto destination=process.guest_ctime_address();
    int& host_errno=*native.errno_address();
    const auto prior_errno=host_errno;
    const auto* text=source?native.asctime(&fields):nullptr;
    host_errno=prior_errno;

    if(!text) {
        process.memory.store(destination,0,8);
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    process.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(text),26));
    return destination;
}

unsigned strftime_invalid_calls(const LocalBackend& native,const std::tm& fields,std::string_view format,
                                int& host_errno) {
    // VC80 invokes the handler once for an invalid conversion and twice
    // when a recognized conversion rejects a tm field. The legacy host
    // parser reports EINVAL for both without invoking a handler.
    const auto neutral=to_host_tm(Tm{0,0,0,1,0,100,6,0,0});
    std::array<char,512> scratch{};
    const auto invalid=[&](const char* token,const std::tm& value) {
        host_errno=0;
        (void)native.strftime(scratch.data(),scratch.size(),token,&value);
        return host_errno==EINVAL;
    };
    for(std::size_t start=format.find('%');start!=std::string_view::npos;) {
        auto end=start+1;
        if(end<format.size() && format[end]=='#')++end;
        if(end<format.size())++end;
        const auto token=std::string(format.substr(start,end-start));
        if(invalid(token.c_str(),fields))return invalid(token.c_str(),neutral)?1u:2u;
        start=format.find('%',end);
    }
    return 1;
}

U32 format_calendar(Process& process) {
    const auto output=arg(process,0),capacity=arg(process,1),format=arg(process,2),source=arg(process,3);
    if(!output || !capacity || !format) {
        if(output && capacity)process.memory.store(output,0,8);
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    constexpr U32 output_limit=1024*1024;
    if(capacity>output_limit)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"strftime destination exceeds runtime limit");
    auto spec=process.read_string(format);
    std::tm fields{};
    if(source) {
        fields=to_host_tm(read_tm(process,source));
        ensure_timezone(process);
        if(process.state().crt_timezone_override)
            spec=timezone_format(process,spec,fields.tm_isdst!=0);
    }
    std::vector<std::uint8_t> staged(capacity);
    const auto& native=local_backend();
    if(!native.strftime || !native.errno_address)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows strftime unavailable");

    int& host_errno=*native.errno_address();
    const auto prior_errno=host_errno;
    host_errno=0;
    const auto written=native.strftime(reinterpret_cast<char*>(staged.data()),staged.size(),
                                      spec.c_str(),source?&fields:nullptr);
    const auto error=written?0:host_errno;
    const unsigned callbacks=error==EINVAL && source?strftime_invalid_calls(native,fields,spec,host_errno):0;
    host_errno=prior_errno;

    // The legacy CRT fills a short buffer before clearing its first byte.
    // Other failures may leave a shorter prefix already written.
    auto size=written+1;
    if(error==ERANGE)size=staged.size();
    else if(error==EINVAL)
        size=std::size_t(std::find(staged.begin()+1,staged.end(),0)-staged.begin());
    process.memory.copy_in(output,std::span(staged).first(size));
    if(callbacks) {
        for(unsigned i=0;i<callbacks && !process.exited();++i)
            (void)crt_invalid_parameter(process,EINVAL);
    } else crt_stream_error(process,error);
    return U32(written);
}

void install_local(Process& process) {
    install_timezone(process);
    process.register_api("msvcr80.dll","_localtime32",1,[](auto& q){return local_time(q,false,false);},true);
    process.register_api("msvcr80.dll","_localtime64",1,[](auto& q){return local_time(q,true,false);},true);
    process.register_api("msvcr80.dll","_localtime64_s",2,[](auto& q){return local_time(q,true,true);},true);
    process.register_api("msvcr80.dll","_mktime32",1,[](auto& q){return make_local_time(q,false);},true);
    process.register_api("msvcr80.dll","_mktime64",1,[](auto& q){return make_local_time(q,true);},true,true);
    process.register_api("msvcr80.dll","_ctime64",1,format_local_time,true);
    process.register_api("msvcr80.dll","asctime",1,ascii_calendar,true);
    process.register_api("msvcr80.dll","strftime",4,format_calendar,true);
}
}
#endif
