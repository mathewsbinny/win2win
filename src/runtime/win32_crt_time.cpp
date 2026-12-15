#include "win32_crt.hpp"
#include "win32_common.hpp"
#include "win2win/x87.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <chrono>
#include <ctime>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

extern "C" void wr_x87_223_m5(void*,void*,wr::U32*);

namespace wr {
namespace {

namespace crt_calendar {
constexpr U32 tm_size=36;
// Native VC80 permits eight hours of spill past midnight at the end of 3000.
constexpr std::int64_t max_time64=32535244799LL;
constexpr auto max_time32=std::numeric_limits<std::int32_t>::max();

using Tm=std::array<std::int32_t,9>;

std::int64_t time_argument(Process& process,unsigned index,bool extended) {
    if(!extended)return std::bit_cast<std::int32_t>(arg(process,index));
    const auto low=std::uint64_t(arg(process,index));
    return std::bit_cast<std::int64_t>(low|(std::uint64_t(arg(process,index+1))<<32));
}

void put_tm(Process& process,U32 address,const Tm& fields) {
    process.memory.check(address,tm_size,Memory::Write);
    for(U32 index=0;index<fields.size();++index)
        process.memory.store(address+4*index,U32(fields[index]),32);
}

Tm read_tm(Process& process,U32 address) {
    Tm fields{};
    process.memory.check(address,tm_size,Memory::Read);
    for(U32 index=0;index<fields.size();++index)
        fields[index]=std::bit_cast<std::int32_t>(process.memory.load(address+4*index,32));
    return fields;
}

U32 return_time(Process& process,std::int64_t seconds,bool extended) {
    const auto bits=std::bit_cast<std::uint64_t>(seconds);
    if(extended)process.cpu.r[EDX]=U32(bits>>32);
    return U32(bits);
}

U32 current_time(Process& process,bool extended) {
    using namespace std::chrono;
    auto seconds=floor<std::chrono::seconds>(system_clock::now()).time_since_epoch().count();
    if(seconds<0 || seconds>(extended?max_time64:max_time32)) {
        crt_stream_error(process,EINVAL);
        seconds=-1;
    }
    if(const auto destination=arg(process,0)) {
        if(extended)write_u64(process.memory,destination,std::bit_cast<std::uint64_t>(seconds));
        else process.memory.store(destination,U32(seconds),32);
    }
    return return_time(process,seconds,extended);
}

U32 difference(Process& process,bool extended) {
    const auto end=time_argument(process,0,extended);
    const auto start=time_argument(process,extended?2:1,extended);
    alignas(16) std::int64_t delta=0;
    if(end<0 || start<0)crt_stream_error(process,EINVAL);
    else delta=end-start;
    // VC80 returns the exact signed integer delta in x87 extended precision.
    x87_execute(process.cpu,wr_x87_223_m5,&delta,0x728); // FILD m64int
    return 0;
}

Tm utc_fields(std::int64_t stamp) {
    using namespace std::chrono;
    const sys_seconds time{seconds{stamp}};
    const auto day=floor<days>(time);
    const year_month_day date{day};
    const hh_mm_ss clock{time-day};
    return {int(clock.seconds().count()),int(clock.minutes().count()),int(clock.hours().count()),
            int(unsigned(date.day())),int(unsigned(date.month()))-1,int(date.year())-1900,
            int(weekday{day}.c_encoding()),int((day-sys_days(date.year()/January/1)).count()),0};
}

U32 utc_time(Process& process,bool extended) {
    const auto source=arg(process,0);
    if(!source) {
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    const auto seconds=extended?std::bit_cast<std::int64_t>(read_u64(process.memory,source)):
        std::int64_t(std::bit_cast<std::int32_t>(process.memory.load(source,32)));
    if(seconds<0) {
        crt_stream_error(process,EINVAL);
        return 0;
    }
    if(seconds>max_time64) {
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    const auto destination=process.guest_tm_address();
    put_tm(process,destination,utc_fields(seconds));
    return destination;
}

U32 make_utc_time(Process& process) {
    using namespace std::chrono;
    const auto address=arg(process,0);
    if(!address) {
        (void)crt_invalid_parameter(process,EINVAL);
        return return_time(process,-1,true);
    }
    const auto fields=read_tm(process,address);
    auto year_value=std::int64_t(fields[5])+1900;
    auto month_value=std::int64_t(fields[4]);
    if(year_value>=1969 && year_value<=3001) {
        year_value+=month_value/12;
        month_value%=12;
        if(month_value<0) {
            --year_value;
            month_value+=12;
        }
        if(year_value>=1969 && year_value<=3001) {
            const auto start=sys_days(year(int(year_value))/month(unsigned(month_value+1))/1);
            const auto result=start+seconds((std::int64_t(fields[3])-1)*86400)+hours(fields[2])+
                minutes(fields[1])+seconds(fields[0]);
            const auto stamp=result.time_since_epoch().count();
            if(stamp>=0 && stamp<=max_time64) {
                put_tm(process,address,utc_fields(stamp));
                return return_time(process,stamp,true);
            }
        }
    }
    crt_stream_error(process,EINVAL);
    return return_time(process,-1,true);
}

void install(Process& process) {
    process.register_api("msvcr80.dll","_time32",1,[](auto& q) {return current_time(q,false);},true);
    process.register_api("msvcr80.dll","_time64",1,[](auto& q) {return current_time(q,true);},true,true);
    process.register_api("msvcr80.dll","_difftime32",2,[](auto& q) {return difference(q,false);},true);
    process.register_api("msvcr80.dll","_difftime64",4,[](auto& q) {return difference(q,true);},true);
    process.register_api("msvcr80.dll","_gmtime32",1,[](auto& q) {return utc_time(q,false);},true);
    process.register_api("msvcr80.dll","_gmtime64",1,[](auto& q) {return utc_time(q,true);},true);
    process.register_api("msvcr80.dll","_mkgmtime64",1,make_utc_time,true,true);
}
}

#ifdef _WIN32
namespace crt_calendar {
namespace {
struct TimezoneSetting {
    std::array<std::string,2> names{"PST","PDT"};
    U32 daylight=1;
    U32 offset=28800;
};

U32 timezone_digits(std::string_view& text) {
    U32 value=0;
    while(!text.empty() && text.front()>='0' && text.front()<='9') {
        value=value*10+U32(text.front()-'0');
        text.remove_prefix(1);
    }
    return value;
}

TimezoneSetting parse_timezone(std::string_view text) {
    TimezoneSetting zone;
    const auto standard=std::min<std::size_t>(3,text.size());
    zone.names[0]=text.substr(0,standard);
    text.remove_prefix(standard);
    const bool negative=!text.empty() && text.front()=='-';
    if(!text.empty() && (negative || text.front()=='+'))text.remove_prefix(1);
    const auto hours=timezone_digits(text);
    U32 minutes=0, seconds=0;
    if(!text.empty() && text.front()==':') {
        text.remove_prefix(1);
        minutes=timezone_digits(text);
        if(!text.empty() && text.front()==':') {
            text.remove_prefix(1);
            seconds=timezone_digits(text);
        }
    }
    const auto positive=hours*3600+minutes*60+seconds;
    zone.offset=negative?0u-positive:positive;
    zone.names[1]=text.substr(0,3);
    // VC80 stores the abbreviation's first byte in _daylight for a TZ override.
    zone.daylight=text.empty()?0:U32(static_cast<unsigned char>(text.front()));
    return zone;
}

TimezoneSetting windows_timezone() {
    TIME_ZONE_INFORMATION info{};
    if(::GetTimeZoneInformation(&info)==TIME_ZONE_ID_INVALID)return {};
    TimezoneSetting zone;
    const bool has_standard=info.StandardDate.wMonth!=0;
    zone.daylight=has_standard && info.DaylightDate.wMonth!=0 && info.DaylightBias!=0;
    zone.offset=(U32(info.Bias)+(has_standard?U32(info.StandardBias):0u))*60;
    const auto name=[&](const wchar_t* wide) {
        const auto length=std::char_traits<wchar_t>::length(wide);
        return environment_narrow(std::u16string_view(reinterpret_cast<const char16_t*>(wide),length),CP_ACP);
    };
    zone.names={name(info.StandardName),name(info.DaylightName)};
    return zone;
}

U32 update_timezone(Process& process) {
    auto& state=process.state();
    const auto found=state.crt_environment.find(u"TZ");
    const bool override=found!=state.crt_environment.end() && !found->second.value.empty();
    auto zone=override?parse_timezone(environment_narrow(found->second.value,1252)):windows_timezone();
    process.memory.store(state.crt_daylight,zone.daylight,32);
    process.memory.store(state.crt_timezone,zone.offset,32);
    state.crt_timezone_names=std::move(zone.names);
    state.crt_timezone_initialized=true;
    state.crt_timezone_override=override;
    return 0;
}

void ensure_timezone(Process& process) {
    if(!process.state().crt_timezone_initialized)update_timezone(process);
}

U32 timezone_name(Process& process) {
    const auto length=arg(process,0),output=arg(process,1),size=arg(process,2),index=arg(process,3);
    if(output && size)process.memory.store(output,0,8);
    if(!length || bool(output)!=bool(size) || index>1)
        return crt_invalid_parameter(process,EINVAL);
    const auto& name=process.state().crt_timezone_names[index];
    const auto required=U32(name.size()+1);
    process.memory.store(length,required,32);
    if(!output)return 0;
    if(size<required)return ERANGE;
    process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(name.c_str()),required));
    return 0;
}

bool vc80_daylight(std::int64_t local_standard) {
    using namespace std::chrono;
    const sys_seconds value{seconds{local_standard}};
    const auto year_value=year_month_day{floor<days>(value)}.year();
    const bool extended=int(year_value)>=2007;
    const auto spring=extended?sys_days(year_value/March/Sunday[2]):sys_days(year_value/April/Sunday[1]);
    const auto autumn=extended?sys_days(year_value/November/Sunday[1]):sys_days(year_value/October/Sunday[last]);
    return value>=spring+hours(2) && value<autumn+hours(1);
}

std::int64_t standard_offset(Process& process) {
    return std::bit_cast<std::int32_t>(process.memory.load(process.state().crt_timezone,32));
}

bool has_guest_daylight(Process& process) {
    return process.memory.load(process.state().crt_daylight,32)!=0;
}

Tm guest_local_fields(Process& process,std::int64_t stamp) {
    const auto clock=stamp-standard_offset(process);
    const bool daylight=has_guest_daylight(process) && vc80_daylight(clock);
    auto fields=utc_fields(clock+(daylight?3600:0));
    fields[8]=daylight;
    return fields;
}

std::int64_t guest_mktime(Process& process,std::tm& fields) {
    using namespace std::chrono;
    auto year_value=std::int64_t(fields.tm_year)+1900;
    auto month_value=std::int64_t(fields.tm_mon);
    if(year_value<1969 || year_value>3001)return -1;
    year_value+=month_value/12;
    month_value%=12;
    if(month_value<0){--year_value;month_value+=12;}
    if(year_value<1969 || year_value>3001)return -1;
    const auto day=sys_days(year(int(year_value))/month(unsigned(month_value+1))/1);
    const auto local=day+seconds((std::int64_t(fields.tm_mday)-1)*86400)+hours(fields.tm_hour)+
        minutes(fields.tm_min)+seconds(fields.tm_sec);
    const auto wall=local.time_since_epoch().count();
    auto utc=wall+standard_offset(process);
    if(utc<-3600 || utc>max_time64+3600)return -1;
    if(has_guest_daylight(process) &&
       (fields.tm_isdst>0 || (fields.tm_isdst<0 && vc80_daylight(wall))))utc-=3600;
    return utc;
}

std::string timezone_format(Process& process,std::string_view spec,bool daylight) {
    std::string format;
    for(std::size_t i=0;i<spec.size();++i) {
        if(spec[i]=='%' && i+1<spec.size()) {
            const auto conversion=i+1+(spec[i+1]=='#');
            if(conversion<spec.size() && (spec[conversion]=='z' || spec[conversion]=='Z')) {
                for(const auto byte:process.state().crt_timezone_names[daylight]) {
                    if(byte=='%')format.push_back('%');
                    format.push_back(byte);
                }
                i=conversion;
                continue;
            }
            if(conversion<spec.size()) {
                format.append(spec.substr(i,conversion-i+1));
                i=conversion;
                continue;
            }
        }
        format.push_back(spec[i]);
    }
    return format;
}

void install_timezone(Process& process) {
    auto& state=process.state();
    state.crt_timezone=process.allocate_bytes(8);
    state.crt_daylight=state.crt_timezone+4;
    process.memory.store(state.crt_timezone,28800,32);
    process.memory.store(state.crt_daylight,1,32);
    process.register_api("msvcr80.dll","__daylight",0,[](auto& q){return q.state().crt_daylight;},true);
    process.register_api("msvcr80.dll","__timezone",0,[](auto& q){return q.state().crt_timezone;},true);
    process.register_api("msvcr80.dll","_get_tzname",4,timezone_name,true);
    process.register_api("msvcr80.dll","_tzset",0,update_timezone,true);
}
}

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

} // namespace

#ifdef _WIN32
std::int64_t crt_normalize_file_time(Process& process, std::tm& date) {
    const auto normalize=crt_calendar::local_backend().mktime64;
    if (!normalize) throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                                     "Windows legacy CRT file timestamp conversion unavailable");
    return normalize(&date);
}
#endif

void install_crt_time_apis(Process& process) {
    crt_calendar::install(process);
#ifdef _WIN32
    crt_calendar::install_local(process);
#endif
}

} // namespace wr
