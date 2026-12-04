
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
