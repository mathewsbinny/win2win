// Included inside crt_calendar after the common tm helpers.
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
