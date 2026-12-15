#include "win32_threads.hpp"
#include "win32_common.hpp"
#include "win2win/cpuid.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#else
#include <sys/sysinfo.h>
#endif

namespace wr {
namespace {

constexpr U32 timer_no_error = 0;
constexpr U32 timer_no_can_do = 97;

struct TimerLibrary {
#ifdef _WIN32
    struct NativeTimeCaps { UINT minimum, maximum; };
    using Query=UINT(WINAPI*)(NativeTimeCaps*,UINT);
    using Change=UINT(WINAPI*)(UINT);
    using Time=DWORD(WINAPI*)();
    HMODULE module=::LoadLibraryExW(L"winmm.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    Query query=module?reinterpret_cast<Query>(::GetProcAddress(module,"timeGetDevCaps")):nullptr;
    Change begin=module?reinterpret_cast<Change>(::GetProcAddress(module,"timeBeginPeriod")):nullptr;
    Change end=module?reinterpret_cast<Change>(::GetProcAddress(module,"timeEndPeriod")):nullptr;
    Time time=module?reinterpret_cast<Time>(::GetProcAddress(module,"timeGetTime")):nullptr;
    ~TimerLibrary(){if(module)::FreeLibrary(module);}
#endif
};

TimerLibrary& timer_library() {
    static TimerLibrary value;
    return value;
}

std::pair<U32,U32> timer_caps() {
    static const auto cached=[] {
#ifdef _WIN32
    // Capability discovery is side-effect free. Resolve dynamically so this
    // bridge adds no WinMM link dependency and never changes host resolution.
    auto& library=timer_library();
    if(library.query) {
        TimerLibrary::NativeTimeCaps caps{};
        const auto result=library.query(&caps,sizeof(caps));
        if(result==timer_no_error && caps.minimum && caps.minimum<=caps.maximum)
            return std::pair<U32,U32>{U32(caps.minimum),U32(caps.maximum)};
    }
#endif
    // Portable compatibility envelope when host capability discovery is
    // unavailable; this is not presented as a non-Windows host measurement.
    return std::pair<U32,U32>{1,1000000};
    }();
    return cached;
}

U32 change_timer_period(U32 period,bool begin) {
#ifdef _WIN32
    const auto operation=begin?timer_library().begin:timer_library().end;
    return operation?U32(operation(period)):timer_no_can_do;
#else
    (void)period;(void)begin;
    return timer_no_error;
#endif
}

U32 guest_milliseconds(Process& process) {
    return U32(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now()-process.state().clock_start).count());
}

U32 multimedia_milliseconds(Process& process) {
    // timeGetTime and GetTickCount share an uptime-style time origin. Keep
    // both on the guest process clock so host uptime cannot leak into guest
    // timing or disagree with a restored/adjusted guest clock.
    return guest_milliseconds(process);
}

std::uint64_t guest_filetime(std::chrono::system_clock::time_point time) {
    constexpr std::int64_t filetime_unix_epoch=116444736000000000ll;
    const auto unix_ticks=std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count()/100;
    return std::uint64_t(filetime_unix_epoch+unix_ticks);
}

U32 multiply_divide(Process& process) {
    const auto number=std::int64_t(std::int32_t(arg(process,0)));
    const auto numerator=std::int64_t(std::int32_t(arg(process,1)));
    const auto denominator=std::int64_t(std::int32_t(arg(process,2)));
    if(!denominator)return 0xffffffffu;
    // Native Windows returns the failure sentinel when a nonzero product
    // uses INT_MIN as a multiplicand, even if the quotient fits.
    if(number && numerator &&
       (number==std::numeric_limits<std::int32_t>::min() ||
        numerator==std::numeric_limits<std::int32_t>::min()))return 0xffffffffu;
    const auto product=number*numerator;
    auto quotient=product/denominator;
    const auto remainder=product%denominator;
    const auto absolute_remainder=remainder<0?-remainder:remainder;
    const auto absolute_denominator=denominator<0?-denominator:denominator;
    if(absolute_remainder*2>=absolute_denominator)
        quotient+=(product<0)!=(denominator<0)?-1:1;
    if(quotient<std::numeric_limits<std::int32_t>::min() ||
       quotient>std::numeric_limits<std::int32_t>::max())return 0xffffffffu;
    return U32(std::int32_t(quotient));
}

void system_time(Process& p,U32 pointer,bool local) {
    const auto now=std::chrono::system_clock::now();const auto t=std::chrono::system_clock::to_time_t(now);std::tm tm{};
#ifdef _WIN32
    if(local)localtime_s(&tm,&t);else gmtime_s(&tm,&t);
#else
    (void)local;gmtime_r(&t,&tm); // portable guest time zone is explicitly UTC
#endif
    const std::array<unsigned,8> fields{unsigned(tm.tm_year+1900),unsigned(tm.tm_mon+1),unsigned(tm.tm_wday),unsigned(tm.tm_mday),unsigned(tm.tm_hour),unsigned(tm.tm_min),unsigned(tm.tm_sec),unsigned(std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count()%1000)};
    p.memory.check(pointer,16,Memory::Write);for(unsigned n=0;n<8;++n)p.memory.store(pointer+n*2,fields[n],16);
}

U32 get_process_times(Process& process) {
    if(!require_process_access(process,arg(process,0),process_query|process_query_limited,true))return 0;
    const std::array<U32,4> outputs{arg(process,1),arg(process,2),arg(process,3),arg(process,4)};
    auto guard=process.memory.lock();
    for(const auto output:outputs)process.memory.check(output,8,Memory::Write);
    std::uint64_t kernel_ticks{},user_ticks{};
#ifdef _WIN32
    FILETIME creation{},exit{},kernel{},user{};
    if(!::GetProcessTimes(::GetCurrentProcess(),&creation,&exit,&kernel,&user)) {
        process.set_error(::GetLastError());return 0;
    }
    const auto current_kernel=(std::uint64_t(kernel.dwHighDateTime)<<32)|kernel.dwLowDateTime;
    const auto current_user=(std::uint64_t(user.dwHighDateTime)<<32)|user.dwLowDateTime;
    kernel_ticks=current_kernel>=process.state().process_kernel_start?
        current_kernel-process.state().process_kernel_start:0;
    user_ticks=current_user>=process.state().process_user_start?
        current_user-process.state().process_user_start:0;
#else
    // Portable hosts expose standard process CPU time, charged as guest user
    // time. This is CPU accounting, not elapsed wall time, so sleeps are free.
    const auto current=std::clock();
    if(current!=std::clock_t(-1) && process.state().portable_cpu_start!=std::clock_t(-1) &&
       current>=process.state().portable_cpu_start)
        user_ticks=std::uint64_t(current-process.state().portable_cpu_start)*10000000u/CLOCKS_PER_SEC;
#endif
    const std::array<std::uint64_t,4> values{
        guest_filetime(process.state().wall_clock_start),0,kernel_ticks,user_ticks
    };
    for(std::size_t i=0;i<outputs.size();++i) {
        process.memory.store(outputs[i],U32(values[i]),32);
        process.memory.store(outputs[i]+4,U32(values[i]>>32),32);
    }
    return 1;
}

void get_system_info(Process& process, U32 destination) {
    constexpr U32 model=(guest_cpu_signature>>4)&0xfu;
    constexpr U32 stepping=guest_cpu_signature&0xfu;
    constexpr U32 family=(guest_cpu_signature>>8)&0xfu;
    constexpr U32 revision=(model<<8)|stepping;
    // PE32 SYSTEM_INFO contains nine dwords, with two pairs of WORD fields.
    // Describe the emulated x86 system without copying native pointer widths.
    const std::array<U32,9> info{
        0, U32(Memory::PAGE), guest_application_address_min, guest_application_address_max, process.guest_system_affinity_mask(),
        process.options.guest_processor_count, 586, 0x10000u, family|(revision<<16)
    };
    process.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(info.data()),sizeof(info)));
}

struct MemoryStatus {
    U32 load{};
    std::uint64_t physical{},physical_available{},commit{},commit_available{};
};

std::optional<MemoryStatus> host_memory_status(Process& process) {
#ifdef _WIN32
    MEMORYSTATUSEX info{};
    info.dwLength=sizeof(info);
    if(!::GlobalMemoryStatusEx(&info)) {
        process.set_error(::GetLastError());
        return {};
    }
    return MemoryStatus{info.dwMemoryLoad,info.ullTotalPhys,info.ullAvailPhys,
        info.ullTotalPageFile,info.ullAvailPageFile};
#else
    struct sysinfo info{};
    if(::sysinfo(&info)) {
        process.set_error(31); // ERROR_GEN_FAILURE
        return {};
    }
    const auto unit=std::uint64_t(info.mem_unit);
    const auto physical=std::uint64_t(info.totalram)*unit;
    const auto available=std::min(physical,(std::uint64_t(info.freeram)+info.bufferram)*unit);
    const auto load=physical?U32(100.0L*(physical-available)/physical):0u;
    return MemoryStatus{load,physical,available,physical+std::uint64_t(info.totalswap)*unit,
        available+std::uint64_t(info.freeswap)*unit};
#endif
}

U32 global_memory_status(Process& process,bool extended) {
    constexpr U32 legacy_bytes=32,extended_bytes=64;
    const auto output=arg(process,0);
    if(extended && process.memory.load(output,32)!=extended_bytes) {
        process.set_error(87);
        return 0;
    }
    process.memory.check(output,extended?extended_bytes:legacy_bytes,Memory::Write);
    const auto status=host_memory_status(process);
    if(!status)return 0;

    constexpr std::uint64_t first=guest_application_address_min;
    constexpr std::uint64_t end=std::uint64_t(guest_application_address_max)+1;
    constexpr auto total_virtual=end-first;
    auto free_virtual=total_virtual;
    for(const auto& region:process.memory.regions()) {
        const auto base=std::max(first,std::uint64_t(region.base));
        const auto limit=std::min(end,std::uint64_t(region.base)+region.size);
        if(limit>base)free_virtual-=limit-base;
    }
    if(extended) {
        // PE32 uses two DWORDs followed by seven unsigned 64-bit fields.
        const std::array<std::uint64_t,8> fields{
            (std::uint64_t(status->load)<<32)|extended_bytes,
            status->physical,status->physical_available,status->commit,status->commit_available,
            total_virtual,free_virtual,0
        };
        process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(fields.data()),sizeof(fields)));
        return 1;
    }
    constexpr auto unsigned_max=std::uint64_t(std::numeric_limits<U32>::max());
    const auto physical_max=process.source_image().large_address_aware?unsigned_max:0x7fffffffull;
    const std::array<U32,8> fields{
        legacy_bytes,status->load,
        U32(std::min<std::uint64_t>(physical_max,status->physical)),
        U32(std::min<std::uint64_t>(physical_max,status->physical_available)),
        U32(std::min(unsigned_max,status->commit)),U32(std::min(unsigned_max,status->commit_available)),
        U32(total_virtual),U32(free_virtual)
    };
    process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(fields.data()),sizeof(fields)));
    return 0; // GlobalMemoryStatus has a void return type.
}

constexpr U32 version_equal=1,version_greater=2,version_greater_equal=3;
constexpr U32 version_less=4,version_less_equal=5,version_and=6,version_or=7;

U32 set_version_condition_mask(Process& process) {
    const auto previous=std::uint64_t(arg(process,0))|(std::uint64_t(arg(process,1))<<32);
    const auto types=arg(process,2);
    const auto condition=std::uint8_t(arg(process,3));
    auto result=previous;
#ifdef _WIN32
    result=::VerSetConditionMask(previous,types,condition);
#else
    if(types) {
        const auto shift=(std::bit_width(types)-1)*3;
        result|=1ull<<63;
        if(shift<64)result|=std::uint64_t(condition&7u)<<shift;
    }
#endif
    process.cpu.r[EDX]=U32(result>>32);
    return U32(result);
}

U32 get_guest_version(Process& process,bool unicode) {
    const auto address=arg(process,0);
    const auto size=process.memory.load(address,32);
    const auto basic=unicode?276u:148u;
    if(size!=basic && size!=basic+8) {process.set_error(87);return 0;}
    process.memory.check(address,size,Memory::Write);
    process.memory.fill(address+4,size-4,0);
    process.memory.store(address+4,guest_version[1],32);
    process.memory.store(address+8,guest_version[0],32);
    process.memory.store(address+12,guest_version[2],32);
    process.memory.store(address+16,guest_version[3],32);
    if(size==basic+8) {
        process.memory.store(address+basic,guest_version[5],16);
        process.memory.store(address+basic+2,guest_version[4],16);
        process.memory.store(address+basic+4,guest_version[6],16);
        process.memory.store(address+basic+6,guest_version[7],8);
    }
    return 1;
}

bool match_version(U32 actual,U32 required,U32 condition) {
    switch(condition) {
    case version_equal:return actual==required;
    case version_greater:return actual>required;
    case version_greater_equal:return actual>=required;
    case version_less:return actual<required;
    case version_less_equal:return actual<=required;
    default:return false;
    }
}

U32 verify_guest_version(Process& process,bool unicode) {
    const auto address=arg(process,0),types=arg(process,1);
    const auto conditions=std::uint64_t(arg(process,2))|(std::uint64_t(arg(process,3))<<32);
    constexpr U32 bad_arguments=160,old_version=1150;
    const auto basic=unicode?276u:148u;
    if(types&~0xffu || process.memory.load(address,32)!=basic+8) {
        process.set_error(87);
        return 0;
    }
    if(!types || !conditions) {process.set_error(bad_arguments);return 0;}
    process.memory.check(address,basic+8,Memory::Read);
    const std::array<U32,8> required{
        process.memory.load(address+8,32),process.memory.load(address+4,32),
        process.memory.load(address+12,32),process.memory.load(address+16,32),
        process.memory.load(address+basic+2,16),process.memory.load(address+basic,16),
        process.memory.load(address+basic+4,16),process.memory.load(address+basic+6,8)
    };
    const auto condition=[&](unsigned index){return U32((conditions>>(index*3))&7u);};
    if((types&0x40u) && required[6]) {
        const auto suite_condition=condition(6);
        if(suite_condition!=version_and && suite_condition!=version_or) {
            process.set_error(bad_arguments);
            return 0;
        }
        const auto matched=guest_version[6]&required[6];
        const bool meets_suite=suite_condition==version_and?matched==required[6]:matched!=0;
        if(!meets_suite) {
            process.set_error(old_version);
            return 0;
        }
    }
    for(const auto index:{2u,3u,7u}) {
        if((types&(1u<<index)) && !match_version(guest_version[index],required[index],condition(index))) {
            process.set_error(old_version);
            return 0;
        }
    }

    U32 order=0;
    bool matched=true;
    for(const auto index:{1u,0u,5u,4u}) {
        if(!(types&(1u<<index)))continue;
        // The first ordering comparison applies to lower version components.
        // An equality comparison on a higher component can precede an ordering.
        if(!order || order==version_equal)order=condition(index);
        if(guest_version[index]!=required[index]) {
            matched=match_version(guest_version[index],required[index],order);
            break;
        }
        matched=match_version(guest_version[index],required[index],order);
    }
    if(!matched) {process.set_error(old_version);return 0;}
    return 1;
}

U32 get_process_affinity(Process& process) {
    if(!require_process_access(process,arg(process,0),process_query|process_query_limited,true))return 0;
    const auto process_mask=arg(process,1);
    const auto system_mask=arg(process,2);
    auto guard=process.memory.lock();
    process.memory.check(process_mask,4,Memory::Write);
    process.memory.check(system_mask,4,Memory::Write);
    process.memory.store(process_mask,process.state().process_affinity_mask,32);
    process.memory.store(system_mask,process.guest_system_affinity_mask(),32);
    return 1;
}

U32 set_guest_affinity(Process& process,bool thread) {
    const auto handle=arg(process,0),mask=arg(process,1);
    if(thread) {
        auto* settings=process.guest_thread_settings(handle);
        if(!settings){process.set_error(6);return 0;}
        if(!mask || (mask&~process.state().process_affinity_mask)){process.set_error(87);return 0;}
        const auto previous=settings->affinity_mask;
        settings->affinity_mask=mask;
        return previous;
    }
    if(!require_process_access(process,handle,process_set_information))return 0;
    if(!mask || (mask&~process.guest_system_affinity_mask())){process.set_error(87);return 0;}
    process.set_guest_process_affinity_mask(mask);
    return 1;
}

U32 get_priority_class(Process& process) {
    if(!require_process_access(process,arg(process,0),process_query|process_query_limited,true))return 0;
    return process.state().process_priority_class;
}

U32 set_priority_class(Process& process) {
    if(!require_process_access(process,arg(process,0),process_set_information))return 0;
    const auto priority=arg(process,1);
    auto& state=process.state();
    switch(priority) {
    case 0x00100000: // PROCESS_MODE_BACKGROUND_BEGIN
        if(state.process_background){process.set_error(402);return 0;}
        state.process_background=true;
        return 1;
    case 0x00200000: // PROCESS_MODE_BACKGROUND_END
        if(!state.process_background){process.set_error(403);return 0;}
        state.process_background=false;
        return 1;
    case 0x20: case 0x40: case 0x80: case 0x100: case 0x4000: case 0x8000:
        state.process_priority_class=priority;
        return 1;
    default:
        process.set_error(87);
        return 0;
    }
}

U32 get_thread_priority(Process& process) {
    if(const auto* thread=process.guest_thread_settings(arg(process,0)))return U32(thread->priority);
    process.set_error(6);
    return 0x7fffffffu; // THREAD_PRIORITY_ERROR_RETURN
}

U32 set_thread_priority(Process& process) {
    const auto handle=arg(process,0);
    auto* thread=process.guest_thread_settings(handle);
    if(!thread){process.set_error(6);return 0;}
    const auto priority=std::bit_cast<std::int32_t>(arg(process,1));
    constexpr int background_begin=0x00010000,background_end=0x00020000;
    if(priority==background_begin || priority==background_end) {
        if(handle!=guest_thread_handle){process.set_error(87);return 0;}
        if(priority==background_begin) {
            if(thread->foreground_priority){process.set_error(400);return 0;}
            thread->foreground_priority=thread->priority;
            thread->priority=-4;
        } else {
            if(!thread->foreground_priority){process.set_error(401);return 0;}
            thread->priority=*thread->foreground_priority;
            thread->foreground_priority.reset();
        }
        return 1;
    }
    const bool standard=priority>=-2 && priority<=2;
    const bool extreme=priority==-15 || priority==15;
    const bool realtime=process.state().process_priority_class==0x100 && priority>=-7 && priority<=6;
    if(!standard && !extreme && !realtime){process.set_error(87);return 0;}
    thread->priority=priority;
    return 1;
}

U32 set_thread_ideal_processor(Process& process) {
    auto* settings=process.guest_thread_settings(arg(process,0));
    if(!settings){process.set_error(6);return 0xffffffffu;}
    const auto cpu=arg(process,1),previous=settings->ideal_processor;
    if(cpu==32 || cpu==64)return previous;
    if(cpu>=process.options.guest_processor_count){process.set_error(87);return 0xffffffffu;}
    settings->ideal_processor=cpu;
    return previous;
}

U32 set_error_mode(Process& process) {
    auto& mode=process.state().process_error_mode;
    const auto previous=mode;
    mode=arg(process,0)|(mode&4u); // SEM_NOALIGNMENTFAULTEXCEPT remains set.
    return previous;
}

U32 set_thread_error_mode(Process& process) {
    constexpr U32 valid_modes=0x8003;
    const auto mode=arg(process,0),old_mode=arg(process,1);
    if(mode&~valid_modes){process.set_error(87);return 0;}
    auto& current=process.guest_thread_settings(guest_thread_handle)->error_mode;
    if(old_mode)process.memory.store(old_mode,current,32);
    current=mode;
    return 1;
}

U32 create_module_snapshot(Process& process) {
    constexpr U32 snap_module=0x08,snap_module32=0x10,snap_inherit=0x80000000u;
    const auto flags=arg(process,0),pid=arg(process,1);
    if((pid && pid!=1) || !(flags&(snap_module|snap_module32)) ||
       (flags&~(snap_module|snap_module32|snap_inherit))) {
        process.set_error(87);
        return 0xffffffffu;
    }
    auto snapshot=std::make_shared<Win32State::ModuleSnapshot>();
    snapshot->modules=process.snapshot_modules();
    auto& state=process.state();
    const auto handle=state.next_handle;
    state.module_snapshots.emplace(handle,std::move(snapshot));
    state.next_handle+=16;
    if(flags&snap_inherit)state.handle_flags.emplace(handle,inherit_flag);
    return handle;
}

template<class Char,std::size_t Capacity>
void set_module_text(std::array<Char,Capacity>& field,std::basic_string_view<Char> value) {
    std::copy_n(value.begin(),std::min(value.size(),field.size()-1),field.begin());
}

template<class Char>
struct ModuleEntry32 {
    U32 byte_size{},module_id{},process_id{},global_usage{},process_usage{};
    U32 base{},image_size{},module_handle{};
    std::array<Char,256> name{};
    std::array<Char,260> path{};
};
static_assert(sizeof(ModuleEntry32<char>)==548 && sizeof(ModuleEntry32<char16_t>)==1064);

template<class Char>
U32 read_module_snapshot(Process& process,bool first) {
    const auto handle=arg(process,0),output=arg(process,1);
    auto& snapshots=process.state().module_snapshots;
    const auto found=snapshots.find(handle);
    if(found==snapshots.end()){process.set_error(6);return 0;}
    const auto supplied_size=process.memory.load(output,32);
    if(supplied_size<sizeof(ModuleEntry32<Char>)){process.set_error(87);return 0;}
    auto& snapshot=*found->second;
    const auto index=first?0:snapshot.cursor;
    if(index>=snapshot.modules.size()){process.set_error(18);return 0;}
    const auto& module=snapshot.modules[index];
    ModuleEntry32<Char> record{};
    record.byte_size=supplied_size;
    record.module_id=1;
    record.process_id=1;
    record.global_usage=record.process_usage=0xffff;
    record.base=module.base;
    record.image_size=module.size;
    record.module_handle=module.handle;
    const auto path="C:\\Win2Win\\"+module.name;
    if constexpr(sizeof(Char)==1) {
        set_module_text(record.name,std::string_view(module.name));
        set_module_text(record.path,std::string_view(path));
    } else {
        const auto name=guest_ansi_to_wide(module.name),wide_path=guest_ansi_to_wide(path);
        set_module_text(record.name,std::u16string_view(name));
        set_module_text(record.path,std::u16string_view(wide_path));
    }
    const auto bytes=std::span(reinterpret_cast<const std::uint8_t*>(&record),sizeof(record));
    if(first) {
        process.memory.copy_in(output,bytes);
    } else {
        // Module32Next preserves th32ProcessID from the caller's existing entry.
        constexpr auto pid_offset=offsetof(ModuleEntry32<Char>,process_id);
        constexpr auto next_offset=pid_offset+sizeof(U32);
        process.memory.check(output,bytes.size(),Memory::Write);
        process.memory.copy_in(output,bytes.first(pid_offset));
        process.memory.copy_in(output+U32(next_offset),bytes.subspan(next_offset));
    }
    snapshot.cursor=index+1;
    return 1;
}

U32 open_guest_process(Process& p) {
    auto access=arg(p,0);
    if(arg(p,2)!=guest_process_id || !access){p.set_error(87);return 0;}
    constexpr U32 maximum_allowed=0x02000000u;
    if(access&~(process_all_access|maximum_allowed)){p.set_error(5);return 0;}
    if(access&maximum_allowed)access=process_all_access;
    if(access&process_query)access|=process_query_limited;
    auto& state=p.state();
    const auto handle=state.next_handle;
    state.process_aliases.emplace(handle,access);
    if(arg(p,1))state.handle_flags.emplace(handle,inherit_flag);
    state.next_handle+=16;
    return handle;
}

U32 enum_guest_processes(Process& p) {
    const auto buffer=arg(p,0),capacity=arg(p,1),written=arg(p,2);
    p.memory.check(written,4,Memory::Write);
    const auto bytes=capacity>=4?4u:0u;
    if(bytes)p.memory.store(buffer,guest_process_id,32);
    p.memory.store(written,bytes,32);
    return 1;
}

U32 enum_guest_modules(Process& p) {
    if(!require_process_access(p,arg(p,0),process_query|process_vm_read))return 0;
    const auto buffer=arg(p,1),capacity=arg(p,2),needed=arg(p,3);
    const auto modules=p.snapshot_modules();
    const auto count=std::min<std::size_t>(capacity/4,modules.size());
    p.memory.check(needed,4,Memory::Write);
    p.memory.check(buffer,count*4,Memory::Write);
    for(std::size_t n=0;n<count;++n)p.memory.store(buffer+U32(n*4),modules[n].handle,32);
    p.memory.store(needed,U32(modules.size()*4),32);
    return 1;
}

template<class Char>
U32 copy_module_filename(Process& p,std::basic_string_view<Char> name,U32 buffer,U32 capacity) {
    if(!capacity){p.set_error(122);return 0;}
    const auto length=std::min<std::size_t>(name.size(),capacity-1);
    if(!length)return 0;
    p.memory.check(buffer,(length+1)*sizeof(Char),Memory::Write);
    p.memory.copy_in(buffer,std::span(reinterpret_cast<const std::uint8_t*>(name.data()),length*sizeof(Char)));
    p.memory.store(buffer+U32(length*sizeof(Char)),0,sizeof(Char)*8);
    return U32(length);
}

template<bool Wide>
U32 guest_module_filename_ex(Process& p) {
    const auto module=arg(p,1);
    if(module) {
        if(!require_process_access(p,arg(p,0),process_query|process_vm_read))return 0;
    } else if(!require_process_access(p,arg(p,0),process_query|process_query_limited,true))return 0;
    const auto token=module?module:p.image_base;
    const auto name=token==p.image_base?p.options.image_name:p.module_name(token);
    if(name.empty()){p.set_error(6);return 0;}
    const auto path="C:\\Win2Win\\"+name;
    if constexpr(Wide)return copy_module_filename(p,std::u16string_view(guest_ansi_to_wide(path)),arg(p,2),arg(p,3));
    else return copy_module_filename(p,std::string_view(path),arg(p,2),arg(p,3));
}

U32 guest_read_process_memory(Process& p) {
    if(!require_process_access(p,arg(p,0),process_vm_read))return 0;
    const auto source=arg(p,1),destination=arg(p,2),count=arg(p,3),transferred=arg(p,4);
    if(transferred)p.memory.check(transferred,4,Memory::Write);
    try {
        p.memory.move_bytes(destination,source,count);
    } catch(const GuestFault& error) {
        if(error.kind!=FaultKind::memory)throw;
        if(transferred)p.memory.store(transferred,0,32);
        p.set_error(299); // ERROR_PARTIAL_COPY
        return 0;
    }
    if(transferred)p.memory.store(transferred,count,32);
    return 1;
}

U32 guest_bad_pointer(Process& p,unsigned permission) {
    try {p.memory.check(arg(p,0),arg(p,1),permission);}
    catch(const GuestFault& error) {
        if(error.kind!=FaultKind::memory)throw;
        return 1;
    }
    return 0;
}

#ifdef _WIN32
U32 guest_process_memory_info(Process& p) {
    if(!require_process_access(p,arg(p,0),process_query|process_query_limited,true))return 0;
    const auto destination=arg(p,1),capacity=arg(p,2);
    constexpr U32 base_size=40,extended_size=44,extended2_size=56;
    if(capacity<base_size){p.set_error(ERROR_INSUFFICIENT_BUFFER);return 0;}
    struct NativeCounters {
        PROCESS_MEMORY_COUNTERS_EX common;
        SIZE_T private_working_set;
        ULONG64 shared_commit;
    } counters{};
    auto length=capacity>=extended2_size?extended2_size:capacity>=extended_size?extended_size:base_size;
    auto* native=reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters);
    if(length==extended2_size &&
       (!::K32GetProcessMemoryInfo(::GetCurrentProcess(),native,sizeof counters) || counters.common.cb!=sizeof counters))
        length=extended_size;
    if(length!=extended2_size &&
       !::K32GetProcessMemoryInfo(::GetCurrentProcess(),native,sizeof counters.common)) {
        p.set_error(::GetLastError());
        return 0;
    }
    p.memory.check(destination,length,Memory::Write);
    const auto narrow_size=[](SIZE_T size){return U32(std::min<SIZE_T>(size,std::numeric_limits<U32>::max()));};
    const auto& c=counters.common;
    const std::array<U32,14> words{length,c.PageFaultCount,narrow_size(c.PeakWorkingSetSize),narrow_size(c.WorkingSetSize),
        narrow_size(c.QuotaPeakPagedPoolUsage),narrow_size(c.QuotaPagedPoolUsage),narrow_size(c.QuotaPeakNonPagedPoolUsage),
        narrow_size(c.QuotaNonPagedPoolUsage),narrow_size(c.PagefileUsage),narrow_size(c.PeakPagefileUsage),
        narrow_size(c.PrivateUsage),narrow_size(counters.private_working_set),U32(counters.shared_commit),U32(counters.shared_commit>>32)};
    for(U32 n=0;n<length/4;++n)p.memory.store(destination+n*4,words[n],32);
    return 1;
}
#endif

void install_process_inspection(Process& p) {
    kernel(p,"OpenProcess",3,open_guest_process);
    kernel(p,"GetProcessId",1,[](auto& q) {
        return require_process_access(q,arg(q,0),process_query|process_query_limited,true)?guest_process_id:0u;
    });
    kernel(p,"ReadProcessMemory",5,guest_read_process_memory);
    kernel(p,"FlushInstructionCache",3,[](auto&) {
        // Guest memory is separate from host executable code and the native
        // program never writes its dispatch instructions.
        return 1u;
    });
    kernel(p,"IsBadReadPtr",2,[](auto& q){return guest_bad_pointer(q,Memory::Read);});
    kernel(p,"IsBadWritePtr",2,[](auto& q){return guest_bad_pointer(q,Memory::Write);});
    const auto alias=[&](const char* name,unsigned count,U32(*function)(Process&)) {
        p.register_api("psapi.dll",name,count,function);
        kernel(p,("K32"+std::string(name)).c_str(),count,function);
    };
    alias("EnumProcesses",3,enum_guest_processes);
    alias("EnumProcessModules",4,enum_guest_modules);
    alias("GetModuleFileNameExA",4,guest_module_filename_ex<false>);
    alias("GetModuleFileNameExW",4,guest_module_filename_ex<true>);
#ifdef _WIN32
    alias("GetProcessMemoryInfo",3,guest_process_memory_info);
#endif
}

} // namespace

void release_timer_periods(Win32State& state) {
    for(const auto& [period,count]:state.timer_periods)
        for(U32 remaining=count;remaining;--remaining)(void)change_timer_period(period,false);
    state.timer_periods.clear();
}

namespace {
U32 load_library_ex(Process& process, bool wide) {
    constexpr U32 search_system32 = 0x800;
    if (arg(process,1) || (arg(process,2) & ~search_system32)) {
        process.set_error(87);
        return 0;
    }
    const auto address = arg(process,0);
    if (!address) return process.load_library({});
    const auto name = wide ? environment_narrow(process.read_wstring(address),1252) : process.read_string(address);
    return process.load_library(name);
}
} // namespace

U32 get_guest_startup_info(Process& process) {
    constexpr U32 startup_info_size = 68;
    const auto address = arg(process,0);
    zero(process.memory,address,startup_info_size);
    process.memory.store(address,startup_info_size,32);
    process.memory.store(address+56,process.state().stdin_handle,32);
    process.memory.store(address+60,process.state().stdout_handle,32);
    process.memory.store(address+64,process.state().stderr_handle,32);
    return 0;
}

void install_process_startup_apis(Process& p) {
    kernel(p,"LoadLibraryExW",3,[](auto& q){return load_library_ex(q,true);});
    kernel(p,"GetStartupInfoW",1,get_guest_startup_info);
    kernel(p,"IsValidCodePage",1,[](auto& q){
        const auto page = arg(q,0);
#ifdef _WIN32
        return U32(::IsValidCodePage(page) != FALSE);
#else
        return U32(page == 1252 || page == 437);
#endif
    });
}

void install_module_path_apis(Process& p) {
    kernel(p,"GetModuleFileNameW",3,[](Process& q){
        const auto token=arg(q,0), destination=arg(q,1), capacity=arg(q,2);
        if (!capacity) {
            q.set_error(122); // ERROR_INSUFFICIENT_BUFFER
            return 0u;
        }
        const auto name=!token || token==q.image_base?q.options.image_name:q.module_name(token);
        if (name.empty()) {
            q.memory.store(destination,0,16);
            q.set_error(126); // ERROR_MOD_NOT_FOUND
            return 0u;
        }
        const auto path=guest_ansi_to_wide("C:\\Win2Win\\"+name);
        if (capacity==1) q.memory.store(destination,0,16);
        else copy_module_filename(q,std::u16string_view(path),destination,capacity);
        const bool truncated=path.size()>=capacity;
        q.set_error(truncated?122u:0u);
        return truncated?capacity:U32(path.size());
    });
}

void install_thread_process_apis(Process& p) {
    kernel(p,"GetCurrentProcess",0,[](auto&){return guest_process_handle;});
    kernel(p,"GetCurrentThread",0,[](auto&){return guest_thread_handle;});
    kernel(p,"GetProcessTimes",5,get_process_times);
    kernel(p,"GetPriorityClass",1,get_priority_class);
    kernel(p,"SetPriorityClass",2,set_priority_class);
    kernel(p,"GetThreadPriority",1,get_thread_priority);
    kernel(p,"SetThreadPriority",2,set_thread_priority);
    kernel(p,"SetThreadIdealProcessor",2,set_thread_ideal_processor);
    kernel(p,"GetErrorMode",0,[](auto& q){return q.state().process_error_mode;});
    kernel(p,"SetErrorMode",1,set_error_mode);
    kernel(p,"GetThreadErrorMode",0,[](auto& q){return q.guest_thread_settings(guest_thread_handle)->error_mode;});
    kernel(p,"SetThreadErrorMode",2,set_thread_error_mode);
    kernel(p,"IsDebuggerPresent",0,[](auto&){return 0u;});
    kernel(p,"GetSystemInfo",1,[](auto& q){get_system_info(q,arg(q,0));return 0u;});
    kernel(p,"GlobalMemoryStatus",1,[](auto& q){return global_memory_status(q,false);});
    kernel(p,"GlobalMemoryStatusEx",1,[](auto& q){return global_memory_status(q,true);});
    kernel(p,"GetProcessAffinityMask",3,get_process_affinity);
    kernel(p,"SetProcessAffinityMask",2,[](auto& q){return set_guest_affinity(q,false);});
    kernel(p,"SetThreadAffinityMask",2,[](auto& q){return set_guest_affinity(q,true);});
    kernel(p,"GetCurrentThreadId",0,[](auto& q){return q.current_guest_thread_id();});
    kernel(p,"GetCurrentProcessId",0,[](auto&){return guest_process_id;});
    kernel(p,"CreateThread",6,[](auto& q){
        const auto flags=arg(q,4);
        if(arg(q,0) || flags&~0x00010004u)
            throw GuestFault(FaultKind::unsupported,q.cpu.eip,"guest thread security attributes or creation flags not implemented");
        return q.create_guest_thread(arg(q,2),arg(q,3),arg(q,1),(flags&4u)!=0,arg(q,5));
    });
    kernel(p,"ResumeThread",1,[](auto& q){return q.suspend_guest_thread(arg(q,0),false);});
    kernel(p,"SuspendThread",1,[](auto& q){return q.suspend_guest_thread(arg(q,0),true);});
    kernel(p,"GetExitCodeThread",2,[](auto& q){return q.get_guest_thread_exit_code(arg(q,0),arg(q,1));});
    kernel(p,"ExitThread",1,[](auto& q){q.exit_guest_thread(arg(q,0));return 0u;});
    kernel(p,"SetUnhandledExceptionFilter",1,[](auto& q){const auto prior=q.state().unhandled_exception_filter;q.state().unhandled_exception_filter=arg(q,0);return prior;});
    kernel(p,"UnhandledExceptionFilter",1,[](auto& q){const auto filter=q.state().unhandled_exception_filter;if(!filter)return 0u;const std::array<U32,1> arguments{arg(q,0)};return q.callback(filter,arguments);});
    kernel(p,"TerminateProcess",2,[](auto& q){if(!require_process_access(q,arg(q,0),process_terminate))return 0;q.exit(arg(q,1),false);return 1;});
    kernel(p,"TlsAlloc",0,[](auto& q){for(U32 n=0;n<1088;++n)if(!q.state().tls_used.contains(n)){q.state().tls_used.insert(n);q.state().tls[n]=0;return n;}q.set_error(8);return 0xffffffffu;});
    kernel(p,"TlsGetValue",1,[](auto& q){const auto n=arg(q,0);if(n>=1088){q.set_error(87);return 0u;}q.set_error(0);return q.state().tls.contains(n)?q.state().tls.at(n):0u;});
    kernel(p,"TlsSetValue",2,[](auto& q){const auto n=arg(q,0);if(n>=1088){q.set_error(87);return 0;}q.state().tls[n]=arg(q,1);return 1;});
    kernel(p,"TlsFree",1,[](auto& q){const auto n=arg(q,0);if(!q.state().tls_used.erase(n)){q.set_error(87);return 0;}q.clear_guest_tls(n);return 1;});
    kernel(p,"IsProcessorFeaturePresent",1,[](auto& q){
        const auto feature=arg(q,0);
        // Keep instruction probes consistent with the virtual CPUID profile.
        U32 mask;
        switch (feature) {
        case 2:  mask = 1u << 8;  break; // PF_COMPARE_EXCHANGE_DOUBLE
        case 6:  mask = 1u << 25; break; // PF_XMMI_INSTRUCTIONS_AVAILABLE
        case 8:  mask = 1u << 4;  break; // PF_RDTSC_INSTRUCTION_AVAILABLE
        case 10: mask = 1u << 26; break; // PF_XMMI64_INSTRUCTIONS_AVAILABLE
        default: return 0u;
        }
        Cpu reported{};
        reported.r[EAX] = 1;
        cpuid(reported);
        return U32((reported.r[EDX] & mask) != 0);
    });
    kernel(p,"GetModuleHandleA",1,[](auto& q){auto at=arg(q,0);return at?q.module(q.read_string(at)):q.image_base;});
    kernel(p,"GetModuleHandleW",1,[](auto& q){const auto at=arg(q,0);return at?q.module(environment_narrow(q.read_wstring(at),1252)):q.image_base;});
    for(bool unicode:{false,true})kernel(p,unicode?"GetModuleHandleExW":"GetModuleHandleExA",3,[unicode](auto& q){
        const auto flags=arg(q,0),input=arg(q,1),output=arg(q,2);
        const bool from_address=(flags&4u)!=0;
        if(!output){q.set_error(87);return 0u;}
        q.memory.check(output,4,Memory::Write);
        if((flags&~7u) || (flags&3u)==3u || (from_address && !input)) {
            q.memory.store(output,0,32);q.set_error(87);return 0u;
        }
        std::string name;
        if(input && !from_address)name=unicode?environment_narrow(q.read_wstring(input),1252):q.read_string(input);
        const auto module=q.module_handle_ex(name,from_address?std::optional<U32>{input}:std::nullopt,
                                             (flags&2u)!=0,(flags&1u)!=0);
        q.memory.store(output,module,32);
        return module?1u:0u;
    });
    kernel(p,"LoadLibraryA",1,[](auto& q){const auto at=arg(q,0);return q.load_library(at?q.read_string(at):std::string{});});
    kernel(p,"LoadLibraryExA",3,[](auto& q){return load_library_ex(q,false);});
    kernel(p,"FreeLibrary",1,[](auto& q){return U32(q.free_library(arg(q,0)));});
    kernel(p,"DisableThreadLibraryCalls",1,[](auto& q){return U32(q.disable_module_thread_notifications(arg(q,0)));});
    kernel(p,"GetProcAddress",2,[](auto& q){
        const auto name=q.module_name(arg(q,0));
        if(name.empty()){q.set_error(6);return 0u;}
        const auto pointer=arg(q,1);
        const auto symbol=pointer<0x10000?"#"+std::to_string(pointer):q.read_string(pointer);
        const auto target=q.lookup_export(Process::ExportLookup::win32,name,symbol);
        if(!target)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"unmodelled dynamic export "+name+"!"+symbol);
        return target;
    });
    kernel(p,"GetModuleFileNameA",3,[](auto& q){
        const auto token=arg(q,0);
        const auto name=!token || token==q.image_base?q.options.image_name:q.module_name(token);
        if(name.empty()){q.set_error(6);return 0u;}
        const auto destination=arg(q,1),capacity=arg(q,2);
        if(!capacity){q.set_error(122);return 0u;}
        const auto path="C:\\Win2Win\\"+name;
        if(capacity==1)q.memory.store(destination,0,8);
        else copy_module_filename(q,std::string_view(path),destination,capacity);
        if(path.size()>=capacity){q.set_error(122);return capacity;}
        return U32(path.size());
    });
    kernel(p,"GetVersion",0,[](auto&){
        return (guest_version[2]<<16)|(guest_version[0]<<8)|guest_version[1];
    });
    kernel(p,"GetVersionExA",1,[](auto& q){return get_guest_version(q,false);});
    kernel(p,"GetVersionExW",1,[](auto& q){return get_guest_version(q,true);});
    kernel(p,"VerifyVersionInfoA",4,[](auto& q){return verify_guest_version(q,false);});
    kernel(p,"VerifyVersionInfoW",4,[](auto& q){return verify_guest_version(q,true);});
    p.register_api("kernel32.dll","VerSetConditionMask",4,set_version_condition_mask,false,true);
    kernel(p,"GetTickCount",0,[](auto& q){return guest_milliseconds(q);});
    kernel(p,"MulDiv",3,multiply_divide);
    p.register_api("winmm.dll","timeGetTime",0,[](auto& q){return multimedia_milliseconds(q);});
    p.register_api("winmm.dll","timeGetDevCaps",2,[](auto& q) {
        const auto output=arg(q,0),size=arg(q,1);
        // TIMECAPS is two guest UINTs. Windows accepts larger caller buffers.
        if(!output || size<8)return timer_no_can_do;
        q.memory.check(output,8,Memory::Write);
        const auto [minimum,maximum]=timer_caps();
        q.memory.store(output,minimum,32);q.memory.store(output+4,maximum,32);
        return timer_no_error;
    });
    p.register_api("winmm.dll","timeBeginPeriod",1,[](auto& q) {
        const auto period=arg(q,0);const auto [minimum,maximum]=timer_caps();
        if(period<minimum || period>maximum)return timer_no_can_do;
        auto& count=q.state().timer_periods[period];
        if(count==std::numeric_limits<U32>::max())return timer_no_can_do;
        const auto result=change_timer_period(period,true);
        if(result==timer_no_error)++count;
        else if(!count)q.state().timer_periods.erase(period);
        return result;
    });
    p.register_api("winmm.dll","timeEndPeriod",1,[](auto& q) {
        const auto period=arg(q,0);const auto [minimum,maximum]=timer_caps();
        if(period<minimum || period>maximum)return timer_no_can_do;
        const auto found=q.state().timer_periods.find(period);
        if(found==q.state().timer_periods.end())return timer_no_can_do;
        const auto result=change_timer_period(period,false);
        if(result==timer_no_error && !--found->second)q.state().timer_periods.erase(found);
        return result;
    });
    kernel(p,"QueryPerformanceCounter",1,[](auto& q){auto output=arg(q,0);q.memory.check(output,8,Memory::Write);std::uint64_t value{};
#ifdef _WIN32
        LARGE_INTEGER counter{};if(!::QueryPerformanceCounter(&counter)){q.set_error(::GetLastError());return 0;}value=std::uint64_t(counter.QuadPart);
#else
        value=std::uint64_t(std::chrono::steady_clock::now().time_since_epoch().count());
#endif
        q.memory.store(output,U32(value),32);q.memory.store(output+4,U32(value>>32),32);return 1;});
    kernel(p,"QueryPerformanceFrequency",1,[](auto& q){auto output=arg(q,0);q.memory.check(output,8,Memory::Write);std::uint64_t value{};
#ifdef _WIN32
        LARGE_INTEGER frequency{};if(!::QueryPerformanceFrequency(&frequency)){q.set_error(::GetLastError());return 0;}value=std::uint64_t(frequency.QuadPart);
#else
        value=std::uint64_t(std::chrono::steady_clock::period::den)/std::chrono::steady_clock::period::num;
#endif
        q.memory.store(output,U32(value),32);q.memory.store(output+4,U32(value>>32),32);return 1;});
    kernel(p,"GetSystemTimeAsFileTime",1,[](auto& q){auto output=arg(q,0);q.memory.check(output,8,Memory::Write);std::uint64_t ticks{};
#ifdef _WIN32
        FILETIME value{};::GetSystemTimeAsFileTime(&value);ticks=(std::uint64_t(value.dwHighDateTime)<<32)|value.dwLowDateTime;
#else
        const auto elapsed=std::chrono::system_clock::now().time_since_epoch();ticks=116444736000000000ull+std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count()/100;
#endif
        q.memory.store(output,U32(ticks),32);q.memory.store(output+4,U32(ticks>>32),32);return 0;});
    kernel(p,"GetSystemTime",1,[](auto& q){system_time(q,arg(q,0),false);return 0;});
    kernel(p,"GetLocalTime",1,[](auto& q){system_time(q,arg(q,0),true);return 0;});
    kernel(p,"GetTimeZoneInformation",1,[](auto& q){auto out=arg(q,0);q.memory.check(out,172,Memory::Write);
#ifdef _WIN32
        TIME_ZONE_INFORMATION zone{};static_assert(sizeof(zone)==172);auto result=::GetTimeZoneInformation(&zone);if(result==TIME_ZONE_ID_INVALID){q.set_error(::GetLastError());return 0xffffffffu;}q.memory.copy_in(out,std::span(reinterpret_cast<const std::uint8_t*>(&zone),sizeof(zone)));return U32(result);
#else
        zero(q.memory,out,172);for(unsigned n=0;n<3;++n){q.memory.store(out+4+n*2,U32("UTC"[n]),16);q.memory.store(out+88+n*2,U32("UTC"[n]),16);}return 0u;
#endif
    });
    kernel(p,"FileTimeToSystemTime",2,[](auto& q){auto input=arg(q,0),output=arg(q,1);const auto low=q.memory.load(input,32),high=q.memory.load(input+4,32);
#ifdef _WIN32
        FILETIME ft{low,high};SYSTEMTIME st{};if(!::FileTimeToSystemTime(&ft,&st)){q.set_error(::GetLastError());return 0;}q.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(&st),sizeof(st)));
#else
        const auto ticks=(std::uint64_t(high)<<32)|low;if(ticks>0x7fffffffffffffffull){q.set_error(87);return 0;}
        const auto seconds=std::int64_t(ticks/10000000ull)-11644473600ll;const time_t stamp=time_t(seconds);std::tm tm{};if(!gmtime_r(&stamp,&tm)){q.set_error(87);return 0;}
        const std::array<unsigned,8> fields{unsigned(tm.tm_year+1900),unsigned(tm.tm_mon+1),unsigned(tm.tm_wday),unsigned(tm.tm_mday),unsigned(tm.tm_hour),unsigned(tm.tm_min),unsigned(tm.tm_sec),unsigned((ticks%10000000ull)/10000)};
        q.memory.check(output,16,Memory::Write);for(unsigned n=0;n<8;++n)q.memory.store(output+n*2,fields[n],16);
#endif
        return 1;});
    kernel(p,"FileTimeToLocalFileTime",2,[](auto& q){auto input=arg(q,0),output=arg(q,1);U32 low=q.memory.load(input,32),high=q.memory.load(input+4,32);
#ifdef _WIN32
        FILETIME src{low,high},dest{};if(!::FileTimeToLocalFileTime(&src,&dest)){q.set_error(::GetLastError());return 0;}low=dest.dwLowDateTime;high=dest.dwHighDateTime;
#endif
        q.memory.check(output,8,Memory::Write);q.memory.store(output,low,32);q.memory.store(output+4,high,32);return 1;});
    kernel(p,"CreateToolhelp32Snapshot",2,create_module_snapshot);
    kernel(p,"Module32First",2,[](auto& q){return read_module_snapshot<char>(q,true);});
    kernel(p,"Module32Next",2,[](auto& q){return read_module_snapshot<char>(q,false);});
    kernel(p,"Module32FirstW",2,[](auto& q){return read_module_snapshot<char16_t>(q,true);});
    kernel(p,"Module32NextW",2,[](auto& q){return read_module_snapshot<char16_t>(q,false);});
    install_process_inspection(p);
}

}
