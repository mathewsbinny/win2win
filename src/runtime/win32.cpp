#include "guest_path.hpp"
#include "file_overlap.hpp"
#include "stream_hglobal.hpp"
#include <utility>
#include <type_traits>
#include "win2win/process.hpp"
#include "win2win/x87.hpp"
#include "win2win/hash.hpp"
#include "win2win/cpuid.hpp"
#include "win2win/win32_state.hpp"
#include "win2win/nls_reference.hpp"
#include <algorithm>
#include <atomic>
#include <bit>
#include <random>
#include <chrono>
#include <clocale>
#include <cmath>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string_view>
#include <thread>
#include <system_error>
#include <cerrno>
#include <sys/stat.h>
#include <fcntl.h>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <commdlg.h>
#include <cderr.h>
#include <psapi.h>
#include <winioctl.h>
#include <sddl.h>
#include <shlobj.h>
#include <io.h>
#else
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#endif
extern "C" void wr_x87_217_r243(void*, void*, wr::U32*);
extern "C" void wr_x87_217_r250(void*, void*, wr::U32*);
extern "C" void wr_x87_221_m0(void*, void*, wr::U32*);
extern "C" void wr_x87_221_m3(void*, void*, wr::U32*);

namespace wr {
Win32State::Win32State() {
    for(const auto& [name,value]:environment)
        crt_environment.emplace(name,CrtEnvironmentEntry{value});
#ifdef _WIN32
    FILETIME creation{},exit{},kernel{},user{};
    if(::GetProcessTimes(::GetCurrentProcess(),&creation,&exit,&kernel,&user)) {
        process_kernel_start=(std::uint64_t(kernel.dwHighDateTime)<<32)|kernel.dwLowDateTime;
        process_user_start=(std::uint64_t(user.dwHighDateTime)<<32)|user.dwLowDateTime;
    }
#endif
}

bool GuestOrdinalNameLess::operator()(std::u16string_view left,std::u16string_view right) const {
    if(left.empty() || right.empty())return left.size()<right.size();
#ifdef _WIN32
    const auto comparison=::CompareStringOrdinal(reinterpret_cast<const wchar_t*>(left.data()),int(left.size()),
        reinterpret_cast<const wchar_t*>(right.data()),int(right.size()),TRUE);
    if(!comparison)throw std::runtime_error("could not compare guest names");
    return comparison==CSTR_LESS_THAN;
#else
    const auto upper=[](char16_t ch) {
        const auto* row=nls_row(ch);
        return row?row->upper:U32(ch);
    };
    return std::lexicographical_compare(left.begin(),left.end(),right.begin(),right.end(),
        [&](char16_t a,char16_t b){return upper(a)<upper(b);});
#endif
}

namespace {
U32 arg(Process& p,unsigned n){return p.argument(n);}

constexpr U32 guest_process_handle = 0xffffffffu;
constexpr U32 guest_thread_handle = 0xfffffffeu;
constexpr U32 guest_process_id=Process::guest_process_id;
constexpr U32 process_all_access=0x001fffffu,process_terminate=0x0001u,process_vm_read=0x0010u,
    process_dup_handle=0x0040u,process_set_information=0x0200u,process_query=0x0400u,process_query_limited=0x1000u;

std::optional<U32> guest_process_access(Process& process,U32 handle) {
    if(handle==guest_process_handle)return process_all_access;
    const auto& handles=process.state().process_aliases;
    const auto found=handles.find(handle);
    return found==handles.end()?std::nullopt:std::optional<U32>(found->second);
}

bool require_process_access(Process& process,U32 handle,U32 requested,bool any=false) {
    const auto granted=guest_process_access(process,handle);
    if(!granted){process.set_error(6);return false;}
    if(any?!(requested&*granted):(requested&*granted)!=requested){process.set_error(5);return false;}
    return true;
}

constexpr U32 timer_no_error = 0;
constexpr U32 timer_no_can_do = 97;

std::pair<U32,U32> timer_caps() {
    static const auto cached=[] {
#ifdef _WIN32
    // Capability discovery is side-effect free. Resolve dynamically so this
    // bridge adds no WinMM link dependency and never changes host resolution.
    struct NativeTimeCaps { UINT minimum, maximum; };
    using Query=UINT(WINAPI*)(NativeTimeCaps*,UINT);
    const auto module=::LoadLibraryExW(L"winmm.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(module) {
        const auto query=reinterpret_cast<Query>(::GetProcAddress(module,"timeGetDevCaps"));
        NativeTimeCaps caps{};
        const auto result=query?query(&caps,sizeof(caps)):timer_no_can_do;
        ::FreeLibrary(module);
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

U32 guest_milliseconds(Process& process) {
    return U32(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now()-process.state().clock_start).count());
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

[[noreturn]] void wait_budget_fault(Process& process,const char* operation,U32 limit) {
    throw GuestFault(FaultKind::budget,process.cpu.eip,std::string(operation)+
        " exceeds the runtime API wait budget ("+std::to_string(limit)+" ms)");
}

constexpr U32 wait_io_completion=0xc0;
bool deliver_user_apcs(Process& process,bool alertable);

bool sleep_guest(Process& process,U32 milliseconds,bool alertable=false) {
    if(alertable)process.poll_async_io(true);
    if(deliver_user_apcs(process,alertable))return true;
    if(milliseconds>process.options.wait_budget_ms)
        wait_budget_fault(process,"host sleep",process.options.wait_budget_ms);
    if(!milliseconds){std::this_thread::yield();return false;}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(milliseconds);
    const auto poll=[&process,alertable,deadline]() -> std::optional<U32> {
        if(alertable || process.has_pending_io())process.poll_async_io(true);
        if(process.exited())return 0u;
        if(deliver_user_apcs(process,alertable))return wait_io_completion;
        if(std::chrono::steady_clock::now()>=deadline)return 0u;
        return {};
    };
    if(process.can_park_guest_worker()) {
        process.park_guest_worker(poll);
        return false; // The original API dispatch completes when the worker wakes.
    }
    while(!process.exited()) {
        if(const auto result=poll())return *result==wait_io_completion;
        if(!process.state().callback_depth && process.schedule_guest_worker())continue;
        const auto wake=(process.has_pending_io() || process.has_parked_guest_workers())?
            std::min(deadline,std::chrono::steady_clock::now()+std::chrono::milliseconds(1)):deadline;
        std::this_thread::sleep_until(wake);
    }
    return false;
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

// The existing compatibility profile represents Windows 2000 Workstation.
constexpr std::array<U32,8> guest_version{0,5,2195,2,0,0,0,1};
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

using ApiFunction=std::function<U32(Process&)>;
void kernel(Process& p,const std::string& name,unsigned args,ApiFunction function){p.register_api("kernel32.dll",name,args,std::move(function));}
void zero(Memory& memory,U32 pointer,std::size_t count){memory.fill(pointer,count,0);}
U32 file_error(int value) {
    switch(value){case ENOENT:return 2;case ENOTDIR:return 3;case EACCES:case EPERM:return 5;case EBADF:return 6;
    case ENOMEM:case EMFILE:case ENFILE:return 8;case EEXIST:return 80;case ENOSPC:return 112;case EINVAL:return 87;case EPIPE:return 109;default:return 31;}
}
#ifdef _WIN32
HANDLE file_handle(const Win32State::File& f) {
    if(f.pipe)return f.pipe->host.get();
    return reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(f.stream.get())));
}
#endif
std::optional<std::uint64_t> file_size(Process& process,const Win32State::File& file) {
#ifdef _WIN32
    LARGE_INTEGER info{};
    if(!::GetFileSizeEx(file_handle(file),&info)){process.set_error(::GetLastError());return {};}
    const auto length=info.QuadPart;
#else
    struct stat info{};
    if(fstat(fileno(file.stream.get()),&info)){process.set_error(file_error(errno));return {};}
    const auto length=info.st_size;
#endif
    if(length<0){process.set_error(87);return {};}
    return std::uint64_t(length);
}
std::optional<std::uint64_t> seek_file(Process& process,const Win32State::File& file,std::int64_t distance,U32 method) {
#ifdef _WIN32
    LARGE_INTEGER move{},where{};move.QuadPart=distance;
    if(!::SetFilePointerEx(file_handle(file),move,&where,method)){process.set_error(::GetLastError());return {};}
    const auto position=where.QuadPart;
#else
    static_assert(sizeof(off_t)>=8);
    const auto origin=method==0?SEEK_SET:method==1?SEEK_CUR:SEEK_END;
    const auto position=::lseek(fileno(file.stream.get()),off_t(distance),origin);
    if(position<0){process.set_error(errno==EINVAL?131:file_error(errno));return {};}
#endif
    if(position<0){process.set_error(6);return {};}
    return std::uint64_t(position);
}

std::uint64_t read_u64(Memory& memory,U32 address) {
    std::uint64_t value{};
    memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value),sizeof(value)));
    return value;
}
void write_u64(Memory& memory,U32 address,std::uint64_t value) {
    memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)));
}

#ifdef _WIN32
FILETIME native_filetime(std::uint64_t value){return {U32(value),U32(value>>32)};}
std::uint64_t filetime_value(const FILETIME& value){return (std::uint64_t(value.dwHighDateTime)<<32)|value.dwLowDateTime;}
#else
constexpr auto filetime_epoch=std::chrono::sys_days{std::chrono::year{1601}/1/1};
constexpr std::uint64_t filetime_ticks_per_second=10000000;

std::optional<std::uint64_t> utc_filetime(unsigned year,unsigned month,unsigned day,
                                          unsigned hour,unsigned minute,unsigned second,unsigned millis) {
    using namespace std::chrono;
    const year_month_day date{std::chrono::year{int(year)},std::chrono::month{month},std::chrono::day{day}};
    if(year<1601 || year>30827 || !date.ok() || hour>23 || minute>59 || second>59 || millis>999)return {};
    const auto since_epoch=sys_days{date}-filetime_epoch+hours{hour}+minutes{minute}+seconds{second}+milliseconds{millis};
    const auto elapsed=std::uint64_t(duration_cast<milliseconds>(since_epoch).count());
    if(elapsed>std::uint64_t(std::numeric_limits<std::int64_t>::max())/10000u)return {};
    return elapsed*10000u;
}
#endif

U32 system_time_to_filetime(Process& process) {
    const auto input=arg(process,0),output=arg(process,1);
    std::array<std::uint16_t,8> words{};
    process.memory.copy_out(input,std::span(reinterpret_cast<std::uint8_t*>(words.data()),sizeof(words)));
#ifdef _WIN32
    const SYSTEMTIME time{words[0],words[1],words[2],words[3],words[4],words[5],words[6],words[7]};
    FILETIME value{};
    if(!::SystemTimeToFileTime(&time,&value)){process.set_error(::GetLastError());return 0;}
    const auto ticks=filetime_value(value);
#else
    const auto result=utc_filetime(words[0],words[1],words[3],words[4],words[5],words[6],words[7]);
    if(!result){process.set_error(87);return 0;}
    const auto ticks=*result;
#endif
    write_u64(process.memory,output,ticks);
    return 1;
}

U32 dos_time_to_filetime(Process& process) {
    const auto date=std::uint16_t(arg(process,0)),time=std::uint16_t(arg(process,1));
#ifdef _WIN32
    FILETIME value{};
    if(!::DosDateTimeToFileTime(date,time,&value)){process.set_error(::GetLastError());return 0;}
    const auto ticks=filetime_value(value);
#else
    const auto result=utc_filetime(1980u+(date>>9),(date>>5)&15u,date&31u,time>>11,(time>>5)&63u,(time&31u)*2u,0);
    if(!result){process.set_error(87);return 0;}
    const auto ticks=*result;
#endif
    write_u64(process.memory,arg(process,2),ticks);
    return 1;
}

U32 filetime_to_dos_time(Process& process) {
    const auto input=read_u64(process.memory,arg(process,0));
    std::uint16_t date{},time{};
#ifdef _WIN32
    const auto value=native_filetime(input);
    if(!::FileTimeToDosDateTime(&value,&date,&time)){process.set_error(::GetLastError());return 0;}
#else
    using namespace std::chrono;
    constexpr auto interval=2*filetime_ticks_per_second;
    const auto instant=filetime_epoch+seconds{(input/interval+(input%interval!=0))*2};
    const auto day=floor<days>(instant);
    if(day<sys_days{year{1980}/1/1} || day>=sys_days{year{2108}/1/1}){process.set_error(87);return 0;}
    const year_month_day ymd{day};
    const hh_mm_ss clock{instant-day};
    date=std::uint16_t(((int(ymd.year())-1980)<<9)|(unsigned(ymd.month())<<5)|unsigned(ymd.day()));
    time=std::uint16_t((clock.hours().count()<<11)|(clock.minutes().count()<<5)|(clock.seconds().count()/2));
#endif
    const auto date_out=arg(process,1),time_out=arg(process,2);
    auto guard=process.memory.lock();
    process.memory.check(date_out,2,Memory::Write);
    process.memory.check(time_out,2,Memory::Write);
    process.memory.store(date_out,date,16);
    process.memory.store(time_out,time,16);
    return 1;
}

U32 set_file_time(Process& process) {
    const auto it=process.state().files.find(arg(process,0));
    if(it==process.state().files.end()){process.set_error(6);return 0;}
    if(!process.options.allow_file_write || !it->second.owned || !it->second.write){process.set_error(5);return 0;}
    std::array<std::optional<std::uint64_t>,3> values{};
    for(unsigned index=0;index<values.size();++index) {
        const auto pointer=arg(process,index+1);
        if(pointer)values[index]=read_u64(process.memory,pointer);
    }
#ifdef _WIN32
    const auto create=native_filetime(values[0].value_or(0));
    const auto access=native_filetime(values[1].value_or(0));
    const auto write=native_filetime(values[2].value_or(0));
    if(!::SetFileTime(file_handle(it->second),values[0]?&create:nullptr,values[1]?&access:nullptr,values[2]?&write:nullptr)) {
        process.set_error(::GetLastError());return 0;
    }
#else
    if(values[0].value_or(0)){process.set_error(50);return 0;}
    std::array<timespec,2> times{};
    for(unsigned index=0;index<times.size();++index) {
        const auto ticks=values[index+1].value_or(0);
        if(!ticks){times[index].tv_nsec=UTIME_OMIT;continue;}
        if(ticks==std::numeric_limits<std::uint64_t>::max()){process.set_error(50);return 0;}
        if(ticks>std::uint64_t(std::numeric_limits<std::int64_t>::max())){process.set_error(87);return 0;}
        constexpr auto unix_epoch=std::chrono::sys_days{std::chrono::year{1970}/1/1};
        const auto epoch_offset=std::chrono::duration_cast<std::chrono::seconds>(unix_epoch-filetime_epoch).count();
        times[index].tv_sec=static_cast<time_t>(std::int64_t(ticks/filetime_ticks_per_second)-epoch_offset);
        times[index].tv_nsec=long((ticks%filetime_ticks_per_second)*100);
    }
    if(::futimens(fileno(it->second.stream.get()),times.data())){process.set_error(file_error(errno));return 0;}
#endif
    return 1;
}
U32 stream_type(std::FILE* file) {
#ifdef _WIN32
    return ::GetFileType(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(file))));
#else
    struct stat st{};if(fstat(fileno(file),&st))return 0;
    if(S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))return 3;
    return S_ISCHR(st.st_mode)?2u:1u;
#endif
}
std::u16string guest_text(Process& process,U32 pointer,bool unicode,std::size_t maximum);

std::filesystem::path resolve_guest_path(Process& p,std::u16string local,bool drive_root=false) {
    std::replace(local.begin(),local.end(),u'\\',u'/');
    // A single leading separator means the root of the current virtual drive.
    if(local.starts_with(u'/') && !local.starts_with(u"//")) {
        local.insert(0,u"C:");
        drive_root=true;
    }
    auto folded=local;for(auto& ch:folded)if(ch>=u'A' && ch<=u'Z')ch=char16_t(ch+(u'a'-u'A'));
    if(folded==u"c:/win2win" || folded==u"c:/win2win/")local=u".";
    else if(folded.starts_with(u"c:/win2win/"))local.erase(0,13);
    else if(drive_root && (folded==u"c:" || folded==u"c:/"))local=u".";
    else if(drive_root && folded.starts_with(u"c:/"))local.erase(0,3);
    if(local.empty() || local.find(u':')!=std::u16string::npos || local.starts_with(u'/'))throw GuestFault(FaultKind::unsupported,p.cpu.eip,"absolute guest paths are not enabled");
    auto result=std::filesystem::weakly_canonical(p.options.data_root/std::filesystem::path(local));
    auto root=p.options.data_root.begin(),file=result.begin();
    for(;root!=p.options.data_root.end();++root,++file)if(file==result.end() || *file!=*root)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"guest path escapes configured data root");
    return result;
}

std::filesystem::path guest_path(Process& process,U32 pointer,bool unicode=false) {
    return resolve_guest_path(process,guest_text(process,pointer,unicode,32768));
}

U32 logical_drive_strings(Process& process,bool unicode) {
    constexpr std::array<char,5> ansi{'C',':','\\','\0','\0'};
    constexpr std::array<char16_t,5> wide{u'C',u':',u'\\',u'\0',u'\0'};
    if(arg(process,0)<ansi.size())return U32(ansi.size());
    const auto output=arg(process,1);
    if(unicode) {
        process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(wide.data()),sizeof(wide)));
    } else {
        process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(ansi.data()),ansi.size()));
    }
    return U32(ansi.size()-1);
}

std::filesystem::path disk_directory(Process& process,U32 pointer,bool unicode) {
    if(!pointer)return process.options.data_root;
    auto name=guest_text(process,pointer,unicode,32768);
    if(name.size()>=2 && name[1]==u':' && name[0]!=u'C' && name[0]!=u'c') {
        process.set_error(15); // ERROR_INVALID_DRIVE
        return {};
    }
    if(name.empty() || name.starts_with(u'/') || name.starts_with(u'\\')) {
        process.set_error(3); // ERROR_PATH_NOT_FOUND
        return {};
    }
    return resolve_guest_path(process,std::move(name),true);
}

U32 disk_free_space(Process& process,bool unicode,bool extended) {
    const auto directory=disk_directory(process,arg(process,0),unicode);
    if(directory.empty())return 0;
    std::array<std::uint64_t,4> values{};
#ifdef _WIN32
    if(extended) {
        ULARGE_INTEGER available{},capacity{},free{};
        if(!::GetDiskFreeSpaceExW(directory.c_str(),&available,&capacity,&free)) {
            process.set_error(::GetLastError());
            return 0;
        }
        values={available.QuadPart,capacity.QuadPart,free.QuadPart};
    } else {
        // Query the volume that backs this directory, including mounted volumes.
        // The host path never becomes a guest-visible drive name.
        std::vector<wchar_t> volume(32768);
        DWORD sectors{},bytes{},available{},capacity{};
        if(!::GetVolumePathNameW(directory.c_str(),volume.data(),DWORD(volume.size())) ||
           !::GetDiskFreeSpaceW(volume.data(),&sectors,&bytes,&available,&capacity)) {
            process.set_error(::GetLastError());
            return 0;
        }
        values={sectors,bytes,available,capacity};
    }
#else
    std::error_code error;
    if(!std::filesystem::is_directory(directory,error)) {
        process.set_error(error && error.value()!=ENOENT && error.value()!=ENOTDIR?file_error(error.value()):3);
        return 0;
    }
    if(extended) {
        const auto space=std::filesystem::space(directory,error);
        if(error) {process.set_error(file_error(error.value()));return 0;}
        values={space.available,space.capacity,space.free};
    } else {
        struct statvfs stats{};
        if(::statvfs(directory.c_str(),&stats)) {process.set_error(file_error(errno));return 0;}
        constexpr unsigned bytes_per_sector=512;
        const auto block=stats.f_frsize?stats.f_frsize:stats.f_bsize;
        const auto limit=std::uint64_t(std::numeric_limits<U32>::max());
        values={std::max<std::uint64_t>(1,block/bytes_per_sector),bytes_per_sector,
            std::min(limit,std::uint64_t(stats.f_bavail)),std::min(limit,std::uint64_t(stats.f_blocks))};
    }
#endif
    const auto count=extended?3u:4u;
    for(unsigned index=0;index<count;++index) {
        const auto output=arg(process,index+1);
        if(output)process.memory.check(output,extended?8:4,Memory::Write);
    }
    for(unsigned index=0;index<count;++index) {
        const auto output=arg(process,index+1);
        if(output) {
            if(extended)write_u64(process.memory,output,values[index]);
            else process.memory.store(output,U32(values[index]),32);
        }
    }
    return 1;
}

U32 heap_create(Process& p,U32 flags,U32 initial,U32 maximum) {
    if(flags&~0x00000001u || (maximum && initial>maximum)){p.set_error(87);return 0;}
    // Heap layout is guest-owned, but the documented page-rounded maximum is
    // an upper bound for both in-place and moving reallocations.
    const auto rounded=(std::uint64_t(maximum)+4095u)&~std::uint64_t(4095u);
    if(rounded>0xffffffffu){p.set_error(8);return 0;}
    const auto id=p.state().next_heap;p.state().next_heap+=16;p.state().heaps[id]={U32(rounded),{}};return id;
}
U32 owned_allocation(Process& p,U32 size) {
    const auto pointer=p.virtual_alloc(0,std::max(size,1u),0x3000,0x04);
    // This reservation belongs to an API allocator, not the guest VirtualAlloc
    // caller. Only the corresponding Heap/Global/Local free may release it.
    if(pointer)p.state().virtual_reservations.erase(pointer);
    return pointer;
}
constexpr U32 guest_heap_max_block_size = 128u * 1024 * 1024;
U32 heap_allocate(Process& p,U32 heap,U32 flags,U32 size) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~9u){p.set_error(87);return 0;}
    if(size>guest_heap_max_block_size){p.set_error(8);return 0;}
    if(const auto maximum=it->second.maximum) {
        std::uint64_t total=size;
        for(const auto& [at,n]:it->second.blocks){(void)at;total+=n;}
        if(total>maximum){p.set_error(8);return 0;}
    }
    const auto pointer=owned_allocation(p,size);if(pointer)it->second.blocks[pointer]=size;return pointer;
}
U32 heap_free(Process& p,U32 heap,U32 flags,U32 pointer) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~1u){p.set_error(87);return 0;}
    if(!pointer)return 1;auto block=it->second.blocks.find(pointer);if(block==it->second.blocks.end()){p.set_error(87);return 0;}
    p.memory.release(pointer);it->second.blocks.erase(block);return 1;
}
U32 heap_reallocate(Process& p,U32 heap,U32 flags,U32 pointer,U32 size) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~0x19u){p.set_error(87);return 0;}
    auto block=it->second.blocks.find(pointer);if(block==it->second.blocks.end()){p.set_error(87);return 0;}
    const auto prior=block->second;const auto allocation=p.memory.allocation(pointer);
    // Check the budget before the in-place shortcut as well as before a move.
    // Failure must preserve the original allocation, bytes and requested size.
    if(size>guest_heap_max_block_size){p.set_error(8);return 0;}
    if(const auto maximum=it->second.maximum) {
        std::uint64_t total=size;
        for(const auto& [at,n]:it->second.blocks)if(at!=pointer)total+=n;
        if(total>maximum){p.set_error(8);return 0;}
    }
    if(size<=allocation.size){if((flags&8u) && size>prior)zero(p.memory,pointer+prior,size-prior);block->second=size;return pointer;}
    if(flags&0x10){p.set_error(8);return 0;}
    auto replacement=owned_allocation(p,size);if(!replacement)return 0;
    try {p.memory.move_bytes(replacement,pointer,std::min(prior,size));p.memory.release(pointer);}
    catch(...){p.memory.release(replacement);throw;}
    it->second.blocks.erase(pointer);it->second.blocks[replacement]=size;return replacement;
}
constexpr U32 legacy_movable=0x02,legacy_zero=0x40,legacy_modify=0x80;
constexpr U32 legacy_shared=0x2000,legacy_discarded=0x4000,legacy_invalid_handle=0x8000;
constexpr U32 legacy_max_size=512u*1024*1024;

U32 next_movable_memory_handle(Win32State& state) {
    // Win32 movable handles carry a low tag bit distinct from aligned pointers.
    const auto handle=state.next_handle|4u;
    state.next_handle+=16;
    return handle;
}

U32 allocate_legacy_block(Process& process,U32 flags,U32 size,bool global=false) {
    const auto allowed=legacy_movable|legacy_zero|(global?legacy_shared:0u);
    if(flags&~allowed)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported GlobalAlloc/LocalAlloc flags");
    if(size>legacy_max_size) {process.set_error(8);return 0;}
    const bool movable=(flags&legacy_movable)!=0;
    if(!movable)size=std::max(size,1u);
    const auto pointer=size?owned_allocation(process,size):0u;
    if(size && !pointer)return 0;
    auto& state=process.state();
    const auto handle=movable?next_movable_memory_handle(state):pointer;
    try {state.legacy_blocks.emplace(handle,Win32State::LegacyBlock{pointer,size,0,movable,global});}
    catch(...) {if(pointer)process.memory.release(pointer);throw;}
    return handle;
}

U32 free_legacy_block(Process& process,U32 handle) {
    if(!handle)return 0;
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(handle);
    if(found==blocks.end()) {process.set_error(6);return handle;}
    if(found->second.clipboard_owned) {process.set_error(5);return handle;}
    if(found->second.pointer)process.memory.release(found->second.pointer);
    blocks.erase(found);
    return 0;
}

U32 lock_legacy_block(Process& process) {
    const auto handle=arg(process,0);
    if(!handle)return 0;
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(handle);
    if(found==blocks.end()) {process.set_error(6);return 0;}
    auto& block=found->second;
    if(!block.pointer) {process.set_error(157);return 0;} // ERROR_DISCARDED
    if(block.movable && block.locks!=255)++block.locks;
    return block.pointer;
}

U32 unlock_legacy_block(Process& process,bool local) {
    const auto handle=arg(process,0);
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(handle);
    if(!handle && !local)return 1;
    if(found==blocks.end()) {process.set_error(6);return 0;}
    auto& block=found->second;
    if(!block.movable && !local)return 1;
    if(!block.locks) {process.set_error(158);return 0;} // ERROR_NOT_LOCKED
    if(--block.locks)return 1;
    process.set_error(0);
    return 0;
}

U32 query_legacy_block(Process& process,bool flags) {
    auto& blocks=process.state().legacy_blocks;
    const auto found=blocks.find(arg(process,0));
    if(found==blocks.end()) {
        process.set_error(6);
        return flags?legacy_invalid_handle:0u;
    }
    const auto& block=found->second;
    if(!flags)return block.size;
    return block.attributes|(block.pointer?block.locks:legacy_discarded);
}

U32 copy_legacy_block(Process& process,const Win32State::LegacyBlock& block,U32 size) {
    const auto pointer=owned_allocation(process,size);
    if(!pointer)return 0;
    if(block.pointer) {
        try {process.memory.move_bytes(pointer,block.pointer,block.size);}
        catch(...) {process.memory.release(pointer);throw;}
        process.memory.release(block.pointer);
    }
    return pointer;
}

U32 reallocate_legacy_block(Process& process,bool local,U32 handle,U32 size,U32 flags) {
    auto& state=process.state();
    auto& blocks=state.legacy_blocks;
    auto found=blocks.find(handle);
    if(found==blocks.end()) {process.set_error(6);return 0;}
    if(found->second.clipboard_owned) {process.set_error(5);return 0;}
    if(flags&~(legacy_movable|legacy_zero|legacy_modify))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported GlobalReAlloc/LocalReAlloc flags");
    auto& block=found->second;
    if(flags&legacy_modify) {
        if(local || block.movable || !(flags&legacy_movable))return handle;
        const auto pointer=copy_legacy_block(process,block,block.size);
        if(!pointer)return 0;
        auto node=blocks.extract(found);
        node.key()=next_movable_memory_handle(state);
        node.mapped().pointer=pointer;
        node.mapped().movable=true;
        node.mapped().attributes=legacy_shared;
        return blocks.insert(std::move(node)).position->first;
    }
    if(size>legacy_max_size) {process.set_error(8);return 0;}
    if(!size && block.movable) {
        if(block.locks)return 0;
        if(block.pointer)process.memory.release(block.pointer);
        block.pointer=block.size=0;
        return handle;
    }
    size=std::max(size,1u);
    const auto old_pointer=block.pointer;
    if(old_pointer && size<=process.memory.allocation(old_pointer).size) {
        if((flags&legacy_zero) && size>block.size)
            zero(process.memory,old_pointer+block.size,size-block.size);
        block.size=size;
        return handle;
    }
    if((!block.movable || block.locks) && !(flags&legacy_movable)) {
        process.set_error(8);
        return 0;
    }
    const auto pointer=copy_legacy_block(process,block,size);
    if(!pointer)return 0;
    block.pointer=pointer;
    block.size=size;
    if(block.movable)return handle;
    auto node=blocks.extract(found);
    node.key()=pointer;
    return blocks.insert(std::move(node)).position->first;
}

U32 crt_heap(Process& p) {
    auto& heap=p.state().crt_heap;
    if(!heap)heap=heap_create(p,0,0,0);
    return heap;
}
U32 crt_allocate(Process& p,U32 size) {
    // Owned allocations start on newly committed, zero-initialized pages.
    return heap_allocate(p,crt_heap(p),0,size);
}
U32 crt_reallocate(Process& p,U32 pointer,U32 size,bool clear=false) {
    if(!pointer)return crt_allocate(p,size);
    if(!size){(void)heap_free(p,crt_heap(p),0,pointer);return 0;}
    return heap_reallocate(p,crt_heap(p),clear?8u:0u,pointer,size);
}
std::vector<std::uint8_t> narrow(Process& p,U32 pointer,int count) {
    if(count==-1){auto s=p.read_string(pointer);s.push_back(0);return {s.begin(),s.end()};}
    if(count<=0 || count>1<<20)throw std::runtime_error("invalid conversion length");std::vector<std::uint8_t> result(std::size_t(count),0);p.memory.copy_out(pointer,result);return result;
}
std::u16string wide(Process& p,U32 pointer,int count) {
    if(count==-1){auto s=p.read_wstring(pointer);s.push_back(0);return s;}
    if(count<=0 || count>1<<20)throw std::runtime_error("invalid conversion length");std::u16string result(std::size_t(count),u'\0');
    p.memory.check(pointer,std::size_t(count)*2,Memory::Read);for(int n=0;n<count;++n)result[std::size_t(n)]=char16_t(p.memory.load(pointer+U32(n*2),16));return result;
}
constexpr std::array<char16_t,32> cp1252={0x20ac,0x0081,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,0x02c6,0x2030,0x0160,0x2039,0x0152,0x008d,0x017d,0x008f,0x0090,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,0x02dc,0x2122,0x0161,0x203a,0x0153,0x009d,0x017e,0x0178};

std::u16string guest_ansi_to_wide(std::string_view ansi) {
    std::u16string text;
    text.reserve(ansi.size());
    for(unsigned char byte:ansi)text.push_back(byte>=128 && byte<160?cp1252[byte-128]:char16_t(byte));
    return text;
}

std::u16string guest_text(Process& process,U32 pointer,bool unicode,std::size_t maximum) {
    if(unicode)return process.read_wstring(pointer,maximum);
    return guest_ansi_to_wide(process.read_string(pointer,maximum));
}

std::optional<ResourceName> resource_name(Process& process,U32 value,bool unicode) {
    if(value<=0xffffu)return std::uint16_t(value);
    auto text=guest_text(process,value,unicode,4097);
    if(text.empty() || text.front()!=u'#')return text;
    if(text.size()==1)return {};
    U32 id=0;
    for(std::size_t i=1;i<text.size();++i) {
        if(text[i]<u'0' || text[i]>u'9')return {};
        id=id*10u+U32(text[i]-u'0');
        if(id>0xffffu)return {};
    }
    return std::uint16_t(id);
}

bool resource_name_matches(const ResourceName& a,const ResourceName& b) {
    if(a.index()!=b.index())return false;
    const auto* left=std::get_if<std::u16string>(&a);
    if(!left)return a==b;
    const auto& right=std::get<std::u16string>(b);
    const GuestOrdinalNameLess less;
    return !less(*left,right) && !less(right,*left);
}

const std::vector<Resource>& image_resources(Process& process) {
    auto& cache=process.state().image_resources;
    if(!cache) {
        try { cache=resource_directory(process.source_image()); }
        catch(const std::runtime_error&) { cache.emplace(); }
    }
    return *cache;
}

bool resource_module(Process& process,U32 module) {
    if(!module || module==process.image_base)return true;
    process.set_error(6); // ERROR_INVALID_HANDLE: only the guest image is mapped here.
    return false;
}

unsigned resource_language_rank(std::uint16_t language) {
    if(language==0)return 0;
    if(language==0x0409)return 1;
    return 2;
}

U32 find_image_resource(Process& process,bool unicode) {
    if(!resource_module(process,arg(process,0)))return 0;
    const auto& entries=image_resources(process);
    if(entries.empty()){process.set_error(1812);return 0;}
    const auto type=resource_name(process,arg(process,2),unicode);
    const auto name=resource_name(process,arg(process,1),unicode);
    bool type_found=false;
    const Resource* selected=nullptr;
    for(const auto& entry:entries) {
        if(!type || !resource_name_matches(entry.type,*type))continue;
        type_found=true;
        if(name && resource_name_matches(entry.name,*name) &&
           (!selected || resource_language_rank(entry.language)<resource_language_rank(selected->language)))
            selected=&entry;
    }
    if(!selected){process.set_error(type_found?1814u:1813u);return 0;}
    return process.image_base+selected->entry_rva;
}

const Resource* image_resource_from_handle(Process& process) {
    if(!resource_module(process,arg(process,0)))return nullptr;
    const auto handle=arg(process,1);
    const auto& entries=image_resources(process);
    const auto found=std::find_if(entries.begin(),entries.end(),[&](const Resource& entry){
        return process.image_base+entry.entry_rva==handle;
    });
    if(found==entries.end()){process.set_error(1812);return nullptr;}
    return &*found;
}

U32 load_image_resource(Process& process) {
    const auto* resource=image_resource_from_handle(process);
    if(!resource)return 0;
    const auto address=std::uint64_t(process.image_base)+resource->rva;
    if(address>std::numeric_limits<U32>::max() || resource->rva>=process.image_size){process.set_error(1812);return 0;}
    try { process.memory.check(U32(address),resource->size,Memory::Read); }
    catch(const GuestFault&) { process.set_error(1812);return 0; }
    process.state().loaded_resource_addresses.insert(U32(address));
    return U32(address);
}

std::string environment_narrow(std::u16string_view text,unsigned code_page) {
    if(text.empty())return {};
#ifdef _WIN32
    if(text.size()>std::size_t(std::numeric_limits<int>::max()))throw std::runtime_error("environment block too large");
    const auto* wide_text=reinterpret_cast<const wchar_t*>(text.data());
    const auto length=int(text.size());
    const auto needed=::WideCharToMultiByte(code_page,0,wide_text,length,nullptr,0,nullptr,nullptr);
    if(!needed)throw std::runtime_error("could not encode guest environment");
    std::string output(std::size_t(needed),'\0');
    if(!::WideCharToMultiByte(code_page,0,wide_text,length,output.data(),needed,nullptr,nullptr))
        throw std::runtime_error("could not encode guest environment");
    return output;
#else
    // IBM CP437, bytes 0x80 through 0xFF. Lower bytes match ASCII.
    static constexpr std::array<char16_t,128> cp437{
        0xc7,0xfc,0xe9,0xe2,0xe4,0xe0,0xe5,0xe7,0xea,0xeb,0xe8,0xef,0xee,0xec,0xc4,0xc5,
        0xc9,0xe6,0xc6,0xf4,0xf6,0xf2,0xfb,0xf9,0xff,0xd6,0xdc,0xa2,0xa3,0xa5,0x20a7,0x192,
        0xe1,0xed,0xf3,0xfa,0xf1,0xd1,0xaa,0xba,0xbf,0x2310,0xac,0xbd,0xbc,0xa1,0xab,0xbb,
        0x2591,0x2592,0x2593,0x2502,0x2524,0x2561,0x2562,0x2556,0x2555,0x2563,0x2551,0x2557,0x255d,0x255c,0x255b,0x2510,
        0x2514,0x2534,0x252c,0x251c,0x2500,0x253c,0x255e,0x255f,0x255a,0x2554,0x2569,0x2566,0x2560,0x2550,0x256c,0x2567,
        0x2568,0x2564,0x2565,0x2559,0x2558,0x2552,0x2553,0x256b,0x256a,0x2518,0x250c,0x2588,0x2584,0x258c,0x2590,0x2580,
        0x3b1,0xdf,0x393,0x3c0,0x3a3,0x3c3,0xb5,0x3c4,0x3a6,0x398,0x3a9,0x3b4,0x221e,0x3c6,0x3b5,0x2229,
        0x2261,0xb1,0x2265,0x2264,0x2320,0x2321,0xf7,0x2248,0xb0,0x2219,0xb7,0x221a,0x207f,0xb2,0x25a0,0xa0,
    };
    std::string output;
    output.reserve(text.size());
    for(auto ch:text) {
        if(code_page==437) {
            const auto found=std::find(cp437.begin(),cp437.end(),ch);
            output.push_back(ch<128?char(ch):found==cp437.end()?'?':char(128+(found-cp437.begin())));
        } else {
            const auto* row=nls_encoding(ch);
            output.push_back(row?char(row->value[0]):'?');
        }
    }
    return output;
#endif
}

constexpr std::u16string_view guest_working_directory=u"C:\\Win2Win";
constexpr std::u16string_view guest_windows_directory=u"C:\\Win2Win\\Windows";
constexpr std::u16string_view guest_system_directory=u"C:\\Win2Win\\Windows\\System32";

#ifdef _WIN32
template<class Char>
std::optional<std::basic_string<Char>> profile_text(Process& p,U32 address) {
    if(!address)return {};
    if constexpr(std::is_same_v<Char,char>)return p.read_string(address);
    else {
        const auto text=p.read_wstring(address);
        return std::wstring(text.begin(),text.end());
    }
}

std::filesystem::path profile_path(Process& p,U32 pointer,bool unicode) {
    auto name=pointer?guest_text(p,pointer,unicode,32768):std::u16string(u"win.ini");
    if(name.empty())name=u"win.ini";
    if(name.find(u':')==name.npos && !name.starts_with(u'/') && !name.starts_with(u'\\'))
        name=std::u16string(guest_windows_directory)+u'\\'+name;
    return resolve_guest_path(p,std::move(name));
}

template<class Char>
std::optional<std::basic_string<Char>> native_profile_path(Process& p,const std::filesystem::path& path) {
    if constexpr(std::is_same_v<Char,wchar_t>)return path.native();
    else {
        // The A APIs take a host ACP path. Reject lossy conversion, which
        // could otherwise make the native API open a different file.
        const auto& text=path.native();
        const auto count=::WideCharToMultiByte(CP_ACP,0,text.c_str(),-1,nullptr,0,nullptr,nullptr);
        if(count<=0){p.set_error(::GetLastError());return {};}
        std::string bytes(std::size_t(count),'\0');
        if(!::WideCharToMultiByte(CP_ACP,0,text.c_str(),-1,bytes.data(),count,nullptr,nullptr)) {
            p.set_error(::GetLastError());
            return {};
        }
        const auto length=::MultiByteToWideChar(CP_ACP,0,bytes.c_str(),-1,nullptr,0);
        std::wstring round_trip(std::size_t(std::max(length,1)),L'\0');
        if(!length || !::MultiByteToWideChar(CP_ACP,0,bytes.c_str(),-1,round_trip.data(),length) ||
           std::wstring_view(round_trip.c_str())!=text) {
            p.set_error(ERROR_NO_UNICODE_TRANSLATION);
            return {};
        }
        bytes.pop_back();
        return bytes;
    }
}

template<class Char>
using ProfileString=std::optional<std::basic_string<Char>>;
template<class Char>
const Char* profile_arg(const ProfileString<Char>& text) {return text?text->c_str():nullptr;}

template<class Char>
U32 get_profile_int(Process& p) {
    constexpr bool unicode=std::is_same_v<Char,wchar_t>;
    const auto section=profile_text<Char>(p,arg(p,0)),key=profile_text<Char>(p,arg(p,1));
    const auto fallback=std::bit_cast<int>(arg(p,2));
    const auto path=native_profile_path<Char>(p,profile_path(p,arg(p,3),unicode));
    if(!path)return U32(fallback);
    ::SetLastError(p.last_error);
    UINT result;
    if constexpr(unicode)
        result=::GetPrivateProfileIntW(profile_arg(section),profile_arg(key),fallback,path->c_str());
    else
        result=::GetPrivateProfileIntA(profile_arg(section),profile_arg(key),fallback,path->c_str());
    p.set_error(::GetLastError());
    return result;
}

enum class ProfileRead {string,section,section_names};

template<class Char,ProfileRead Operation>
U32 read_profile(Process& p) {
    constexpr bool unicode=std::is_same_v<Char,wchar_t>;
    constexpr auto buffer_index=Operation==ProfileRead::string?3u:Operation==ProfileRead::section?1u:0u;
    const auto destination=arg(p,buffer_index),capacity=arg(p,buffer_index+1);
    if(capacity>4u*1024u*1024u){p.set_error(ERROR_NOT_ENOUGH_MEMORY);return 0;}
    if(capacity)p.memory.check(destination,std::size_t(capacity)*sizeof(Char),Memory::Write);
    const auto path=native_profile_path<Char>(p,profile_path(p,arg(p,buffer_index+2),unicode));
    if(!path)return 0;

    ProfileString<Char> section,key,fallback;
    if constexpr(Operation!=ProfileRead::section_names)section=profile_text<Char>(p,arg(p,0));
    if constexpr(Operation==ProfileRead::string) {
        key=profile_text<Char>(p,arg(p,1));
        fallback=profile_text<Char>(p,arg(p,2));
    }
    std::vector<Char> output(std::max(capacity,U32(1)),Char(1));
    auto* buffer=destination?output.data():nullptr;
    ::SetLastError(p.last_error);
    DWORD result;
    if constexpr(Operation==ProfileRead::string) {
        if constexpr(unicode)
            result=::GetPrivateProfileStringW(profile_arg(section),profile_arg(key),profile_arg(fallback),
                buffer,capacity,path->c_str());
        else
            result=::GetPrivateProfileStringA(profile_arg(section),profile_arg(key),profile_arg(fallback),
                buffer,capacity,path->c_str());
    } else if constexpr(Operation==ProfileRead::section) {
        if constexpr(unicode)
            result=::GetPrivateProfileSectionW(profile_arg(section),buffer,capacity,path->c_str());
        else
            result=::GetPrivateProfileSectionA(profile_arg(section),buffer,capacity,path->c_str());
    } else {
        if constexpr(unicode)result=::GetPrivateProfileSectionNamesW(buffer,capacity,path->c_str());
        else result=::GetPrivateProfileSectionNamesA(buffer,capacity,path->c_str());
    }
    const auto error=::GetLastError();
    p.set_error(error);
    if(capacity) {
        // Native enumeration can write two nulls after the reported content.
        auto written=std::min(capacity,U32(result));
        while(written<capacity && written<std::size_t(result)+2 && output[written]==Char{})++written;
        p.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(output.data()),written*sizeof(Char)));
    }
    return U32(result);
}

bool profile_may_use_registry(const std::filesystem::path& path) {
    const auto mapping=std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\")+
        path.filename().native();
    for(const auto view:{KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
        HKEY key=nullptr;
        const auto status=::RegOpenKeyExW(HKEY_LOCAL_MACHINE,mapping.c_str(),0,KEY_READ|view,&key);
        if(status==ERROR_SUCCESS)::RegCloseKey(key);
        if(status!=ERROR_FILE_NOT_FOUND && status!=ERROR_PATH_NOT_FOUND)return true;
    }
    return false;
}

template<class Char>
U32 write_profile(Process& p) {
    constexpr bool unicode=std::is_same_v<Char,wchar_t>;
    if(!p.options.allow_file_write){p.set_error(ERROR_ACCESS_DENIED);return 0;}
    const auto path=profile_path(p,arg(p,3),unicode);
    if(!p.options.allow_registry_write && profile_may_use_registry(path)) {
        p.set_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    for(const auto& [token,file]:p.state().files) {
        (void)token;
        if(file.path==path && !(file.share&2)){p.set_error(ERROR_SHARING_VIOLATION);return 0;}
    }
    const auto native=native_profile_path<Char>(p,path);
    if(!native)return 0;
    const auto section=profile_text<Char>(p,arg(p,0)),key=profile_text<Char>(p,arg(p,1));
    const auto value=profile_text<Char>(p,arg(p,2));
    ::SetLastError(p.last_error);
    BOOL result;
    if constexpr(unicode)
        result=::WritePrivateProfileStringW(profile_arg(section),profile_arg(key),profile_arg(value),native->c_str());
    else
        result=::WritePrivateProfileStringA(profile_arg(section),profile_arg(key),profile_arg(value),native->c_str());
    p.set_error(::GetLastError());
    return result!=FALSE;
}

template<class Char>
void install_profile_apis(Process& p) {
    constexpr auto suffix=std::is_same_v<Char,wchar_t>?"W":"A";
    const auto add=[&](std::string name,unsigned arguments,U32(*function)(Process&)) {
        p.register_api("kernel32.dll",name+suffix,arguments,function);
    };
    add("GetPrivateProfileInt",4,get_profile_int<Char>);
    add("GetPrivateProfileString",6,read_profile<Char,ProfileRead::string>);
    add("GetPrivateProfileSection",4,read_profile<Char,ProfileRead::section>);
    add("GetPrivateProfileSectionNames",3,read_profile<Char,ProfileRead::section_names>);
    add("WritePrivateProfileString",4,write_profile<Char>);
}
#endif


template<class Char>
U32 copy_path_result(Process& process,std::basic_string_view<Char> path,U32 output,U32 capacity,U32 filepart=0) {
    const auto required=U32(path.size()+1);
    if(capacity<required)return required;
    process.memory.check(output,std::size_t(required)*sizeof(Char),Memory::Write);
    if(filepart)process.memory.check(filepart,4,Memory::Write);
    process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(path.data()),path.size()*sizeof(Char)));
    process.memory.store(output+U32(path.size()*sizeof(Char)),0,sizeof(Char)*8);
    if(filepart) {
        const auto slash=path.find_last_of(Char('\\'));
        const auto offset=slash==path.npos?0:slash+1;
        process.memory.store(filepart,output+U32(offset*sizeof(Char)),32);
    }
    return required-1;
}

U32 copy_guest_path(Process& process,std::u16string_view path,bool unicode,U32 output,U32 capacity,U32 filepart=0) {
    if(unicode)return copy_path_result(process,path,output,capacity,filepart);
    const auto ansi=environment_narrow(path,1252);
    return copy_path_result(process,std::string_view(ansi),output,capacity,filepart);
}

std::u16string guest_absolute_path(const Process& process,const std::filesystem::path& path) {
    auto name=std::u16string(guest_working_directory);
    auto relative=path.lexically_relative(process.options.data_root).generic_u16string();
    if(relative!=u"." && !relative.empty()) {
        name+=u'\\';
        std::replace(relative.begin(),relative.end(),u'/',u'\\');
        name+=relative;
    }
    return name;
}

std::optional<std::filesystem::path> path_under_data_root(Process& process,std::u16string_view value) {
    try {
        return resolve_guest_path(process,std::u16string(value),true);
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::unsupported)throw;
        return {};
    } catch(const std::filesystem::filesystem_error&) {
        return {};
    }
}

#include "common_dialog_compat.hpp"
#include "shell_compat.hpp"

U32 get_temp_path(Process& process,bool unicode) {
    std::u16string path(guest_windows_directory);
    const auto& environment=process.state().environment;
    for(const auto variable:{u"TMP",u"TEMP",u"USERPROFILE"}) {
        const auto found=environment.find(variable);
        if(found==environment.end() || found->second.empty())continue;
        const auto directory=path_under_data_root(process,found->second);
        if(!directory){process.set_error(3);return 0;}
        path=guest_absolute_path(process,*directory);
        break;
    }
    path+=u'\\';
    if(path.size()>260){process.set_error(206);return 0;}
    return copy_guest_path(process,path,unicode,arg(process,1),arg(process,0));
}

U32 get_computer_name(Process& process,bool unicode) {
    constexpr std::u16string_view name=u"Win2Win";
    const auto output=arg(process,0),size=arg(process,1);
    const auto capacity=process.memory.load(size,32);
    process.memory.check(size,4,Memory::Write);
    if(capacity<=name.size()) {
        process.memory.store(size,U32(name.size()+1),32);
        process.set_error(111);
        return 0;
    }
    copy_guest_path(process,name,unicode,output,capacity);
    process.memory.store(size,U32(name.size()),32);
    return 1;
}

U32 search_guest_path(Process& process,bool unicode) {
    const auto paths=arg(process,0),input=arg(process,1),extension=arg(process,2);
    if(!input){process.set_error(87);return 0;}
    auto filename=guest_text(process,input,unicode,32768);
    if(filename.empty()){process.set_error(2);return 0;}
    std::replace(filename.begin(),filename.end(),u'/',u'\\');
    const auto slash=filename.find_last_of(u'\\');
    const auto leaf=slash==filename.npos?0:slash+1;
    if(extension && filename.find(u'.',leaf)==filename.npos)
        filename+=guest_text(process,extension,unicode,32768);
    const auto candidate=[&](std::u16string_view name) -> std::optional<std::filesystem::path> {
        const auto path=path_under_data_root(process,name);
        if(!path)return {};
        std::error_code error;
        if(std::filesystem::is_regular_file(*path,error))return path;
        return {};
    };
    const auto in_directory=[&](std::u16string_view directory) {
        std::u16string name(directory);
        if(!name.empty() && name.back()!=u'\\' && name.back()!=u'/')name+=u'\\';
        name+=filename;
        return candidate(name);
    };
    const auto in_path_list=[&](std::u16string_view list) -> std::optional<std::filesystem::path> {
        for(;;) {
            const auto split=list.find(u';');
            auto directory=list.substr(0,split);
            if(directory.size()>1 && directory.front()==u'"' && directory.back()==u'"')
                directory=directory.substr(1,directory.size()-2);
            if(auto match=in_directory(directory))return match;
            if(split==list.npos)return {};
            list.remove_prefix(split+1);
        }
    };
    std::optional<std::filesystem::path> match;
    if(slash!=filename.npos || filename.find(u':')!=filename.npos) {
        match=candidate(filename);
    } else if(paths) {
        match=in_path_list(guest_text(process,paths,unicode,32768));
    } else {
        for(const auto dir:{guest_working_directory,guest_system_directory,guest_windows_directory}) {
            match=in_directory(dir);
            if(match)break;
        }
        if(!match) {
            const auto& environment=process.state().environment;
            if(const auto found=environment.find(u"PATH");found!=environment.end())
                match=in_path_list(found->second);
        }
    }
    if(!match){process.set_error(2);return 0;}
    return copy_guest_path(process,guest_absolute_path(process,*match),unicode,arg(process,4),arg(process,3),arg(process,5));
}

U32 get_environment_variable(Process& process,bool unicode) {
    const auto name_pointer=arg(process,0);
    const auto destination=arg(process,1),capacity=arg(process,2);
    const auto& environment=process.state().environment;
    const auto found=name_pointer?environment.find(guest_text(process,name_pointer,unicode,32768)):environment.end();
    if(found==environment.end()){process.set_error(203);return 0;}
    const auto& value=found->second;
    if(unicode) {
        const auto length=U32(value.size());
        if(capacity<=length)return length+1;
        process.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(value.c_str()),(value.size()+1)*2));
        return length;
    }
    const auto ansi=environment_narrow(value,1252);
    const auto length=U32(ansi.size());
    if(capacity<=length)return length+1;
    process.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(ansi.c_str()),ansi.size()+1));
    return length;
}

U32 set_environment_variable(Process& process,bool unicode) {
    const auto name_pointer=arg(process,0),value_pointer=arg(process,1);
    const auto name=name_pointer?guest_text(process,name_pointer,unicode,32768):std::u16string{};
    if(name.empty() || name.find(u'=')!=std::u16string::npos){process.set_error(87);return 0;}
    auto& environment=process.state().environment;
    if(value_pointer)environment.insert_or_assign(name,guest_text(process,value_pointer,unicode,32768));
    else environment.erase(name);
    return 1;
}

U32 get_environment_strings(Process& process,bool unicode) {
    std::u16string block;
    for(const auto& [name,value]:process.state().environment) {
        block+=name;
        block+=u'=';
        block+=value;
        block+=u'\0';
    }
    if(block.empty())block+=u'\0';
    // The writer appends the final terminator to the existing entry terminator.
    const auto at=unicode?process.put_wstring(block):process.put_string(environment_narrow(block,437));
    process.state().environment_blocks[at]=unicode?2:1;
    return at;
}

#ifdef _WIN32
template<class Char,class Formatter>
U32 format_local_date_time(Process& process,Formatter formatter) {
    const auto locale=arg(process,0),flags=arg(process,1),input=arg(process,2);
    const auto picture=arg(process,3),output=arg(process,4),capacity=arg(process,5);
    if(capacity&0x80000000u) {
        process.set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    SYSTEMTIME time{};
    if(input) {
        std::array<std::uint16_t,8> words{};
        process.memory.copy_out(input,std::span(reinterpret_cast<std::uint8_t*>(words.data()),sizeof(words)));
        time={words[0],words[1],words[2],words[3],words[4],words[5],words[6],words[7]};
    } else {
        ::GetLocalTime(&time);
    }
    std::basic_string<Char> format;
    if(picture) {
        if constexpr(sizeof(Char)==1)format=process.read_string(picture);
        else {
            const auto text=process.read_wstring(picture);
            format.assign(text.begin(),text.end());
        }
    }
    const auto* format_pointer=picture?format.c_str():nullptr;
    if(capacity && !output) {
        const auto result=formatter(locale,flags,&time,format_pointer,nullptr,int(capacity));
        if(!result)process.set_error(::GetLastError());
        return U32(result);
    }
    const auto required=formatter(locale,flags,&time,format_pointer,nullptr,0);
    if(!required) {
        process.set_error(::GetLastError());
        return 0;
    }
    if(!capacity)return U32(required);
    if(capacity<U32(required)) {
        process.set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    std::vector<Char> result(static_cast<std::size_t>(required));
    const auto written=formatter(locale,flags,&time,format_pointer,result.data(),required);
    if(!written) {
        process.set_error(::GetLastError());
        return 0;
    }
    process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(result.data()),
        std::size_t(written)*sizeof(Char)));
    return U32(written);
}

U32 compare_legacy_strings(Process& process,bool unicode,bool ignore_case) {
    const auto left=arg(process,0),right=arg(process,1);
    if(unicode) {
        const auto a=left?process.read_wstring(left):std::u16string{};
        const auto b=right?process.read_wstring(right):std::u16string{};
        const auto* one=left?reinterpret_cast<const wchar_t*>(a.c_str()):nullptr;
        const auto* two=right?reinterpret_cast<const wchar_t*>(b.c_str()):nullptr;
        return U32(ignore_case ? ::lstrcmpiW(one,two) : ::lstrcmpW(one,two));
    }
    const auto a=left?process.read_string(left):std::string{};
    const auto b=right?process.read_string(right):std::string{};
    const auto* one=left?a.c_str():nullptr;
    const auto* two=right?b.c_str():nullptr;
    return U32(ignore_case ? ::lstrcmpiA(one,two) : ::lstrcmpA(one,two));
}
#endif

U32 multibyte_to_wide(Process& p) {
    const auto cp=arg(p,0)==0?1252u:arg(p,0)==1?437u:arg(p,0),flags=arg(p,1),source=arg(p,2),count=arg(p,3),dest=arg(p,4),capacity=arg(p,5);
    if(!count || ((count&0x80000000u) && count!=0xffffffffu) || (capacity&0x80000000u)){p.set_error(87);return 0;}
    const auto input=narrow(p,source,int(std::bit_cast<std::int32_t>(count)));std::u16string output;
#ifdef _WIN32
    const auto n=MultiByteToWideChar(cp,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),nullptr,0);
    if(!n){p.set_error(GetLastError());return 0;}std::vector<wchar_t> native(std::size_t(n),0);
    if(!MultiByteToWideChar(cp,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),native.data(),n)){p.set_error(GetLastError());return 0;}
    output.assign(native.begin(),native.end());
#else
    if(cp!=0 && cp!=1252)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable conversion supports CP_ACP/1252 only");
    if(flags&~1u)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable code-page flags not implemented");
    for(auto byte:input)output.push_back(byte>=128 && byte<160?cp1252[byte-128]:char16_t(byte));
#endif
    if(!capacity)return U32(output.size());if(capacity<output.size()){p.set_error(122);return 0;}
    p.memory.check(dest,output.size()*2,Memory::Write);for(std::size_t n=0;n<output.size();++n)p.memory.store(dest+U32(n*2),U32(output[n]),16);return U32(output.size());
}
U32 wide_to_multibyte(Process& p) {
    const auto cp=arg(p,0)==0?1252u:arg(p,0)==1?437u:arg(p,0),flags=arg(p,1),source=arg(p,2),count=arg(p,3),dest=arg(p,4),capacity=arg(p,5),def=arg(p,6),used=arg(p,7);
    if(!count || ((count&0x80000000u) && count!=0xffffffffu) || (capacity&0x80000000u)){p.set_error(87);return 0;}
    const auto input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));std::vector<std::uint8_t> output;bool substituted=false;
    if(used)p.memory.check(used,4,Memory::Write);
#ifdef _WIN32
    static_assert(sizeof(wchar_t)==2);const auto* text=reinterpret_cast<const wchar_t*>(input.data());const char replacement=def?char(p.memory.load(def,8)):0;BOOL native_used=FALSE;
    const auto n=WideCharToMultiByte(cp,flags,text,int(input.size()),nullptr,0,def?&replacement:nullptr,used?&native_used:nullptr);
    if(!n){p.set_error(GetLastError());return 0;}output.resize(std::size_t(n));
    if(!WideCharToMultiByte(cp,flags,text,int(input.size()),reinterpret_cast<char*>(output.data()),n,def?&replacement:nullptr,used?&native_used:nullptr)){p.set_error(GetLastError());return 0;}substituted=native_used!=FALSE;
#else
    if(cp!=0 && cp!=1252)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable conversion supports CP_ACP/1252 only");
    const unsigned mode=flags==0?0:flags==0x200?1:flags==0x220?2:flags==0x400?3:4;
    if(mode==4)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable wide conversion flags not implemented: "+hex(flags));
    const auto replacement=def?std::uint8_t(p.memory.load(def,8)):std::uint8_t('?');
    for(auto ch:input){const auto* row=nls_encoding(ch);
        if(!row)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"wide conversion outside measured portable CP1252 corpus");
        const bool fallback=row->substituted[mode];output.push_back(fallback?replacement:row->value[mode]);substituted|=fallback;}

#endif
    if(!capacity){if(used)p.memory.store(used,substituted,32);return U32(output.size());}if(capacity<output.size()){p.set_error(122);return 0;}
    p.memory.copy_in(dest,output);if(used)p.memory.store(used,substituted,32);return U32(output.size());
}
U32 classify(Process& p,bool unicode) {
    const auto type=arg(p,unicode?0:1),source=arg(p,unicode?1:2),raw_count=arg(p,unicode?2:3),dest=arg(p,unicode?3:4);
    const auto count=(raw_count&0x80000000u)?0xffffffffu:raw_count;
    if(source==dest || !count){p.set_error(87);return 0;}
#ifdef _WIN32
    if(unicode){const auto input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));std::vector<WORD> result(input.size());
        if(!GetStringTypeW(type,reinterpret_cast<const wchar_t*>(input.data()),int(input.size()),result.data())){p.set_error(GetLastError());return 0;}
        p.memory.check(dest,result.size()*2,Memory::Write);for(std::size_t n=0;n<result.size();++n)p.memory.store(dest+U32(n*2),result[n],16);return 1;}
    const auto input=narrow(p,source,int(std::bit_cast<std::int32_t>(count)));std::vector<WORD> result(input.size());
    if(!GetStringTypeA(arg(p,0),type,reinterpret_cast<const char*>(input.data()),int(input.size()),result.data())){p.set_error(GetLastError());return 0;}
    p.memory.check(dest,result.size()*2,Memory::Write);for(std::size_t n=0;n<result.size();++n)p.memory.store(dest+U32(n*2),result[n],16);return 1;
#else
    std::u16string input;if(unicode)input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));else{for(auto byte:narrow(p,source,int(std::bit_cast<std::int32_t>(count))))input.push_back(byte>=128 && byte<160?cp1252[byte-128]:char16_t(byte));}
    if(type!=1 && type!=2 && type!=4){p.set_error(1004);return 0;}
    std::vector<std::uint16_t> result;result.reserve(input.size());
    for(auto ch:input){const auto* row=nls_row(ch);if(!row)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"character outside measured portable NLS corpus");result.push_back(type==1?row->ctype1:type==2?row->ctype2:row->ctype3);}
    p.memory.check(dest,result.size()*2,Memory::Write);for(std::size_t n=0;n<result.size();++n)p.memory.store(dest+U32(n*2),result[n],16);return 1;
#endif
}
U32 map_string(Process& p,bool unicode) {
    const auto locale=(arg(p,0)==0x400 || arg(p,0)==0x800)?0x409u:arg(p,0),flags=arg(p,1),source=arg(p,2),raw_count=arg(p,3),dest=arg(p,4),capacity=arg(p,5);
    const auto count=(raw_count&0x80000000u)?0xffffffffu:raw_count;
#ifdef _WIN32
    if(unicode){const auto input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));const auto* text=reinterpret_cast<const wchar_t*>(input.data());const auto need=LCMapStringW(locale,flags,text,int(input.size()),nullptr,0);
        if(!need){p.set_error(GetLastError());return 0;}if(!capacity)return U32(need);if(capacity<U32(need)){p.set_error(122);return 0;}
        std::vector<wchar_t> result(std::size_t(need),0);if(!LCMapStringW(locale,flags,text,int(input.size()),result.data(),need)){p.set_error(GetLastError());return 0;}
        if(flags&0x400)p.memory.copy_in(dest,std::span(reinterpret_cast<const std::uint8_t*>(result.data()),std::size_t(need)));
        else{p.memory.check(dest,std::size_t(need)*2,Memory::Write);for(unsigned n=0;n<unsigned(need);++n)p.memory.store(dest+n*2,U32(result[n]),16);}return U32(need);}
    const auto input=narrow(p,source,int(std::bit_cast<std::int32_t>(count)));auto need=LCMapStringA(locale,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),nullptr,0);
    if(!need){p.set_error(GetLastError());return 0;}if(!capacity)return U32(need);if(capacity<U32(need)){p.set_error(122);return 0;}
    std::vector<std::uint8_t> result(std::size_t(need),0);if(!LCMapStringA(locale,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),reinterpret_cast<char*>(result.data()),need)){p.set_error(GetLastError());return 0;}p.memory.copy_in(dest,result);return U32(need);
#else
    if(locale!=0x409 && locale!=0 && locale!=0x7f)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable NLS supports only measured en-US case mapping");
    if(flags!=0x100 && flags!=0x200)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable NLS sort keys/other transformations not implemented");
    std::u16string input;if(unicode)input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));else for(auto ch:narrow(p,source,int(std::bit_cast<std::int32_t>(count))))input.push_back(ch>=128 && ch<160?cp1252[ch-128]:char16_t(ch));
    std::vector<U32> output;output.reserve(input.size());
    for(auto ch:input){const auto* row=nls_row(ch);if(!row)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"case mapping outside measured portable NLS corpus");U32 mapped=flags==0x100?row->lower:row->upper;
        if(!unicode){auto it=std::find(cp1252.begin(),cp1252.end(),char16_t(mapped));if(it!=cp1252.end())mapped=128u+U32(std::distance(cp1252.begin(),it));else if(mapped>=128 && (mapped<160 || mapped>255))throw GuestFault(FaultKind::unsupported,p.cpu.eip,"case mapping requires unimplemented CP1252 best-fit conversion");}output.push_back(mapped);}
    if(!capacity)return U32(output.size());if(capacity<output.size()){p.set_error(122);return 0;}
    p.memory.check(dest,output.size()*(unicode?2:1),Memory::Write);for(unsigned n=0;n<output.size();++n)p.memory.store(dest+n*(unicode?2:1),output[n],unicode?16:8);return U32(output.size());
#endif
}
constexpr std::size_t find_data_size(bool unicode){return unicode?592u:320u;}

#ifdef _WIN32
void find_data(Process& p,U32 destination,const WIN32_FIND_DATAW& data,bool unicode) {
    static_assert(sizeof(WIN32_FIND_DATAW)==find_data_size(true));
    if(unicode) {
        p.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(&data),sizeof(data)));
        return;
    }
    std::array<std::uint8_t,320> result{};auto word=[&](unsigned off,U32 value){for(unsigned n=0;n<4;++n)result[off+n]=std::uint8_t(value>>(8*n));};
    word(0,data.dwFileAttributes);word(4,data.ftCreationTime.dwLowDateTime);word(8,data.ftCreationTime.dwHighDateTime);
    word(12,data.ftLastAccessTime.dwLowDateTime);word(16,data.ftLastAccessTime.dwHighDateTime);word(20,data.ftLastWriteTime.dwLowDateTime);word(24,data.ftLastWriteTime.dwHighDateTime);
    word(28,data.nFileSizeHigh);word(32,data.nFileSizeLow);word(36,data.dwReserved0);word(40,data.dwReserved1);
    BOOL substituted=FALSE;const int count=::WideCharToMultiByte(1252,0x400,data.cFileName,-1,reinterpret_cast<char*>(result.data()+44),260,nullptr,&substituted);
    if(!count || substituted)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"file enumeration name outside guest CP1252 repertoire");
    if(data.cAlternateFileName[0]){substituted=FALSE;if(!::WideCharToMultiByte(1252,0x400,data.cAlternateFileName,-1,reinterpret_cast<char*>(result.data()+304),14,nullptr,&substituted) || substituted)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"alternate filename cannot be marshalled");}
    p.memory.copy_in(destination,result);
}
#else
bool file_pattern(std::u16string pattern,std::u16string name) {
    // The portable profile admits '*' and '?' matching; Windows itself
    // handles full DOS wildcard rules on the target Windows backend.
    if(pattern==u"*.*")pattern=u"*";
    const auto upper=[](std::u16string& value){for(auto& ch:value)if(const auto* row=nls_row(ch))ch=char16_t(row->upper);};
    upper(pattern);upper(name);std::vector<bool> row(name.size()+1);row[0]=true;
    for(auto c:pattern){std::vector<bool> next(name.size()+1);if(c==u'*'){next[0]=row[0];for(std::size_t n=1;n<=name.size();++n)next[n]=row[n]||next[n-1];}
        else for(std::size_t n=1;n<=name.size();++n)next[n]=row[n-1]&&(c==u'?' || c==name[n-1]);row.swap(next);}
    return row.back();
}
void find_data(Process& p,U32 destination,const std::filesystem::path& path,bool unicode) {
    struct stat data{};if(::stat(path.c_str(),&data))throw GuestFault(FaultKind::unsupported,p.cpu.eip,"enumerated file changed before metadata could be read");
    std::array<std::uint8_t,find_data_size(true)> result{};auto word=[&](unsigned off,U32 value){for(unsigned n=0;n<4;++n)result[off+n]=std::uint8_t(value>>(8*n));};
    auto time=[&](unsigned off,std::int64_t seconds,long nanoseconds){const auto t=std::uint64_t(seconds+11644473600ll)*10000000ull+std::uint64_t(nanoseconds/100);word(off,U32(t));word(off+4,U32(t>>32));};
    word(0,S_ISDIR(data.st_mode)?16u:128u);time(12,data.st_atim.tv_sec,data.st_atim.tv_nsec);time(20,data.st_mtim.tv_sec,data.st_mtim.tv_nsec);
    const auto size=S_ISDIR(data.st_mode)?0ull:std::uint64_t(data.st_size);word(28,U32(size>>32));word(32,U32(size));
    const auto name=path.filename().u16string();
    if(unicode) {
        if(name.size()>=260)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"enumeration filename too long");
        std::memcpy(result.data()+44,name.data(),name.size()*2);
    } else {
        const auto ansi=environment_narrow(name,1252);
        if(ansi.size()>=260)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"enumeration filename too long");
        std::copy(ansi.begin(),ansi.end(),result.begin()+44);
    }
    // Creation time and 8.3 aliases are unavailable on this portable filesystem.
    p.memory.copy_in(destination,std::span(result.data(),find_data_size(unicode)));
}
#endif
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
}
namespace {
std::vector<std::string> parse_crt_command_line(std::string_view line, const std::string& image_name) {
    line = line.substr(0, line.find('\0'));
    if (line.empty()) return {image_name};

    const auto separator = [](char value) { return value == ' ' || value == '\t'; };
    std::size_t cursor = 0;
    bool quoted = false;
    std::vector<std::string> arguments(1);
    // The executable token has its own rules. Quotes shield spaces, and
    // backslashes are literal throughout this token.
    while (cursor < line.size() && (quoted || !separator(line[cursor]))) {
        const char value = line[cursor++];
        if (value == '"') quoted = !quoted;
        else arguments.front().push_back(value);
    }
    while (cursor < line.size()) {
        while (cursor < line.size() && separator(line[cursor])) ++cursor;
        if (cursor == line.size()) break;
        auto& argument = arguments.emplace_back();
        quoted = false;
        while (cursor < line.size() && (quoted || !separator(line[cursor]))) {
            const auto start = cursor;
            while (cursor < line.size() && line[cursor] == '\\') ++cursor;
            const auto slashes = cursor - start;
            if (cursor == line.size() || line[cursor] != '"') {
                argument.append(slashes, '\\');
                if (cursor < line.size() && (quoted || !separator(line[cursor])))
                    argument.push_back(line[cursor++]);
                continue;
            }

            argument.append(slashes / 2, '\\');
            ++cursor;
            if (slashes % 2) argument.push_back('"');
            else if (quoted && cursor < line.size() && line[cursor] == '"') {
                argument.push_back('"');
                ++cursor;
            } else quoted = !quoted;
        }
    }
    return arguments;
}

U32 crt_environment_entry(Process& process,const std::u16string& name,Win32State::CrtEnvironmentEntry& entry) {
    if(!entry.address)
        entry.address=process.put_string(environment_narrow(name+u'='+entry.value,1252));
    return entry.address;
}

void refresh_crt_environment(Process& process) {
    auto& state=process.state();
    std::vector<U32> pointers;
    pointers.reserve(state.crt_environment.size()+1);
    for(auto& [name,entry]:state.crt_environment)
        pointers.push_back(crt_environment_entry(process,name,entry));
    pointers.push_back(0);

    const auto prior=state.crt_environment_table;
    if(pointers.size()>state.crt_environment_capacity) {
        const auto capacity=std::max(pointers.size(),std::size_t(state.crt_environment_capacity)*2);
        if(capacity>16*1024*1024/sizeof(U32))
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT environment table exceeds guest storage limit");
        state.crt_environment_table=process.allocate_bytes(capacity*sizeof(U32));
        state.crt_environment_capacity=U32(capacity);
    }
    for(U32 i=0;i<pointers.size();++i)
        process.memory.store(state.crt_environment_table+i*4,pointers[i],32);
    process.memory.store(state.crt_environ_data,state.crt_environment_table,32);
    if(prior && prior!=state.crt_environment_table)process.memory.release(prior);
}

U32 crt_invalid_parameter(Process& process, U32 error);

U32 crt_getenv(Process& process) {
    const auto pointer=arg(process,0);
    if(!pointer) {
        (void)crt_invalid_parameter(process,EINVAL);
        return 0;
    }
    const auto name=guest_text(process,pointer,false,32768);
    auto& variables=process.state().crt_environment;
    const auto found=variables.find(name);
    if(found==variables.end())return 0;
    const auto entry=crt_environment_entry(process,found->first,found->second);
    return entry+U32(environment_narrow(found->first,1252).size()+1);
}

U32 crt_putenv(Process& process,bool secure) {
    const auto input=arg(process,0),value_pointer=secure?arg(process,1):0;
    if(!input || (secure && !value_pointer)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return secure?U32(EINVAL):UINT32_MAX;
    }
    auto assignment=guest_text(process,input,false,32768);
    if(secure)assignment+=u'='+guest_text(process,value_pointer,false,32768);
    const auto equals=assignment.find(u'=');
    if(equals==0 || equals==std::u16string::npos) {
        process.memory.store(process.guest_errno_address(),EINVAL,32);
        return secure?U32(EINVAL):UINT32_MAX;
    }

    const auto name=assignment.substr(0,equals);
    auto value=assignment.substr(equals+1);
    auto& state=process.state();
    const auto found=state.crt_environment.find(name);
    const auto prior=found==state.crt_environment.end()?0u:found->second.address;
    if(value.empty()) {
        // VC80 leaves a Win32-only variable alone if the CRT has no entry.
        if(found==state.crt_environment.end())return 0;
        state.crt_environment.erase(found);
        state.environment.erase(name);
    } else {
        state.environment.insert_or_assign(name,value);
        state.crt_environment.insert_or_assign(name,Win32State::CrtEnvironmentEntry{std::move(value)});
    }
    if(state.crt_environ_data)refresh_crt_environment(process);
    if(prior)process.memory.release(prior);
    return 0;
}

void ensure_mainargs(Process& process) {
    auto& state=process.state();
    constexpr std::size_t max_size=16*1024*1024;
    const auto line_address=process.memory.load(state.crt_command_line_data,32);
    auto line=line_address?process.read_string(line_address,max_size):std::string{};
    if(state.crt_environ_data && line==state.crt_parsed_command_line)return;
    const auto arguments=parse_crt_command_line(line,process.options.image_name);

    constexpr U32 slot_size=4;
    const auto strings_offset=(arguments.size()+1)*slot_size;
    auto size=strings_offset;
    for(const auto& value:arguments) {
        if(size>=max_size || value.size()>=max_size-size)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT startup arguments exceed guest storage limit");
        size+=value.size()+1;
    }
    // VC80 leaves earlier argv snapshots readable after parsing a new command line.
    const auto base=process.allocate_bytes(size);
    auto address=base+U32(strings_offset);
    auto table=base;
    for(const auto& value:arguments) {
        process.memory.store(table,address,32);
        process.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(value.c_str()),value.size()+1));
        table+=slot_size;
        address+=U32(value.size()+1);
    }
    process.memory.store(table,0,32);
    if(!state.crt_environ_data) {
        state.crt_environ_data=process.allocate_bytes(slot_size);
        refresh_crt_environment(process);
    }
    process.memory.store(state.crt_argc_data,U32(arguments.size()),32);
    process.memory.store(state.crt_argv_data,base,32);
    state.crt_parsed_command_line=std::move(line);
}

std::u16string synchronization_name(Process& process,U32 pointer,bool unicode) {
    if(!pointer)return {};
#ifdef _WIN32
    if(!unicode) {
        const auto bytes=process.read_string(pointer,32768);
        if(bytes.empty())return {};
        const auto size=int(bytes.size());
        const auto units=::MultiByteToWideChar(CP_ACP,0,bytes.data(),size,nullptr,0);
        if(!units)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"invalid ANSI synchronization object name");
        std::u16string converted(std::size_t(units),u'\0');
        if(!::MultiByteToWideChar(CP_ACP,0,bytes.data(),size,reinterpret_cast<wchar_t*>(converted.data()),units))
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"invalid ANSI synchronization object name");
        return converted;
    }
#endif
    return guest_text(process,pointer,unicode,32768);
}

std::u16string namespace_key(std::u16string name) {
    if(name.starts_with(u"Local\\"))name.erase(0,6);
    return name;
}

template<class Map>
auto named_object(const Map& names,const std::u16string& key) {
    const auto entry=names.find(key);
    using Pointer=typename Map::mapped_type::element_type;
    return entry==names.end()?std::shared_ptr<Pointer>{}:entry->second.lock();
}

constexpr U32 event_modify=0x2u,event_all_access=0x1f0003u,synchronize_access=0x100000u;

U32 create_event(Process& process,U32 security,bool manual_reset,bool signaled,U32 pointer) {
    if(security)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"event security attributes are not implemented");
    const auto name=namespace_key(synchronization_name(process,pointer,false));
    auto& state = process.state();
    std::shared_ptr<Win32State::Event> event;
    if (!name.empty()) {
        if (named_object(state.semaphore_names,name) || named_object(state.mutex_names,name)) {
            process.set_error(6);
            return 0;
        }
        event=named_object(state.event_names,name);
    }

    const bool existing = bool(event);
    if (!event) {
        event=std::make_shared<Win32State::Event>();
        event->name=name;
        event->manual_reset=manual_reset;
        event->signaled=signaled;
#ifdef _WIN32
        // Resolve names in the guest namespace and allocate an unnamed host
        // event so a guest name cannot attach to an unrelated host application.
        const auto handle=::CreateEventA(nullptr,event->manual_reset,event->signaled,nullptr);
        if (!handle) {process.set_error(::GetLastError());return 0;}
        event->native=reinterpret_cast<std::uintptr_t>(handle);
        event->close=[handle]{::CloseHandle(handle);};
#endif
        if (!name.empty()) state.event_names[name]=event;
    }
    const auto handle=state.next_handle;
    state.next_handle+=16;
    state.events.emplace(handle,Win32State::EventHandle{std::move(event),event_all_access});
    process.set_error(existing?183u:0u);
    return handle;
}

U32 change_event(Process& process, bool signal) {
    auto& events=process.state().events;
    const auto found=events.find(arg(process,0));
    if (found==events.end()) {process.set_error(6);return 0;}
    if(!(found->second.access&event_modify)){process.set_error(5);return 0;}
    auto& event=*found->second.object;
#ifdef _WIN32
    const auto handle=reinterpret_cast<HANDLE>(event.native);
    if (!(signal ? ::SetEvent(handle) : ::ResetEvent(handle))) {
        process.set_error(::GetLastError());
        return 0;
    }
#else
    event.signaled=signal;
#endif
    return 1;
}

constexpr U32 semaphore_modify=0x2u, semaphore_all_access=0x1f0003u;

U32 add_semaphore_handle(Win32State& state,std::shared_ptr<Win32State::Semaphore> object,U32 access) {
    const auto token=state.next_handle;
    state.semaphores.emplace(token,Win32State::SemaphoreHandle{std::move(object),access});
    state.next_handle+=16;
    return token;
}

U32 create_semaphore(Process& process) {
    if (arg(process,0)) throw GuestFault(FaultKind::unsupported,process.cpu.eip,"semaphore security attributes are not implemented");
    const auto initial=arg(process,1), maximum=arg(process,2), pointer=arg(process,3);
    const auto name=namespace_key(synchronization_name(process,pointer,false));
    auto& state=process.state();
    if (!name.empty()) {
        if (named_object(state.event_names,name) || named_object(state.mutex_names,name)) {
            process.set_error(6);
            return 0;
        }
        if (const auto found=state.semaphore_names.find(name);found!=state.semaphore_names.end()) {
            if (auto existing=found->second.lock()) {
                process.set_error(183);
                return add_semaphore_handle(state,std::move(existing),semaphore_all_access);
            }
        }
    }
    if (!maximum || maximum>0x7fffffffu || initial>maximum) {
        process.set_error(87);
        return 0;
    }
    auto semaphore=std::make_shared<Win32State::Semaphore>();
    semaphore->name=name;
    semaphore->count=initial;
    semaphore->maximum=maximum;
#ifdef _WIN32
    const auto native=::CreateSemaphoreA(nullptr,LONG(initial),LONG(maximum),nullptr);
    if (!native) {process.set_error(::GetLastError());return 0;}
    semaphore->native=reinterpret_cast<std::uintptr_t>(native);
    semaphore->close=[native]{::CloseHandle(native);};
#endif
    const auto token=add_semaphore_handle(state,semaphore,semaphore_all_access);
    if (!name.empty()) state.semaphore_names[name]=semaphore;
    process.set_error(0);
    return token;
}

U32 open_semaphore(Process& process) {
    const auto access=arg(process,0), inherit=arg(process,1), pointer=arg(process,2);
    if (inherit) throw GuestFault(FaultKind::unsupported,process.cpu.eip,"semaphore handle inheritance is not implemented");
    if (access&~semaphore_all_access) {process.set_error(5);return 0;}
    if (!pointer) {process.set_error(87);return 0;}
    const auto name=namespace_key(synchronization_name(process,pointer,false));
    auto& state=process.state();
    if (const auto found=state.semaphore_names.find(name);found!=state.semaphore_names.end()) {
        if (auto semaphore=found->second.lock()) return add_semaphore_handle(state,std::move(semaphore),access);
    }
    process.set_error(2);
    return 0;
}

U32 release_semaphore(Process& process) {
    const auto token=arg(process,0), release=arg(process,1), previous=arg(process,2);
    auto& state=process.state();
    const auto found=state.semaphores.find(token);
    if (found==state.semaphores.end()) {process.set_error(6);return 0;}
    if (!(found->second.access&semaphore_modify)) {process.set_error(5);return 0;}
    if (!release || release>0x7fffffffu) {process.set_error(87);return 0;}
    auto& semaphore=*found->second.object;
    auto guard=process.memory.lock();
    if (previous) process.memory.check(previous,4,Memory::Write);
    U32 old_count{};
#ifdef _WIN32
    LONG native_count{};
    if (!::ReleaseSemaphore(reinterpret_cast<HANDLE>(semaphore.native),LONG(release),&native_count)) {
        process.set_error(::GetLastError());
        return 0;
    }
    old_count=U32(native_count);
#else
    if (release>semaphore.maximum-semaphore.count) {process.set_error(298);return 0;}
    old_count=semaphore.count;
    semaphore.count+=release;
#endif
    if (previous) process.memory.store(previous,old_count,32);
    return 1;
}

bool close_semaphore(Win32State& state,U32 token) {
    const auto found=state.semaphores.find(token);
    if (found==state.semaphores.end()) return false;
    const auto& semaphore=found->second.object;
    if (semaphore.use_count()==1 && !semaphore->name.empty()) state.semaphore_names.erase(semaphore->name);
    state.semaphores.erase(found);
    return true;
}


bool deliver_user_apcs(Process& process,bool alertable) {
    if(!alertable)return false;
    auto& queues=process.state().user_apcs;
    const auto found=queues.find(process.current_guest_thread_id());
    if(found==queues.end() || found->second.empty())return false;
    auto& queue=found->second;
    while(!queue.empty() && !process.exited()) {
        const auto apc=queue.front();
        queue.pop_front();
        process.callback(apc.callback,std::span(apc.arguments).first(apc.count));
    }
    return true;
}

U32 exhausted_wait_result(Process& process,U32 timeout,U32 limit) {
    if(timeout>limit)wait_budget_fault(process,"host wait",limit);
    return 258; // WAIT_TIMEOUT
}

constexpr U32 mutex_all_access=0x1f0001u;

U32 add_mutex_handle(Win32State& state,std::shared_ptr<Win32State::Mutex> object,U32 access) {
    const auto token=state.next_handle;
    state.mutexes.emplace(token,Win32State::MutexHandle{std::move(object),access});
    state.next_handle+=16;
    return token;
}

#ifdef _WIN32
void retain_mutex_handle(Win32State::Mutex& mutex,HANDLE handle,bool can_wait) {
    if(mutex.native && (mutex.native_can_wait || !can_wait)) {
        ::CloseHandle(handle);
        return;
    }
    if(mutex.close)mutex.close(false);
    mutex.native=reinterpret_cast<std::uintptr_t>(handle);
    mutex.native_can_wait=can_wait;
    mutex.close=[handle](bool owned) {
        if(owned)::ReleaseMutex(handle);
        ::CloseHandle(handle);
    };
}
#endif

U32 create_mutex(Process& process,bool unicode) {
    const auto security=arg(process,0),initial=arg(process,1),pointer=arg(process,2);
    if(security)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"mutex security descriptors not implemented");
    const auto name=synchronization_name(process,pointer,unicode);
    const auto key=namespace_key(name);
    auto& state=process.state();
    if(named_object(state.event_names,key) || named_object(state.semaphore_names,key)) {
        process.set_error(6);
        return 0;
    }
    auto object=named_object(state.mutex_names,key);
    const bool existing=bool(object);
    if(!object) {
        object=std::make_shared<Win32State::Mutex>();
        object->name=name;
    }
    U32 error=existing?183u:0u;
#ifdef _WIN32
    const auto handle=::CreateMutexW(nullptr,initial!=0,pointer?reinterpret_cast<const wchar_t*>(name.c_str()):nullptr);
    const auto native_error=::GetLastError();
    if(!handle) {process.set_error(native_error);return 0;}
    error=native_error;
    retain_mutex_handle(*object,handle,true);
#endif
    if(initial && error!=183) {
        object->owner=process.current_guest_thread_id();
        object->depth=1;
        state.owned_mutexes.emplace(object.get(),object);
    }
    const auto token=add_mutex_handle(state,object,mutex_all_access);
    if(!key.empty() && !existing)state.mutex_names[key]=object;
    process.set_error(error);
    return token;
}

U32 open_mutex(Process& process,bool unicode) {
    const auto access=arg(process,0),inherit=arg(process,1),pointer=arg(process,2);
    if(inherit)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"mutex handle inheritance is not implemented");
    if(access&~mutex_all_access) {process.set_error(5);return 0;}
    if(!pointer) {process.set_error(87);return 0;}
    const auto name=synchronization_name(process,pointer,unicode);
    const auto key=namespace_key(name);
    auto& state=process.state();
    if(named_object(state.event_names,key) || named_object(state.semaphore_names,key)) {
        process.set_error(6);
        return 0;
    }
    auto object=named_object(state.mutex_names,key);
#ifdef _WIN32
    if(!object) {
        object=std::make_shared<Win32State::Mutex>();
        object->name=name;
    }
    const auto handle=::OpenMutexW(access,FALSE,reinterpret_cast<const wchar_t*>(name.c_str()));
    if(!handle) {process.set_error(::GetLastError());return 0;}
    retain_mutex_handle(*object,handle,(access&synchronize_access)!=0);
#else
    if(!object) {process.set_error(2);return 0;}
#endif
    const auto token=add_mutex_handle(state,object,access);
    if(!key.empty())state.mutex_names[key]=object;
    return token;
}

U32 release_mutex(Process& process) {
    const auto found=process.state().mutexes.find(arg(process,0));
    if(found==process.state().mutexes.end()) {process.set_error(6);return 0;}
    auto& mutex=*found->second.object;
    if(mutex.owner!=process.current_guest_thread_id()) {process.set_error(288);return 0;}
#ifdef _WIN32
    if(mutex.depth==1 && !::ReleaseMutex(reinterpret_cast<HANDLE>(mutex.native))) {
        process.set_error(::GetLastError());
        return 0;
    }
#endif
    if(!--mutex.depth) {
        mutex.owner=0;
        process.state().owned_mutexes.erase(&mutex);
    }
    return 1;
}

bool close_mutex(Win32State& state,U32 token) {
    auto entry=state.mutexes.extract(token);
    if(entry.empty())return false;
    const auto& mutex=entry.mapped().object;
    if(!mutex->owner || mutex.use_count()!=2)return true;

#ifdef _WIN32
    // Drop the host handle without releasing ownership. Windows removes the
    // name when its final handle closes, even if a thread still owns the lock.
    mutex->close(false);
    mutex->close=nullptr;
    mutex->native=0;
    mutex->native_can_wait=false;
    if(!mutex->name.empty()) {
        const auto handle=::OpenMutexW(SYNCHRONIZE,FALSE,
            reinterpret_cast<const wchar_t*>(mutex->name.c_str()));
        if(handle) {
            retain_mutex_handle(*mutex,handle,true);
            return true;
        }
    }
#endif
    state.owned_mutexes.erase(mutex.get());
    return true;
}

constexpr U32 wait_abandoned=128;
constexpr U32 wait_timeout=258;
constexpr U32 wait_failed=0xffffffffu;
constexpr U32 max_wait_handles=64;

struct WaitObject {
    U32 thread{};
    bool process{};
    std::shared_ptr<Win32State::Event> event;
    std::shared_ptr<Win32State::Mutex> mutex;
    std::shared_ptr<Win32State::Semaphore> semaphore;
    std::shared_ptr<std::FILE> file;
    std::uintptr_t native_file{};

    const void* identity() const {
        if(event)return event.get();
        if(mutex)return mutex.get();
        if(file)return file.get();
        return semaphore.get();
    }
};

bool resolve_wait_object(Process& process,U32 token,WaitObject& object,bool allow_pseudo) {
    auto& state=process.state();
    if((allow_pseudo || token!=guest_thread_handle) && process.guest_thread_signaled(token).has_value())
        object.thread=token;
    else if((allow_pseudo && token==guest_process_handle) || state.process_aliases.contains(token)) {
        if(!require_process_access(process,token,synchronize_access))return false;
        object.process=true;
    }
    else if(const auto event=state.events.find(token);event!=state.events.end()) {
        if(!(event->second.access&synchronize_access)){process.set_error(5);return false;}
        object.event=event->second.object;
    }
    else if(const auto semaphore=state.semaphores.find(token);semaphore!=state.semaphores.end()) {
        if(!(semaphore->second.access&synchronize_access)) {process.set_error(5);return false;}
        object.semaphore=semaphore->second.object;
    } else if(const auto mutex=state.mutexes.find(token);mutex!=state.mutexes.end()) {
        if(!(mutex->second.access&synchronize_access)) {process.set_error(5);return false;}
        object.mutex=mutex->second.object;
#ifdef _WIN32
    } else if(const auto file=state.files.find(token);file!=state.files.end() && file->second.overlapped) {
        object.file=file->second.stream;
        object.native_file=reinterpret_cast<std::uintptr_t>(file_handle(file->second));
#endif
    } else {
        process.set_error(6);
        return false;
    }
    return true;
}

U32 acquire_guest_mutex(Win32State& state,const std::shared_ptr<Win32State::Mutex>& mutex,
                        U32 owner,U32 index) {
    mutex->owner=owner;
    if(mutex->depth++==0)state.owned_mutexes.emplace(mutex.get(),mutex);
    return std::exchange(mutex->abandoned,false)?wait_abandoned+index:index;
}

U32 probe_wait(Process& process,std::span<WaitObject> objects,bool wait_all,U32 timeout) {
    const auto owner=process.current_guest_thread_id();
    U32 ready_index=U32(objects.size());
#ifdef _WIN32
    std::array<HANDLE,max_wait_handles> native{};
    std::array<U32,max_wait_handles> native_index{};
    U32 native_count=0;
#else
    (void)timeout;
#endif
    for(U32 index=0;index<objects.size();++index) {
        auto& object=objects[index];
        bool ready;
        if(object.thread) {
            const auto signaled=process.guest_thread_signaled(object.thread);
            if(!signaled) {process.set_error(6);return wait_failed;}
            ready=*signaled;
        } else if(object.process) {
            ready=process.exited();
        } else {
#ifdef _WIN32
            // All guest threads share one host thread. Prevent the kernel from
            // treating a different guest's ownership as a recursive acquisition.
            if(!object.mutex || !object.mutex->owner) {
                native_index[native_count]=index;
                native[native_count++]=reinterpret_cast<HANDLE>(object.event?object.event->native:
                    object.mutex?object.mutex->native:object.file?object.native_file:object.semaphore->native);
                continue;
            }
#endif
            ready=object.mutex ? !object.mutex->owner || object.mutex->owner==owner :
                object.event ? object.event->signaled : object.semaphore->count!=0;
        }
        if(wait_all && !ready)return wait_timeout;
        if(!wait_all && ready) {
            ready_index=index;
            break;
        }
    }
    U32 abandoned_index=U32(objects.size());
#ifdef _WIN32
    if(native_count) {
        const auto result=::WaitForMultipleObjects(native_count,native.data(),wait_all,
            ready_index<objects.size()?0u:timeout);
        if(result==WAIT_FAILED) {process.set_error(::GetLastError());return wait_failed;}
        if(result>=WAIT_ABANDONED_0 && result<WAIT_ABANDONED_0+native_count) {
            abandoned_index=native_index[result-WAIT_ABANDONED_0];
            if(!wait_all)ready_index=abandoned_index;
        } else if(result<native_count) {
            if(!wait_all)ready_index=native_index[result];
        } else if(result!=WAIT_TIMEOUT || wait_all) {
            return U32(result);
        }
    }
#endif
    const auto consume=[&](U32 index) {
        auto& object=objects[index];
        if(object.mutex)return acquire_guest_mutex(process.state(),object.mutex,owner,index);
#ifndef _WIN32
        if(object.semaphore)--object.semaphore->count;
        if(object.event && !object.event->manual_reset)object.event->signaled=false;
#endif
        return index;
    };
    if(!wait_all) {
        if(ready_index==objects.size())return wait_timeout;
        const auto acquired=consume(ready_index);
        return abandoned_index<objects.size()?wait_abandoned+abandoned_index:acquired;
    }
    for(U32 index=0;index<objects.size();++index)
        if(consume(index)>=wait_abandoned)abandoned_index=std::min(abandoned_index,index);
    return abandoned_index<objects.size()?wait_abandoned:0u;
}

U32 wait_objects(Process& process,std::span<const U32> tokens,bool wait_all,bool alertable,U32 timeout,bool allow_pseudo=false,
                 std::function<U32(U32)> completion={}) {
    const auto finish=[completion](U32 status){return completion?completion(status):status;};
    std::array<WaitObject,max_wait_handles> storage{};
    auto objects=std::span(storage).first(tokens.size());
    std::set<U32> seen_tokens;
    std::set<const void*> seen_objects;
    for(std::size_t index=0;index<tokens.size();++index) {
        auto& object=objects[index];
        if(!resolve_wait_object(process,tokens[index],object,allow_pseudo))return finish(wait_failed);
        const auto identity=object.identity();
        if(!seen_tokens.insert(tokens[index]).second ||
           (identity && !seen_objects.insert(identity).second)) {
            process.set_error(87);
            return finish(wait_failed);
        }
    }
    const auto limit=process.options.wait_budget_ms;
    const auto deadline=std::chrono::steady_clock::now()+
        std::chrono::milliseconds(std::min(timeout,limit));
    for(;;) {
        if(completion)(void)process.pump_guest_apartment();
        process.poll_async_io(true);
        if(deliver_user_apcs(process,alertable))return finish(wait_io_completion);
        if(process.exited())return 0;
        const auto result=probe_wait(process,objects,wait_all,0);
        if(result!=wait_timeout)return finish(result);
        if(std::chrono::steady_clock::now()>=deadline)break;
        if(process.can_park_guest_worker()) {
            // Retain the validated objects across scheduling slices. Polling
            // completes the original API dispatch without consuming guest steps.
            process.park_guest_worker([&process,storage=std::move(storage),
                count=tokens.size(),wait_all,alertable,timeout,limit,deadline,completion,finish]() mutable -> std::optional<U32> {
                if(completion)(void)process.pump_guest_apartment();
                process.poll_async_io(true);
                if(std::chrono::steady_clock::now()>=deadline)
                    return finish(exhausted_wait_result(process,timeout,limit));
                if(deliver_user_apcs(process,alertable))return finish(wait_io_completion);
                if(process.exited())return 0;
                const auto polled=probe_wait(process,std::span(storage).first(count),wait_all,0);
                if(polled!=wait_timeout)return finish(polled);
                return {};
            });
            return 0; // The scheduler supplies the actual API result on wake.
        }
        if(process.schedule_guest_worker())continue;
        if(process.has_parked_guest_workers() || process.has_pending_io()) {
            // Revisit parked workers and WinMM callbacks before blocking for
            // the rest of the timeout on native objects.
            std::this_thread::sleep_until(std::min(deadline,
                std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
            continue;
        }

        // No guest can run. Native objects may still be signaled externally.
        const auto remaining=std::max<std::int64_t>(0,std::chrono::ceil<std::chrono::milliseconds>(
            deadline-std::chrono::steady_clock::now()).count());
        const auto blocked=probe_wait(process,objects,wait_all,U32(remaining));
        if(blocked!=wait_timeout)return finish(blocked);
        std::this_thread::sleep_until(deadline);
        break;
    }
    return finish(exhausted_wait_result(process,timeout,limit));
}

U32 co_wait_for_handles(Process& process) {
    constexpr U32 invalid = 0x80070057u, no_sync = 0x80010120u, pending = 0x80010115u;
    constexpr U32 wait_all = 1, alertable = 2, dispatch_calls = 8;
    const auto flags=arg(process,0), requested=arg(process,1), count=arg(process,2);
    const auto handles=arg(process,3), index=arg(process,4);
    if(!index || (!handles && count) || count>max_wait_handles || (flags&~(wait_all|alertable|dispatch_calls)))
        return invalid;
    if(!count)return no_sync;
    process.memory.check(index,4,Memory::Write);
    std::array<U32,max_wait_handles> tokens{};
    const auto active=std::span(tokens).first(count);
    process.memory.copy_out(handles,std::span(reinterpret_cast<std::uint8_t*>(active.data()),active.size_bytes()));
    const auto complete=[&process,index](U32 result) {
        if(result==wait_timeout)return pending;
        if(result==wait_failed) {
            const auto error=process.last_error;
            return error?0x80070000u|(error&0xffffu):0x80004005u;
        }
        process.memory.store(index,result,32);
        return 0u;
    };
    return wait_objects(process,active,(flags&wait_all)!=0,(flags&alertable)!=0,
                        std::min(requested,process.options.wait_budget_ms),false,complete);
}

U32 wait_single(Process& process,bool alertable) {
    const std::array<U32,1> tokens{arg(process,0)};
    // Windows accepts current-thread and current-process handles only in single waits.
    return wait_objects(process,tokens,false,alertable,arg(process,1),true);
}

U32 wait_multiple(Process& process,bool extended) {
    const auto count=arg(process,0);
    if(!count || count>max_wait_handles) {process.set_error(87);return wait_failed;}
    std::array<U32,max_wait_handles> tokens{};
    auto active=std::span(tokens).first(count);
    // Read all guest handles before acquiring or consuming any objects.
    process.memory.copy_out(arg(process,1),std::span(reinterpret_cast<std::uint8_t*>(active.data()),active.size_bytes()));
    return wait_objects(process,active,arg(process,2)!=0,extended && arg(process,4),arg(process,3));
}

void initialize_critical_section(Process& process, U32 address) {
    auto& sections=process.state().critical_sections;
    if (sections.contains(address))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"critical section initialized twice");
    process.memory.check(address,24,Memory::Write);
    zero(process.memory,address,24);
    process.memory.store(address+4,0xffffffffu,32);
    sections.try_emplace(address);
}

Win32State::CriticalSection& critical_section(Process& process, U32 address) {
    auto& sections=process.state().critical_sections;
    const auto found=sections.find(address);
    if (found==sections.end())
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"uninitialized critical section");
    return found->second;
}

void write_critical_owner(Process& process,U32 address,Win32State::CriticalSection& section,
                          U32 owner,U32 depth) {
    process.memory.check(address,24,Memory::Write);
    process.memory.store(address+4,depth-1,32);
    process.memory.store(address+8,depth,32);
    process.memory.store(address+12,owner,32);
    section={owner,depth};
}

bool try_enter_critical_section(Process& process,U32 address) {
    auto& section=critical_section(process,address);
    const auto thread=process.current_guest_thread_id();
    if (section.owner && section.owner!=thread) return false;
    if (section.depth==0x7fffffffu)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"critical section recursion count overflow");
    write_critical_owner(process,address,section,thread,section.depth+1);
    return true;
}

template <typename OnAcquired>
U32 enter_critical_section_at(Process& process, U32 address, OnAcquired acquired) {
    if (try_enter_critical_section(process,address)) return acquired();
    const auto limit=process.options.wait_budget_ms;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(limit);
    const auto poll=[&process,address,deadline,limit,acquired]() -> std::optional<U32> {
        if(std::chrono::steady_clock::now()>=deadline)
            wait_budget_fault(process,"guest critical section wait",limit);
        if (try_enter_critical_section(process,address)) return acquired();
        return {};
    };
    if (process.can_park_guest_worker()) {
        process.park_guest_worker(poll);
        return 0;
    }
    while (!process.exited()) {
        if (const auto result=poll()) return *result;
        if (process.schedule_guest_worker()) continue;
        if (!process.has_parked_guest_workers())
            throw GuestFault(FaultKind::budget,process.cpu.eip,"no runnable guest can release the critical section");
        std::this_thread::sleep_until(std::min(deadline,
            std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
    }
    return 0;
}

U32 enter_critical_section(Process& process) {
    return enter_critical_section_at(process, arg(process,0), [] { return 0u; });
}

void leave_critical_section(Process& process,U32 address) {
    auto& section=critical_section(process,address);
    if (!section.depth || section.owner!=process.current_guest_thread_id())
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"critical section is not owned by the current guest thread");
    const auto depth=section.depth-1;
    write_critical_owner(process,address,section,depth?section.owner:0,depth);
}

constexpr U32 crt_ascii_lower(U32 value) {
    return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value;
}

constexpr U32 crt_ascii_upper(U32 value) {
    return value >= 'a' && value <= 'z' ? value - ('a' - 'A') : value;
}

U32 crt_string_address(U32 base, std::uint64_t offset) {
    if (offset > std::numeric_limits<U32>::max() - base)
        throw GuestFault(FaultKind::memory, base, "CRT string address wraps");
    return base + U32(offset);
}

U32 compare_crt_case(Process& process, unsigned width, bool bounded) {
    const U32 left = process.argument(0), right = process.argument(1);
    const auto count = bounded ? std::uint64_t(process.argument(2)) : (1ull << 32);
    for (std::uint64_t index = 0; index < count; ++index) {
        const auto offset = index * (width / 8);
        const auto first = crt_ascii_lower(process.memory.load(crt_string_address(left, offset), width));
        const auto second = crt_ascii_lower(process.memory.load(crt_string_address(right, offset), width));
        if (first != second) {
            // The VC8 x86 bounded narrow routine returns a normalized result.
            if (bounded && width == 8) return first < second ? U32(-1) : 1u;
            return first - second;
        }
        if (!first) return 0;
    }
    return 0;
}

U32 change_crt_case(Process& process, unsigned width, bool uppercase) {
    const U32 base = process.argument(0);
    for (std::uint64_t offset = 0;; offset += width / 8) {
        const U32 address = crt_string_address(base, offset);
        const auto value = process.memory.load(address, width);
        if (!value) return base;
        const auto mapped = uppercase ? crt_ascii_upper(value) : crt_ascii_lower(value);
        if (mapped != value) process.memory.store(address, mapped, width);
    }
}

constexpr U32 crt_invalid_parameter_status = 0xc000000du;

U32 crt_invalid_parameter(Process& process, U32 error) {
    process.memory.store(process.guest_errno_address(), error, 32);
    if (const U32 handler = process.state().crt_invalid_parameter_handler) {
        // The release x86 VC80 runtime passes no diagnostic strings.
        const std::array<U32, 5> arguments{};
        (void)process.callback(handler, arguments, false);
    } else {
        process.exit(crt_invalid_parameter_status, false);
    }
    return error;
}

void crt_aligned_free(Process& process, U32 pointer) {
    if (!pointer) return;
    auto& blocks = process.state().crt_aligned_blocks;
    const auto block = blocks.find(pointer);
    if (block == blocks.end())
        throw GuestFault(FaultKind::memory, pointer, "invalid CRT aligned allocation");
    (void)heap_free(process, crt_heap(process), 0, block->second.base);
    blocks.erase(block);
}

U32 crt_aligned_reallocate(Process& process, U32 pointer, U32 size, U32 alignment, U32 offset,
                           bool clear = false) {
    if (pointer && !size) {
        crt_aligned_free(process, pointer);
        return 0;
    }
    if ((alignment & (alignment - 1)) || (offset && offset >= size)) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    // VC80 accepts zero alignment and rounds small alignments up to a pointer.
    alignment = std::max(alignment, U32(sizeof(U32)));
    const U32 mask = alignment - 1;
    const auto footprint = std::uint64_t(std::max(size, 1u)) + mask + sizeof(U32);
    const auto out_of_memory = [&] {
        process.memory.store(process.guest_errno_address(), ENOMEM, 32);
        return 0u;
    };
    if (footprint > guest_heap_max_block_size) return out_of_memory();

    auto& blocks = process.state().crt_aligned_blocks;
    auto previous = blocks.end();
    if (pointer) {
        previous = blocks.find(pointer);
        if (previous == blocks.end())
            throw GuestFault(FaultKind::memory, pointer, "invalid CRT aligned allocation");
        const auto capacity = process.memory.allocation(previous->second.base).size;
        if (((std::uint64_t(pointer) + offset) & mask) == 0 &&
            std::uint64_t(pointer - previous->second.base) + size <= capacity) {
            if (clear && size > previous->second.size)
                process.memory.fill(pointer + previous->second.size, size - previous->second.size, 0);
            previous->second.size = size;
            return pointer;
        }
    }

    const U32 base = crt_allocate(process, U32(footprint));
    if (!base) return out_of_memory();
    // Keep the aligned result distinct from the base owned by the CRT heap.
    const auto start = std::uint64_t(base) + sizeof(U32) + offset;
    const U32 aligned = U32(((start + mask) & ~std::uint64_t(mask)) - offset);
    try {
        if (previous != blocks.end())
            process.memory.move_bytes(aligned, pointer, std::min(size, previous->second.size));
        blocks.emplace(aligned, Win32State::CrtAlignedBlock{base, size});
    } catch (...) {
        (void)heap_free(process, crt_heap(process), 0, base);
        throw;
    }
    if (previous != blocks.end()) crt_aligned_free(process, pointer);
    return aligned;
}

U32 crt_aligned_recalloc(Process& process, U32 offset) {
    const auto total = std::uint64_t(process.argument(1)) * process.argument(2);
    if (total > UINT32_MAX) {
        process.memory.store(process.guest_errno_address(), ENOMEM, 32);
        return 0;
    }
    return crt_aligned_reallocate(process, process.argument(0), U32(total),
                                   process.argument(3), offset, true);
}

U32 crt_aligned_size(Process& process, U32 pointer) {
    if (!pointer) {
        (void)crt_invalid_parameter(process, EINVAL);
        return UINT32_MAX;
    }
    const auto& blocks = process.state().crt_aligned_blocks;
    const auto block = blocks.find(pointer);
    if (block == blocks.end())
        throw GuestFault(FaultKind::memory, pointer, "invalid CRT aligned allocation");
    return block->second.size;
}

U32 crt_secure_memory_copy(Process& process, bool move) {
    const U32 destination = process.argument(0), capacity = process.argument(1);
    const U32 source = process.argument(2), count = process.argument(3);
    if (!count) return 0;
    if (!destination) return crt_invalid_parameter(process, EINVAL);
    if (!source || count > capacity) {
        if (!move && capacity) process.memory.fill(destination, capacity, 0);
        return crt_invalid_parameter(process, source ? ERANGE : EINVAL);
    }
    process.memory.move_bytes(destination, source, count);
    return 0;
}

enum class CrtSecureString { copy, append, limited };

U32 crt_secure_string_copy(Process& process, CrtSecureString mode) {
    const U32 destination = process.argument(0), capacity = process.argument(1);
    const U32 source = process.argument(2);
    const bool limited = mode == CrtSecureString::limited;
    const U32 count = limited ? process.argument(3) : UINT32_MAX;
    if (limited && !count && !destination && !capacity) return 0;
    if (!destination || !capacity) return crt_invalid_parameter(process, EINVAL);
    if (limited && !count) {
        process.memory.store(destination, 0, 8);
        return 0;
    }
    const auto reset = [&](U32 error) {
        process.memory.store(destination, 0, 8);
        return crt_invalid_parameter(process, error);
    };
    if (!source) return reset(EINVAL);

    const U32 prefix = mode == CrtSecureString::append
        ? process.memory.c_string_length(destination, capacity) : 0;
    if (prefix == capacity) return reset(EINVAL);
    const U32 available = capacity - prefix;
    const U32 output = crt_string_address(destination, prefix);
    const U32 length = process.memory.c_string_length(source, std::min(count, available));
    const bool truncate = limited && count == UINT32_MAX;
    if (length == available && !truncate) {
        // VC80 fills the remaining space before clearing the initial byte.
        process.memory.move_bytes(output, source, length);
        return reset(ERANGE);
    }
    const bool truncated = length == available;
    const U32 copied = truncated ? length - 1 : length;
    process.memory.check(output, std::size_t(copied) + 1, Memory::Write);
    process.memory.move_bytes(output, source, copied);
    process.memory.store(crt_string_address(output, copied), 0, 8);
    constexpr U32 crt_string_truncated = 80;
    return truncated ? crt_string_truncated : 0;
}

#include "crt_multibyte_compat.hpp"
#include "crt_fp_control.hpp"
#include "crt_qsort.hpp"
#include "msvcp80_string.hpp"
#include "crt_nonlocal.hpp"
#include "guest_seh.hpp"
#include "crt_fatal.hpp"
#include "msvcr80_exception.hpp"

U32 crt_strtok(Process& process) {
    auto& cursor = process.guest_thread_settings(guest_thread_handle)->crt_token_cursor;
    const auto input = process.argument(0), delimiters = process.argument(1);
    std::array<bool, 256> separators{};
    auto& memory = process.memory;
    for (std::uint64_t i = 0;; ++i) {
        const auto byte = memory.load(crt_string_address(delimiters, i), 8);
        if (!byte) break;
        separators[byte] = true;
    }
    const auto base = input ? input : cursor;
    std::uint64_t offset = 0;
    auto byte = memory.load(base, 8);
    while (separators[byte])
        byte = memory.load(crt_string_address(base, ++offset), 8);
    const auto token = crt_string_address(base, offset);
    if (!byte) {
        cursor = token;
        return 0;
    }
    do {
        byte = memory.load(crt_string_address(base, ++offset), 8);
    } while (byte && !separators[byte]);

    const auto end = crt_string_address(base, offset);
    if (byte) {
        const auto next = crt_string_address(base, offset + 1);
        memory.store(end, 0, 8);
        cursor = next;
    } else cursor = end;
    return token;
}

constexpr unsigned crt_integer_digit(U32 value) {
    if (value >= '0' && value <= '9') return value - '0';
    value = crt_ascii_lower(value);
    return value >= 'a' && value <= 'z' ? value - 'a' + 10 : 36;
}

template<class Integer>
std::make_unsigned_t<Integer> parse_crt_integer(Process& process, U32 radix, U32 end_pointer) {
    using Unsigned = std::make_unsigned_t<Integer>;
    const U32 input = process.argument(0);
    if (end_pointer) process.memory.check(end_pointer, sizeof(U32), Memory::Write);
    const auto write_end = [&](U32 end) {
        if (end_pointer) process.memory.store(end_pointer, end, 32);
    };
    if (!input || (radix != 0 && (radix < 2 || radix > 36))) {
        write_end(input);
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }

    std::uint64_t offset = 0;
    const auto byte = [&](std::uint64_t index) {
        return process.memory.load(crt_string_address(input, index), 8);
    };
    U32 character = byte(offset);
    while (character == ' ' || (character >= 9 && character <= 13)) character = byte(++offset);
    const bool negative = character == '-';
    if (negative || character == '+') character = byte(++offset);

    if ((radix == 0 || radix == 16) && character == '0' && crt_ascii_lower(byte(offset + 1)) == 'x') {
        radix = 16;
        offset += 2;
        character = byte(offset);
    } else if (radix == 0) {
        radix = character == '0' ? 8 : 10;
    }

    const auto digits_start = offset;
    Unsigned limit = static_cast<Unsigned>(std::numeric_limits<Integer>::max());
    if constexpr (std::is_signed_v<Integer>) {
        if (negative) ++limit;
    }
    const auto quotient = limit / radix;
    const auto remainder = limit % radix;
    Unsigned result = 0;
    bool overflow = false;
    for (auto digit = crt_integer_digit(character); digit < radix;
         digit = crt_integer_digit(byte(++offset))) {
        if (!overflow) {
            overflow = result > quotient || (result == quotient && digit > remainder);
            if (!overflow) result = result * radix + digit;
        }
    }
    write_end(offset == digits_start ? input : crt_string_address(input, offset));
    if (overflow) {
        process.memory.store(process.guest_errno_address(), ERANGE, 32);
        // VC8 negates the saturated magnitude even for unsigned overflow.
        result = limit;
    }
    return negative ? Unsigned(0) - result : result;
}

enum class CrtFormatNumber { signed32, unsigned32, signed64, unsigned64 };

U32 crt_format_integer(Process& process, CrtFormatNumber type, bool wide, bool secure) {
    const bool large = type == CrtFormatNumber::signed64 || type == CrtFormatNumber::unsigned64;
    const unsigned buffer_arg = large ? 2 : 1;
    const U32 destination = process.argument(buffer_arg);
    const U32 capacity = secure ? process.argument(buffer_arg + 1) : UINT32_MAX;
    const U32 radix = process.argument(buffer_arg + (secure ? 2 : 1));
    const unsigned width = wide ? 16 : 8;
    if (!destination || !capacity) {
        const U32 error = crt_invalid_parameter(process, EINVAL);
        return secure ? error : 0;
    }
    if (radix < 2 || radix > 36) {
        if (secure) process.memory.store(destination, 0, width);
        const U32 error = crt_invalid_parameter(process, EINVAL);
        return secure ? error : 0;
    }

    auto value = std::uint64_t(process.argument(0));
    if (large) value |= std::uint64_t(process.argument(1)) << 32;
    const bool negative = radix == 10 &&
        ((type == CrtFormatNumber::signed32 && (value & (UINT64_C(1) << 31))) ||
         (type == CrtFormatNumber::signed64 && (value & (UINT64_C(1) << 63))));
    if (negative) value = large ? UINT64_C(0) - value : U32(0) - U32(value);

    std::array<char, 66> digits{};
    U32 length = 0;
    if (negative) digits[length++] = '-';
    const U32 first = length;
    constexpr std::string_view alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
    do {
        digits[length++] = alphabet[value % radix];
        value /= radix;
    } while (value);

    const bool short_buffer = length >= capacity;
    const U32 count = short_buffer ? capacity : length + 1;
    // VC80 writes in reverse digit order before detecting a short buffer.
    // On that error it clears the first code unit and leaves the partial digits.
    if (!short_buffer) std::reverse(digits.begin() + first, digits.begin() + length);
    process.memory.check(destination, std::size_t(count) * (width / 8), Memory::Write);
    for (U32 i = 0; i < count; ++i)
        process.memory.store(destination + i * (width / 8), U32(digits[i]), width);
    if (short_buffer) {
        process.memory.store(destination, 0, width);
        return crt_invalid_parameter(process, ERANGE);
    }
    return secure ? 0 : destination;
}

U32 crt_return_integer64(Process& process, std::uint64_t value) {
    process.cpu.r[EDX] = U32(value >> 32);
    return U32(value);
}

enum class CrtMath {
    acos, asin, atan, atan2, cos, exp, fmod, log, log10, pow, sin, sqrt, tan
};

struct CrtMathResult {
    double value;
    U32 error{};
    std::uint16_t exceptions{};
};

constexpr std::uint16_t x87_invalid = 0x01;
constexpr std::uint16_t x87_overflow = 0x08;
constexpr std::uint16_t x87_underflow = 0x10;
constexpr std::uint16_t x87_precision = 0x20;

CrtMathResult crt_double_math(CrtMath operation, double left, double right) {
    constexpr double indefinite = std::bit_cast<double>(UINT64_C(0xfff8000000000000));
    if (std::isnan(left)) return {left, EDOM};
    if (std::isnan(right)) return {right, EDOM};

    switch (operation) {
    case CrtMath::acos:
    case CrtMath::asin:
        if (std::abs(left) > 1) return {indefinite, EDOM};
        return {operation == CrtMath::acos ? std::acos(left) : std::asin(left)};
    case CrtMath::atan:
        return {std::atan(left), 0, std::isinf(left) ? x87_precision : std::uint16_t{}};
    case CrtMath::cos:
    case CrtMath::sin:
    case CrtMath::tan:
        if (std::isinf(left)) return {indefinite, EDOM, x87_invalid};
        // Use the host's double-precision argument reduction.
        if (operation == CrtMath::cos) return {std::cos(left)};
        return {operation == CrtMath::sin ? std::sin(left) : std::tan(left)};
    case CrtMath::exp: {
        const double value = std::exp(left);
        if (std::isfinite(left)) {
            if (std::isinf(value)) return {value, ERANGE, x87_overflow | x87_precision};
            if (value < std::numeric_limits<double>::min())
                return {value, 0, x87_underflow | x87_precision};
        }
        return {value};
    }
    case CrtMath::fmod:
        if (!right || std::isinf(left) || std::isinf(right))
            return {indefinite, EDOM, x87_invalid};
        return {std::fmod(left, right)};
    case CrtMath::log:
    case CrtMath::log10:
        if (left < 0) return {indefinite, EDOM};
        if (!left) return {-std::numeric_limits<double>::infinity(), ERANGE};
        return {operation == CrtMath::log ? std::log(left) : std::log10(left)};
    case CrtMath::pow: {
        const double value = std::pow(left, right);
        if (std::isnan(value)) return {indefinite, EDOM};
        if (std::isinf(value) && std::isfinite(left) && std::isfinite(right))
            return {value, ERANGE};
        return {value};
    }
    default:
        throw std::logic_error("CRT operation requires the native x87 stack");
    }
}

bool crt_x87_result_is_nan(const FpState& fp) {
    // FXSAVE places the logical ST(0) significand and exponent at 32 and 40.
    return (fp.get16(40) & 0x7fffu) == 0x7fffu &&
           (fp.get64(32) & UINT64_C(0x7fffffffffffffff)) != 0;
}

U32 crt_ci_math(Process& process, CrtMath operation) {
    auto cpu = process.cpu;
    U32 error = 0;
    if (operation == CrtMath::atan2 || operation == CrtMath::sqrt) {
        if (operation == CrtMath::atan2)
            x87_execute(cpu, wr_x87_217_r243, nullptr, 0x1f3); // FPATAN
        else
            x87_execute(cpu, wr_x87_217_r250, nullptr, 0x1fa); // FSQRT
        if (crt_x87_result_is_nan(cpu.fp)) error = EDOM;
    } else {
        alignas(16) double right = 0;
        x87_execute(cpu, wr_x87_221_m3, &right, 0x518); // FSTP m64real
        alignas(16) double left = right;
        if (operation == CrtMath::fmod || operation == CrtMath::pow)
            x87_execute(cpu, wr_x87_221_m3, &left, 0x518);
        auto result = crt_double_math(operation, left, right);
        if (result.exceptions & ~cpu.fp.get16(0))
            throw GuestFault(FaultKind::floating, cpu.eip, "unmasked CRT math exception");
        cpu.fp.put16(2, std::uint16_t(cpu.fp.get16(2) | result.exceptions));
        x87_execute(cpu, wr_x87_221_m0, &result.value, 0x500); // FLD m64real
        error = result.error;
    }
    if (error) process.memory.store(process.guest_errno_address(), error, 32);
    process.cpu.fp = cpu.fp;
    return 0;
}

enum class CrtRound { ceil, floor, split };

U32 crt_round(Process& process, CrtRound operation) {
    const auto input=std::uint64_t(arg(process,0)) | (std::uint64_t(arg(process,1))<<32);
    constexpr std::uint64_t sign_bit=UINT64_C(0x8000000000000000);
    constexpr std::uint64_t quiet_bit=UINT64_C(0x0008000000000000);
    constexpr std::uint64_t fraction_mask=UINT64_C(0x000fffffffffffff);
    constexpr std::uint64_t one=UINT64_C(0x3ff0000000000000);
    const auto sign=input & sign_bit;
    const auto exponent=unsigned((input >> 52) & 0x7ffu);
    const auto fraction=input & fraction_mask;
    auto integer=input;
    auto remainder=sign;
    auto cpu=process.cpu;

    const bool nan=exponent==0x7ffu && fraction;
    if(nan) {
        if(!(fraction & quiet_bit)) {
            if(!(cpu.fp.get16(0) & x87_invalid))
                throw GuestFault(FaultKind::floating,cpu.eip,"unmasked CRT rounding exception");
            cpu.fp.put16(2,std::uint16_t(cpu.fp.get16(2) | x87_invalid));
        }
        integer=remainder=input | quiet_bit;
    } else if(exponent<1023) {
        integer=sign;
        remainder=input;
        if(input!=sign && (operation==CrtRound::ceil ? !sign : operation==CrtRound::floor && sign))
            integer=sign | one;
    } else if(exponent<1023+52) {
        const auto step=UINT64_C(1) << (1023+52-exponent);
        integer=input & ~(step-1);
        if(integer!=input) {
            if(operation==CrtRound::split) {
                // Same-sign values within a factor of two subtract exactly.
                remainder=std::bit_cast<std::uint64_t>(
                    std::bit_cast<double>(input)-std::bit_cast<double>(integer));
            } else if(operation==CrtRound::ceil ? !sign : bool(sign)) {
                integer+=step;
            }
        }
    }

    const bool split=operation==CrtRound::split;
    alignas(16) auto value=split?remainder:integer;
    x87_execute(cpu,wr_x87_221_m0,&value,0x500); // FLD m64real
    if(split)write_u64(process.memory,arg(process,2),integer);
    if(nan)process.memory.store(process.guest_errno_address(),EDOM,32);
    process.cpu.fp=cpu.fp;
    return 0;
}

void crt_stream_error(Process& process, int error) {
    if (error) process.memory.store(process.guest_errno_address(), U32(error), 32);
}

#include "crt_path_compat.hpp"

extern "C" void wr_x87_223_m5(void*,void*,std::uint32_t*);
#include "crt_time_compat.hpp"
#include "crt_localtime_compat.hpp"
#include "crt_find_compat.hpp"

constexpr U32 crt_file_record_size = 32;
constexpr U32 crt_file_read = 0x01, crt_file_write = 0x02, crt_file_update = 0x80;

bool crt_standard_stream(Process& process, U32 token) {
    const auto base = process.state().crt_iob;
    return token >= base && token - base < 3 * crt_file_record_size &&
           (token - base) % crt_file_record_size == 0;
}

U32 crt_next_descriptor(Process& process) {
    constexpr U32 descriptor_limit=2048;
    U32 candidate=0;
    for(const auto& [fd,entry]:process.state().crt_descriptors) {
        (void)entry;
        if(fd!=candidate)break;
        ++candidate;
    }
    return candidate<descriptor_limit?candidate:UINT32_MAX;
}

void crt_write_stream_record(Process& process,U32 token,U32 mode,U32 fd=UINT32_MAX) {
    process.memory.fill(token,crt_file_record_size,0);
    process.memory.store(token+12,mode,32); // _flag
    process.memory.store(token+16,fd,32); // _file
}

void crt_sync_stream_record(Process& process, U32 token, std::FILE* file) {
    constexpr U32 eof = 0x10, error = 0x20;
    auto flags = process.memory.load(token + 12, 32) & ~(eof | error);
    if (std::feof(file)) flags |= eof;
    if (std::ferror(file)) flags |= error;
    process.memory.store(token + 12, flags, 32);
    process.memory.store(token + 4, 0, 32); // _cnt: inline macros use the slow path.
}

std::FILE* crt_stream(Process& process, U32 token) {
    const auto& streams = process.state().crt_streams;
    if (const auto found = streams.find(token); found != streams.end() && found->second.stream)
        return found->second.stream.get();
    if (!token) (void)crt_invalid_parameter(process, EINVAL);
    else crt_stream_error(process, EBADF);
    return nullptr;
}

struct CrtStreamMode {
    std::filesystem::path path;
    std::u16string host_mode;
    U32 flags;
    bool write;
};

std::optional<CrtStreamMode> crt_read_stream_mode(Process& process, bool wide_names) {
    const U32 name = process.argument(0), mode_address = process.argument(1);
    if (!name || !mode_address) {
        (void)crt_invalid_parameter(process, EINVAL);
        return {};
    }
    auto mode = guest_text(process, mode_address, wide_names, 16);
    if (mode.empty() || (mode[0] != u'r' && mode[0] != u'w' && mode[0] != u'a')) {
        (void)crt_invalid_parameter(process, EINVAL);
        return {};
    }
    bool update = false, specified_translation = false;
    for (const auto flag : std::u16string_view(mode).substr(1)) {
        if (flag == u'+' && !update) update = true;
        else if ((flag == u'b' || flag == u't') && !specified_translation) specified_translation = true;
        else throw GuestFault(FaultKind::unsupported, process.cpu.eip, "unsupported CRT file mode");
    }
    const bool write = mode[0] != u'r' || update;
    if (write && !process.options.allow_file_write) {
        crt_stream_error(process, EACCES);
        return {};
    }
    const auto path = guest_path(process, name, wide_names);
    const auto fmode = process.state().crt_fmode;
    if (!specified_translation && fmode && process.memory.load(fmode, 32) == 0x8000)
        mode.push_back(u'b');
    const U32 flags = update ? crt_file_update : write ? crt_file_write : crt_file_read;
    return CrtStreamMode{path, std::move(mode), flags, write};
}

Win32State::CrtStream::HostFile crt_open_host_stream(Process& process, const CrtStreamMode& mode) {
#ifdef _WIN32
    const std::wstring host_mode(mode.host_mode.begin(), mode.host_mode.end());
    auto* file = _wfopen(mode.path.c_str(), host_mode.c_str());
#else
    std::string host_mode(mode.host_mode.begin(), mode.host_mode.end());
    std::erase(host_mode, 't');
    auto* file = std::fopen(mode.path.c_str(), host_mode.c_str());
#endif
    if (!file) crt_stream_error(process, errno);
    return {file, &std::fclose};
}

int crt_close_host_stream(Process& process, U32 token, Win32State::CrtStream& entry) {
    errno = 0;
    int status = 0;
    if (entry.stream) status = entry.stream.get_deleter()(entry.stream.release());
    const int error = errno;
    process.state().crt_pipe_children.erase(token);
    if(entry.descriptor!=UINT32_MAX)process.state().crt_descriptors.erase(entry.descriptor);
    entry.descriptor=UINT32_MAX;
    entry.write=false;
    entry.detached=false;
    crt_write_stream_record(process,token,0);
    if (status) crt_stream_error(process, error);
    return status;
}

U32 crt_adopt_host_stream(Process& process,Win32State::CrtStream::HostFile host,U32 flags,bool write,U32 fd,U32 token=0) {
    auto& streams = process.state().crt_streams;
    auto slot=streams.find(token);
    if (!token) {
        slot = std::find_if(streams.begin(), streams.end(), [&](const auto& entry) {
            return !entry.second.stream && !entry.second.detached && !crt_standard_stream(process, entry.first);
        });
        if (slot != streams.end()) token = slot->first;
        else {
            token = owned_allocation(process, crt_file_record_size);
            if (!token) {
                crt_stream_error(process, ENOMEM);
                return 0;
            }
            try {
                slot = streams.try_emplace(token).first;
            } catch (...) {
                process.memory.release(token);
                throw;
            }
        }
    }
    process.memory.check(token,crt_file_record_size,Memory::Write);
    process.state().crt_descriptors.try_emplace(fd).first->second.stream=token;
    crt_write_stream_record(process,token,flags,fd);
    slot->second=Win32State::CrtStream{std::move(host),write,fd};
    return token;
}

U32 crt_open_stream(Process& process, bool wide_names, bool reopen = false) {
    auto& streams = process.state().crt_streams;
    const U32 token = reopen ? process.argument(2) : 0;
    const auto slot = streams.find(token);
    if(reopen && slot==streams.end()) {
        (void)crt_stream(process,token);
        return 0;
    }
    const auto mode=crt_read_stream_mode(process,wide_names);
    if(!mode)return 0;
    if(reopen)(void)crt_close_host_stream(process,token,slot->second);
    const auto fd=crt_next_descriptor(process);
    if(fd==UINT32_MAX) {
        crt_stream_error(process,EMFILE);
        return 0;
    }
    auto host=crt_open_host_stream(process,*mode);
    if(!host)return 0;
    return crt_adopt_host_stream(process,std::move(host),mode->flags,mode->write,fd,token);
}

U32 crt_close_stream(Process& process) {
    const U32 token=process.argument(0);
    const auto found=process.state().crt_streams.find(token);
    if(found!=process.state().crt_streams.end() && found->second.detached) {
        found->second.detached=false;
        crt_write_stream_record(process,token,0);
        (void)crt_invalid_parameter(process,EBADF);
        return U32(EOF);
    }
    if(!crt_stream(process,token))return U32(EOF);
    return U32(crt_close_host_stream(process,token,found->second));
}

U32 crt_flush_stream(Process& process) {
    const U32 token = process.argument(0);
    if (token) {
        auto* file = crt_stream(process, token);
        if (!file) return U32(EOF);
        errno = 0;
        const int status = std::fflush(file);
        if (status) crt_stream_error(process, errno);
        return U32(status);
    }
    U32 result = 0;
    for (auto& [address, stream] : process.state().crt_streams) {
        (void)address;
        if (!stream.stream || !stream.write) continue;
        errno = 0;
        if (std::fflush(stream.stream.get())) {
            crt_stream_error(process, errno);
            result = U32(EOF);
        }
    }
    return result;
}

U32 crt_transfer_stream(Process& process, bool write) {
    const U32 output = process.argument(0), size = process.argument(1), count = process.argument(2);
    const auto total = std::uint64_t(size) * count;
    if (!total) return 0;
    if (total > UINT32_MAX || !output) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto* file = crt_stream(process, process.argument(3));
    if (!file) return 0;
    process.memory.check(output, std::size_t(total), write ? Memory::Read : Memory::Write);
    std::array<std::uint8_t, 16384> bytes;
    std::uint64_t transferred = 0;
    errno = 0;
    while (transferred < total) {
        const auto length = std::size_t(std::min<std::uint64_t>(bytes.size(), total - transferred));
        const U32 address = output + U32(transferred);
        std::size_t done;
        if (write) {
            process.memory.copy_out(address, std::span(bytes).first(length));
            done = std::fwrite(bytes.data(), 1, length, file);
        } else {
            done = std::fread(bytes.data(), 1, length, file);
            process.memory.copy_in(address, std::span(bytes).first(done));
        }
        transferred += done;
        if (done != length) {
            if (std::ferror(file)) crt_stream_error(process, errno);
            break;
        }
    }
    // Preserve bytes from a short final element, but return only complete elements.
    crt_sync_stream_record(process, process.argument(3), file);
    return U32(transferred / size);
}

U32 crt_seek_stream(Process& process, bool extended) {
    const U32 origin = process.argument(extended ? 3 : 2);
    if (origin > 2) {
        (void)crt_invalid_parameter(process, EINVAL);
        return U32(-1);
    }
    auto* file = crt_stream(process, process.argument(0));
    if (!file) return U32(-1);
    const std::int64_t distance = extended
        ? std::bit_cast<std::int64_t>(std::uint64_t(process.argument(1)) |
                                     (std::uint64_t(process.argument(2)) << 32))
        : std::bit_cast<std::int32_t>(process.argument(1));
    errno = 0;
#ifdef _WIN32
    const int status = _fseeki64(file, distance, int(origin));
#else
    const int status = fseeko(file, distance, int(origin));
#endif
    if (status) crt_stream_error(process, errno);
    crt_sync_stream_record(process, process.argument(0), file);
    return status ? U32(-1) : 0u;
}

U32 crt_tell_stream(Process& process, bool extended) {
    std::int64_t position = -1;
    if (auto* file = crt_stream(process, process.argument(0))) {
        errno = 0;
#ifdef _WIN32
        position = _ftelli64(file);
#else
        position = ftello(file);
#endif
        if (position < 0) crt_stream_error(process, errno);
        else if (!extended && position > std::numeric_limits<std::int32_t>::max()) {
            crt_stream_error(process, EINVAL);
            position = -1;
        }
    }
    return extended ? crt_return_integer64(process, std::uint64_t(position)) : U32(position);
}

U32 crt_get_stream_byte(Process& process, std::FILE* file) {
    errno = 0;
    const int byte = std::fgetc(file);
    if (byte == EOF && std::ferror(file)) crt_stream_error(process, errno);
    return U32(byte);
}

U32 crt_get_stream_line(Process& process) {
    const U32 destination = process.argument(0);
    const auto capacity = std::bit_cast<std::int32_t>(process.argument(1));
    if (!destination || capacity <= 0) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto* file = crt_stream(process, process.argument(2));
    if (!file) return 0;
    process.memory.check(destination, std::size_t(capacity), Memory::Write);
    U32 used = 0;
    while (used + 1 < U32(capacity)) {
        const auto byte = crt_get_stream_byte(process, file);
        if (byte == U32(EOF)) {
            crt_sync_stream_record(process, process.argument(2), file);
            if (!used || std::ferror(file)) return 0;
            break;
        }
        process.memory.store(destination + used++, byte, 8);
        if (byte == '\n') break;
    }
    crt_sync_stream_record(process, process.argument(2), file);
    process.memory.store(destination + used, 0, 8);
    return destination;
}

int crt_keep_host_input(std::FILE*) {
    return 0;
}

U32 crt_get_character(Process& process, U32 token) {
    if (auto* file = crt_stream(process, token)) {
        const auto result = crt_get_stream_byte(process, file);
        crt_sync_stream_record(process, token, file);
        return result;
    }
    return U32(EOF);
}

U32 crt_put_character(Process& process, U32 token) {
    if (auto* file = crt_stream(process, token)) {
        errno = 0;
        const int result = std::fputc(int(process.argument(0) & 0xffu), file);
        if (result == EOF && std::ferror(file)) crt_stream_error(process, errno);
        crt_sync_stream_record(process, token, file);
        return U32(result);
    }
    return U32(EOF);
}

#include "crt_error_compat.hpp"

#include "crt_descriptor_compat.hpp"

void install_crt_streams(Process& p) {
    const std::array<std::uint8_t, 3 * crt_file_record_size> initial{};
    auto& state = p.state();
    state.crt_iob = p.register_data("msvcr80.dll", "_iob", initial);
    for (U32 index = 0; index < 3; ++index) {
        const U32 token = state.crt_iob + index * crt_file_record_size;
        auto* file = index == 0 ? stdin : index == 1 ? stdout : stderr;
        // Keep the host's standard streams alive for reports and diagnostics.
        state.crt_streams.emplace(token, Win32State::CrtStream{
            {file,index==0?&crt_keep_host_input:&std::fflush},index!=0,index,true});
        state.crt_descriptors.try_emplace(index).first->second.stream=token;
        crt_write_stream_record(p,token,index==0?crt_file_read|0x100u:crt_file_write,index);
    }
    const auto add = [&](const char* name, unsigned arguments, auto function) {
        p.register_api("msvcr80.dll", name, arguments, function, true);
    };
    add("fopen", 2, [](auto& q) {return crt_open_stream(q, false);});
    add("_wfopen", 2, [](auto& q) {return crt_open_stream(q, true);});
    add("__iob_func", 0, [](auto& q) {return q.state().crt_iob;});
    add("freopen", 3, [](auto& q) {return crt_open_stream(q, false, true);});
    add("_wfreopen", 3, [](auto& q) {return crt_open_stream(q, true, true);});
    add("getchar", 0, [](auto& q) {return crt_get_character(q, q.state().crt_iob);});
    add("_fgetchar", 0, [](auto& q) {return crt_get_character(q, q.state().crt_iob);});
    add("putchar", 1, [](auto& q) {return crt_put_character(q, q.state().crt_iob + crt_file_record_size);});
    add("_fputchar", 1, [](auto& q) {return crt_put_character(q, q.state().crt_iob + crt_file_record_size);});
    for (const auto name : {"getc", "_filbuf"})
        add(name, 1, [](auto& q) {return crt_get_character(q, q.argument(0));});
    for (const auto name : {"putc", "fputc", "_flsbuf"})
        add(name, 2, [](auto& q) {return crt_put_character(q, q.argument(1));});
    add("fclose", 1, crt_close_stream);
    add("fflush", 1, crt_flush_stream);
    add("fread", 4, [](auto& q) {return crt_transfer_stream(q, false);});
    add("fwrite", 4, [](auto& q) {return crt_transfer_stream(q, true);});
    add("fseek", 3, [](auto& q) {return crt_seek_stream(q, false);});
    add("_fseeki64", 4, [](auto& q) {return crt_seek_stream(q, true);});
    add("ftell", 1, [](auto& q) {return crt_tell_stream(q, false);});
    p.register_api("msvcr80.dll", "_ftelli64", 1, [](auto& q) {return crt_tell_stream(q, true);}, true, true);
    add("feof", 1, [](auto& q) {
        auto* file = crt_stream(q, q.argument(0));
        return file && std::feof(file) ? 0x10u : 0u;
    });
    add("ferror", 1, [](auto& q) {
        auto* file = crt_stream(q, q.argument(0));
        return file && std::ferror(file) ? 0x20u : 0u;
    });
    add("clearerr", 1, [](auto& q) {
        if (auto* file = crt_stream(q, q.argument(0))) {
            std::clearerr(file);
            crt_sync_stream_record(q, q.argument(0), file);
        }
        return 0u;
    });
    add("fgetc", 1, [](auto& q) {return crt_get_character(q, q.argument(0));});
    add("fgets", 3, crt_get_stream_line);
    add("ungetc", 2, [](auto& q) {
        auto* file = crt_stream(q, q.argument(1));
        if (!file) return U32(EOF);
        const auto result = std::ungetc(std::bit_cast<std::int32_t>(q.argument(0)), file);
        crt_sync_stream_record(q, q.argument(1), file);
        return U32(result);
    });
}

std::string read_crt_bytes(Memory& memory, U32 address) {
    std::string bytes(memory.c_string_length(address), '\0');
    memory.copy_out(address, std::span(reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size()));
    return bytes;
}

U32 find_crt_substring(Process& process, bool wide) {
    auto guard = process.memory.lock();
    const auto haystack = arg(process, 0);
    const auto needle = arg(process, 1);
    if (wide) {
        constexpr std::size_t max_units = std::size_t{1} << 31;
        const auto pattern = process.read_wstring(needle, max_units);
        if (pattern.empty()) return haystack;
        const auto text = process.read_wstring(haystack, max_units);
        const auto match = text.find(pattern);
        return match == std::u16string::npos ? 0 : haystack + U32(match * 2);
    }
    const auto pattern = read_crt_bytes(process.memory, needle);
    if (pattern.empty()) return haystack;
    const auto text = read_crt_bytes(process.memory, haystack);
    const auto match = text.find(pattern);
    return match == std::string::npos ? 0 : haystack + U32(match);
}

std::string unsigned_digits(std::uint64_t value,unsigned base,bool uppercase) {
    const char* digits=uppercase?"0123456789ABCDEF":"0123456789abcdef";
    std::string result;
    do { result.push_back(digits[value%base]);value/=base; } while(value);
    std::reverse(result.begin(),result.end());
    return result;
}

#ifdef _WIN32
struct LegacyFloatRuntime {
    using CreateLocale = void* (__cdecl*)(int, const char*);
    using FreeLocale = void (__cdecl*)(void*);
    using Format = int (__cdecl*)(char*, std::size_t, const char*, void*, ...);

    using Errno = int* (__cdecl*)();
    using Atof = double (__cdecl*)(const char*,void*);
    using Strtod = double (__cdecl*)(const char*,char**,void*);
    using Wcstod = double (__cdecl*)(const wchar_t*,wchar_t**,void*);
    using Convert = char* (__cdecl*)(double,int,int*,int*);

    HMODULE module = ::LoadLibraryExW(L"msvcrt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    FreeLocale free_locale = nullptr;
    Format format = nullptr;
    Errno errno_address = nullptr;
    Atof atof = nullptr;
    Strtod strtod = nullptr;
    Wcstod wcstod = nullptr;
    Convert ecvt = nullptr, fcvt = nullptr;
    void* locale = nullptr;

    LegacyFloatRuntime() {
        if (!module) return;
        const auto create_locale = reinterpret_cast<CreateLocale>(::GetProcAddress(module, "_create_locale"));
        free_locale = reinterpret_cast<FreeLocale>(::GetProcAddress(module, "_free_locale"));
        format = reinterpret_cast<Format>(::GetProcAddress(module, "_snprintf_l"));
        errno_address = reinterpret_cast<Errno>(::GetProcAddress(module, "_errno"));
        atof = reinterpret_cast<Atof>(::GetProcAddress(module, "_atof_l"));
        strtod = reinterpret_cast<Strtod>(::GetProcAddress(module, "_strtod_l"));
        wcstod = reinterpret_cast<Wcstod>(::GetProcAddress(module, "_wcstod_l"));
        ecvt = reinterpret_cast<Convert>(::GetProcAddress(module, "_ecvt"));
        fcvt = reinterpret_cast<Convert>(::GetProcAddress(module, "_fcvt"));
        if (create_locale && free_locale) locale = create_locale(LC_ALL, "C");
    }
    ~LegacyFloatRuntime() {
        if (locale) free_locale(locale);
        if (module) ::FreeLibrary(module);
    }
};

const LegacyFloatRuntime& legacy_float_runtime() {
    static const LegacyFloatRuntime legacy;
    return legacy;
}

U32 crt_decimal_conversion(Process& process, bool fixed) {
    const auto dec_address = process.argument(3), sign_address = process.argument(4);
    if (!dec_address || !sign_address) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto& memory = process.memory;
    memory.check(dec_address, 4, Memory::Write);
    memory.check(sign_address, 4, Memory::Write);
    const auto& legacy = legacy_float_runtime();
    const auto convert = fixed ? legacy.fcvt : legacy.ecvt;
    if (!convert || !legacy.errno_address)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "Windows legacy decimal conversion unavailable");

    const auto bits = (std::uint64_t(process.argument(1)) << 32) | process.argument(0);
    const auto count = std::bit_cast<std::int32_t>(process.argument(2));
    const bool aliased = dec_address == sign_address;
    int decimal = 0, sign = 0;
    auto& host_errno = *legacy.errno_address();
    const auto saved_errno = std::exchange(host_errno, 0);
    const auto result = convert(std::bit_cast<double>(bits), count, &decimal, aliased ? &decimal : &sign);
    const auto error = std::exchange(host_errno, saved_errno);
    if (!result) {
        if (error) crt_stream_error(process, error);
        return 0;
    }

    const auto length = std::char_traits<char>::length(result);
    if (length >= Process::guest_conversion_capacity)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "legacy decimal result exceeds guest buffer");
    const auto buffer = process.guest_conversion_address();
    memory.copy_in(buffer, std::span(reinterpret_cast<const std::uint8_t*>(result), length + 1));
    if (!aliased) memory.store(sign_address, U32(sign), 32);
    memory.store(dec_address, U32(decimal), 32);
    return buffer;
}

enum class CrtFloatingText { atof, strtod, wcstod };

U32 crt_floating_text(Process& process,CrtFloatingText kind) {
    constexpr std::size_t max_input=32768;
    const U32 input=arg(process,0);
    const U32 end_output=kind==CrtFloatingText::atof?0:arg(process,1);
    if(end_output)process.memory.check(end_output,4,Memory::Write);
    alignas(16) double value=0;
    U32 guest_end=input;
    int error=0;

    if(!input) {
        if(end_output)process.memory.store(end_output,0,32);
        (void)crt_invalid_parameter(process,EINVAL);
        if(process.exited())return 0;
    } else {
        const auto& legacy=legacy_float_runtime();
        if(!legacy.locale || !legacy.errno_address)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                "Windows legacy floating-point parser unavailable");
        const auto convert=[&](auto operation) {
            int& host_errno=*legacy.errno_address();
            const int previous=host_errno;
            host_errno=0;
            const auto result=operation();
            error=host_errno;
            host_errno=previous;
            return result;
        };
        if(kind==CrtFloatingText::wcstod && legacy.wcstod) {
            const auto input16=process.read_wstring(input,max_input);
            const std::wstring text(input16.begin(),input16.end());
            wchar_t* end=nullptr;
            value=convert([&] { return legacy.wcstod(text.c_str(),&end,legacy.locale); });
            guest_end+=U32(end-text.c_str())*2;
        } else if(kind==CrtFloatingText::strtod && legacy.strtod) {
            const auto text=process.read_string(input,max_input);
            char* end=nullptr;
            value=convert([&] { return legacy.strtod(text.c_str(),&end,legacy.locale); });
            guest_end+=U32(end-text.c_str());
        } else if(kind==CrtFloatingText::atof && legacy.atof) {
            const auto text=process.read_string(input,max_input);
            value=convert([&] { return legacy.atof(text.c_str(),legacy.locale); });
        } else {
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                "Windows legacy floating-point parser unavailable");
        }
    }

    auto cpu=process.cpu;
    x87_execute(cpu,wr_x87_221_m0,&value,0x500); // FLD m64real
    if(input && end_output)process.memory.store(end_output,guest_end,32);
    crt_stream_error(process,error);
    process.cpu.fp=cpu.fp;
    return 0;
}

#endif

#include "user32_wsprintf.hpp"

// Marshals x86 cdecl varargs from guest DWORD stack slots. Supports text, PE32
// pointers, integers and legacy decimal floating point.
// The formatter buffers at most one million output code units.
template<bool Wide=false>
auto crt_printf_output(Process& process, unsigned format_arg, bool explicit_list) {
    using Char=std::conditional_t<Wide,char16_t,char>;
    using String=std::basic_string<Char>;
    using View=std::basic_string_view<Char>;
    constexpr std::size_t max_format=32768,max_output=1024*1024;
    const auto pointer=arg(process,format_arg);
    const auto format=[&] {
        if constexpr(Wide)return process.read_wstring(pointer,max_format);
        else return process.read_string(pointer,max_format);
    }();
    String output;
    const unsigned first_arg=format_arg+1;
    auto address=explicit_list ? std::uint64_t(arg(process,first_arg))
        : std::uint64_t(process.cpu.r[ESP])+4u*(first_arg+1);
    unsigned words=0;
    const auto take=[&] {
        if(words++>=62)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT formatter exceeds 62 guest vararg words");
        if(address+4>UINT64_C(0x100000000))
            throw GuestFault(FaultKind::memory,U32(address),"CRT argument list wraps");
        const auto value=process.memory.load(U32(address),32);
        address+=4;
        return value;
    };
    const auto take_wide=[&]() {
        const auto low=take();
        return std::uint64_t(low)|(std::uint64_t(take())<<32);
    };
    const auto append=[&](View value){if(value.size()>max_output-output.size())throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT print output exceeds code unit limit");output.append(value);};
    const auto unsupported=[&](std::string_view detail)->void{throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported CRT print format: "+std::string(detail));};
    for(std::size_t cursor=0;cursor<format.size();) {
        if(format[cursor]!='%'){append(View(format).substr(cursor++,1));continue;}
        ++cursor;
        if(cursor<format.size() && format[cursor]=='%'){append(View(format).substr(cursor++,1));continue;}
        bool left=false,plus=false,space=false,alternate=false,zero=false;
        for(bool flags=true;flags && cursor<format.size();)switch(format[cursor]) {
            case '-':left=true;++cursor;break;case '+':plus=true;++cursor;break;case ' ':space=true;++cursor;break;
            case '#':alternate=true;++cursor;break;case '0':zero=true;++cursor;break;default:flags=false;break;
        }
        int width=0;
        if(cursor<format.size() && format[cursor]=='*') {
            const auto raw=std::bit_cast<std::int32_t>(take());++cursor;
            if(raw<0){left=true;if(raw==std::numeric_limits<std::int32_t>::min())unsupported("width is INT_MIN");width=-raw;}else width=raw;
        } else while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9') {
            if(width>int(max_output/10))unsupported("width exceeds safety bound");width=width*10+(format[cursor++]-'0');
        }
        bool precision_set=false;int precision=0;
        if(cursor<format.size() && format[cursor]=='.') {
            precision_set=true;++cursor;
            if(cursor<format.size() && format[cursor]=='*') {
                const auto raw=std::bit_cast<std::int32_t>(take());++cursor;
                if(raw<0)precision_set=false;else precision=raw;
            } else while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9') {
                if(precision>int(max_output/10))unsupported("precision exceeds safety bound");precision=precision*10+(format[cursor++]-'0');
            }
        }
        if(width>int(max_output) || (precision_set && precision>int(max_output)))unsupported("width or precision exceeds safety bound");
        enum class Length { plain,byte,word,dword,qword,long_double,wide_char } length=Length::plain;
        if(cursor<format.size() && format[cursor]=='h'){++cursor;length=Length::word;if(cursor<format.size() && format[cursor]=='h'){++cursor;length=Length::byte;}}
        else if(cursor<format.size() && format[cursor]=='l') {
            ++cursor;
            length=Length::dword;
            if(cursor<format.size() && format[cursor]=='l') { ++cursor;length=Length::qword; }
        } else if(cursor<format.size() && format[cursor]=='I') {
            length=Length::dword;
            if(cursor+2<format.size() && format[cursor+1]=='6' && format[cursor+2]=='4') {
                cursor+=3;length=Length::qword;
            } else if(cursor+2<format.size() && format[cursor+1]=='3' && format[cursor+2]=='2') cursor+=3;
            else ++cursor;
        } else if(cursor<format.size() && format[cursor]=='L') {
            ++cursor;
            length=Length::long_double;
        } else if(cursor<format.size() && format[cursor]=='w') {
            ++cursor;
            length=Length::wide_char;
        } else if(cursor<format.size() && (format[cursor]=='z' || format[cursor]=='t' || format[cursor]=='j')) {
            unsupported("length modifier");
        }
        if(cursor>=format.size())unsupported("incomplete conversion");
        if(U32(format[cursor])>127)unsupported("non-ASCII conversion");
        const char conversion=char(format[cursor++]);
        String value,prefix;
        if(conversion=='s' || conversion=='S' || conversion=='c' || conversion=='C') {
            const bool character=conversion=='c' || conversion=='C';
            const bool uppercase=conversion=='S' || conversion=='C';
            const bool wide_input=length==Length::dword || length==Length::wide_char ||
                (length==Length::plain && Wide!=uppercase);
            if(length!=Length::plain && length!=Length::word &&
                length!=Length::dword && length!=Length::wide_char)unsupported("length modifier on text");
            if(!Wide && wide_input)unsupported("wide text in narrow output");
            if(plus || space || alternate || zero || (character && precision_set))unsupported("flags or precision on text");
            const auto argument=take();
            if(character) {
                value.push_back(Char(argument&(wide_input?0xffffu:0xffu)));
            } else if(!argument) {
                constexpr std::string_view null_string="(null)";
                const auto count=precision_set?std::min(std::size_t(precision),null_string.size()):null_string.size();
                value.assign(null_string.begin(),null_string.begin()+count);
            } else if(!precision_set) {
                if constexpr(Wide) {
                    if(wide_input)value=process.read_wstring(argument,max_format);
                    else {
                        const auto bytes=process.read_string(argument,max_format);
                        for(unsigned char byte:bytes)value.push_back(Char(byte));
                    }
                } else value=process.read_string(argument,max_format);
            } else {
                const unsigned unit_size=wide_input?2u:1u;
                const auto limit=std::size_t(precision);
                for(std::size_t i=0;i<limit;++i) {
                    const auto position=std::uint64_t(argument)+i*unit_size;
                    if(position+unit_size>UINT64_C(0x100000000))
                        throw GuestFault(FaultKind::memory,argument,"CRT format string argument wraps");
                    const auto unit=process.memory.load(U32(position),unit_size*8);
                    if(!unit)break;
                    value.push_back(Char(unit));
                }
            }
        } else if(conversion=='p') {
            if(length!=Length::plain || plus || space)unsupported("modifier on %p");
            const auto pointer=take();
            const auto digits=unsigned_digits(pointer,16,true);
            value.assign(digits.begin(),digits.end());
            value.insert(0,8-value.size(),'0');
            if(alternate && pointer)prefix={Char('0'),Char('X')};
            // Legacy CRT fixes pointer precision at eight digits on x86.
            zero=false;
        } else if(std::string_view("feEgG").find(conversion)!=std::string_view::npos) {
#ifdef _WIN32
            if(length!=Length::plain && length!=Length::dword && length!=Length::long_double)
                unsupported("length modifier on decimal floating point");
            const auto& legacy=legacy_float_runtime();
            if(!legacy.locale || !legacy.format)unsupported("Windows legacy floating-point formatter unavailable");

            // Build one trusted conversion and pass a typed host double. Guest
            // stack storage and the original format never reach host varargs.
            std::string spec="%";
            if(left)spec+='-';
            if(plus)spec+='+';
            if(space)spec+=' ';
            if(alternate)spec+='#';
            if(zero)spec+='0';
            if(width)spec+=std::to_string(width);
            if(precision_set)spec+='.'+std::to_string(precision);
            spec+=conversion;
            const auto limit=std::min(max_output-output.size(),
                std::max(std::size_t(width),std::size_t(precision_set?precision:6)+320));
            std::string formatted(limit+1,'\0');
            const auto n=legacy.format(formatted.data(),formatted.size(),spec.c_str(),
                legacy.locale,std::bit_cast<double>(take_wide()));
            if(n<0 || std::size_t(n)>limit)unsupported("decimal floating-point output exceeds bound");
            if constexpr(Wide)append(String(formatted.begin(),formatted.begin()+n));
            else append(std::string_view(formatted.data(),std::size_t(n)));
            continue;
#else
            unsupported("decimal floating-point formatting requires the Windows legacy CRT");
#endif
        } else if(conversion=='d' || conversion=='i' || conversion=='u' || conversion=='o' || conversion=='x' || conversion=='X') {
            if(length==Length::long_double || length==Length::wide_char)unsupported("length modifier on integer");
            const bool wide_integer=length==Length::qword;
            std::uint64_t magnitude=wide_integer?take_wide():take();
            auto raw=std::uint32_t(magnitude);
            const bool signed_conversion=conversion=='d'||conversion=='i';
            if(length==Length::byte){raw&=0xffu;if(signed_conversion && (raw&0x80u))raw|=0xffffff00u;}
            else if(length==Length::word){raw&=0xffffu;if(signed_conversion && (raw&0x8000u))raw|=0xffff0000u;}
            if(!wide_integer)magnitude=raw;
            if(signed_conversion) {
                const auto number=wide_integer?std::bit_cast<std::int64_t>(magnitude):std::bit_cast<std::int32_t>(raw);
                if(number<0){prefix.push_back('-');magnitude=std::uint64_t{0}-std::uint64_t(number);}else if(plus)prefix.push_back('+');else if(space)prefix.push_back(' ');
            } else if(plus || space)unsupported("sign flag on unsigned conversion");
            const unsigned base=conversion=='o'?8:(conversion=='x'||conversion=='X'?16:10);
            if(!precision_set || precision!=0 || magnitude!=0) {
                const auto digits=unsigned_digits(magnitude,base,conversion=='X');
                value.assign(digits.begin(),digits.end());
            }
            if(precision_set && value.size()<std::size_t(precision))value.insert(0,std::size_t(precision)-value.size(),'0');
            if(alternate && base==8 && (value.empty() || value.front()!='0'))prefix+='0';
            if(alternate && base==16 && magnitude) {
                prefix.push_back('0');
                prefix.push_back(conversion);
            }
        } else unsupported(std::string("%")+conversion);
        const auto padding=width>int(prefix.size()+value.size())?std::size_t(width)-prefix.size()-value.size():0;
        if(!left && zero && !precision_set){append(prefix);append(String(padding,'0'));append(value);}
        else {if(!left)append(String(padding,' '));append(prefix);append(value);if(left)append(String(padding,' '));}
    }
    return output;
}

enum class CrtPrintBuffer { unbounded, legacy_limit, secure, secure_limit };

template<class Char>
void crt_store_print_output(Process& process, U32 destination, std::basic_string_view<Char> output, bool terminated) {
    const auto bytes=output.size()*sizeof(Char);
    process.memory.check(destination,bytes+std::size_t(terminated)*sizeof(Char),Memory::Write);
    process.memory.copy_in(destination,
        std::span(reinterpret_cast<const std::uint8_t*>(output.data()),bytes));
    if(terminated)process.memory.store(destination+U32(bytes),0,8*sizeof(Char));
}

template<bool Wide=false>
U32 crt_print_buffer(Process& process,CrtPrintBuffer mode,bool explicit_list) {
    const bool legacy=mode==CrtPrintBuffer::legacy_limit;
    const bool secure=mode==CrtPrintBuffer::secure || mode==CrtPrintBuffer::secure_limit;
    const bool counted=mode==CrtPrintBuffer::secure_limit;
    const unsigned format_arg=counted?3:mode==CrtPrintBuffer::unbounded?1:2;
    const U32 destination=arg(process,0);
    const U32 capacity=legacy || secure ? arg(process,1) : UINT32_MAX;
    const U32 count=counted ? arg(process,2) : UINT32_MAX;
    if(counted && !destination && !capacity && !count)return 0;
    const bool measure=legacy && !destination && !capacity;
    if(!arg(process,format_arg) || (!destination && !measure) || (secure && !capacity)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return U32(-1);
    }
    using Char=std::conditional_t<Wide,char16_t,char>;
    const auto storage=crt_printf_output<Wide>(process,format_arg,explicit_list);
    const std::basic_string_view<Char> output(storage);
    if(measure)return U32(output.size());
    if(legacy && output.size()>=capacity) {
        if(capacity)crt_store_print_output(process,destination,output.substr(0,capacity),false);
        crt_stream_error(process,ERANGE);
        return output.size()==capacity?capacity:U32(-1);
    }
    if(secure) {
        const U32 limit=std::min(count,capacity-1);
        if(output.size()>limit) {
            crt_store_print_output(process,destination,output.substr(0,limit),true);
            const bool permitted=counted && (count<capacity || count==UINT32_MAX);
            if(!permitted) {
                process.memory.store(destination,0,8*sizeof(Char));
                (void)crt_invalid_parameter(process,ERANGE);
            }
            return U32(-1);
        }
    }
    crt_store_print_output(process,destination,output,true);
    return U32(output.size());
}

#include "vc80_scanf.hpp"

U32 crt_print_stream(Process& process,bool standard,bool explicit_list) {
    const U32 token=standard?process.state().crt_iob+crt_file_record_size:arg(process,0);
    auto* file=crt_stream(process,token);
    if(!file)return U32(-1);
    const unsigned format_arg=standard?0:1;
    if(!arg(process,format_arg)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return U32(-1);
    }
    const auto output=crt_printf_output(process,format_arg,explicit_list);
    errno=0;
    const auto written=std::fwrite(output.data(),1,output.size(),file);
    if(written!=output.size())crt_stream_error(process,errno);
    crt_sync_stream_record(process,token,file);
    return written==output.size()?U32(written):U32(-1);
}

// MSVCR80's narrow C-locale classifiers return their legacy _ctype mask bit,
// not a normalized boolean. The x86 release CRT indexes nonnegative inputs by
// their low byte; negative values are unclassified. Case conversion only
// changes an actual ASCII letter and otherwise preserves the complete int.
U32 crt_ctype_flags(unsigned char c) {
    U32 bits=0;
    if(c>='A' && c<='Z')bits|=0x01;
    if(c>='a' && c<='z')bits|=0x02;
    if(c>='0' && c<='9')bits|=0x04;
    if((c>=9 && c<=13) || c==' ')bits|=0x08;
    if(c>=0x21 && c<=0x7e && !(bits&0x07))bits|=0x10;
    if(c<0x20 || c==0x7f)bits|=0x20;
    if(c==' ')bits|=0x40;
    if((c>='0' && c<='9') || (c>='A' && c<='F') || (c>='a' && c<='f'))bits|=0x80;
    return bits;
}

U32 crt_narrow_ctype(U32 input,U32 requested) {
    if(input&0x80000000u)return 0;
    return crt_ctype_flags(std::uint8_t(input)) & requested;
}

void install_crt_ctype(Process& process) {
    constexpr std::array<std::uint8_t,4> zero{};
    constexpr std::array<std::uint8_t,4> c_locale_max{1,0,0,0};

    // _pctype is an imported PE32 pointer variable. The first table word
    // precedes byte zero and supplies the unclassified EOF entry at [-1].
    constexpr U32 table_bytes=257*2;
    const auto table=process.allocate_bytes(table_bytes);
    for(U32 value=0;value<256;++value)
        process.memory.store(table+(value+1)*2,crt_ctype_flags(std::uint8_t(value)),16);
    process.memory.protect(table,table_bytes,Memory::Read);
    const auto slot=process.register_data("msvcr80.dll","_pctype",zero);
    process.memory.store(slot,table+2,32);
    process.register_data("msvcr80.dll","__mb_cur_max",c_locale_max);

    process.register_api("msvcr80.dll","_isctype",2,[](auto& q) {
        const auto value=arg(q,0);
        return value<=255 ? crt_ctype_flags(std::uint8_t(value)) & arg(q,1) : 0u;
    },true);
    // The modeled single-byte CRT locale has no multibyte lead bytes.
    process.register_api("msvcr80.dll","_ismbblead",1,[](auto&) {return 0u;},true);
}

bool close_event(Win32State& state, U32 handle) {
    const auto found=state.events.find(handle);
    if (found==state.events.end()) return false;
    const auto& event=found->second.object;
    if (event.use_count()==1 && !event->name.empty()) state.event_names.erase(event->name);
    state.events.erase(found);
    return true;
}

constexpr U32 inherit_flag=1;

U32 crt_begin_thread(Process& process, bool extended) {
    const U32 entry = process.argument(extended ? 2 : 0);
    const U32 failure = extended ? 0u : UINT32_MAX;
    if (!entry) {
        process.set_error(0);
        (void)crt_invalid_parameter(process, EINVAL);
        return failure;
    }

    const U32 flags = extended ? process.argument(4) : 0;
    const U32 security = extended ? process.argument(0) : 0;
    bool inherit = false;
    if (security) {
        process.memory.check(security, 12, Memory::Read);
        if (process.memory.load(security + 4, 32))
            throw GuestFault(FaultKind::unsupported, process.cpu.eip,
                             "guest CRT thread security descriptors not implemented");
        inherit = process.memory.load(security + 8, 32) != 0;
    }
    if (flags & ~0x00010004u)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip,
                         "guest CRT thread creation flags not implemented");

    const U32 handle = process.create_guest_thread(
        entry, process.argument(extended ? 3 : 2), process.argument(1),
        (flags & 4u) != 0, extended ? process.argument(5) : 0, !extended);
    if (!handle) {
        process.memory.store(process.guest_errno_address(), process.last_error == 8 ? ENOMEM : EAGAIN, 32);
        return failure;
    }
    if (inherit) process.state().handle_flags.emplace(handle, inherit_flag);
    return handle;
}
constexpr U32 duplicate_close_source=1,duplicate_same_access=2;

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

#include "named_pipe_compat.hpp"
#include "file_device_metadata.hpp"

bool known_guest_handle(Process& process,U32 handle) {
    auto& state=process.state();
    if(handle==guest_process_handle || handle==guest_thread_handle)return false;
    return state.files.contains(handle) || state.events.contains(handle) ||
        state.mutexes.contains(handle) || state.semaphores.contains(handle) ||
        state.process_aliases.contains(handle) || state.module_snapshots.contains(handle) ||
        process.guest_thread_signaled(handle).has_value();
}

bool close_handle(Process& process,U32 handle) {
    auto& state=process.state();
    const auto flags=state.handle_flags.find(handle);
    if(flags!=state.handle_flags.end() && (flags->second&guest_handle_protect_flag)) {
        process.set_error(6);
        return false;
    }
    bool closed_file=false;
    if(const auto file=state.files.find(handle);file!=state.files.end()) {
        auto stream=file->second.stream;
        state.files.erase(file);
        retire_file_io(process,stream);
        closed_file=true;
    }
    if(!(closed_file || process.close_guest_thread(handle) || state.process_aliases.erase(handle) ||
         state.module_snapshots.erase(handle) || close_mutex(state,handle) || close_event(state,handle) || close_semaphore(state,handle))) {
        process.set_error(6);
        return false;
    }
    state.handle_flags.erase(handle);
    return true;
}

U32 get_handle_information(Process& process) {
    const auto handle=arg(process,0);
    if(!known_guest_handle(process,handle)){process.set_error(6);return 0;}
    const auto& flags=process.state().handle_flags;
    const auto found=flags.find(handle);
    process.memory.store(arg(process,1),found==flags.end()?0u:found->second,32);
    return 1;
}

U32 set_handle_information(Process& process) {
    const auto handle=arg(process,0);
    if(!known_guest_handle(process,handle)){process.set_error(6);return 0;}
    const auto mask=arg(process,1)&(inherit_flag|guest_handle_protect_flag);
    auto& flags=process.state().handle_flags;
    const auto previous=flags.contains(handle)?flags.at(handle):0u;
    const auto updated=(previous&~mask)|(arg(process,2)&mask);
    if(updated)flags[handle]=updated;
    else flags.erase(handle);
    return 1;
}

template<class Map>
bool duplicate_wait_handle(Map& handles,U32 source,U32 target,U32 access,bool same) {
    const auto found=handles.find(source);
    if(found==handles.end())return false;
    auto copy=found->second;
    if(!same)copy.access=access;
    handles.emplace(target,std::move(copy));
    return true;
}

U32 duplicate_handle(Process& process) {
    const auto from=arg(process,0),source=arg(process,1),into=arg(process,2),output=arg(process,3);
    const auto access=arg(process,4),inherit=arg(process,5),options=arg(process,6);
    const bool close_source=(options&duplicate_close_source)!=0;
    const bool same=(options&duplicate_same_access)!=0;
    if(!require_process_access(process,from,process_dup_handle))return 0;
    if(!known_guest_handle(process,source) && source!=guest_process_handle && source!=guest_thread_handle) {
        process.set_error(6);
        return 0;
    }
    auto& state=process.state();
    const auto close_duplicate_source=[&] {
        if(!close_source || source==guest_process_handle || source==guest_thread_handle)return;
        const auto flags=state.handle_flags.find(source);
        // The kernel leaves a protected source open without failing duplication.
        if(flags!=state.handle_flags.end() && (flags->second&guest_handle_protect_flag))return;
        close_handle(process,source);
    };
    const auto fail=[&](U32 error) {
        close_duplicate_source();
        process.set_error(error);
        return 0u;
    };
    if(options&~(duplicate_close_source|duplicate_same_access))return fail(87);
    if(!into && close_source) {
        close_duplicate_source();
        return 1;
    }
    if(!require_process_access(process,into,process_dup_handle))return fail(process.last_error);

    const auto allowed=[&](const auto& map) -> std::optional<U32> {
        if(const auto entry=map.find(source);entry!=map.end())return entry->second.access;
        return {};
    };
    const auto process_access=guest_process_access(process,source);
    if(!same) {
        auto granted=process_access;
        if(!granted)granted=allowed(state.events);
        if(!granted)granted=allowed(state.mutexes);
        if(!granted)granted=allowed(state.semaphores);
        if(!granted)return fail(50); // Access changes are supported for synchronization handles.
        if(access&~*granted)return fail(5);
    }
    if(output)process.memory.check(output,4,Memory::Write);

    const auto target=state.next_handle;
    if(const auto file=state.files.find(source);file!=state.files.end()) {
        state.files.emplace(target,file->second);
    } else if(process_access) {
        state.process_aliases.emplace(target,same?*process_access:access);
    } else if(const auto snapshot=state.module_snapshots.find(source);snapshot!=state.module_snapshots.end()) {
        state.module_snapshots.emplace(target,snapshot->second);
    } else if(!duplicate_wait_handle(state.events,source,target,access,same) &&
              !duplicate_wait_handle(state.mutexes,source,target,access,same) &&
              !duplicate_wait_handle(state.semaphores,source,target,access,same) &&
              !process.duplicate_guest_thread(source,target)) {
        return fail(6);
    }
    state.next_handle+=16;
    if(inherit)state.handle_flags.emplace(target,inherit_flag);
    close_duplicate_source();
    if(output)process.memory.store(output,target,32);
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


}

void Win32State::abandon_mutexes(U32 thread) {
    for(auto entry=owned_mutexes.begin();entry!=owned_mutexes.end();) {
        auto& mutex=*entry->second;
        if(mutex.owner!=thread) {
            ++entry;
            continue;
        }
#ifdef _WIN32
        ::ReleaseMutex(reinterpret_cast<HANDLE>(mutex.native));
#endif
        mutex.owner=0;
        mutex.depth=0;
        mutex.abandoned=true;
        entry=owned_mutexes.erase(entry);
    }
}

void install_winsock_events(Process& p) {
#ifdef _WIN32
    p.register_api("ws2_32.dll","WSACreateEvent",0,[](auto& q){
        const auto last_error=q.last_error;
        const auto handle=create_event(q,0,true,false,0);
        if(handle)q.set_error(last_error);
        return handle;
    });
    p.register_api("ws2_32.dll","WSASetEvent",1,[](auto& q){return change_event(q,true);});
    p.register_api("ws2_32.dll","WSAResetEvent",1,[](auto& q){return change_event(q,false);});
    p.register_api("ws2_32.dll","WSACloseEvent",1,[](auto& q){
        const auto handle=arg(q,0);
        if(!q.state().events.contains(handle)){q.set_error(6);return 0u;}
        return U32(close_handle(q,handle));
    });
    p.register_api("ws2_32.dll","WSAWaitForMultipleEvents",5,[](auto& q){return wait_multiple(q,true);});
#else
    (void)p;
#endif
}

std::filesystem::path resolve_ansi_guest_path(Process& process, U32 address) {
    return guest_path(process,address);
}

U32 allocate_stream_hglobal(Process& process) {
    return allocate_legacy_block(process,legacy_movable,0,true);
}

U32 resize_stream_hglobal(Process& process,U32 handle,U32 size) {
    return reallocate_legacy_block(process,false,handle,size,legacy_movable|legacy_zero);
}

void release_stream_hglobal(Process& process,U32 handle) {
    (void)free_legacy_block(process,handle);
}

#include "msvcp80_istream.hpp"
#include "dbghelp_compat.hpp"
#include "guest_spawn.hpp"
#include "guest_popen.hpp"
#include "guest_minidump.hpp"
#include "dbghelp_stackwalk.hpp"

#include "vc80_onexit_locks.hpp"

#include "vc80_signal.hpp"

void dispatch_guest_stack_overflow(Process& process,const GuestFault& access) {
    const std::array<U32,2> arguments{(access.memory_access&Memory::Write)?1u:0u,access.address};
    (void)guest_seh::dispatch_exception(process,0xc00000fdu,0,arguments,false); // STATUS_STACK_OVERFLOW
}

void install_win32(Process& p) {
    install_dbghelp(p);
    p.register_api("dbghelp.dll","MiniDumpWriteDump",7,write_guest_minidump);
    p.register_api("dbghelp.dll","StackWalk64",9,guest_stackwalk);
    vc80_signal::install(p);
    vc80_onexit_locks::install(p);
    vc80_exception::install(p);
#ifdef _WIN32
    common_dialog::install(p);
#endif
    vc80_string::install(p);
    vc80_istream::install(p);
    const std::array<std::uint8_t,4> zero_data{};
    p.register_data("msvcr80.dll","_adjust_fdiv",zero_data);
    constexpr std::array<std::uint8_t,8> positive_infinity{0,0,0,0,0,0,0xf0,0x7f};
    p.register_data("msvcr80.dll","_HUGE",positive_infinity);
    constexpr std::array<std::uint8_t,4> float_infinity{0,0,0x80,0x7f};
    constexpr std::array<std::uint8_t,4> float_signaling_nan{1,0,0x80,0x7f};
    p.register_data("msvcp80.dll","_FInf",float_infinity);
    p.register_data("msvcp80.dll","_FSnan",float_signaling_nan);
    p.register_api("msvcp80.dll","wctype",1,[](auto& q)->U32{
        constexpr std::pair<std::string_view,U32> classes[] = {
            {"alnum",0x107},{"alpha",0x103},{"cntrl",0x20},{"digit",0x04},
            {"graph",0x117},{"lower",0x02},{"print",0x157},{"punct",0x10},
            {"space",0x08},{"upper",0x01},{"xdigit",0x80},
        };
        const auto property=q.read_string(q.argument(0));
        for(const auto& [name,mask]:classes)if(property==name)return mask;
        return 0;
    },true);
    auto& state=p.state();
    state.command_line=p.put_string(p.options.command_line);
    state.crt_command_line_data=p.register_data("msvcr80.dll","_acmdln",zero_data);
    p.memory.store(state.crt_command_line_data,state.command_line,32);
    p.register_api("msvcr80.dll","_getpid",0,[](auto&){return guest_process_id;},true);
    p.state().crt_argc_data=p.register_data("msvcr80.dll","__argc",zero_data);
    p.state().crt_argv_data=p.register_data("msvcr80.dll","__argv",zero_data);
    install_crt_ctype(p);
    install_crt_multibyte(p);
    const auto copy_bytes=[](Process& q){
        const auto destination=arg(q,0);
        q.memory.move_bytes(destination,arg(q,1),arg(q,2));
        return destination;
    };
    p.register_api("msvcr80.dll","memcpy",3,copy_bytes,true);
    p.register_api("msvcr80.dll","memmove",3,copy_bytes,true);
    p.register_api("msvcr80.dll","memset",3,[](auto& q){
        const auto destination=arg(q,0);
        q.memory.fill(destination,arg(q,2),std::uint8_t(arg(q,1)));
        return destination;
    },true);
    p.register_api("msvcr80.dll","memcmp",3,[](auto& q){return U32(q.memory.compare_bytes(arg(q,0),arg(q,1),arg(q,2)));},true);
    p.register_api("msvcr80.dll","strlen",1,[](auto& q){return q.memory.c_string_length(arg(q,0));},true);
    const auto ctype=[&](const char* name,U32 mask){p.register_api("msvcr80.dll",name,1,[mask](auto& q){return crt_narrow_ctype(arg(q,0),mask);},true);};
    ctype("isalnum",0x07);ctype("isdigit",0x04);ctype("isprint",0x57);ctype("isspace",0x08);ctype("isxdigit",0x80);
    p.register_api("msvcr80.dll","tolower",1,[](auto& q){return crt_ascii_lower(arg(q,0));},true);
    p.register_api("msvcr80.dll","toupper",1,[](auto& q){return crt_ascii_upper(arg(q,0));},true);
    p.register_api("msvcr80.dll", "_stricmp", 2, [](auto& q) { return compare_crt_case(q, 8, false); }, true);
    p.register_api("msvcr80.dll", "_strnicmp", 3, [](auto& q) { return compare_crt_case(q, 8, true); }, true);
    p.register_api("msvcr80.dll", "_wcsicmp", 2, [](auto& q) { return compare_crt_case(q, 16, false); }, true);
    p.register_api("msvcr80.dll", "_wcsnicmp", 3, [](auto& q) { return compare_crt_case(q, 16, true); }, true);
    p.register_api("msvcr80.dll", "_strlwr", 1, [](auto& q) { return change_crt_case(q, 8, false); }, true);
    p.register_api("msvcr80.dll", "_strupr", 1, [](auto& q) { return change_crt_case(q, 8, true); }, true);
    p.register_api("msvcr80.dll", "_wcslwr", 1, [](auto& q) { return change_crt_case(q, 16, false); }, true);
    p.register_api("msvcr80.dll", "_wcsupr", 1, [](auto& q) { return change_crt_case(q, 16, true); }, true);
    p.register_api("msvcr80.dll", "strcmp", 2, [](auto& q) {
        return U32(q.memory.compare_c_strings(arg(q, 0), arg(q, 1)));
    }, true);
    p.register_api("msvcr80.dll", "strncmp", 3, [](auto& q) {
        return U32(q.memory.compare_c_strings(arg(q, 0), arg(q, 1), arg(q, 2)));
    }, true);
    p.register_api("msvcr80.dll", "strchr", 2, [](auto& q) {
        return q.memory.find_c_string_byte(arg(q, 0), std::uint8_t(arg(q, 1)), false);
    }, true);
    p.register_api("msvcr80.dll", "strrchr", 2, [](auto& q) {
        return q.memory.find_c_string_byte(arg(q, 0), std::uint8_t(arg(q, 1)), true);
    }, true);
    p.register_api("msvcr80.dll", "strcpy", 2, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string(destination, arg(q, 1), false);
        return destination;
    }, true);
    p.register_api("msvcr80.dll", "strcat", 2, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string(destination, arg(q, 1), true);
        return destination;
    }, true);
    p.register_api("msvcr80.dll", "strncat", 3, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string(destination, arg(q, 1), true, arg(q, 2));
        return destination;
    }, true);
    p.register_api("msvcr80.dll", "strncpy", 3, [](auto& q) {
        const auto destination = arg(q, 0);
        q.memory.copy_c_string_padded(destination, arg(q, 1), arg(q, 2));
        return destination;
    }, true);
    p.register_api("msvcr80.dll","sprintf",2,[](auto& q){
        return crt_print_buffer(q,CrtPrintBuffer::unbounded,false);
    },true);
    p.register_api("msvcr80.dll", "strstr", 2, [](auto& q) {
        return find_crt_substring(q, false);
    }, true);
    p.register_api("msvcr80.dll", "wcsstr", 2, [](auto& q) {
        return find_crt_substring(q, true);
    }, true);
    p.register_api("msvcr80.dll", "strpbrk", 2, [](auto& q) -> U32 {
        auto guard = q.memory.lock();
        const auto address = arg(q, 0);
        const auto choices = read_crt_bytes(q.memory, arg(q, 1));
        if (choices.empty()) return 0;
        std::array<bool, 256> accepted{};
        for (char byte : choices) accepted[std::uint8_t(byte)] = true;
        const auto text = read_crt_bytes(q.memory, address);
        const auto match = std::find_if(text.begin(), text.end(),
            [&](char byte) { return accepted[std::uint8_t(byte)]; });
        return match == text.end() ? 0 : address + U32(match - text.begin());
    }, true);
    p.register_api("msvcr80.dll", "_set_invalid_parameter_handler", 1, [](auto& q) {
        return std::exchange(q.state().crt_invalid_parameter_handler, q.argument(0));
    }, true);
    p.register_api("msvcr80.dll", "_invoke_watson", 5, [](auto& q) {
        q.exit(crt_invalid_parameter_status, false);
        return 0u;
    }, true);
    p.register_api("msvcr80.dll", "memcpy_s", 4, [](auto& q) {return crt_secure_memory_copy(q, false);}, true);
    p.register_api("msvcr80.dll", "memmove_s", 4, [](auto& q) {return crt_secure_memory_copy(q, true);}, true);
    p.register_api("msvcr80.dll", "strcpy_s", 3, [](auto& q) {
        return crt_secure_string_copy(q, CrtSecureString::copy);
    }, true);
    p.register_api("msvcr80.dll", "strcat_s", 3, [](auto& q) {
        return crt_secure_string_copy(q, CrtSecureString::append);
    }, true);
    p.register_api("msvcr80.dll", "strncpy_s", 4, [](auto& q) {
        return crt_secure_string_copy(q, CrtSecureString::limited);
    }, true);
    p.register_api("msvcr80.dll", "_beginthread", 3, [](auto& q) {return crt_begin_thread(q, false);}, true);
    p.register_api("msvcr80.dll", "_beginthreadex", 6, [](auto& q) {return crt_begin_thread(q, true);}, true);
    p.register_api("msvcr80.dll", "_endthread", 0, [](auto& q) {q.exit_guest_thread(0, true);return 0u;}, true);
    p.register_api("msvcr80.dll", "_endthreadex", 1, [](auto& q) {q.exit_guest_thread(q.argument(0));return 0u;}, true);
    p.register_api("msvcr80.dll", "_errno", 0, [](auto& q) {return q.guest_errno_address();}, true);
    p.register_api("msvcr80.dll","_spawnv",3,crt_spawnv,true);
    p.register_api("msvcr80.dll","_popen",2,crt_popen,true);
    p.register_api("msvcr80.dll","_pclose",1,crt_pclose,true);
#ifdef _WIN32
    p.register_api("msvcr80.dll","atof",1,[](auto& q){return crt_floating_text(q,CrtFloatingText::atof);},true);
    p.register_api("msvcr80.dll","strtod",2,[](auto& q){return crt_floating_text(q,CrtFloatingText::strtod);},true);
    p.register_api("msvcr80.dll","wcstod",2,[](auto& q){return crt_floating_text(q,CrtFloatingText::wcstod);},true);
#endif
#ifdef _WIN32
    install_crt_path_apis(p);
    crt_find::install(p);
#endif
    const auto crt_decimal32 = [](auto& q) {return parse_crt_integer<std::int32_t>(q, 10, 0);};
    p.register_api("msvcr80.dll", "atoi", 1, crt_decimal32, true);
    p.register_api("msvcr80.dll", "atol", 1, crt_decimal32, true);
    p.register_api("msvcr80.dll", "_atoi64", 1, [](auto& q) {
        return crt_return_integer64(q, parse_crt_integer<std::int64_t>(q, 10, 0));
    }, true, true);
    p.register_api("msvcr80.dll", "strtol", 3, [](auto& q) {
        return parse_crt_integer<std::int32_t>(q, q.argument(2), q.argument(1));
    }, true);
    p.register_api("msvcr80.dll", "strtoul", 3, [](auto& q) {
        return parse_crt_integer<std::uint32_t>(q, q.argument(2), q.argument(1));
    }, true);
    p.register_api("msvcr80.dll", "_strtoi64", 3, [](auto& q) {
        return crt_return_integer64(q, parse_crt_integer<std::int64_t>(q, q.argument(2), q.argument(1)));
    }, true, true);
    p.register_api("msvcr80.dll", "_strtoui64", 3, [](auto& q) {
        return crt_return_integer64(q, parse_crt_integer<std::uint64_t>(q, q.argument(2), q.argument(1)));
    }, true, true);
    p.register_api("msvcr80.dll", "abs", 1, [](auto& q) {
        const auto value = arg(q, 0);
        return value & 0x80000000u ? U32{0} - value : value;
    }, true);
    p.register_api("msvcr80.dll", "_finite", 2, [](auto& q) {
        return U32((arg(q, 1) & 0x7ff00000u) != 0x7ff00000u);
    }, true);
    p.register_api("msvcr80.dll", "_isnan", 2, [](auto& q) {
        const auto high = arg(q, 1);
        const auto low = arg(q, 0);
        return U32((high & 0x7ff00000u) == 0x7ff00000u && ((high & 0x000fffffu) || low));
    }, true);
    const auto initterm=[](Process& q,bool stop_on_error){const auto begin=q.argument(0),end=q.argument(1);if(end<begin || ((begin|end)&3u) || std::uint64_t(end)-begin>4ull*65536)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"invalid CRT initializer range");q.memory.check(begin,end-begin,Memory::Read);for(auto at=begin;at<end;at+=4){const auto target=q.memory.load(at,32);if(!target)continue;const auto result=q.callback(target,{},false);if(stop_on_error && result)return result;}return 0u;};
    const auto run_onexit=[](Process& q){if(q.state().crt_terminating)return;q.state().crt_terminating=true;try{while(!q.state().crt_onexit.empty()){const auto target=q.state().crt_onexit.back();q.state().crt_onexit.pop_back();(void)q.callback(target,{},false);}q.state().crt_terminating=false;}catch(...){q.state().crt_terminating=false;throw;}};
    p.register_api("msvcr80.dll","_initterm_e",2,[initterm](auto& q){return initterm(q,true);},true);
    p.register_api("msvcr80.dll","_initterm",2,[initterm](auto& q){(void)initterm(q,false);return 0u;},true);
    p.register_api("msvcr80.dll", "_aligned_malloc", 2, [](auto& q) {
        return crt_aligned_reallocate(q, 0, q.argument(0), q.argument(1), 0);
    }, true);
    p.register_api("msvcr80.dll", "_aligned_offset_malloc", 3, [](auto& q) {
        return crt_aligned_reallocate(q, 0, q.argument(0), q.argument(1), q.argument(2));
    }, true);
    p.register_api("msvcr80.dll", "_aligned_realloc", 3, [](auto& q) {
        return crt_aligned_reallocate(q, q.argument(0), q.argument(1), q.argument(2), 0);
    }, true);
    p.register_api("msvcr80.dll", "_aligned_offset_realloc", 4, [](auto& q) {
        return crt_aligned_reallocate(q, q.argument(0), q.argument(1), q.argument(2), q.argument(3));
    }, true);
    p.register_api("msvcr80.dll", "_aligned_recalloc", 4, [](auto& q) {
        return crt_aligned_recalloc(q, 0);
    }, true);
    p.register_api("msvcr80.dll", "_aligned_offset_recalloc", 5, [](auto& q) {
        return crt_aligned_recalloc(q, q.argument(4));
    }, true);
    p.register_api("msvcr80.dll", "_aligned_msize", 3, [](auto& q) {
        return crt_aligned_size(q, q.argument(0));
    }, true);
    p.register_api("msvcr80.dll", "_aligned_free", 1, [](auto& q) {
        crt_aligned_free(q, q.argument(0));
        return 0u;
    }, true);
    p.register_api("msvcr80.dll","malloc",1,[](auto& q){return crt_allocate(q,arg(q,0));},true);
    p.register_api("msvcr80.dll","calloc",2,[](auto& q){const auto count=std::uint64_t(arg(q,0)),size=std::uint64_t(arg(q,1)),total=count*size;return total>0xffffffffu?0u:crt_allocate(q,U32(total));},true);
    p.register_api("msvcr80.dll","realloc",2,[](auto& q){return crt_reallocate(q,arg(q,0),arg(q,1));},true);
    p.register_api("msvcr80.dll","free",1,[](auto& q){const auto pointer=arg(q,0);if(pointer)(void)heap_free(q,crt_heap(q),0,pointer);return 0u;},true);
    p.register_api("msvcr80.dll","_recalloc",3,[](auto& q){const auto pointer=arg(q,0);const auto count=std::uint64_t(arg(q,1)),size=std::uint64_t(arg(q,2)),total=count*size;return total>0xffffffffu?0u:crt_reallocate(q,pointer,U32(total),true);},true);
    p.register_api("msvcr80.dll","_strdup",1,[](auto& q) {
        const auto source=arg(q,0);
        if(!source)return 0u;
        auto guard=q.memory.lock();
        const auto length=q.memory.c_string_length(source);
        if(length==0xffffffffu)return 0u;
        const auto duplicate=crt_allocate(q,length+1);
        if(duplicate)q.memory.move_bytes(duplicate,source,std::size_t(length)+1);
        return duplicate;
    },true);
    p.register_api("msvcr80.dll","__set_app_type",1,[](auto& q){q.state().crt_app_type=q.argument(0);return 0u;},true);
    p.register_api("msvcr80.dll","_encode_pointer",1,[](auto& q){return q.argument(0)^0xa5c39e71u;},true);
    p.register_api("msvcr80.dll","_decode_pointer",1,[](auto& q){return q.argument(0)^0xa5c39e71u;},true);
    p.register_api("msvcr80.dll","_onexit",1,[](auto& q){const auto function=q.argument(0);if(!function || q.state().crt_onexit.size()>=4096)return 0u;q.state().crt_onexit.push_back(function);return function;},true);
    p.register_api("msvcr80.dll","_cexit",0,[run_onexit](auto& q){run_onexit(q);return 0u;},true);
    p.register_api("msvcr80.dll","exit",1,[run_onexit](auto& q){const auto code=q.argument(0);run_onexit(q);q.exit(code);return 0u;},true);
    p.register_api("msvcr80.dll","_exit",1,[](auto& q){q.exit(q.argument(0));return 0u;},true);
    p.register_api("msvcr80.dll","__getmainargs",5,[](auto& q){
        const auto argc=q.argument(0),argv=q.argument(1),environment=q.argument(2),wildcards=q.argument(3),startup=q.argument(4);
        if(wildcards)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"__getmainargs wildcard expansion is not implemented");
        q.memory.check(argc,4,Memory::Write);
        q.memory.check(argv,4,Memory::Write);
        q.memory.check(environment,4,Memory::Write);
        if(startup)q.memory.check(startup,4,Memory::Read);
        ensure_mainargs(q);
        const auto& state=q.state();
        const auto count=q.memory.load(state.crt_argc_data,32);
        const auto arguments=q.memory.load(state.crt_argv_data,32);
        const auto entries=q.memory.load(state.crt_environ_data,32);
        q.memory.store(argc,count,32);
        q.memory.store(argv,arguments,32);
        q.memory.store(environment,entries,32);
        return 0u;
    },true);
    p.register_api("msvcr80.dll","__p__environ",0,[](auto& q){
        if(!q.state().crt_environ_data)ensure_mainargs(q);
        return q.state().crt_environ_data;
    },true);
    p.register_api("msvcr80.dll","getenv",1,crt_getenv,true);
    p.register_api("msvcr80.dll","_putenv",1,[](auto& q){return crt_putenv(q,false);},true);
    p.register_api("msvcr80.dll","_putenv_s",2,[](auto& q){return crt_putenv(q,true);},true);
    p.register_api("msvcr80.dll","__p__fmode",0,[](auto& q){if(!q.state().crt_fmode)q.state().crt_fmode=q.allocate_bytes(4);return q.state().crt_fmode;},true);
    p.register_api("msvcr80.dll","__p__commode",0,[](auto& q){if(!q.state().crt_commode)q.state().crt_commode=q.allocate_bytes(4);return q.state().crt_commode;},true);
    p.register_api("msvcr80.dll","qsort",4,crt_qsort,true);
    p.register_api("msvcr80.dll","_except_handler3",4,guest_seh::except_handler3,true);
    p.register_api("msvcr80.dll","_except_handler4_common",6,guest_seh::seh4::dispatch,true);
    p.register_api("msvcr80.dll","_resetstkoflw",0,[](auto& q){return q.reset_guest_stack_guard();},true);
    p.register_api("msvcr80.dll","_CxxThrowException",2,guest_seh::vc80_cxx::throw_exception);
    p.register_api("msvcr80.dll","__CxxFrameHandler3",4,guest_seh::vc80_cxx::frame_handler,true);
    kernel(p,"RaiseException",4,guest_seh::raise_exception);
    p.register_api("msvcr80.dll","_setjmp3",2,crt_nonlocal::setjmp3,true);
    p.register_api("msvcr80.dll","longjmp",2,crt_nonlocal::longjmp,true);
    p.register_api("msvcr80.dll","_set_purecall_handler",1,[](auto& q){
        return std::exchange(q.state().crt_purecall_handler,q.argument(0));
    },true);
    p.register_api("msvcr80.dll","_purecall",0,crt_fatal::purecall,true);
    p.register_api("msvcr80.dll","_amsg_exit",1,crt_fatal::amsg_exit,true);
    p.register_api("msvcr80.dll","strtok",2,crt_strtok,true);
#ifdef _WIN32
    p.register_api("msvcr80.dll","_ecvt",5,[](auto& q){return crt_decimal_conversion(q,false);},true);
    p.register_api("msvcr80.dll","_fcvt",5,[](auto& q){return crt_decimal_conversion(q,true);},true);
#endif
    p.register_api("msvcr80.dll","_clearfp",0,crt_fp_control::clearfp,true);
    p.register_api("msvcr80.dll","_control87",2,crt_fp_control::control87,true);
    p.register_api("msvcr80.dll","_controlfp_s",3,[](auto& q){
        constexpr U32 precision_mask=0x30000u;
        const auto output=q.argument(0),requested=q.argument(1),mask=q.argument(2);
        if(mask&~precision_mask)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"_controlfp_s control masks beyond x87 precision are not implemented");
        auto control=q.cpu.fp.get16(0);const auto requested_precision=requested&precision_mask;
        if(mask&precision_mask) {
            U32 native{};
            if(requested_precision==0)native=0x300u;
            else if(requested_precision==0x10000u)native=0x200u;
            else if(requested_precision==0x20000u)native=0;
            else return 22u;
            control=std::uint16_t((control&~0x300u)|native);q.cpu.fp.put16(0,control);
        }
        U32 current{};switch(control&0x300u){case 0:current=0x20000u;break;case 0x200:current=0x10000u;break;case 0x300:break;default:return 22u;}
        if(output)q.memory.store(output,current,32);return 0u;
    },true);
    p.register_api("msvcr80.dll","__setusermatherr",1,[](auto& q){q.state().crt_matherr=q.argument(0);return 0u;},true);
    p.register_api("msvcr80.dll","_configthreadlocale",1,[](auto& q){const auto requested=q.argument(0),old=q.state().crt_thread_locale;if(requested>2)return 0xffffffffu;if(requested)q.state().crt_thread_locale=requested;return old;},true);
#ifdef _WIN32
    p.register_api("user32.dll","wsprintfA",2,user32_wsprintf_ansi,true);
#endif
    kernel(p,"GetLastError",0,[](auto& q){return q.cpu.fs_valid?q.memory.load(q.cpu.fs_base+0x34,32):q.last_error;});kernel(p,"SetLastError",1,[](auto& q){q.set_error(arg(q,0));return 0;});
    kernel(p,"ExitProcess",1,[](auto& q){q.exit(arg(q,0));return 0;});
    kernel(p,"GetCurrentProcess",0,[](auto&){return guest_process_handle;});kernel(p,"GetCurrentThread",0,[](auto&){return guest_thread_handle;});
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
    kernel(p,"GetCurrentThreadId",0,[](auto& q){return q.current_guest_thread_id();});kernel(p,"GetCurrentProcessId",0,[](auto&){return guest_process_id;});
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
    kernel(p,"VirtualAlloc",4,[](auto& q){return q.virtual_alloc(arg(q,0),arg(q,1),arg(q,2),arg(q,3));});
    kernel(p,"VirtualQuery",3,[](auto& q){return q.virtual_query(arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"VirtualFree",3,[](auto& q){return U32(q.virtual_free(arg(q,0),arg(q,1),arg(q,2)));});
    kernel(p,"VirtualProtect",4,[](auto& q){return U32(q.virtual_protect(arg(q,0),arg(q,1),arg(q,2),arg(q,3)));});
    kernel(p,"HeapCreate",3,[](auto& q){return heap_create(q,arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"GetProcessHeap",0,[](auto& q){if(!q.state().process_heap)q.state().process_heap=heap_create(q,0,0,0);return q.state().process_heap;});
    kernel(p,"HeapAlloc",3,[](auto& q){return heap_allocate(q,arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"HeapFree",3,[](auto& q){return heap_free(q,arg(q,0),arg(q,1),arg(q,2));});
    kernel(p,"HeapReAlloc",4,[](auto& q){return heap_reallocate(q,arg(q,0),arg(q,1),arg(q,2),arg(q,3));});
    kernel(p,"HeapSize",3,[](auto& q){auto it=q.state().heaps.find(arg(q,0));if(it==q.state().heaps.end() || arg(q,1)&~1u){q.set_error(87);return 0xffffffffu;}auto b=it->second.blocks.find(arg(q,2));if(b==it->second.blocks.end()){q.set_error(87);return 0xffffffffu;}return b->second;});
    kernel(p,"HeapDestroy",1,[](auto& q){const auto heap=arg(q,0);auto it=q.state().heaps.find(heap);if(it==q.state().heaps.end() || heap==q.state().process_heap){q.set_error(6);return 0;}for(auto& [at,size]:it->second.blocks){(void)size;q.memory.release(at);}q.state().heaps.erase(it);return 1;});
    for(bool local:{false,true}) {
        kernel(p,local?"LocalAlloc":"GlobalAlloc",2,[local](auto& q){return allocate_legacy_block(q,arg(q,0),arg(q,1),!local);});
        kernel(p,local?"LocalFree":"GlobalFree",1,[](auto& q){return free_legacy_block(q,arg(q,0));});
        kernel(p,local?"LocalLock":"GlobalLock",1,lock_legacy_block);
        kernel(p,local?"LocalUnlock":"GlobalUnlock",1,[local](auto& q){return unlock_legacy_block(q,local);});
        kernel(p,local?"LocalSize":"GlobalSize",1,[](auto& q){return query_legacy_block(q,false);});
        kernel(p,local?"LocalFlags":"GlobalFlags",1,[](auto& q){return query_legacy_block(q,true);});
        kernel(p,local?"LocalReAlloc":"GlobalReAlloc",3,[local](auto& q){return reallocate_legacy_block(q,local,arg(q,0),arg(q,1),arg(q,2));});
    }
    kernel(p,"TlsAlloc",0,[](auto& q){for(U32 n=0;n<1088;++n)if(!q.state().tls_used.contains(n)){q.state().tls_used.insert(n);q.state().tls[n]=0;return n;}q.set_error(8);return 0xffffffffu;});
    kernel(p,"TlsGetValue",1,[](auto& q){const auto n=arg(q,0);if(n>=1088){q.set_error(87);return 0u;}q.set_error(0);return q.state().tls.contains(n)?q.state().tls.at(n):0u;});
    kernel(p,"TlsSetValue",2,[](auto& q){const auto n=arg(q,0);if(n>=1088){q.set_error(87);return 0;}q.state().tls[n]=arg(q,1);return 1;});
    kernel(p,"TlsFree",1,[](auto& q){const auto n=arg(q,0);if(!q.state().tls_used.erase(n)){q.set_error(87);return 0;}q.clear_guest_tls(n);return 1;});
    kernel(p,"InitializeCriticalSection",1,[](auto& q){initialize_critical_section(q,arg(q,0));return 0u;});
    // This guest exposes one execution thread. There is no contender to spin for.
    kernel(p,"InitializeCriticalSectionAndSpinCount",2,[](auto& q){initialize_critical_section(q,arg(q,0));return 1u;});
    kernel(p,"SetCriticalSectionSpinCount",2,[](auto& q){
        const auto address=arg(q,0);
        (void)critical_section(q,address);
        q.memory.store(address+20,0,32);
        return 0u;
    });
    kernel(p,"EnterCriticalSection",1,enter_critical_section);
    kernel(p,"TryEnterCriticalSection",1,[](auto& q){return U32(try_enter_critical_section(q,arg(q,0)));});
    kernel(p,"LeaveCriticalSection",1,[](auto& q){leave_critical_section(q,arg(q,0));return 0u;});
    kernel(p,"DeleteCriticalSection",1,[](auto& q){
        const auto address=arg(q,0);
        if (critical_section(q,address).depth)
            throw GuestFault(FaultKind::unsupported,q.cpu.eip,"cannot delete owned critical section");
        q.state().critical_sections.erase(address);
        return 0u;
    });
    kernel(p,"CreateMutexA",3,[](auto& q){return create_mutex(q,false);});
    kernel(p,"CreateMutexW",3,[](auto& q){return create_mutex(q,true);});
    kernel(p,"OpenMutexA",3,[](auto& q){return open_mutex(q,false);});
    kernel(p,"OpenMutexW",3,[](auto& q){return open_mutex(q,true);});
    kernel(p,"ReleaseMutex",1,release_mutex);
    kernel(p,"CreateEventA",4,[](auto& q){
        return create_event(q,arg(q,0),arg(q,1)!=0,arg(q,2)!=0,arg(q,3));
    });
    kernel(p,"SetEvent",1,[](auto& q){return change_event(q,true);});
    kernel(p,"ResetEvent",1,[](auto& q){return change_event(q,false);});
    kernel(p,"CreateSemaphoreA",4,create_semaphore);
    kernel(p,"OpenSemaphoreA",3,open_semaphore);
    kernel(p,"ReleaseSemaphore",3,release_semaphore);
    kernel(p,"WaitForMultipleObjects",4,[](auto& q){return wait_multiple(q,false);});
    kernel(p,"WaitForMultipleObjectsEx",5,[](auto& q){return wait_multiple(q,true);});
    p.register_api("ole32.dll","CoWaitForMultipleHandles",5,co_wait_for_handles);
    kernel(p,"WaitForSingleObject",2,[](auto& q){return wait_single(q,false);});
    kernel(p,"WaitForSingleObjectEx",3,[](auto& q){return wait_single(q,arg(q,2)!=0);});
    kernel(p,"QueueUserAPC",3,[](auto& q){
        const std::array<U32,1> arguments{arg(q,2)};
        if(!q.queue_guest_apc_for_handle(arg(q,1),arg(q,0),arguments)) {
            q.set_error(6);
            return 0u;
        }
        return 1u;
    });
    kernel(p,"InterlockedIncrement",1,[](auto& q){auto g=q.memory.lock();auto at=arg(q,0);auto v=q.memory.load(at,32)+1;q.memory.store(at,v,32);return v;});
    kernel(p,"InterlockedDecrement",1,[](auto& q){auto g=q.memory.lock();auto at=arg(q,0);auto v=q.memory.load(at,32)-1;q.memory.store(at,v,32);return v;});
    kernel(p,"InterlockedExchange",2,[](auto& q){auto g=q.memory.lock();auto at=arg(q,0);auto old=q.memory.load(at,32);q.memory.store(at,arg(q,1),32);return old;});
    kernel(p,"InterlockedExchangeAdd",2,[](auto& q){auto g=q.memory.lock();auto at=arg(q,0);auto old=q.memory.load(at,32);q.memory.store(at,old+arg(q,1),32);return old;});
    kernel(p,"InterlockedCompareExchange",3,[](auto& q){auto g=q.memory.lock();auto at=arg(q,0);auto old=q.memory.load(at,32);if(old==arg(q,2))q.memory.store(at,arg(q,1),32);return old;});
    kernel(p,"GetCommandLineA",0,[](auto& q){return q.state().command_line;});
    kernel(p,"GetCommandLineW",0,[](auto& q){if(!q.state().wide_command_line){std::u16string s;for(unsigned char ch:q.options.command_line)s+=char16_t(ch);q.state().wide_command_line=q.put_wstring(s);}return q.state().wide_command_line;});
    kernel(p,"GetEnvironmentStrings",0,[](auto& q){return get_environment_strings(q,false);});
    kernel(p,"GetEnvironmentStringsA",0,[](auto& q){return get_environment_strings(q,false);});
    kernel(p,"GetEnvironmentStringsW",0,[](auto& q){return get_environment_strings(q,true);});
    for(bool unicode:{false,true})kernel(p,unicode?"FreeEnvironmentStringsW":"FreeEnvironmentStringsA",1,[unicode](auto& q){auto at=arg(q,0);auto it=q.state().environment_blocks.find(at);if(it==q.state().environment_blocks.end() || it->second!=(unicode?2u:1u)){q.set_error(87);return 0;}q.memory.release(at);q.state().environment_blocks.erase(it);return 1;});
    kernel(p,"GetEnvironmentVariableA",3,[](auto& q){return get_environment_variable(q,false);});
    kernel(p,"GetEnvironmentVariableW",3,[](auto& q){return get_environment_variable(q,true);});
    kernel(p,"SetEnvironmentVariableA",2,[](auto& q){return set_environment_variable(q,false);});
    kernel(p,"SetEnvironmentVariableW",2,[](auto& q){return set_environment_variable(q,true);});
    kernel(p,"IsProcessorFeaturePresent",1,[](auto& q){
        const auto feature=arg(q,0);
        // The runtime uses native x64 x87/SSE, not an emulated processor or a
        // pre-x64 Pentium with the FDIV erratum. Do not advertise other guest
        // capabilities without a matching decoder/emitter/runtime contract.
        if(feature>1)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"processor feature query not modelled: "+std::to_string(feature));
#ifdef _WIN32
        return U32(::IsProcessorFeaturePresent(feature));
#else
        return 0u;
#endif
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
    kernel(p,"FindResourceA",3,[](auto& q){return find_image_resource(q,false);});
    kernel(p,"FindResourceW",3,[](auto& q){return find_image_resource(q,true);});
    kernel(p,"LoadResource",2,load_image_resource);
    kernel(p,"LockResource",1,[](auto& q){const auto handle=arg(q,0);return q.state().loaded_resource_addresses.contains(handle)?handle:0u;});
    kernel(p,"SizeofResource",2,[](auto& q){const auto* resource=image_resource_from_handle(q);return resource?resource->size:0u;});
    kernel(p,"LoadLibraryA",1,[](auto& q){const auto at=arg(q,0);return q.load_library(at?q.read_string(at):std::string{});});
    kernel(p,"LoadLibraryExA",3,[](auto& q){
        if(arg(q,1) || (arg(q,2)&~0x800u)){q.set_error(87);return 0u;}
        const auto at=arg(q,0);
        return q.load_library(at?q.read_string(at):std::string{});
    });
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
    kernel(p,"GetStartupInfoA",1,[](auto& q){auto at=arg(q,0);zero(q.memory,at,68);q.memory.store(at,68,32);q.memory.store(at+56,q.state().stdin_handle,32);q.memory.store(at+60,q.state().stdout_handle,32);q.memory.store(at+64,q.state().stderr_handle,32);return 0;});
    kernel(p,"GetVersion",0,[](auto&){
        return (guest_version[2]<<16)|(guest_version[0]<<8)|guest_version[1];
    });
    kernel(p,"GetVersionExA",1,[](auto& q){return get_guest_version(q,false);});
    kernel(p,"GetVersionExW",1,[](auto& q){return get_guest_version(q,true);});
    kernel(p,"VerifyVersionInfoA",4,[](auto& q){return verify_guest_version(q,false);});
    kernel(p,"VerifyVersionInfoW",4,[](auto& q){return verify_guest_version(q,true);});
    p.register_api("kernel32.dll","VerSetConditionMask",4,set_version_condition_mask,false,true);
    kernel(p,"GetACP",0,[](auto&){return 1252;});kernel(p,"GetOEMCP",0,[](auto&){return 437;});
    kernel(p,"GetCPInfo",2,[](auto& q){auto cp=arg(q,0),at=arg(q,1);
#ifdef _WIN32
        CPINFO info{};if(!::GetCPInfo(cp,&info)){q.set_error(GetLastError());return 0;}q.memory.check(at,20,Memory::Write);q.memory.store(at,info.MaxCharSize,32);q.memory.copy_in(at+4,std::span(info.DefaultChar,2));q.memory.copy_in(at+6,std::span(info.LeadByte,12));zero(q.memory,at+18,2);return 1;
#else
        if(cp!=0 && cp!=1252 && cp!=437){q.set_error(87);return 0;}zero(q.memory,at,20);q.memory.store(at,1,32);q.memory.store(at+4,'?',8);return 1;
#endif
    });
    kernel(p,"MultiByteToWideChar",6,multibyte_to_wide);kernel(p,"WideCharToMultiByte",8,wide_to_multibyte);
    kernel(p,"GetStringTypeW",4,[](auto& q){return classify(q,true);});kernel(p,"GetStringTypeA",5,[](auto& q){return classify(q,false);});
    kernel(p,"LCMapStringW",6,[](auto& q){return map_string(q,true);});kernel(p,"LCMapStringA",6,[](auto& q){return map_string(q,false);});
    kernel(p,"GetTickCount",0,[](auto& q){return guest_milliseconds(q);});
    kernel(p,"MulDiv",3,multiply_divide);
    kernel(p,"Sleep",1,[](auto& q){sleep_guest(q,arg(q,0));return 0u;});
    kernel(p,"SleepEx",2,[](auto& q){
        return sleep_guest(q,arg(q,0),arg(q,1)!=0)?wait_io_completion:0u;
    });
    kernel(p,"SwitchToThread",0,[](auto& q){if(q.schedule_guest_worker())return 1u;std::this_thread::yield();return 0u;});
    p.register_api("winmm.dll","timeGetTime",0,[](auto& q){return guest_milliseconds(q);});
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
        ++count;return timer_no_error;
    });
    p.register_api("winmm.dll","timeEndPeriod",1,[](auto& q) {
        const auto period=arg(q,0);const auto [minimum,maximum]=timer_caps();
        if(period<minimum || period>maximum)return timer_no_can_do;
        const auto found=q.state().timer_periods.find(period);
        if(found==q.state().timer_periods.end())return timer_no_can_do;
        if(!--found->second)q.state().timer_periods.erase(found);
        return timer_no_error;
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
    kernel(p,"GetSystemTime",1,[](auto& q){system_time(q,arg(q,0),false);return 0;});kernel(p,"GetLocalTime",1,[](auto& q){system_time(q,arg(q,0),true);return 0;});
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
    kernel(p,"SystemTimeToFileTime",2,system_time_to_filetime);
    kernel(p,"DosDateTimeToFileTime",3,dos_time_to_filetime);
    kernel(p,"FileTimeToDosDateTime",3,filetime_to_dos_time);
    // Only explicit file handles cross the ABI; a FILE*/HANDLE is never exposed.
    auto add_file=[&](std::FILE* stream,bool rd,bool wr,U32 type){auto id=p.state().next_handle;p.state().next_handle+=16;p.state().files[id]={std::shared_ptr<std::FILE>(stream,[](std::FILE*){}),false,rd,wr,type};return id;};
    p.state().stdin_handle=add_file(stdin,true,false,stream_type(stdin));p.state().stdout_handle=add_file(stdout,false,true,stream_type(stdout));p.state().stderr_handle=add_file(stderr,false,true,stream_type(stderr));
    kernel(p,"GetStdHandle",1,[](auto& q){switch(arg(q,0)){case 0xfffffff6:return q.state().stdin_handle;case 0xfffffff5:return q.state().stdout_handle;case 0xfffffff4:return q.state().stderr_handle;default:q.set_error(87);return 0xffffffffu;}});
    kernel(p,"SetStdHandle",2,[](auto& q){auto at=arg(q,1);switch(arg(q,0)){case 0xfffffff6:q.state().stdin_handle=at;return 1;case 0xfffffff5:q.state().stdout_handle=at;return 1;case 0xfffffff4:q.state().stderr_handle=at;return 1;default:q.set_error(87);return 0;}});
    kernel(p,"GetFileType",1,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0u;}return it->second.type;});
    kernel(p,"SetHandleCount",1,[](auto& q){return arg(q,0);}); // obsolete Win32 API returns its input
    kernel(p,"CloseHandle",1,[](auto& q){return U32(close_handle(q,arg(q,0)));});
    kernel(p,"GetHandleInformation",2,get_handle_information);
    kernel(p,"SetHandleInformation",3,set_handle_information);
    kernel(p,"DuplicateHandle",7,duplicate_handle);
    kernel(p,"CreateToolhelp32Snapshot",2,create_module_snapshot);
    kernel(p,"Module32First",2,[](auto& q){return read_module_snapshot<char>(q,true);});
    kernel(p,"Module32Next",2,[](auto& q){return read_module_snapshot<char>(q,false);});
    kernel(p,"Module32FirstW",2,[](auto& q){return read_module_snapshot<char16_t>(q,true);});
    kernel(p,"Module32NextW",2,[](auto& q){return read_module_snapshot<char16_t>(q,false);});
    kernel(p,"CreateNamedPipeA",8,create_named_pipe);
    kernel(p,"ConnectNamedPipe",2,connect_named_pipe);
    for(bool unicode:{false,true})kernel(p,unicode?"CreateFileW":"CreateFileA",7,[unicode](auto& q){
        auto name=guest_text(q,arg(q,0),unicode,32768);
        if(is_local_pipe_path(name)) {
#ifdef _WIN32
            return open_local_pipe(q,name);
#else
            q.set_error(50);return 0xffffffffu;
#endif
        }
        const auto path=resolve_guest_path(q,std::move(name));
        auto access=arg(q,1),share=arg(q,2),security=arg(q,3),creation=arg(q,4),flags=arg(q,5),templ=arg(q,6);
        constexpr U32 normal_attribute=0x00000080u, sequential_scan=0x08000000u, overlapped_flag=0x40000000u;
        if(security || templ || flags&~(normal_attribute|sequential_scan|overlapped_flag) ||
           share&~7u || access&~0xc0000000u)
            throw GuestFault(FaultKind::unsupported,q.cpu.eip,"unsupported CreateFile flags/security/template");
        const bool overlapped=(flags&overlapped_flag)!=0;
#ifndef _WIN32
        if(overlapped){q.set_error(50);return 0xffffffffu;}
#endif
        const bool write=(access&0x40000000u)!=0,read=(access&0x80000000u)!=0;
        if(!read && !write)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"metadata-only CreateFile not implemented");
        if((write || creation!=3) && !q.options.allow_file_write){q.set_error(5);return 0xffffffffu;}
        std::error_code ec;bool exists=std::filesystem::exists(path,ec);if(ec){q.set_error(3);return 0xffffffffu;}
        if(creation<1 || creation>5){q.set_error(87);return 0xffffffffu;}if(creation==1 && exists){q.set_error(80);return 0xffffffffu;}
        if((creation==3 || creation==5) && !exists){q.set_error(2);return 0xffffffffu;}if(creation==5 && !write){q.set_error(5);return 0xffffffffu;}
        // Native Windows enforces cross-process sharing. The portable process
        // also enforces both directions of sharing against its open handles.
        for(const auto& [id,old]:q.state().files){(void)id;if(old.path==path &&
            ((read && !(old.share&1)) || (write && !(old.share&2)) || (old.read && !(share&1)) || (old.write && !(share&2)))){q.set_error(32);return 0xffffffffu;}}
        std::FILE* file=nullptr;
#ifdef _WIN32
        HANDLE h=::CreateFileW(path.c_str(),access,share,nullptr,creation,flags?flags:FILE_ATTRIBUTE_NORMAL,nullptr);
        if(h==INVALID_HANDLE_VALUE){q.set_error(::GetLastError());return 0xffffffffu;}
        const auto open_error=::GetLastError();const int fd=_open_osfhandle(reinterpret_cast<intptr_t>(h),_O_BINARY|(read?(write?_O_RDWR:_O_RDONLY):_O_WRONLY));
        if(fd<0){::CloseHandle(h);q.set_error(file_error(errno));return 0xffffffffu;}
        file=_fdopen(fd,read?(write?"r+b":"rb"):"wb");if(!file){_close(fd);q.set_error(file_error(errno));return 0xffffffffu;}
#else
        int mode=read?(write?O_RDWR:O_RDONLY):O_WRONLY;
        if(creation==1)mode|=O_CREAT|O_EXCL;else if(creation==2)mode|=O_CREAT|O_TRUNC;else if(creation==4)mode|=O_CREAT;else if(creation==5)mode|=O_TRUNC;
        const int fd=::open(path.c_str(),mode|O_CLOEXEC,0600);if(fd<0){q.set_error(file_error(errno));return 0xffffffffu;}
        file=fdopen(fd,read?(write?"r+b":"rb"):"wb");if(!file){::close(fd);q.set_error(file_error(errno));return 0xffffffffu;}
#endif
        std::setvbuf(file,nullptr,_IONBF,0);
        auto id=q.state().next_handle;q.state().next_handle+=16;
        q.state().files[id]={std::shared_ptr<std::FILE>(file,[](std::FILE* f){std::fclose(f);}),true,read,write,1,path,share,{},overlapped};
        if(creation==2 || creation==4){
#ifdef _WIN32
            q.set_error(open_error);
#else
            q.set_error(exists?183:0);
#endif
        }return id;});
    for(bool write:{false,true})kernel(p,write?"WriteFile":"ReadFile",5,[write](auto& q)->U32{auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0;}auto pointer=arg(q,1),size=arg(q,2),transferred=arg(q,3),overlap=arg(q,4);
        auto& f=it->second;
#ifdef _WIN32
        if(!f.pipe && (overlap || f.overlapped))
            return submit_file_io(q,f,reinterpret_cast<std::uintptr_t>(file_handle(f)),write);
#endif
        if(overlap)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"overlapped I/O requires a supported disk file");
        if(!transferred)throw GuestFault(FaultKind::memory,0,"synchronous file I/O requires byte-count pointer");
        if(size>64u*1024*1024)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"file I/O request exceeds safety bound");q.memory.check(transferred,4,Memory::Write);q.memory.check(pointer,size,write?Memory::Read:Memory::Write);
        if((write && !f.write) || (!write && !f.read)){q.set_error(5);q.memory.store(transferred,0,32);return 0;}
#ifdef _WIN32
        if(f.pipe)return local_pipe_file_io(q,write,arg(q,0),pointer,size,transferred,f.pipe);
#endif
        std::vector<std::uint8_t> data(size);if(write)q.memory.copy_out(pointer,data);U32 done=0;bool success;
#ifdef _WIN32
        DWORD count=0;const auto h=file_handle(f);success=(write?::WriteFile(h,data.data(),size,&count,nullptr) : ::ReadFile(h,data.data(),size,&count,nullptr))!=FALSE;
        done=count;if(!success)q.set_error(::GetLastError());
#else
        ssize_t count;do{count=write?::write(fileno(f.stream.get()),data.data(),size) : ::read(fileno(f.stream.get()),data.data(),size);}while(count<0 && errno==EINTR);
        success=count>=0;if(success)done=U32(count);else q.set_error(file_error(errno));
#endif
        if(!write && done)q.memory.copy_in(pointer,std::span(data.data(),done));q.memory.store(transferred,done,32);return success?1:0;});
    kernel(p,"GetOverlappedResult",4,get_overlapped_result);
    kernel(p,"DeviceIoControl",8,file_device_metadata);
    kernel(p,"FlushFileBuffers",1,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0;}
#ifdef _WIN32
        if(it->second.pipe){q.set_error(ERROR_NOT_SUPPORTED);return 0;}
        if(!::FlushFileBuffers(file_handle(it->second))){q.set_error(::GetLastError());return 0;}
#else
        if(!it->second.write){q.set_error(5);return 0;}if(::fsync(fileno(it->second.stream.get()))){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});

    kernel(p,"GetFileSize",2,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0xffffffffu;}auto high=arg(q,1);if(high)q.memory.check(high,4,Memory::Write);
        const auto size=file_size(q,it->second);if(!size)return 0xffffffffu;
        if(high)q.memory.store(high,U32(*size>>32),32);if(U32(*size)==0xffffffffu)q.set_error(0);return U32(*size);});
    kernel(p,"GetFileSizeEx",2,[](auto& q){
        const auto file=q.state().files.find(arg(q,0));if(file==q.state().files.end()){q.set_error(6);return 0u;}
        const auto size=file_size(q,file->second);if(!size)return 0u;
        write_u64(q.memory,arg(q,1),*size);
        return 1u;
    });
    kernel(p,"SetFilePointer",4,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0xffffffffu;}auto high=arg(q,2),method=arg(q,3);if(method>2){q.set_error(87);return 0xffffffffu;}std::int64_t distance;
        if(high){q.memory.check(high,4,Memory::Read|Memory::Write);distance=std::bit_cast<std::int64_t>((std::uint64_t(q.memory.load(high,32))<<32)|arg(q,1));}
        else distance=std::bit_cast<std::int32_t>(arg(q,1));
        const auto position=seek_file(q,it->second,distance,method);if(!position)return 0xffffffffu;
        if(high)q.memory.store(high,U32(*position>>32),32);if(U32(*position)==0xffffffffu)q.set_error(0);return U32(*position);});
    kernel(p,"SetFilePointerEx",5,[](auto& q){
        const auto file=q.state().files.find(arg(q,0));if(file==q.state().files.end()){q.set_error(6);return 0u;}
        const auto output=arg(q,3),method=arg(q,4);
        if(method>2){q.set_error(87);return 0u;}
        if(output)q.memory.check(output,8,Memory::Write);
        const auto distance=std::bit_cast<std::int64_t>((std::uint64_t(arg(q,2))<<32)|arg(q,1));
        const auto position=seek_file(q,file->second,distance,method);if(!position)return 0u;
        if(output)write_u64(q.memory,output,*position);
        return 1u;
    });
    kernel(p,"SetFileTime",4,set_file_time);
    kernel(p,"SetEndOfFile",1,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0;}auto& f=it->second;if(!f.write || !q.options.allow_file_write){q.set_error(5);return 0;}
        if(f.pipe){q.set_error(1);return 0;}
        if(std::fflush(f.stream.get())){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::SetEndOfFile(file_handle(f))){q.set_error(::GetLastError());return 0;}
#else
        const auto position=::lseek(fileno(f.stream.get()),0,SEEK_CUR);if(position<0 || ::ftruncate(fileno(f.stream.get()),position)){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"FindFirstFileW":"FindFirstFileA",2,[unicode](auto& q){auto path=guest_path(q,arg(q,0),unicode);const auto out=arg(q,1);q.memory.check(out,find_data_size(unicode),Memory::Write);
        auto state=std::make_shared<Win32State::Find>();
#ifdef _WIN32
        WIN32_FIND_DATAW data{};const auto handle=::FindFirstFileW(path.c_str(),&data);if(handle==INVALID_HANDLE_VALUE){q.set_error(::GetLastError());return 0xffffffffu;}
        state->native=reinterpret_cast<std::uintptr_t>(handle);state->close=[handle]{::FindClose(handle);};find_data(q,out,data,unicode);
#else
        auto parent=path.parent_path();const auto pattern=path.filename().u16string();if(parent.u16string().find_first_of(u"*?")!=std::u16string::npos)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"wildcards in directory components are not supported");
        std::error_code ec;auto iter=std::filesystem::directory_iterator(parent,ec);if(ec){q.set_error(file_error(ec.value()));return 0xffffffffu;}
        for(const auto& item:iter){if(file_pattern(pattern,item.path().filename().u16string()))state->entries.push_back(item.path());}
        std::sort(state->entries.begin(),state->entries.end());if(state->entries.empty()){q.set_error(2);return 0xffffffffu;}
        find_data(q,out,state->entries.front(),unicode);state->next=1;
#endif
        const auto id=q.state().next_handle;q.state().next_handle+=16;q.state().finds[id]=state;return id;});
    for(bool unicode:{false,true})kernel(p,unicode?"FindNextFileW":"FindNextFileA",2,[unicode](auto& q){const auto it=q.state().finds.find(arg(q,0));if(it==q.state().finds.end()){q.set_error(6);return 0;}auto out=arg(q,1);q.memory.check(out,find_data_size(unicode),Memory::Write);
#ifdef _WIN32
        WIN32_FIND_DATAW data{};if(!::FindNextFileW(reinterpret_cast<HANDLE>(it->second->native),&data)){q.set_error(::GetLastError());return 0;}find_data(q,out,data,unicode);
#else
        auto& find=*it->second;if(find.next>=find.entries.size()){q.set_error(18);return 0;}find_data(q,out,find.entries.at(find.next),unicode);++find.next;
#endif
        return 1;});
    kernel(p,"FindClose",1,[](auto& q){if(!q.state().finds.erase(arg(q,0))){q.set_error(6);return 0;}return 1;});
    kernel(p,"GetFileInformationByHandle",2,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0;}auto dest=arg(q,1);q.memory.check(dest,52,Memory::Write);std::array<U32,13> words{};
#ifdef _WIN32
        BY_HANDLE_FILE_INFORMATION data{};if(!::GetFileInformationByHandle(file_handle(it->second),&data)){q.set_error(::GetLastError());return 0;}
        words={data.dwFileAttributes,data.ftCreationTime.dwLowDateTime,data.ftCreationTime.dwHighDateTime,data.ftLastAccessTime.dwLowDateTime,data.ftLastAccessTime.dwHighDateTime,data.ftLastWriteTime.dwLowDateTime,data.ftLastWriteTime.dwHighDateTime,data.dwVolumeSerialNumber,data.nFileSizeHigh,data.nFileSizeLow,data.nNumberOfLinks,data.nFileIndexHigh,data.nFileIndexLow};
#else
        struct stat st{};if(::fstat(fileno(it->second.stream.get()),&st)){q.set_error(file_error(errno));return 0;}
        auto stamp=[](std::int64_t seconds,long ns){return std::uint64_t(seconds+11644473600ll)*10000000ull+std::uint64_t(ns/100);};auto atime=stamp(st.st_atim.tv_sec,st.st_atim.tv_nsec),mtime=stamp(st.st_mtim.tv_sec,st.st_mtim.tv_nsec);
        words={S_ISDIR(st.st_mode)?16u:128u,0,0,U32(atime),U32(atime>>32),U32(mtime),U32(mtime>>32),U32(st.st_dev),U32(std::uint64_t(st.st_size)>>32),U32(st.st_size),U32(st.st_nlink),U32(std::uint64_t(st.st_ino)>>32),U32(st.st_ino)};
#endif
        for(unsigned n=0;n<words.size();++n)q.memory.store(dest+n*4,words[n],32);return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"CreateDirectoryW":"CreateDirectoryA",2,[unicode](auto& q){auto path=guest_path(q,arg(q,0),unicode);if(arg(q,1))throw GuestFault(FaultKind::unsupported,q.cpu.eip,"directory security descriptors not implemented");
        if(!q.options.allow_file_write){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::CreateDirectoryW(path.c_str(),nullptr)){q.set_error(::GetLastError());return 0;}
#else
        std::error_code ec;const bool made=std::filesystem::create_directory(path,ec);if(!made){q.set_error(ec?file_error(ec.value()):183);return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"RemoveDirectoryW":"RemoveDirectoryA",1,[unicode](auto& q){auto path=guest_path(q,arg(q,0),unicode);if(!q.options.allow_file_write || path==q.options.data_root){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::RemoveDirectoryW(path.c_str())){q.set_error(::GetLastError());return 0;}
#else
        if(::rmdir(path.c_str())){q.set_error(errno==ENOTEMPTY?145:file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"DeleteFileW":"DeleteFileA",1,[unicode](auto& q){auto path=guest_path(q,arg(q,0),unicode);if(!q.options.allow_file_write || path==q.options.data_root){q.set_error(5);return 0;}
        for(const auto& [id,old]:q.state().files){(void)id;if(old.path==path && !(old.share&4)){q.set_error(32);return 0;}}
#ifdef _WIN32
        if(!::DeleteFileW(path.c_str())){q.set_error(::GetLastError());return 0;}
#else
        if(::unlink(path.c_str())){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"CopyFileW":"CopyFileA",3,[unicode](auto& q){auto from=guest_path(q,arg(q,0),unicode),to=guest_path(q,arg(q,1),unicode);const bool fail_if_exists=arg(q,2)!=0;
        if(!q.options.allow_file_write || from==q.options.data_root || to==q.options.data_root){q.set_error(5);return 0;}
        // CopyFile reads the source and writes the destination. Enforce the
        // corresponding guest sharing permissions before entering the host.
        for(const auto& [id,file]:q.state().files){(void)id;if((file.path==from && !(file.share&1)) || (file.path==to && !(file.share&2))){q.set_error(32);return 0;}}
#ifdef _WIN32
        if(!::CopyFileW(from.c_str(),to.c_str(),fail_if_exists)){q.set_error(::GetLastError());return 0;}
#else
        std::error_code ec;const auto option=fail_if_exists?std::filesystem::copy_options::none:std::filesystem::copy_options::overwrite_existing;
        if(!std::filesystem::copy_file(from,to,option,ec)){q.set_error(ec?file_error(ec.value()):31);return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true}) {
        kernel(p,unicode?"GetCurrentDirectoryW":"GetCurrentDirectoryA",2,[unicode](auto& q){
            return copy_guest_path(q,guest_working_directory,unicode,arg(q,1),arg(q,0));});
        kernel(p,unicode?"GetWindowsDirectoryW":"GetWindowsDirectoryA",2,[unicode](auto& q){
            return copy_guest_path(q,guest_windows_directory,unicode,arg(q,0),arg(q,1));});
        kernel(p,unicode?"GetSystemDirectoryW":"GetSystemDirectoryA",2,[unicode](auto& q){
            return copy_guest_path(q,guest_system_directory,unicode,arg(q,0),arg(q,1));});
        kernel(p,unicode?"GetTempPathW":"GetTempPathA",2,[unicode](auto& q){return get_temp_path(q,unicode);});
        kernel(p,unicode?"GetComputerNameW":"GetComputerNameA",2,[unicode](auto& q){return get_computer_name(q,unicode);});
        kernel(p,unicode?"SearchPathW":"SearchPathA",6,[unicode](auto& q){return search_guest_path(q,unicode);});
    }
    kernel(p,"GetFileAttributesA",1,[](auto& q){const auto path=guest_path(q,arg(q,0));
#ifdef _WIN32
        const auto attrs=::GetFileAttributesW(path.c_str());if(attrs==INVALID_FILE_ATTRIBUTES)q.set_error(::GetLastError());return U32(attrs);
#else
        struct stat st{};if(::stat(path.c_str(),&st)){q.set_error(file_error(errno));return 0xffffffffu;}
        U32 attrs=S_ISDIR(st.st_mode)?0x10u:0u;if(!(st.st_mode&0222))attrs|=1;return attrs?attrs:0x80u;
#endif
    });
    kernel(p,"SetFileAttributesA",2,[](auto& q){auto path=guest_path(q,arg(q,0));const auto flags=arg(q,1);
        if(!q.options.allow_file_write || path==q.options.data_root){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::SetFileAttributesW(path.c_str(),flags)){q.set_error(::GetLastError());return 0;}
#else
        if(flags&~0x81u)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable file attributes support READONLY/NORMAL only");
        struct stat st{};if(::stat(path.c_str(),&st)){q.set_error(file_error(errno));return 0;}
        const auto mode=(flags&1)?st.st_mode&~0222u:st.st_mode|0200u;if(::chmod(path.c_str(),mode)){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"MoveFileW":"MoveFileA",2,[unicode](auto& q){auto from=guest_path(q,arg(q,0),unicode),to=guest_path(q,arg(q,1),unicode);
        if(!q.options.allow_file_write || from==q.options.data_root || to==q.options.data_root){q.set_error(5);return 0;}
        for(const auto& [id,file]:q.state().files){(void)id;if((file.path==from || file.path==to) && !(file.share&4)){q.set_error(32);return 0;}}
#ifdef _WIN32
        if(!::MoveFileW(from.c_str(),to.c_str())){q.set_error(::GetLastError());return 0;}
#else
        // RENAME_NOREPLACE preserves Windows' no-clobber contract atomically.
        if(::syscall(SYS_renameat2,AT_FDCWD,from.c_str(),AT_FDCWD,to.c_str(),1)){
            if(errno==ENOSYS || errno==EXDEV)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable atomic MoveFile is unavailable for this filesystem");
            q.set_error(errno==EEXIST?183:file_error(errno));return 0;
        }
#endif
        return 1;});
    // The guest sees one virtual drive, rooted at --root. Do not leak unrelated
    // host drives or silently treat guest C:\\ as the real host filesystem root.
    kernel(p,"GetLogicalDrives",0,[](auto&){return 4u;});
    for(bool unicode:{false,true}) {
        kernel(p,unicode?"GetLogicalDriveStringsW":"GetLogicalDriveStringsA",2,[unicode](auto& q){return logical_drive_strings(q,unicode);});
        kernel(p,unicode?"GetDiskFreeSpaceW":"GetDiskFreeSpaceA",5,[unicode](auto& q){return disk_free_space(q,unicode,false);});
        kernel(p,unicode?"GetDiskFreeSpaceExW":"GetDiskFreeSpaceExA",4,[unicode](auto& q){return disk_free_space(q,unicode,true);});
        kernel(p,unicode?"GetDriveTypeW":"GetDriveTypeA",1,[unicode](auto& q){
            const auto pointer=arg(q,0);
            if(pointer) {
                const auto name=guest_text(q,pointer,unicode,32768);
                if(name!=u"C:\\" && name!=u"C:/" && name!=u"c:\\" && name!=u"c:/")return 1u;
            }
#ifdef _WIN32
            return U32(::GetDriveTypeW(q.options.data_root.root_path().c_str()));
#else
            return 3u;
#endif
        });
    }
    kernel(p,"GetVolumeInformationA",8,[](auto& q){auto pointer=arg(q,0);auto drive=pointer?q.read_string(pointer):"C:\\";for(auto& c:drive)c=char(std::tolower(static_cast<unsigned char>(c)));
        if(drive!="c:\\" && drive!="c:/"){q.set_error(3);return 0;}
        const auto label=arg(q,1),label_size=arg(q,2),serial=arg(q,3),length=arg(q,4),flags=arg(q,5),fs=arg(q,6),fs_size=arg(q,7);
        std::string volume="Win2Win",filesystem="POSIX";U32 number=0x57524350u,max_component=255,attributes=3;
#ifdef _WIN32
        // GetVolumeInformation limits BOTH buffers to MAX_PATH+1 characters.
        // Passing 32768 was outside that contract and triggered a heap overflow
        // inside the Windows ANSI wrapper before a later, unrelated heap free.
        // Host buffer bounds are fixed here, never copied from guest capacities.
        char native_label[MAX_PATH+1]{},native_fs[MAX_PATH+1]{};DWORD native_serial{},native_max{},native_flags{};
        auto hostroot=q.options.data_root.root_path().string();if(!::GetVolumeInformationA(hostroot.c_str(),native_label,sizeof(native_label),&native_serial,&native_max,&native_flags,native_fs,sizeof(native_fs))){q.set_error(::GetLastError());return 0;}
        volume=native_label;filesystem=native_fs;number=native_serial;max_component=native_max;attributes=native_flags;
#else
        struct statvfs info{};if(::statvfs(q.options.data_root.c_str(),&info)){q.set_error(file_error(errno));return 0;}max_component=U32(std::min<unsigned long>(info.f_namemax,0xfffffffful));
#endif
        if((label && label_size<=volume.size()) || (fs && fs_size<=filesystem.size())){q.set_error(122);return 0;}
        if(label)q.memory.check(label,volume.size()+1,Memory::Write);if(fs)q.memory.check(fs,filesystem.size()+1,Memory::Write);for(auto out:{serial,length,flags})if(out)q.memory.check(out,4,Memory::Write);
        if(label)q.memory.copy_in(label,std::span(reinterpret_cast<const std::uint8_t*>(volume.c_str()),volume.size()+1));if(fs)q.memory.copy_in(fs,std::span(reinterpret_cast<const std::uint8_t*>(filesystem.c_str()),filesystem.size()+1));
        if(serial)q.memory.store(serial,number,32);if(length)q.memory.store(length,max_component,32);if(flags)q.memory.store(flags,attributes,32);return 1;
    });
    install_shell_compat(p);
    kernel(p,"lstrlenA",1,[](auto& q){const auto at=arg(q,0);return at?q.memory.c_string_length(at):0u;});
    kernel(p,"lstrlenW",1,[](auto& q){const auto at=arg(q,0);return at?U32(q.read_wstring(at).size()):0u;});
#ifdef _WIN32
    kernel(p,"GetDateFormatA",6,[](auto& q){return format_local_date_time<char>(q,::GetDateFormatA);});
    kernel(p,"GetDateFormatW",6,[](auto& q){return format_local_date_time<wchar_t>(q,::GetDateFormatW);});
    kernel(p,"GetTimeFormatA",6,[](auto& q){return format_local_date_time<char>(q,::GetTimeFormatA);});
    kernel(p,"GetTimeFormatW",6,[](auto& q){return format_local_date_time<wchar_t>(q,::GetTimeFormatW);});
    kernel(p,"GetUserDefaultUILanguage",0,[](auto&){return U32(::GetUserDefaultUILanguage());});
    for(bool unicode:{false,true}) {
        kernel(p,unicode?"lstrcmpW":"lstrcmpA",2,[unicode](auto& q){return compare_legacy_strings(q,unicode,false);});
        kernel(p,unicode?"lstrcmpiW":"lstrcmpiA",2,[unicode](auto& q){return compare_legacy_strings(q,unicode,true);});
    }
#endif
    for(bool unicode:{false,true})kernel(p,unicode?"CompareStringW":"CompareStringA",6,[unicode](auto& q){
        const auto locale=arg(q,0),flags=arg(q,1),one=arg(q,2),two=arg(q,4);const auto n1=std::bit_cast<std::int32_t>(arg(q,3)),n2=std::bit_cast<std::int32_t>(arg(q,5));
        if(n1>(1<<20) || n2>(1<<20)){q.set_error(87);return 0u;}
#ifdef _WIN32
        int result{};
        if(unicode){auto a=n1<0?q.read_wstring(one):n1?wide(q,one,n1):std::u16string();auto b=n2<0?q.read_wstring(two):n2?wide(q,two,n2):std::u16string();result=::CompareStringW(locale,flags,reinterpret_cast<const wchar_t*>(a.c_str()),n1,reinterpret_cast<const wchar_t*>(b.c_str()),n2);}
        else {auto fetch=[&](U32 pointer,int count){if(count<0)return q.read_string(pointer);if(!count)return std::string();const auto bytes=narrow(q,pointer,count);return std::string(bytes.begin(),bytes.end());};auto a=fetch(one,n1),b=fetch(two,n2);result=::CompareStringA(locale,flags,a.c_str(),n1,b.c_str(),n2);}
        if(!result)q.set_error(::GetLastError());return U32(result);
#else
        (void)unicode;(void)locale;(void)flags;(void)one;(void)two;(void)n1;(void)n2;
        throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable Windows collation is not implemented; use the Windows host backend");return 0u;
#endif
    });
    kernel(p,"PeekNamedPipe",6,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0;}
        auto buffer=arg(q,1),size=arg(q,2),read=arg(q,3),available=arg(q,4),left=arg(q,5);if(size>64u*1024*1024){q.set_error(87);return 0;}
        for(auto out:{read,available,left})if(out)q.memory.check(out,4,Memory::Write);if(buffer && size)q.memory.check(buffer,size,Memory::Write);
        U32 nread{},nbytes{},nleft{};std::vector<std::uint8_t> bytes(buffer?size:0);
#ifdef _WIN32
        DWORD nr{},nb{},nl{};if(!::PeekNamedPipe(file_handle(it->second),buffer?bytes.data():nullptr,size,&nr,&nb,&nl)){q.set_error(::GetLastError());return 0;}nread=nr;nbytes=nb;nleft=nl;
#else
        if(it->second.type!=3){q.set_error(1);return 0;}
        if(buffer && size)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable pipe data peeking is not implemented");int count{};if(::ioctl(fileno(it->second.stream.get()),FIONREAD,&count)){q.set_error(file_error(errno));return 0;}nbytes=U32(std::max(count,0));
#endif
        if(buffer && nread)q.memory.copy_in(buffer,std::span(bytes.data(),nread));if(read)q.memory.store(read,nread,32);if(available)q.memory.store(available,nbytes,32);if(left)q.memory.store(left,nleft,32);return 1;
    });
    kernel(p,"FormatMessageA",7,[](auto& q){const auto flags=arg(q,0),source=arg(q,1),message=arg(q,2),language=arg(q,3),out=arg(q,4),capacity=arg(q,5),arguments=arg(q,6);
        if(arguments || (flags&0x800u) || (flags&0x2000u))throw GuestFault(FaultKind::unsupported,q.cpu.eip,"FormatMessage argument arrays/module resources require explicit marshalling");
        if(capacity>64u*1024*1024){q.set_error(87);return 0u;}
        std::string text,input;if(flags&0x400u)input=q.read_string(source);
        if(!(flags&0x200u) && ((flags&0x1000u) || input.find('%')!=std::string::npos))throw GuestFault(FaultKind::unsupported,q.cpu.eip,"FormatMessage insert expansion requires explicitly marshalled arguments");
#ifdef _WIN32
        char* native{};const auto result=::FormatMessageA(flags|0x100u,(flags&0x400u)?input.c_str():nullptr,message,language,reinterpret_cast<char*>(&native),0,nullptr);
        if(!result){q.set_error(::GetLastError());return 0u;}text.assign(native,result);::LocalFree(native);
#else
        (void)message;(void)language;
        if((flags&~0x700u) || !(flags&0x400u) || input.find('%')!=std::string::npos)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable FormatMessage supports plain FROM_STRING only; native Windows formats system messages");text=input;
#endif
        if(flags&0x100u) {
            q.memory.check(out,4,Memory::Write);
            const auto size=std::max<std::size_t>(capacity,text.size()+1);
            if(size>legacy_max_size){q.set_error(8);return 0u;}
            const auto at=allocate_legacy_block(q,0,U32(size));
            if(!at)return 0u;
            q.memory.copy_in(at,std::span(reinterpret_cast<const std::uint8_t*>(text.c_str()),text.size()+1));
            q.memory.store(out,at,32);
        }
        else {if(capacity<=text.size()){q.set_error(122);return 0u;}q.memory.copy_in(out,std::span(reinterpret_cast<const std::uint8_t*>(text.c_str()),text.size()+1));}
        return U32(text.size());
    });
    // A debugger-visible diagnostic is real output, not a substitute for UI.
    kernel(p,"OutputDebugStringA",1,[](auto& q){auto text=q.read_string(arg(q,0));std::fwrite(text.data(),1,text.size(),stderr);return 0;});
#ifdef _WIN32
    install_profile_apis<char>(p);
    install_profile_apis<wchar_t>(p);
#endif
    install_process_inspection(p);
    install_crt_streams(p);
#ifdef _WIN32
    install_crt_descriptor_apis(p);
#endif
    crt_calendar::install(p);
#ifdef _WIN32
    crt_calendar::install_local(p);
#endif
    install_crt_error_apis(p);
    const auto add_print_buffer = [&](const char* name,unsigned arguments,CrtPrintBuffer mode,bool list) {
        p.register_api("msvcr80.dll",name,arguments,[mode,list](auto& q) {
            return crt_print_buffer(q,mode,list);
        },true);
    };
    add_print_buffer("vsprintf",3,CrtPrintBuffer::unbounded,true);
    add_print_buffer("_snprintf",3,CrtPrintBuffer::legacy_limit,false);
    add_print_buffer("_vsnprintf",4,CrtPrintBuffer::legacy_limit,true);
    add_print_buffer("sprintf_s",3,CrtPrintBuffer::secure,false);
    add_print_buffer("vsprintf_s",4,CrtPrintBuffer::secure,true);
    add_print_buffer("_snprintf_s",4,CrtPrintBuffer::secure_limit,false);
    add_print_buffer("_vsnprintf_s",5,CrtPrintBuffer::secure_limit,true);
    const auto add_wide_print_buffer = [&](const char* name,unsigned arguments,CrtPrintBuffer mode,bool list) {
        p.register_api("msvcr80.dll",name,arguments,[mode,list](auto& q) {
            return crt_print_buffer<true>(q,mode,list);
        },true);
    };
    add_wide_print_buffer("_snwprintf",3,CrtPrintBuffer::legacy_limit,false);
    add_wide_print_buffer("_vsnwprintf",4,CrtPrintBuffer::legacy_limit,true);
    add_wide_print_buffer("_snwprintf_s",4,CrtPrintBuffer::secure_limit,false);
    add_wide_print_buffer("_vsnwprintf_s",5,CrtPrintBuffer::secure_limit,true);
#ifdef _WIN32
    p.register_api("msvcr80.dll","sscanf",2,[](auto& q){return vc80_scan::run(q,false,false);},true);
    p.register_api("msvcr80.dll","swscanf",2,[](auto& q){return vc80_scan::run(q,true,false);},true);
    p.register_api("msvcr80.dll","fscanf",2,[](auto& q){return vc80_scan::run(q,false,true);},true);
#endif
    p.register_api("msvcr80.dll","printf",1,[](auto& q){return crt_print_stream(q,true,false);},true);
    p.register_api("msvcr80.dll","vprintf",2,[](auto& q){return crt_print_stream(q,true,true);},true);
    p.register_api("msvcr80.dll","fprintf",2,[](auto& q){return crt_print_stream(q,false,false);},true);
    p.register_api("msvcr80.dll","vfprintf",3,[](auto& q){return crt_print_stream(q,false,true);},true);
    constexpr std::array formats{
        std::pair{"_ito", CrtFormatNumber::signed32}, std::pair{"_lto", CrtFormatNumber::signed32},
        std::pair{"_ulto", CrtFormatNumber::unsigned32}, std::pair{"_i64to", CrtFormatNumber::signed64},
        std::pair{"_ui64to", CrtFormatNumber::unsigned64},
    };
    for (const auto& [stem, type] : formats) {
        const unsigned scalar_words =
            (type == CrtFormatNumber::signed64 || type == CrtFormatNumber::unsigned64) ? 2 : 1;
        for (const bool wide : {false, true}) {
            const auto name = std::string(stem) + (wide ? 'w' : 'a');
            p.register_api("msvcr80.dll", name, scalar_words + 2, [type, wide](auto& q) {
                return crt_format_integer(q, type, wide, false);
            }, true);
            p.register_api("msvcr80.dll", name + "_s", scalar_words + 3, [type, wide](auto& q) {
                return crt_format_integer(q, type, wide, true);
            }, true);
        }
    }
    const auto add_ci = [&](const char* symbol, CrtMath operation) {
        p.register_api("msvcr80.dll", symbol, 0, [operation](auto& q) {
            return crt_ci_math(q, operation);
        }, true);
    };
    p.register_api("msvcr80.dll","ceil",2,[](auto& q){return crt_round(q,CrtRound::ceil);},true);
    p.register_api("msvcr80.dll","floor",2,[](auto& q){return crt_round(q,CrtRound::floor);},true);
    p.register_api("msvcr80.dll","modf",3,[](auto& q){return crt_round(q,CrtRound::split);},true);
    p.register_api("msvcr80.dll","rand",0,[](auto& q){
        auto& seed=q.guest_thread_settings(guest_thread_handle)->crt_rand_seed;
        seed=seed*214013u+2531011u;
        return (seed>>16)&0x7fffu;
    },true);
    p.register_api("msvcr80.dll","srand",1,[](auto& q){
        q.guest_thread_settings(guest_thread_handle)->crt_rand_seed=arg(q,0);
        return 0u;
    },true);
    add_ci("_CIsin", CrtMath::sin);
    add_ci("_CIacos", CrtMath::acos);
    add_ci("_CIasin", CrtMath::asin);
    add_ci("_CIatan", CrtMath::atan);
    add_ci("_CIatan2", CrtMath::atan2);
    add_ci("_CIcos", CrtMath::cos);
    add_ci("_CIexp", CrtMath::exp);
    add_ci("_CIfmod", CrtMath::fmod);
    add_ci("_CIlog", CrtMath::log);
    add_ci("_CIlog10", CrtMath::log10);
    add_ci("_CIpow", CrtMath::pow);
    add_ci("_CIsqrt", CrtMath::sqrt);
    add_ci("_CItan", CrtMath::tan);
}
}
