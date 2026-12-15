#include "guest_path.hpp"
#include "file_overlap.hpp"
#include "win32_files.hpp"
#include "win32_sync.hpp"
#include "win32_threads.hpp"
#include "win32_crt.hpp"
#include "win32_common.hpp"
#include "stream_hglobal.hpp"
#include <utility>
#include <type_traits>
#include "win2win/process.hpp"
#include "win2win/sse.hpp"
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
    if(!guest_path_writable(process,it->second.path) || !it->second.owned || !it->second.write){process.set_error(5);return 0;}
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
} // namespace

U32 host_stream_type(std::FILE* file) {
#ifdef _WIN32
    return ::GetFileType(reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(file))));
#else
    struct stat st{};if(fstat(fileno(file),&st))return 0;
    if(S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))return 3;
    return S_ISCHR(st.st_mode)?2u:1u;
#endif
}

U32 heap_create(Process& p,U32 flags,U32 initial,U32 maximum) {
    if(flags&~0x00000001u || (maximum && initial>maximum)){p.set_error(87);return 0;}
    // Heap layout is guest-owned, but the documented page-rounded maximum is
    // an upper bound for both in-place and moving reallocations.
    const auto rounded=(std::uint64_t(maximum)+4095u)&~std::uint64_t(4095u);
    if(rounded>0xffffffffu){p.set_error(8);return 0;}
    const auto id=p.state().next_heap;p.state().next_heap+=16;p.state().heaps[id]=Win32State::Heap{U32(rounded),{},{},{},{}};return id;
}
namespace {
constexpr U32 kHeapMaxSlabBlock=16384u;
std::optional<std::uint8_t> heap_bucket_for(U32 size) noexcept {
    if(size>kHeapMaxSlabBlock)return std::nullopt;
    const U32 req=std::max(size,1u);
    for(std::uint8_t b=0;b<11u;++b)if(Win32State::Heap::slot_size(b)>=req)return b;
    return std::nullopt;
}
U32 heap_slab_alloc(Process& p,Win32State::Heap& h,std::uint8_t bucket) {
    auto& fl=h.free_lists[bucket];
    if(fl.empty()) {
        const U32 slab=owned_allocation(p,Win32State::Heap::slab_size);
        if(!slab)return 0u;
        h.slabs.push_back(slab);
        const U32 stride=Win32State::Heap::slot_size(bucket);
        const U32 count=Win32State::Heap::slab_size/stride;
        fl.reserve(count);
        for(U32 i=count;i>0;--i)fl.push_back(slab+(i-1u)*stride);
    }
    const U32 ptr=fl.back();
    fl.pop_back();
    return ptr;
}
}
U32 owned_allocation(Process& p,U32 size) {
    const auto pointer=p.virtual_alloc(0,std::max(size,1u),0x3000,0x04);
    // This reservation belongs to an API allocator, not the guest VirtualAlloc
    // caller. Only the corresponding Heap/Global/Local free may release it.
    if(pointer)p.state().virtual_reservations.erase(pointer);
    return pointer;
}
U32 heap_allocate(Process& p,U32 heap,U32 flags,U32 size) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~9u){p.set_error(87);return 0;}
    if(size>guest_heap_max_block_size){p.set_error(8);return 0;}
    if(const auto maximum=it->second.maximum) {
        std::uint64_t total=size;
        for(const auto& [at,n]:it->second.blocks){(void)at;total+=n;}
        if(total>maximum){p.set_error(8);return 0;}
    }
    if(p.options.play_mode || it->second.blocks.size()>=256u) {
        if(const auto b=heap_bucket_for(size)) {
            const auto pointer=heap_slab_alloc(p,it->second,*b);
            if(!pointer)return 0;
            if((flags&8u) && size)zero(p.memory,pointer,size);
            it->second.blocks[pointer]=size;
            it->second.block_buckets[pointer]=*b;
            return pointer;
        }
    }
    const auto pointer=owned_allocation(p,size);if(pointer)it->second.blocks[pointer]=size;return pointer;
}
U32 heap_free(Process& p,U32 heap,U32 flags,U32 pointer) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~1u){p.set_error(87);return 0;}
    if(!pointer)return 1;auto block=it->second.blocks.find(pointer);if(block==it->second.blocks.end()){p.set_error(87);return 0;}
    if(const auto bit=it->second.block_buckets.find(pointer); bit!=it->second.block_buckets.end()) {
        it->second.free_lists[bit->second].push_back(pointer);
        it->second.block_buckets.erase(bit);
    } else {
        p.memory.release(pointer);
    }
    it->second.blocks.erase(block);return 1;
}
U32 heap_reallocate(Process& p,U32 heap,U32 flags,U32 pointer,U32 size) {
    auto it=p.state().heaps.find(heap);if(it==p.state().heaps.end() || flags&~0x19u){p.set_error(87);return 0;}
    auto block=it->second.blocks.find(pointer);if(block==it->second.blocks.end()){p.set_error(87);return 0;}
    const auto prior=block->second;
    const auto old_bit=it->second.block_buckets.find(pointer);
    const bool old_is_slab=(old_bit!=it->second.block_buckets.end());
    const auto capacity=old_is_slab?Win32State::Heap::slot_size(old_bit->second):p.memory.allocation(pointer).size;
    // Check the budget before the in-place shortcut as well as before a move.
    // Failure must preserve the original allocation, bytes and requested size.
    if(size>guest_heap_max_block_size){p.set_error(8);return 0;}
    if(const auto maximum=it->second.maximum) {
        std::uint64_t total=size;
        for(const auto& [at,n]:it->second.blocks)if(at!=pointer)total+=n;
        if(total>maximum){p.set_error(8);return 0;}
    }
    if(size<=capacity){if((flags&8u) && size>prior)zero(p.memory,pointer+prior,size-prior);block->second=size;return pointer;}
    if(flags&0x10){p.set_error(8);return 0;}
    const auto new_b=(p.options.play_mode || it->second.blocks.size()>=256u)?heap_bucket_for(size):std::nullopt;
    const auto replacement=new_b?heap_slab_alloc(p,it->second,*new_b):owned_allocation(p,size);
    if(!replacement)return 0;
    try {
        p.memory.move_bytes(replacement,pointer,std::min(prior,size));
        if((flags&8u) && size>prior)zero(p.memory,replacement+prior,size-prior);
        if(old_is_slab) {
            it->second.free_lists[old_bit->second].push_back(pointer);
            it->second.block_buckets.erase(old_bit);
        } else {
            p.memory.release(pointer);
        }
    } catch(...) {
        if(new_b)it->second.free_lists[*new_b].push_back(replacement);
        else p.memory.release(replacement);
        throw;
    }
    it->second.blocks.erase(pointer);
    it->second.blocks[replacement]=size;
    if(new_b)it->second.block_buckets[replacement]=*new_b;
    return replacement;
}

namespace {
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

std::vector<std::uint8_t> narrow(Process& p,U32 pointer,int count) {
    if(count==-1){auto s=p.read_string(pointer);s.push_back(0);return {s.begin(),s.end()};}
    if(count<=0 || count>1<<20)throw std::runtime_error("invalid conversion length");std::vector<std::uint8_t> result(std::size_t(count),0);p.memory.copy_out(pointer,result);return result;
}
std::u16string wide(Process& p,U32 pointer,int count) {
    if(count==-1){auto s=p.read_wstring(pointer);s.push_back(0);return s;}
    if(count<=0 || count>1<<20)throw std::runtime_error("invalid conversion length");std::u16string result(std::size_t(count),u'\0');
    p.memory.check(pointer,std::size_t(count)*2,Memory::Read);for(int n=0;n<count;++n)result[std::size_t(n)]=char16_t(p.memory.load(pointer+U32(n*2),16));return result;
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

} // namespace

namespace {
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
}

std::u16string guest_file_text(Process& process,U32 pointer,bool unicode) {
    if (unicode) return process.read_wstring(pointer,32768);
    const auto bytes=process.read_string(pointer,32768);
    if (process.state().file_apis_ansi) return guest_ansi_to_wide(bytes);
    std::u16string text;
    text.reserve(bytes.size());
    for (unsigned char byte:bytes) text.push_back(byte<128 ? char16_t(byte) : cp437[byte-128]);
    return text;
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

namespace {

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
    auto name=pointer?guest_file_text(p,pointer,unicode):std::u16string(u"win.ini");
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
    const auto path=profile_path(p,arg(p,3),unicode);
    if(!guest_path_writable(p,path)){p.set_error(ERROR_ACCESS_DENIED);return 0;}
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


U32 copy_guest_path(Process& process,std::u16string_view path,bool unicode,U32 output,U32 capacity,U32 filepart=0) {
    if(unicode)return copy_path_result(process,path,output,capacity,filepart);
    const auto ansi=environment_narrow(path,1252);
    return copy_path_result(process,std::string_view(ansi),output,capacity,filepart);
}

std::u16string guest_absolute_path(const Process& process,const std::filesystem::path& path) {
    auto name=std::u16string(guest_working_directory);
    const auto& root=(!process.options.profile_root.empty() && is_under_root(path,process.options.profile_root))
        ? process.options.profile_root : process.options.data_root;
    auto relative=path.lexically_relative(root).generic_u16string();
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
    auto filename=guest_file_text(process,input,unicode);
    if(filename.empty()){process.set_error(2);return 0;}
    std::replace(filename.begin(),filename.end(),u'/',u'\\');
    const auto slash=filename.find_last_of(u'\\');
    const auto leaf=slash==filename.npos?0:slash+1;
    if(extension && filename.find(u'.',leaf)==filename.npos)
        filename+=guest_file_text(process,extension,unicode);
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
        match=in_path_list(guest_file_text(process,paths,unicode));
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
    p.memory.check(dest,output.size()*2,Memory::Write);
    for(std::size_t index=0;index<output.size();++index)
        p.memory.store(dest+U32(index*2),U32(output[index]),16);
    return U32(output.size());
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
U32 map_string(Process& p,bool unicode,std::optional<U32> locale_override={}) {
    const auto requested_locale=locale_override.value_or(arg(p,0));
    const auto locale=(requested_locale==0x400 || requested_locale==0x800)?0x409u:requested_locale;
    const auto flags=arg(p,1),source=arg(p,2),raw_count=arg(p,3),dest=arg(p,4),capacity=arg(p,5);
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
U32 map_string_ex(Process& p) {
    constexpr U32 sort_key_flag = 0x400;
    constexpr U32 hash_flag = 0x40000;
    constexpr U32 sort_handle_flag = 0x20000000;
    const auto locale_address=arg(p,0),flags=arg(p,1),source=arg(p,2),destination=arg(p,4);
    const auto source_count=std::bit_cast<std::int32_t>(arg(p,3));
    const auto capacity=std::bit_cast<std::int32_t>(arg(p,5));
    const auto version_address=arg(p,6),reserved=arg(p,7),sort_handle=arg(p,8);
    if (sort_handle || (flags&sort_handle_flag))
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"LCMapStringEx sort handles are unsupported");
    constexpr U32 case_flags = 0x300;
    const bool in_place = capacity && source == destination;
    const bool case_mapping = (flags&case_flags) && !(flags&(sort_key_flag|hash_flag));
    if (reserved || !source || !source_count || capacity<0 || (capacity && !destination) ||
        (in_place && !case_mapping)) {
        p.set_error(87);
        return 0;
    }
    const auto locale=locale_address?p.read_wstring(locale_address):std::u16string(u"en-US");
#ifdef _WIN32
    static_assert(sizeof(wchar_t)==2 && sizeof(NLSVERSIONINFOEX)==32);
    const auto text=wide(p,source,source_count<0?-1:source_count);
    const auto* locale_name=locale==u"!x-sys-default-locale"?L"en-US":reinterpret_cast<const wchar_t*>(locale.c_str());
    NLSVERSIONINFOEX version{};
    if (version_address) {
        const auto size=p.memory.load(version_address,32);
        if (size!=12 && size!=sizeof(version)) {
            p.set_error(87);
            return 0;
        }
        p.memory.copy_out(version_address,{reinterpret_cast<std::uint8_t*>(&version),size});
    }
    const auto map=[&](wchar_t* output,int length) {
        const auto host_error=::GetLastError();
        ::SetLastError(p.last_error);
        const auto count=::LCMapStringEx(locale_name,flags,reinterpret_cast<const wchar_t*>(text.data()),
            source_count<0?-1:source_count,output,length,
            version_address?reinterpret_cast<LPNLSVERSIONINFO>(&version):nullptr,nullptr,0);
        const auto guest_error=::GetLastError();
        ::SetLastError(host_error);
        return std::pair{count,guest_error};
    };
    if (flags&hash_flag) {
        // Hash mode returns the hash itself and has a fixed four-byte output.
        if (capacity!=4) {
            p.set_error(87);
            return 0;
        }
        std::array<wchar_t,2> output{wchar_t(0xffff),wchar_t(0xffff)};
        const auto [hash,error]=map(output.data(),capacity);
        p.set_error(error);
        if (hash || (output[0]==0 && output[1]==0))
            p.memory.copy_in(destination,{reinterpret_cast<const std::uint8_t*>(output.data()),4});
        return U32(hash);
    }
    const auto [required,query_error]=map(nullptr,0);
    if (!required || !capacity) {
        p.set_error(query_error);
        return U32(required);
    }
    if (capacity<required) {
        p.set_error(122);
        return 0;
    }
    const auto byte_units=(flags&sort_key_flag)!=0;
    std::vector<wchar_t> output(byte_units?(std::size_t(required)+1)/2:std::size_t(required));
    const auto [written,error]=map(output.data(),required);
    p.set_error(error);
    if (written) p.memory.copy_in(destination,{reinterpret_cast<const std::uint8_t*>(output.data()),
        std::size_t(written)*(byte_units?1:sizeof(wchar_t))});
    return U32(written);
#else
    if (version_address || !(locale.empty() || locale==u"en-US" || locale==u"en-us" || locale==u"!x-sys-default-locale"))
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable LCMapStringEx locale or version information is unsupported");
    return map_string(p,true,locale.empty()?0x7fu:0x409u);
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
}
namespace {
#include "guest_seh.hpp"
#include "user32_wsprintf.hpp"

constexpr U32 duplicate_close_source=1,duplicate_same_access=2;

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
    {
        std::unique_lock flk(state.files_mu);
        if(const auto file=state.files.find(handle);file!=state.files.end()) {
            auto stream=file->second.stream;
            state.files.erase(file);
            flk.unlock();
            retire_file_io(process,stream);
            closed_file=true;
        }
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
        std::unique_lock flk(state.files_mu);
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

Win32State::~Win32State() {
    release_timer_periods(*this);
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

#include "dbghelp_compat.hpp"
#include "guest_minidump.hpp"
#include "dbghelp_stackwalk.hpp"



void install_nls_extension_apis(Process& p) {
    kernel(p,"LCMapStringEx",9,map_string_ex);
}

void install_win32(Process& p) {
    install_dbghelp(p);
    p.register_api("dbghelp.dll","MiniDumpWriteDump",7,write_guest_minidump);
    p.register_api("dbghelp.dll","StackWalk64",9,guest_stackwalk);
#ifdef _WIN32
    common_dialog::install(p);
#endif
    p.state().command_line=p.put_string(p.options.command_line);
    install_crt_apis(p);
#ifdef _WIN32
    p.register_api("user32.dll","wsprintfA",2,user32_wsprintf_ansi,true);
#endif
    kernel(p,"GetLastError",0,[](auto& q){return q.cpu.fs_valid?q.memory.load(q.cpu.fs_base+0x34,32):q.last_error;});kernel(p,"SetLastError",1,[](auto& q){q.set_error(arg(q,0));return 0;});
    kernel(p,"ExitProcess",1,[](auto& q){q.exit(arg(q,0));return 0;});
    install_thread_process_apis(p);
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
    kernel(p,"HeapDestroy",1,[](auto& q){const auto heap=arg(q,0);auto it=q.state().heaps.find(heap);if(it==q.state().heaps.end() || heap==q.state().process_heap){q.set_error(6);return 0;}for(auto& [at,size]:it->second.blocks){(void)size;if(!it->second.block_buckets.contains(at))q.memory.release(at);}for(const auto slab:it->second.slabs)q.memory.release(slab);q.state().heaps.erase(it);return 1;});
    for(bool local:{false,true}) {
        kernel(p,local?"LocalAlloc":"GlobalAlloc",2,[local](auto& q){return allocate_legacy_block(q,arg(q,0),arg(q,1),!local);});
        kernel(p,local?"LocalFree":"GlobalFree",1,[](auto& q){return free_legacy_block(q,arg(q,0));});
        kernel(p,local?"LocalLock":"GlobalLock",1,lock_legacy_block);
        kernel(p,local?"LocalUnlock":"GlobalUnlock",1,[local](auto& q){return unlock_legacy_block(q,local);});
        kernel(p,local?"LocalSize":"GlobalSize",1,[](auto& q){return query_legacy_block(q,false);});
        kernel(p,local?"LocalFlags":"GlobalFlags",1,[](auto& q){return query_legacy_block(q,true);});
        kernel(p,local?"LocalReAlloc":"GlobalReAlloc",3,[local](auto& q){return reallocate_legacy_block(q,local,arg(q,0),arg(q,1),arg(q,2));});
    }
    install_sync_apis(p);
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
    kernel(p,"FindResourceA",3,[](auto& q){return find_image_resource(q,false);});
    kernel(p,"FindResourceW",3,[](auto& q){return find_image_resource(q,true);});
    kernel(p,"LoadResource",2,load_image_resource);
    kernel(p,"LockResource",1,[](auto& q){const auto handle=arg(q,0);return q.state().loaded_resource_addresses.contains(handle)?handle:0u;});
    kernel(p,"SizeofResource",2,[](auto& q){const auto* resource=image_resource_from_handle(q);return resource?resource->size:0u;});
    kernel(p,"GetStartupInfoA",1,get_guest_startup_info);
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
    kernel(p,"SystemTimeToFileTime",2,system_time_to_filetime);
    kernel(p,"DosDateTimeToFileTime",3,dos_time_to_filetime);
    kernel(p,"FileTimeToDosDateTime",3,filetime_to_dos_time);
    // Only explicit file handles cross the ABI; a FILE*/HANDLE is never exposed.
    auto add_file=[&](std::FILE* stream,bool rd,bool wr,U32 type){auto id=p.state().next_handle;p.state().next_handle+=16;p.state().files[id]={std::shared_ptr<std::FILE>(stream,[](std::FILE*){}),false,rd,wr,type};return id;};
    p.state().stdin_handle=add_file(stdin,true,false,host_stream_type(stdin));p.state().stdout_handle=add_file(stdout,false,true,host_stream_type(stdout));p.state().stderr_handle=add_file(stderr,false,true,host_stream_type(stderr));
    kernel(p,"GetStdHandle",1,[](auto& q){switch(arg(q,0)){case 0xfffffff6:return q.state().stdin_handle;case 0xfffffff5:return q.state().stdout_handle;case 0xfffffff4:return q.state().stderr_handle;default:q.set_error(87);return 0xffffffffu;}});
    kernel(p,"SetStdHandle",2,[](auto& q){auto at=arg(q,1);switch(arg(q,0)){case 0xfffffff6:q.state().stdin_handle=at;return 1;case 0xfffffff5:q.state().stdout_handle=at;return 1;case 0xfffffff4:q.state().stderr_handle=at;return 1;default:q.set_error(87);return 0;}});
    kernel(p,"GetFileType",1,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0u;}return it->second.type;});
    kernel(p,"SetHandleCount",1,[](auto& q){return arg(q,0);}); // obsolete Win32 API returns its input
    kernel(p,"CloseHandle",1,[](auto& q){return U32(close_handle(q,arg(q,0)));});
    kernel(p,"GetHandleInformation",2,get_handle_information);
    kernel(p,"SetHandleInformation",3,set_handle_information);
    kernel(p,"DuplicateHandle",7,duplicate_handle);
    kernel(p,"CreateNamedPipeA",8,create_named_pipe);
    kernel(p,"ConnectNamedPipe",2,connect_named_pipe);
    for(bool unicode:{false,true})kernel(p,unicode?"CreateFileW":"CreateFileA",7,[unicode](auto& q){
        auto name=guest_file_text(q,arg(q,0),unicode);
        if(is_local_pipe_path(name)) {
#ifdef _WIN32
            return open_local_pipe(q,name);
#else
            q.set_error(50);return 0xffffffffu;
#endif
        }
        const auto path=resolve_guest_path(q,std::move(name));
        if(skip_intro_movie_path(path)){q.set_error(2);return 0xffffffffu;}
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
        if((write || creation!=3) && !guest_path_writable(q,path)){q.set_error(5);return 0xffffffffu;}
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
        {
            std::unique_lock flk(q.state().files_mu);
            auto rc=(read && !write && !overlapped)?std::make_shared<Win32State::File::ReadCache>():std::shared_ptr<Win32State::File::ReadCache>{};
            q.state().files[id]={std::shared_ptr<std::FILE>(file,[](std::FILE* f){std::fclose(f);}),true,read,write,1,path,share,{},overlapped,std::move(rc)};
        }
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
    kernel(p,"SetEndOfFile",1,[](auto& q){auto it=q.state().files.find(arg(q,0));if(it==q.state().files.end()){q.set_error(6);return 0;}auto& f=it->second;if(!f.write || !guest_path_writable(q,f.path)){q.set_error(5);return 0;}
        if(f.pipe){q.set_error(1);return 0;}
        if(std::fflush(f.stream.get())){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::SetEndOfFile(file_handle(f))){q.set_error(::GetLastError());return 0;}
#else
        const auto position=::lseek(fileno(f.stream.get()),0,SEEK_CUR);if(position<0 || ::ftruncate(fileno(f.stream.get()),position)){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"FindFirstFileW":"FindFirstFileA",2,[unicode](auto& q){auto path=guest_file_path(q,arg(q,0),unicode);const auto out=arg(q,1);q.memory.check(out,find_data_size(unicode),Memory::Write);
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
    install_file_path_apis(p);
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
}
}
