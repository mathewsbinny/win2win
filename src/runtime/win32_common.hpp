#pragma once

#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace wr {

using ApiFunction=std::function<U32(Process&)>;

inline U32 arg(Process& process,unsigned index){return process.argument(index);}

inline void kernel(Process& process,const std::string& name,unsigned arguments,ApiFunction function) {
    process.register_api("kernel32.dll",name,arguments,std::move(function));
}

inline void zero(Memory& memory,U32 pointer,std::size_t count){memory.fill(pointer,count,0);}

inline constexpr U32 guest_process_handle = 0xffffffffu;
inline constexpr U32 guest_thread_handle = 0xfffffffeu;
inline constexpr U32 guest_process_id = Process::guest_process_id;
inline constexpr U32 inherit_flag = 1;
// The existing compatibility profile represents Windows 2000 Workstation.
inline constexpr std::array<U32,8> guest_version{0,5,2195,2,0,0,0,1};
inline constexpr U32 process_all_access = 0x001fffffu, process_terminate = 0x0001u,
    process_vm_read = 0x0010u, process_dup_handle = 0x0040u,
    process_set_information = 0x0200u, process_query = 0x0400u,
    process_query_limited = 0x1000u;

inline std::uint64_t read_u64(Memory& memory,U32 address) {
    std::uint64_t value{};
    memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value),sizeof(value)));
    return value;
}

inline void write_u64(Memory& memory,U32 address,std::uint64_t value) {
    memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&value),sizeof(value)));
}

std::string environment_narrow(std::u16string_view text,unsigned code_page);
std::u16string guest_file_text(Process& process,U32 pointer,bool unicode);

inline constexpr U32 guest_heap_max_block_size = 128u * 1024 * 1024;
U32 heap_create(Process& p,U32 flags,U32 initial,U32 maximum);
U32 owned_allocation(Process& p,U32 size);
U32 heap_allocate(Process& p,U32 heap,U32 flags,U32 size);
U32 heap_free(Process& p,U32 heap,U32 flags,U32 pointer);
U32 heap_reallocate(Process& p,U32 heap,U32 flags,U32 pointer,U32 size);

inline constexpr std::u16string_view guest_working_directory=u"C:\\Win2Win";
inline constexpr std::u16string_view guest_windows_directory=u"C:\\Win2Win\\Windows";

template<class Char>
inline U32 copy_path_result(Process& process,std::basic_string_view<Char> path,U32 output,U32 capacity,U32 filepart=0) {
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

inline U32 crt_string_address(U32 base, std::uint64_t offset) {
    if (offset > std::numeric_limits<U32>::max() - base)
        throw GuestFault(FaultKind::memory, base, "CRT string address wraps");
    return base + U32(offset);
}

inline std::optional<U32> guest_process_access(Process& process,U32 handle) {
    if(handle==guest_process_handle)return process_all_access;
    const auto& handles=process.state().process_aliases;
    const auto found=handles.find(handle);
    return found==handles.end()?std::nullopt:std::optional<U32>(found->second);
}

inline bool require_process_access(Process& process,U32 handle,U32 requested,bool any=false) {
    const auto granted=guest_process_access(process,handle);
    if(!granted){process.set_error(6);return false;}
    if(any?!(requested&*granted):(requested&*granted)!=requested){process.set_error(5);return false;}
    return true;
}

inline constexpr std::array<char16_t,32> cp1252={0x20ac,0x0081,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,0x02c6,0x2030,0x0160,0x2039,0x0152,0x008d,0x017d,0x008f,0x0090,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,0x02dc,0x2122,0x0161,0x203a,0x0153,0x009d,0x017e,0x0178};

inline std::u16string guest_ansi_to_wide(std::string_view ansi) {
    std::u16string text;text.reserve(ansi.size());
    for(unsigned char byte:ansi)text.push_back(byte>=128 && byte<160?cp1252[byte-128]:char16_t(byte));
    return text;
}

inline std::u16string guest_text(Process& process,U32 pointer,bool unicode,std::size_t maximum=32768) {
    if(unicode)return process.read_wstring(pointer,maximum);
    return guest_ansi_to_wide(process.read_string(pointer,maximum));
}

inline U32 file_error(int value) {
    switch(value){case ENOENT:return 2;case ENOTDIR:return 3;case EACCES:case EPERM:return 5;case EBADF:return 6;
    case ENOMEM:case EMFILE:case ENFILE:return 8;case EEXIST:return 80;case ENOSPC:return 112;case EINVAL:return 87;case EPIPE:return 109;default:return 31;}
}

inline bool is_under_root(const std::filesystem::path& path,const std::filesystem::path& root) {
    if(root.empty())return false;
    const auto canonical_root=std::filesystem::weakly_canonical(root);
    const auto canonical_path=std::filesystem::weakly_canonical(path);
    auto r=canonical_root.begin(),p=canonical_path.begin();
    for(;r!=canonical_root.end();++r,++p)
        if(p==canonical_path.end() || *p!=*r)return false;
    return true;
}

inline bool is_guest_root_path(const Process& process,const std::filesystem::path& path) {
    const auto canonical_path=std::filesystem::weakly_canonical(path);
    return canonical_path==std::filesystem::weakly_canonical(process.options.data_root) ||
        (!process.options.profile_root.empty() &&
         canonical_path==std::filesystem::weakly_canonical(process.options.profile_root));
}

inline bool guest_path_writable(const Process& process,const std::filesystem::path& path) {
    if(process.options.allow_file_write)return true;
    return !process.options.profile_root.empty() && is_under_root(path,process.options.profile_root);
}

inline std::filesystem::path resolve_guest_path(Process& process,std::u16string local,bool drive_root=false) {
    std::replace(local.begin(),local.end(),u'\\',u'/');
    if(local.starts_with(u'/') && !local.starts_with(u"//")) {
        local.insert(0,u"C:");drive_root=true;
    }
    auto folded=local;for(auto& ch:folded)if(ch>=u'A' && ch<=u'Z')ch=char16_t(ch+(u'a'-u'A'));
    constexpr std::u16string_view guest_root=u"c:/win2win";
    constexpr std::u16string_view guest_root_prefix=u"c:/win2win/";
    bool in_guest_root=false;
    if(folded==guest_root || folded==guest_root_prefix){local=u".";in_guest_root=true;}
    else if(folded.starts_with(guest_root_prefix)){local.erase(0,guest_root_prefix.size());in_guest_root=true;}
    else if(drive_root && (folded==u"c:" || folded==u"c:/"))local=u".";
    else if(drive_root && folded.starts_with(u"c:/"))local.erase(0,3);
    if(local.empty() || local.find(u':')!=std::u16string::npos || local.starts_with(u'/'))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"absolute guest paths are not enabled");
    auto rel_folded=local;for(auto& ch:rel_folded)if(ch>=u'A' && ch<=u'Z')ch=char16_t(ch+(u'a'-u'A'));
    const bool use_profile=!process.options.profile_root.empty() && in_guest_root &&
        (rel_folded==u"users" || rel_folded.starts_with(u"users/") ||
         rel_folded==u"programdata" || rel_folded.starts_with(u"programdata/"));
    const auto& base_root=use_profile?process.options.profile_root:process.options.data_root;
    auto result=std::filesystem::weakly_canonical(base_root/std::filesystem::path(local));
    if(!is_under_root(result,base_root))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"guest path escapes configured data root");
    return result;
}

inline std::filesystem::path guest_path(Process& process,U32 pointer,bool unicode=false) {
    return resolve_guest_path(process,guest_text(process,pointer,unicode,32768));
}

inline std::filesystem::path guest_file_path(Process& process,U32 pointer,bool unicode=false) {
    return resolve_guest_path(process,guest_file_text(process,pointer,unicode));
}

// Opt-in dev-only helper: when WIN2WIN_SKIP_INTRO_MOVIES=1 is set, hide
// unskippable intro movie files so iterative testing can reach gameplay faster
// while preserving unmodified Bink playback by default.
inline bool skip_intro_movie_path(const std::filesystem::path& path) {
    static const bool enabled=[] {
        const char* value=std::getenv("WIN2WIN_SKIP_INTRO_MOVIES");
        return value && value[0]=='1' && value[1]=='\0';
    }();
    if(!enabled)return false;
    auto leaf=path.filename().string();
    for(auto& c:leaf)c=char(std::tolower(static_cast<unsigned char>(c)));
    return leaf=="ea_logo_hd.res" || leaf=="dolby_hd.res";
}

}
