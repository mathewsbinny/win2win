#pragma once

#include "win2win/process.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>

namespace wr {

using ApiFunction=std::function<U32(Process&)>;

inline U32 arg(Process& process,unsigned index){return process.argument(index);}

inline void kernel(Process& process,const std::string& name,unsigned arguments,ApiFunction function) {
    process.register_api("kernel32.dll",name,arguments,std::move(function));
}

inline void zero(Memory& memory,U32 pointer,std::size_t count){memory.fill(pointer,count,0);}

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

inline std::filesystem::path resolve_guest_path(Process& process,std::u16string local,bool drive_root=false) {
    std::replace(local.begin(),local.end(),u'\\',u'/');
    if(local.starts_with(u'/') && !local.starts_with(u"//")) {
        local.insert(0,u"C:");drive_root=true;
    }
    auto folded=local;for(auto& ch:folded)if(ch>=u'A' && ch<=u'Z')ch=char16_t(ch+(u'a'-u'A'));
    constexpr std::u16string_view guest_root=u"c:/win2win";
    constexpr std::u16string_view guest_root_prefix=u"c:/win2win/";
    if(folded==guest_root || folded==guest_root_prefix)local=u".";
    else if(folded.starts_with(guest_root_prefix))local.erase(0,guest_root_prefix.size());
    else if(drive_root && (folded==u"c:" || folded==u"c:/"))local=u".";
    else if(drive_root && folded.starts_with(u"c:/"))local.erase(0,3);
    if(local.empty() || local.find(u':')!=std::u16string::npos || local.starts_with(u'/'))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"absolute guest paths are not enabled");
    auto result=std::filesystem::weakly_canonical(process.options.data_root/std::filesystem::path(local));
    auto root=process.options.data_root.begin(),file=result.begin();
    for(;root!=process.options.data_root.end();++root,++file)
        if(file==result.end() || *file!=*root)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"guest path escapes configured data root");
    return result;
}

inline std::filesystem::path guest_path(Process& process,U32 pointer,bool unicode=false) {
    return resolve_guest_path(process,guest_text(process,pointer,unicode,32768));
}

}
