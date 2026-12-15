#include "win32_profiles.hpp"

#ifdef _WIN32
#include "win32_common.hpp"
#include <bit>
#include <type_traits>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace wr {
namespace {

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
void register_profile_apis(Process& p) {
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

} // namespace

void install_win32_profiles(Process& process) {
    register_profile_apis<char>(process);
    register_profile_apis<wchar_t>(process);
}

} // namespace wr
#endif
