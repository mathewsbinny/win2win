#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <type_traits>

namespace wr {
namespace {

HKEY root_key(U32 token) {
    switch(token) {
    case 0x80000000u: return HKEY_CLASSES_ROOT;
    case 0x80000001u: return HKEY_CURRENT_USER;
    case 0x80000002u: return HKEY_LOCAL_MACHINE;
    case 0x80000003u: return HKEY_USERS;
    case 0x80000005u: return HKEY_CURRENT_CONFIG;
    default: return nullptr;
    }
}

struct Key {
    HKEY native{};
    REGSAM view{KEY_WOW64_32KEY};
};

Key key(Process& process,U32 token) {
    if(const auto root=root_key(token))return {root,KEY_WOW64_32KEY};
    const auto& keys=process.state().registry_keys;
    const auto found=keys.find(token);
    if(found==keys.end())return {};
    return {static_cast<HKEY>(found->second.native.get()),found->second.view};
}

constexpr REGSAM views=KEY_WOW64_32KEY|KEY_WOW64_64KEY;
constexpr REGSAM write_rights=KEY_SET_VALUE|KEY_CREATE_SUB_KEY|KEY_CREATE_LINK|
    DELETE|WRITE_DAC|WRITE_OWNER|MAXIMUM_ALLOWED|GENERIC_WRITE|GENERIC_ALL;

template<bool Wide>
using Char=std::conditional_t<Wide,wchar_t,char>;

template<bool Wide>
std::basic_string<Char<Wide>> text(Process& process,U32 address) {
    if(!address)return {};
    if constexpr(Wide) {
        const auto units=process.read_wstring(address);
        return {units.begin(),units.end()};
    } else {
        return process.read_string(address);
    }
}

template<bool Wide,bool Create>
U32 open_key(Process& p) {
    const auto parent=key(p,p.argument(0));
    if(!parent.native)return ERROR_INVALID_HANDLE;
    const auto path=p.argument(1);
    const auto desired=p.argument(Create?5:3);
    const auto output=p.argument(Create?7:4);
    const auto view=desired&views?desired&views:parent.view;
    if(view==views || !output)return ERROR_INVALID_PARAMETER;
    if(!p.options.allow_registry_write && (Create || (desired&write_rights)))
        return ERROR_ACCESS_DENIED;
    p.memory.check(output,4,Memory::Write);
    const auto name=text<Wide>(p,path);
    const auto access=(desired&~views)|view;
    HKEY result=nullptr;
    LSTATUS status;
    if constexpr(Create) {
        const auto disposition=p.argument(8);
        if(p.argument(2) || p.argument(6) || (p.argument(4)&~REG_OPTION_VOLATILE))
            return ERROR_INVALID_PARAMETER;
        if(disposition)p.memory.check(disposition,4,Memory::Write);
        const auto class_pointer=p.argument(3);
        auto class_name=text<Wide>(p,class_pointer);
        DWORD created=0;
        if constexpr(Wide) {
            status=::RegCreateKeyExW(parent.native,name.c_str(),0,class_pointer?class_name.data():nullptr,
                p.argument(4),access,nullptr,&result,&created);
        } else {
            status=::RegCreateKeyExA(parent.native,name.c_str(),0,class_pointer?class_name.data():nullptr,
                p.argument(4),access,nullptr,&result,&created);
        }
        if(status==ERROR_SUCCESS && disposition)p.memory.store(disposition,created,32);
    } else {
        if constexpr(Wide) {
            status=::RegOpenKeyExW(parent.native,path?name.c_str():nullptr,p.argument(2),access,&result);
        } else {
            status=::RegOpenKeyExA(parent.native,path?name.c_str():nullptr,p.argument(2),access,&result);
        }
    }
    if(status!=ERROR_SUCCESS)return U32(status);
    const auto predefined=root_key(p.argument(0));
    if(predefined && predefined==result) {
        p.memory.store(output,p.argument(0),32);
        return ERROR_SUCCESS;
    }

    auto native=std::shared_ptr<void>(result,[](void* handle){::RegCloseKey(static_cast<HKEY>(handle));});
    auto& state=p.state();
    const auto token=state.next_handle;
    state.registry_keys.emplace(token,Win32State::RegistryKey{std::move(native),view});
    state.next_handle+=16;
    p.memory.store(output,token,32);
    return ERROR_SUCCESS;
}

class OutputBuffer {
public:
    static constexpr std::size_t limit=32u*1024u*1024u;
    OutputBuffer(Process& p,U32 address,U32 length_address,std::size_t unit)
        :p_(p),address_(address),length_address_(length_address),unit_(unit) {
        if(!length_address_)return;
        p_.memory.check(length_address_,4,Memory::Read|Memory::Write);
        length=p_.memory.load(length_address_,32);
        if(address_) {
            const auto bytes=std::size_t(length)*unit_;
            if(bytes>limit) {
                supported=false;
                return;
            }
            p_.memory.check(address_,bytes,Memory::Write);
            buffer_.resize(std::max<std::size_t>(bytes,1));
        }
    }

    template<typename T>
    T* data() {return address_?reinterpret_cast<T*>(buffer_.data()):nullptr;}
    DWORD* size() {return length_address_?&length:nullptr;}
    void store_length() {
        if(length_address_)p_.memory.store(length_address_,length,32);
    }
    void store_data(std::size_t extra=0) {
        if(!address_)return;
        const auto bytes=(std::size_t(length)+extra)*unit_;
        if(bytes<=buffer_.size())p_.memory.copy_in(address_,std::span(buffer_).first(bytes));
    }

    DWORD length{};
    bool supported{true};
private:
    Process& p_;
    U32 address_,length_address_;
    std::size_t unit_;
    std::vector<std::uint8_t> buffer_;
};

template<bool Wide>
U32 query_value(Process& p) {
    const auto handle=key(p,p.argument(0));
    if(!handle.native)return ERROR_INVALID_HANDLE;
    const auto name_address=p.argument(1),type_address=p.argument(3);
    const auto data=p.argument(4),size=p.argument(5);
    if(p.argument(2) || (data && !size))return ERROR_INVALID_PARAMETER;
    if(type_address)p.memory.check(type_address,4,Memory::Write);
    const auto name=text<Wide>(p,name_address);
    OutputBuffer output(p,data,size,1);
    if(!output.supported)return ERROR_NOT_ENOUGH_MEMORY;
    DWORD type=0;
    LSTATUS status;
    if constexpr(Wide) {
        status=::RegQueryValueExW(handle.native,name_address?name.c_str():nullptr,nullptr,
            type_address?&type:nullptr,output.data<BYTE>(),output.size());
    } else {
        status=::RegQueryValueExA(handle.native,name_address?name.c_str():nullptr,nullptr,
            type_address?&type:nullptr,output.data<BYTE>(),output.size());
    }
    if(status==ERROR_SUCCESS)output.store_data();
    if(status==ERROR_SUCCESS || status==ERROR_MORE_DATA) {
        output.store_length();
        if(type_address)p.memory.store(type_address,type,32);
    }
    return U32(status);
}

template<bool Wide,bool Delete>
U32 modify_value(Process& p) {
    const auto handle=key(p,p.argument(0));
    if(!handle.native)return ERROR_INVALID_HANDLE;
    if(!p.options.allow_registry_write)return ERROR_ACCESS_DENIED;
    const auto name_address=p.argument(1);
    const auto name=text<Wide>(p,name_address);
    const auto native_name=name_address?name.c_str():nullptr;
    if constexpr(Delete) {
        if constexpr(Wide)return U32(::RegDeleteValueW(handle.native,native_name));
        else return U32(::RegDeleteValueA(handle.native,native_name));
    } else {
        const auto address=p.argument(4),count=p.argument(5);
        if(p.argument(2) || (count && !address))return ERROR_INVALID_PARAMETER;
        if(count>OutputBuffer::limit)return ERROR_NOT_ENOUGH_MEMORY;
        p.memory.check(address,count,Memory::Read);
        std::vector<BYTE> bytes(count);
        if(count)p.memory.copy_out(address,bytes);
        if constexpr(Wide)return U32(::RegSetValueExW(handle.native,native_name,0,p.argument(3),bytes.data(),count));
        else return U32(::RegSetValueExA(handle.native,native_name,0,p.argument(3),bytes.data(),count));
    }
}

template<bool Wide,bool Value>
U32 enum_entry(Process& p) {
    const auto handle=key(p,p.argument(0));
    if(!handle.native)return ERROR_INVALID_HANDLE;
    const auto index=p.argument(1),name=p.argument(2),name_size=p.argument(3);
    const auto secondary=p.argument(Value?6:5),secondary_size=p.argument(Value?7:6);
    const auto metadata=p.argument(Value?5:7);
    if(!name || !name_size || p.argument(4) || (secondary && !secondary_size))
        return ERROR_INVALID_PARAMETER;
    if(metadata)p.memory.check(metadata,Value?4:8,Memory::Write);
    OutputBuffer name_output(p,name,name_size,sizeof(Char<Wide>));
    OutputBuffer other(p,secondary,secondary_size,Value?1:sizeof(Char<Wide>));
    if(!name_output.supported || !other.supported)return ERROR_NOT_ENOUGH_MEMORY;
    auto* characters=name_output.data<Char<Wide>>();
    LSTATUS status;
    DWORD type=0;
    FILETIME timestamp{};
    if constexpr(Value) {
        if constexpr(Wide) {
            status=::RegEnumValueW(handle.native,index,characters,name_output.size(),nullptr,
                metadata?&type:nullptr,other.data<BYTE>(),other.size());
        } else {
            status=::RegEnumValueA(handle.native,index,characters,name_output.size(),nullptr,
                metadata?&type:nullptr,other.data<BYTE>(),other.size());
        }
    } else {
        if constexpr(Wide) {
            status=::RegEnumKeyExW(handle.native,index,characters,name_output.size(),nullptr,
                other.data<wchar_t>(),other.size(),metadata?&timestamp:nullptr);
        } else {
            status=::RegEnumKeyExA(handle.native,index,characters,name_output.size(),nullptr,
                other.data<char>(),other.size(),metadata?&timestamp:nullptr);
        }
    }
    if(status==ERROR_SUCCESS) {
        name_output.store_data(1);
        name_output.store_length();
        other.store_data(Value?0:1);
        other.store_length();
        if(metadata) {
            if constexpr(Value)p.memory.store(metadata,type,32);
            else {
                p.memory.store(metadata,timestamp.dwLowDateTime,32);
                p.memory.store(metadata+4,timestamp.dwHighDateTime,32);
            }
        }
    } else if constexpr(Value) {
        if(status==ERROR_MORE_DATA)other.store_length();
    }
    return U32(status);
}

template<bool Wide>
void register_text_apis(Process& p) {
    const auto add=[&](const char* name,unsigned count,U32(*function)(Process&)) {
        p.register_api("advapi32.dll",std::string(name)+(Wide?"W":"A"),count,function);
    };
    add("RegOpenKeyEx",5,open_key<Wide,false>);
    add("RegCreateKeyEx",9,open_key<Wide,true>);
    add("RegQueryValueEx",6,query_value<Wide>);
    add("RegSetValueEx",6,modify_value<Wide,false>);
    add("RegDeleteValue",2,modify_value<Wide,true>);
    add("RegEnumKeyEx",8,enum_entry<Wide,false>);
    add("RegEnumValue",8,enum_entry<Wide,true>);
}
}

void install_registry(Process& p) {
    register_text_apis<false>(p);
    register_text_apis<true>(p);
    p.register_api("advapi32.dll","RegCloseKey",1,[](auto& q) {
        const auto token=q.argument(0);
        return root_key(token) || q.state().registry_keys.erase(token)
            ? U32(ERROR_SUCCESS) : U32(ERROR_INVALID_HANDLE);
    });
}
}
#else
namespace wr {
void install_registry(Process&) {}
}
#endif
