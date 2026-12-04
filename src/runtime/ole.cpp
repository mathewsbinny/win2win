
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include "stream_hglobal.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <map>
#include <limits>
#include <memory>
#include <set>
#include <utility>

namespace wr {
namespace {
constexpr U32 current_thread=0xfffffffeu;
constexpr U32 s_false=1;
constexpr U32 invalid_argument=0x80070057u;
constexpr U32 out_of_memory=0x8007000eu;
constexpr U32 changed_mode=0x80010106u;
constexpr U32 bad_variant_type=0x80020008u;
constexpr U32 apartment_threaded=0x2;
constexpr U32 valid_apartment_flags=0xe;
constexpr U32 variant_bstr=8, variant_dispatch=9, variant_unknown=13, variant_record=36;
constexpr U32 variant_type_mask=0xfffu, variant_array=0x2000u, variant_byref=0x4000u;
constexpr U32 variant_bytes=16, variant_value_offset=8;

U32 initialize_com(Process& process,U32 reserved,U32 flags) {
    if(reserved || (flags & ~valid_apartment_flags))return invalid_argument;
    auto& thread=*process.guest_thread_settings(current_thread);
    const bool apartment=(flags & apartment_threaded)!=0;
    auto& count=thread.com_initialization_count;
    if(count && apartment!=thread.com_apartment_threaded)return changed_mode;
    if(count==std::numeric_limits<U32>::max())return out_of_memory;
    if(!count) {
        if(thread.com_epoch==std::numeric_limits<U32>::max())return out_of_memory;
        ++thread.com_epoch;
    }
    thread.com_apartment_threaded=apartment;
    return count++?s_false:0;
}

class AutomationStrings {
    std::set<U32> allocations_;
public:
    U32 allocate(Process& process,U32 source) {
        if(!source)return 0;
        const auto value=process.read_wstring(source);
        const auto bytes=U32(value.size()*sizeof(char16_t));
        U32 base{};
        try {
            base=process.allocate_bytes(4+bytes+sizeof(char16_t));
        } catch(const std::runtime_error&) {
            return 0;
        }
        try {
            allocations_.insert(base+4);
            process.memory.store(base,bytes,32);
            process.memory.copy_in(base+4,std::span(
                reinterpret_cast<const std::uint8_t*>(value.c_str()),bytes+sizeof(char16_t)));
        } catch(...) {
            allocations_.erase(base+4);
            process.memory.release(base);
            throw;
        }
        return base+4;
    }

    void release(Process& process,U32 address) {
        if(!address)return;
        const auto owned=allocations_.find(address);
        if(owned==allocations_.end())
            throw GuestFault(FaultKind::memory,address,"SysFreeString requires a live guest BSTR");
        process.memory.release(address-4);
        allocations_.erase(owned);
    }
};

U32 clear_variant(Process& process,U32 address,AutomationStrings& strings) {
    const auto tag=process.memory.load(address,16);
    const auto type=tag & variant_type_mask;
    const auto flags=tag & ~variant_type_mask;
    const bool valid_base=(type<=23 && type!=15) || type==variant_record;
    if(!valid_base || (flags & ~(variant_array|variant_byref)) || (flags && type<2))
        return bad_variant_type;

    process.memory.check(address,variant_bytes,Memory::Read|Memory::Write);
    if(!(flags & variant_byref)) {
        if(flags & variant_array || type==variant_dispatch || type==variant_unknown || type==variant_record) {
            // A nonnull owned value requires guest interface dispatch or a
            // guest SAFEARRAY implementation before it can be released.
            const auto owned=process.memory.load(address+variant_value_offset,32);
            const bool record_info=type==variant_record && !flags &&
                process.memory.load(address+variant_value_offset+4,32);
            if(owned || record_info)
                throw GuestFault(FaultKind::unsupported,address,"VariantClear requires owned COM object, record, or SAFEARRAY support");
        } else if(type==variant_bstr) {
            strings.release(process,process.memory.load(address+variant_value_offset,32));
        }
    }
    process.memory.store(address,0,16);
    return 0;
}
}

#include "ole_stream.hpp"
#include "ole_activation.hpp"
#include "ole_proxy_security.hpp"
#include "ole_apartment_streams.hpp"

void install_ole(Process& process) {
    install_proxy_security(process);
    const auto streams=install_global_streams(process);
    const auto table=install_com_activation(process,streams);
    const auto apartments=install_apartment_streams(process,streams);
    process.register_api("ole32.dll","CoInitialize",1,[](auto& guest) {
        return initialize_com(guest,guest.argument(0),apartment_threaded);
    });
    process.register_api("ole32.dll","CoInitializeEx",2,[](auto& guest) {
        return initialize_com(guest,guest.argument(0),guest.argument(1));
    });
    process.register_api("ole32.dll","CoUninitialize",0,[table,apartments](auto& guest) {
        auto& count=guest.guest_thread_settings(current_thread)->com_initialization_count;
        if(count && !--count) {
            table->finish_apartment(guest);
            apartments->finish_apartment(guest);
        }
        return 0u;
    });
    const auto strings=std::make_shared<AutomationStrings>();
    const auto automation=[&](const char* name,const char* ordinal,auto operation) {
        process.register_api("oleaut32.dll",name,1,operation);
        process.register_api("oleaut32.dll",ordinal,1,operation);
    };
    automation("SysAllocString","#2",[strings](auto& guest) {
        return strings->allocate(guest,guest.argument(0));
    });
    automation("SysFreeString","#6",[strings](auto& guest) {
        strings->release(guest,guest.argument(0));
        return 0u;
    });
    automation("VariantInit","#8",[](auto& guest) {
        constexpr std::array<std::uint8_t,variant_bytes> empty{};
        guest.memory.copy_in(guest.argument(0),empty);
        return 0u;
    });
    automation("VariantClear","#9",[strings](auto& guest) {
        return clear_variant(guest,guest.argument(0),*strings);
    });
}
}
