#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#include "boundary_profile.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <dinput.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdlib>
#include <map>
#include <memory>
#include <span>
#include <vector>

namespace wr {
namespace {

constexpr char library[]="dinput8.dll";
constexpr U32 maximum_state=64u*1024u;
constexpr U32 maximum_objects=1024;
constexpr U32 maximum_events=4096;
using Args=std::span<const U32>;

struct ReleaseNative {
    void operator()(IUnknown* object) const {if(object)object->Release();}
};
using Native=std::unique_ptr<IUnknown,ReleaseNative>;
enum class Kind { root, device, identity };

template<class T>
T read(Process& process,U32 address) {
    T value{};
    process.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value),sizeof(T)));
    return value;
}

template<class T>
void write(Process& process,U32 address,const T& value,std::size_t size=sizeof(T)) {
    process.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&value),size));
}

struct Enumeration {
    Process& process;
    U32 callback{},context{};
    std::exception_ptr failure;
};

template<class T>
BOOL CALLBACK report_entry(const T* value,void* context) noexcept {
    auto& enumeration=*static_cast<Enumeration*>(context);
    auto& process=enumeration.process;
    U32 record{};
    try {
        record=process.allocate_bytes(sizeof(T));
        write(process,record,*value);
        const std::array<U32,2> arguments{record,enumeration.context};
        const auto next=process.callback(enumeration.callback,arguments);
        process.memory.release(record);
        return next?DIENUM_CONTINUE:DIENUM_STOP;
    } catch(...) {
        enumeration.failure=std::current_exception();
        if(record) {
            try {process.memory.release(record);}catch(...){}
        }
        return DIENUM_STOP;
    }
}

class DirectInput {
    struct Interface {
        Kind kind;
        Native host;
        U32 references{1};
        U32 identity{},identity_references{};
        Win32State::BufferedInputCounters* buffered_input{};
        std::vector<U32> button_offsets{};
        U32 cooperative_window{};
        std::optional<std::pair<Win32State::BufferedInputCounters::Operation,U32>> last_acquisition;
        std::optional<U32> last_read_result;
        std::int64_t last_read_sample_ms{};
    };
    Process& p_;
    std::map<U32,Interface> interfaces_;
    std::map<U32,U32> identities_;
    std::array<U32,3> vtables_{};

    Interface* find(U32 token,Kind kind) {
        const auto match=interfaces_.find(token);
        return match!=interfaces_.end() && match->second.kind==kind?&match->second:nullptr;
    }

    U32 wrap(Kind kind,Native host) {
        if(interfaces_.size()>=1024)throw GuestFault(FaultKind::unsupported,p_.cpu.eip,
            "DirectInput interface limit");
        const auto token=p_.allocate_bytes(sizeof(U32));
        try {
            p_.memory.store(token,vtables_[std::size_t(kind)],32);
            interfaces_.emplace(token,Interface{kind,std::move(host)});
        } catch(...) {
            p_.memory.release(token);
            throw;
        }
        return token;
    }

    U32 identity(U32 primary,Interface& object) {
        if(object.identity)return object.identity;
        const auto token=p_.allocate_bytes(sizeof(U32));
        try {
            p_.memory.store(token,vtables_[std::size_t(Kind::identity)],32);
            identities_.emplace(token,primary);
        } catch(...) {
            p_.memory.release(token);
            throw;
        }
        object.identity=token;
        return token;
    }

    U32 unknown(Kind kind,unsigned slot,Args a) {
        auto primary=a[0];
        if(kind==Kind::identity) {
            const auto mapped=identities_.find(a[0]);
            primary=mapped==identities_.end()?0:mapped->second;
        }
        const auto entry=interfaces_.find(primary);
        Interface* object=entry!=interfaces_.end() &&
            (kind==Kind::identity || entry->second.kind==kind)?&entry->second:nullptr;
        if(slot==0) {
            if(!a[2])return U32(E_POINTER);
            p_.memory.store(a[2],0,32);
            if(!object || !a[1])return U32(E_POINTER);
            const auto iid=read<GUID>(p_,a[1]);
            const auto& actual=object->kind==Kind::root?IID_IDirectInput8A:IID_IDirectInputDevice8A;
            if(iid!=actual && iid!=IID_IUnknown)return U32(E_NOINTERFACE);
            const auto result=iid==IID_IUnknown?identity(primary,*object):primary;
            object->host->AddRef();
            ++(iid==IID_IUnknown?object->identity_references:object->references);
            p_.memory.store(a[2],result,32);
            return S_OK;
        }
        if(!object)return 0;
        auto& references=kind==Kind::identity?object->identity_references:object->references;
        if(slot==1) {
            ++references;
            return object->host->AddRef();
        }
        if(!references)return 0;
        --references;
        if(object->references || object->identity_references)return object->host->Release();
        const auto remaining=object->host.release()->Release();
        if(object->identity) {
            identities_.erase(object->identity);
            p_.memory.release(object->identity);
        }
        interfaces_.erase(primary);
        p_.memory.release(primary);
        return remaining;
    }

    U32 create(Args a) {
        if(!a[3])return U32(E_POINTER);
        p_.memory.store(a[3],0,32);
        if(!a[0] || (a[0]!=p_.image_base && p_.module_name(a[0]).empty()) || !a[2])
            return U32(DIERR_INVALIDPARAM);
        const auto iid=read<GUID>(p_,a[2]);
        if(iid!=IID_IDirectInput8A && iid!=IID_IUnknown)return U32(E_NOINTERFACE);
        if(a[4])return U32(CLASS_E_NOAGGREGATION);
        void* host{};
        const auto status=::DirectInput8Create(::GetModuleHandleW(nullptr),a[1],IID_IDirectInput8A,&host,nullptr);
        if(SUCCEEDED(status) && host) {
            const auto primary=wrap(Kind::root,Native(static_cast<IDirectInput8A*>(host)));
            auto token=primary;
            if(iid==IID_IUnknown) {
                auto& object=interfaces_.at(primary);
                token=identity(primary,object);
                object.references=0;
                object.identity_references=1;
            }
            p_.memory.store(a[3],token,32);
        }
        return status;
    }

    U32 root(unsigned slot,Args a) {
        if(slot<3)return unknown(Kind::root,slot,a);
        auto* wrapped=find(a[0],Kind::root);
        if(!wrapped)return U32(DIERR_INVALIDPARAM);
        auto& native=*static_cast<IDirectInput8A*>(wrapped->host.get());
        switch(slot) {
        case 3: {
            if(!a[2])return U32(E_POINTER);
            p_.memory.store(a[2],0,32);
            if(!a[1])return U32(DIERR_INVALIDPARAM);
            if(a[3])return U32(CLASS_E_NOAGGREGATION);
            const auto id=read<GUID>(p_,a[1]);
            if(id!=GUID_SysKeyboard && id!=GUID_SysMouse)return U32(DIERR_UNSUPPORTED);
            IDirectInputDevice8A* device{};
            const auto status=native.CreateDevice(id,&device,nullptr);
            if(SUCCEEDED(status) && device) {
                const auto token=wrap(Kind::device,Native(device));
                if(auto& profile=p_.state().buffered_input_profile)
                    interfaces_.at(token).buffered_input=
                        id==GUID_SysKeyboard?&profile->keyboard:&profile->mouse;
                p_.memory.store(a[2],token,32);
            }
            return status;
        }
        case 4: {
            if(!a[2])return U32(DIERR_INVALIDPARAM);
            Enumeration process{p_,a[2],a[3]};
            const auto status=native.EnumDevices(a[1],report_entry<DIDEVICEINSTANCEA>,&process,a[4]);
            if(process.failure)std::rethrow_exception(process.failure);
            return status;
        }
        case 5:
            return a[1]?native.GetDeviceStatus(read<GUID>(p_,a[1])):DIERR_INVALIDPARAM;
        case 8: {
            if(!a[1] || !a[2] || !a[3])return U32(DIERR_INVALIDPARAM);
            p_.memory.check(a[3],16,Memory::Write);
            GUID result{};
            const auto text=p_.read_string(a[2],1024);
            const auto status=native.FindDevice(read<GUID>(p_,a[1]),text.c_str(),&result);
            if(SUCCEEDED(status))write(p_,a[3],result);
            return status;
        }
        default:
            return U32(DIERR_UNSUPPORTED);
        }
    }

    U32 format(IDirectInputDevice8A& device,Interface& wrapped,U32 address) {
        if(!address)return U32(DIERR_INVALIDPARAM);
        const auto data=read<std::array<U32,6>>(p_,address);
        if(data[0]!=24 || data[1]!=16 || !data[3] || data[3]>maximum_state ||
           data[4]>maximum_objects || (data[4] && !data[5]))
            return U32(DIERR_INVALIDPARAM);
        const auto count=data[4];
        p_.memory.check(data[5],count*16,Memory::Read);
        std::vector<GUID> guids(count);
        std::vector<DIOBJECTDATAFORMAT> objects(count);
        for(U32 i=0;i<count;++i) {
            const auto fields=read<std::array<U32,4>>(p_,data[5]+i*16);
            if(fields[0])guids[i]=read<GUID>(p_,fields[0]);
            objects[i]={fields[0]?&guids[i]:nullptr,fields[1],fields[2],fields[3]};
        }
        DIDATAFORMAT native{sizeof(native),sizeof(DIOBJECTDATAFORMAT),
            data[2],data[3],count,count?objects.data():nullptr};
        const auto status=device.SetDataFormat(&native);
        if(SUCCEEDED(status) && wrapped.buffered_input) {
            wrapped.button_offsets.clear();
            for(const auto& object:objects)
                if(object.dwType&DIDFT_BUTTON)wrapped.button_offsets.push_back(object.dwOfs);
            std::sort(wrapped.button_offsets.begin(),wrapped.button_offsets.end());
        }
        return status;
    }

    U32 property(IDirectInputDevice8A& device,U32 id,U32 address,bool set) {
        if(id!=1 && id!=2 && id!=5 && id!=6)return U32(DIERR_UNSUPPORTED);
        if(!address)return U32(DIERR_INVALIDPARAM);
        auto value=read<DIPROPDWORD>(p_,address);
        if(value.diph.dwSize!=sizeof(value) || value.diph.dwHeaderSize!=sizeof(DIPROPHEADER))
            return U32(DIERR_INVALIDPARAM);
        if(set && id==1 && value.dwData>maximum_events)return U32(DIERR_INVALIDPARAM);
        const auto& property=id==1?DIPROP_BUFFERSIZE:id==2?DIPROP_AXISMODE:id==5?DIPROP_DEADZONE:DIPROP_SATURATION;
        if(set)return device.SetProperty(property,&value.diph);
        p_.memory.check(address,sizeof(value),Memory::Write);
        const auto status=device.GetProperty(property,&value.diph);
        if(SUCCEEDED(status))write(p_,address,value);
        return status;
    }

    void record_buffered_input(Interface& wrapped,HRESULT status,bool peek,bool has_output,
                               std::span<const DIDEVICEOBJECTDATA> delivered) {
        auto& counters=*wrapped.buffered_input;
        ++counters.polls;
        if(FAILED(status)) {
            ++counters.failed_polls;
            return;
        }
        if(status==DI_BUFFEROVERFLOW)++counters.overflow_polls;
        if(!has_output) {
            ++counters.count_only_polls;
            return;
        }
        if(delivered.empty())++counters.empty_polls;
        if(peek) {
            counters.peek_events+=delivered.size();
            return;
        }
        counters.delivered_events+=delivered.size();
        U32 down{},up{};
        for(const auto& entry:delivered) {
            if(!std::binary_search(wrapped.button_offsets.begin(),wrapped.button_offsets.end(),entry.dwOfs))
                continue;
            if(entry.dwData&0x80u)++down;
            else ++up;
        }
        if(!down && !up)return;
        const auto& profile=*p_.state().buffered_input_profile;
        const auto elapsed=std::chrono::steady_clock::now()-profile.started;
        counters.record_transitions(
            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count(),down,up);
    }

    using InputSample=Win32State::BufferedInputCounters::Sample;
    using InputOperation=Win32State::BufferedInputCounters::Operation;

    std::int64_t input_elapsed_ms() {
        const auto& profile=*p_.state().buffered_input_profile;
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now()-profile.started).count();
    }

    void record_input_sample(Interface& wrapped,InputSample sample) {
        const auto window=sample.window
            ?reinterpret_cast<HWND>(p_.gui()->owned_native_window(sample.window)):nullptr;
        const auto foreground=::GetForegroundWindow();
        DWORD foreground_pid{};
        if(foreground)::GetWindowThreadProcessId(foreground,&foreground_pid);
        sample.foreground_present=foreground!=nullptr;
        sample.foreground_process=foreground_pid==::GetCurrentProcessId();
        sample.foreground_window=window && window==foreground;
        GUITHREADINFO focus{sizeof(GUITHREADINFO)};
        sample.focus_known=foreground && ::GetGUIThreadInfo(0,&focus);
        sample.focused_window=sample.focus_known && window && window==focus.hwndFocus;
        wrapped.buffered_input->record_sample(sample);
    }

    U32 acquisition(Interface& wrapped,U32 device,InputOperation operation,HRESULT status) {
        if(wrapped.buffered_input) {
            const auto outcome=std::pair{operation,U32(status)};
            if(wrapped.last_acquisition!=outcome) {
                wrapped.last_acquisition=outcome;
                record_input_sample(wrapped,{input_elapsed_ms(),operation,device,
                                             wrapped.cooperative_window,U32(status)});
            }
        }
        return U32(status);
    }

    U32 data(IDirectInputDevice8A& device,Interface& wrapped,Args a) {
        const auto width=a[1],output=a[2],count_slot=a[3];
        if((width!=16 && width!=20) || !count_slot)return U32(DIERR_INVALIDPARAM);
        auto count=DWORD(p_.memory.load(count_slot,32));
        p_.memory.check(count_slot,4,Memory::Write);
        if(output && count>maximum_events)return U32(DIERR_INVALIDPARAM);
        const auto requested=count;
        const auto capacity=output?count:0u;
        if(capacity)p_.memory.check(output,std::size_t(width)*capacity,Memory::Write);
        std::vector<DIDEVICEOBJECTDATA> entries(capacity);
        DIDEVICEOBJECTDATA empty{};
        const auto status=device.GetDeviceData(sizeof(DIDEVICEOBJECTDATA),
            !output?nullptr:capacity?entries.data():&empty,&count,a[4]);
        p_.memory.store(count_slot,count,32);
        const auto copied=SUCCEEDED(status)?std::min<U32>(capacity,count):0u;
        for(U32 i=0;i<copied;++i) {
            const auto& entry=entries[i];
            const std::array<U32,5> record{entry.dwOfs,entry.dwData,entry.dwTimeStamp,
                entry.dwSequence,U32(entry.uAppData)};
            write(p_,output+i*width,record,width);
            record_boundary_payload(p_,{.to_guest=width});
        }
        if(wrapped.buffered_input) {
            record_buffered_input(wrapped,status,(a[4]&DIGDD_PEEK)!=0,output!=0,std::span(entries).first(copied));
            const auto now=input_elapsed_ms();
            if(!output || copied || wrapped.last_read_result!=U32(status) ||
               now-wrapped.last_read_sample_ms>=100) {
                wrapped.last_read_sample_ms=now;
                wrapped.last_read_result=U32(status);
                InputSample sample{now,InputOperation::read,a[0],wrapped.cooperative_window,
                                   U32(status),a[4],requested,count,copied,width};
                sample.has_output=output!=0;
                record_input_sample(wrapped,sample);
            }
        }
        return status;
    }

    template<class Layout>
    U32 sized_record(U32 address,U32 legacy_size,auto operation) {
        if(!address)return U32(DIERR_INVALIDPARAM);
        const auto size=p_.memory.load(address,32);
        if(size!=legacy_size && size!=sizeof(Layout))return U32(DIERR_INVALIDPARAM);
        p_.memory.check(address,size,Memory::Write);
        Layout value{};
        value.dwSize=size;
        const auto status=operation(&value);
        if(SUCCEEDED(status))write(p_,address,value,size);
        return status;
    }

    U32 device(unsigned slot,Args a) {
        if(slot<3)return unknown(Kind::device,slot,a);
        auto* wrapped=find(a[0],Kind::device);
        if(!wrapped)return U32(DIERR_INVALIDPARAM);
        auto& native=*static_cast<IDirectInputDevice8A*>(wrapped->host.get());
        switch(slot) {
        case 3:
            return sized_record<DIDEVCAPS>(a[1],sizeof(DIDEVCAPS_DX3),
                [&](auto* output){return native.GetCapabilities(output);});
        case 4: {
            if(!a[1])return U32(DIERR_INVALIDPARAM);
            Enumeration process{p_,a[1],a[2]};
            const auto status=native.EnumObjects(report_entry<DIDEVICEOBJECTINSTANCEA>,&process,a[3]);
            if(process.failure)std::rethrow_exception(process.failure);
            return status;
        }
        case 5:
        case 6:
            return property(native,a[1],a[2],slot==6);
        case 7:
            return acquisition(*wrapped,a[0],InputOperation::acquire,native.Acquire());
        case 8:
            return acquisition(*wrapped,a[0],InputOperation::unacquire,native.Unacquire());
        case 9: {
            const auto length=a[1];
            if(length>maximum_state || !a[2])return U32(DIERR_INVALIDPARAM);
            p_.memory.check(a[2],length,Memory::Write);
            std::vector<std::uint8_t> state(std::max(1u,length));
            const auto status=native.GetDeviceState(length,state.data());
            if(SUCCEEDED(status)) {
                p_.memory.copy_in(a[2],std::span(state).first(length));
                record_boundary_payload(p_,{.to_guest=length});
            }
            return status;
        }
        case 10:
            return data(native,*wrapped,a);
        case 11:
            return format(native,*wrapped,a[1]);
        case 12: {
            HANDLE event{};
            if(a[1]) {
                const auto found=p_.state().events.find(a[1]);
                if(found==p_.state().events.end() || !found->second.object || !found->second.object->native)
                    return U32(E_HANDLE);
                event=reinterpret_cast<HANDLE>(found->second.object->native);
            }
            return native.SetEventNotification(event);
        }
        case 13: {
            auto flags=a[2];
            if((flags&DISCL_EXCLUSIVE) && (flags&DISCL_NONEXCLUSIVE))return U32(DIERR_INVALIDPARAM);
            if(!(flags&(DISCL_EXCLUSIVE|DISCL_NONEXCLUSIVE)))return U32(DIERR_INVALIDPARAM);
            if(flags&DISCL_EXCLUSIVE)flags=(flags&~DISCL_EXCLUSIVE)|DISCL_NONEXCLUSIVE;
            if(flags&DISCL_FOREGROUND) {
                if(const char* bg=std::getenv("WIN2WIN_DINPUT_BACKGROUND"); bg && bg[0] && bg[0]!='0')
                    flags=(flags&~DISCL_FOREGROUND)|DISCL_BACKGROUND;
            }
            const auto window=a[1]?p_.gui()->owned_native_window(a[1]):0u;
            if(a[1] && !window)return U32(E_HANDLE);
            const auto status=native.SetCooperativeLevel(reinterpret_cast<HWND>(window),flags);
            if(wrapped->buffered_input) {
                if(SUCCEEDED(status))wrapped->cooperative_window=a[1];
                record_input_sample(*wrapped,{input_elapsed_ms(),InputOperation::cooperative,
                                            a[0],a[1],U32(status),flags,a[2]});
            }
            return U32(status);
        }
        case 14:
            return sized_record<DIDEVICEOBJECTINSTANCEA>(a[1],sizeof(DIDEVICEOBJECTINSTANCE_DX3A),
                [&](auto* output){return native.GetObjectInfo(output,a[2],a[3]);});
        case 15:
            return sized_record<DIDEVICEINSTANCEA>(a[1],sizeof(DIDEVICEINSTANCE_DX3A),
                [&](auto* output){return native.GetDeviceInfo(output);});
        case 25:
            return native.Poll();
        default:
            return U32(DIERR_UNSUPPORTED);
        }
    }

public:
    explicit DirectInput(Process& p):p_(p){}
    ~DirectInput() {
        for(auto& [token,object]:interfaces_)
            for(U32 references=object.references+object.identity_references;references>1;--references)
                object.host->Release();
    }

    void install(const std::shared_ptr<DirectInput>& self) {
        const auto table=[&](Kind kind,const char* interface_name,std::span<const char* const> methods,
                              std::span<const unsigned> widths) {
            // The guest object retains the vtable address and all native handles
            // remain private to the bridge.
            const auto address=p_.allocate_bytes(methods.size()*4);
            for(U32 slot=0;slot<methods.size();++slot) {
                const auto name=std::string(interface_name)+"::"+methods[slot];
                const auto width=widths[slot];
                p_.register_api(library,name,width,[self,kind,slot,width](Process& process) {
                    std::array<U32,10> arguments{};
                    for(unsigned index=0;index<width;++index)arguments[index]=process.argument(index);
                    const auto args=std::span(arguments).first(width);
                    if(kind==Kind::identity)return self->unknown(kind,slot,args);
                    return kind==Kind::root?self->root(slot,args):self->device(slot,args);
                });
                p_.memory.store(address+4*slot,p_.resolve(library,name),32);
            }
            p_.memory.protect(address,methods.size()*4,Memory::Read);
            vtables_[std::size_t(kind)]=address;
        };

        constexpr const char* roots[]={
            "QueryInterface","AddRef","Release","CreateDevice","EnumDevices","GetDeviceStatus",
            "RunControlPanel","Initialize","FindDevice","EnumDevicesBySemantics","ConfigureDevices",
        };
        constexpr unsigned root_widths[]={3,1,1,4,5,2,3,3,4,6,5};
        constexpr const char* devices[]={
            "QueryInterface","AddRef","Release","GetCapabilities","EnumObjects","GetProperty",
            "SetProperty","Acquire","Unacquire","GetDeviceState","GetDeviceData","SetDataFormat",
            "SetEventNotification","SetCooperativeLevel","GetObjectInfo","GetDeviceInfo",
            "RunControlPanel","Initialize","CreateEffect","EnumEffects","GetEffectInfo",
            "GetForceFeedbackState","SendForceFeedbackCommand","EnumCreatedEffectObjects",
            "Escape","Poll","SendDeviceData","EnumEffectsInFile","WriteEffectToFile","BuildActionMap",
            "SetActionMap","GetImageInfo",
        };
        constexpr unsigned device_widths[]={
            3,1,1,2,4,3,3,1,1,3,5,2,2,3,4,2,3,4,5,4,3,2,2,4,2,1,5,5,5,4,4,2,
        };
        static_assert(std::size(roots)==std::size(root_widths));
        static_assert(std::size(devices)==std::size(device_widths));
        table(Kind::root,"IDirectInput8A",roots,root_widths);
        table(Kind::identity,"DirectInput8IUnknown",std::span(roots).first(3),
              std::span(root_widths).first(3));
        table(Kind::device,"IDirectInputDevice8A",devices,device_widths);
        p_.register_api(library,"DirectInput8Create",5,[self](Process& process) {
            std::array<U32,5> arguments{};
            for(unsigned index=0;index<arguments.size();++index)arguments[index]=process.argument(index);
            return self->create(arguments);
        });
    }
};
}

void install_directinput8(Process& process) {
    auto runtime=std::make_shared<DirectInput>(process);
    runtime->install(runtime);
}
}

#else
namespace wr {void install_directinput8(Process&) {}}
#endif
