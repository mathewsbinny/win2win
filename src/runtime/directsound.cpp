#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#include "boundary_profile.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <mmsystem.h>
#include <dsound.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <exception>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace wr {
namespace {
constexpr char library[]="dsound.dll";
constexpr U32 max_buffer_bytes=64u*1024u*1024u;
constexpr std::size_t max_objects=4096;
constexpr std::size_t max_format_bytes=4096;
using Args=std::span<const U32>;

struct DirectSoundLibrary {
    HMODULE module=::LoadLibraryExW(L"dsound.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    decltype(&::DirectSoundCreate) create=entry<decltype(create)>("DirectSoundCreate");
    decltype(&::DirectSoundCreate8) create8=entry<decltype(create8)>("DirectSoundCreate8");
    decltype(&::DirectSoundEnumerateA) enumerate=entry<decltype(enumerate)>("DirectSoundEnumerateA");
    decltype(&::GetDeviceID) device_id=entry<decltype(device_id)>("GetDeviceID");
    ~DirectSoundLibrary(){if(module)::FreeLibrary(module);}
private:
    template<class F>
    F entry(const char* name) const {return module?reinterpret_cast<F>(::GetProcAddress(module,name)):nullptr;}
};

const DirectSoundLibrary& directsound_library() {
    static const DirectSoundLibrary value;
    return value;
}

struct ReleaseNative {
    void operator()(IUnknown* p) const {p->Release();}
};

template<class T>
using ComPtr=std::unique_ptr<T,ReleaseNative>;

template<class T>
struct Object {
    U32 references{1};
    ComPtr<T> native;
};

struct LockedRegion {
    void* first{};
    void* second{};
    DWORD first_size{};
    DWORD second_size{};
    U32 guest_first{};
    U32 guest_second{};
    std::uint8_t bucket_first{0xffu};
    std::uint8_t bucket_second{0xffu};
};

struct SoundBuffer : Object<IDirectSoundBuffer> {
    std::map<U32,LockedRegion> locks;

    SoundBuffer()=default;
    SoundBuffer(SoundBuffer&&)=default;
    ~SoundBuffer(){
        for(const auto& [key,lock]:locks) {
            (void)key;
            native->Unlock(lock.first,lock.first_size,lock.second,lock.second_size);
        }
    }
};

struct Endpoint {
    std::optional<GUID> guid;
    std::string description;
    std::string module_name;
};

struct Enumeration {
    std::vector<Endpoint> endpoints;
    std::exception_ptr failure;
};

BOOL CALLBACK collect_endpoint(GUID* guid,LPCSTR description,LPCSTR module,LPVOID context) noexcept {
    auto& state=*static_cast<Enumeration*>(context);
    try {
        if(state.endpoints.size()>=max_objects)throw std::runtime_error("too many DirectSound endpoints");
        state.endpoints.push_back({guid?std::optional<GUID>(*guid):std::nullopt,
                                   description?description:"",module?module:""});
        return TRUE;
    } catch(...) {
        state.failure=std::current_exception();
        return FALSE;
    }
}

class GuestAllocations {
    Process& p;
    std::array<U32,3> allocations{};
    unsigned used{};
public:
    explicit GuestAllocations(Process& p):p(p){}
    U32 allocate(std::size_t size) {
        if(used==allocations.size())throw std::runtime_error("DirectSound scratch allocation limit");
        const auto address=p.allocate_bytes(size);
        allocations[used++]=address;
        return address;
    }
    ~GuestAllocations(){for(unsigned i=0;i<used;++i)p.memory.release(allocations[i]);}
};

class DirectSoundBridge {
    Process& p;
    std::map<U32,Object<IDirectSound>> devices;
    std::map<U32,SoundBuffer> buffers;
    std::map<U32,Object<IDirectSoundNotify>> notifies;
    std::map<U32,Object<IDirectSound3DListener>> listeners3d;
    std::map<U32,Object<IDirectSound3DBuffer>> buffers3d;
    std::map<U32,Object<IUnknown>> unknowns;
    U32 device_table{},device8_table{},buffer_table{},buffer8_table{},notify_table{},listener3d_table{},buffer3d_table{},unknown_table{};

    [[noreturn]] void unsupported(const std::string& text) {
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"DirectSound: "+text);
    }

    template<class T>
    T read(U32 address) {
        T object{};
        p.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&object),sizeof(object)));
        return object;
    }

    template<class T>
    void write(U32 address,const T& object) {
        p.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&object),sizeof(object)));
    }

    template<class T>
    void check_optional_write(U32 address) {
        if(address)p.memory.check(address,sizeof(T),Memory::Write);
    }

    template<class T,class Native>
    U32 output_record(U32 address,Native call) {
        if(!address)return U32(DSERR_INVALIDPARAM);
        if(p.memory.load(address,32)!=sizeof(T))return U32(DSERR_INVALIDPARAM);
        p.memory.check(address,sizeof(T),Memory::Write);
        T result{};
        result.dwSize=sizeof(T);
        const auto hr=call(&result);
        if(SUCCEEDED(hr))write(address,result);
        return U32(hr);
    }

    template<class Native,class Kind>
    U32 adopt(Kind& map,U32 table,ComPtr<Native> native) {
        const auto total=devices.size()+buffers.size()+notifies.size()+listeners3d.size()+buffers3d.size()+unknowns.size();
        if(total>=max_objects)unsupported("COM object limit");
        const auto token=p.allocate_bytes(sizeof(U32));
        try {
            p.memory.store(token,table,32);
            map.try_emplace(token).first->second.native=std::move(native);
        } catch(...) {
            p.memory.release(token);
            throw;
        }
        return token;
    }

    template<class Objects>
    auto& find(Objects& objects,U32 id) {
        const auto it=objects.find(id);
        if(it==objects.end())unsupported("invalid or released COM object");
        return it->second;
    }

    template<class T>
    U32 add_ref(Object<T>& object) {
        if(object.references==UINT32_MAX)unsupported("reference count limit");
        return ++object.references;
    }

    template<class T,class Objects>
    U32 wrap_interface(Objects& objects,U32 table,ComPtr<T> native) {
        for(auto& [token,object]:objects) {
            if(object.native.get()==native.get()) {
                add_ref(object);
                return token;
            }
        }
        return adopt(objects,table,std::move(native));
    }

    U32 query(IUnknown* object,Args a) {
        if(!a[1] || !a[2])return U32(E_POINTER);
        const auto iid=read<GUID>(a[1]);
        p.memory.check(a[2],4,Memory::Write);
        p.memory.store(a[2],0,32);
        void* result=nullptr;
        const auto hr=object->QueryInterface(iid,&result);
        if(FAILED(hr))return U32(hr);
        ComPtr<IUnknown> owner(static_cast<IUnknown*>(result));
        const auto is_unknown=IsEqualGUID(iid,IID_IUnknown)!=0;
        const auto is_device=IsEqualGUID(iid,IID_IDirectSound)!=0;
        const auto is_device8=IsEqualGUID(iid,IID_IDirectSound8)!=0;
        const auto is_buffer=IsEqualGUID(iid,IID_IDirectSoundBuffer)!=0;
        const auto is_buffer8=IsEqualGUID(iid,IID_IDirectSoundBuffer8)!=0;
        const auto is_notify=IsEqualGUID(iid,IID_IDirectSoundNotify)!=0;
        const auto is_listener3d=IsEqualGUID(iid,IID_IDirectSound3DListener)!=0;
        const auto is_buffer3d=IsEqualGUID(iid,IID_IDirectSound3DBuffer)!=0;
        if(!is_unknown && !is_device && !is_device8 && !is_buffer && !is_buffer8 &&
           !is_notify && !is_listener3d && !is_buffer3d)
            return U32(E_NOINTERFACE);
        if(result==object) {
            if(devices.contains(a[0]) && (is_unknown || is_device || (is_device8 && p.memory.load(a[0],32)==device8_table)))
                add_ref(find(devices,a[0]));
            else if(buffers.contains(a[0]) && (is_unknown || is_buffer || (is_buffer8 && p.memory.load(a[0],32)==buffer8_table)))
                add_ref(find(buffers,a[0]));
            else if(notifies.contains(a[0]) && (is_unknown || is_notify))
                add_ref(find(notifies,a[0]));
            else if(listeners3d.contains(a[0]) && (is_unknown || is_listener3d))
                add_ref(find(listeners3d,a[0]));
            else if(buffers3d.contains(a[0]) && (is_unknown || is_buffer3d))
                add_ref(find(buffers3d,a[0]));
            else if(is_unknown && unknowns.contains(a[0]))
                add_ref(find(unknowns,a[0]));
            else {
                // Same native pointer, but guest needs the requested interface's vtable.
                U32 guest{};
                if(is_device8)
                    guest=adopt(devices,device8_table,ComPtr<IDirectSound>(static_cast<IDirectSound*>(owner.release())));
                else if(is_buffer8)
                    guest=adopt(buffers,buffer8_table,ComPtr<IDirectSoundBuffer>(static_cast<IDirectSoundBuffer*>(owner.release())));
                else if(is_notify)
                    guest=adopt(notifies,notify_table,ComPtr<IDirectSoundNotify>(static_cast<IDirectSoundNotify*>(owner.release())));
                else if(is_listener3d)
                    guest=adopt(listeners3d,listener3d_table,ComPtr<IDirectSound3DListener>(static_cast<IDirectSound3DListener*>(owner.release())));
                else if(is_buffer3d)
                    guest=adopt(buffers3d,buffer3d_table,ComPtr<IDirectSound3DBuffer>(static_cast<IDirectSound3DBuffer*>(owner.release())));
                else if(is_device)
                    guest=adopt(devices,device_table,ComPtr<IDirectSound>(static_cast<IDirectSound*>(owner.release())));
                else if(is_buffer)
                    guest=adopt(buffers,buffer_table,ComPtr<IDirectSoundBuffer>(static_cast<IDirectSoundBuffer*>(owner.release())));
                else
                    guest=adopt(unknowns,unknown_table,std::move(owner));
                p.memory.store(a[2],guest,32);
                return U32(hr);
            }
            p.memory.store(a[2],a[0],32);
        } else {
            U32 guest{};
            if(is_unknown)guest=wrap_interface(unknowns,unknown_table,std::move(owner));
            else if(is_device8)
                guest=adopt(devices,device8_table,ComPtr<IDirectSound>(static_cast<IDirectSound*>(owner.release())));
            else if(is_device)
                guest=wrap_interface(devices,device_table,ComPtr<IDirectSound>(static_cast<IDirectSound*>(owner.release())));
            else if(is_buffer8)
                guest=adopt(buffers,buffer8_table,ComPtr<IDirectSoundBuffer>(static_cast<IDirectSoundBuffer*>(owner.release())));
            else if(is_buffer)
                guest=wrap_interface(buffers,buffer_table,ComPtr<IDirectSoundBuffer>(static_cast<IDirectSoundBuffer*>(owner.release())));
            else if(is_notify)
                guest=wrap_interface(notifies,notify_table,ComPtr<IDirectSoundNotify>(static_cast<IDirectSoundNotify*>(owner.release())));
            else if(is_listener3d)
                guest=wrap_interface(listeners3d,listener3d_table,ComPtr<IDirectSound3DListener>(static_cast<IDirectSound3DListener*>(owner.release())));
            else
                guest=wrap_interface(buffers3d,buffer3d_table,ComPtr<IDirectSound3DBuffer>(static_cast<IDirectSound3DBuffer*>(owner.release())));
            p.memory.store(a[2],guest,32);
        }
        return U32(hr);
    }

    template<class F>
    U32 api(const std::shared_ptr<DirectSoundBridge>& self,const std::string& name,unsigned count,F handler) {
        p.register_api(library,name,count,[self,count,handler](Process& process) {
            std::array<U32,8> args{};
            for(unsigned n=0;n<count;++n)args[n]=process.argument(n);
            return handler(std::span(args).first(count));
        });
        return p.resolve(library,name);
    }

    template<class F>
    U32 device_api(const std::shared_ptr<DirectSoundBridge>& self,const char* name,unsigned count,F handler) {
        return api(self,std::string("IDirectSound::")+name,count,[this,handler](Args a){
            return handler(find(devices,a[0]).native.get(),a);
        });
    }

    template<class F>
    U32 buffer_api(const std::shared_ptr<DirectSoundBridge>& self,const char* name,unsigned count,F handler) {
        return api(self,std::string("IDirectSoundBuffer::")+name,count,[this,handler](Args a){
            return handler(find(buffers,a[0]).native.get(),a);
        });
    }

    template<std::size_t N>
    U32 vtable(const std::array<U32,N>& slots) {
        const auto table=p.allocate_bytes(sizeof(slots));
        write(table,slots);
        p.memory.protect(table,sizeof(slots),Memory::Read);
        return table;
    }

    U32 create(Args a,bool ds8=false) {
        if(!a[1])return U32(DSERR_INVALIDPARAM);
        if(a[2])return U32(DSERR_NOAGGREGATION);
        GUID guid{};
        if(a[0])guid=read<GUID>(a[0]);
        check_optional_write<U32>(a[1]);
        if(ds8) {
            const auto entry=directsound_library().create8;
            if(!entry)unsupported("System32 dsound.dll or DirectSoundCreate8 is unavailable");
            IDirectSound8* output=nullptr;
            const auto hr=entry(a[0]?&guid:nullptr,&output,nullptr);
            ComPtr<IDirectSound> native(output);
            if(SUCCEEDED(hr) && native)p.memory.store(a[1],adopt(devices,device8_table,std::move(native)),32);
            return U32(hr);
        }
        const auto entry=directsound_library().create;
        if(!entry)unsupported("System32 dsound.dll or DirectSoundCreate is unavailable");
        IDirectSound* output=nullptr;
        const auto hr=entry(a[0]?&guid:nullptr,&output,nullptr);
        ComPtr<IDirectSound> native(output);
        if(SUCCEEDED(hr) && native)p.memory.store(a[1],adopt(devices,device_table,std::move(native)),32);
        return U32(hr);
    }

    U32 set_notification_positions(IDirectSoundNotify* notify,Args a) {
        const auto count=a[1],entries=a[2];
        if(count>1024 || (count && !entries))return U32(DSERR_INVALIDPARAM);
        std::vector<DSBPOSITIONNOTIFY> native(count);
        if(count) {
            p.memory.check(entries,std::size_t(count)*8,Memory::Read);
            const auto& events=p.state().events;
            for(U32 i=0;i<count;++i) {
                native[i].dwOffset=p.memory.load(entries+i*8,32);
                const auto guest_event=p.memory.load(entries+i*8+4,32);
                const auto found=events.find(guest_event);
                if(found==events.end() || !found->second.object || !found->second.object->native)return U32(DSERR_INVALIDPARAM);
                native[i].hEventNotify=reinterpret_cast<HANDLE>(found->second.object->native);
            }
        }
        return U32(notify->SetNotificationPositions(count,count?native.data():nullptr));
    }

    U32 enumerate(Args a) {
        const auto entry=directsound_library().enumerate;
        if(!entry)unsupported("System32 dsound.dll or DirectSoundEnumerateA is unavailable");
        if(!a[0])return U32(DSERR_INVALIDPARAM);
        Enumeration state;
        const auto hr=entry(collect_endpoint,&state);
        if(state.failure)std::rethrow_exception(state.failure);
        if(FAILED(hr))return U32(hr);
        for(const auto& endpoint:state.endpoints) {
            GuestAllocations allocations(p);
            U32 id=0;
            if(endpoint.guid) {
                id=allocations.allocate(sizeof(GUID));
                write(id,*endpoint.guid);
            }
            const auto description=allocations.allocate(endpoint.description.size()+1);
            const auto module=allocations.allocate(endpoint.module_name.size()+1);
            const auto copy=[this](U32 address,const std::string& text){
                p.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(text.c_str()),text.size()+1));
            };
            copy(description,endpoint.description);
            copy(module,endpoint.module_name);
            const std::array<U32,4> args{id,description,module,a[1]};
            if(!p.callback(a[0],args))break;
        }
        return U32(hr);
    }

    U32 device_id(Args a) {
        const auto entry=directsound_library().device_id;
        if(!entry)unsupported("System32 dsound.dll or GetDeviceID is unavailable");
        GUID source{},destination{};
        if(a[0])source=read<GUID>(a[0]);
        check_optional_write<GUID>(a[1]);
        const auto hr=entry(a[0]?&source:nullptr,a[1]?&destination:nullptr);
        if(SUCCEEDED(hr))write(a[1],destination);
        return U32(hr);
    }

    struct WaveFormat {
        alignas(16) std::array<std::uint8_t,max_format_bytes> bytes{};
        WAVEFORMATEX* native(){return reinterpret_cast<WAVEFORMATEX*>(bytes.data());}
    };

    void load_format(WaveFormat& format,U32 address) {
        // WAVEFORMATEX has no embedded pointers. Legacy PCM can pass the
        // 16-byte PCMWAVEFORMAT, without its obsolete cbSize field.
        auto* bytes=format.bytes.data();
        p.memory.copy_out(address,std::span(bytes,16));
        const auto tag=U32(bytes[0])|(U32(bytes[1])<<8);
        if(tag==WAVE_FORMAT_PCM)return;
        p.memory.copy_out(address,std::span(bytes,sizeof(WAVEFORMATEX)));
        const auto total=sizeof(WAVEFORMATEX)+U32(bytes[16])+(U32(bytes[17])<<8);
        if(total>max_format_bytes)unsupported("wave format exceeds guest limit");
        p.memory.copy_out(address,std::span(bytes,total));
    }

    U32 create_buffer(IDirectSound* device,Args a) {
        if(!a[1] || !a[2])return U32(DSERR_INVALIDPARAM);
        if(a[3])return U32(DSERR_NOAGGREGATION);
        p.memory.check(a[2],4,Memory::Write);
        const auto size=p.memory.load(a[1],32);
        if(size!=20 && size!=36)return U32(DSERR_INVALIDPARAM);
        p.memory.check(a[1],size,Memory::Read);
        DSBUFFERDESC description{};
        description.dwSize=size==20?sizeof(DSBUFFERDESC1):sizeof(DSBUFFERDESC);
        description.dwFlags=p.memory.load(a[1]+4,32);
        description.dwBufferBytes=p.memory.load(a[1]+8,32);
        description.dwReserved=p.memory.load(a[1]+12,32);
        if(description.dwBufferBytes>max_buffer_bytes)return U32(DSERR_INVALIDPARAM);
        WaveFormat format;
        if(const auto address=p.memory.load(a[1]+16,32)) {
            load_format(format,address);
            description.lpwfxFormat=format.native();
        }
        if(size==36)description.guid3DAlgorithm=read<GUID>(a[1]+20);
        IDirectSoundBuffer* result=nullptr;
        const auto hr=device->CreateSoundBuffer(&description,&result,nullptr);
        ComPtr<IDirectSoundBuffer> native(result);
        if(SUCCEEDED(hr) && native)p.memory.store(a[2],adopt(buffers,buffer_table,std::move(native)),32);
        return U32(hr);
    }

    U32 duplicate_buffer(IDirectSound* device,Args a) {
        if(!a[1] || !a[2])return U32(DSERR_INVALIDPARAM);
        p.memory.check(a[2],4,Memory::Write);
        auto& source=find(buffers,a[1]);
        IDirectSoundBuffer* result=nullptr;
        const auto hr=device->DuplicateSoundBuffer(source.native.get(),&result);
        ComPtr<IDirectSoundBuffer> native(result);
        if(SUCCEEDED(hr) && native)p.memory.store(a[2],adopt(buffers,buffer_table,std::move(native)),32);
        return U32(hr);
    }

    std::array<std::vector<U32>,11> lock_pool; // buckets 0..10 => 4 KiB .. 4 MiB
    static std::optional<std::uint8_t> lock_bucket_for(std::size_t bytes) noexcept {
        if(bytes>(4u<<20))return std::nullopt;
        std::uint8_t b=0;
        std::size_t cap=4096u;
        while(cap<bytes && b<10u){cap<<=1;++b;}
        return b;
    }
    U32 acquire_lock_window(std::size_t bytes,std::uint8_t& out_bucket) {
        out_bucket=0xffu;
        if(p.options.play_mode) {
            if(const auto b=lock_bucket_for(bytes)) {
                auto& fl=lock_pool[*b];
                out_bucket=*b;
                if(!fl.empty()){const U32 v=fl.back();fl.pop_back();return v;}
                return p.allocate_bytes(U32(4096u<<*b));
            }
        }
        return p.allocate_bytes(U32(std::max<std::size_t>(bytes,1u)));
    }
    void release_lock_window(U32 va,std::uint8_t bucket) {
        if(!va)return;
        if(bucket!=0xffu) {
            auto& fl=lock_pool[bucket];
            if(fl.size()<8u){fl.push_back(va);return;}
        }
        p.memory.release(va);
    }

    U32 lock_buffer(Args a) {
        if(!a[3] || !a[4] || bool(a[5])!=bool(a[6]) || a[2]>max_buffer_bytes)
            return U32(DSERR_INVALIDPARAM);
        for(unsigned index=3;index<7;++index)check_optional_write<U32>(a[index]);
        auto& buffer=find(buffers,a[0]);
        LockedRegion lock;
        const auto hr=buffer.native->Lock(a[1],a[2],&lock.first,&lock.first_size,
                          a[5]?&lock.second:nullptr,a[6]?&lock.second_size:nullptr,a[7]);
        if(FAILED(hr))return U32(hr);
        try {
            if(lock.first_size>max_buffer_bytes || lock.second_size>max_buffer_bytes ||
                std::uint64_t(lock.first_size)+lock.second_size>max_buffer_bytes)
                unsupported("native lock exceeded guest buffer limit");
            const auto arena=p.memory.pin_flat_arena();
            auto* fb=arena.data();
            if(lock.first) {
                lock.guest_first=acquire_lock_window(lock.first_size,lock.bucket_first);
                if(fb && lock.first_size && p.memory.flat_range_writable(lock.guest_first,lock.first_size))
                    std::memcpy(fb+lock.guest_first,lock.first,lock.first_size);
                else
                    p.memory.copy_in(lock.guest_first,std::span(static_cast<const std::uint8_t*>(lock.first),lock.first_size));
                record_boundary_payload(p,{.to_guest=lock.first_size});
            }
            if(lock.second) {
                lock.guest_second=acquire_lock_window(lock.second_size,lock.bucket_second);
                if(fb && lock.second_size && p.memory.flat_range_writable(lock.guest_second,lock.second_size))
                    std::memcpy(fb+lock.guest_second,lock.second,lock.second_size);
                else
                    p.memory.copy_in(lock.guest_second,std::span(static_cast<const std::uint8_t*>(lock.second),lock.second_size));
                record_boundary_payload(p,{.to_guest=lock.second_size});
            }
            p.memory.store(a[3],lock.guest_first,32);
            p.memory.store(a[4],lock.first_size,32);
            if(a[5])p.memory.store(a[5],lock.guest_second,32);
            if(a[6])p.memory.store(a[6],lock.second_size,32);
            if(!buffer.locks.emplace(lock.guest_first,lock).second)unsupported("duplicate guest buffer lock");
        } catch(...) {
            buffer.native->Unlock(lock.first,lock.first_size,lock.second,lock.second_size);
            free_lock(lock);
            throw;
        }
        return U32(hr);
    }

    void free_lock(const LockedRegion& lock) {
        release_lock_window(lock.guest_first,lock.bucket_first);
        release_lock_window(lock.guest_second,lock.bucket_second);
    }

    U32 unlock_buffer(Args a) {
        auto& buffer=find(buffers,a[0]);
        const auto found=buffer.locks.find(a[1]);
        if(found==buffer.locks.end())return U32(DSERR_INVALIDPARAM);
        auto& lock=found->second;
        if(a[2]>lock.first_size || a[4]>lock.second_size || (a[4] && a[3]!=lock.guest_second))
            return U32(DSERR_INVALIDPARAM);
        const auto arena=p.memory.pin_flat_arena();
        auto* fb=arena.data();
        if(a[2]) {
            if(fb && p.memory.flat_range_readable(lock.guest_first,a[2]))
                std::memcpy(lock.first,fb+lock.guest_first,a[2]);
            else {
                p.memory.check(lock.guest_first,a[2],Memory::Read);
                p.memory.copy_out(lock.guest_first,std::span(static_cast<std::uint8_t*>(lock.first),a[2]));
            }
            record_boundary_payload(p,{.from_guest=a[2]});
        }
        if(a[4]) {
            if(fb && p.memory.flat_range_readable(lock.guest_second,a[4]))
                std::memcpy(lock.second,fb+lock.guest_second,a[4]);
            else {
                p.memory.check(lock.guest_second,a[4],Memory::Read);
                p.memory.copy_out(lock.guest_second,std::span(static_cast<std::uint8_t*>(lock.second),a[4]));
            }
            record_boundary_payload(p,{.from_guest=a[4]});
        }
        const auto hr=buffer.native->Unlock(lock.first,a[2],lock.second,a[4]);
        if(SUCCEEDED(hr)) {
            free_lock(lock);
            buffer.locks.erase(found);
        }
        return U32(hr);
    }

    template<class T,class F>
    U32 scalar(U32 address,F method) {
        if(!address)return U32(DSERR_INVALIDPARAM);
        p.memory.check(address,sizeof(T),Memory::Write);
        T output{};
        const auto hr=method(&output);
        if(SUCCEEDED(hr))write(address,output);
        return U32(hr);
    }

public:
    explicit DirectSoundBridge(Process& p):p(p){}
    void install(const std::shared_ptr<DirectSoundBridge>& self);
};

void DirectSoundBridge::install(const std::shared_ptr<DirectSoundBridge>& self) {
    api(self,"#1",3,[this](Args a){return create(a,false);});
    api(self,"DirectSoundCreate",3,[this](Args a){return create(a,false);});
    api(self,"#11",3,[this](Args a){return create(a,true);});
    api(self,"DirectSoundCreate8",3,[this](Args a){return create(a,true);});
    api(self,"#2",2,[this](Args a){return enumerate(a);});
    api(self,"DirectSoundEnumerateA",2,[this](Args a){return enumerate(a);});
    api(self,"#9",2,[this](Args a){return device_id(a);});
    api(self,"GetDeviceID",2,[this](Args a){return device_id(a);});
    unknown_table=vtable(std::array{
        api(self,"IUnknown::QueryInterface",3,[this](Args a){return query(find(unknowns,a[0]).native.get(),a);}),
        api(self,"IUnknown::AddRef",1,[this](Args a){return add_ref(find(unknowns,a[0]));}),
        api(self,"IUnknown::Release",1,[this](Args a){
            const auto refs=--find(unknowns,a[0]).references;
            if(!refs){unknowns.erase(a[0]);p.memory.release(a[0]);}
            return refs;
        }),
    });
    device_table=vtable(std::array{
        device_api(self,"QueryInterface",3,[this](auto* d,Args a){return query(d,a);}),
        api(self,"IDirectSound::AddRef",1,[this](Args a){return add_ref(find(devices,a[0]));}),
        api(self,"IDirectSound::Release",1,[this](Args a){
            const auto refs=--find(devices,a[0]).references;
            if(!refs){devices.erase(a[0]);p.memory.release(a[0]);}
            return refs;
        }),
        device_api(self,"CreateSoundBuffer",4,[this](auto* d,Args a){return create_buffer(d,a);}),
        device_api(self,"GetCaps",2,[this](auto* d,Args a){return output_record<DSCAPS>(a[1],[&](auto* c){return d->GetCaps(c);});}),
        device_api(self,"DuplicateSoundBuffer",3,[this](auto* d,Args a){return duplicate_buffer(d,a);}),
        device_api(self,"SetCooperativeLevel",3,[this](auto* d,Args a){
            // DirectSound accepts the window returned by GetForegroundWindow or GetDesktopWindow.
            const auto hwnd=p.gui()
                ? reinterpret_cast<HWND>(p.gui()->referenced_native_window(a[1])) : nullptr;
            return U32(hwnd?d->SetCooperativeLevel(hwnd,a[2]):DSERR_INVALIDPARAM);
        }),
        device_api(self,"Compact",1,[](auto* d,Args){return U32(d->Compact());}),
        device_api(self,"GetSpeakerConfig",2,[this](auto* d,Args a){
            return scalar<DWORD>(a[1],[&](auto* x){return d->GetSpeakerConfig(x);});
        }),
        device_api(self,"SetSpeakerConfig",2,[](auto* d,Args a)->U32{
            return U32(d->SetSpeakerConfig(a[1]));
        }),
        device_api(self,"Initialize",2,[this](auto* d,Args a){
            GUID guid{};if(a[1])guid=read<GUID>(a[1]);return U32(d->Initialize(a[1]?&guid:nullptr));
        }),
    });
    const auto dev_base=device_table;
    std::array<U32,12> dev8_slots{};
    for(std::size_t i=0;i<11;++i)dev8_slots[i]=p.memory.load(dev_base+U32(i*4),32);
    dev8_slots[11]=device_api(self,"VerifyCertification",2,[this](auto* d,Args a){
        return scalar<DWORD>(a[1],[&](auto* x){return static_cast<IDirectSound8*>(d)->VerifyCertification(x);});
    });
    device8_table=vtable(dev8_slots);
    buffer_table=vtable(std::array{
        buffer_api(self,"QueryInterface",3,[this](auto* b,Args a){return query(b,a);}),
        api(self,"IDirectSoundBuffer::AddRef",1,[this](Args a){return add_ref(find(buffers,a[0]));}),
        api(self,"IDirectSoundBuffer::Release",1,[this](Args a){
            auto& buffer=find(buffers,a[0]);
            const auto refs=--buffer.references;
            if(!refs){
                for(const auto& [key,lock]:buffer.locks){(void)key;free_lock(lock);}
                buffers.erase(a[0]);p.memory.release(a[0]);
            }
            return refs;
        }),
        buffer_api(self,"GetCaps",2,[this](auto* b,Args a){return output_record<DSBCAPS>(a[1],[&](auto* c){return b->GetCaps(c);});}),
        buffer_api(self,"GetCurrentPosition",3,[this](auto* b,Args a){
            check_optional_write<DWORD>(a[1]);check_optional_write<DWORD>(a[2]);
            DWORD play{},write_position{};
            const auto hr=b->GetCurrentPosition(a[1]?&play:nullptr,a[2]?&write_position:nullptr);
            if(SUCCEEDED(hr)){if(a[1])write(a[1],play);if(a[2])write(a[2],write_position);}
            return U32(hr);
        }),
        buffer_api(self,"GetFormat",4,[this](auto* b,Args a){
            if((!a[1] && !a[3]) || a[2]>max_format_bytes)return U32(DSERR_INVALIDPARAM);
            if(a[1])p.memory.check(a[1],a[2],Memory::Write);
            check_optional_write<DWORD>(a[3]);
            WaveFormat format;
            DWORD written{};
            const auto hr=b->GetFormat(a[1]?format.native():nullptr,a[2],&written);
            if(SUCCEEDED(hr)) {
                if(a[1]) {
                    if(written>a[2])unsupported("native format exceeded guest capacity");
                    p.memory.copy_in(a[1],std::span(reinterpret_cast<const std::uint8_t*>(format.bytes.data()),written));
                }
                if(a[3])write(a[3],written);
            }
            return U32(hr);
        }),
        buffer_api(self,"GetVolume",2,[this](auto* b,Args a){return scalar<LONG>(a[1],[&](auto* x){return b->GetVolume(x);});}),
        buffer_api(self,"GetPan",2,[this](auto* b,Args a){return scalar<LONG>(a[1],[&](auto* x){return b->GetPan(x);});}),
        buffer_api(self,"GetFrequency",2,[this](auto* b,Args a){return scalar<DWORD>(a[1],[&](auto* x){return b->GetFrequency(x);});}),
        buffer_api(self,"GetStatus",2,[this](auto* b,Args a){return scalar<DWORD>(a[1],[&](auto* x){return b->GetStatus(x);});}),
        buffer_api(self,"Initialize",3,[this](auto*,Args)->U32{
            unsupported("buffer Initialize");
        }),
        api(self,"IDirectSoundBuffer::Lock",8,[this](Args a){return lock_buffer(a);}),
        buffer_api(self,"Play",4,[](auto* b,Args a){return U32(b->Play(a[1],a[2],a[3]));}),
        buffer_api(self,"SetCurrentPosition",2,[](auto* b,Args a){return U32(b->SetCurrentPosition(a[1]));}),
        buffer_api(self,"SetFormat",2,[this](auto* b,Args a){
            if(!a[1])return U32(DSERR_INVALIDPARAM);
            WaveFormat format;load_format(format,a[1]);return U32(b->SetFormat(format.native()));
        }),
        buffer_api(self,"SetVolume",2,[](auto* b,Args a){return U32(b->SetVolume(LONG(a[1])));}),
        buffer_api(self,"SetPan",2,[](auto* b,Args a){return U32(b->SetPan(LONG(a[1])));}),
        buffer_api(self,"SetFrequency",2,[](auto* b,Args a){return U32(b->SetFrequency(a[1]));}),
        buffer_api(self,"Stop",1,[](auto* b,Args){return U32(b->Stop());}),
        api(self,"IDirectSoundBuffer::Unlock",5,[this](Args a){return unlock_buffer(a);}),
        buffer_api(self,"Restore",1,[](auto* b,Args){return U32(b->Restore());}),
    });
    std::array<U32,24> buf8_slots{};
    for(std::size_t i=0;i<21;++i)buf8_slots[i]=p.memory.load(buffer_table+U32(i*4),32);
    buf8_slots[21]=buffer_api(self,"SetFX",4,[this](auto* b,Args a)->U32{
        if(a[1])unsupported("IDirectSoundBuffer8::SetFX with non-zero effects");
        return U32(static_cast<IDirectSoundBuffer8*>(b)->SetFX(0,nullptr,nullptr));
    });
    buf8_slots[22]=buffer_api(self,"AcquireResources",4,[this](auto* b,Args a)->U32{
        const auto count=a[2],out=a[3];
        if(count>64 || (count && !out))return U32(DSERR_INVALIDPARAM);
        std::vector<DWORD> results(count);
        if(count)p.memory.check(out,std::size_t(count)*4,Memory::Write);
        const auto hr=static_cast<IDirectSoundBuffer8*>(b)->AcquireResources(a[1],count,count?results.data():nullptr);
        if(SUCCEEDED(hr) && count)p.memory.copy_in(out,std::span(reinterpret_cast<const std::uint8_t*>(results.data()),results.size()*4));
        return U32(hr);
    });
    buf8_slots[23]=buffer_api(self,"GetObjectInPath",5,[this](auto*,Args)->U32{
        unsupported("IDirectSoundBuffer8::GetObjectInPath");
    });
    buffer8_table=vtable(buf8_slots);

    notify_table=vtable(std::array{
        api(self,"IDirectSoundNotify::QueryInterface",3,[this](Args a){return query(find(notifies,a[0]).native.get(),a);}),
        api(self,"IDirectSoundNotify::AddRef",1,[this](Args a){return add_ref(find(notifies,a[0]));}),
        api(self,"IDirectSoundNotify::Release",1,[this](Args a){
            const auto refs=--find(notifies,a[0]).references;
            if(!refs){notifies.erase(a[0]);p.memory.release(a[0]);}
            return refs;
        }),
        api(self,"IDirectSoundNotify::SetNotificationPositions",3,[this](Args a){
            return set_notification_positions(find(notifies,a[0]).native.get(),a);
        }),
    });

    const auto listener_api=[&](const char* name,unsigned count,auto handler) {
        return api(self,std::string("IDirectSound3DListener::")+name,count,[this,handler](Args a){
            return handler(find(listeners3d,a[0]).native.get(),a);
        });
    };
    const auto flt=[](U32 bits){return std::bit_cast<D3DVALUE>(bits);};
    listener3d_table=vtable(std::array{
        listener_api("QueryInterface",3,[this](auto* l,Args a){return query(l,a);}),
        api(self,"IDirectSound3DListener::AddRef",1,[this](Args a){return add_ref(find(listeners3d,a[0]));}),
        api(self,"IDirectSound3DListener::Release",1,[this](Args a){
            const auto refs=--find(listeners3d,a[0]).references;
            if(!refs){listeners3d.erase(a[0]);p.memory.release(a[0]);}
            return refs;
        }),
        listener_api("GetAllParameters",2,[this](auto* l,Args a){return output_record<DS3DLISTENER>(a[1],[&](auto* v){return l->GetAllParameters(v);});}),
        listener_api("GetDistanceFactor",2,[this](auto* l,Args a){return scalar<D3DVALUE>(a[1],[&](auto* v){return l->GetDistanceFactor(v);});}),
        listener_api("GetDopplerFactor",2,[this](auto* l,Args a){return scalar<D3DVALUE>(a[1],[&](auto* v){return l->GetDopplerFactor(v);});}),
        listener_api("GetOrientation",3,[this](auto* l,Args a){
            check_optional_write<D3DVECTOR>(a[1]);check_optional_write<D3DVECTOR>(a[2]);
            D3DVECTOR front{},top{};
            const auto hr=l->GetOrientation(a[1]?&front:nullptr,a[2]?&top:nullptr);
            if(SUCCEEDED(hr)){if(a[1])write(a[1],front);if(a[2])write(a[2],top);}
            return U32(hr);
        }),
        listener_api("GetPosition",2,[this](auto* l,Args a){return scalar<D3DVECTOR>(a[1],[&](auto* v){return l->GetPosition(v);});}),
        listener_api("GetRolloffFactor",2,[this](auto* l,Args a){return scalar<D3DVALUE>(a[1],[&](auto* v){return l->GetRolloffFactor(v);});}),
        listener_api("GetVelocity",2,[this](auto* l,Args a){return scalar<D3DVECTOR>(a[1],[&](auto* v){return l->GetVelocity(v);});}),
        listener_api("SetAllParameters",3,[this](auto* l,Args a){
            if(!a[1])return U32(DSERR_INVALIDPARAM);
            const auto params=read<DS3DLISTENER>(a[1]);
            return U32(l->SetAllParameters(&params,a[2]));
        }),
        listener_api("SetDistanceFactor",3,[flt](auto* l,Args a){return U32(l->SetDistanceFactor(flt(a[1]),a[2]));}),
        listener_api("SetDopplerFactor",3,[flt](auto* l,Args a){return U32(l->SetDopplerFactor(flt(a[1]),a[2]));}),
        listener_api("SetOrientation",8,[flt](auto* l,Args a){return U32(l->SetOrientation(flt(a[1]),flt(a[2]),flt(a[3]),flt(a[4]),flt(a[5]),flt(a[6]),a[7]));}),
        listener_api("SetPosition",5,[flt](auto* l,Args a){return U32(l->SetPosition(flt(a[1]),flt(a[2]),flt(a[3]),a[4]));}),
        listener_api("SetRolloffFactor",3,[flt](auto* l,Args a){return U32(l->SetRolloffFactor(flt(a[1]),a[2]));}),
        listener_api("SetVelocity",5,[flt](auto* l,Args a){return U32(l->SetVelocity(flt(a[1]),flt(a[2]),flt(a[3]),a[4]));}),
        listener_api("CommitDeferredSettings",1,[](auto* l,Args){return U32(l->CommitDeferredSettings());}),
    });

    const auto buf3d_api=[&](const char* name,unsigned count,auto handler) {
        return api(self,std::string("IDirectSound3DBuffer::")+name,count,[this,handler](Args a){
            return handler(find(buffers3d,a[0]).native.get(),a);
        });
    };
    buffer3d_table=vtable(std::array{
        buf3d_api("QueryInterface",3,[this](auto* b,Args a){return query(b,a);}),
        api(self,"IDirectSound3DBuffer::AddRef",1,[this](Args a){return add_ref(find(buffers3d,a[0]));}),
        api(self,"IDirectSound3DBuffer::Release",1,[this](Args a){
            const auto refs=--find(buffers3d,a[0]).references;
            if(!refs){buffers3d.erase(a[0]);p.memory.release(a[0]);}
            return refs;
        }),
        buf3d_api("GetAllParameters",2,[this](auto* b,Args a){return output_record<DS3DBUFFER>(a[1],[&](auto* v){return b->GetAllParameters(v);});}),
        buf3d_api("GetConeAngles",3,[this](auto* b,Args a){
            check_optional_write<DWORD>(a[1]);check_optional_write<DWORD>(a[2]);
            DWORD inside{},outside{};
            const auto hr=b->GetConeAngles(a[1]?&inside:nullptr,a[2]?&outside:nullptr);
            if(SUCCEEDED(hr)){if(a[1])write(a[1],inside);if(a[2])write(a[2],outside);}
            return U32(hr);
        }),
        buf3d_api("GetConeOrientation",2,[this](auto* b,Args a){return scalar<D3DVECTOR>(a[1],[&](auto* v){return b->GetConeOrientation(v);});}),
        buf3d_api("GetConeOutsideVolume",2,[this](auto* b,Args a){return scalar<LONG>(a[1],[&](auto* v){return b->GetConeOutsideVolume(v);});}),
        buf3d_api("GetMaxDistance",2,[this](auto* b,Args a){return scalar<D3DVALUE>(a[1],[&](auto* v){return b->GetMaxDistance(v);});}),
        buf3d_api("GetMinDistance",2,[this](auto* b,Args a){return scalar<D3DVALUE>(a[1],[&](auto* v){return b->GetMinDistance(v);});}),
        buf3d_api("GetMode",2,[this](auto* b,Args a){return scalar<DWORD>(a[1],[&](auto* v){return b->GetMode(v);});}),
        buf3d_api("GetPosition",2,[this](auto* b,Args a){return scalar<D3DVECTOR>(a[1],[&](auto* v){return b->GetPosition(v);});}),
        buf3d_api("GetVelocity",2,[this](auto* b,Args a){return scalar<D3DVECTOR>(a[1],[&](auto* v){return b->GetVelocity(v);});}),
        buf3d_api("SetAllParameters",3,[this](auto* b,Args a){
            if(!a[1])return U32(DSERR_INVALIDPARAM);
            const auto params=read<DS3DBUFFER>(a[1]);
            return U32(b->SetAllParameters(&params,a[2]));
        }),
        buf3d_api("SetConeAngles",4,[](auto* b,Args a){return U32(b->SetConeAngles(a[1],a[2],a[3]));}),
        buf3d_api("SetConeOrientation",5,[flt](auto* b,Args a){return U32(b->SetConeOrientation(flt(a[1]),flt(a[2]),flt(a[3]),a[4]));}),
        buf3d_api("SetConeOutsideVolume",3,[](auto* b,Args a){return U32(b->SetConeOutsideVolume(LONG(a[1]),a[2]));}),
        buf3d_api("SetMaxDistance",3,[flt](auto* b,Args a){return U32(b->SetMaxDistance(flt(a[1]),a[2]));}),
        buf3d_api("SetMinDistance",3,[flt](auto* b,Args a){return U32(b->SetMinDistance(flt(a[1]),a[2]));}),
        buf3d_api("SetMode",3,[](auto* b,Args a){return U32(b->SetMode(a[1],a[2]));}),
        buf3d_api("SetPosition",5,[flt](auto* b,Args a){return U32(b->SetPosition(flt(a[1]),flt(a[2]),flt(a[3]),a[4]));}),
        buf3d_api("SetVelocity",5,[flt](auto* b,Args a){return U32(b->SetVelocity(flt(a[1]),flt(a[2]),flt(a[3]),a[4]));}),
    });
}
} // namespace

void install_directsound(Process& p) {
    auto bridge=std::make_shared<DirectSoundBridge>(p);
    bridge->install(bridge);
}
} // namespace wr
#else
namespace wr { void install_directsound(Process&) {} }
#endif
