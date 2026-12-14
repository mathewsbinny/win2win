#include "win2win/waveaudio.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <mmsystem.h>
#include <mmddk.h>
#include <atomic>
#include <bit>
#include <utility>
#include <map>
#include <vector>

namespace wr {
namespace {

constexpr U32 header_size=32;
constexpr U32 max_buffer=32u*1024u*1024u;
constexpr U32 max_device_buffers=256;

// The Windows loader can resolve these import addresses at load time.
struct Playback {
    using Handle=HWAVEOUT;
    using Caps=WAVEOUTCAPSA;
    static constexpr bool capture=false;
    static constexpr UINT opened=WOM_OPEN,closed=WOM_CLOSE,completed=WOM_DONE;
    static constexpr const char* prefix="waveOut";
    static inline const auto count=::waveOutGetNumDevs;
    static inline const auto caps=::waveOutGetDevCapsA;
    static inline const auto open=::waveOutOpen;
    static inline const auto close=::waveOutClose;
    static inline const auto reset=::waveOutReset;
    static inline const auto prepare=::waveOutPrepareHeader;
    static inline const auto unprepare=::waveOutUnprepareHeader;
    static inline const auto message=::waveOutMessage;
    static inline const auto position=::waveOutGetPosition;
    static inline const auto submit=::waveOutWrite;
};

struct Capture {
    using Handle=HWAVEIN;
    using Caps=WAVEINCAPSA;
    static constexpr bool capture=true;
    static constexpr UINT opened=WIM_OPEN,closed=WIM_CLOSE,completed=WIM_DATA;
    static constexpr const char* prefix="waveIn";
    static inline const auto count=::waveInGetNumDevs;
    static inline const auto caps=::waveInGetDevCapsA;
    static inline const auto open=::waveInOpen;
    static inline const auto close=::waveInClose;
    static inline const auto reset=::waveInReset;
    static inline const auto prepare=::waveInPrepareHeader;
    static inline const auto unprepare=::waveInUnprepareHeader;
    static inline const auto message=::waveInMessage;
    static inline const auto position=::waveInGetPosition;
    static inline const auto submit=::waveInAddBuffer;
};

struct Buffer {
    WAVEHDR native{};
    std::vector<char> audio;
    std::atomic<U32> completion_order{};
    bool pending{};
    U32 guest_data{},buffer_capacity{},guest_flags{};
};

struct GuestNotification {
    U32 mode{},target{},instance{};
    bool deferred() const {return mode==CALLBACK_FUNCTION || mode==CALLBACK_WINDOW || mode==CALLBACK_THREAD;}
};

struct Completion {
    GuestNotification notification;
    U32 handle,header,order;
};

template<class Driver>
struct Device {
    typename Driver::Handle native{};
    std::shared_ptr<Win32State::Event> event;
    std::map<U32,std::unique_ptr<Buffer>> buffers;
    std::atomic<bool> dirty{};
    std::atomic<U32> callback_sequence{};
    GuestNotification notification;
    std::size_t allocated{};
    unsigned pending{};
};

template<class Driver>
void CALLBACK wave_callback(typename Driver::Handle,UINT message,DWORD_PTR user,DWORD_PTR first,DWORD_PTR) {
    auto& device=*reinterpret_cast<Device<Driver>*>(user);
    if(message==Driver::completed) {
        const auto* header=reinterpret_cast<const WAVEHDR*>(first);
        auto& buffer=*reinterpret_cast<Buffer*>(header->dwUser);
        const auto order=device.callback_sequence.fetch_add(1,std::memory_order_relaxed)+1;
        buffer.completion_order.store(order,std::memory_order_release);
        device.dirty.store(true,std::memory_order_release);
    }
    if(device.event)::SetEvent(reinterpret_cast<HANDLE>(device.event->native));
}

template<class Driver>
class WaveDeviceSet {
    using NativeHandle=typename Driver::Handle;
    using NativeCaps=typename Driver::Caps;
    using DeviceState=Device<Driver>;
public:
    explicit WaveDeviceSet(Process& process):p(process) {}
    ~WaveDeviceSet();
    void install();
    void poll();
    bool has_notifications() const {return queued_notifications!=0;}
    bool has_pending_buffers() const {return pending!=0;}

private:
    Process& p;
    std::map<U32,std::unique_ptr<DeviceState>> devices;
    unsigned pending{},queued_notifications{};
    void notify(const GuestNotification& notification,U32 handle,U32 message,U32 header=0);
    U32 arg(unsigned index){return p.argument(index);}
    DeviceState* resolve(U32 handle) {
        const auto it=devices.find(handle);
        return it==devices.end()?nullptr:it->second.get();
    }
    std::optional<NativeHandle> native_or_id(U32 token) {
        if(const auto device=resolve(token))return device->native;
        if(token==0xffffffffu)return reinterpret_cast<NativeHandle>(UINT_PTR(-1));
        if(token<Driver::count())return reinterpret_cast<NativeHandle>(UINT_PTR(token));
        return {};
    }
    void flags(U32 header,Buffer& buffer,U32 value);
    U32 capabilities();
    U32 open();
    U32 close();
    U32 reset();
    U32 prepare();
    U32 unprepare();
    U32 submit();
    U32 message();
    U32 volume(bool set);
    U32 position();
    U32 start_stop(bool start);
};

template<class Driver>
WaveDeviceSet<Driver>::~WaveDeviceSet() {
    for(auto& [token,device]:devices) {
        (void)token;
        Driver::reset(device->native);
        for(auto& [address,buffer]:device->buffers) {
            (void)address;
            Driver::unprepare(device->native,&buffer->native,sizeof(WAVEHDR));
        }
        // If a driver refuses to close, it can still own these addresses.
        if(Driver::close(device->native)!=MMSYSERR_NOERROR)(void)device.release();
    }
}

template<class Driver>
void WaveDeviceSet<Driver>::flags(U32 header,Buffer& buffer,U32 value) {
    const auto application=p.memory.load(header+16,32);
    constexpr U32 driver=WHDR_DONE|WHDR_PREPARED|WHDR_INQUEUE;
    buffer.guest_flags=(application&~driver)|value;
    p.memory.store(header+16,buffer.guest_flags,32);
}

template<class Driver>
void WaveDeviceSet<Driver>::notify(const GuestNotification& notice,U32 handle,U32 message,U32 header) {
    switch(notice.mode) {
    case CALLBACK_FUNCTION: {
        const auto error=p.last_error;
        const std::array<U32,5> args{handle,message,notice.instance,header,0};
        p.callback(notice.target,args);
        p.set_error(error);
        break;
    }
    case CALLBACK_WINDOW: {
        const auto target=reinterpret_cast<HWND>(p.gui()->owned_native_window(notice.target));
        if(target)::PostMessageA(target,message,handle,LPARAM(std::bit_cast<std::int32_t>(header)));
        break;
    }
    case CALLBACK_THREAD:
        ::PostThreadMessageA(::GetCurrentThreadId(),message,handle,LPARAM(std::bit_cast<std::int32_t>(header)));
        break;
    }
}

template<class Driver>
void WaveDeviceSet<Driver>::poll() {
    if(!pending)return;
    std::vector<Completion> completions;
    for(auto& [token,device]:devices) {
        if(!device->pending || !device->dirty.exchange(false,std::memory_order_acquire))continue;
        for(auto& [address,buffer]:device->buffers) {
            if(!buffer->pending)continue;
            const auto order=buffer->completion_order.load(std::memory_order_acquire);
            if(!order)continue;
            if constexpr(Driver::capture) {
                p.memory.check(address+8,12,Memory::Read|Memory::Write);
                const auto length=buffer->native.dwBytesRecorded;
                if(length>buffer->native.dwBufferLength)
                    throw GuestFault(FaultKind::unsupported,p.cpu.eip,"wave capture exceeded its buffer");
                if(length)p.memory.copy_in(buffer->guest_data,std::span(
                    reinterpret_cast<const std::uint8_t*>(buffer->audio.data()),length));
                p.memory.store(address+8,length,32);
            }
            flags(address,*buffer,WHDR_PREPARED|WHDR_DONE);
            buffer->pending=false;
            --device->pending;
            --pending;
            if(device->notification.deferred()) {
                --queued_notifications;
                completions.push_back({device->notification,token,address,order});
            }
        }
    }
    std::sort(completions.begin(),completions.end(),[](const auto& a,const auto& b) {
        return std::tie(a.handle,a.order)<std::tie(b.handle,b.order);
    });
    // Guest callbacks can mutate the device collection. All native data and
    // state needed by a notification have been copied before entering guest code.
    for(const auto& completion:completions) {
        if(p.exited())break;
        notify(completion.notification,completion.handle,Driver::completed,completion.header);
    }
}

template<class Driver>
U32 WaveDeviceSet<Driver>::capabilities() {
    static_assert(sizeof(NativeCaps)==(Driver::capture?48:52));
    const auto destination=arg(1),length=std::min<U32>(arg(2),sizeof(NativeCaps));
    if(length)p.memory.check(destination,length,Memory::Write);
    NativeCaps caps{};
    const auto device=native_or_id(arg(0));
    if(!device)return MMSYSERR_BADDEVICEID;
    const auto result=Driver::caps(reinterpret_cast<UINT_PTR>(*device),&caps,length);
    if(result==MMSYSERR_NOERROR && length)
        p.memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(&caps),length));
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::open() {
    const auto output=arg(0),identifier=arg(1),format=arg(2),callback=arg(3),options=arg(5);
    const auto mode=options&CALLBACK_TYPEMASK;
    const bool query=(options&WAVE_FORMAT_QUERY)!=0;
    if(!query) {
        switch(mode) {
        case CALLBACK_NULL:case CALLBACK_EVENT:break;
        case CALLBACK_FUNCTION:
            if(!callback)return MMSYSERR_INVALPARAM;
            p.memory.check(callback,1,Memory::Execute);
            break;
        case CALLBACK_WINDOW:
            if(!p.gui()->owned_native_window(callback))return MMSYSERR_INVALPARAM;
            break;
        case CALLBACK_THREAD: {
            if(callback!=1)return MMSYSERR_NOTSUPPORTED;
            MSG queue{};
            ::PeekMessageA(&queue,nullptr,WM_USER,WM_USER,PM_NOREMOVE);
            break;
        }
        default:return MMSYSERR_NOTSUPPORTED;
        }
    }
    if(!query && !output)return MMSYSERR_INVALPARAM;
    if(!format)return MMSYSERR_INVALPARAM;
    if(!query)p.memory.check(output,4,Memory::Write);

    std::size_t count=16;
    if(p.memory.load(format,16)!=WAVE_FORMAT_PCM) {
        p.memory.check(format,18,Memory::Read);
        count=18+p.memory.load(format+16,16);
        if(count>4096)return WAVERR_BADFORMAT;
    }
    std::vector<std::uint8_t> bytes(std::max<std::size_t>(count,sizeof(WAVEFORMATEX)));
    p.memory.copy_out(format,std::span(bytes).first(count));
    auto* native_format=reinterpret_cast<const WAVEFORMATEX*>(bytes.data());
    // The WinMM function takes a 32-bit device index, including WAVE_MAPPER.
    if(query)return Driver::open(nullptr,identifier,native_format,0,0,options&~CALLBACK_TYPEMASK);

    auto device=std::make_unique<DeviceState>();
    device->notification={mode,callback,arg(4)};
    if(mode==CALLBACK_EVENT) {
        const auto& events=p.state().events;
        const auto it=events.find(callback);
        if(it==events.end() || !(it->second.access&EVENT_MODIFY_STATE))return MMSYSERR_INVALPARAM;
        device->event=it->second.object;
    }

    auto& state=p.state();
    const auto token=state.next_handle;
    const auto [entry,inserted]=devices.emplace(token,std::move(device));
    (void)inserted;
    auto& stream=*entry->second;
    const auto result=Driver::open(&stream.native,identifier,native_format,
        reinterpret_cast<DWORD_PTR>(&wave_callback<Driver>),reinterpret_cast<DWORD_PTR>(&stream),
        (options&~CALLBACK_TYPEMASK)|CALLBACK_FUNCTION);
    if(result!=MMSYSERR_NOERROR) {
        devices.erase(entry);
        return result;
    }
    state.next_handle+=16;
    p.memory.store(output,token,32);
    const auto notification=stream.notification;
    notify(notification,token,Driver::opened);
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::close() {
    const auto token=arg(0);
    auto* device=resolve(token);
    if(!device)return MMSYSERR_INVALHANDLE;
    if(device->pending)return WAVERR_STILLPLAYING;
    const auto result=Driver::close(device->native);
    if(result==MMSYSERR_NOERROR) {
        const auto notification=device->notification;
        devices.erase(token);
        notify(notification,token,Driver::closed);
    }
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::reset() {
    auto* device=resolve(arg(0));
    if(!device)return MMSYSERR_INVALHANDLE;
    const auto result=Driver::reset(device->native);
    if(result==MMSYSERR_NOERROR)poll();
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::prepare() {
    auto* device=resolve(arg(0));
    const auto address=arg(1);
    if(!device)return MMSYSERR_INVALHANDLE;
    if(!address || arg(2)<header_size)return MMSYSERR_INVALPARAM;
    p.memory.check(address,header_size,Memory::Read|Memory::Write);
    if(device->buffers.contains(address))return MMSYSERR_NOERROR;
    const auto data=p.memory.load(address,32),size=p.memory.load(address+4,32);
    if(!data && size)return MMSYSERR_INVALPARAM;
    if(size>max_buffer || device->allocated+size>std::size_t(max_buffer)*4 ||
       device->buffers.size()>=max_device_buffers)return MMSYSERR_NOMEM;
    if(size)p.memory.check(data,size,Driver::capture?Memory::Write:Memory::Read);
    auto buffer=std::make_unique<Buffer>();
    buffer->audio.resize(std::max(size,1u));
    buffer->guest_data=data;
    buffer->buffer_capacity=size;
    auto& header=buffer->native;
    header.lpData=buffer->audio.data();
    header.dwBufferLength=size;
    header.dwUser=reinterpret_cast<DWORD_PTR>(buffer.get());
    const auto [entry,inserted]=device->buffers.emplace(address,std::move(buffer));
    (void)inserted;
    const auto result=Driver::prepare(device->native,&header,sizeof header);
    if(result==MMSYSERR_NOERROR) {
        device->allocated+=size;
        flags(address,*entry->second,WHDR_PREPARED);
    } else device->buffers.erase(entry);
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::unprepare() {
    auto* device=resolve(arg(0));
    const auto address=arg(1);
    if(!device)return MMSYSERR_INVALHANDLE;
    if(!address || arg(2)<header_size)return MMSYSERR_INVALPARAM;
    p.memory.check(address,header_size,Memory::Read|Memory::Write);
    const auto found=device->buffers.find(address);
    if(found==device->buffers.end())return MMSYSERR_NOERROR;
    auto& buffer=*found->second;
    if(buffer.pending)return WAVERR_STILLPLAYING;
    const auto result=Driver::unprepare(device->native,&buffer.native,sizeof(WAVEHDR));
    if(result==MMSYSERR_NOERROR) {
        flags(address,buffer,buffer.guest_flags&WHDR_DONE);
        device->allocated-=buffer.buffer_capacity;
        device->buffers.erase(found);
    }
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::submit() {
    auto* device=resolve(arg(0));
    const auto address=arg(1);
    if(!device)return MMSYSERR_INVALHANDLE;
    if(!address || arg(2)<header_size)return MMSYSERR_INVALPARAM;
    const auto found=device->buffers.find(address);
    if(found==device->buffers.end())return WAVERR_UNPREPARED;
    auto& buffer=*found->second;
    if(buffer.pending)return WAVERR_STILLPLAYING;
    p.memory.check(address,header_size,Memory::Read|Memory::Write);
    const auto data=p.memory.load(address,32),size=p.memory.load(address+4,32);
    if(data!=buffer.guest_data || size>buffer.buffer_capacity)return MMSYSERR_INVALPARAM;
    auto& header=buffer.native;
    header.dwBufferLength=size;
    if constexpr(Driver::capture) {
        if(size)p.memory.check(data,size,Memory::Write);
        header.dwBytesRecorded=0;
    } else {
        if(size)p.memory.copy_out(data,std::span(reinterpret_cast<std::uint8_t*>(buffer.audio.data()),size));
        constexpr U32 loop=WHDR_BEGINLOOP|WHDR_ENDLOOP;
        header.dwFlags=(header.dwFlags&~loop)|(p.memory.load(address+16,32)&loop);
        header.dwLoops=p.memory.load(address+20,32);
    }
    buffer.completion_order.store(0,std::memory_order_relaxed);

    const auto result=Driver::submit(device->native,&header,sizeof header);
    if(result==MMSYSERR_NOERROR) {
        buffer.pending=true;
        ++device->pending;
        ++pending;
        if(device->notification.deferred())++queued_notifications;
        if constexpr(Driver::capture)p.memory.store(address+8,0,32);
        flags(address,buffer,WHDR_PREPARED|WHDR_INQUEUE);
    }
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::message() {
    const auto message=arg(1),output=arg(2),capacity=arg(3);
    const auto handle=native_or_id(arg(0));
    if(!handle)return MMSYSERR_INVALHANDLE;
    if(message==DRV_QUERYDEVICEINTERFACESIZE) {
        if(!output)return MMSYSERR_INVALPARAM;
        p.memory.check(output,4,Memory::Write);
        ULONG size=0;
        const auto result=Driver::message(*handle,message,reinterpret_cast<DWORD_PTR>(&size),0);
        if(result==MMSYSERR_NOERROR)p.memory.store(output,size,32);
        return result;
    }
    if(message!=DRV_QUERYDEVICEINTERFACE)return MMSYSERR_NOTSUPPORTED;
    if(!output || !capacity || capacity>65536 || capacity%2)return MMSYSERR_INVALPARAM;
    p.memory.check(output,capacity,Memory::Write);
    std::vector<wchar_t> value(capacity/sizeof(wchar_t));
    const auto result=Driver::message(*handle,message,reinterpret_cast<DWORD_PTR>(value.data()),capacity);
    if(result==MMSYSERR_NOERROR) {
        const auto terminator=std::find(value.begin(),value.end(),L'\0');
        const auto count=terminator==value.end()?value.size():std::size_t(terminator-value.begin())+1;
        p.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(value.data()),count*sizeof(wchar_t)));
    }
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::volume(bool set) {
    const auto handle=native_or_id(arg(0));
    if(!handle)return MMSYSERR_INVALHANDLE;
    const auto value=arg(1);
    if(set)return ::waveOutSetVolume(*handle,value);
    if(!value)return MMSYSERR_INVALPARAM;
    p.memory.check(value,4,Memory::Write);
    DWORD volume=0;
    const auto result=::waveOutGetVolume(*handle,&volume);
    if(result==MMSYSERR_NOERROR)p.memory.store(value,volume,32);
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::position() {
    static_assert(sizeof(MMTIME)==12);
    const auto* device=resolve(arg(0));
    const auto output=arg(1);
    if(!device)return MMSYSERR_INVALHANDLE;
    if(!output || arg(2)<sizeof(MMTIME))return MMSYSERR_INVALPARAM;
    p.memory.check(output,sizeof(MMTIME),Memory::Read|Memory::Write);
    MMTIME time{};
    time.wType=p.memory.load(output,32);
    const auto result=Driver::position(device->native,&time,sizeof time);
    if(result==MMSYSERR_NOERROR)
        p.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(&time),sizeof time));
    return result;
}

template<class Driver>
U32 WaveDeviceSet<Driver>::start_stop(bool start) {
    auto* device=resolve(arg(0));
    if(!device)return MMSYSERR_INVALHANDLE;
    if constexpr(Driver::capture) {
        return start ? ::waveInStart(device->native) : ::waveInStop(device->native);
    } else {
        return start ? ::waveOutRestart(device->native) : ::waveOutPause(device->native);
    }
}

template<class Driver>
void WaveDeviceSet<Driver>::install() {
    const auto add=[&](const char* name,unsigned count,U32(WaveDeviceSet::*function)()) {
        p.register_api("winmm.dll",std::string(Driver::prefix)+name,count,
            [this,function](Process&){return (this->*function)();});
    };
    p.register_api("winmm.dll",std::string(Driver::prefix)+"GetNumDevs",0,
        [](Process&){return Driver::count();});
    add("GetDevCapsA",3,&WaveDeviceSet::capabilities);
    add("Open",6,&WaveDeviceSet::open);
    add("Close",1,&WaveDeviceSet::close);
    add("Reset",1,&WaveDeviceSet::reset);
    add("PrepareHeader",3,&WaveDeviceSet::prepare);
    add("UnprepareHeader",3,&WaveDeviceSet::unprepare);
    add(Driver::capture?"AddBuffer":"Write",3,&WaveDeviceSet::submit);
    add("Message",4,&WaveDeviceSet::message);
    add("GetPosition",3,&WaveDeviceSet::position);
    if constexpr(Driver::capture) {
        p.register_api("winmm.dll","waveInStart",1,[this](Process&){return start_stop(true);});
        p.register_api("winmm.dll","waveInStop",1,[this](Process&){return start_stop(false);});
    } else {
        p.register_api("winmm.dll","waveOutGetVolume",2,[this](Process&){return volume(false);});
        p.register_api("winmm.dll","waveOutSetVolume",2,[this](Process&){return volume(true);});
        p.register_api("winmm.dll","waveOutPause",1,[this](Process&){return start_stop(false);});
        p.register_api("winmm.dll","waveOutRestart",1,[this](Process&){return start_stop(true);});
    }
}

class WaveAudio final:public WaveAudioBackend {
    WaveDeviceSet<Playback> playback;
    WaveDeviceSet<Capture> capture;
    bool dispatching{};
public:
    explicit WaveAudio(Process& p):playback(p),capture(p) {
        playback.install();
        capture.install();
    }
    bool has_pending_buffers() const override {
        return playback.has_pending_buffers() || capture.has_pending_buffers();
    }
    bool has_notifications() const override {
        return !dispatching && (playback.has_notifications() || capture.has_notifications());
    }
    void poll() override {
        if(std::exchange(dispatching,true))return;
        struct Reset {bool& value;~Reset(){value=false;}} reset{dispatching};
        playback.poll();
        capture.poll();
    }
};
}

std::unique_ptr<WaveAudioBackend> install_wave_audio(Process& p) {
    return std::make_unique<WaveAudio>(p);
}
}
#else
namespace wr {
std::unique_ptr<WaveAudioBackend> install_wave_audio(Process&) {return {};}
}
#endif
