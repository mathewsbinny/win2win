#include "win2win/process.hpp"
#include "file_overlap.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <bit>
#include <chrono>
#include <thread>

namespace wr {
namespace {
constexpr U32 pending_status=0x103;
constexpr U32 overlapped_size=20;
constexpr U32 max_transfer=64u*1024u*1024u;
constexpr std::size_t max_pending_bytes=128u*1024u*1024u;
constexpr std::size_t max_pending_operations=64;
constexpr U32 event_modify=0x2;

U32 error(Process& process,U32 value) {
    process.set_error(value);
    return 0;
}

using TranslateStatus=ULONG (WINAPI*)(LONG);
U32 status_error(U32 status) {
    static const auto translate=reinterpret_cast<TranslateStatus>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"),"RtlNtStatusToDosError"));
    return translate?translate(std::bit_cast<LONG>(status)):ERROR_MR_MID_NOT_FOUND;
}
} // namespace

struct FileIoRequest {
    std::shared_ptr<std::FILE> stream;
    std::shared_ptr<Win32State::Event> event;
    std::vector<std::uint8_t> data;
    OVERLAPPED native{};
    HANDLE file{};
    U32 guest{}, buffer{};
    bool write{}, active{};
    ~FileIoRequest() {
        // The kernel can still access both the host OVERLAPPED and its buffer
        // after cancellation. Drain the request before destroying either.
        if(active) {
            ::CancelIoEx(file,&native);
            DWORD ignored{};
            if(native.hEvent)::GetOverlappedResult(file,&native,&ignored,TRUE);
            else {
                // Other requests may signal the shared file first. Check this
                // operation's status before releasing its host buffer.
                while(!::GetOverlappedResult(file,&native,&ignored,FALSE) &&
                      ::GetLastError()==ERROR_IO_INCOMPLETE)
                    ::Sleep(1);
            }
        }
        if(native.hEvent)::CloseHandle(native.hEvent);
    }
};

namespace {
void publish_completion(Process& process,FileIoRequest& request,DWORD bytes,BOOL success,bool signal) {
    request.active=false;
    auto& memory=process.memory;
    memory.check(request.guest,8,Memory::Write);
    if(success && !request.write && bytes) {
        if(bytes>request.data.size())
            throw GuestFault(FaultKind::unsupported,request.guest,"native file I/O exceeded its checked buffer");
        memory.copy_in(request.buffer,std::span(request.data).first(bytes));
    }
    memory.store(request.guest,U32(request.native.Internal),32);
    memory.store(request.guest+4,U32(request.native.InternalHigh),32);
    if(signal && request.event)::SetEvent(reinterpret_cast<HANDLE>(request.event->native));
}

U32 completed_result(Process& process,U32 address,U32 output,U32 status) {
    process.memory.store(output,process.memory.load(address+4,32),32);
    process.set_error(status_error(status));
    return std::bit_cast<std::int32_t>(status)>=0?1u:0u;
}

std::optional<U32> check_completion(Process& process,U32 address,U32 output) {
    poll_file_io(process);
    const auto status=process.memory.load(address,32);
    if(status==pending_status)return {};
    return completed_result(process,address,output,status);
}
} // namespace

void poll_file_io(Process& process) {
    auto& pending=process.state().pending_file_io;
    for(auto it=pending.begin();it!=pending.end();) {
        auto& request=*it->second;
        if(!request.active){++it;continue;}
        DWORD count{};
        const auto done=::GetOverlappedResult(request.file,&request.native,&count,FALSE);
        if(!done && ::GetLastError()==ERROR_IO_INCOMPLETE){++it;continue;}
        publish_completion(process,request,count,done,true);
        it=pending.erase(it);
    }
}

void retire_file_io(Process& process,const std::shared_ptr<std::FILE>& stream) {
    if(!stream)return;
    const auto& handles=process.state().files;
    if(std::any_of(handles.begin(),handles.end(),[&](const auto& entry){return entry.second.stream==stream;}))return;
    for(const auto& [address,request]:process.state().pending_file_io) {
        (void)address;
        if(request->stream==stream && request->active)::CancelIoEx(request->file,&request->native);
    }
}

U32 submit_file_io(Process& process,const Win32State::File& file,std::uintptr_t native,bool write) {
    const auto data=process.argument(1), size=process.argument(2);
    const auto transferred=process.argument(3), address=process.argument(4);
    auto& memory=process.memory;
    if(transferred)memory.check(transferred,4,Memory::Write);
    if(!address) {
        if(transferred)memory.store(transferred,0,32);
        return error(process,ERROR_INVALID_PARAMETER);
    }
    if(size>max_transfer)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"overlapped file I/O exceeds safety bound");
    memory.check(address,overlapped_size,Memory::Read|Memory::Write);
    memory.check(data,size,write?Memory::Read:Memory::Write);

    auto& pending=process.state().pending_file_io;
    if(pending.contains(address))return error(process,ERROR_INVALID_PARAMETER);
    std::size_t queued=0;
    for(const auto& [key,request]:pending){(void)key;queued+=request->data.size();}
    if(pending.size()>=max_pending_operations || size>max_pending_bytes-queued)
        return error(process,ERROR_NOT_ENOUGH_MEMORY);

    auto request=std::make_shared<FileIoRequest>();
    request->file=reinterpret_cast<HANDLE>(native);
    request->stream=file.stream;
    request->guest=address;
    request->buffer=data;
    request->write=write;
    const auto event_token=memory.load(address+16,32);
    if(event_token) {
        const auto& events=process.state().events;
        const auto it=events.find(event_token&~1u);
        if(it==events.end())return error(process,ERROR_INVALID_HANDLE);
        if(!(it->second.access&event_modify))return error(process,ERROR_ACCESS_DENIED);
        request->event=it->second.object;
    }

    request->data.resize(size);
    if(write && size)memory.copy_out(data,request->data);
    request->native.Internal=memory.load(address,32);
    request->native.InternalHigh=memory.load(address+4,32);
    request->native.Offset=memory.load(address+8,32);
    request->native.OffsetHigh=memory.load(address+12,32);
    if(request->event) {
        request->native.hEvent=::CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!request->native.hEvent)return error(process,::GetLastError());
    }

    // Reserve ownership before entering native I/O. An explicit event uses a
    // private native event. With no event Windows signals the file itself.
    pending.emplace(address,request);
    DWORD immediate{};
    if(transferred)memory.store(transferred,0,32);
    const auto result=write?
        ::WriteFile(request->file,request->data.data(),size,transferred?&immediate:nullptr,&request->native):
        ::ReadFile(request->file,request->data.data(),size,transferred?&immediate:nullptr,&request->native);
    const auto failure=result ? 0u : ::GetLastError();
    if(!result && failure==ERROR_IO_PENDING) {
        request->active=true;
        if(request->event)::ResetEvent(reinterpret_cast<HANDLE>(request->event->native));
        memory.store(address,pending_status,32);
        memory.store(address+4,0,32);
        return error(process,failure);
    }

    // Some submissions complete immediately, including requests on synchronous
    // file handles that still supplied a byte-offset OVERLAPPED.
    const auto bytes=result?U32(request->native.InternalHigh):0u;
    const bool signaled=request->native.hEvent &&
        ::WaitForSingleObject(request->native.hEvent,0)==WAIT_OBJECT_0;
    publish_completion(process,*request,bytes,result,signaled);
    pending.erase(address);
    if(transferred)memory.store(transferred,immediate,32);
    return result?1u:error(process,failure);
}

U32 get_overlapped_result(Process& process) {
    const auto file=process.argument(0),address=process.argument(1);
    const auto output=process.argument(2),wait=process.argument(3);
    process.memory.check(address,overlapped_size,Memory::Read);
    if(const auto ready=check_completion(process,address,output))return *ready;
    if(!wait)return error(process,ERROR_IO_INCOMPLETE);

    const auto& state=process.state();
    const auto request=state.pending_file_io.find(address);
    const auto handle=state.files.find(file);
    if(request==state.pending_file_io.end())
        return error(process,handle==state.files.end()?ERROR_INVALID_HANDLE:ERROR_INVALID_PARAMETER);
    if(!request->second->event && (handle==state.files.end() || handle->second.stream!=request->second->stream))
        return error(process,ERROR_INVALID_HANDLE);

    const auto limit=process.options.wait_budget_ms;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(limit);
    auto poll=[&process,address,output,deadline,limit]() -> std::optional<U32> {
        if(auto ready=check_completion(process,address,output))return ready;
        if(std::chrono::steady_clock::now()>=deadline)
            throw GuestFault(FaultKind::budget,process.cpu.eip,
                             "GetOverlappedResult wait budget exhausted ("+std::to_string(limit)+" ms)");
        return {};
    };
    if(process.can_park_guest_worker()) {
        process.park_guest_worker(std::move(poll));
        return 0;
    }
    while(!process.exited()) {
        if(const auto ready=poll())return *ready;
        if(process.is_multithreaded()) {
            process.wait_multithreaded(std::min(deadline,
                std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
            continue;
        }
        if(process.schedule_guest_worker())continue;
        std::this_thread::sleep_until(std::min(deadline,
            std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
    }
    return 0;
}
} // namespace wr
#else
namespace wr {
void poll_file_io(Process&) {}
void retire_file_io(Process&,const std::shared_ptr<std::FILE>&) {}
U32 submit_file_io(Process& p,const Win32State::File&,std::uintptr_t,bool) {p.set_error(50);return 0;}
U32 get_overlapped_result(Process& p) {p.set_error(50);return 0;}
}
#endif
