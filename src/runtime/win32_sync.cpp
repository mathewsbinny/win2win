#include "win32_sync.hpp"
#include "win32_common.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <utility>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <io.h>
#endif

namespace wr {
namespace {
#ifdef _WIN32
HANDLE sync_file_handle(const Win32State::File& f) {
    if(f.pipe)return f.pipe->host.get();
    return reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(f.stream.get())));
}
#endif

constexpr U32 wait_io_completion=0xc0;

bool deliver_user_apcs(Process& process,bool alertable) {
    if(!alertable)return false;
    auto& queues=process.state().user_apcs;
    const auto found=queues.find(process.current_guest_thread_id());
    if(found==queues.end() || found->second.empty())return false;
    auto& queue=found->second;
    while(!queue.empty() && !process.exited()) {
        const auto apc=queue.front();
        queue.pop_front();
        process.callback(apc.callback,std::span(apc.arguments).first(apc.count));
    }
    return true;
}

bool sleep_guest(Process& process,U32 milliseconds,bool alertable=false) {
    if(alertable)process.poll_async_io(true);
    if(deliver_user_apcs(process,alertable))return true;
    if(milliseconds>process.options.wait_budget_ms)
        wait_budget_fault(process,"host sleep",process.options.wait_budget_ms);
    if(!milliseconds){std::this_thread::yield();return false;}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(milliseconds);
    const auto poll=[&process,alertable,deadline]() -> std::optional<U32> {
        if(alertable || process.has_pending_io())process.poll_async_io(true);
        if(process.exited())return 0u;
        if(deliver_user_apcs(process,alertable))return wait_io_completion;
        if(std::chrono::steady_clock::now()>=deadline)return 0u;
        return {};
    };
    if(process.can_park_guest_worker()) {
        process.park_guest_worker(poll);
        return false; // The original API dispatch completes when the worker wakes.
    }
    while(!process.exited()) {
        if(const auto result=poll())return *result==wait_io_completion;
        if(process.is_multithreaded()) {
            const auto wake=process.has_pending_io()?
                std::min(deadline,std::chrono::steady_clock::now()+std::chrono::milliseconds(1)):deadline;
            process.wait_multithreaded(wake);
            continue;
        }
        if(!process.state().callback_depth && process.schedule_guest_worker())continue;
        const auto wake=(process.has_pending_io() || process.has_parked_guest_workers())?
            std::min(deadline,std::chrono::steady_clock::now()+std::chrono::milliseconds(1)):deadline;
        std::this_thread::sleep_until(wake);
    }
    return false;
}

std::u16string synchronization_name(Process& process,U32 pointer,bool unicode) {
    if(!pointer)return {};
#ifdef _WIN32
    if(!unicode) {
        const auto bytes=process.read_string(pointer,32768);
        if(bytes.empty())return {};
        const auto size=int(bytes.size());
        const auto units=::MultiByteToWideChar(CP_ACP,0,bytes.data(),size,nullptr,0);
        if(!units)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"invalid ANSI synchronization object name");
        std::u16string converted(std::size_t(units),u'\0');
        if(!::MultiByteToWideChar(CP_ACP,0,bytes.data(),size,reinterpret_cast<wchar_t*>(converted.data()),units))
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"invalid ANSI synchronization object name");
        return converted;
    }
#endif
    return guest_text(process,pointer,unicode,32768);
}

std::u16string namespace_key(std::u16string name) {
    if(name.starts_with(u"Local\\"))name.erase(0,6);
    return name;
}

template<class Map>
auto named_object(const Map& names,const std::u16string& key) {
    const auto entry=names.find(key);
    using Pointer=typename Map::mapped_type::element_type;
    return entry==names.end()?std::shared_ptr<Pointer>{}:entry->second.lock();
}

constexpr U32 event_modify=0x2u,event_all_access=0x1f0003u,synchronize_access=0x100000u;
constexpr U32 semaphore_modify=0x2u, semaphore_all_access=0x1f0003u;

U32 add_semaphore_handle(Win32State& state,std::shared_ptr<Win32State::Semaphore> object,U32 access) {
    const auto token=state.next_handle;
    state.semaphores.emplace(token,Win32State::SemaphoreHandle{std::move(object),access});
    state.next_handle+=16;
    return token;
}

U32 create_semaphore(Process& process) {
    if (arg(process,0)) throw GuestFault(FaultKind::unsupported,process.cpu.eip,"semaphore security attributes are not implemented");
    const auto initial=arg(process,1), maximum=arg(process,2), pointer=arg(process,3);
    const auto name=namespace_key(synchronization_name(process,pointer,false));
    auto& state=process.state();
    if (!name.empty()) {
        if (named_object(state.event_names,name) || named_object(state.mutex_names,name)) {
            process.set_error(6);
            return 0;
        }
        if (const auto found=state.semaphore_names.find(name);found!=state.semaphore_names.end()) {
            if (auto existing=found->second.lock()) {
                process.set_error(183);
                return add_semaphore_handle(state,std::move(existing),semaphore_all_access);
            }
        }
    }
    if (!maximum || maximum>0x7fffffffu || initial>maximum) {
        process.set_error(87);
        return 0;
    }
    auto semaphore=std::make_shared<Win32State::Semaphore>();
    semaphore->name=name;
    semaphore->count=initial;
    semaphore->maximum=maximum;
#ifdef _WIN32
    const auto native=::CreateSemaphoreA(nullptr,LONG(initial),LONG(maximum),nullptr);
    if (!native) {process.set_error(::GetLastError());return 0;}
    semaphore->native=reinterpret_cast<std::uintptr_t>(native);
    semaphore->close=[native]{::CloseHandle(native);};
#endif
    const auto token=add_semaphore_handle(state,semaphore,semaphore_all_access);
    if (!name.empty()) state.semaphore_names[name]=semaphore;
    process.set_error(0);
    return token;
}

U32 open_semaphore(Process& process) {
    const auto access=arg(process,0), inherit=arg(process,1), pointer=arg(process,2);
    if (inherit) throw GuestFault(FaultKind::unsupported,process.cpu.eip,"semaphore handle inheritance is not implemented");
    if (access&~semaphore_all_access) {process.set_error(5);return 0;}
    if (!pointer) {process.set_error(87);return 0;}
    const auto name=namespace_key(synchronization_name(process,pointer,false));
    auto& state=process.state();
    if (const auto found=state.semaphore_names.find(name);found!=state.semaphore_names.end()) {
        if (auto semaphore=found->second.lock()) return add_semaphore_handle(state,std::move(semaphore),access);
    }
    process.set_error(2);
    return 0;
}

U32 release_semaphore(Process& process) {
    const auto token=arg(process,0), release=arg(process,1), previous=arg(process,2);
    auto& state=process.state();
    const auto found=state.semaphores.find(token);
    if (found==state.semaphores.end()) {process.set_error(6);return 0;}
    if (!(found->second.access&semaphore_modify)) {process.set_error(5);return 0;}
    if (!release || release>0x7fffffffu) {process.set_error(87);return 0;}
    auto& semaphore=*found->second.object;
    auto guard=process.memory.lock();
    if (previous) process.memory.check(previous,4,Memory::Write);
    U32 old_count{};
#ifdef _WIN32
    LONG native_count{};
    if (!::ReleaseSemaphore(reinterpret_cast<HANDLE>(semaphore.native),LONG(release),&native_count)) {
        process.set_error(::GetLastError());
        return 0;
    }
    old_count=U32(native_count);
#else
    if (release>semaphore.maximum-semaphore.count) {process.set_error(298);return 0;}
    old_count=semaphore.count;
    semaphore.count+=release;
#endif
    if (previous) process.memory.store(previous,old_count,32);
    process.notify_sync();
    return 1;
}

U32 exhausted_wait_result(Process& process,U32 timeout,U32 limit) {
    if(timeout>limit)wait_budget_fault(process,"host wait",limit);
    return 258; // WAIT_TIMEOUT
}

constexpr U32 mutex_all_access=0x1f0001u;

U32 add_mutex_handle(Win32State& state,std::shared_ptr<Win32State::Mutex> object,U32 access) {
    const auto token=state.next_handle;
    state.mutexes.emplace(token,Win32State::MutexHandle{std::move(object),access});
    state.next_handle+=16;
    return token;
}

#ifdef _WIN32
void retain_mutex_handle(Win32State::Mutex& mutex,HANDLE handle,bool can_wait) {
    if(mutex.native && (mutex.native_can_wait || !can_wait)) {
        ::CloseHandle(handle);
        return;
    }
    if(mutex.close)mutex.close(false);
    mutex.native=reinterpret_cast<std::uintptr_t>(handle);
    mutex.native_can_wait=can_wait;
    mutex.close=[handle](bool owned) {
        if(owned)::ReleaseMutex(handle);
        ::CloseHandle(handle);
    };
}
#endif

U32 create_mutex(Process& process,bool unicode) {
    const auto security=arg(process,0),initial=arg(process,1),pointer=arg(process,2);
    if(security)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"mutex security descriptors not implemented");
    const auto name=synchronization_name(process,pointer,unicode);
    const auto key=namespace_key(name);
    auto& state=process.state();
    if(named_object(state.event_names,key) || named_object(state.semaphore_names,key)) {
        process.set_error(6);
        return 0;
    }
    auto object=named_object(state.mutex_names,key);
    const bool existing=bool(object);
    if(!object) {
        object=std::make_shared<Win32State::Mutex>();
        object->name=name;
    }
    U32 error=existing?183u:0u;
#ifdef _WIN32
    const auto handle=::CreateMutexW(nullptr,initial!=0,pointer?reinterpret_cast<const wchar_t*>(name.c_str()):nullptr);
    const auto native_error=::GetLastError();
    if(!handle) {process.set_error(native_error);return 0;}
    error=native_error;
    retain_mutex_handle(*object,handle,true);
#endif
    if(initial && error!=183) {
        object->owner=process.current_guest_thread_id();
        object->depth=1;
        state.owned_mutexes.emplace(object.get(),object);
    }
    const auto token=add_mutex_handle(state,object,mutex_all_access);
    if(!key.empty() && !existing)state.mutex_names[key]=object;
    process.set_error(error);
    return token;
}

U32 open_mutex(Process& process,bool unicode) {
    const auto access=arg(process,0),inherit=arg(process,1),pointer=arg(process,2);
    if(inherit)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"mutex handle inheritance is not implemented");
    if(access&~mutex_all_access) {process.set_error(5);return 0;}
    if(!pointer) {process.set_error(87);return 0;}
    const auto name=synchronization_name(process,pointer,unicode);
    const auto key=namespace_key(name);
    auto& state=process.state();
    if(named_object(state.event_names,key) || named_object(state.semaphore_names,key)) {
        process.set_error(6);
        return 0;
    }
    auto object=named_object(state.mutex_names,key);
#ifdef _WIN32
    if(!object) {
        object=std::make_shared<Win32State::Mutex>();
        object->name=name;
    }
    const auto handle=::OpenMutexW(access,FALSE,reinterpret_cast<const wchar_t*>(name.c_str()));
    if(!handle) {process.set_error(::GetLastError());return 0;}
    retain_mutex_handle(*object,handle,(access&synchronize_access)!=0);
#else
    if(!object) {process.set_error(2);return 0;}
#endif
    const auto token=add_mutex_handle(state,object,access);
    if(!key.empty())state.mutex_names[key]=object;
    return token;
}

U32 release_mutex(Process& process) {
    const auto found=process.state().mutexes.find(arg(process,0));
    if(found==process.state().mutexes.end()) {process.set_error(6);return 0;}
    auto& mutex=*found->second.object;
    if(mutex.owner!=process.current_guest_thread_id()) {process.set_error(288);return 0;}
#ifdef _WIN32
    if(mutex.depth==1 && !::ReleaseMutex(reinterpret_cast<HANDLE>(mutex.native))) {
        process.set_error(::GetLastError());
        return 0;
    }
#endif
    if(!--mutex.depth) {
        mutex.owner=0;
        process.state().owned_mutexes.erase(&mutex);
        process.notify_sync();
    }
    return 1;
}

constexpr U32 wait_abandoned=128;
constexpr U32 wait_timeout=258;
constexpr U32 wait_failed=0xffffffffu;
constexpr U32 max_wait_handles=64;

struct WaitObject {
    U32 thread{};
    bool process{};
    std::shared_ptr<Win32State::Event> event;
    std::shared_ptr<Win32State::Mutex> mutex;
    std::shared_ptr<Win32State::Semaphore> semaphore;
    std::shared_ptr<std::FILE> file;
    std::uintptr_t native_file{};

    const void* identity(Process& guest) const {
        // Different guest handles can refer to the same thread or process.
        if(thread)return guest.guest_thread_settings(thread);
        if(process)return &guest;
        if(event)return event.get();
        if(mutex)return mutex.get();
        if(file)return file.get();
        return semaphore.get();
    }
};

bool resolve_wait_object(Process& process,U32 token,WaitObject& object,bool allow_pseudo) {
    auto& state=process.state();
    if((allow_pseudo || token!=guest_thread_handle) && process.guest_thread_signaled(token).has_value())
        object.thread=token;
    else if((allow_pseudo && token==guest_process_handle) || state.process_aliases.contains(token)) {
        if(!require_process_access(process,token,synchronize_access))return false;
        object.process=true;
    }
    else if(const auto event=state.events.find(token);event!=state.events.end()) {
        if(!(event->second.access&synchronize_access)){process.set_error(5);return false;}
        object.event=event->second.object;
    }
    else if(const auto semaphore=state.semaphores.find(token);semaphore!=state.semaphores.end()) {
        if(!(semaphore->second.access&synchronize_access)) {process.set_error(5);return false;}
        object.semaphore=semaphore->second.object;
    } else if(const auto mutex=state.mutexes.find(token);mutex!=state.mutexes.end()) {
        if(!(mutex->second.access&synchronize_access)) {process.set_error(5);return false;}
        object.mutex=mutex->second.object;
#ifdef _WIN32
    } else if(const auto file=state.files.find(token);file!=state.files.end() && file->second.overlapped) {
        object.file=file->second.stream;
        object.native_file=reinterpret_cast<std::uintptr_t>(sync_file_handle(file->second));
#endif
    } else {
        process.set_error(6);
        return false;
    }
    return true;
}

U32 acquire_guest_mutex(Win32State& state,const std::shared_ptr<Win32State::Mutex>& mutex,
                        U32 owner,U32 index) {
    mutex->owner=owner;
    if(mutex->depth++==0)state.owned_mutexes.emplace(mutex.get(),mutex);
    return std::exchange(mutex->abandoned,false)?wait_abandoned+index:index;
}

U32 probe_wait(Process& process,std::span<WaitObject> objects,bool wait_all,U32 timeout) {
    const auto owner=process.current_guest_thread_id();
    U32 ready_index=U32(objects.size());
#ifdef _WIN32
    std::array<HANDLE,max_wait_handles> native{};
    std::array<U32,max_wait_handles> native_index{};
    U32 native_count=0;
#else
    (void)timeout;
#endif
    for(U32 index=0;index<objects.size();++index) {
        auto& object=objects[index];
        bool ready;
        if(object.thread) {
            const auto signaled=process.guest_thread_signaled(object.thread);
            if(!signaled) {process.set_error(6);return wait_failed;}
            ready=*signaled;
        } else if(object.process) {
            ready=process.exited();
        } else {
#ifdef _WIN32
            // All guest threads share one host thread. Prevent the kernel from
            // treating a different guest's ownership as a recursive acquisition.
            if(!object.mutex || !object.mutex->owner) {
                native_index[native_count]=index;
                native[native_count++]=reinterpret_cast<HANDLE>(object.event?object.event->native:
                    object.mutex?object.mutex->native:object.file?object.native_file:object.semaphore->native);
                continue;
            }
#endif
            ready=object.mutex ? !object.mutex->owner || object.mutex->owner==owner :
                object.event ? object.event->signaled : object.semaphore->count!=0;
        }
        if(wait_all && !ready)return wait_timeout;
        if(!wait_all && ready) {
            ready_index=index;
            break;
        }
    }
    U32 abandoned_index=U32(objects.size());
#ifdef _WIN32
    if(native_count) {
        const auto result=::WaitForMultipleObjects(native_count,native.data(),wait_all,
            ready_index<objects.size()?0u:timeout);
        if(result==WAIT_FAILED) {process.set_error(::GetLastError());return wait_failed;}
        if(result>=WAIT_ABANDONED_0 && result<WAIT_ABANDONED_0+native_count) {
            abandoned_index=native_index[result-WAIT_ABANDONED_0];
            if(!wait_all)ready_index=abandoned_index;
        } else if(result<native_count) {
            if(!wait_all)ready_index=native_index[result];
        } else if(result!=WAIT_TIMEOUT || wait_all) {
            return U32(result);
        }
    }
#endif
    const auto consume=[&](U32 index) {
        auto& object=objects[index];
        if(object.mutex)return acquire_guest_mutex(process.state(),object.mutex,owner,index);
#ifndef _WIN32
        if(object.semaphore)--object.semaphore->count;
        if(object.event && !object.event->manual_reset)object.event->signaled=false;
#endif
        return index;
    };
    if(!wait_all) {
        if(ready_index==objects.size())return wait_timeout;
        const auto acquired=consume(ready_index);
        return abandoned_index<objects.size()?wait_abandoned+abandoned_index:acquired;
    }
    for(U32 index=0;index<objects.size();++index)
        if(consume(index)>=wait_abandoned)abandoned_index=std::min(abandoned_index,index);
    return abandoned_index<objects.size()?wait_abandoned:0u;
}

U32 wait_objects(Process& process,std::span<const U32> tokens,bool wait_all,bool alertable,U32 timeout,bool allow_pseudo=false,
                 std::function<U32(U32)> completion={}) {
    const auto finish=[completion](U32 status){return completion?completion(status):status;};
    std::array<WaitObject,max_wait_handles> storage{};
    auto objects=std::span(storage).first(tokens.size());
    std::set<U32> seen_tokens;
    std::set<const void*> seen_objects;
    for(std::size_t index=0;index<tokens.size();++index) {
        auto& object=objects[index];
        if(!resolve_wait_object(process,tokens[index],object,allow_pseudo))return finish(wait_failed);
        if(wait_all) {
            const auto identity=object.identity(process);
            if(!seen_tokens.insert(tokens[index]).second ||
               (identity && !seen_objects.insert(identity).second)) {
                process.set_error(87);
                return finish(wait_failed);
            }
        }
    }
    const auto limit=process.options.wait_budget_ms;
    const auto deadline=std::chrono::steady_clock::now()+
        std::chrono::milliseconds(std::min(timeout,limit));
    for(;;) {
        if(completion)(void)process.pump_guest_apartment();
        process.poll_async_io(true);
        if(deliver_user_apcs(process,alertable))return finish(wait_io_completion);
        if(process.exited())return 0;
        const auto result=probe_wait(process,objects,wait_all,0);
        if(result!=wait_timeout)return finish(result);
        if(std::chrono::steady_clock::now()>=deadline)break;
        if(process.can_park_guest_worker()) {
            // Retain the validated objects across scheduling slices. Polling
            // completes the original API dispatch without consuming guest steps.
            process.park_guest_worker([&process,storage=std::move(storage),
                count=tokens.size(),wait_all,alertable,timeout,limit,deadline,completion,finish]() mutable -> std::optional<U32> {
                if(completion)(void)process.pump_guest_apartment();
                process.poll_async_io(true);
                if(std::chrono::steady_clock::now()>=deadline)
                    return finish(exhausted_wait_result(process,timeout,limit));
                if(deliver_user_apcs(process,alertable))return finish(wait_io_completion);
                if(process.exited())return 0;
                const auto polled=probe_wait(process,std::span(storage).first(count),wait_all,0);
                if(polled!=wait_timeout)return finish(polled);
                return {};
            });
            return 0; // The scheduler supplies the actual API result on wake.
        }
        if(process.is_multithreaded()) {
            process.wait_multithreaded(std::min(deadline,
                std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
            continue;
        }
        if(process.schedule_guest_worker())continue;
        if(process.has_parked_guest_workers() || process.has_pending_io()) {
            // Revisit parked workers and WinMM callbacks before blocking for
            // the rest of the timeout on native objects.
            std::this_thread::sleep_until(std::min(deadline,
                std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
            continue;
        }

        // No guest can run. Native objects may still be signaled externally.
        const auto remaining=std::max<std::int64_t>(0,std::chrono::ceil<std::chrono::milliseconds>(
            deadline-std::chrono::steady_clock::now()).count());
        const auto blocked=probe_wait(process,objects,wait_all,U32(remaining));
        if(blocked!=wait_timeout)return finish(blocked);
        std::this_thread::sleep_until(deadline);
        break;
    }
    return finish(exhausted_wait_result(process,timeout,limit));
}

U32 co_wait_for_handles(Process& process) {
    constexpr U32 invalid = 0x80070057u, no_sync = 0x80010120u, pending = 0x80010115u;
    constexpr U32 not_supported = 0x80004021u;
    constexpr U32 wait_all = 1, alertable = 2, input_available = 4, dispatch_calls = 8;
    constexpr U32 dispatch_window_messages = 16;
    constexpr U32 known_flags = wait_all|alertable|input_available|dispatch_calls|dispatch_window_messages;
    const auto flags=arg(process,0), requested=arg(process,1), count=arg(process,2);
    const auto handles=arg(process,3), index=arg(process,4);
    if(!index || (!handles && count) || count>max_wait_handles)return invalid;
    if(flags&~known_flags) {
        process.memory.store(index,0,32);
        return invalid;
    }
    if(flags&dispatch_window_messages)return not_supported;
    process.memory.check(index,4,Memory::Write);
    if(!count) {
        process.memory.store(index,0,32);
        return no_sync;
    }
    std::array<U32,max_wait_handles> tokens{};
    const auto active=std::span(tokens).first(count);
    process.memory.copy_out(handles,std::span(reinterpret_cast<std::uint8_t*>(active.data()),active.size_bytes()));
    const auto& thread=*process.guest_thread_settings(guest_thread_handle);
    const bool sta=thread.com_initialization_count && thread.com_apartment_threaded;
    const auto complete=[&process,index,sta](U32 result) {
        // STA modal waits leave the index untouched when no object was acquired.
        if(sta && (result==wait_timeout || result==wait_failed))return pending;
        process.memory.store(index,result,32);
        if(result==wait_timeout)return pending;
        if(sta)return 0u;
        if(result==wait_failed || result==wait_io_completion ||
           (result>=wait_abandoned && result<wait_abandoned+max_wait_handles)) {
            const auto error=process.last_error;
            if(error)return (error&0x80000000u)?error:0x80070000u|(error&0xffffu);
            if(result==wait_failed)return 0x80004005u;
        }
        return 0u;
    };
    return wait_objects(process,active,(flags&wait_all)!=0,(flags&alertable)!=0,
                        std::min(requested,process.options.wait_budget_ms),false,complete);
}

U32 wait_single(Process& process,bool alertable) {
    const std::array<U32,1> tokens{arg(process,0)};
    // Windows accepts current-thread and current-process handles only in single waits.
    return wait_objects(process,tokens,false,alertable,arg(process,1),true);
}

Win32State::CriticalSection& critical_section(Process& process, U32 address) {
    auto& sections=process.state().critical_sections;
    const auto found=sections.find(address);
    if (found==sections.end())
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"uninitialized critical section");
    return found->second;
}

void write_critical_owner(Process& process,U32 address,Win32State::CriticalSection& section,
                          U32 owner,U32 depth) {
    process.memory.check(address,24,Memory::Write);
    process.memory.store(address+4,depth-1,32);
    process.memory.store(address+8,depth,32);
    process.memory.store(address+12,owner,32);
    section={owner,depth};
}

U32 enter_critical_section(Process& process) {
    return enter_critical_section_at(process, arg(process,0), [] { return 0u; });
}
} // namespace

[[noreturn]] void wait_budget_fault(Process& process,const char* operation,U32 limit) {
    throw GuestFault(FaultKind::budget,process.cpu.eip,std::string(operation)+
        " exceeds the runtime API wait budget ("+std::to_string(limit)+" ms)");
}

U32 create_event(Process& process,U32 security,bool manual_reset,bool signaled,U32 pointer) {
    if(security)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"event security attributes are not implemented");
    const auto name=namespace_key(synchronization_name(process,pointer,false));
    auto& state = process.state();
    std::shared_ptr<Win32State::Event> event;
    if (!name.empty()) {
        if (named_object(state.semaphore_names,name) || named_object(state.mutex_names,name)) {
            process.set_error(6);
            return 0;
        }
        event=named_object(state.event_names,name);
    }

    const bool existing = bool(event);
    if (!event) {
        event=std::make_shared<Win32State::Event>();
        event->name=name;
        event->manual_reset=manual_reset;
        event->signaled=signaled;
#ifdef _WIN32
        // Resolve names in the guest namespace and allocate an unnamed host
        // event so a guest name cannot attach to an unrelated host application.
        const auto handle=::CreateEventA(nullptr,event->manual_reset,event->signaled,nullptr);
        if (!handle) {process.set_error(::GetLastError());return 0;}
        event->native=reinterpret_cast<std::uintptr_t>(handle);
        event->close=[handle]{::CloseHandle(handle);};
#endif
        if (!name.empty()) state.event_names[name]=event;
    }
    const auto handle=state.next_handle;
    state.next_handle+=16;
    state.events.emplace(handle,Win32State::EventHandle{std::move(event),event_all_access});
    process.set_error(existing?183u:0u);
    return handle;
}

U32 change_event(Process& process, bool signal) {
    auto& events=process.state().events;
    const auto found=events.find(arg(process,0));
    if (found==events.end()) {process.set_error(6);return 0;}
    if(!(found->second.access&event_modify)){process.set_error(5);return 0;}
    auto& event=*found->second.object;
#ifdef _WIN32
    const auto handle=reinterpret_cast<HANDLE>(event.native);
    if (!(signal ? ::SetEvent(handle) : ::ResetEvent(handle))) {
        process.set_error(::GetLastError());
        return 0;
    }
#else
    event.signaled=signal;
#endif
    if (signal) process.notify_sync();
    return 1;
}

U32 wait_multiple(Process& process,bool extended) {
    const auto count=arg(process,0);
    if(!count || count>max_wait_handles) {process.set_error(87);return wait_failed;}
    std::array<U32,max_wait_handles> tokens{};
    auto active=std::span(tokens).first(count);
    // Read all guest handles before acquiring or consuming any objects.
    process.memory.copy_out(arg(process,1),std::span(reinterpret_cast<std::uint8_t*>(active.data()),active.size_bytes()));
    return wait_objects(process,active,arg(process,2)!=0,extended && arg(process,4),arg(process,3));
}

bool close_event(Win32State& state, U32 handle) {
    const auto found=state.events.find(handle);
    if (found==state.events.end()) return false;
    const auto& event=found->second.object;
    if (event.use_count()==1 && !event->name.empty()) state.event_names.erase(event->name);
    state.events.erase(found);
    return true;
}

bool close_semaphore(Win32State& state,U32 token) {
    const auto found=state.semaphores.find(token);
    if (found==state.semaphores.end()) return false;
    const auto& semaphore=found->second.object;
    if (semaphore.use_count()==1 && !semaphore->name.empty()) state.semaphore_names.erase(semaphore->name);
    state.semaphores.erase(found);
    return true;
}

bool close_mutex(Win32State& state,U32 token) {
    auto entry=state.mutexes.extract(token);
    if(entry.empty())return false;
    const auto& mutex=entry.mapped().object;
    if(!mutex->owner || mutex.use_count()!=2)return true;

#ifdef _WIN32
    // Drop the host handle without releasing ownership. Windows removes the
    // name when its final handle closes, even if a thread still owns the lock.
    mutex->close(false);
    mutex->close=nullptr;
    mutex->native=0;
    mutex->native_can_wait=false;
    if(!mutex->name.empty()) {
        const auto handle=::OpenMutexW(SYNCHRONIZE,FALSE,
            reinterpret_cast<const wchar_t*>(mutex->name.c_str()));
        if(handle) {
            retain_mutex_handle(*mutex,handle,true);
            return true;
        }
    }
#endif
    state.owned_mutexes.erase(mutex.get());
    return true;
}

void initialize_critical_section(Process& process, U32 address) {
    auto& sections=process.state().critical_sections;
    if (sections.contains(address))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"critical section initialized twice");
    process.memory.check(address,24,Memory::Write);
    zero(process.memory,address,24);
    process.memory.store(address+4,0xffffffffu,32);
    sections.try_emplace(address);
}

bool try_enter_critical_section(Process& process,U32 address) {
    if(process.fast_cs_enabled())return process.fast_cs_try_enter(address,process.current_guest_thread_id());
    auto& section=critical_section(process,address);
    const auto thread=process.current_guest_thread_id();
    if (section.owner && section.owner!=thread) return false;
    if (section.depth==0x7fffffffu)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"critical section recursion count overflow");
    write_critical_owner(process,address,section,thread,section.depth+1);
    return true;
}

U32 enter_critical_section_at_fn(Process& process, U32 address, std::function<U32()> acquired) {
    if (try_enter_critical_section(process,address)) return acquired();
    const auto limit=process.options.wait_budget_ms;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(limit);
    const auto poll=[&process,address,deadline,limit,acquired]() -> std::optional<U32> {
        if(std::chrono::steady_clock::now()>=deadline)
            wait_budget_fault(process,"guest critical section wait",limit);
        if (try_enter_critical_section(process,address)) return acquired();
        return {};
    };
    if (process.can_park_guest_worker()) {
        process.park_guest_worker(poll);
        return 0;
    }
    while (!process.exited()) {
        if (const auto result=poll()) return *result;
        if (process.is_multithreaded()) {
            process.wait_multithreaded(std::min(deadline,
                std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
            continue;
        }
        if (process.schedule_guest_worker()) continue;
        if (!process.has_parked_guest_workers())
            throw GuestFault(FaultKind::budget,process.cpu.eip,"no runnable guest can release the critical section");
        std::this_thread::sleep_until(std::min(deadline,
            std::chrono::steady_clock::now()+std::chrono::milliseconds(1)));
    }
    return 0;
}

void leave_critical_section(Process& process,U32 address) {
    if(process.fast_cs_enabled()) {
        if(!process.fast_cs_leave(address,process.current_guest_thread_id()))
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"critical section is not owned (fast_cs)");
        return;
    }
    auto& section=critical_section(process,address);
    // Native ntdll!RtlLeaveCriticalSection decrements RecursionCount and clears
    // OwningThread when depth reaches 0 without faulting on cross-thread handoff
    // (used by real Win32 job/audio engines); still trap leaving an unowned lock.
    if (!section.depth)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,
            "critical section is not owned (address="+hex(address)+
            ", owner="+std::to_string(section.owner)+", depth=0, current="+
            std::to_string(process.current_guest_thread_id())+")");
    const auto depth=section.depth-1;
    write_critical_owner(process,address,section,depth?section.owner:0,depth);
    if (!depth) process.notify_sync();
}

namespace {
constexpr U32 critical_section_spin_mask = 0x00ffffffu;
constexpr U32 critical_section_no_debug_info = 0x01000000u;

U32 guest_spin_count(const Process& process, U32 spin) {
    return process.options.guest_processor_count > 1 ? spin & critical_section_spin_mask : 0u;
}
} // namespace

void install_critical_section_ex(Process& p) {
    kernel(p,"InitializeCriticalSectionEx",3,[](auto& q){
        const auto address = arg(q,0), spin = arg(q,1), flags = arg(q,2);
        // The documented debug-info flag is in the high byte. Windows ignores
        // unused low flag bits, but rejects invalid spin counts and high flags.
        if ((spin & ~critical_section_spin_mask) ||
            (flags & ~(critical_section_spin_mask | critical_section_no_debug_info))) {
            q.set_error(87);
            return 0u;
        }
        initialize_critical_section(q,address);
        q.memory.store(address,0xffffffffu,32); // No guest debug record allocated.
        q.memory.store(address+20,guest_spin_count(q,spin)|(flags&critical_section_no_debug_info),32);
        return 1u;
    });
}

void install_slist_initializers(Process& p) {
    const auto initialize = [](Process& q) {
        // SLIST_HEADER is eight bytes in the guest's Win32 ABI.
        q.memory.fill(arg(q,0),8,0);
        return 0u;
    };
    kernel(p,"InitializeSListHead",1,initialize);
    p.register_api("ntdll.dll","RtlInitializeSListHead",1,initialize);
}

namespace {
// A PE32 header stores a 32-bit first entry and a 16-bit depth. Native
// WoW64 exports preserve the upper 16 bits across these operations.
constexpr std::uint64_t slist_header(std::uint64_t current,U32 first,std::uint16_t depth) {
    return (current & 0xffff000000000000ull) | (std::uint64_t(depth)<<32) | first;
}

U32 slist_push(Process& p) {
    const auto head=arg(p,0), entry=arg(p,1);
    auto current=p.memory.atomic_load64(head);
    for (;;) {
        const auto first=U32(current);
        p.memory.store(entry,first,32);
        const auto updated=slist_header(current,entry,std::uint16_t((current>>32)+1));
        if (p.memory.atomic_cmpxchg64(head,current,updated)) return first;
    }
}

U32 slist_remove(Process& p,bool flush) {
    const auto head=arg(p,0);
    auto current=p.memory.atomic_load64(head);
    while (const auto first=U32(current)) {
        const auto next=flush?0u:p.memory.load(first,32);
        const auto depth=flush?std::uint16_t{0}:std::uint16_t((current>>32)-1);
        if (p.memory.atomic_cmpxchg64(head,current,slist_header(current,next,depth))) return first;
    }
    return 0;
}
} // namespace

void install_slist_operations(Process& p) {
    const auto pop=[](Process& q){return slist_remove(q,false);};
    const auto flush=[](Process& q){return slist_remove(q,true);};
    const auto depth=[](Process& q){return U32(std::uint16_t(q.memory.atomic_load64(arg(q,0))>>32));};
    kernel(p,"InterlockedPushEntrySList",2,slist_push);
    kernel(p,"InterlockedPopEntrySList",1,pop);
    kernel(p,"InterlockedFlushSList",1,flush);
    kernel(p,"QueryDepthSList",1,depth);
    p.register_api("ntdll.dll","RtlInterlockedPushEntrySList",2,slist_push);
    p.register_api("ntdll.dll","RtlInterlockedPopEntrySList",1,pop);
    p.register_api("ntdll.dll","RtlInterlockedFlushSList",1,flush);
    p.register_api("ntdll.dll","RtlQueryDepthSList",1,depth);
    p.register_api("ntdll.dll","RtlFirstEntrySList",1,[](Process& q){
        return U32(q.memory.atomic_load64(arg(q,0)));
    });
}

void install_sync_apis(Process& p) {
    kernel(p,"InitializeCriticalSection",1,[](auto& q){initialize_critical_section(q,arg(q,0));return 0u;});
    kernel(p,"InitializeCriticalSectionAndSpinCount",2,[](auto& q){
        const auto address = arg(q,0);
        const auto spin = arg(q,1);
        initialize_critical_section(q,address);
        q.memory.store(address+20,guest_spin_count(q,spin),32);
        return 1u;
    });
    kernel(p,"SetCriticalSectionSpinCount",2,[](auto& q){
        const auto address = arg(q,0);
        (void)critical_section(q,address);
        const auto previous = q.memory.load(address+20,32);
        const auto spin = guest_spin_count(q,arg(q,1));
        q.memory.store(address+20,(previous&~critical_section_spin_mask)|spin,32);
        return previous&critical_section_spin_mask;
    });
    kernel(p,"EnterCriticalSection",1,enter_critical_section);
    kernel(p,"TryEnterCriticalSection",1,[](auto& q){return U32(try_enter_critical_section(q,arg(q,0)));});
    kernel(p,"LeaveCriticalSection",1,[](auto& q){leave_critical_section(q,arg(q,0));return 0u;});
    kernel(p,"DeleteCriticalSection",1,[](auto& q){
        const auto address=arg(q,0);
        if (critical_section(q,address).depth)
            throw GuestFault(FaultKind::unsupported,q.cpu.eip,"cannot delete owned critical section");
        q.state().critical_sections.erase(address);
        return 0u;
    });
    kernel(p,"CreateMutexA",3,[](auto& q){return create_mutex(q,false);});
    kernel(p,"CreateMutexW",3,[](auto& q){return create_mutex(q,true);});
    kernel(p,"OpenMutexA",3,[](auto& q){return open_mutex(q,false);});
    kernel(p,"OpenMutexW",3,[](auto& q){return open_mutex(q,true);});
    kernel(p,"ReleaseMutex",1,release_mutex);
    kernel(p,"CreateEventA",4,[](auto& q){
        return create_event(q,arg(q,0),arg(q,1)!=0,arg(q,2)!=0,arg(q,3));
    });
    kernel(p,"SetEvent",1,[](auto& q){return change_event(q,true);});
    kernel(p,"ResetEvent",1,[](auto& q){return change_event(q,false);});
    kernel(p,"CreateSemaphoreA",4,create_semaphore);
    kernel(p,"OpenSemaphoreA",3,open_semaphore);
    kernel(p,"ReleaseSemaphore",3,release_semaphore);
    kernel(p,"WaitForMultipleObjects",4,[](auto& q){return wait_multiple(q,false);});
    kernel(p,"WaitForMultipleObjectsEx",5,[](auto& q){return wait_multiple(q,true);});
    p.register_api("ole32.dll","CoWaitForMultipleHandles",5,co_wait_for_handles);
    kernel(p,"WaitForSingleObject",2,[](auto& q){return wait_single(q,false);});
    kernel(p,"WaitForSingleObjectEx",3,[](auto& q){return wait_single(q,arg(q,2)!=0);});
    kernel(p,"QueueUserAPC",3,[](auto& q){
        const std::array<U32,1> arguments{arg(q,2)};
        if(!q.queue_guest_apc_for_handle(arg(q,1),arg(q,0),arguments)) {
            q.set_error(6);
            return 0u;
        }
        return 1u;
    });
    kernel(p,"InterlockedIncrement",1,[](auto& q){
        return q.memory.atomic_rmw(arg(q,0),32,[](U32 value){return value+1;})+1;
    });
    kernel(p,"InterlockedDecrement",1,[](auto& q){
        return q.memory.atomic_rmw(arg(q,0),32,[](U32 value){return value-1;})-1;
    });
    kernel(p,"InterlockedExchange",2,[](auto& q){
        return q.memory.atomic_xchg(arg(q,0),32,arg(q,1));
    });
    kernel(p,"InterlockedExchangeAdd",2,[](auto& q){
        const auto delta=arg(q,1);
        return q.memory.atomic_rmw(arg(q,0),32,[delta](U32 value){return value+delta;});
    });
    kernel(p,"InterlockedCompareExchange",3,[](auto& q){
        auto expected=arg(q,2);
        q.memory.atomic_cmpxchg(arg(q,0),32,expected,arg(q,1));
        return expected;
    });
    kernel(p,"Sleep",1,[](auto& q){sleep_guest(q,arg(q,0));return 0u;});
    kernel(p,"SleepEx",2,[](auto& q){
        return sleep_guest(q,arg(q,0),arg(q,1)!=0)?wait_io_completion:0u;
    });
    kernel(p,"SwitchToThread",0,[](auto& q){if(q.schedule_guest_worker())return 1u;std::this_thread::yield();return 0u;});
}
}
