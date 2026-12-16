#include "win2win/process.hpp"
#include "win2win/interpreter.hpp"
#include "file_overlap.hpp"
#include "process_internal.hpp"
#include "boundary_profile.hpp"
#include "process_exceptions.hpp"
#include "diagnostics.hpp"
#include "win2win/win32_state.hpp"
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <syncstream>
namespace wr {
namespace {
void write_transfer(std::ostream& out,const Process::Transfer& transfer) {
    out<<"{\"sequence\":"<<transfer.sequence<<",\"pc\":"<<transfer.pc
        <<",\"return\":"<<transfer.return_address<<",\"thread_id\":"<<transfer.thread_id
        <<",\"callback_depth\":"<<transfer.callback_depth<<",\"api\":"<<quote(transfer.api)
        <<",\"arguments\":[";
    for(std::size_t index=0;index<transfer.arguments.size();++index) {
        if(index)out<<',';
        out<<transfer.arguments[index];
    }
    out<<"],\"detail\":"<<(transfer.wide_detail?detail::quote_wide(*transfer.wide_detail):quote(transfer.detail))
       <<",\"completed\":"<<(transfer.completed?"true":"false");
    if(transfer.completed)
        out<<",\"result\":"<<transfer.result<<",\"last_error\":"<<transfer.last_error;
    if(transfer.result_high)out<<",\"result_high\":"<<*transfer.result_high;
    out<<'}';
}

unsigned protection(U32 value) {
    switch(value){case 0x01:return 0;case 0x02:return Memory::Read;case 0x04:return Memory::Read|Memory::Write;
    case 0x10:return Memory::Execute;case 0x20:return Memory::Execute|Memory::Read;case 0x40:return Memory::Execute|Memory::Read|Memory::Write;
    default:throw std::runtime_error("unsupported page protection (guard/copy-on-write/cache modifiers not implemented)");}
}
U32 native_protection(unsigned value){switch(value){case 0:return 1;case 1:return 2;case 2:case 3:return 4;case 4:return 0x10;case 5:return 0x20;case 6:case 7:return 0x40;default:throw std::runtime_error("invalid guest protection state");}}
using detail::canonical;
using detail::page_size;
using detail::stack_emergency;
constexpr std::size_t indirect_site_record_limit=4096;
}
Win32State& Process::state(){return *win32_;}
void Process::poll_async_io(bool force) {
    if(winsock_)winsock_->poll(force);
    if(wave_audio_)wave_audio_->poll();
    if(!win32_->pending_file_io.empty())poll_file_io(*this);
}

bool Process::has_pending_io() const {
    return !win32_->pending_file_io.empty() || (wave_audio_ && wave_audio_->has_notifications()) ||
        (winsock_ && winsock_->has_pending_io());
}
Process::FastCS* Process::get_fast_cs(U32 addr) {
    {
        std::shared_lock sl(fast_cs_mu_);
        if(const auto it=fast_cs_map_.find(addr); it!=fast_cs_map_.end())return it->second.get();
    }
    std::unique_lock ul(fast_cs_mu_);
    auto& slot=fast_cs_map_[addr];
    if(!slot)slot=std::make_unique<FastCS>();
    return slot.get();
}
bool Process::fast_cs_try_enter(U32 addr,U32 thread_id) {
    auto* cs=get_fast_cs(addr);
    if(cs->owner.load(std::memory_order_relaxed)==thread_id) {
        ++cs->depth;
        return true;
    }
    U32 expected=0u;
    if(!cs->owner.compare_exchange_strong(expected,thread_id,std::memory_order_seq_cst,std::memory_order_relaxed))
        return false;
    cs->depth=1u;
    return true;
}
bool Process::fast_cs_enter(U32 addr,U32 thread_id) {
    if(fast_cs_try_enter(addr,thread_id))return true;
    auto* cs=get_fast_cs(addr);
    cs->waiters.fetch_add(1u,std::memory_order_seq_cst);
    for(;;) {
        if(mt_exited_.load(std::memory_order_acquire)) {
            cs->waiters.fetch_sub(1u,std::memory_order_seq_cst);
            return false;
        }
        U32 expected=0u;
        if(cs->owner.compare_exchange_weak(expected,thread_id,std::memory_order_seq_cst,std::memory_order_seq_cst))break;
        cs->owner.wait(expected,std::memory_order_relaxed);
    }
    cs->waiters.fetch_sub(1u,std::memory_order_seq_cst);
    cs->depth=1u;
    return true;
}
bool Process::fast_cs_leave(U32 addr,U32 thread_id) {
    (void)thread_id;
    auto* cs=get_fast_cs(addr);
    if(cs->owner.load(std::memory_order_relaxed)==0u || cs->depth==0u)return false;
    if(--cs->depth==0u) {
        cs->owner.store(0u,std::memory_order_seq_cst);
        if(cs->waiters.load(std::memory_order_seq_cst)!=0u)cs->owner.notify_one();
        notify_sync();
    }
    return true;
}
bool Process::run_fast_mt_api(Cpu& ctx,U32 eip,U32 thread_id,std::map<U32,U32>& tls,U32& last_err) {
    if(!boundary_profile_)return try_fast_mt_api(ctx,eip,thread_id,tls,last_err);
    BoundaryProfile::Call sample(boundary_profile_.get(),eip,0,true);
    const auto completed=try_fast_mt_api(ctx,eip,thread_id,tls,last_err);
    sample.cancelled=!completed;
    return completed;
}

bool Process::try_fast_mt_api(Cpu& ctx,U32 eip,U32 thread_id,std::map<U32,U32>& tls,U32& last_err) {
    if(!options.play_mode || options.crash_context || diagnostics_ || !options.trace_apis.empty())return false;
    auto arg=[&](unsigned i)->U32 { return memory.load(ctx.r[ESP]+4u+i*4u,32); };
    if(eip==fast_apis_.tls_get) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 slot=arg(0);
        if(slot>=1088u)return false;
        last_err=0u;
        if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,0u,32);
        const auto it=tls.find(slot);
        ctx.r[EAX]=(it!=tls.end())?it->second:0u;
        ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.tls_set) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 slot=arg(0);
        if(slot>=1088u)return false;
        tls[slot]=arg(1);
        ctx.r[EAX]=1u; ctx.r[ESP]+=12u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.cs_enter || eip==fast_apis_.rtl_cs_enter ||
       eip==fast_apis_.cs_try_enter || eip==fast_apis_.rtl_cs_try_enter) {
        const U32 addr=arg(0);
        if(!addr || !memory.flat_range_writable(addr,24u))return false;
        const bool try_only=(eip==fast_apis_.cs_try_enter || eip==fast_apis_.rtl_cs_try_enter);
        const bool ok=try_only?fast_cs_try_enter(addr,thread_id):fast_cs_enter(addr,thread_id);
        if(!ok && !try_only)return false;
        const U32 ret=memory.load(ctx.r[ESP],32);
        ctx.r[EAX]=try_only?(ok?1u:0u):0u; ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.cs_leave || eip==fast_apis_.rtl_cs_leave) {
        const U32 addr=arg(0);
        if(!addr || !memory.flat_range_writable(addr,24u))return false;
        if(!fast_cs_leave(addr,thread_id))return false;
        const U32 ret=memory.load(ctx.r[ESP],32);
        ctx.r[EAX]=0u; ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.get_current_thread_id) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        ctx.r[EAX]=thread_id; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.get_tick_count) {
        const U32 ret=memory.load(ctx.r[ESP],32);
#ifdef _WIN32
        ctx.r[EAX]=U32(::GetTickCount());
#else
        const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        ctx.r[EAX]=U32(ms);
#endif
        ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.qpc) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 out=arg(0);
        if(!out)return false;
        std::uint64_t ticks=0;
#ifdef _WIN32
        LARGE_INTEGER li{};
        ::QueryPerformanceCounter(&li);
        ticks=std::uint64_t(li.QuadPart);
#else
        ticks=std::uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
#endif
        memory.store(out,U32(ticks),32);
        memory.store(out+4u,U32(ticks>>32),32);
        ctx.r[EAX]=1u; ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.memcpy_fn || eip==fast_apis_.memmove_fn) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 dst=arg(0), src=arg(1), n=arg(2);
        if(n>0) {
            if(n>64u*1024u*1024u)return false;
            const auto arena=memory.pin_flat_arena();
            auto* base=arena.data();
            if(base && memory.flat_range_writable(dst,n) && memory.flat_range_readable(src,n)) {
                if(eip==fast_apis_.memmove_fn)std::memmove(base+dst,base+src,n);
                else std::memcpy(base+dst,base+src,n);
                ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
            }
            return false;
        }
        ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.memset_fn) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 dst=arg(0), val=arg(1), n=arg(2);
        if(n>0) {
            if(n>64u*1024u*1024u)return false;
            const auto arena=memory.pin_flat_arena();
            auto* base=arena.data();
            if(base && memory.flat_range_writable(dst,n)) {
                std::memset(base+dst,int(val&0xffu),n);
                ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
            }
            return false;
        }
        ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.interlocked_inc || eip==fast_apis_.interlocked_dec ||
       eip==fast_apis_.interlocked_xchg || eip==fast_apis_.interlocked_xadd ||
       eip==fast_apis_.interlocked_cmpxchg) {
        const U32 ptr=arg(0);
        const auto arena=memory.pin_flat_arena();
        auto* base=arena.data();
        if(!base || (ptr&3u)!=0 || !memory.flat_range_writable(ptr,4u))return false;
        std::atomic_ref<U32> cell(*reinterpret_cast<U32*>(base+ptr));
        const U32 ret=memory.load(ctx.r[ESP],32);
        if(eip==fast_apis_.interlocked_inc) {
            ctx.r[EAX]=cell.fetch_add(1u,std::memory_order_seq_cst)+1u; ctx.r[ESP]+=8u;
        } else if(eip==fast_apis_.interlocked_dec) {
            ctx.r[EAX]=cell.fetch_sub(1u,std::memory_order_seq_cst)-1u; ctx.r[ESP]+=8u;
        } else if(eip==fast_apis_.interlocked_xchg) {
            ctx.r[EAX]=cell.exchange(arg(1),std::memory_order_seq_cst); ctx.r[ESP]+=12u;
        } else if(eip==fast_apis_.interlocked_xadd) {
            ctx.r[EAX]=cell.fetch_add(arg(1),std::memory_order_seq_cst); ctx.r[ESP]+=12u;
        } else {
            U32 expected=arg(2);
            const U32 exch=arg(1);
            cell.compare_exchange_strong(expected,exch,std::memory_order_seq_cst);
            ctx.r[EAX]=expected; ctx.r[ESP]+=16u;
        }
        ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.read_file && win32_) {
        const U32 handle=arg(0), pointer=arg(1), size=arg(2), transferred=arg(3), overlap=arg(4);
        if(overlap || !transferred || size>64u*1024u*1024u)return false;
        const auto arena=memory.pin_flat_arena();
        auto* base=arena.data();
        if(!base || !memory.flat_range_writable(transferred,4u) ||
           (size>0u && !memory.flat_range_writable(pointer,size)))return false;
        std::shared_ptr<std::FILE> stream;
        std::shared_ptr<Win32State::File::ReadCache> rcache;
        {
            std::shared_lock sl(win32_->files_mu);
            const auto it=win32_->files.find(handle);
            if(it==win32_->files.end())return false;
            const auto& f=it->second;
            if(f.pipe || f.overlapped || !f.read || !f.stream)return false;
            stream=f.stream;
            rcache=f.read_cache;
        }
        const U32 ret=memory.load(ctx.r[ESP],32);
        U32 done=0;
        bool ok=false;
        if(rcache) {
            std::lock_guard clk(rcache->mu);
            constexpr std::size_t kReadAhead=262144u; // 256 KiB in 64-bit host RAM
            if(!rcache->pos_valid) {
#ifdef _WIN32
                LARGE_INTEGER z{}, cur{};
                const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                if(::SetFilePointerEx(h,z,&cur,FILE_CURRENT)) {
                    rcache->logical_pos=std::uint64_t(cur.QuadPart);
                    rcache->pos_valid=true;
                }
#else
                const off_t cur=::lseek(fileno(stream.get()),0,SEEK_CUR);
                if(cur>=0){rcache->logical_pos=std::uint64_t(cur);rcache->pos_valid=true;}
#endif
            }
            if(size==0u) {
                ok=true; done=0u;
            } else if(rcache->pos_valid && size<=131072u) {
                if(rcache->buf_len>0 && rcache->logical_pos>=rcache->buf_off &&
                   rcache->logical_pos+size<=rcache->buf_off+rcache->buf_len) {
                    std::memcpy(base+pointer,rcache->buf.data()+(rcache->logical_pos-rcache->buf_off),size);
                    rcache->logical_pos+=size;
                    done=size; ok=true;
                } else {
                    if(rcache->buf.size()<kReadAhead)rcache->buf.resize(kReadAhead);
                    std::size_t got=0;
#ifdef _WIN32
                    const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                    LARGE_INTEGER li{}; li.QuadPart=std::int64_t(rcache->logical_pos);
                    DWORD count=0;
                    if(::SetFilePointerEx(h,li,nullptr,FILE_BEGIN) &&
                       ::ReadFile(h,rcache->buf.data(),DWORD(kReadAhead),&count,nullptr)!=FALSE) {
                        got=count; ok=true;
                    } else {
                        last_err=::GetLastError();
                        if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                    }
#else
                    if(::lseek(fileno(stream.get()),off_t(rcache->logical_pos),SEEK_SET)>=0) {
                        ssize_t count=0;
                        do{count=::read(fileno(stream.get()),rcache->buf.data(),kReadAhead);}while(count<0 && errno==EINTR);
                        if(count>=0){got=std::size_t(count);ok=true;}
                    }
#endif
                    if(ok) {
                        rcache->buf_off=rcache->logical_pos;
                        rcache->buf_len=got;
                        const std::size_t take=std::min<std::size_t>(size,got);
                        if(take)std::memcpy(base+pointer,rcache->buf.data(),take);
                        rcache->logical_pos+=take;
                        done=U32(take);
                    }
                }
            } else {
                // Large bulk read (>128 KiB): sync OS position and read directly into guest flat_base.
#ifdef _WIN32
                const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                if(rcache->pos_valid) {
                    LARGE_INTEGER li{}; li.QuadPart=std::int64_t(rcache->logical_pos);
                    ::SetFilePointerEx(h,li,nullptr,FILE_BEGIN);
                }
                DWORD count=0;
                ok=(::ReadFile(h,base+pointer,size,&count,nullptr)!=FALSE);
                done=count;
                if(ok && rcache->pos_valid)rcache->logical_pos+=done;
                else if(!ok) {
                    last_err=::GetLastError();
                    if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                }
#else
                if(rcache->pos_valid)::lseek(fileno(stream.get()),off_t(rcache->logical_pos),SEEK_SET);
                ssize_t count=0;
                do{count=::read(fileno(stream.get()),base+pointer,size);}while(count<0 && errno==EINTR);
                ok=(count>=0);
                if(ok){done=U32(count);if(rcache->pos_valid)rcache->logical_pos+=done;}
#endif
            }
            memory.store(transferred,done,32);
            ctx.r[EAX]=ok?1u:0u; ctx.r[ESP]+=24u; ctx.eip=ret; return true;
        }
#ifdef _WIN32
        DWORD count=0;
        const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
        ok=(::ReadFile(h,size?(base+pointer):nullptr,size,&count,nullptr)!=FALSE);
        done=count;
        if(!ok) {
            last_err=::GetLastError();
            if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
        }
#else
        ssize_t count=0;
        do{count=::read(fileno(stream.get()),size?(base+pointer):nullptr,size);}while(count<0 && errno==EINTR);
        ok=(count>=0);
        if(ok)done=U32(count);
#endif
        memory.store(transferred,done,32);
        ctx.r[EAX]=ok?1u:0u; ctx.r[ESP]+=24u; ctx.eip=ret; return true;
    }
    if((eip==fast_apis_.set_file_pointer || eip==fast_apis_.set_file_pointer_ex) && win32_) {
        const U32 handle=arg(0);
        std::shared_ptr<std::FILE> stream;
        std::shared_ptr<Win32State::File::ReadCache> rcache;
        {
            std::shared_lock sl(win32_->files_mu);
            const auto it=win32_->files.find(handle);
            if(it==win32_->files.end())return false;
            const auto& f=it->second;
            if(f.pipe || !f.stream)return false;
            stream=f.stream;
            rcache=f.read_cache;
        }
        const bool ex=(eip==fast_apis_.set_file_pointer_ex);
        const U32 method=ex?arg(4):arg(3);
        if(method>2u)return false;
        std::int64_t distance=0;
        const U32 high_or_out=ex?arg(3):arg(2);
        if(ex) {
            if(high_or_out && !memory.flat_range_writable(high_or_out,8u))return false;
            distance=std::bit_cast<std::int64_t>((std::uint64_t(arg(2))<<32)|arg(1));
        } else {
            if(high_or_out) {
                if(!memory.flat_range_writable(high_or_out,4u))return false;
                distance=std::bit_cast<std::int64_t>((std::uint64_t(memory.load(high_or_out,32))<<32)|arg(1));
            } else {
                distance=std::bit_cast<std::int32_t>(arg(1));
            }
        }
        const U32 ret=memory.load(ctx.r[ESP],32);
        std::uint64_t pos=0;
        bool ok=false;
        if(rcache) {
            std::lock_guard clk(rcache->mu);
            if(method==0u && distance>=0) {
                rcache->logical_pos=std::uint64_t(distance);
                rcache->pos_valid=true;
                pos=rcache->logical_pos;
                ok=true;
            } else if(method==1u && rcache->pos_valid) {
                // Read-ahead moves the OS cursor independently of the guest cursor.
                const auto current=rcache->logical_pos;
                constexpr auto max_pos=std::uint64_t(std::numeric_limits<std::int64_t>::max());
                const auto delta=std::uint64_t(distance);
                // Unsigned subtraction gives the magnitude even for INT64_MIN.
                const bool valid=distance<0 ? 0u-delta<=current
                                           : current<=max_pos && delta<=max_pos-current;
                if(valid) {
                    pos=current+delta;
                    rcache->logical_pos=pos;
                    ok=true;
                } else {
                    last_err=131u; // ERROR_NEGATIVE_SEEK
                    if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                }
            } else {
#ifdef _WIN32
                LARGE_INTEGER li{}, out_li{};
                li.QuadPart=distance;
                const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                ok=(::SetFilePointerEx(h,li,&out_li,method)!=FALSE);
                if(ok){pos=std::uint64_t(out_li.QuadPart);rcache->logical_pos=pos;rcache->pos_valid=true;}
                else {
                    last_err=::GetLastError();
                    if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                }
#else
                const int whence=(method==0u)?SEEK_SET:(method==1u?SEEK_CUR:SEEK_END);
                const off_t res=::lseek(fileno(stream.get()),off_t(distance),whence);
                ok=(res>=0);
                if(ok){pos=std::uint64_t(res);rcache->logical_pos=pos;rcache->pos_valid=true;}
#endif
            }
        } else {
#ifdef _WIN32
            LARGE_INTEGER li{}, out_li{};
            li.QuadPart=distance;
            const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
            ok=(::SetFilePointerEx(h,li,&out_li,method)!=FALSE);
            if(ok)pos=std::uint64_t(out_li.QuadPart);
            else {
                last_err=::GetLastError();
                if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
            }
#else
            const int whence=(method==0u)?SEEK_SET:(method==1u?SEEK_CUR:SEEK_END);
            const off_t res=::lseek(fileno(stream.get()),off_t(distance),whence);
            ok=(res>=0);
            if(ok)pos=std::uint64_t(res);
#endif
        }
        if(ex) {
            if(ok && high_or_out) {
                memory.store(high_or_out,U32(pos),32);
                memory.store(high_or_out+4u,U32(pos>>32),32);
            }
            ctx.r[EAX]=ok?1u:0u; ctx.r[ESP]+=24u; ctx.eip=ret; return true;
        } else {
            if(!ok) { ctx.r[EAX]=0xffffffffu; ctx.r[ESP]+=20u; ctx.eip=ret; return true; }
            if(high_or_out)memory.store(high_or_out,U32(pos>>32),32);
            if(U32(pos)==0xffffffffu) {
                last_err=0u;
                if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,0u,32);
            }
            ctx.r[EAX]=U32(pos); ctx.r[ESP]+=20u; ctx.eip=ret; return true;
        }
    }
    return false;
}
void Process::register_guest_hook(U32 guest_va,GuestHookFunction fn) {
    if(!fn)throw std::runtime_error("invalid guest hook registration");
    std::lock_guard g(observer_mutex_);
    guest_hooks_[guest_va]=std::move(fn);
    has_guest_hooks_.store(true,std::memory_order_release);
}
bool Process::unregister_guest_hook(U32 guest_va) {
    std::lock_guard g(observer_mutex_);
    const bool removed=guest_hooks_.erase(guest_va)!=0;
    if(guest_hooks_.empty())has_guest_hooks_.store(false,std::memory_order_release);
    return removed;
}
bool Process::has_guest_hook(U32 guest_va) const {
    if(!has_guest_hooks_.load(std::memory_order_acquire))return false;
    std::lock_guard g(observer_mutex_);
    return guest_hooks_.contains(guest_va);
}
bool Process::guest_hook_on_page(U32 pc) const {
    if(!has_guest_hooks_.load(std::memory_order_acquire))return false;
    std::lock_guard g(observer_mutex_);
    const auto it=guest_hooks_.lower_bound(pc&~4095u);
    return it!=guest_hooks_.end() && (it->first>>12)==(pc>>12);
}
void Process::return_from_guest_hook(U32 eax_value,unsigned stdcall_stack_args) {
    if(stdcall_stack_args>64)throw std::runtime_error("too many guest hook stack arguments");
    const auto ret=memory.load(cpu.r[ESP],32);
    cpu.r[EAX]=eax_value;
    cpu.r[ESP]+=4u+stdcall_stack_args*4u;
    cpu.eip=ret;
}
bool Process::dispatch_guest_hook() {
    if(!has_guest_hooks_.load(std::memory_order_acquire))return false;
    GuestHookFunction fn;
    {
        std::lock_guard g(observer_mutex_);
        const auto found=guest_hooks_.find(cpu.eip);
        if(found==guest_hooks_.end())return false;
        fn=found->second;
    }
    return fn(*this);
}
U32 Process::argument(unsigned index) {
    const auto at=std::uint64_t(cpu.r[ESP])+4+std::uint64_t(index)*4;
    if(at+4>0x100000000ull)throw GuestFault(FaultKind::memory,cpu.r[ESP],"API argument stack wraps");return memory.load(U32(at),32);
}
void Process::redirect_api_return(U32 pc,U32 stack) {
    if(api_continuation_)throw std::logic_error("guest API return already redirected");
    api_continuation_=ApiContinuation{pc,stack};
}

bool Process::dispatch_api() {
    if(options.crash_context && !options.multithreaded)crash_guest_context_=capture_guest_context();
    if(exited_)return true;
    if(cpu.eip<0xf0000000u || cpu.eip>=next_thunk_) {
        if((executed_instructions&511u)==0 && has_pending_io()) {
            poll_async_io();
            if(exited_)return true;
        }
        return false;
    }
    if(has_pending_io()) {
        poll_async_io();
        if(exited_)return true;
    }
    const auto it=apis_.find(cpu.eip);
    if(it==apis_.end())return false;
    auto& api=it->second;
    if(!snapshot_saved_ && !options.save_snapshot_path.empty() && !options.snapshot_before_api.empty()) {
        const auto& target=options.snapshot_before_api;
        bool matched=(api.name==target);
        if(!matched) {
            const auto bang=target.find('!');
            if(bang!=std::string::npos) {
                matched=(canonical(target.substr(0,bang))==api.dll && target.substr(bang+1)==api.name);
            }
        }
        if(matched) {
            save_snapshot(options.save_snapshot_path);
            snapshot_saved_=true;
            if(options.snapshot_only){exit(0,false);return true;}
        }
    }
    BoundaryProfile::Call sample(boundary_profile_.get(),it->first,api.arguments*sizeof(U32));
    if(options.play_mode && !options.crash_context && !diagnostics_ && options.trace_apis.empty() && api.function) {
        const auto return_address=memory.load(cpu.r[ESP],32);
        memory.check(cpu.r[ESP],(api.arguments+1)*4,Memory::Read);
        const auto stack=cpu.r[ESP];
        const auto value=api.function(*this);
        ++api_calls;
        if(!exited_) {
            if(api_continuation_) {
                const auto cont=*api_continuation_;
                api_continuation_.reset();
                cpu.r[EAX]=value; cpu.r[ESP]=cont.stack; cpu.eip=cont.pc;
            } else {
                cpu.r[EAX]=value;
                cpu.r[ESP]=stack+(api.caller_cleans_stack?4u:(api.arguments+1u)*4u);
                cpu.eip=return_address;
            }
        }
        return true;
    }
    std::uint64_t sequence{};
    try {
        ++api.attempted;
        const auto return_address=memory.load(cpu.r[ESP],32);
        std::vector<U32> arguments;for(unsigned n=0;n<api.arguments;++n)arguments.push_back(argument(n));
        const bool traced=options.trace_apis.contains(api.name);
        std::string detail;
        std::optional<std::u16string> wide_detail;
        const bool standard_name=api.name=="CreateFileA" || api.name=="FindFirstFileA" ||
            api.name=="CreateDirectoryA" || api.name=="CreateMutexA" || api.name=="LoadLibraryA" ||
            api.name=="LoadLibraryExA";
        const bool trace_name=traced && (standard_name || api.name=="CreateFileW" || api.name=="FindFirstFileW" ||
            api.name=="CreateDirectoryW" || api.name=="CreateMutexW" || api.name=="LoadLibraryW" ||
            api.name=="LoadLibraryExW" || api.name=="GetFileAttributesA" || api.name=="GetFileAttributesW" ||
            api.name=="GetFileAttributesExA" || api.name=="GetFileAttributesExW");
        if(!arguments.empty() && (standard_name || trace_name)) {
            try {
                const auto pointer=api.name.starts_with("CreateMutex")?arguments.at(2):arguments[0];
                if(pointer && api.name.ends_with('W'))wide_detail=read_wstring(pointer,1024);
                else if(pointer)detail=read_string(pointer,1024);
            } catch(const std::exception&) { detail="<unreadable bounded guest name>"; }
        }
        sequence=++next_transfer_sequence_;
        recent_transfers.push_back({sequence,cpu.eip,return_address,current_guest_thread_id(),
            state().callback_depth,api.dll+"!"+api.name,std::move(arguments),std::move(detail)});
        recent_transfers.back().wide_detail=std::move(wide_detail);
        if(traced) {
            constexpr std::size_t trace_limit=16384;
            if(traced_transfers_.size()<trace_limit)traced_transfers_.emplace(sequence,recent_transfers.back());
            else ++omitted_traced_transfers_;
        }
        if(recent_transfers.size()>32)recent_transfers.pop_front();
        if(diagnostics_) {
            const auto& transfer=recent_transfers.back();
            const bool waiter=api.name.starts_with("WaitFor") || api.name=="Sleep" || api.name=="SleepEx" ||
                api.name=="QueueUserAPC" || api.name=="CoWaitForMultipleHandles" ||
                api.name=="EnterCriticalSection" || api.name=="RtlEnterCriticalSection";
            diagnostics_->progress(cpu.eip,transfer.thread_id,executed_instructions,api_calls+1,live_workers_);
            diagnostics_->api_begin(sequence,return_address,transfer.thread_id,transfer.api,transfer.arguments,traced || waiter);
        }
        if(!api.function)throw GuestFault(FaultKind::unsupported,cpu.eip,"unimplemented Win32 import "+api.dll+"!"+api.name);
        memory.check(cpu.r[ESP],(api.arguments+1)*4,Memory::Read);
        const auto stack=cpu.r[ESP];++api_calls;
        U32 value;
        try { value=api.function(*this); }
        catch(const SehResume&) { finish_api(api,sequence,stack,return_address,0);throw; }
        const auto continuation=std::exchange(api_continuation_,std::nullopt);
        if(current_worker_ && !state().callback_depth) {
            auto& worker=*workers_.at(current_worker_);
            if(worker.wait) {
                if(continuation)throw std::logic_error("parked guest API redirected its return");
                worker.wait->sequence=sequence;
                worker.wait->stack=stack;
                worker.wait->return_address=return_address;
                if(diagnostics_)diagnostics_->api_park(sequence);
                return true;
            }
        }
        finish_api(api,sequence,stack,return_address,value,continuation);
    } catch(GuestFault& fault) {
        record_fault(fault,&api,sequence);
        throw;
    }
    return true;
}

Process::CrashGuestContext Process::capture_guest_context() {
    CrashGuestContext snapshot;
    snapshot.pc=cpu.eip;
    if(!cpu.fs_valid)return snapshot;
    // A corrupt or omitted frame pointer only shortens this best-effort walk.
    try {
        const auto low=memory.load(cpu.fs_base+8,32),high=memory.load(cpu.fs_base+4,32);
        auto frame=cpu.r[EBP];
        while(snapshot.count<snapshot.returns.size() && !(frame&3u) && frame>=low &&
              frame>=cpu.r[ESP] && frame<=high && high-frame>=8u) {
            const auto next=memory.load(frame,32),target=memory.load(frame+4,32);
            memory.check(target,1,Memory::Execute);
            snapshot.returns[snapshot.count++]=target;
            if(next<=frame)break;
            frame=next;
        }
    } catch(const GuestFault&) { /* Keep frames already established. */ }
    return snapshot;
}
void Process::record_fault(GuestFault& fault,const Api* api,std::uint64_t sequence) {
    const auto thread=current_guest_thread_id();
    if(!fault.thread_id) {
        fault.thread_id=thread;
        fault.guest_pc=cpu.eip;
        fault.callback_depth=win32_->callback_depth;
        if(options.crash_context) {
            const auto snapshot=capture_guest_context();
            fault.guest_frame_count=snapshot.count;
            fault.guest_return_addresses=snapshot.returns;
        }
    }
    if(api && fault.thread_id==thread && fault.active_api.empty()) {
        fault.active_api=api->dll+"!"+api->name;
        fault.transfer_sequence=sequence;
    }
}

void Process::observe_lifted_transfer(Cpu& context,LiftedTransfer kind,U32 location,U32 continuation) {
    if(kind==LiftedTransfer::indirect_call || kind==LiftedTransfer::indirect_jump) {
        const bool watched=options.indirect_trace_sites.contains(location);
        if(!watched && !diagnostics_)return;
        std::unique_lock obs_lock(observer_mutex_,std::defer_lock);
        if(options.multithreaded)obs_lock.lock();
        const auto thread=context.thread_id;
        if(diagnostics_)diagnostics_->indirect(kind==LiftedTransfer::indirect_call,location,continuation,thread);
        if(watched) {
            const auto key=std::tuple{thread,location,continuation,kind};
            if(indirect_site_hits_.size()==indirect_site_record_limit) {
                // Repeats of retained keys are still deduplicated at capacity.
                if(!indirect_site_keys_.contains(key))++omitted_indirect_site_observations_;
            } else if(indirect_site_keys_.insert(key).second) {
                const U32 start_addr=options.multithreaded?(thread==1u?source_image_->entry:0u):
                    (current_worker_?workers_.at(current_worker_)->start_address:source_image_->entry);
                const U32 creator_id=options.multithreaded?0u:
                    (current_worker_?workers_.at(current_worker_)->creator_thread:0u);
                const auto insns=options.multithreaded?mt_executed_instructions_.load(std::memory_order_relaxed):executed_instructions;
                indirect_site_hits_.push_back({thread,location,continuation,start_addr,creator_id,kind,insns+1});
            }
        }
        return;
    }
    std::unique_lock obs_lock(observer_mutex_,std::defer_lock);
    if(options.multithreaded)obs_lock.lock();
    if(kind==LiftedTransfer::entry) {
        if(std::exchange(context.attributed_lifted_entry,0)!=location)
            ++unattributed_lifted_entries_[location];
        return;
    }

    const auto callback=std::pair{context.thread_id,context.callback_depth};
    if(kind==LiftedTransfer::returned) {
        const auto returns=lifted_returns_.find(callback);
        if(returns==lifted_returns_.end())return;
        auto& frames=returns->second;
        // A matching return also unwinds any unmatched deeper frames.
        const auto frame=frames.find(location);
        if(frame!=frames.end() && frame->second.continuation==context.eip)
            ++lifted_iat_evidence_.at(frame->second.slot).returns;
        frames.erase(frames.begin(),frames.upper_bound(location));
        if(frames.empty())lifted_returns_.erase(returns);
        return;
    }

    const auto binding=lifted_iat_evidence_.find(location);
    if(binding==lifted_iat_evidence_.end() || binding->second.target!=context.eip)return;
    context.attributed_lifted_entry=context.eip;
    if(kind==LiftedTransfer::call)++binding->second.calls;
    else ++binding->second.jumps;
    if(!continuation)return;
    auto& frames=lifted_returns_[callback];
    constexpr std::size_t frame_limit=1024;
    const auto stack=context.r[ESP];
    if(frames.size()<frame_limit || frames.contains(stack))
        frames.insert_or_assign(stack,LiftedReturn{location,continuation});
    else
        ++omitted_lifted_return_tracking_;
}

void Process::discard_lifted_returns() {
    std::unique_lock obs_lock(observer_mutex_,std::defer_lock);
    if(options.multithreaded)obs_lock.lock();
    if(!lifted_returns_.empty())
        lifted_returns_.erase({current_guest_thread_id(),state().callback_depth});
}

void Process::finish_api(Api& api,std::uint64_t sequence,U32 stack,U32 return_address,U32 value,
                         std::optional<ApiContinuation> continuation) {
    poll_async_io();
    if(cpu.r[ESP]!=stack)throw GuestFault(FaultKind::unsupported,cpu.eip,"host API corrupted guest stack state");
    ++api.completed;
    if(diagnostics_)diagnostics_->api_end(sequence,value);
    const auto complete=[&](Transfer& transfer) {
        transfer.completed=true;
        transfer.result=value;
        if(api.result_in_edx)transfer.result_high=cpu.r[EDX];
        transfer.last_error=last_error;
        if(cpu.fs_valid) {
            // Diagnostics must not fault if the guest changed its TEB mapping.
            try { transfer.last_error=memory.load(cpu.fs_base+0x34,32); }
            catch(const GuestFault&) {}
        }
    };
    for(auto& transfer:recent_transfers) {
        if(transfer.sequence!=sequence)continue;
        complete(transfer);
        break;
    }
    if(!traced_transfers_.empty()) {
        const auto found=traced_transfers_.find(sequence);
        if(found!=traced_transfers_.end())complete(found->second);
    }
    cpu.r[EAX]=value;
    if(continuation) {
        cpu.r[ESP]=continuation->stack;
        cpu.eip=continuation->pc;
    } else {
        cpu.r[ESP]+=4+(api.caller_cleans_stack?0:api.arguments*4);
        cpu.eip=return_address;
    }
}
void Process::write_first_hit(std::ostream& out,const FirstHit& event) {
    out<<"{\"schema\":\"win2win.first-hit.v1\",\"guest_pc\":"<<event.pc
       <<",\"thread_id\":"<<event.thread<<",\"next_guest_pc\":"<<event.next_pc
       <<",\"native_instructions\":"<<event.instruction<<'}';
}

unsigned Process::step_guest(std::optional<U32>& previous_pc,const char* failure,
                             std::optional<U32> callback_entry,bool allow_hot_block,unsigned max_steps) {
    if(options.crash_context && !options.multithreaded)crash_guest_context_=capture_guest_context();
    const auto pc=cpu.eip;
    HotBlockRun hot{};
    PageSliceRun slice{};
    const auto record_hot=[&] {
        if(!hot.completed)return;
        previous_pc=hot.last_pc;
        ++hot_block_runs_;
        hot_block_instructions_+=hot.completed;
        executed_instructions+=hot.completed-1;
        record_guest_instruction(hot.last_pc);
    };
    const auto record_slice=[&] {
        if(!slice.completed)return;
        previous_pc=slice.last_pc;
        executed_instructions+=slice.completed-1;
        record_guest_instruction(slice.last_pc);
    };
    try {
        if(allow_hot_block && hot_step_ &&
           !has_guest_hooks_.load(std::memory_order_relaxed) &&
           std::binary_search(hot_entries_.begin(),hot_entries_.end(),pc) &&
           !has_runnable_guest_worker() &&
           !has_pending_io() && !(wave_audio_ && wave_audio_->has_pending_buffers())) {
            const auto watch=pending_first_hits_.lower_bound(pc);
            hot.stop_before=watch==pending_first_hits_.end()?0:*watch;
            hot.limit=next_progress_?unsigned(std::min<std::uint64_t>(16,next_progress_-executed_instructions)):16;
            if(hot.limit>1 && hot.stop_before!=pc) {
                hot_step_(cpu,memory,budget,hot);
                if(hot.completed) {
                    record_hot();
                    return hot.completed;
                }
            }
        }
        unsigned slice_limit=1u;
        if(max_steps>1u && slice_step_ && !hot_step_) {
            slice_limit=max_steps;
            if(!pending_first_hits_.empty()) {
                const auto it=pending_first_hits_.lower_bound(pc&~4095u);
                if(it!=pending_first_hits_.end() && (*it>>12)==(pc>>12))slice_limit=1u;
            }
            if(slice_limit>1u && guest_hook_on_page(pc))slice_limit=1u;
            if(slice_limit>1u && next_progress_)
                slice_limit=unsigned(std::min<std::uint64_t>(slice_limit,next_progress_-executed_instructions));
            if(slice_limit>1u && diagnostics_)
                slice_limit=std::min(slice_limit,unsigned(4096u-(executed_instructions&4095u)));
            if(slice_limit>1u && has_pending_io())
                slice_limit=std::min(slice_limit,unsigned(512u-(executed_instructions&511u)));
        }
        if(slice_limit>1u) {
            slice.limit=slice_limit;
            slice.allow_cross_page=!has_guest_hooks_.load(std::memory_order_relaxed) && pending_first_hits_.empty();
            slice_step_(cpu,memory,budget,slice);
            if(!slice.completed) {
                memory.check(pc,1,Memory::Execute);
                if(try_fallback_interpret(cpu,pc,budget,true,previous_pc)) {
                    previous_pc=pc;
                    record_guest_instruction(pc);
                    return 1u;
                }
                GuestFault fault(FaultKind::untranslated,pc,failure);
                fault.previous_guest_pc=previous_pc;
                fault.callback_entry=callback_entry;
                throw fault;
            }
            record_slice();
            return slice.completed;
        }
        if(!step_(cpu,memory,budget)) {
            memory.check(pc,1,Memory::Execute);
            if(try_fallback_interpret(cpu,pc,budget,true,previous_pc)) {
                previous_pc=pc;
                record_guest_instruction(pc);
                return 1u;
            }
            GuestFault fault(FaultKind::untranslated,pc,failure);
            fault.previous_guest_pc=previous_pc;
            fault.callback_entry=callback_entry;
            throw fault;
        }
    } catch(GuestFault& fault) {
        record_hot();
        record_slice();
        const auto fault_pc=(hot.completed || slice.completed)?cpu.eip:pc;
        auto& thread=*guest_thread_settings(0xfffffffeu);
        if (!try_dispatch_guest_fault(*this, fault, fault_pc, thread)) {
            if(options.crash_context)record_fault(fault);
            throw;
        }
        previous_pc.reset();
        return 1u;
    }
    previous_pc=pc;
    record_guest_instruction(pc);
    return 1u;
}

void Process::record_guest_instruction(U32 pc) {
    ++executed_instructions;
    if(diagnostics_ && (executed_instructions&4095)==0)
        diagnostics_->progress(pc,current_guest_thread_id(),executed_instructions,api_calls,live_workers_);
    if(!pending_first_hits_.empty() && pending_first_hits_.erase(pc)) {
        first_hits_.push_back({pc,current_guest_thread_id(),cpu.eip,executed_instructions});
        std::ostringstream event;
        write_first_hit(event,first_hits_.back());
        if(diagnostics_)diagnostics_->phase(pc,current_guest_thread_id(),executed_instructions,api_calls,live_workers_);
        std::osyncstream(std::clog)<<event.str()<<'\n'<<std::flush_emit;
    }
    if(executed_instructions==next_progress_) {
        std::ostringstream progress;
        progress<<"{\"schema\":\"win2win.progress.v1\",\"native_instructions\":"<<executed_instructions
                <<",\"thread_id\":"<<current_guest_thread_id()<<",\"guest_pc\":"<<pc
                <<",\"api_calls\":"<<api_calls<<",\"budget_left\":"<<budget<<"}\n";
        std::osyncstream(std::clog)<<progress.str()<<std::flush_emit;
        next_progress_+=options.progress_every;
    }
}

bool Process::try_fallback_interpret(Cpu& context,U32 pc,std::uint64_t& rem_budget,bool prepaid,
                                     std::optional<U32> previous_pc) {
    if(!options.fallback_interpreter)return false;
    if(!wr::interpret_one(context,memory,rem_budget,prepaid))return false;
    std::lock_guard g(observer_mutex_);
    ++fallback_interpreted_instructions_;
    if(missed_seeds_.insert(pc).second && !options.missed_seeds_log.empty()) {
        std::ofstream out(options.missed_seeds_log,std::ios::app);
        if(out) {
            out<<"0x"<<std::hex<<std::setw(8)<<std::setfill('0')<<pc<<'\n';
            out.flush();
        }
    }
    if(!options.missed_edges_log.empty() && missed_edges_.emplace(previous_pc,pc).second) {
        std::ofstream out(options.missed_edges_log,std::ios::app);
        if(out) {
            out<<"{\"schema\":\"win2win.missed-edge.v1\",\"previous_guest_pc\":";
            if(previous_pc)out<<*previous_pc;
            else out<<"null";
            out<<",\"target_guest_pc\":"<<pc;
            if(!input_sha256.empty())out<<",\"input_sha256\":"<<quote(input_sha256);
            out<<"}\n";
        }
    }
    return true;
}

void Process::set_error(U32 value){last_error=value;if(cpu.fs_valid)memory.store(cpu.fs_base+0x34,value,32);}
namespace {
U32 choose_guest_allocation(Memory& memory,U32 length,bool laa=false) {
    if(const U32 lo=memory.find_free_region(0x10000000u,0x7efe0000u,length,65536u))return lo;
    if(laa)return memory.find_free_region(0x80000000u,0xef000000u,length,65536u);
    return 0;
}
}

U32 Process::map_external_bytes(std::span<std::uint8_t> bytes) {
    if(bytes.empty() || bytes.size()>512ull*1024*1024)return 0;
    const auto length=page_size(U32(bytes.size()));
    auto guard=memory.lock();
    const auto base=choose_guest_allocation(memory,length,large_address_aware_);
    if(!base)return 0;
    memory.map_external(base,bytes,Memory::Read|Memory::Write);
    return base;
}

U32 Process::virtual_alloc(U32 at,U32 size,U32 allocation,U32 protect) {
    try {
        if(allocation&~0x3000u || !(allocation&0x3000u)){set_error(87);return 0;}
        const auto perm=protection(protect);const bool reserve=(allocation&0x2000u)!=0 || !at;
        const auto alignment=reserve?65536u:4096u;const auto base=at&~(alignment-1);
        const auto expanded=std::uint64_t(size)+(at-base);
        if(!size || expanded>512ull*1024*1024){set_error(87);return 0;}
        const auto length=page_size(U32(expanded));U32 chosen=base;
        if(!at) {
            chosen=choose_guest_allocation(memory,length,large_address_aware_);
            if(!chosen){set_error(8);return 0;}
        }
        if(reserve){memory.reserve(chosen,length,perm);try{if(allocation&0x1000u)memory.commit(chosen,length,perm);state().virtual_reservations.insert(chosen);}catch(...){memory.release(chosen);throw;}}
        else memory.commit(chosen,length,perm);
        return chosen;
    }catch(const std::exception&){set_error(487);return 0;}
}
bool Process::virtual_free(U32 at,U32 size,U32 operation) {
    try {
        if(operation==0x8000 && size==0){if(!state().virtual_reservations.contains(at)){set_error(487);return false;}memory.release(at);state().virtual_reservations.erase(at);return true;}
        if(operation==0x4000){auto region=memory.allocation(at);if(!state().virtual_reservations.contains(region.base)){set_error(487);return false;}if(!size){if(at!=region.base){set_error(87);return false;}memory.decommit(at,region.size);return true;}
            const auto base=at&~4095u;const auto expanded=std::uint64_t(size)+at-base;
            if(expanded>512ull*1024*1024){set_error(87);return false;}memory.decommit(base,page_size(U32(expanded)));return true;}
        set_error(87);return false;
    }catch(const std::exception&){set_error(487);return false;}
}
bool Process::virtual_protect(U32 at,U32 size,U32 protect,U32 old) {
    if(!size){set_error(87);return false;}
    memory.check(old,4,Memory::Write); // caller pointer faults are not allocation errors
    try {const auto base=at&~4095u;const auto expanded=std::uint64_t(size)+at-base;if(expanded>512ull*1024*1024){set_error(87);return false;}
        const auto prior=memory.protect(base,page_size(U32(expanded)),protection(protect));memory.store(old,native_protection(prior),32);return true;
    }catch(const std::exception&){set_error(487);return false;}
}
U32 Process::virtual_query(U32 at,U32 destination,U32 length) {
    // PE32 MEMORY_BASIC_INFORMATION has seven DWORD slots, including all pointers.
    std::array<U32,7> info{};
    if(length<sizeof(info)){set_error(24);return 0;}
    if(at>guest_application_address_max){set_error(87);return 0;}
    const auto base=at&~U32(Memory::PAGE-1);
    const auto range=memory.query(base);
    auto end=std::min(range.end,std::uint64_t(guest_application_address_max)+1);
    const auto& thread=*guest_thread_settings(0xfffffffeu);
    const auto guard=thread.stack_guard;
    const bool guarded=guard && !thread.stack_guard_consumed && range.state==Memory::PageState::committed &&
        range.permissions==0 && base>=guard-stack_emergency && base<=guard && end>guard;
    if(guarded)end=base==guard?std::uint64_t(guard)+Memory::PAGE:guard;
    info[0]=base;
    info[3]=U32(end-base);
    if(range.state==Memory::PageState::free) {
        info[4]=0x10000; // MEM_FREE
        info[5]=1;       // PAGE_NOACCESS
    } else {
        const bool is_image=loaded_ && (range.allocation_base==image_base ||
            std::any_of(modules_.begin(),modules_.end(),[&](const auto& item){
                return item.second.image_size && range.allocation_base==item.second.handle;
            }));
        const bool committed=range.state==Memory::PageState::committed;
        info[1]=range.allocation_base;
        info[2]=is_image?0x80u:native_protection(range.allocation_permissions);
        info[4]=committed?0x1000u:0x2000u;
        info[5]=committed?native_protection(range.permissions):0u;
        if(guarded && base==guard)info[5]=0x104; // PAGE_READWRITE | PAGE_GUARD
        info[6]=is_image?0x1000000u:0x20000u;
    }
    try {
        if(!destination){set_error(998);return 0;}
        memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(info.data()),sizeof(info)));
    }catch(const GuestFault&){set_error(998);return 0;}
    return U32(sizeof(info));
}
U32 Process::allocate_bytes(std::size_t size,unsigned permission) {
    if(size>512ull*1024*1024)throw std::runtime_error("oversized host-to-guest copy");
    auto p=virtual_alloc(0,U32(std::max<std::size_t>(size,1)),0x3000,native_protection(permission));
    if(!p)throw std::runtime_error("guest allocation failed (size="+std::to_string(size)+")");
    // Internal API buffers are not public VirtualAlloc reservations.
    state().virtual_reservations.erase(p);return p;
}
std::string Process::read_string(U32 p,std::size_t maximum) {
    std::string result;for(std::size_t n=0;n<maximum;++n){if(std::uint64_t(p)+n>0xffffffffull)throw GuestFault(FaultKind::memory,p,"string wraps");auto c=memory.load(p+U32(n),8);if(!c)return result;result+=char(c);}throw GuestFault(FaultKind::memory,p,"unterminated bounded guest string");
}
std::u16string Process::read_wstring(U32 p,std::size_t maximum) {
    std::u16string result;for(std::size_t n=0;n<maximum;++n){if(std::uint64_t(p)+n*2+2>0x100000000ull)throw GuestFault(FaultKind::memory,p,"wide string wraps");auto c=memory.load(p+U32(n*2),16);if(!c)return result;result+=char16_t(c);}throw GuestFault(FaultKind::memory,p,"unterminated bounded guest wide string");
}
U32 Process::put_string(const std::string& string){auto p=allocate_bytes(string.size()+1);memory.copy_in(p,std::span(reinterpret_cast<const std::uint8_t*>(string.c_str()),string.size()+1));return p;}
U32 Process::put_wstring(const std::u16string& string){auto p=allocate_bytes((string.size()+1)*2);for(std::size_t n=0;n<=string.size();++n)memory.store(p+U32(n*2),n==string.size()?0:U32(string[n]),16);return p;}
void Process::finish_diagnostics() {
    if(!diagnostics_)return;
    diagnostics_->progress(cpu.eip,current_guest_thread_id(),executed_instructions,api_calls,live_workers_);
    diagnostics_->stop();
}

void Process::write_api_lock_timings(std::ostream& out) const {
    std::lock_guard lock(api_mutex_);
    ApiLockTiming total;
    const auto write=[&](const ApiLockTiming& timing) {
        out<<"\"acquisitions\":"<<timing.acquisitions<<",\"contended\":"<<timing.contended
           <<",\"total_wait_ns\":"<<timing.total_wait_ns<<",\"max_wait_ns\":"<<timing.max_wait_ns
           <<",\"hold_segments\":"<<timing.hold_segments<<",\"total_hold_ns\":"<<timing.total_hold_ns
           <<",\"max_hold_segment_ns\":"<<timing.max_hold_segment_ns;
    };
    for(const auto& [eip,timing]:api_lock_timings_) {
        (void)eip;
        total.acquisitions+=timing.acquisitions;
        total.contended+=timing.contended;
        total.total_wait_ns+=timing.total_wait_ns;
        total.max_wait_ns=std::max(total.max_wait_ns,timing.max_wait_ns);
        total.hold_segments+=timing.hold_segments;
        total.total_hold_ns+=timing.total_hold_ns;
        total.max_hold_segment_ns=std::max(total.max_hold_segment_ns,timing.max_hold_segment_ns);
    }
    out<<",\"api_dispatch_lock\":{";
    write(total);
    out<<",\"by_api\":[";
    bool first=true;
    for(const auto& [eip,timing]:api_lock_timings_) {
        if(!first)out<<',';
        first=false;
        const auto api=apis_.find(eip);
        out<<"{\"thunk_va\":"<<eip<<",\"api\":"
           <<(api==apis_.end()?"null":quote(api->second.dll+'!'+api->second.name))<<',';
        write(timing);
        out<<'}';
    }
    out<<"],\"by_wait_pair\":[";
    first=true;
    ApiLockWaits attributed;
    const auto api_name=[&](U32 thunk) {
        const auto api=apis_.find(thunk);
        return api==apis_.end()?"null":quote(api->second.dll+'!'+api->second.name);
    };
    for(const auto& [pair,waits]:api_lock_wait_pairs_) {
        if(!first)out<<',';
        first=false;
        const auto [waiter,holder]=pair;
        out<<"{\"waiter_thunk_va\":"<<waiter<<",\"waiter_api\":"<<api_name(waiter)
           <<",\"initial_holder_thunk_va\":"<<holder<<",\"initial_holder_api\":"<<api_name(holder)
           <<",\"contended\":"<<waits.count<<",\"total_wait_ns\":"<<waits.total_wait_ns<<'}';
        attributed.count+=waits.count;
        attributed.total_wait_ns+=waits.total_wait_ns;
    }
    out<<"],\"unattributed_contended\":"<<total.contended-attributed.count
       <<",\"unattributed_wait_ns\":"<<total.total_wait_ns-attributed.total_wait_ns;
    const auto write_histogram=[&](std::string_view name,const ApiLockHistogram& histogram) {
        out<<','<<quote(std::string(name))<<":[";
        bool first_bucket=true;
        for(std::size_t width=0;width<histogram.size();++width) {
            if(!histogram[width])continue;
            if(!first_bucket)out<<',';
            first_bucket=false;
            const auto lower=width==0?0u:std::uint64_t{1}<<(width-1);
            const auto upper=width+1==histogram.size()?std::numeric_limits<std::uint64_t>::max()
                                                      :(std::uint64_t{1}<<width)-1;
            out<<"{\"lower_ns\":"<<lower<<",\"upper_ns\":"<<upper
               <<",\"count\":"<<histogram[width]<<'}';
        }
        out<<']';
    };
    write_histogram("contended_wait_ns_histogram",api_lock_contended_waits_);
    write_histogram("hold_segment_ns_histogram",api_lock_hold_segments_);
    out<<'}';
}

void Process::write_boundary_profile(std::ostream& out) const {
    if(!boundary_profile_)return;
    const auto samples=boundary_profile_->snapshot();
    std::lock_guard lock(api_mutex_);
    std::vector<U32> order;
    for(const auto& [eip,counts]:samples)if(counts.calls)order.push_back(eip);
    std::stable_sort(order.begin(),order.end(),[&](U32 left,U32 right) {return samples.at(left).service_ns>samples.at(right).service_ns;});
    out<<",\"boundary_profile\":[";
    bool first=true;
    for(const auto eip:order) {
        if(!first)out<<',';
        first=false;
        const auto& row=samples.at(eip);
        const auto api=apis_.find(eip);
        const auto wait=api_lock_timings_.find(eip);
        out<<"{\"thunk_va\":"<<eip<<",\"api\":"
           <<(api==apis_.end()?"null":quote(api->second.dll+'!'+api->second.name))
           <<",\"calls\":"<<row.calls<<",\"fast_calls\":"<<row.fast_calls
           <<",\"service_ns\":"<<row.service_ns<<",\"max_service_ns\":"<<row.max_service_ns
           <<",\"mutex_ns\":"<<(wait==api_lock_timings_.end()?0:wait->second.total_wait_ns)
           <<",\"mutex_hold_ns\":"<<(wait==api_lock_timings_.end()?0:wait->second.total_hold_ns)
           <<",\"callback_ns\":"<<row.callback_ns
           <<",\"payload_to_guest_bytes\":"<<row.payload.to_guest
           <<",\"payload_from_guest_bytes\":"<<row.payload.from_guest
           <<",\"argument_bytes\":"<<row.argument_bytes<<'}';
    }
    out<<']';
}

std::string Process::report(const char* instruction_map_sha256) const {
    std::ostringstream out;out<<"{\"schema\":\"win2win.process.v1\",\"input_sha256\":"<<quote(input_sha256);
    if(instruction_map_sha256)out<<",\"instruction_map_sha256\":"<<quote(instruction_map_sha256);
    const auto fallback=fallback_interpreted_instructions_.load(std::memory_order_relaxed);
    out<<",\"exited\":"<<(exited_?"true":"false")<<",\"exit_code\":"<<exit_code_<<",\"eip\":"<<cpu.eip<<",\"esp\":"<<cpu.r[ESP]<<",\"guest_instructions\":"<<executed_instructions
       <<",\"native_instructions\":"<<(executed_instructions-std::min(executed_instructions,fallback))
       <<",\"fallback_interpreted_instructions\":"<<fallback<<",\"api_calls\":"<<api_calls<<",\"budget_left\":"<<budget<<",\"wait_budget_ms\":"<<options.wait_budget_ms<<",\"guest_processor_count\":"<<options.guest_processor_count<<",\"recent_transfers\":[";
    bool first=true;
    for(const auto& transfer:recent_transfers) {
        if(!first)out<<',';
        first=false;
        write_transfer(out,transfer);
    }
    out<<']';
    if(!options.trace_apis.empty()) {
        out<<",\"traced_transfers\":[";
        first=true;
        for(const auto& [sequence,transfer]:traced_transfers_) {
            (void)sequence;
            if(!first)out<<',';
            first=false;
            write_transfer(out,transfer);
        }
        out<<"],\"omitted_traced_transfers\":"<<omitted_traced_transfers_;
    }
    if(!options.indirect_trace_sites.empty()) {
        out<<",\"indirect_site_trace\":{\"sites\":[";
        first=true;
        for(const auto site:options.indirect_trace_sites) {
            if(!first)out<<',';
            first=false;
            out<<site;
        }
        out<<"],\"record_limit\":"<<indirect_site_record_limit
           <<",\"omitted_observations\":"<<omitted_indirect_site_observations_<<",\"rows\":[";
        first=true;
        for(const auto& hit:indirect_site_hits_) {
            if(!first)out<<',';
            first=false;
            out<<"{\"source\":"<<hit.source<<",\"target\":"<<hit.target
               <<",\"kind\":\""<<(hit.kind==LiftedTransfer::indirect_call?"call":"jump")
               <<"\",\"thread_id\":"<<hit.thread<<",\"thread_start\":"<<hit.start<<",\"creator_thread_id\":";
            if(hit.creator)out<<hit.creator;
            else out<<"null";
            out<<",\"native_instructions\":"<<hit.instruction<<'}';
        }
        out<<"]}";
    }
    if(!options.first_hit_addresses.empty()) {
        out<<",\"first_hits\":[";
        first=true;
        for(const auto& event:first_hits_) {
            if(!first)out<<',';
            first=false;
            write_first_hit(out,event);
        }
        out<<"],\"unreached_first_hit_addresses\":[";
        first=true;
        for(const auto address:pending_first_hits_) {
            if(!first)out<<',';
            first=false;
            out<<address;
        }
        out<<']';
    }
    if(hot_step_)out<<",\"hot_blocks\":{\"runs\":"<<hot_block_runs_
                     <<",\"instructions\":"<<hot_block_instructions_<<'}';
    if(options.api_lock_stats)write_api_lock_timings(out);
    write_boundary_profile(out);
    if(diagnostics_)out<<",\"diagnostics\":"<<diagnostics_->snapshot();
    if(const auto& profile=win32_->buffered_input_profile) {
        const auto write_device=[&](const Win32State::BufferedInputCounters& input) {
            out<<"{\"polls\":"<<input.polls<<",\"failed_polls\":"<<input.failed_polls
               <<",\"overflow_polls\":"<<input.overflow_polls<<",\"empty_polls\":"<<input.empty_polls
               <<",\"count_only_polls\":"<<input.count_only_polls
               <<",\"peek_events\":"<<input.peek_events<<",\"delivered_events\":"<<input.delivered_events
               <<",\"button_down\":"<<input.button_down<<",\"button_up\":"<<input.button_up
               <<",\"transition_batches\":"<<input.transition_batches<<",\"recent_transitions\":[";
            const auto retained=std::min<std::uint64_t>(input.transition_batches,input.transitions.size());
            const auto begin=input.transition_batches-retained;
            for(auto i=begin;i<input.transition_batches;++i) {
                if(i!=begin)out<<',';
                const auto& event=input.transitions[i%input.transitions.size()];
                out<<"{\"elapsed_ms\":"<<event.elapsed_ms<<",\"down\":"<<event.down<<",\"up\":"<<event.up<<'}';
            }
            out<<"],\"timeline_samples\":"<<input.read_samples+input.lifecycle_samples<<",\"timeline\":[";
            std::vector<const Win32State::BufferedInputCounters::Sample*> timeline;
            const auto append=[&](const auto& ring,std::uint64_t count) {
                const auto retained=std::min<std::uint64_t>(count,ring.size());
                for(auto i=count-retained;i<count;++i)timeline.push_back(&ring[i%ring.size()]);
            };
            append(input.reads,input.read_samples);
            append(input.lifecycle,input.lifecycle_samples);
            std::sort(timeline.begin(),timeline.end(),[](const auto* left,const auto* right) {
                return left->sequence<right->sequence;
            });
            for(const auto* row:timeline) {
                if(row!=timeline.front())out<<',';
                const auto& sample=*row;
                using Operation=Win32State::BufferedInputCounters::Operation;
                const char* operation=sample.operation==Operation::cooperative?"set_cooperative_level":
                    sample.operation==Operation::acquire?"acquire":
                    sample.operation==Operation::unacquire?"unacquire":"get_device_data";
                out<<"{\"elapsed_ms\":"<<sample.elapsed_ms<<",\"operation\":"<<quote(operation)
                   <<",\"device\":"<<sample.device<<",\"guest_window\":"<<sample.window
                   <<",\"hresult\":"<<sample.result
                   <<",\"foreground_present\":"<<(sample.foreground_present?"true":"false")
                   <<",\"foreground_process\":"<<(sample.foreground_process?"true":"false")
                   <<",\"foreground_window\":"<<(sample.foreground_window?"true":"false")
                   <<",\"focus_known\":"<<(sample.focus_known?"true":"false")
                   <<",\"focused_window\":"<<(sample.focused_window?"true":"false");
                if(sample.operation==Operation::cooperative)
                    out<<",\"guest_flags\":"<<sample.requested<<",\"host_flags\":"<<sample.flags;
                if(sample.operation==Operation::read)
                    out<<",\"flags\":"<<sample.flags<<",\"record_bytes\":"<<sample.width
                       <<",\"has_output\":"<<(sample.has_output?"true":"false")
                       <<",\"requested\":"<<sample.requested<<",\"returned\":"<<sample.returned
                       <<",\"copied\":"<<sample.copied;
                out<<'}';
            }
            out<<"]}";
        };
        out<<",\"buffered_input\":{\"started_unix_ms\":"<<profile->started_unix_ms<<",\"keyboard\":";
        write_device(profile->keyboard);
        out<<",\"mouse\":";
        write_device(profile->mouse);
        out<<'}';
    }
    out << ",\"api_dispatch_totals\":[";
    first = true;
    for (const auto& [address, api] : apis_) {
        (void)address;
        if (api.attempted == 0) continue;
        if (!first) out << ',';
        first = false;
        out << "{\"dll\":" << quote(api.dll) << ",\"symbol\":" << quote(api.name)
            << ",\"attempted\":" << api.attempted << ",\"completed\":" << api.completed << '}';
    }
    out << "],\"lifted_iat_transfers\":[";
    first=true;
    for(const auto& [slot,binding]:lifted_iat_evidence_) {
        if(!binding.calls && !binding.jumps)continue;
        if(!first)out<<',';
        first=false;
        out<<"{\"importer\":"<<(binding.importer.empty()?"null":quote(binding.importer))
           <<",\"dll\":"<<quote(binding.dll)<<",\"symbol\":"<<quote(binding.symbol)
           <<",\"iat\":"<<slot<<",\"target\":"<<binding.target
           <<",\"delay\":"<<(binding.delay?"true":"false")
           <<",\"reached\":"<<binding.calls+binding.jumps
           <<",\"calls\":"<<binding.calls<<",\"jumps\":"<<binding.jumps
           <<",\"returned\":"<<binding.returns<<'}';
    }
    out<<"],\"unattributed_lifted_entries\":[";
    first=true;
    for(const auto& [target,count]:unattributed_lifted_entries_) {
        if(!first)out<<',';
        first=false;
        out<<"{\"target\":"<<target<<",\"count\":"<<count<<",\"candidate_iats\":[";
        bool first_slot=true;
        for(const auto& [slot,binding]:lifted_iat_evidence_) {
            if(binding.target!=target)continue;
            if(!first_slot)out<<',';
            first_slot=false;
            out<<slot;
        }
        out<<"]}";
    }
    out<<"],\"omitted_lifted_return_tracking\":"<<omitted_lifted_return_tracking_;
    out << ",\"dynamic_lookups\":[";
    first = true;
    for (const auto& [key, count] : dynamic_lookups_) {
        const auto& [dll, symbol, lookup, result] = key;
        if (!first) out << ',';
        first = false;
        const auto status = result == LookupResult::resolved ? "resolved"
            : result == LookupResult::missing_bridge ? "missing-bridge" : "host-unavailable";
        out << "{\"dll\":" << quote(dll) << ",\"symbol\":" << quote(symbol)
            << ",\"resolver\":" << quote(lookup == ExportLookup::win32 ? "GetProcAddress" : "wglGetProcAddress")
            << ",\"status\":" << quote(status) << ",\"count\":" << count << '}';
    }
    out << "],\"omitted_dynamic_lookups\":" << omitted_dynamic_lookups_
        << ",\"gui\":" << (gui_?gui_->report():"null")
        << ",\"directdraw\":" << (directdraw_?directdraw_->report():"null")
        << ",\"direct3d9\":" << (direct3d9_?direct3d9_->report():"null") << '}';
    return out.str();
}
}
