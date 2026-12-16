#include "process_internal.hpp"
#include "process_exceptions.hpp"
#include "diagnostics.hpp"
#include "win2win/win32_state.hpp"
#include <algorithm>
#include <bit>
#include <iostream>
#include <limits>
#include <sstream>
#include <syncstream>

namespace wr {
namespace {
constexpr U32 WORKER_RETURN=0xffffffc0;
using detail::PROCESS_RETURN;
using detail::page_size;
using detail::stack_emergency;
}

void Process::initialize_thread_context(Cpu& context,ThreadSettings& settings,U32 stack,U32 size,U32 teb,U32 thread_id) {
    const auto reserve=size>=stack_emergency+3*Memory::PAGE?stack_emergency:0u;
    const auto guard=stack+reserve;
    memory.protect(stack,reserve+Memory::PAGE,0);
    settings.stack_guard=reserve?guard:0;
    settings.affinity_mask=state().process_affinity_mask;
    context.fs_base=teb;context.fs_valid=true;
    context.thread_id=thread_id;
    context.callback_depth=0;
    context.trace_indirect=options.diagnostics_ms!=0 || !options.indirect_trace_sites.empty();
    context.lifted_observer_context=this;
    context.lifted_observer=[](void* owner,Cpu& guest,LiftedTransfer kind,U32 location,U32 continuation) {
        static_cast<Process*>(owner)->observe_lifted_transfer(guest,kind,location,continuation);
    };
    context.segment_selectors={0x2b,0x23,0x2b,0x2b,0x53,0x2b};
    context.gs_valid=true;
    memory.store(teb,0xffffffffu,32);
    memory.store(teb+4,stack+size,32);
    memory.store(teb+8,guard+U32(Memory::PAGE),32);
    memory.store(teb+0x18,teb,32);
    memory.store(teb+0x20,1,32);
    memory.store(teb+0x24,thread_id,32);
    context.r[ESP]=stack+size-16;
}

std::optional<U32> Process::worker_token(U32 handle) const {
    if(handle==0xfffffffeu)return current_worker_;
    if(const auto alias=worker_aliases_.find(handle);alias!=worker_aliases_.end())
        return alias->second;
    if(const auto found=workers_.find(handle);found!=workers_.end() && found->second->handle_open)
        return handle;
    return {};
}

Process::Worker* Process::open_worker(U32 handle) {
    const auto token=worker_token(handle);
    return token && *token?workers_.at(*token).get():nullptr;
}

std::optional<bool> Process::guest_thread_signaled(U32 handle) {
    const auto token=worker_token(handle);
    if(!token)return {};
    return *token?workers_.at(*token)->finished:exited_;
}

U32 Process::create_guest_thread(U32 address,U32 argument,U32 stack_size,bool suspended,U32 id_output,bool crt_basic) {
    if(id_output)memory.check(id_output,4,Memory::Write);
    auto worker=std::make_unique<Worker>();
    worker->id=next_thread_id_;
    if(!options.indirect_trace_sites.empty()) {
        worker->start_address=address;
        worker->creator_thread=current_guest_thread_id();
    }
    worker->crt_basic=crt_basic;
    worker->suspensions=suspended?1u:0u;
    worker->suspensions_atomic.store(worker->suspensions,std::memory_order_release);
    worker->regions.reserve(4);
    const auto allocate=[&](std::size_t size) {
        const auto base=allocate_bytes(size);
        worker->regions.push_back(base);
        return base;
    };
    const auto handle=state().next_handle;
    try {
        const auto size=page_size(std::max(stack_size?stack_size:options.stack_size,8192u));
        const auto stack=allocate(size);
        const auto teb=allocate(4096);
        worker->teb=teb;
        initialize_thread_context(worker->context,worker->settings,stack,size,teb,worker->id);
        if(!static_tls_.empty()) {
            const auto vector=allocate(1088u*4u);
            for(auto& item:static_tls_) {
                const auto block=allocate(std::max<std::size_t>(item.initial.size(),1));
                if(!item.initial.empty())memory.copy_in(block,item.initial);
                memory.store(vector+item.slot*4,block,32);
                if (item.startup) worker->tls.emplace(item.slot,block);
                else item.blocks_by_thread.emplace(worker->id, StaticTls::Block{vector + item.slot * 4, block});
            }
            memory.store(teb+0x2c,vector,32);
        }
        worker->context.eip=address;
        push(worker->context,memory,argument);
        push(worker->context,memory,WORKER_RETURN);
        // Establish the map slot before moving ownership of allocations.
        workers_.try_emplace(handle).first->second=std::move(worker);
    }catch(const std::exception&) {
        retire_worker_local_storage(worker->id);
        for(const auto base:worker->regions)memory.release(base);
        set_error(8);
        return 0;
    }
    if(id_output)memory.store(id_output,next_thread_id_,32);
    ++next_thread_id_;
    state().next_handle+=16;
    ++live_workers_;
    mt_live_workers_.fetch_add(1,std::memory_order_acq_rel);
    if(options.multithreaded && tls_callback_state_!=TlsCallbackState::pending) {
        auto* spawned=workers_.at(handle).get();
        spawned->running=true;
        spawned->host_thread=std::thread([this,handle,spawned]{worker_thread_main(handle,*spawned);});
    }
    return handle;
}

U32 Process::current_guest_thread_id() const {
    return current_worker_?workers_.at(current_worker_)->id:1u;
}

bool Process::queue_guest_apc_for_handle(U32 handle,U32 callback,std::span<const U32> arguments) {
    const auto token=worker_token(handle);
    return token && queue_guest_apc(*token?workers_.at(*token)->id:1u,callback,arguments);
}

bool Process::queue_guest_apc(U32 thread,U32 callback,std::span<const U32> arguments) {
    Win32State::UserApc apc{};
    if(arguments.size()>apc.arguments.size())return false;
    if(thread!=1 && std::none_of(workers_.begin(),workers_.end(),[&](const auto& entry) {
        return entry.second->id==thread && !entry.second->finished;
    }))return false;
    apc.callback=callback;
    apc.count=unsigned(arguments.size());
    std::copy(arguments.begin(),arguments.end(),apc.arguments.begin());
    state().user_apcs[thread].push_back(apc);
    notify_sync();
    return true;
}

U32 Process::guest_system_affinity_mask() const {
    return std::numeric_limits<U32>::max()>>(32-options.guest_processor_count);
}

void Process::set_guest_process_affinity_mask(U32 mask) {
    state().process_affinity_mask=mask;
    main_thread_settings_.affinity_mask=mask;
    for(auto& [handle,worker]:workers_)worker->settings.affinity_mask=mask;
}

Process::ThreadSettings* Process::guest_thread_settings(U32 handle) {
    const auto token=worker_token(handle);
    if(!token)return nullptr;
    return *token?&workers_.at(*token)->settings:&main_thread_settings_;
}

namespace {
constexpr U32 apartment_disconnected = 0x80010108u;
constexpr U32 apartment_call_pending = 0x80010115u;
constexpr U32 apartment_call_rejected = 0x80010001u;
}

Process::ThreadSettings* Process::guest_thread_settings_by_id(U32 id) {
    if (id == 1) return &main_thread_settings_;
    for (const auto& [handle, worker] : workers_) {
        (void)handle;
        if (worker->id == id && !worker->finished && !worker->exit_code) return &worker->settings;
    }
    return nullptr;
}

bool Process::pump_guest_apartment() {
    auto& thread = *guest_thread_settings(0xfffffffeu);
    if (!thread.com_initialization_count || state().callback_depth || exited_) return false;
    while (!thread.com_calls.empty()) {
        const auto pending = thread.com_calls.front().lock();
        thread.com_calls.pop_front();
        if (!pending || pending->result || pending->epoch != thread.com_epoch) continue;
        if(std::chrono::steady_clock::now()>=pending->deadline) {
            pending->result=apartment_call_pending;
            continue;
        }
        pending->result = pending->run(*this);
        return true;
    }
    return false;
}

U32 Process::invoke_guest_apartment(U32 owner, U32 epoch, std::function<U32(Process&)> operation) {
    const auto owner_live = [this,owner,epoch] {
        const auto* thread = guest_thread_settings_by_id(owner);
        return thread && thread->com_initialization_count && thread->com_epoch == epoch;
    };
    if (!owner_live()) return apartment_disconnected;
    if (owner == current_guest_thread_id()) return operation(*this);
    if (state().callback_depth) return apartment_call_rejected;

    auto& queue = guest_thread_settings_by_id(owner)->com_calls;
    std::erase_if(queue, [](const auto& weak) { return weak.expired(); });
    if (queue.size() >= 1024) return apartment_call_rejected;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.wait_budget_ms);
    const auto request = std::make_shared<ApartmentCall>(ApartmentCall{std::move(operation), epoch, deadline, {}});
    queue.emplace_back(request);
    notify_sync();
    const auto result = [this,owner_live,request,deadline]() -> std::optional<U32> {
        if (request->result) return request->result;
        if (exited_ || !owner_live()) return apartment_disconnected;
        if (std::chrono::steady_clock::now() >= deadline) return apartment_call_pending;
        return {};
    };
    if (can_park_guest_worker()) {
        park_guest_worker(result);
        return 0;
    }
    while (!exited()) {
        if (const auto finished = result()) return *finished;
        if (is_multithreaded()) {
            wait_multithreaded(std::min(deadline,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(1)));
            continue;
        }
        if (schedule_guest_worker()) continue;
        std::this_thread::sleep_until(std::min(deadline,
            std::chrono::steady_clock::now() + std::chrono::milliseconds(1)));
    }
    return apartment_disconnected;
}

U32 Process::guest_thread_storage(U32 ThreadSettings::*field,U32 size) {
    auto* worker=current_worker_?workers_.at(current_worker_).get():nullptr;
    auto& settings=worker?worker->settings:main_thread_settings_;
    auto& address=settings.*field;
    if(!address) {
        if(worker)worker->regions.reserve(worker->regions.size()+1);
        address=allocate_bytes(size);
        if(worker)worker->regions.push_back(address);
    }
    return address;
}

U32 Process::guest_ctime_address() {
    return guest_thread_storage(&ThreadSettings::crt_ctime,26);
}

U32 Process::guest_tm_address() {
    return guest_thread_storage(&ThreadSettings::crt_tm,9*sizeof(U32));
}

U32 Process::guest_crt_signal_context_address() {
    return guest_thread_storage(&ThreadSettings::crt_signal_context, 2 * sizeof(U32));
}

U32 Process::guest_seh_catch_address() {
    return guest_thread_storage(&ThreadSettings::seh_catch_storage, Memory::PAGE);
}

U32 Process::guest_errno_address() {
    return guest_thread_storage(&ThreadSettings::crt_errno,sizeof(U32));
}

U32 Process::guest_strerror_address() {
    return guest_thread_storage(&ThreadSettings::crt_strerror,guest_strerror_capacity);
}

U32 Process::guest_conversion_address() {
    return guest_thread_storage(&ThreadSettings::crt_conversion,guest_conversion_capacity);
}

U32 Process::suspend_guest_thread(U32 handle,bool suspend) {
    auto* worker=open_worker(handle);
    if(!worker || worker->finished) {set_error(6);return 0xffffffffu;}
    const auto previous=worker->suspensions;
    if(suspend) {
        if(previous==127) {set_error(8);return 0xffffffffu;}
        ++worker->suspensions;
    } else if(previous) --worker->suspensions;
    worker->suspensions_atomic.store(worker->suspensions,std::memory_order_release);
    if(!suspend && worker->suspensions==0)notify_sync();
    return previous;
}

U32 Process::get_guest_thread_exit_code(U32 handle,U32 output) {
    const auto token=worker_token(handle);
    if(!token){set_error(6);return 0;}
    const auto* worker=*token?workers_.at(*token).get():nullptr;
    memory.store(output,worker && worker->finished?*worker->exit_code:259u,32);
    return 1;
}

bool Process::duplicate_guest_thread(U32 source,U32 target) {
    const auto token=worker_token(source);
    if(!token)return false;
    worker_aliases_.emplace(target,*token);
    if(*token)++workers_.at(*token)->aliases;
    return true;
}

bool Process::close_guest_thread(U32 handle) {
    if(handle==0xfffffffeu)return false;
    const auto token=worker_token(handle);
    if(!token)return false;
    const auto removed_alias=worker_aliases_.erase(handle);
    if(*token) {
        auto& worker=*workers_.at(*token);
        if(removed_alias)--worker.aliases;
        else worker.handle_open=false;
        if(worker.finished && !worker.running && !worker.handle_open && !worker.aliases) {
            if(worker.host_thread.joinable())retired_threads_.push_back(std::move(worker.host_thread));
            workers_.erase(*token);
        }
    }
    return true;
}

void Process::retire_worker_local_storage(U32 thread_id) {
    for (auto& item : static_tls_)
        if (!item.startup) item.blocks_by_thread.erase(thread_id);
    // CRT thread detach can clear a slot after the FLS cleanup pass. That
    // allocation bookkeeping no longer belongs to a live guest thread.
    const auto fls=fls_threads_.find(thread_id);
    if (fls!=fls_threads_.end() && fls->second.values.empty()) fls_threads_.erase(fls);
}

void Process::clear_guest_tls(U32 slot) {
    state().tls.erase(slot);
    for(auto& [handle,worker]:workers_) { (void)handle;worker->tls.erase(slot); }
}

void Process::exit_guest_thread(U32 code,bool close_crt_handle) {
    if(current_worker_) {
        if(state().callback_depth)
            throw GuestFault(FaultKind::unsupported,cpu.eip,"guest worker exit from a nested callback");
        auto& worker=*workers_.at(current_worker_);
        if(!worker.exit_code) {
            worker.exit_code=code;
            worker.close_crt_handle=close_crt_handle;
            worker.exit_requested.store(true,std::memory_order_release);
            notify_sync();
        }
        return;
    }
    if(has_live_guest_workers())throw GuestFault(FaultKind::unsupported,cpu.eip,"primary guest thread exit with live workers");
    exit(code);
}

bool Process::can_park_guest_worker() const {
    if(options.multithreaded)return false;
    return current_worker_ && !win32_->callback_depth && !workers_.at(current_worker_)->wait;
}

void Process::park_guest_worker(std::function<std::optional<U32>()> poll) {
    if(!can_park_guest_worker())throw std::logic_error("guest worker cannot park in this context");
    workers_.at(current_worker_)->wait.emplace(Worker::PendingWait{std::move(poll)});
}

bool Process::has_parked_guest_workers() const {
    return std::any_of(workers_.begin(),workers_.end(),[](const auto& entry) {
        const auto& worker=*entry.second;
        return worker.wait && !worker.running && !worker.suspensions;
    });
}

bool Process::run_worker_slice(U32 handle,Worker& worker) {
    auto& win32=state();
    const auto prior_worker=current_worker_;
    const auto swap_context=[&] {
        std::swap(cpu,worker.context);
        std::swap(last_error,worker.last_error);
        std::swap(win32.tls,worker.tls);
        std::swap(win32.callback_depth,worker.callback_depth);
    };
    swap_context();
    current_worker_=handle;
    worker.running=true;
    const auto restore_context=[&] {
        current_worker_=prior_worker;
        worker.running=false;
        swap_context();
    };
    bool progressed=true;
    try {
        if(!worker.attached) {
            worker.attached=true;
            run_module_callbacks(2);
            if(!exited_)run_tls_callbacks(2); // DLL_THREAD_ATTACH
        }
        if(!worker.exit_code && !worker.settings.com_apartment_threaded && pump_guest_apartment()) {
            // A call serviced in the owner thread is this scheduling slice's work.
        } else if(worker.wait) {
            auto& api=apis_.at(cpu.eip);
            const auto sequence=worker.wait->sequence;
            try {
                const auto value=worker.wait->poll();
                if(value) {
                    const auto stack=worker.wait->stack;
                    const auto return_address=worker.wait->return_address;
                    worker.wait.reset();
                    finish_api(api,sequence,stack,return_address,*value);
                } else progressed=false;
            } catch(GuestFault& fault) {
                record_fault(fault,&api,sequence);
                throw;
            }
        } else if(!exited_ && !worker.exit_code && cpu.eip!=WORKER_RETURN) {
            const U32 quantum=options.worker_quantum?options.worker_quantum:1u;
            for(U32 step_i=0;step_i<quantum && !exited_ && !worker.exit_code && !worker.wait && cpu.eip!=WORKER_RETURN;) {
                tick(budget,cpu.eip);
                if(cpu.eip>=0xf0000000u && cpu.eip<next_thunk_) {
                    if(dispatch_api()) {
                        worker.previous_pc.reset();
                        break;
                    }
                } else if(has_guest_hooks_.load(std::memory_order_relaxed) && dispatch_guest_hook()) {
                    worker.previous_pc.reset();
                    ++executed_instructions;
                    ++step_i;
                    continue;
                } else if((executed_instructions&511u)==0 && has_pending_io()) {
                    poll_async_io();
                    if(exited_)break;
                }
                step_i+=step_guest(worker.previous_pc,"untranslated worker instruction",{},false,quantum-step_i);
            }
        }
        if(!exited_ && (worker.exit_code || cpu.eip==WORKER_RETURN)) {
            const bool returned = !worker.exit_code.has_value();
            if(returned)worker.exit_code=worker.crt_basic ? 0u : cpu.r[EAX];
            if(worker.crt_basic && (returned || worker.close_crt_handle)) {
                const auto flags=win32.handle_flags.find(handle);
                if(flags==win32.handle_flags.end() || !(flags->second&guest_handle_protect_flag)) {
                    worker.handle_open=false;
                    win32.handle_flags.erase(handle);
                }
            }
            run_fls_callbacks();
            if(!exited_)run_tls_callbacks(3); // DLL_THREAD_DETACH
            if(!exited_)run_module_callbacks(3);
            if(gui_)gui_->thread_exited(worker.id);
            win32.abandon_mutexes(worker.id);
            win32.user_apcs.erase(worker.id);
            discard_lifted_returns();
            worker.finished=true;
            --live_workers_;
        }
    } catch(GuestFault& fault) {
        record_fault(fault);
        restore_context();
        throw;
    } catch(...) {
        restore_context();
        throw;
    }
    restore_context();
    if(worker.finished) {
        retire_worker_local_storage(worker.id);
        for(const auto base:worker.regions)memory.release(base);
        worker.regions.clear();
        if(!worker.handle_open && !worker.aliases)workers_.erase(handle);
    }
    return progressed;
}

bool Process::has_runnable_guest_worker() const {
    if(!live_workers_)return false;
    for(const auto& [handle,worker]:workers_) {
        (void)handle;
        if(!worker->finished && !worker->suspensions && !worker->wait)return true;
    }
    return false;
}

bool Process::schedule_guest_worker() {
    if(options.multithreaded)return false;
    if(!live_workers_ || exited_ || tls_callback_state_!=TlsCallbackState::attached)return false;
    auto cursor=workers_.upper_bound(last_scheduled_worker_);
    for(std::size_t scanned=0;scanned<workers_.size();++scanned,++cursor) {
        if(cursor==workers_.end())cursor=workers_.begin();
        auto& worker=*cursor->second;
        if(worker.running || worker.finished || worker.suspensions)continue;
        const auto handle=cursor->first;
        if(run_worker_slice(handle,worker)) {
            last_scheduled_worker_=handle;
            return true;
        }
    }
    return false;
}

void Process::exit(U32 code,bool notify_tls) {
    if(exited_)return;
    if(notify_tls && tls_callback_state_==TlsCallbackState::attached) {
        tls_callback_state_=TlsCallbackState::detaching;
        run_fls_callbacks();
        if(!exited_)run_tls_callbacks(0); // DLL_PROCESS_DETACH
        if(!exited_)run_module_callbacks(0);
    }
    // A TLS callback can terminate the process itself.
    if(!exited_) {
        exited_=true;
        mt_exited_.store(true,std::memory_order_release);
        exit_code_=code;
        notify_sync();
        if(options.multithreaded) {
            std::shared_lock sl(fast_cs_mu_);
            for(auto& [addr,cs]:fast_cs_map_){(void)addr;cs->owner.notify_all();}
        }
    }
    tls_callback_state_=TlsCallbackState::finished;
}

void Process::swap_active_slot(U32 worker_handle) {
    auto& win32=state();
    if(worker_handle) {
        auto& w=*workers_.at(worker_handle);
        std::swap(cpu,w.context);
        std::swap(last_error,w.last_error);
        std::swap(win32.tls,w.tls);
        std::swap(win32.callback_depth,w.callback_depth);
    } else {
        std::swap(cpu,main_slot_.context);
        std::swap(last_error,main_slot_.last_error);
        std::swap(win32.tls,main_slot_.tls);
        std::swap(win32.callback_depth,main_slot_.callback_depth);
    }
}

void Process::notify_sync() {
    if(options.multithreaded)sync_cv_.notify_all();
}

void Process::wait_multithreaded(std::chrono::steady_clock::time_point until) {
    const U32 owner=current_worker_;
    swap_active_slot(owner);
    auto* timing=pause_api_lock_hold();
    std::unique_lock<std::mutex> lock(api_mutex_,std::adopt_lock);
    sync_cv_.wait_until(lock,until);
    lock.release();
    resume_api_lock_hold(timing);
    swap_active_slot(owner);
    current_worker_=owner;
}

std::uint64_t Process::mt_checkout_budget(U32 max_chunk,U32 pc) {
    std::uint64_t cur=mt_budget_.load(std::memory_order_relaxed);
    for(;;) {
        if(!cur)throw GuestFault(FaultKind::budget,pc,"execution budget exhausted");
        const std::uint64_t fair=cur>=8?cur/8:cur;
        const std::uint64_t take=std::min<std::uint64_t>(cur,std::max<std::uint64_t>(1u,std::min<std::uint64_t>(max_chunk,fair)));
        if(mt_budget_.compare_exchange_weak(cur,cur-take,std::memory_order_relaxed))return take;
    }
}

void Process::mt_return_budget(std::uint64_t unused) {
    if(unused)mt_budget_.fetch_add(unused,std::memory_order_relaxed);
}

void Process::mt_record_slice(U32 pc,U32 thread_id,unsigned completed) {
    const auto prev=mt_executed_instructions_.fetch_add(completed,std::memory_order_relaxed);
    const auto total=prev+completed;
    if(options.play_mode && !diagnostics_ && !options.progress_every)return;
    if(diagnostics_ && ((prev>>12)!=(total>>12))) {
        diagnostics_->progress(pc,thread_id,total,api_calls,mt_live_workers_.load(std::memory_order_relaxed));
    }
    if(options.progress_every) {
        std::lock_guard g(observer_mutex_);
        while(next_progress_ && total>=next_progress_) {
            std::ostringstream progress;
            progress<<"{\"schema\":\"win2win.progress.v1\",\"native_instructions\":"<<total
                    <<",\"thread_id\":"<<thread_id<<",\"guest_pc\":"<<pc
                    <<",\"api_calls\":"<<api_calls<<",\"budget_left\":"<<mt_budget_.load(std::memory_order_relaxed)<<"}\n";
            std::osyncstream(std::clog)<<progress.str()<<std::flush_emit;
            next_progress_+=options.progress_every;
        }
    }
}

void Process::stop_and_join_workers() {
    if(!options.multithreaded)return;
    std::vector<std::thread> to_join;
    {
        std::lock_guard g(api_mutex_);
        exited_=true;
        mt_exited_.store(true,std::memory_order_release);
        sync_cv_.notify_all();
        {
            std::shared_lock sl(fast_cs_mu_);
            for(auto& [addr,cs]:fast_cs_map_){(void)addr;cs->owner.notify_all();}
        }
        for(auto& [h,w]:workers_) {
            (void)h;
            if(w->host_thread.joinable())to_join.push_back(std::move(w->host_thread));
        }
        for(auto& t:retired_threads_)if(t.joinable())to_join.push_back(std::move(t));
        retired_threads_.clear();
    }
    for(auto& t:to_join)if(t.joinable())t.join();
    budget=mt_budget_.load(std::memory_order_relaxed);
    executed_instructions=mt_executed_instructions_.load(std::memory_order_relaxed);
}

Process::ApiDispatchLock::ApiDispatchLock(Process& process,U32 eip)
    :process_(process),lock_(process.api_mutex_,std::defer_lock) {
    if(!process.options.api_lock_stats && !process.options.profile_boundaries) {
        lock_.lock();
        return;
    }
    const bool sample_lock_stats=process.options.api_lock_stats;
    const auto owner=sample_lock_stats?process.api_lock_sampled_owner_.load():0;
    const bool contended=!lock_.try_lock();
    std::uint64_t wait_ns=0;
    if(contended) {
        const auto started=std::chrono::steady_clock::now();
        const bool stable_owner=owner && owner==process.api_lock_sampled_owner_.load();
        lock_.lock();
        wait_ns=std::uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now()-started).count());
        if(sample_lock_stats)++process.api_lock_contended_waits_[std::size_t(std::bit_width(wait_ns))];
        if(stable_owner) {
            constexpr std::size_t max_wait_pairs=4096;
            auto& pairs=process.api_lock_wait_pairs_;
            const std::pair key{eip,U32(owner)};
            auto pair=pairs.find(key);
            if(pair==pairs.end() && pairs.size()<max_wait_pairs)pair=pairs.try_emplace(key).first;
            if(pair!=pairs.end()) {
                ++pair->second.count;
                pair->second.total_wait_ns+=wait_ns;
            }
        }
    }
    auto& timing=process.api_lock_timings_.try_emplace(eip,ApiLockTiming{eip}).first->second;
    ++timing.acquisitions;
    if(contended)++timing.contended;
    timing.total_wait_ns+=wait_ns;
    timing.max_wait_ns=std::max(timing.max_wait_ns,wait_ns);
    process.resume_api_lock_hold(&timing);
}

Process::ApiDispatchLock::~ApiDispatchLock() {
    process_.pause_api_lock_hold();
}

Process::ApiLockTiming* Process::pause_api_lock_hold() noexcept {
    auto* timing=active_api_lock_timing_;
    if(timing) {
        if(options.api_lock_stats)api_lock_sampled_owner_.store(0);
        const auto hold_ns=std::uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now()-api_lock_held_since_).count());
        if(options.api_lock_stats)++api_lock_hold_segments_[std::size_t(std::bit_width(hold_ns))];
        ++timing->hold_segments;
        timing->total_hold_ns+=hold_ns;
        timing->max_hold_segment_ns=std::max(timing->max_hold_segment_ns,hold_ns);
        active_api_lock_timing_=nullptr;
    }
    return timing;
}

void Process::resume_api_lock_hold(ApiLockTiming* timing) noexcept {
    if(timing) {
        api_lock_held_since_=std::chrono::steady_clock::now();
        active_api_lock_timing_=timing;
        if(options.api_lock_stats) {
            const auto generation=std::uint64_t(++api_lock_hold_generation_);
            api_lock_sampled_owner_.store((generation<<32)|timing->thunk_va);
        }
    }
}

void Process::worker_thread_main(U32 handle,Worker& worker) {
    try {
        {
            std::unique_lock lock(api_mutex_);
            while(!exited_ && worker.suspensions>0)sync_cv_.wait(lock);
            if(!exited_ && !worker.attached) {
                worker.attached=true;
                swap_active_slot(handle);
                current_worker_=handle;
                try {
                    run_module_callbacks(2);
                    if(!exited_)run_tls_callbacks(2);
                } catch(...) {
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                }
                current_worker_=0;
                swap_active_slot(handle);
            }
        }
        const U32 quantum=options.worker_quantum?options.worker_quantum:2048u;
        while(!mt_exited_.load(std::memory_order_acquire) &&
              !worker.exit_requested.load(std::memory_order_acquire) &&
              worker.context.eip!=WORKER_RETURN) {
            if(worker.suspensions_atomic.load(std::memory_order_acquire)>0) {
                std::unique_lock lock(api_mutex_);
                while(!exited_ && worker.suspensions>0)sync_cv_.wait(lock);
                continue;
            }
            const U32 eip=worker.context.eip;
            if(eip>=0xf0000000u && eip<next_thunk_) {
                if(run_fast_mt_api(worker.context,eip,worker.id,worker.tls,worker.last_error)) {
                    worker.previous_pc.reset();
                    continue;
                }
                if(!options.no_budget)(void)mt_checkout_budget(1u,eip);
                ApiDispatchLock lock(*this,eip);
                if(exited_)break;
                swap_active_slot(handle);
                current_worker_=handle;
                try {
                    if(!worker.settings.com_calls.empty() && !worker.settings.com_apartment_threaded)
                        (void)pump_guest_apartment();
                    if(dispatch_api())worker.previous_pc.reset();
                } catch(GuestFault& fault) {
                    record_fault(fault);
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                } catch(...) {
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                }
                current_worker_=0;
                swap_active_slot(handle);
                continue;
            }
            if(has_guest_hooks_.load(std::memory_order_acquire) && has_guest_hook(eip)) {
                bool handled=false;
                {
                    std::lock_guard lock(api_mutex_);
                    if(exited_)break;
                    swap_active_slot(handle);
                    current_worker_=handle;
                    try {
                        handled=dispatch_guest_hook();
                    } catch(...) {
                        current_worker_=0;
                        swap_active_slot(handle);
                        throw;
                    }
                    current_worker_=0;
                    swap_active_slot(handle);
                }
                if(handled) {
                    (void)mt_checkout_budget(1u,eip);
                    worker.previous_pc.reset();
                    mt_record_slice(eip,worker.id,1u);
                    continue;
                }
            }
            std::uint64_t local_budget=options.no_budget?((std::numeric_limits<std::uint64_t>::max)()/4u):mt_checkout_budget(std::max<U32>(quantum,4u*1024u*1024u),eip);
            PageSliceRun slice{};
            slice.limit=guest_hook_on_page(eip)?1u:unsigned(std::min<std::uint64_t>(local_budget,options.play_mode?std::max<U32>(quantum,65536u):quantum));
            slice.allow_cross_page=!has_guest_hooks_.load(std::memory_order_relaxed) && pending_first_hits_.empty();
            bool translated=true;
            try {
                if(slice_step_) {
                    slice.first_instruction_prepaid=false;
                    slice_step_(worker.context,memory,local_budget,slice);
                    translated=slice.completed!=0;
                } else {
                    const U32 before=worker.context.eip;
                    tick(local_budget,before);
                    translated=step_(worker.context,memory,local_budget);
                    if(translated){slice.completed=1;slice.last_pc=before;}
                    else ++local_budget;
                }
                if(!translated) {
                    memory.check(eip,1,Memory::Execute);
                    if(try_fallback_interpret(worker.context,eip,local_budget,false,worker.previous_pc)) {
                        translated=true;
                        slice.completed=1;
                        slice.last_pc=eip;
                    }
                }
            } catch(const GuestFault& fault) {
                if(!options.no_budget)mt_return_budget(local_budget);
                if(slice.completed) {
                    worker.previous_pc=slice.last_pc;
                    mt_record_slice(slice.last_pc,worker.id,slice.completed);
                }
                if(options.fallback_interpreter && fault.kind==FaultKind::unsupported &&
                   std::string_view(fault.what()).find("cannot translate")!=std::string_view::npos) {
                    std::uint64_t fb_budget=0;
                    const bool ok=try_fallback_interpret(worker.context,worker.context.eip,fb_budget,true,worker.previous_pc);
                    if(ok) {
                        worker.previous_pc=fault.address;
                        mt_record_slice(fault.address,worker.id,1u);
                        continue;
                    }
                }
                std::lock_guard lock(api_mutex_);
                swap_active_slot(handle);
                current_worker_=handle;
                const auto fault_pc=slice.completed?cpu.eip:eip;
                auto& thread=worker.settings;
                bool fault_handled;
                try {
                    fault_handled = try_dispatch_guest_fault(*this, fault, fault_pc, thread);
                } catch(GuestFault& inner) {
                    record_fault(inner);
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                } catch(...) {
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                }
                if(fault_handled) {
                    worker.previous_pc.reset();
                    current_worker_=0;
                    swap_active_slot(handle);
                    continue;
                }
                auto recorded=fault;
                record_fault(recorded);
                current_worker_=0;
                swap_active_slot(handle);
                throw recorded;
            }
            if(!options.no_budget)mt_return_budget(local_budget);
            if(slice.completed) {
                worker.previous_pc=slice.last_pc;
                mt_record_slice(slice.last_pc,worker.id,slice.completed);
            }
            if(!translated) {
                std::lock_guard lock(api_mutex_);
                swap_active_slot(handle);
                current_worker_=handle;
                GuestFault fault(FaultKind::untranslated,eip,"untranslated worker instruction");
                fault.previous_guest_pc=worker.previous_pc;
                record_fault(fault);
                current_worker_=0;
                swap_active_slot(handle);
                throw fault;
            }
        }
        std::lock_guard lock(api_mutex_);
        if(!exited_ && (worker.exit_code || worker.context.eip==WORKER_RETURN)) {
            swap_active_slot(handle);
            current_worker_=handle;
            try {
                const bool returned=!worker.exit_code.has_value();
                if(returned)worker.exit_code=worker.crt_basic?0u:cpu.r[EAX];
                if(worker.crt_basic && (returned || worker.close_crt_handle)) {
                    const auto flags=state().handle_flags.find(handle);
                    if(flags==state().handle_flags.end() || !(flags->second&guest_handle_protect_flag)) {
                        worker.handle_open=false;
                        state().handle_flags.erase(handle);
                    }
                }
                run_fls_callbacks();
                if(!exited_)run_tls_callbacks(3);
                if(!exited_)run_module_callbacks(3);
                if(gui_)gui_->thread_exited(worker.id);
                state().abandon_mutexes(worker.id);
                state().user_apcs.erase(worker.id);
                discard_lifted_returns();
            } catch(...) {
                current_worker_=0;
                swap_active_slot(handle);
                worker.running=false;
                worker.finished=true;
                --live_workers_;
                mt_live_workers_.fetch_sub(1,std::memory_order_acq_rel);
                sync_cv_.notify_all();
                throw;
            }
            current_worker_=0;
            swap_active_slot(handle);
        }
        worker.running=false;
        worker.finished=true;
        --live_workers_;
        mt_live_workers_.fetch_sub(1,std::memory_order_acq_rel);
        retire_worker_local_storage(worker.id);
        for(const auto base:worker.regions)memory.release(base);
        worker.regions.clear();
        sync_cv_.notify_all();
    } catch(...) {
        std::lock_guard lock(api_mutex_);
        if(!mt_exception_)mt_exception_=std::current_exception();
        exited_=true;
        mt_exited_.store(true,std::memory_order_release);
        worker.running=false;
        if(!worker.finished) {
            worker.finished=true;
            --live_workers_;
            mt_live_workers_.fetch_sub(1,std::memory_order_acq_rel);
        }
        sync_cv_.notify_all();
    }
}

U32 Process::run_multithreaded() {
    {
        std::lock_guard lock(api_mutex_);
        if(tls_callback_state_==TlsCallbackState::pending) {
            tls_callback_state_=TlsCallbackState::attaching;
            run_module_callbacks(1);
            if(!exited_)run_tls_callbacks(1);
            if(!exited_)tls_callback_state_=TlsCallbackState::attached;
        }
        for(auto& [h,w]:workers_) {
            if(!w->running && !w->finished) {
                w->running=true;
                auto* spawned=w.get();
                spawned->host_thread=std::thread([this,h,spawned]{worker_thread_main(h,*spawned);});
            }
        }
        swap_active_slot(0);
    }
    std::optional<U32> previous_pc;
    const U32 quantum=options.worker_quantum?options.worker_quantum:2048u;
    try {
        while(!mt_exited_.load(std::memory_order_acquire) && main_slot_.context.eip!=PROCESS_RETURN) {
            const U32 eip=main_slot_.context.eip;
            if(eip>=0xf0000000u && eip<next_thunk_) {
                if(run_fast_mt_api(main_slot_.context,eip,1u,main_slot_.tls,main_slot_.last_error)) {
                    previous_pc.reset();
                    continue;
                }
                if(!options.no_budget)(void)mt_checkout_budget(1u,eip);
                ApiDispatchLock lock(*this,eip);
                if(exited_)break;
                swap_active_slot(0);
                current_worker_=0;
                try {
                    if(!main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded)
                        (void)pump_guest_apartment();
                    if(dispatch_api())previous_pc.reset();
                } catch(...) {
                    swap_active_slot(0);
                    throw;
                }
                swap_active_slot(0);
                continue;
            }
            if(has_guest_hooks_.load(std::memory_order_acquire) && has_guest_hook(eip)) {
                bool handled=false;
                {
                    std::lock_guard lock(api_mutex_);
                    if(exited_)break;
                    swap_active_slot(0);
                    current_worker_=0;
                    try {
                        handled=dispatch_guest_hook();
                    } catch(...) {
                        swap_active_slot(0);
                        throw;
                    }
                    swap_active_slot(0);
                }
                if(handled) {
                    (void)mt_checkout_budget(1u,eip);
                    previous_pc.reset();
                    mt_record_slice(eip,1u,1u);
                    continue;
                }
            }
            std::uint64_t local_budget=options.no_budget?((std::numeric_limits<std::uint64_t>::max)()/4u):mt_checkout_budget(std::max<U32>(quantum,4u*1024u*1024u),eip);
            PageSliceRun slice{};
            slice.limit=guest_hook_on_page(eip)?1u:unsigned(std::min<std::uint64_t>(local_budget,options.play_mode?std::max<U32>(quantum,65536u):quantum));
            slice.allow_cross_page=!has_guest_hooks_.load(std::memory_order_relaxed) && pending_first_hits_.empty();
            bool translated=true;
            try {
                if(slice_step_) {
                    slice.first_instruction_prepaid=false;
                    slice_step_(main_slot_.context,memory,local_budget,slice);
                    translated=slice.completed!=0;
                } else {
                    const U32 before=main_slot_.context.eip;
                    tick(local_budget,before);
                    translated=step_(main_slot_.context,memory,local_budget);
                    if(translated){slice.completed=1;slice.last_pc=before;}
                    else ++local_budget;
                }
                if(!translated) {
                    memory.check(eip,1,Memory::Execute);
                    if(try_fallback_interpret(main_slot_.context,eip,local_budget,false,previous_pc)) {
                        translated=true;
                        slice.completed=1;
                        slice.last_pc=eip;
                    }
                }
            } catch(const GuestFault& fault) {
                if(!options.no_budget)mt_return_budget(local_budget);
                if(slice.completed) {
                    previous_pc=slice.last_pc;
                    mt_record_slice(slice.last_pc,1u,slice.completed);
                }
                if(options.fallback_interpreter && fault.kind==FaultKind::unsupported &&
                   std::string_view(fault.what()).find("cannot translate")!=std::string_view::npos) {
                    std::uint64_t fb_budget=0;
                    const bool ok=try_fallback_interpret(main_slot_.context,main_slot_.context.eip,fb_budget,true,previous_pc);
                    if(ok) {
                        previous_pc=fault.address;
                        mt_record_slice(fault.address,1u,1u);
                        continue;
                    }
                }
                std::lock_guard lock(api_mutex_);
                swap_active_slot(0);
                current_worker_=0;
                const auto fault_pc=slice.completed?cpu.eip:eip;
                auto& thread=main_thread_settings_;
                bool fault_handled;
                try {
                    fault_handled = try_dispatch_guest_fault(*this, fault, fault_pc, thread);
                } catch(...) {
                    swap_active_slot(0);
                    throw;
                }
                if(fault_handled) {
                    previous_pc.reset();
                    swap_active_slot(0);
                    continue;
                }
                auto recorded=fault;
                record_fault(recorded);
                swap_active_slot(0);
                throw recorded;
            }
            if(!options.no_budget)mt_return_budget(local_budget);
            if(slice.completed) {
                previous_pc=slice.last_pc;
                mt_record_slice(slice.last_pc,1u,slice.completed);
            }
            if(!translated) {
                std::lock_guard lock(api_mutex_);
                swap_active_slot(0);
                current_worker_=0;
                GuestFault fault(FaultKind::untranslated,eip,"untranslated instruction target");
                fault.previous_guest_pc=previous_pc;
                record_fault(fault);
                swap_active_slot(0);
                throw fault;
            }
        }
        {
            std::lock_guard lock(api_mutex_);
            swap_active_slot(0);
            current_worker_=0;
            if(!exited_)exit(cpu.r[EAX]);
        }
    } catch(...) {
        stop_and_join_workers();
        throw;
    }
    stop_and_join_workers();
    if(mt_exception_)std::rethrow_exception(mt_exception_);
    return exit_code_;
}

U32 Process::run() {
    if(!loaded_)throw std::runtime_error("no loaded image");
    if(tls_callback_state_==TlsCallbackState::attaching || tls_callback_state_==TlsCallbackState::detaching)
        throw std::runtime_error("cannot resume an interrupted TLS callback sequence");
    if(options.multithreaded)return run_multithreaded();
    if(tls_callback_state_==TlsCallbackState::pending) {
        tls_callback_state_=TlsCallbackState::attaching;
        run_module_callbacks(1);
        if(!exited_)run_tls_callbacks(1); // DLL_PROCESS_ATTACH
        if(!exited_)tls_callback_state_=TlsCallbackState::attached;
    }
    std::optional<U32> previous_pc;
    constexpr U32 parked_poll_interval=64;
    const U32 quantum=options.worker_quantum?options.worker_quantum:1u;
    bool workers_may_be_runnable=true;
    while(!exited_ && cpu.eip!=PROCESS_RETURN) {
        if(!main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded && pump_guest_apartment()) continue;
        for(U32 step_i=0;step_i<quantum && !exited_ && cpu.eip!=PROCESS_RETURN;) {
            if(step_i && !main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded)break;
            tick(budget,cpu.eip);
            if(cpu.eip>=0xf0000000u && cpu.eip<next_thunk_) {
                if(dispatch_api()){previous_pc.reset();workers_may_be_runnable=true;break;}
            } else if(has_guest_hooks_.load(std::memory_order_relaxed) && dispatch_guest_hook()) {
                previous_pc.reset();
                ++executed_instructions;
                ++step_i;
                continue;
            } else if((executed_instructions&511u)==0 && has_pending_io()) {
                poll_async_io();
                if(exited_)break;
            }
            const bool com_pending=!main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded;
            const U32 slice_budget=com_pending?1u:(live_workers_?(quantum-step_i):256u);
            step_i+=step_guest(previous_pc,"untranslated instruction target",{},true,slice_budget);
        }
        if(live_workers_ && !exited_) {
            if(workers_may_be_runnable || ++parked_poll_counter_>=parked_poll_interval) {
                parked_poll_counter_=0;
                workers_may_be_runnable=schedule_guest_worker();
            }
        }
    }
    if(!exited_)exit(cpu.r[EAX]);return exit_code_;
}

U32 Process::reset_guest_stack_guard() {
    auto& thread=*guest_thread_settings(0xfffffffeu);
    const auto guard=thread.stack_guard;
    if(!guard || !cpu.fs_valid || thread.seh_dispatch_active ||
       cpu.r[ESP]<guard+U32(Memory::PAGE) || cpu.r[ESP]>=memory.load(cpu.fs_base+4,32))return 0;
    if(!thread.stack_guard_consumed)return memory.permissions(guard)==0?1u:0u;
    const auto emergency=guard-U32(stack_emergency-Memory::PAGE);
    memory.protect(emergency,stack_emergency,0);
    memory.store(cpu.fs_base+8,guard+U32(Memory::PAGE),32);
    thread.stack_guard_consumed=false;
    return 1;
}

} // namespace wr
