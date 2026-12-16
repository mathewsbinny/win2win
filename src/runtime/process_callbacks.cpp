#include "process_internal.hpp"
#include "boundary_profile.hpp"
#include "win2win/win32_state.hpp"
#include <exception>

namespace wr {
namespace {
constexpr U32 CALLBACK_RETURN=0xffffffd0;
}

U32 Process::callback(U32 address,std::span<const U32> args,bool stdcall,
                      std::optional<U32> frame_ebp,std::optional<SehSetup> seh) {
    if(args.size()>64)throw std::runtime_error("too many callback arguments");
    if(state().callback_depth>=64) {
        GuestFault fault(FaultKind::budget,address,"guest callback nesting limit");
        fault.callback_depth=state().callback_depth;
        throw fault;
    }
    BoundaryProfile::Callback profile(boundary_profile_.get());
    const auto saved=cpu;
    const CallbackStep callback_step{
        address, !options.multithreaded && saved.eip>=0xf0000000u && apis_.contains(saved.eip)};
    auto& callback_stack=guest_thread_settings(0xfffffffeu)->callback_stack;
    const auto entry_stack=saved.r[ESP]-U32((args.size()+1)*4);
    const auto previous_stack=std::exchange(callback_stack,entry_stack);
    const auto leave_callback=[&] {
        discard_lifted_returns();
        callback_stack=previous_stack;
        --state().callback_depth;
        cpu.callback_depth=state().callback_depth;
    };
    ++state().callback_depth;
    cpu.callback_depth=state().callback_depth;
    cpu.attributed_lifted_entry=0;
    try {
        memory.check(entry_stack,(args.size()+1)*4,Memory::Write);
        for(auto it=args.rbegin();it!=args.rend();++it)push(cpu,memory,*it);push(cpu,memory,CALLBACK_RETURN);cpu.eip=address;
        if(frame_ebp)cpu.r[EBP]=*frame_ebp;
        if(seh) {
            cpu.r[EAX]=seh->eax;
            cpu.r[ECX]=seh->ecx;
            if(frame_ebp) for(auto reg : {EBX,EDX,ESI,EDI}) cpu.r[reg]=0;
        }
        std::optional<U32> previous_pc;
        while(cpu.eip!=CALLBACK_RETURN && !exited_) {
            if(options.multithreaded) {
                if(cpu.eip>=0xf0000000u && cpu.eip<next_thunk_) {
                    (void)mt_checkout_budget(1u,cpu.eip);
                    if(dispatch_api()){previous_pc.reset();continue;}
                }
                if(has_guest_hooks_.load(std::memory_order_acquire) && has_guest_hook(cpu.eip)) {
                    const U32 hook_pc=cpu.eip;
                    if(dispatch_guest_hook()) {
                        (void)mt_checkout_budget(1u,hook_pc);
                        mt_record_slice(hook_pc,cpu.thread_id,1u);
                        previous_pc.reset();
                        continue;
                    }
                }
                const U32 owner=current_worker_;
                const U32 quantum=options.worker_quantum?options.worker_quantum:1024u;
                std::uint64_t local_budget=mt_checkout_budget(std::max<U32>(quantum,4u*1024u*1024u),cpu.eip);
                const U32 start_pc=cpu.eip;
                const U32 tid=cpu.thread_id;
                PageSliceRun slice{};
                slice.limit=guest_hook_on_page(start_pc)?1u:unsigned(std::min<std::uint64_t>(local_budget,quantum));
                // Publish the suspended API caller's state before another thread enters the API lock.
                swap_active_slot(owner);
                Cpu& slot_cpu=owner?workers_.at(owner)->context:main_slot_.context;
                auto* timing=pause_api_lock_hold();
                api_mutex_.unlock();
                std::exception_ptr step_err;
                bool translated=true;
                try {
                    if(slice_step_) {
                        slice.first_instruction_prepaid=false;
                        slice_step_(slot_cpu,memory,local_budget,slice);
                        translated=slice.completed!=0;
                    } else {
                        const U32 before=slot_cpu.eip;
                        tick(local_budget,before);
                        translated=step_(slot_cpu,memory,local_budget);
                        if(translated){slice.completed=1;slice.last_pc=before;}
                        else ++local_budget;
                    }
                } catch(...) {
                    step_err=std::current_exception();
                }
                // Restore that caller before dispatching another API or propagating a guest fault.
                api_mutex_.lock();
                resume_api_lock_hold(timing);
                swap_active_slot(owner);
                current_worker_=owner;
                mt_return_budget(local_budget);
                if(slice.completed) {
                    previous_pc=slice.last_pc;
                    mt_record_slice(slice.last_pc,tid,slice.completed);
                }
                if(step_err) {
                    if(options.fallback_interpreter) {
                        try { std::rethrow_exception(step_err); }
                        catch(const GuestFault& gf) {
                            if(gf.kind==FaultKind::unsupported &&
                               std::string_view(gf.what()).find("cannot translate")!=std::string_view::npos) {
                                const U32 fb_pc=cpu.eip;
                                std::uint64_t fb_budget=0;
                                const bool ok=try_fallback_interpret(cpu,fb_pc,fb_budget,true,previous_pc);
                                if(ok) {
                                    previous_pc=fb_pc;
                                    mt_record_slice(fb_pc,tid,1u);
                                    continue;
                                }
                            }
                        } catch(...) {}
                    }
                    std::rethrow_exception(step_err);
                }
                if(!translated) {
                    if(options.fallback_interpreter) {
                        auto fb_budget=options.no_budget?1000ull:mt_checkout_budget(1u,start_pc);
                        const bool ok=try_fallback_interpret(cpu,start_pc,fb_budget,false,previous_pc);
                        if(!options.no_budget)mt_return_budget(fb_budget);
                        if(ok) {
                            previous_pc=start_pc;
                            mt_record_slice(start_pc,tid,1u);
                            continue;
                        }
                    }
                    GuestFault fault(FaultKind::untranslated,start_pc,"untranslated callback instruction");
                    fault.previous_guest_pc=previous_pc;
                    fault.callback_entry=address;
                    throw fault;
                }
            } else {
                tick(budget,cpu.eip);
                if(dispatch_api())previous_pc.reset();
                else if(has_guest_hooks_.load(std::memory_order_relaxed) && dispatch_guest_hook()) {
                    previous_pc.reset();
                    ++executed_instructions;
                } else step_guest(previous_pc,"untranslated callback instruction",callback_step);
            }
        }
        if(!exited_ && cpu.r[ESP]!=saved.r[ESP]-(stdcall?0u:U32(args.size()*4)))throw GuestFault(FaultKind::unsupported,cpu.eip,"callback ABI stack cleanup mismatch");
        if(!exited_ && !(frame_ebp && seh))for(auto r:{EBX,ESI,EDI,EBP}) {
            const auto expected=r==EBP && frame_ebp?*frame_ebp:saved.r[r];
            if(cpu.r[r]!=expected)throw GuestFault(FaultKind::unsupported,cpu.eip,"callback did not preserve a nonvolatile register");
        }
        const auto result=cpu.r[EAX];auto fp=cpu.fp;cpu=saved;cpu.fp=fp;
        leave_callback();
        return result;
    }catch(const SehResume&){
        auto fp=cpu.fp;cpu=saved;cpu.fp=fp;
        leave_callback();
        throw;
    }catch(GuestFault& fault){
        record_fault(fault);
        leave_callback();
        throw;
    }catch(...){
        leave_callback();
        throw;
    }
}
} // namespace wr
