#include "win2win/process.hpp"

#include <algorithm>
#include <new>

namespace wr {
namespace {
constexpr U32 fls_limit = 4080;
constexpr U32 fls_out_of_indexes = 0xffffffffu;

bool valid_fls_index(U32 index) {
    return index != 0 && index < fls_limit;
}
} // namespace

void Process::install_fls_apis() {
    register_api("kernel32.dll","FlsAlloc",1,[](Process& p) {
        auto& index = p.next_fls_slot_;
        while (index < fls_limit && (p.fls_callbacks_.contains(index) || p.fls_freeing_.contains(index))) ++index;
        if (index < fls_limit) {
            try {
                p.fls_callbacks_.emplace(index,p.argument(0));
                return index++;
            } catch (const std::bad_alloc&) {}
        }
        p.set_error(8);
        return fls_out_of_indexes;
    });
    register_api("kernel32.dll","FlsGetValue",1,[](Process& p) {
        const auto index = p.argument(0);
        const auto thread = p.fls_threads_.find(p.current_guest_thread_id());
        if (!valid_fls_index(index) || thread == p.fls_threads_.end()) {
            p.set_error(87);
            return 0u;
        }
        p.set_error(0);
        const auto value = thread->second.values.find(index);
        return value == thread->second.values.end() ? 0u : value->second;
    });
    register_api("kernel32.dll","FlsSetValue",2,[](Process& p) {
        const auto index = p.argument(0), value = p.argument(1);
        if (!valid_fls_index(index) || p.fls_freeing_.contains(index)) {
            p.set_error(87);
            return 0u;
        }
        try {
            auto [where, inserted] = p.fls_threads_.try_emplace(p.current_guest_thread_id());
            if (inserted) where->second.order = p.next_fls_thread_order_++;
            if (value) where->second.values.insert_or_assign(index,value);
            else where->second.values.erase(index);
            return 1u;
        } catch (const std::bad_alloc&) {
            p.set_error(8);
            return 0u;
        }
    });
    register_api("kernel32.dll","FlsFree",1,[](Process& p) {
        const auto index = p.argument(0);
        const auto registered = p.fls_callbacks_.find(index);
        if (registered == p.fls_callbacks_.end()) {
            p.set_error(87);
            return 0u;
        }
        const auto target = registered->second;
        std::vector<std::pair<std::uint64_t,U32>> callbacks;
        try {
            if (target) {
                for (const auto& [id, thread] : p.fls_threads_) {
                    (void)id;
                    if (const auto value = thread.values.find(index); value != thread.values.end())
                        callbacks.emplace_back(thread.order,value->second);
                }
                std::ranges::sort(callbacks);
            }
            p.fls_freeing_.insert(index);
        } catch (const std::bad_alloc&) {
            p.set_error(8);
            return 0u;
        }
        p.fls_callbacks_.erase(registered);
        for (auto& [id, thread] : p.fls_threads_) {
            (void)id;
            thread.values.erase(index);
        }
        // All callbacks run in the freeing thread's guest context. Delay slot
        // reuse until callbacks return, even if they make further FLS calls.
        const auto finish = [&] {
            p.fls_freeing_.erase(index);
            p.next_fls_slot_ = std::min(p.next_fls_slot_,index);
        };
        try {
            for (const auto& [order,value] : callbacks) {
                (void)order;
                if (p.exited_) break;
                p.callback(target,std::array<U32,1>{value});
            }
        } catch (...) {
            finish();
            throw;
        }
        finish();
        return 1u;
    });
}

void Process::run_fls_callbacks() {
    const auto thread_id = current_guest_thread_id();
    const auto thread = fls_threads_.find(thread_id);
    if (thread == fls_threads_.end()) return;
    // A callback can free another slot and clear its pending value. Read each
    // registration and value at delivery time so each value is retired once.
    std::vector<U32> pending;
    pending.reserve(thread->second.values.size());
    for (const auto& [slot,value] : thread->second.values) {
        (void)value;
        pending.push_back(slot);
    }
    for (const auto slot : pending) {
        if (exited_) break;
        // A callback may terminate the process and run cleanup recursively.
        const auto active = fls_threads_.find(thread_id);
        if (active == fls_threads_.end()) break;
        const auto target = fls_callbacks_.find(slot);
        const auto value = active->second.values.extract(slot);
        if (!value.empty() && target != fls_callbacks_.end() && target->second)
            callback(target->second,std::array<U32,1>{value.mapped()});
    }
    fls_threads_.erase(thread_id);
}
} // namespace wr
