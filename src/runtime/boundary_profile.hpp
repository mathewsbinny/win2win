#pragma once

#include "win2win/process.hpp"
#include <algorithm>
#include <chrono>
#include <utility>

namespace wr {

struct BoundaryPayload {
    std::uint64_t to_guest{}, from_guest{};
};

class Process::BoundaryProfile {
    using Clock = std::chrono::steady_clock;
    static std::uint64_t elapsed(Clock::time_point since) {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - since).count();
    }

public:
    struct Counters {
        std::uint64_t calls{}, fast_calls{}, service_ns{}, max_service_ns{}, callback_ns{}, argument_bytes{};
        BoundaryPayload payload;
    };
    class Callback;
    class Call {
        friend class Callback;
        inline static thread_local Call* active_{};
        BoundaryProfile* owner_{};
        Counters* totals_{};
        Call* previous_{};
        Clock::time_point started_;
        std::uint64_t callback_ns_{}, argument_bytes_{};
        BoundaryPayload payload_;
        bool fast_{};
    public:
        bool cancelled{};
        static void record_payload(const BoundaryProfile* owner,BoundaryPayload payload) noexcept {
            if(active_ && active_->owner_==owner) {
                active_->payload_.to_guest+=payload.to_guest;
                active_->payload_.from_guest+=payload.from_guest;
            }
        }
        Call(BoundaryProfile* owner,U32 eip,std::size_t arguments,bool fast=false)
            : owner_(owner), argument_bytes_(arguments), fast_(fast) {
            if(!owner_)return;
            {
                std::lock_guard lock(owner_->mutex_);
                totals_=&owner_->samples_[eip];
            }
            previous_=std::exchange(active_,this);
            started_=Clock::now();
        }
        Call(const Call&)=delete;
        Call& operator=(const Call&)=delete;
        ~Call() {
            if(!owner_)return;
            const auto ns=elapsed(started_);
            active_=previous_;
            if(cancelled)return;
            std::lock_guard lock(owner_->mutex_);
            ++totals_->calls;
            totals_->fast_calls+=fast_;
            totals_->service_ns+=ns;
            totals_->max_service_ns=std::max(totals_->max_service_ns,ns);
            totals_->callback_ns+=callback_ns_;
            totals_->argument_bytes+=argument_bytes_;
            totals_->payload.to_guest+=payload_.to_guest;
            totals_->payload.from_guest+=payload_.from_guest;
        }
    };

    class Callback {
        Call* parent_{};
        Clock::time_point started_;
    public:
        explicit Callback(BoundaryProfile* owner) {
            if(Call::active_ && Call::active_->owner_==owner) {
                parent_=std::exchange(Call::active_,nullptr);
                started_=Clock::now();
            }
        }
        Callback(const Callback&)=delete;
        Callback& operator=(const Callback&)=delete;
        ~Callback() {
            if(!parent_)return;
            parent_->callback_ns_+=elapsed(started_);
            Call::active_=parent_;
        }
    };

    std::map<U32,Counters> snapshot() const {
        std::lock_guard lock(mutex_);
        return samples_;
    }

private:
    mutable std::mutex mutex_;
    std::map<U32,Counters> samples_;
};

inline void record_boundary_payload(Process& process, BoundaryPayload payload) noexcept {
    if(process.boundary_profile_)
        Process::BoundaryProfile::Call::record_payload(process.boundary_profile_.get(),payload);
}

} // namespace wr
