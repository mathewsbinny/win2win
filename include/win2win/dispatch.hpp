#pragma once
#include "win2win/integer.hpp"
namespace wr {
namespace detail {
// A load returns its unsigned 32-bit value or sets bit 32 on failure.
// A store returns zero on success. Retrieve a failure on the same thread.
extern "C" std::uint64_t wr_llvm_memory_load32(const FlatMem* memory,U32 address) noexcept;
extern "C" U32 wr_llvm_memory_store32(const FlatMem* memory,U32 address,U32 value) noexcept;
extern "C" std::uint64_t wr_llvm_memory_load_small(const FlatMem* memory,U32 address,U32 width) noexcept;
extern "C" U32 wr_llvm_memory_store_small(const FlatMem* memory,U32 address,U32 value,U32 width) noexcept;
extern "C" std::uint64_t wr_llvm_sse_load32(const FlatMem* memory,U32 address) noexcept;
extern "C" U32 wr_llvm_sse_store32(const FlatMem* memory,U32 address,U32 value) noexcept;
// Packed operands require guest 16-byte alignment and transfer all lanes.
extern "C" U32 wr_llvm_sse_load_aligned128(const FlatMem* memory,U32 address,std::uint8_t* output) noexcept;
extern "C" U32 wr_llvm_sse_store_aligned128(const FlatMem* memory,U32 address,const std::uint8_t* source) noexcept;
extern "C" U32 wr_llvm_sse_load_unaligned128(const FlatMem* memory,U32 address,std::uint8_t* output) noexcept;
extern "C" U32 wr_llvm_sse_store_unaligned128(const FlatMem* memory,U32 address,const std::uint8_t* source) noexcept;
extern "C" std::uint64_t wr_llvm_stack_load(const FlatMem* memory,U32 address,U32 width) noexcept;
extern "C" U32 wr_llvm_stack_store(const FlatMem* memory,U32 address,U32 value,U32 width) noexcept;
[[noreturn]] void rethrow_llvm_memory_fault();
[[noreturn]] void rethrow_deferred_memory_fault();
[[noreturn]] void rethrow_deferred_instruction_fault();
void defer_division_fault(DivisionStatus status,U32 pc) noexcept;
inline bool load_flat_deferred(const FlatMem& memory,U32 address,unsigned width,U32& value) noexcept {
#ifndef WIN2WIN_HW_FAULT_MEM
    if(memory.try_load_flat(address,width,value))return true;
#endif
    const auto result=wr_llvm_memory_load_small(&memory,address,width);
    if(result>>32)return false;
    value=U32(result);
    return true;
}
inline bool store_flat_deferred(const FlatMem& memory,U32 address,U32 value,unsigned width) noexcept {
#ifndef WIN2WIN_HW_FAULT_MEM
    if(memory.try_store_flat(address,value,width))return true;
#endif
    return !wr_llvm_memory_store_small(&memory,address,value,width);
}
inline std::uint64_t load_stack_deferred(const FlatMem& memory,U32 address,unsigned width) noexcept {
#ifndef WIN2WIN_HW_FAULT_MEM
    U32 value{};
    if(memory.try_load_flat(address,width,value))return value;
#endif
    return wr_llvm_stack_load(&memory,address,width);
}
template<class State>
bool push_stack_deferred(State& state,const FlatMem& memory,U32 value,unsigned width=32) noexcept {
    const U32 next=state.r[ESP]-width/8;
#ifndef WIN2WIN_HW_FAULT_MEM
    if(!memory.try_store_flat(next,value,width) && wr_llvm_stack_store(&memory,next,value,width))return false;
#else
    if(wr_llvm_stack_store(&memory,next,value,width))return false;
#endif
    state.r[ESP]=next;
    return true;
}
template<class State>
std::uint64_t pop_stack_deferred(State& state,const FlatMem& memory,unsigned width=32) noexcept {
    const auto result=load_stack_deferred(memory,state.r[ESP],width);
    if(result>>32) [[unlikely]] return result;
    state.r[ESP]+=width/8;
    return result;
}
inline U32 load32_with_fault_bridge(const FlatMem& memory,U32 address) {
    const auto result=wr_llvm_memory_load32(&memory,address);
    if(result>>32)rethrow_llvm_memory_fault();
    return U32(result);
}
inline void store32_with_fault_bridge(const FlatMem& memory,U32 address,U32 value) {
    if(wr_llvm_memory_store32(&memory,address,value))rethrow_llvm_memory_fault();
}
inline U32 load_small_with_fault_bridge(const FlatMem& memory,U32 address,U32 width) {
    const auto result=wr_llvm_memory_load_small(&memory,address,width);
    if(result>>32)rethrow_llvm_memory_fault();
    return U32(result);
}
inline void store_small_with_fault_bridge(const FlatMem& memory,U32 address,U32 value,U32 width) {
    if(wr_llvm_memory_store_small(&memory,address,value,width))rethrow_llvm_memory_fault();
}
}

inline void check_code(Memory& memory,U32 pc,std::initializer_list<std::uint8_t> expected) {
    if(expected.size()>15)throw std::runtime_error("invalid generated instruction length");
    if(!memory.verify_code(pc,std::span<const std::uint8_t>(expected.begin(),expected.size())))
        detail::raise_guest_fault(FaultKind::unsupported,pc,"self-modified code differs from its static translation");
}
inline bool check_code_cached(Memory& memory,U32 pc,std::span<const std::uint8_t> expected) {
    if(expected.size()>15)throw std::runtime_error("invalid generated instruction length");
    bool cacheable=false;
    if(!memory.verify_code(pc,expected,&cacheable))
        detail::raise_guest_fault(FaultKind::unsupported,pc,"self-modified code differs from its static translation");
    return cacheable;
}
inline bool check_code_cached(Memory& memory,U32 pc,std::initializer_list<std::uint8_t> expected) {
    return check_code_cached(memory,pc,std::span<const std::uint8_t>{expected.begin(),expected.size()});
}
inline bool verify_page_bytes(Memory& memory,U32 page_base,const std::uint8_t* table,std::size_t size) noexcept {
    if(!memory.is_fast_page_table())return false;
    try {
        std::size_t pos=0;
        while(pos+3<=size) {
            const U32 off=U32(table[pos])|(U32(table[pos+1])<<8);
            const std::size_t len=table[pos+2];
            pos+=3;
            if(pos+len>size)return false;
            bool cacheable=false;
            if(!memory.verify_code(page_base+off,std::span<const std::uint8_t>(table+pos,len),&cacheable) || !cacheable)
                return false;
            pos+=len;
        }
        return true;
    } catch(...) {
        return false;
    }
}
class IndirectDispatchCache;

enum class CodeGuardFault : std::uint8_t { none, budget, verification };

struct PageSliceRun {
    U32 last_pc{};
    unsigned limit{},completed{};
    bool allow_cross_page{true};
    unsigned call_depth{};
    // The single-thread dispatcher and differential driver pay for the first
    // instruction before entering a slice. Worker budget checkouts only reserve it.
    bool first_instruction_prepaid{true};
    IndirectDispatchCache* indirect_cache{};
    // An instruction recorded a deferred memory or divide fault on this thread.
    // Keep the original member name for older LLVM-generated projects.
    bool llvm_memory_fault_pending{};
    CodeGuardFault code_guard_fault{};
};

// A slice keeps its counters in locals. Publish retired instructions on
// both the normal return and the guest-fault unwind.
struct PageSliceProgress {
    PageSliceRun& run;
    const unsigned& completed;
    const U32& last_pc;

    ~PageSliceProgress() noexcept {
        if(completed>run.completed) {
            run.completed=completed;
            run.last_pc=last_pc;
        }
    }
};

// A proof belongs to one immutable generated region. Its first executable
// epoch domain can share positive whole-region checks across host threads.
class CodeRegionProof {
public:
    bool matches(const void* domain, std::uint64_t epoch) const noexcept {
        return domain_.load(std::memory_order_relaxed) == domain &&
               epoch_.load(std::memory_order_acquire) == epoch;
    }

    void publish(const void* domain, std::uint64_t epoch) noexcept {
        auto owner = domain_.load(std::memory_order_relaxed);
        if (!owner && domain_.compare_exchange_strong(owner, domain, std::memory_order_relaxed)) {
            owner = domain;
        }
        if (owner == domain) epoch_.store(epoch, std::memory_order_release);
    }

private:
    std::atomic<const void*> domain_{};
    std::atomic<std::uint64_t> epoch_{};
};

// A generated region provides its immutable verification records. Each slice
// tracks whether it can still use whole-region verification for grouped runs.
enum class CodeGuardRecords : std::uint8_t { individual, offsets, contiguous };

class LiftedCodeGuard {
public:
    LiftedCodeGuard(Memory& memory, U32 region_base, std::span<const std::uint8_t> records,
                    bool compact_records = true, CodeRegionProof* shared_proof = nullptr) noexcept;
    LiftedCodeGuard(Memory& memory, U32 region_base, std::span<const std::uint8_t> records,
                    CodeGuardRecords format, CodeRegionProof* shared_proof) noexcept;

    // Older generated projects pass their own TLS state. Accept those calls
    // while using the bounded cache when a whole-region table is available.
    LiftedCodeGuard(Memory& memory, std::uint64_t&, bool&, std::span<std::uint64_t>,
                    U32 region_base, std::span<const std::uint8_t> records)
        : LiftedCodeGuard(memory, region_base, records) {}

    void before(U32 pc,std::size_t index,const std::uint8_t* record,
                std::uint64_t& budget,bool charge) {
        if(charge) {
            if(!budget)throw_budget(pc);
            --budget;
        }
        if (region_current_ && slice_epoch_ == memory_.exec_epoch()) return;
        verify_slow(pc, index, record);
    }

    bool before_deferred(U32 pc,std::size_t index,const std::uint8_t* record,
                         std::uint64_t& budget,bool charge,CodeGuardFault& fault) noexcept {
        if(charge) {
            if(!budget) {
                fault=CodeGuardFault::budget;
                return false;
            }
            --budget;
        }
        if(region_current_ && slice_epoch_==memory_.exec_epoch())return true;
        return verify_slow_deferred(pc,index,record,fault);
    }

    [[noreturn]] static void rethrow_deferred(CodeGuardFault fault,U32 pc);
    bool region_current() const noexcept { return region_current_; }

private:
    [[noreturn]] static void throw_budget(U32 pc);
    void verify_slow(U32 pc, std::size_t index, const std::uint8_t* record);
    bool verify_slow_deferred(U32 pc,std::size_t index,const std::uint8_t* record,CodeGuardFault& fault) noexcept;

    Memory& memory_;
    U32 region_base_;
    std::span<const std::uint8_t> records_;
    CodeGuardRecords format_;
    bool fast_;
    std::uint64_t slice_epoch_;
    bool region_current_{};
};

using PageSliceFunction=void(*)(Cpu&,Memory&,std::uint64_t&,PageSliceRun&);
using FastPageSliceFunction=void(*)(FastCpu&,Cpu&,FlatMem&,Memory&,std::uint64_t&,PageSliceRun&);

struct FunctionDispatchEntry {
    U32 start{},end{};
    FastPageSliceFunction function{};
};

// The table is sorted by start address and outlives the index.
class FunctionDispatchIndex {
public:
    explicit FunctionDispatchIndex(std::span<const FunctionDispatchEntry> entries) noexcept;

    FastPageSliceFunction lookup(U32 pc) const noexcept {
        if((pc&15u)==0u && pc>=base_) {
            const auto slot=(pc-base_)>>4;
            if(slot<slot_count_) {
                const auto index=slots_[slot];
                if(index!=missing_slot)return entries_[index].function;
            }
        }
        return find_range(pc);
    }

private:
    FastPageSliceFunction find_range(U32 pc) const noexcept;
    static constexpr U32 missing_slot=std::numeric_limits<U32>::max();
    static constexpr unsigned range_window_shift=12;
    std::span<const FunctionDispatchEntry> entries_;
    U32 base_{};
    U32 slot_count_{};
    std::unique_ptr<U32[]> slots_;
    U32 range_base_{};
    U32 range_window_count_{};
    std::unique_ptr<U32[]> range_cuts_;
#if defined(WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS)
    static constexpr std::uint16_t missing_page_head=std::numeric_limits<std::uint16_t>::max();
    static constexpr std::uint8_t missing_head_slot=std::numeric_limits<std::uint8_t>::max();
    static constexpr unsigned page_head_slots=1u<<(range_window_shift-4u);
    std::unique_ptr<std::uint16_t[]> page_heads_;
    std::unique_ptr<std::uint8_t[]> head_slots_;
#endif
};

// The resolver belongs to one generated image and uses its immutable dispatch
// table. Resolved functions still perform their normal guest-code checks.
class IndirectDispatchCache {
public:
    using Resolver = FastPageSliceFunction (*)(U32) noexcept;

    explicit constexpr IndirectDispatchCache(Resolver resolve) noexcept : resolve_(resolve) {}

    FastPageSliceFunction lookup(U32 pc) noexcept {
        auto& entry = entries_[(pc ^ (pc >> 4) ^ (pc >> 10)) & (entries_.size() - 1)];
        if (entry.pc == pc && entry.function) return entry.function;
        const auto function = resolve_(pc);
        if (function) entry = {pc, function};
        return function;
    }

    struct Scope {
        Scope(PageSliceRun& run, IndirectDispatchCache& cache) noexcept
            : run_(run), previous_(run.indirect_cache) { run.indirect_cache = &cache; }
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;
        ~Scope() { run_.indirect_cache = previous_; }

    private:
        PageSliceRun& run_;
        IndirectDispatchCache* previous_;
    };

private:
    struct Entry {
        U32 pc{};
        FastPageSliceFunction function{};
    };
    Resolver resolve_;
    std::array<Entry, 64> entries_{};
};
}
