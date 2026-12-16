#include "win2win/dispatch.hpp"
#include "win2win/sse.hpp"

#include <algorithm>
#include <cstring>
#include <exception>
#include <iterator>
#include <new>
#include <utility>

namespace wr {
namespace detail {

// Keep exception object construction out of generated code, including LTO builds.
#if defined(_MSC_VER) && !defined(__clang__)
#define WIN2WIN_COLD_FAULT __declspec(noinline)
#else
#define WIN2WIN_COLD_FAULT [[gnu::cold,gnu::noinline]]
#endif

WIN2WIN_COLD_FAULT void raise_guest_fault(FaultKind kind,U32 pc,const char* message) {
    throw GuestFault(kind,pc,message);
}

WIN2WIN_COLD_FAULT void raise_divide_fault(DivideError error,U32 pc,const char* message) {
    throw GuestFault(error,pc,message);
}

void raise_division_status(DivisionStatus status,U32 pc) {
    switch(status) {
    case DivisionStatus::zero_divisor:raise_divide_fault(DivideError::zero_divisor,pc,"division by zero");
    case DivisionStatus::quotient_overflow:raise_divide_fault(DivideError::quotient_overflow,pc,"division quotient overflow");
    case DivisionStatus::signed_overflow:raise_divide_fault(DivideError::quotient_overflow,pc,"signed division overflow");
    case DivisionStatus::none:throw std::logic_error("Missing deferred division status");
    }
    throw std::logic_error("Invalid deferred division status");
}

namespace {

struct DeferredSliceFault {
    std::exception_ptr exception;
    DivisionStatus division{};
    U32 pc{};
};
thread_local DeferredSliceFault slice_fault;

void save_slice_exception() noexcept {
    slice_fault={std::current_exception(),DivisionStatus::none,0};
}

[[noreturn]] void rethrow_slice_exception() {
    auto fault=std::exchange(slice_fault,{});
    if(fault.division!=DivisionStatus::none)raise_division_status(fault.division,fault.pc);
    if(!fault.exception)throw std::logic_error("Deferred slice fault has no saved exception");
    std::rethrow_exception(fault.exception);
}

// Use the normal guest-memory checks while keeping the IR frame nounwind.
// A failing access transfers the original exception to its C++ caller.
template<class MemoryView>
std::uint64_t memory_load(MemoryView& memory,U32 address,U32 width) noexcept {
    try {
        return memory.load(address,width);
    } catch(...) {
        save_slice_exception();
        return std::uint64_t{1}<<32;
    }
}

template<class MemoryView>
U32 memory_store(MemoryView& memory,U32 address,U32 value,U32 width) noexcept {
    try {
        memory.store(address,value,width);
        return 0;
    } catch(...) {
        save_slice_exception();
        return 1;
    }
}

} // namespace

extern "C" std::uint64_t wr_llvm_memory_load32(const FlatMem* memory,U32 address) noexcept {
    return memory_load(*memory,address,32);
}
extern "C" U32 wr_llvm_memory_store32(const FlatMem* memory,U32 address,U32 value) noexcept {
    return memory_store(*memory,address,value,32);
}
extern "C" std::uint64_t wr_llvm_memory_load_small(const FlatMem* memory,U32 address,U32 width) noexcept {
    return memory_load(*memory,address,width);
}
extern "C" U32 wr_llvm_memory_store_small(const FlatMem* memory,U32 address,U32 value,U32 width) noexcept {
    return memory_store(*memory,address,value,width);
}

// MOVSS uses the same Memory path as the C++ SSE helpers, including for
// unaligned and cross-page accesses in hardware-fault builds.
extern "C" std::uint64_t wr_llvm_sse_load32(const FlatMem* memory,U32 address) noexcept {
    return memory_load(memory->m,address,32);
}
extern "C" U32 wr_llvm_sse_store32(const FlatMem* memory,U32 address,U32 value) noexcept {
    return memory_store(memory->m,address,value,32);
}

namespace {

#ifdef WIN2WIN_HW_FAULT_MEM
// Keep the hardware-memory compiler's aligned and unaligned specializations.
template<unsigned Alignment>
U32 llvm_sse_load128(const FlatMem* memory,U32 address,std::uint8_t* output) noexcept {
    try {
        const auto value=sse_mem_load128(memory->m,address,Alignment);
        std::memcpy(output,&value,sizeof(value));
        return 0;
    } catch(...) {
        save_slice_exception();
        return 1;
    }
}

template<unsigned Alignment>
U32 llvm_sse_store128(const FlatMem* memory,U32 address,const std::uint8_t* source) noexcept {
    __m128i value;
    std::memcpy(&value,source,sizeof(value));
    try {
        sse_mem_store128(memory->m,address,Alignment,value);
        return 0;
    } catch(...) {
        save_slice_exception();
        return 1;
    }
}
#else
#if defined(_MSC_VER)
#define WIN2WIN_SOFTWARE_SSE_NOINLINE __declspec(noinline)
#else
#define WIN2WIN_SOFTWARE_SSE_NOINLINE [[gnu::noinline]]
#endif

void check_packed_sse_alignment(U32 address,U32 alignment_mask) {
    if(address&alignment_mask)
        raise_guest_fault(FaultKind::memory,address,"SSE aligned operand is misaligned");
}

// The aligned and unaligned entry points share one exception scope per
// direction. Keep these out of line even when compiling with LTO.
WIN2WIN_SOFTWARE_SSE_NOINLINE U32 llvm_sse_load128(const FlatMem* memory,U32 address,std::uint8_t* output,
                                    U32 alignment_mask) noexcept {
    try {
        check_packed_sse_alignment(address,alignment_mask);
        const auto value=sse_mem_load128(memory->m,address,0);
        std::memcpy(output,&value,sizeof(value));
        return 0;
    } catch(...) {
        save_slice_exception();
        return 1;
    }
}

WIN2WIN_SOFTWARE_SSE_NOINLINE U32 llvm_sse_store128(const FlatMem* memory,U32 address,const std::uint8_t* source,
                                     U32 alignment_mask) noexcept {
    try {
        check_packed_sse_alignment(address,alignment_mask);
        __m128i value;
        std::memcpy(&value,source,sizeof(value));
        sse_mem_store128(memory->m,address,0,value);
        return 0;
    } catch(...) {
        save_slice_exception();
        return 1;
    }
}

template<unsigned Alignment>
U32 llvm_sse_load128(const FlatMem* memory,U32 address,std::uint8_t* output) noexcept {
    return llvm_sse_load128(memory,address,output,Alignment?Alignment-1u:0u);
}
template<unsigned Alignment>
U32 llvm_sse_store128(const FlatMem* memory,U32 address,const std::uint8_t* source) noexcept {
    return llvm_sse_store128(memory,address,source,Alignment?Alignment-1u:0u);
}
#undef WIN2WIN_SOFTWARE_SSE_NOINLINE
#endif

} // namespace

extern "C" U32 wr_llvm_sse_load_aligned128(const FlatMem* memory,U32 address,std::uint8_t* output) noexcept {
    return llvm_sse_load128<16>(memory,address,output);
}
extern "C" U32 wr_llvm_sse_store_aligned128(const FlatMem* memory,U32 address,const std::uint8_t* source) noexcept {
    return llvm_sse_store128<16>(memory,address,source);
}
extern "C" U32 wr_llvm_sse_load_unaligned128(const FlatMem* memory,U32 address,std::uint8_t* output) noexcept {
    return llvm_sse_load128<0>(memory,address,output);
}
extern "C" U32 wr_llvm_sse_store_unaligned128(const FlatMem* memory,U32 address,const std::uint8_t* source) noexcept {
    return llvm_sse_store128<0>(memory,address,source);
}

extern "C" std::uint64_t wr_llvm_stack_load(const FlatMem* memory,U32 address,U32 width) noexcept {
    return memory_load(memory->m,address,width);
}
extern "C" U32 wr_llvm_stack_store(const FlatMem* memory,U32 address,U32 value,U32 width) noexcept {
    return memory_store(memory->m,address,value,width);
}

void defer_division_fault(DivisionStatus status,U32 pc) noexcept {
    slice_fault={{},status,pc};
}

WIN2WIN_COLD_FAULT void rethrow_deferred_instruction_fault() {
    rethrow_slice_exception();
}

void rethrow_deferred_memory_fault() {
    rethrow_deferred_instruction_fault();
}

void rethrow_llvm_memory_fault() {
    rethrow_deferred_instruction_fault();
}

#undef WIN2WIN_COLD_FAULT

} // namespace detail
namespace {

struct RegionKey {
    const void* epoch_domain{};
    std::uint64_t epoch{};
    const std::uint8_t* records{};
    std::size_t size{};
    U32 base{};
    CodeGuardRecords format{};
    bool operator==(const RegionKey&) const = default;
};

struct RegionVerification {
    RegionKey key;
    std::array<std::uint64_t, 4> checked{};
    bool whole{};
};

struct VerificationSet {
    std::array<RegionVerification, 2> entries{};
    unsigned next{};
};

RegionVerification& verification_for(const RegionKey& key, bool& inserted) noexcept {
    // Each linked image has a fixed-size cache per host thread. No generated
    // function holds a reference to an entry across a nested guest call.
    static constinit thread_local std::array<VerificationSet, 16> sets{};
    auto& set = sets[(key.base ^ (key.base >> 4) ^ (key.base >> 12)) & (sets.size() - 1)];
    for (auto& entry : set.entries) {
        if (entry.key == key) {
            inserted = false;
            return entry;
        }
    }
    auto& entry = set.entries[set.next];
    set.next ^= 1;
    entry = RegionVerification{key};
    inserted = true;
    return entry;
}

bool verify_contiguous_records(Memory& memory,U32 base,std::span<const std::uint8_t> records) noexcept {
    try {
        std::uint64_t pc=base;
        U32 start=base;
        constexpr std::size_t batch_size=128;
        constexpr std::size_t copy_width=16;
        std::array<std::uint8_t,batch_size+copy_width-1> bytes;
        std::size_t used=0;
        const auto flush=[&] {
            if(!used)return true;
            bool cacheable=false;
            const auto expected=std::span(bytes).first(std::exchange(used,0));
            return memory.verify_code(start,expected,&cacheable) && cacheable;
        };
        while(!records.empty()) {
            if(records.front()==0) {
                if(records.size()<4 || !flush())return false;
                pc=std::uint64_t(base)+records[1]+(U32(records[2])<<8);
                records=records.subspan(3);
            }
            const auto length=records.front();
            records=records.subspan(1);
            if(length==0 || length>15 || length>records.size() || pc+length>(std::uint64_t{1}<<32))
                return false;
            // Keep runs on the fast single-page path. A single instruction
            // spanning two pages still uses the normal cross-page verifier.
            if(used && (used+length>batch_size ||
                        (start/Memory::PAGE)!=(pc+length-1)/Memory::PAGE) && !flush())
                return false;
            if(!used)start=U32(pc);
            // A fixed-width copy can overwrite padding or bytes filled by
            // the next record. Verification only reads the committed prefix.
            if(records.size()>=copy_width)
                std::memcpy(bytes.data()+used,records.data(),copy_width);
            else
                std::memcpy(bytes.data()+used,records.data(),length);
            used+=length;
            pc+=length;
            records=records.subspan(length);
        }
        return flush();
    } catch(...) {
        return false;
    }
}

} // namespace

LiftedCodeGuard::LiftedCodeGuard(Memory& memory, U32 region_base, std::span<const std::uint8_t> records,
                                 bool compact_records, CodeRegionProof* shared_proof) noexcept
    : LiftedCodeGuard(memory,region_base,records,
                      compact_records?CodeGuardRecords::offsets:CodeGuardRecords::individual,shared_proof) {}

LiftedCodeGuard::LiftedCodeGuard(Memory& memory,U32 region_base,std::span<const std::uint8_t> records,
                                 CodeGuardRecords format,CodeRegionProof* shared_proof) noexcept
    : memory_(memory), region_base_(region_base), records_(records), format_(format),
      fast_(memory.is_fast_page_table()), slice_epoch_(fast_ ? memory.exec_epoch() : 0u) {
    if (!fast_ || format_==CodeGuardRecords::individual || records_.empty()) return;
    const auto* domain = memory_.exec_epoch_domain();
    if (shared_proof && shared_proof->matches(domain, slice_epoch_)) {
        region_current_ = true;
        return;
    }

    bool inserted = false;
    auto& entry = verification_for({domain, slice_epoch_, records_.data(), records_.size(),
                                    region_base_, format_}, inserted);
    if (inserted) {
        entry.whole = format_==CodeGuardRecords::contiguous
            ? verify_contiguous_records(memory_,region_base_,records_)
            : verify_page_bytes(memory_,region_base_,records_.data(),records_.size());
    }
    region_current_ = entry.whole;
    if (region_current_ && shared_proof) shared_proof->publish(domain, slice_epoch_);
}

void LiftedCodeGuard::throw_budget(U32 pc) {
    detail::raise_guest_fault(FaultKind::budget,pc,"execution budget exhausted");
}

void LiftedCodeGuard::verify_slow(U32 pc, std::size_t index, const std::uint8_t* record) {
    // Individual checks cannot re-enable grouped execution in this slice.
    region_current_ = false;
    const std::span<const std::uint8_t> expected(record + 1, record[0]);
    if (!fast_ || records_.empty()) {
        check_code_cached(memory_, pc, expected);
        return;
    }

    slice_epoch_ = memory_.exec_epoch();
    const auto word = index >> 6;
    const auto mask = std::uint64_t{1} << (index & 63u);
    bool inserted = false;
    auto& entry = verification_for({memory_.exec_epoch_domain(), slice_epoch_, records_.data(),
                                    records_.size(), region_base_, format_}, inserted);
    const bool can_record = word < entry.checked.size();
    if (entry.whole || (can_record && (entry.checked[word] & mask))) return;
    if (check_code_cached(memory_, pc, expected) && can_record) {
        entry.checked[word] |= mask;
    }
}

bool LiftedCodeGuard::verify_slow_deferred(U32 pc,std::size_t index,const std::uint8_t* record,
                                         CodeGuardFault& fault) noexcept {
    try {
        verify_slow(pc,index,record);
        return true;
    } catch(...) {
        detail::save_slice_exception();
        fault=CodeGuardFault::verification;
        return false;
    }
}

void LiftedCodeGuard::rethrow_deferred(CodeGuardFault fault,U32 pc) {
    if(fault==CodeGuardFault::budget)throw_budget(pc);
    detail::rethrow_slice_exception();
}

FunctionDispatchIndex::FunctionDispatchIndex(std::span<const FunctionDispatchEntry> entries) noexcept
    : entries_(entries) {
    if(entries.empty() || entries.size()>missing_slot)return;

    constexpr U32 max_indexed_span=64u<<20;
    constexpr std::size_t min_indexed_entries=1024;
    constexpr U32 range_window_size=1u<<range_window_shift;
    if(entries.size()>=min_indexed_entries) {
        range_base_=entries.front().start & ~(range_window_size-1u);
        const auto limit=std::uint64_t{range_base_}+max_indexed_span;
        const auto indexed_end=std::lower_bound(entries.begin(),entries.end(),limit,
            [](const FunctionDispatchEntry& entry,std::uint64_t address){return entry.start<address;});
        if(static_cast<std::size_t>(indexed_end-entries.begin())>=min_indexed_entries) {
            const auto last=std::prev(indexed_end)->start-range_base_;
            const auto window_count=(last>>range_window_shift)+1u;
            if(window_count>1u) {
                range_cuts_.reset(new(std::nothrow) U32[window_count+1u]);
                if(range_cuts_) {
                    auto entry=entries.begin();
                    for(U32 window=0;window<=window_count;++window) {
                        const auto boundary=window<<range_window_shift;
                        while(entry!=indexed_end && entry->start-range_base_<boundary)++entry;
                        range_cuts_[window]=U32(entry-entries.begin());
                    }
                    range_window_count_=window_count;
                }
            }
        }
    }

#if defined(WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS)
    if(range_window_count_) {
        constexpr U32 min_page_heads=64;
        U32 pages_with_heads=0;
        for(U32 window=0;window<range_window_count_;++window) {
            const auto count=range_cuts_[window+1u]-range_cuts_[window];
            pages_with_heads+=count>=min_page_heads && count<=missing_head_slot;
        }
        if(pages_with_heads && pages_with_heads<missing_page_head) {
            std::unique_ptr<std::uint16_t[]> pages(new(std::nothrow) std::uint16_t[range_window_count_]);
            const auto slot_count=static_cast<std::size_t>(pages_with_heads)*page_head_slots;
            std::unique_ptr<std::uint8_t[]> slots(new(std::nothrow) std::uint8_t[slot_count]);
            if(pages && slots) {
                std::fill_n(pages.get(),range_window_count_,missing_page_head);
                std::fill_n(slots.get(),slot_count,missing_head_slot);
                std::uint16_t group=0;
                for(U32 window=0;window<range_window_count_;++window) {
                    const auto begin=range_cuts_[window];
                    const auto count=range_cuts_[window+1u]-begin;
                    if(count<min_page_heads || count>missing_head_slot)continue;
                    pages[window]=group;
                    const auto slot_base=static_cast<std::size_t>(group)*page_head_slots;
                    for(U32 local=0;local<count;++local) {
                        const auto& entry=entries[begin+local];
                        if(entry.start&15u)continue;
                        const auto slot=(entry.start&((1u<<range_window_shift)-1u))>>4;
                        // Later duplicate heads take precedence, even when empty.
                        slots[slot_base+slot]=entry.start<entry.end
                            ?static_cast<std::uint8_t>(local):missing_head_slot;
                    }
                    ++group;
                }
                page_heads_=std::move(pages);
                head_slots_=std::move(slots);
            }
        }
    }
#endif

    // A sparse suffix should neither inflate the table nor displace the
    // dense prefix. Bound the allocation by four slots per indexed entry.
    base_=entries.front().start & ~15u;
    U32 aligned_entries=0;
    U32 dense_slots=0;
    for(const auto& entry:entries) {
        const auto offset=entry.start-base_;
        if(offset>=max_indexed_span)break;
        if(offset&15u)continue;
        ++aligned_entries;
        const auto slots=(offset>>4)+1u;
        if(slots<=4u*aligned_entries)dense_slots=slots;
    }
    if(!dense_slots)return;
    slots_.reset(new(std::nothrow) U32[dense_slots]);
    if(!slots_)return;
    slot_count_=dense_slots;
    std::fill_n(slots_.get(),slot_count_,missing_slot);
    for(std::size_t index=0;index<entries.size();++index) {
        const auto offset=entries[index].start-base_;
        const auto slot=offset>>4;
        if(slot>=slot_count_)break;
        if((offset&15u)==0u)slots_[slot]=U32(index);
    }
}

FastPageSliceFunction FunctionDispatchIndex::find_range(U32 pc) const noexcept {
    auto first=entries_.begin();
    auto last=entries_.end();
    if(pc>=range_base_) {
        const auto window=(pc-range_base_)>>range_window_shift;
        if(window<range_window_count_) {
            const auto lower=range_cuts_[window];
#if defined(WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS)
            if((pc&15u)==0u && page_heads_) {
                const auto offset=page_heads_[window];
                if(offset!=missing_page_head) {
                    const auto slot=(pc&((1u<<range_window_shift)-1u))>>4;
                    const auto local=head_slots_[static_cast<std::size_t>(offset)*page_head_slots+slot];
                    if(local!=missing_head_slot)return entries_[lower+local].function;
                }
            }
#endif
            // An owner can start in an earlier window and extend into this one.
            first+=lower ? lower-1u : 0u;
            last=entries_.begin()+range_cuts_[window+1u];
        } else if(range_window_count_) {
            // Past the indexed range, only the final indexed owner can
            // overlap the suffix. Keep it alongside the suffix entries.
            first+=range_cuts_[range_window_count_]-1u;
        }
    }
    const auto it=std::upper_bound(first,last,pc,
        [](U32 address,const FunctionDispatchEntry& entry){return address<entry.start;});
    if(it==first)return nullptr;
    const auto& candidate=*std::prev(it);
    return pc<candidate.end?candidate.function:nullptr;
}

} // namespace wr
