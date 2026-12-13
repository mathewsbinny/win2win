#pragma once
#include "win2win/integer.hpp"
#include "win2win/fp_fast.hpp"
namespace wr {
inline void check_code(Memory& memory,U32 pc,std::initializer_list<std::uint8_t> expected) {
    if(expected.size()>15)throw std::runtime_error("invalid generated instruction length");
    if(!memory.verify_code(pc,std::span<const std::uint8_t>(expected.begin(),expected.size())))
        throw GuestFault(FaultKind::unsupported,pc,"self-modified code differs from its static translation");
}
inline bool check_code_cached(Memory& memory,U32 pc,std::span<const std::uint8_t> expected) {
    if(expected.size()>15)throw std::runtime_error("invalid generated instruction length");
    bool cacheable=false;
    if(!memory.verify_code(pc,expected,&cacheable))
        throw GuestFault(FaultKind::unsupported,pc,"self-modified code differs from its static translation");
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
struct PageSliceRun {
    U32 last_pc{};
    unsigned limit{},completed{};
    bool allow_cross_page{true};
    unsigned call_depth{};
    // The single-thread dispatcher and differential driver pay for the first
    // instruction before entering a slice. Worker budget checkouts only reserve it.
    bool first_instruction_prepaid{true};
};

// The generated region owns its thread-local cache. Each slice tracks whether
// it can still use the whole-region verification for straight-line runs.
class LiftedCodeGuard {
public:
    LiftedCodeGuard(Memory& memory,std::uint64_t& verified_epoch,bool& region_verified,
                    std::span<std::uint64_t> verified_bits,U32 region_base,
                    std::span<const std::uint8_t> region_bytes);

    void before(U32 pc,std::size_t index,const std::uint8_t* record,
                std::uint64_t& budget,bool charge) {
        if(charge) {
            if(!budget)throw_budget(pc);
            --budget;
        }
        const auto current_epoch=fast_?memory_.exec_epoch():0u;
        if(slice_epoch_!=current_epoch) {
            slice_epoch_=current_epoch;
            region_current_=false;
        }
        const bool stale=fast_ && verified_epoch_!=current_epoch;
        const auto word=index>>6;
        const auto mask=std::uint64_t{1}<<(index&63u);
        if(stale || (!region_current_ && (!fast_ || !(verified_bits_[word]&mask))))
            verify_slow(pc,word,mask,record);
    }

    bool region_current() const noexcept { return region_current_; }

private:
    [[noreturn]] static void throw_budget(U32 pc);
    void verify_slow(U32 pc,std::size_t word,std::uint64_t mask,const std::uint8_t* record);

    Memory& memory_;
    std::uint64_t& verified_epoch_;
    bool& region_verified_;
    std::span<std::uint64_t> verified_bits_;
    bool fast_;
    std::uint64_t slice_epoch_;
    bool region_current_{};
};

using PageSliceFunction=void(*)(Cpu&,Memory&,std::uint64_t&,PageSliceRun&);
using FastPageSliceFunction=void(*)(FastCpu&,Cpu&,FlatMem&,Memory&,std::uint64_t&,PageSliceRun&);
}
