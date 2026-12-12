#pragma once
#include "win2win/integer.hpp"
#include "win2win/fp_fast.hpp"
namespace wr {
inline void check_code(Memory& memory,U32 pc,std::initializer_list<std::uint8_t> expected) {
    if(expected.size()>15)throw std::runtime_error("invalid generated instruction length");
    if(!memory.verify_code(pc,std::span<const std::uint8_t>(expected.begin(),expected.size())))
        throw GuestFault(FaultKind::unsupported,pc,"self-modified code differs from its static translation");
}
inline bool check_code_cached(Memory& memory,U32 pc,std::initializer_list<std::uint8_t> expected) {
    if(expected.size()>15)throw std::runtime_error("invalid generated instruction length");
    bool cacheable=false;
    if(!memory.verify_code(pc,std::span<const std::uint8_t>(expected.begin(),expected.size()),&cacheable))
        throw GuestFault(FaultKind::unsupported,pc,"self-modified code differs from its static translation");
    return cacheable;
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
using PageSliceFunction=void(*)(Cpu&,Memory&,std::uint64_t&,PageSliceRun&);
using FastPageSliceFunction=void(*)(FastCpu&,Cpu&,FlatMem&,Memory&,std::uint64_t&,PageSliceRun&);
}
