#pragma once
#include "win2win/integer.hpp"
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
struct PageSliceRun {
    U32 last_pc{};
    unsigned limit{},completed{};
    bool allow_cross_page{true};
};
using PageSliceFunction=void(*)(Cpu&,Memory&,std::uint64_t&,PageSliceRun&);
using FastPageSliceFunction=void(*)(FastCpu&,Cpu&,FlatMem&,Memory&,std::uint64_t&,PageSliceRun&);
}
