#pragma once
#include "win2win/memory.hpp"
#include "win2win/fp_state.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace wr {
using U32=std::uint32_t;
constexpr U32 CF=1, PF=4, AF=16, ZF=64, SF=128, OF=2048, STATUS_FLAGS=CF|PF|AF|ZF|SF|OF;
enum RegisterIndex { EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI };
enum SegmentIndex { SEG_ES, SEG_CS, SEG_SS, SEG_DS, SEG_FS, SEG_GS };
enum class LiftedTransfer { call, jump, entry, returned, indirect_call, indirect_jump };
struct Cpu;
using LiftedObserver = void (*)(void*,Cpu&,LiftedTransfer,U32,U32);
struct Cpu {
    std::array<U32,8> r{};
    U32 eip{}, flags{0x202}, defined_flags{STATUS_FLAGS};
    U32 fs_base{}, gs_base{};
    bool fs_valid{}, gs_valid{}, trace_indirect{};
    FpState fp;
    LiftedObserver lifted_observer{};
    void* lifted_observer_context{};
    U32 attributed_lifted_entry{};
    U32 pending_lifted_thunk{},pending_lifted_continuation{};
    U32 thread_id{1};
    unsigned callback_depth{};
    std::array<std::uint16_t,6> segment_selectors{};
};
struct FlagState { U32 flags{}, defined_flags{}; };
// Generated only at statically relevant control transfers and lifted exports.
inline void observe_lifted(Cpu& cpu,LiftedTransfer kind,U32 location,U32 continuation=0) {
    if(cpu.lifted_observer)cpu.lifted_observer(cpu.lifted_observer_context,cpu,kind,location,continuation);
}
inline void observe_lifted_jump(Cpu& cpu,U32 slot,U32 thunk) {
    const auto continuation=cpu.pending_lifted_thunk==thunk?cpu.pending_lifted_continuation:0u;
    cpu.pending_lifted_thunk=0;
    observe_lifted(cpu,LiftedTransfer::jump,slot,continuation);
}
using External=bool(*)(Cpu&,Memory&,void*);
constexpr U32 DF=0x400;
inline U32 segment_address(const Cpu& s,U32 offset,unsigned segment) {
    if(!segment)return offset;
    if(segment==1 && s.fs_valid)return s.fs_base+offset;
    if(segment==2 && s.gs_valid)return s.gs_base+offset;
    throw GuestFault(FaultKind::unsupported,s.eip,"uninitialized guest segment");
}
inline U32 mask(unsigned width) { if(width!=8 && width!=16 && width!=32)throw std::runtime_error("unsupported integer width");return width==32?0xffffffffu:(U32(1)<<width)-1; }
inline U32 reg(const Cpu& s,unsigned index,unsigned width=32,unsigned shift=0) { return (s.r.at(index)>>shift)&mask(width); }
inline void set_reg(Cpu& s,unsigned index,U32 value,unsigned width=32,unsigned shift=0) { const auto m=mask(width)<<shift;s.r.at(index)=(s.r.at(index)&~m)|((value<<shift)&m); }
inline U32 sign_extend(U32 v,unsigned width) { v&=mask(width);const U32 sign=U32(1)<<(width-1);return (v^sign)-sign; }
inline U32 szp(U32 value,unsigned width) {
    value&=mask(width);
    const U32 p=(value^(value>>4))&0xfu;
    return (value==0?ZF:0u) | (value&(U32(1)<<(width-1))?SF:0u) | (((0x9669u>>p)&1u)<<2);
}
template<class State>
inline U32 add(State& s,U32 a,U32 b,unsigned width,U32 carry=0) {
    const U32 m=mask(width), sign=U32(1)<<(width-1);a&=m;b&=m;carry&=1;
    const std::uint64_t wide=std::uint64_t(a)+b+carry;const U32 r=U32(wide)&m;
    const U32 f=szp(r,width) | (wide>m?CF:0) | ((~(a^b)&(a^r)&sign)?OF:0) | ((a^b^r)&AF);
    s.flags=(s.flags&~STATUS_FLAGS)|f;s.defined_flags|=STATUS_FLAGS;return r;
}
template<class State>
inline U32 sub(State& s,U32 a,U32 b,unsigned width,U32 borrow=0) {
    const U32 m=mask(width), sign=U32(1)<<(width-1);a&=m;b&=m;borrow&=1;
    const std::uint64_t rhs=std::uint64_t(b)+borrow;const U32 r=U32(std::uint64_t(a)-rhs)&m;
    const U32 f=szp(r,width) | (std::uint64_t(a)<rhs?CF:0) | (((a^b)&(a^r)&sign)?OF:0) | ((a^b^r)&AF);
    s.flags=(s.flags&~STATUS_FLAGS)|f;s.defined_flags|=STATUS_FLAGS;return r;
}
template<class State>
inline U32 logic(State& s,U32 r,unsigned width) {
    r&=mask(width);s.flags=(s.flags&~(CF|PF|ZF|SF|OF))|szp(r,width);s.defined_flags=(s.defined_flags|STATUS_FLAGS)&~AF;return r;
}
template<class State>
inline U32 incdec(State& s,U32 a,unsigned width,bool decrement) {
    const auto carry=s.flags&CF, defined=s.defined_flags&CF;
    const auto r=decrement?sub(s,a,1,width):add(s,a,1,width);
    s.flags=(s.flags&~CF)|carry;s.defined_flags=(s.defined_flags&~CF)|defined;return r;
}
inline void push(Cpu& s,Memory& m,U32 v,unsigned width=32) { const auto p=s.r[ESP]-width/8;m.store(p,v,width);s.r[ESP]=p; }
inline U32 pop(Cpu& s,Memory& m,unsigned width=32) { const auto v=m.load(s.r[ESP],width);s.r[ESP]+=width/8;return v; }
inline U32 pushfd_image(const Cpu& s) {
    // PUSHFD exposes a 32-bit image, forces reserved bit 1, and clears RF/VM.
    return (s.flags|2u)&~0x30000u;
}
inline void popfd_image(Cpu& s,U32 value) {
    // The recompiled guest runs at user privilege. IF/IOPL, VM, VIF and VIP
    // therefore remain protected; RF is not set by POPFD. ID stays writable so
    // the standard CPUID-presence probe behaves like an IA-32 user process.
    constexpr U32 mutable_user=STATUS_FLAGS|0x100u|DF|0x4000u|0x40000u|0x200000u;
    s.flags=((s.flags&~mutable_user)|(value&mutable_user)|2u)&~0x10000u;
    s.defined_flags|=STATUS_FLAGS;
}
}
