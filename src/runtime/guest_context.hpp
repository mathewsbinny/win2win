#pragma once
#include "win2win/runtime.hpp"
#include <array>
#include <span>

namespace wr::guest_context {

constexpr U32 context_full=0x00010007u;
constexpr U32 context_size=716;

struct StackBounds {
    U32 lower, upper;
    bool includes(U32 address,U32 size) const {
        return address>=lower && std::uint64_t(address)+size<=upper;
    }
};

inline StackBounds read_stack_bounds(const Cpu& cpu,Memory& memory) {
    memory.check(cpu.fs_base,12,Memory::Read);
    return {memory.load(cpu.fs_base+8,32),memory.load(cpu.fs_base+4,32)};
}

using Context=std::array<U32,context_size/sizeof(U32)>;

inline Context integer_context(const Cpu& cpu) {
    Context context{};
    context[0]=context_full;
    context[35]=cpu.segment_selectors[SEG_GS];
    context[36]=cpu.segment_selectors[SEG_FS];
    context[37]=cpu.segment_selectors[SEG_ES];
    context[38]=cpu.segment_selectors[SEG_DS];
    context[39]=cpu.r[EDI];
    context[40]=cpu.r[ESI];
    context[41]=cpu.r[EBX];
    context[42]=cpu.r[EDX];
    context[43]=cpu.r[ECX];
    context[44]=cpu.r[EAX];
    context[45]=cpu.r[EBP];
    context[46]=cpu.eip;
    context[47]=cpu.segment_selectors[SEG_CS];
    context[48]=cpu.flags;
    context[49]=cpu.r[ESP];
    context[50]=cpu.segment_selectors[SEG_SS];
    return context;
}

template<std::size_t N>
std::span<const std::uint8_t> bytes(const std::array<U32,N>& input) {
    return {reinterpret_cast<const std::uint8_t*>(input.data()),sizeof(input)};
}

} // namespace wr::guest_context
