#pragma once
#include "win2win/runtime.hpp"
#ifdef _MSC_VER
#include <intrin.h>
#else
#include <x86intrin.h>
#endif

namespace wr {
inline constexpr U32 guest_cpu_signature = 0x000006f6u;

inline void rdtsc(Cpu& cpu) {
    // Take one native counter sample with the ordering of the guest instruction.
    const auto ticks = __rdtsc();
    cpu.r[EAX] = U32(ticks);
    cpu.r[EDX] = U32(ticks >> 32);
}

inline void cpuid(Cpu& s) {
    const auto leaf=s.r[EAX];
    switch(leaf) {
    case 0:
        s.r[EAX]=1;
        s.r[EBX]=0x756e6547u; // "Genu"
        s.r[EDX]=0x49656e69u; // "ineI"
        s.r[ECX]=0x6c65746eu; // "ntel"
        break;
    case 1:
        s.r[EAX]=guest_cpu_signature; // conservative family 6 profile
        s.r[EBX]=0;
        s.r[ECX]=0;
        // x87, TSC, CMPXCHG8B, CMOV, FXSAVE/FXRSTOR, SSE and SSE2.
        s.r[EDX]=0x07008111u;
        break;
    case 0x80000000u:
        s.r[EAX]=0x80000000u;s.r[EBX]=s.r[ECX]=s.r[EDX]=0;
        break;
    default:
        s.r[EAX]=s.r[EBX]=s.r[ECX]=s.r[EDX]=0;
        break;
    }
}
}
