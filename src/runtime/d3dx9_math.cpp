
#include "win2win/process.hpp"

#include <array>
#include <bit>

namespace wr {
namespace {

constexpr U32 mxcsr_invalid=1u;
constexpr U32 mxcsr_denormal=2u;
constexpr U32 mxcsr_inexact=32u;
constexpr U32 mxcsr_daz=1u<<6;

std::uint32_t expand_d3dx_half(std::uint16_t value,bool,U32,U32&) {
    const auto sign=std::uint32_t(value & 0x8000u)<<16;
    const auto exponent=(value>>10)&31u;
    const auto fraction=value & 1023u;
    // Legacy D3DX uses the highest half exponent for finite magnitudes.
    if(exponent)return sign|((exponent+112u)<<23)|(fraction<<13);
    if(!fraction)return sign;
    const auto shift=11u-std::bit_width(fraction);
    return sign|((113u-shift)<<23)|(((fraction<<shift)&1023u)<<13);
}

U32 reduce_subnormal(U32 magnitude,U32 mxcsr,U32& raised) {
    const auto exponent=magnitude>>23;
    auto significand=magnitude&0x7fffffu;
    if(exponent)significand|=0x800000u;
    else {
        if(!significand || (mxcsr&mxcsr_daz))return 0;
        raised|=mxcsr_denormal;
    }

    // The packed x86 path rounds the positive scaled value to an integer
    // in the active SSE rounding mode, before rounding to the half width.
    const auto shift=113u-(exponent?exponent:1u);
    auto reduced=shift>24?0u:significand>>shift;
    const auto residue=shift>24?significand:significand&((1u<<shift)-1u);
    if(!residue)return reduced;
    raised|=mxcsr_inexact;
    const auto rounding=(mxcsr>>13)&3u;
    if(rounding==2)++reduced;
    else if(rounding==0 && shift<=24) {
        const auto halfway=1u<<(shift-1);
        if(residue>halfway || (residue==halfway && (reduced&1u)))++reduced;
    }
    return reduced;
}

std::uint16_t pack_d3dx_float(std::uint32_t value,bool packed,U32 mxcsr,U32& raised) {
    const auto sign=(value>>16)&0x8000u;
    const auto magnitude=value&0x7fffffffu;
    if(packed && magnitude>=0x47800000u) {
        if(magnitude>0x7f800000u)raised|=mxcsr_invalid;
        return std::uint16_t(sign|0x7c00u);
    }
    if(!packed && magnitude>0x47ffefffu)return std::uint16_t(sign|0x7fffu);

    U32 reduced;
    if(magnitude>=0x38800000u)reduced=magnitude-0x38000000u;
    else if(packed)reduced=reduce_subnormal(magnitude,mxcsr,raised);
    else {
        if(magnitude<0x33000000u)return std::uint16_t(sign);
        reduced=(0x800000u|(magnitude&0x7fffffu))>>(113u-(magnitude>>23));
    }
    // The packed fixed-width rounding step breaks ties toward zero.
    // The independent scalar tail rounds halfway mantissas to even.
    const auto tie=!packed?((reduced>>13)&1u):0u;
    return std::uint16_t(sign|((reduced+0xfffu+tie)>>13));
}

template<class Input,class Output>
U32 convert_array(Process& process,Output (*convert)(Input,bool,U32,U32&)) {
    const auto destination=process.argument(0);
    const auto source=process.argument(1);
    const auto count=process.argument(2);
    if(!count)return destination;

    auto guard=process.memory.lock();
    process.memory.check(source,std::size_t(count)*sizeof(Input),Memory::Read);
    process.memory.check(destination,std::size_t(count)*sizeof(Output),Memory::Write);
    std::array<Input,8> input;
    std::array<Output,8> output;
    auto mxcsr=process.cpu.fp.get32(24);

    // The x86 DLL snapshots eight lanes at a time, followed by a scalar
    // tail. Subsequent chunks observe previous writes when arrays overlap.
    for(U32 index=0;index<count;) {
        const bool packed=count-index>=input.size();
        const U32 length=packed?U32(input.size()):1u;
        process.memory.copy_out(source+U32(index*sizeof(Input)),
            std::span(reinterpret_cast<std::uint8_t*>(input.data()),length*sizeof(Input)));
        U32 raised=0;
        for(U32 lane=0;lane<length;++lane)output[lane]=convert(input[lane],packed,mxcsr,raised);
        if(raised&~(mxcsr>>7))
            throw GuestFault(FaultKind::floating,process.cpu.eip,"unmasked D3DX SIMD conversion exception");
        if(raised) {
            mxcsr|=raised;
            process.cpu.fp.put32(24,mxcsr);
        }
        process.memory.copy_in(destination+U32(index*sizeof(Output)),
            std::span(reinterpret_cast<const std::uint8_t*>(output.data()),length*sizeof(Output)));
        index+=length;
    }
    return destination;
}

}

void install_d3dx9_math(Process& process) {
    process.register_api("d3dx9_42.dll","D3DXFloat16To32Array",3,
        [](auto& guest){return convert_array(guest,expand_d3dx_half);});
    process.register_api("d3dx9_42.dll","D3DXFloat32To16Array",3,
        [](auto& guest){return convert_array(guest,pack_d3dx_float);});
}

}
