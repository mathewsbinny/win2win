#pragma once
#include "win2win/x87.hpp"
#include <emmintrin.h>
namespace wr {
inline void cpu_pause() {_mm_pause();}
inline FpState sse_result(const Cpu& s,X87Native native,void* operand,U32& flags) {
    auto result=s.fp;const auto mxcsr=s.fp.get32(24);
    if(mxcsr&0xffff0000u)throw GuestFault(FaultKind::unsupported,s.eip,"reserved MXCSR bits");
    // SSE has no deferred exception. Detect the new operation's status, then
    // merge sticky bits; an old sticky bit alone must not cause a new exception.
    result.put32(24,(mxcsr|0x1f80u)&~0x3fu);native(result.bytes.data(),operand,&flags);
    const auto raised=result.get32(24)&0x3fu;
    if(raised&~(mxcsr>>7)&0x3fu)throw GuestFault(FaultKind::floating,s.eip,"unmasked SIMD exception; resumable delivery not implemented");
    result.put32(24,mxcsr|raised);
    return result;
}
inline void sse_execute(Cpu& s,X87Native native,void* operand,bool integer_flags=false) {
    auto flags=s.flags;
    s.fp=sse_result(s,native,operand,flags);
    if(integer_flags){s.flags=(s.flags&~STATUS_FLAGS)|(flags&STATUS_FLAGS);s.defined_flags|=STATUS_FLAGS;}
}
inline void sse_memory(Cpu& s,Memory& m,X87Native native,U32 address,unsigned size,bool store,unsigned alignment,bool integer_flags=false) {
    if(size!=4 && size!=8 && size!=16)throw GuestFault(FaultKind::unsupported,s.eip,"unsupported SSE memory width");
    if(alignment && address%alignment)throw GuestFault(FaultKind::memory,address,"SSE aligned operand is misaligned");
    auto guard=m.lock();m.check(address,size,store?Memory::Write:Memory::Read);
    alignas(16) std::array<std::uint8_t,16> operand{};
    if(!store)m.copy_out(address,std::span(operand.data(),size));
    sse_execute(s,native,operand.data(),integer_flags);
    if(store)m.copy_in(address,std::span(operand.data(),size));
}

extern "C" void wr_cvtsi2ss(void*,void*,U32*);
extern "C" void wr_cvttss2si(void*,void*,U32*);
extern "C" void wr_cvttsd2si(void*,void*,U32*);

inline unsigned xmm_offset(unsigned index) { return 160 + 16 * index; }

inline void cmpps(Cpu& cpu,X87Native native,unsigned destination,std::array<std::uint64_t,2> source) {
    alignas(16) auto operand=source;
    const auto offset=xmm_offset(destination);
    auto input=cpu;
    input.fp.put64(xmm_offset(0),cpu.fp.get64(offset));
    input.fp.put64(xmm_offset(0)+8,cpu.fp.get64(offset+8));
    auto flags=cpu.flags;
    const auto result=sse_result(input,native,operand.data(),flags);
    cpu.fp.put64(offset,result.get64(xmm_offset(0)));
    cpu.fp.put64(offset+8,result.get64(xmm_offset(0)+8));
    cpu.fp.put32(24,result.get32(24));
}

inline void cmpps(Cpu& cpu,X87Native native,unsigned destination,unsigned source) {
    const auto offset=xmm_offset(source);
    cmpps(cpu,native,destination,{cpu.fp.get64(offset),cpu.fp.get64(offset+8)});
}

inline void cmpps(Cpu& cpu,Memory& memory,X87Native native,unsigned destination,U32 address) {
    if(address%16)throw GuestFault(FaultKind::memory,address,"SSE aligned operand is misaligned");
    std::array<std::uint64_t,2> operand{};
    memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(operand.data()),16));
    cmpps(cpu,native,destination,operand);
}

inline U32 movmskps(const FpState& fp,unsigned source) {
    const auto offset=xmm_offset(source);
    U32 mask=0;
    for(unsigned lane=0;lane<4;++lane)mask|=(fp.get32(offset+4*lane)>>31)<<lane;
    return mask;
}

inline void psrad(FpState& fp,unsigned destination,unsigned immediate) {
    const unsigned shift=immediate<32?immediate:31;
    const auto offset=xmm_offset(destination);
    for(unsigned lane=0;lane<4;++lane) {
        const auto at=offset+4*lane;
        const auto value=std::int32_t(fp.get32(at));
        fp.put32(at,U32(value>>shift));
    }
}

inline void packed_logical_shift(FpState& fp,unsigned destination,unsigned immediate,
                                 unsigned width,bool left) {
    const auto offset=xmm_offset(destination);
    if(width==16) {
        for(unsigned lane=0;lane<8;++lane) {
            const auto at=offset+2*lane;
            const auto value=fp.get16(at);
            const auto result=immediate>=16?0u:left?unsigned(value)<<immediate:unsigned(value)>>immediate;
            fp.put16(at,std::uint16_t(result));
        }
        return;
    }
    for(unsigned lane=0;lane<4;++lane) {
        const auto at=offset+4*lane;
        const auto value=fp.get32(at);
        const auto result=immediate>=32?0u:left?value<<immediate:value>>immediate;
        fp.put32(at,result);
    }
}

inline void psllw(FpState& fp,unsigned destination,unsigned immediate) {packed_logical_shift(fp,destination,immediate,16,true);}
inline void psrlw(FpState& fp,unsigned destination,unsigned immediate) {packed_logical_shift(fp,destination,immediate,16,false);}
inline void pslld(FpState& fp,unsigned destination,unsigned immediate) {packed_logical_shift(fp,destination,immediate,32,true);}
inline void psrld(FpState& fp,unsigned destination,unsigned immediate) {packed_logical_shift(fp,destination,immediate,32,false);}

inline void stream_xmm_store(const Cpu& cpu,Memory& memory,U32 address,unsigned source) {
    if(address%16)throw GuestFault(FaultKind::memory,address,"SSE aligned operand is misaligned");
    // The guest has no cache-type model. Use a checked, normally ordered
    // write and preserve all 128 source bits, including NaN payloads.
    const auto* bytes=cpu.fp.bytes.data()+xmm_offset(source);
    memory.copy_in(address,std::span(bytes,16));
}

inline void pshufd_lanes(FpState& fp,unsigned destination,const std::array<U32,4>& lanes,unsigned control) {
    const auto offset=xmm_offset(destination);
    for(unsigned i=0;i<4;++i)fp.put32(offset+4*i,lanes[(control>>(2*i))&3u]);
}

inline void pshufd(Cpu& cpu,unsigned destination,unsigned source,unsigned control) {
    const auto offset=xmm_offset(source);
    std::array<U32,4> lanes{};
    for(unsigned i=0;i<4;++i)lanes[i]=cpu.fp.get32(offset+4*i);
    pshufd_lanes(cpu.fp,destination,lanes,control);
}

inline void pshufd(Cpu& cpu,Memory& memory,U32 address,unsigned destination,unsigned control) {
    if(address%16)throw GuestFault(FaultKind::memory,address,"SSE aligned operand is misaligned");
    std::array<U32,4> lanes{};
    memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(lanes.data()),sizeof(lanes)));
    pshufd_lanes(cpu.fp,destination,lanes,control);
}

inline void mmx_movd_in(Cpu& cpu,X87Native native,U32 value) {
    x87_execute(cpu,native,&value,0,true);
}

inline U32 mmx_movd_out(Cpu& cpu,X87Native native) {
    U32 value{};
    x87_execute(cpu,native,&value,0,true);
    return value;
}

inline void shufps_lanes(FpState& fp,unsigned destination,U32 high0,U32 high1,unsigned control) {
    const auto offset=xmm_offset(destination);
    const auto low0=fp.get32(offset+4*(control&3u));
    const auto low1=fp.get32(offset+4*((control>>2)&3u));
    fp.put32(offset,low0);
    fp.put32(offset+4,low1);
    fp.put32(offset+8,high0);
    fp.put32(offset+12,high1);
}

inline void shufps(Cpu& cpu,unsigned destination,unsigned source,unsigned control) {
    const auto offset=xmm_offset(source);
    shufps_lanes(cpu.fp,destination,cpu.fp.get32(offset+4*((control>>4)&3u)),
                 cpu.fp.get32(offset+4*((control>>6)&3u)),control);
}

inline void shufps(Cpu& cpu,Memory& memory,unsigned destination,U32 address,unsigned control) {
    if(address%16)throw GuestFault(FaultKind::memory,address,"SSE aligned operand is misaligned");
    std::array<U32,4> source{};
    memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(source.data()),sizeof(source)));
    shufps_lanes(cpu.fp,destination,source[(control>>4)&3u],source[(control>>6)&3u],control);
}

inline std::uint64_t sse_scalar_load(Memory& memory,U32 address,unsigned size) {
    std::uint64_t source{};
    // Both supported x64 hosts use little-endian byte order.
    memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&source),size));
    return source;
}

inline void sse_store_xmm_half(const Cpu& cpu,Memory& memory,U32 address,unsigned source,unsigned offset) {
    const auto* bytes=cpu.fp.bytes.data()+xmm_offset(source)+offset;
    memory.copy_in(address,std::span(bytes,8));
}

inline void sse_movq_to_xmm(Cpu& cpu,unsigned destination,std::uint64_t source) {
    const auto offset=xmm_offset(destination);
    cpu.fp.put64(offset,source);
    cpu.fp.put64(offset+8,0);
}

inline void sse_movq_to_memory(Memory& memory,U32 address,std::uint64_t source) {
    memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(&source),8));
}

inline void cvtsi2ss(Cpu& cpu,unsigned destination,U32 source) {
    auto flags=cpu.flags;
    const auto result=sse_result(cpu,wr_cvtsi2ss,&source,flags);
    cpu.fp.put32(xmm_offset(destination),result.get32(xmm_offset(0)));
    cpu.fp.put32(24,result.get32(24));
}

inline void cvtt_to_i32(Cpu& cpu,unsigned destination,std::uint64_t source,bool double_precision) {
    auto flags=cpu.flags;
    const auto result=sse_result(cpu,double_precision?wr_cvttsd2si:wr_cvttss2si,&source,flags);
    cpu.r.at(destination)=U32(source);
    cpu.fp.put32(24,result.get32(24));
}
}
