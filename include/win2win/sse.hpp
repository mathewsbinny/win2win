#pragma once
#include "win2win/x87.hpp"
#include <emmintrin.h>
namespace wr {
inline void cpu_pause() {_mm_pause();}

#if defined(_MSC_VER) && defined(_WIN32)
bool capture_simd_fault_status(void (*execute)(void*),void* operation,U32& mxcsr);
#endif

template<class Operation>
[[noreturn]] void throw_simd_fault(U32 pc,Operation replay) {
    GuestFault fault(FaultKind::floating,pc,"unmasked SIMD exception");
#if defined(_MSC_VER) && defined(_WIN32)
    U32 mxcsr{};
    if(capture_simd_fault_status([](void* opaque) { (*static_cast<Operation*>(opaque))(); },&replay,mxcsr))
        fault.simd_fault_mxcsr=mxcsr;
#else
    (void)replay;
#endif
    throw fault;
}
inline FpState sse_result(const Cpu& s,X87Native native,void* operand,U32& flags) {
    auto result=s.fp;const auto mxcsr=s.fp.get32(24);
    if(mxcsr&0xffff0000u)throw GuestFault(FaultKind::unsupported,s.eip,"reserved MXCSR bits");
    // SSE has no deferred exception. Detect the new operation's status, then
    // merge sticky bits; an old sticky bit alone must not cause a new exception.
    result.put32(24,(mxcsr|0x1f80u)&~0x3fu);native(result.bytes.data(),operand,&flags);
    const auto raised=result.get32(24)&0x3fu;
    if(raised&~(mxcsr>>7)&0x3fu) {
        auto input=s.fp;
        auto replay_flags=s.flags;
        throw_simd_fault(s.eip,[&]{native(input.bytes.data(),operand,&replay_flags);});
    }
    result.put32(24,mxcsr|raised);
    return result;
}
inline void sse_execute(Cpu& s,X87Native native,void* operand,bool integer_flags=false) {
    auto flags=s.flags;
    s.fp=sse_result(s,native,operand,flags);
    if(integer_flags){s.flags=(s.flags&~STATUS_FLAGS)|(flags&STATUS_FLAGS);update_flag_definitions(s,STATUS_FLAGS);}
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

using XmmBytes = std::array<std::uint8_t,16>;

inline XmmBytes xmm_bytes(const FpState& fp,unsigned index) {
    XmmBytes value;
    std::copy_n(fp.bytes.data()+xmm_offset(index),value.size(),value.begin());
    return value;
}

inline XmmBytes xmm_bytes(Memory& memory,U32 address) {
    if(address%16)throw GuestFault(FaultKind::memory,address,"SSE aligned operand is misaligned");
    XmmBytes value;
    memory.copy_out(address,value);
    return value;
}

inline void pshufb(FpState& fp,unsigned destination,const XmmBytes& control) {
    const auto source=xmm_bytes(fp,destination);
    const auto offset=xmm_offset(destination);
    for(unsigned i=0;i<control.size();++i)
        fp.bytes[offset+i]=(control[i]&0x80u)?0:source[control[i]&0x0fu];
}

inline void pmaxud(FpState& fp,unsigned destination,const XmmBytes& source) {
    const auto lanes=std::bit_cast<std::array<U32,4>>(source);
    const auto offset=xmm_offset(destination);
    for(unsigned i=0;i<lanes.size();++i) {
        const auto at=offset+4*i;
        fp.put32(at,(std::max)(fp.get32(at),lanes[i]));
    }
}

template<class Lane>
inline bool sse_overlapping_nans(__m128i lhs,__m128i rhs) {
    constexpr Lane magnitude_mask=std::numeric_limits<Lane>::max()>>1;
    constexpr Lane infinity=sizeof(Lane)==4?Lane(0x7f800000u):Lane(0x7ff0000000000000ull);
    const auto left=std::bit_cast<std::array<Lane,16/sizeof(Lane)>>(lhs);
    const auto right=std::bit_cast<std::array<Lane,16/sizeof(Lane)>>(rhs);
    for(std::size_t i=0;i<left.size();++i)
        if((left[i]&magnitude_mask)>infinity && (right[i]&magnitude_mask)>infinity)return true;
    return false;
}

inline FpState fxsave32_image(const FpState& fp) {
    auto image=fp;
    // The internal format stores flat 64-bit pointers. The legacy guest
    // format uses their low dwords and the flat x87 model has no saved selectors.
    image.bytes[5]=0;
    image.put16(6,std::uint16_t(image.get16(6)&0x7ffu));
    image.put32(12,0);
    image.put32(20,0);
    image.put32(28,0xffffu);
    for(unsigned i=0;i<8;++i)
        std::fill_n(image.bytes.begin()+42+16*i,6,std::uint8_t{0});
    std::fill(image.bytes.begin()+288,image.bytes.begin()+464,std::uint8_t{0});
    return image;
}

inline void fxsave32(const FpState& fp,Memory& memory,U32 address) {
    if(address%16)throw GuestFault(FaultKind::memory,address,"FXSAVE destination is misaligned");
    const auto image=fxsave32_image(fp);
    // The last 48 bytes are reserved for software and FXSAVE leaves them intact.
    memory.copy_in(address,std::span(image.bytes).first(464));
}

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

inline void shufps(FpState& fp,unsigned destination,unsigned source,unsigned control) {
    const auto offset=xmm_offset(source);
    shufps_lanes(fp,destination,fp.get32(offset+4*((control>>4)&3u)),
                 fp.get32(offset+4*((control>>6)&3u)),control);
}

inline void shufps(Cpu& cpu,unsigned destination,unsigned source,unsigned control) {
    shufps(cpu.fp,destination,source,control);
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

inline void sse_movq_to_xmm(FpState& fp,unsigned destination,std::uint64_t source) {
    const auto offset=xmm_offset(destination);
    fp.put64(offset,source);
    fp.put64(offset+8,0);
}

inline void sse_movq_to_xmm(Cpu& cpu,unsigned destination,std::uint64_t source) {
    sse_movq_to_xmm(cpu.fp,destination,source);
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

// Inline native SSE/SSE2 helpers: operate directly on FpState::bytes+160..287
// via <emmintrin.h> without 512-byte FpState copies or out-of-line MASM thunks.
inline __m128 xmm_load_ps(const FpState& fp,unsigned idx) noexcept {
    return _mm_load_ps(reinterpret_cast<const float*>(fp.bytes.data()+xmm_offset(idx)));
}
inline void xmm_store_ps(FpState& fp,unsigned idx,__m128 v) noexcept {
    _mm_store_ps(reinterpret_cast<float*>(fp.bytes.data()+xmm_offset(idx)),v);
}
inline __m128d xmm_load_pd(const FpState& fp,unsigned idx) noexcept {
    return _mm_load_pd(reinterpret_cast<const double*>(fp.bytes.data()+xmm_offset(idx)));
}
inline void xmm_store_pd(FpState& fp,unsigned idx,__m128d v) noexcept {
    _mm_store_pd(reinterpret_cast<double*>(fp.bytes.data()+xmm_offset(idx)),v);
}
inline __m128i xmm_load_si(const FpState& fp,unsigned idx) noexcept {
    return _mm_load_si128(reinterpret_cast<const __m128i*>(fp.bytes.data()+xmm_offset(idx)));
}
inline void xmm_store_si(FpState& fp,unsigned idx,__m128i v) noexcept {
    _mm_store_si128(reinterpret_cast<__m128i*>(fp.bytes.data()+xmm_offset(idx)),v);
}
inline __m128i sse_mem_load128(Memory& m,U32 addr,unsigned align) {
    if(align && (addr%align)!=0)throw GuestFault(FaultKind::memory,addr,"SSE aligned operand is misaligned");
    alignas(16) std::array<std::uint8_t,16> buf{};
    m.copy_out(addr,buf);
    return _mm_load_si128(reinterpret_cast<const __m128i*>(buf.data()));
}
inline void sse_mem_store128(Memory& m,U32 addr,unsigned align,__m128i v) {
    if(align && (addr%align)!=0)throw GuestFault(FaultKind::memory,addr,"SSE aligned operand is misaligned");
    alignas(16) std::array<std::uint8_t,16> buf{};
    _mm_store_si128(reinterpret_cast<__m128i*>(buf.data()),v);
    m.copy_in(addr,buf);
}
inline __m128 sse_mem_load32_ps(Memory& m,U32 addr) {
    const U32 bits=m.load(addr,32);
    return _mm_castsi128_ps(_mm_cvtsi32_si128(int(bits)));
}
inline __m128d sse_mem_load64_pd(Memory& m,U32 addr) {
    std::uint64_t bits=0;
    m.copy_out(addr,std::span(reinterpret_cast<std::uint8_t*>(&bits),8));
    return _mm_castsi128_pd(_mm_cvtsi64_si128(std::int64_t(bits)));
}
inline void sse_mem_store32_ps(Memory& m,U32 addr,__m128 v) {
    m.store(addr,U32(_mm_cvtsi128_si32(_mm_castps_si128(v))),32);
}
inline void sse_mem_store64_pd(Memory& m,U32 addr,__m128d v) {
    const std::uint64_t bits=std::uint64_t(_mm_cvtsi128_si64(_mm_castpd_si128(v)));
    m.copy_in(addr,std::span(reinterpret_cast<const std::uint8_t*>(&bits),8));
}
template<class State,class F>
inline void sse_fp_guard(State& s,F&& fn) {
    const U32 mxcsr=s.fp.get32(24);
    if(mxcsr&0xffff0000u)throw GuestFault(FaultKind::unsupported,s.eip,"reserved MXCSR bits");
    const U32 unmasked=~(mxcsr>>7)&0x3fu;
    // Existing generated operations can store their XMM result in the callback.
    std::array<std::uint8_t,128> original_xmm;
    auto* xmm=s.fp.bytes.data()+xmm_offset(0);
    if(unmasked)std::copy_n(xmm,original_xmm.size(),original_xmm.begin());
    const U32 saved=_mm_getcsr();
    _mm_setcsr((mxcsr|0x1f80u)&~0x3fu);
    fn();
    const U32 raised=_mm_getcsr()&0x3fu;
    _mm_setcsr(saved);
    if(raised&unmasked) {
        std::copy(original_xmm.begin(),original_xmm.end(),xmm);
        throw_simd_fault(s.eip,[&]{
            _mm_setcsr(mxcsr);
            fn();
            std::copy(original_xmm.begin(),original_xmm.end(),xmm);
        });
    }
    s.fp.put32(24,mxcsr|raised);
}
template<class State>
inline void cmpss_op(State& s,unsigned dst,__m128 src,unsigned imm) {
    sse_fp_guard(s,[&]{
        const __m128 a=xmm_load_ps(s.fp,dst);
        __m128 r{};
        switch(imm&7u) {
        case 0: r=_mm_cmpeq_ss(a,src); break;
        case 1: r=_mm_cmplt_ss(a,src); break;
        case 2: r=_mm_cmple_ss(a,src); break;
        case 3: r=_mm_cmpunord_ss(a,src); break;
        case 4: r=_mm_cmpneq_ss(a,src); break;
        case 5: r=_mm_cmpnlt_ss(a,src); break;
        case 6: r=_mm_cmpnle_ss(a,src); break;
        default: r=_mm_cmpord_ss(a,src); break;
        }
        xmm_store_ps(s.fp,dst,r);
    });
}
template<class State>
inline void haddps_op(State& s,unsigned dst,__m128 b) {
    sse_fp_guard(s,[&]{
        const __m128 a=xmm_load_ps(s.fp,dst);
        const __m128 lo=_mm_shuffle_ps(a,b,_MM_SHUFFLE(2,0,2,0));
        const __m128 hi=_mm_shuffle_ps(a,b,_MM_SHUFFLE(3,1,3,1));
        xmm_store_ps(s.fp,dst,_mm_add_ps(lo,hi));
    });
}
}
