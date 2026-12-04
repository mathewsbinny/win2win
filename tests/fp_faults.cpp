#include "win2win/sse.hpp"
#include <iostream>
#include <stdexcept>
extern "C" void wr_x87_217_m0(void*,void*,wr::U32*); // FLD m32
extern "C" void wr_sse_243_94_r1(void*,void*,wr::U32*); // DIVSS xmm0,xmm1
extern "C" void wr_cmpps_0(void*,void*,wr::U32*);
extern "C" void wr_cmpps_1(void*,void*,wr::U32*);
extern "C" void wr_cmpps_2(void*,void*,wr::U32*);
extern "C" void wr_cmpps_3(void*,void*,wr::U32*);
extern "C" void wr_cmpps_4(void*,void*,wr::U32*);
extern "C" void wr_cmpps_5(void*,void*,wr::U32*);
extern "C" void wr_cmpps_6(void*,void*,wr::U32*);
extern "C" void wr_cmpps_7(void*,void*,wr::U32*);
extern "C" void wr_mmx_42_r1(void*,void*,wr::U32*); // CVTPI2PS xmm0,mm1
extern "C" void wr_mmx_42_m0(void*,void*,wr::U32*); // CVTPI2PS xmm0,m64
extern "C" void wr_mmx_45_r1(void*,void*,wr::U32*); // CVTPS2PI mm0,xmm1
extern "C" void wr_mmx_45_m0(void*,void*,wr::U32*); // CVTPS2PI mm0,m64
extern "C" void wr_mmx_96_m2(void*,void*,wr::U32*); // PUNPCKLBW mm2,m32
extern "C" void wr_mmx_127_m2(void*,void*,wr::U32*); // MOVQ m64,mm2
extern "C" void wr_mmx_242_m2(void*,void*,wr::U32*); // PSLLD mm2,m64
#define CHECK(x) do{if(!(x))throw std::runtime_error("FP fault check failed: " #x);}while(0)
template<class F> void fault(F&& f,wr::FaultKind kind){bool seen=false;try{f();}catch(const wr::GuestFault& e){seen=true;CHECK(e.kind==kind);}CHECK(seen);}
static void mixed_mmx_sse() {
    wr::Memory memory;
    memory.map(0x10000,4096,wr::Memory::Read|wr::Memory::Write);
    memory.map(0x12000,4096,wr::Memory::Read);
    wr::Cpu cpu;
    const auto xmm0=wr::xmm_offset(0);
    const auto xmm1=wr::xmm_offset(1);
    constexpr unsigned mm0=32,mm1=48,mm2=64;
    constexpr auto packed_ints=0xfffffffe01000001ull; // 16777217, -2
    constexpr auto packed_floats=0xc02000003fc00000ull; // 1.5, -2.5

    // Only the MMX-register source switches the x87 register file to MMX state.
    memory.store(0x10ff8,0x01000001,32);
    memory.store(0x10ffc,0xfffffffe,32);
    cpu.fp.put64(xmm0+8,0x8765432112345678ull);
    cpu.fp.put32(24,0x5f80); // Round toward positive infinity.
    cpu.fp.put16(2,3u<<11);
    wr::sse_memory(cpu,memory,wr_mmx_42_m0,0x10ff8,8,false,0);
    CHECK(cpu.fp.get64(xmm0)==0xc00000004b800001ull);
    CHECK(cpu.fp.get64(xmm0+8)==0x8765432112345678ull);
    CHECK(cpu.fp.get32(24)==0x5fa0 && cpu.fp.bytes[4]==0 && cpu.fp.get16(2)==(3u<<11));
    auto before=cpu;
    fault([&]{wr::sse_memory(cpu,memory,wr_mmx_42_m0,0x10ffc,8,false,0);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes);

    cpu.fp.put16(2,0);
    cpu.fp.put32(24,0x1f80);
    cpu.fp.put64(mm1,packed_ints);
    wr::sse_execute(cpu,wr_mmx_42_r1,nullptr);
    CHECK(cpu.fp.get64(xmm0)==0xc00000004b800000ull);
    CHECK(cpu.fp.get64(xmm0+8)==0x8765432112345678ull);
    CHECK(cpu.fp.get32(24)==0x1fa0 && cpu.fp.bytes[4]==0xff);

    cpu.fp.put64(xmm1,packed_floats);
    cpu.fp.put32(24,0x1f80);
    wr::sse_execute(cpu,wr_mmx_45_r1,nullptr);
    CHECK(cpu.fp.get64(mm0)==0xfffffffe00000002ull && cpu.fp.bytes[4]==0xff);
    CHECK(cpu.fp.get32(24)==0x1fa0 && cpu.fp.get64(xmm1)==packed_floats);
    memory.store(0x10ff8,0x3fc00000,32);
    memory.store(0x10ffc,0xc0200000,32);
    wr::x87_init(cpu);
    cpu.fp.put32(24,0x3f80); // Round toward negative infinity.
    wr::sse_memory(cpu,memory,wr_mmx_45_m0,0x10ff8,8,false,0);
    CHECK(cpu.fp.get64(mm0)==0xfffffffd00000001ull && cpu.fp.bytes[4]==0xff);
    CHECK(cpu.fp.get32(24)==0x3fa0);
    wr::x87_init(cpu);
    cpu.fp.put32(xmm1,0x7fc00000);
    cpu.fp.put32(24,0x1f00);
    before=cpu;
    fault([&]{wr::sse_execute(cpu,wr_mmx_45_r1,nullptr);},wr::FaultKind::floating);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);

    // The unpack form reads the last four bytes without touching the next page.
    cpu.fp.put64(mm2,0x44332211);
    memory.store(0x10ffc,0xddccbbaa,32);
    wr::x87_memory(cpu,memory,wr_mmx_96_m2,0x10ffc,4,false,0,true);
    CHECK(cpu.fp.get64(mm2)==0xdd44cc33bb22aa11ull);
    wr::x87_memory(cpu,memory,wr_mmx_127_m2,0x1000c,8,true,0,true);
    CHECK(memory.load(0x1000c,32)==0xbb22aa11 && memory.load(0x10010,32)==0xdd44cc33);
    before=cpu;
    fault([&]{wr::x87_memory(cpu,memory,wr_mmx_127_m2,0x10ffc,8,true,0,true);},wr::FaultKind::memory);
    fault([&]{wr::x87_memory(cpu,memory,wr_mmx_127_m2,0x12000,8,true,0,true);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes && memory.load(0x10ffc,32)==0xddccbbaa);
    wr::mmx_shift_count(cpu,wr_mmx_242_m2,1);
    CHECK(cpu.fp.get64(mm2)==0xba89986676455422ull);
    wr::mmx_shift_count(cpu,wr_mmx_242_m2,32);
    CHECK(cpu.fp.get64(mm2)==0 && cpu.fp.bytes[4]==0xff);
}
int main(){try{
    mixed_mmx_sse();
    wr::Memory memory;memory.map(0x10000,4096,3);wr::Cpu cpu;cpu.eip=0x401000;
    // A signaling NaN raises an unmasked invalid operation. No guest data or
    // register changes are committed; host floating-point remains usable.
    memory.store(0x10000,0x7fa12345,32);cpu.fp.put16(0,0x37e);auto before=cpu;
    fault([&]{wr::x87_memory(cpu,memory,wr_x87_217_m0,0x10000,4,false,0x100);},wr::FaultKind::floating);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);CHECK(memory.load(0x10000,32)==0x7fa12345);
    cpu.fp.put16(0,0x37f);wr::x87_memory(cpu,memory,wr_x87_217_m0,0x10000,4,false,0x100);CHECK(cpu.fp.get16(2)&1u);
    // Pending exceptions remain explicit until cleared by a non-waiting control.
    cpu.fp.put16(0,0x37e);before=cpu;fault([&]{wr::x87_wait(cpu);},wr::FaultKind::floating);CHECK(cpu.fp.bytes==before.fp.bytes);
    wr::x87_clear(cpu);wr::x87_wait(cpu);wr::x87_init(cpu);
    // Unmasked SSE divide by zero likewise faults without committing XMM/MXCSR.
    cpu.fp.put32(160,0x3f800000);cpu.fp.put32(176,0);cpu.fp.put32(24,0x1d80);before=cpu;
    wr::U32 dummy{};fault([&]{wr::sse_execute(cpu,wr_sse_243_94_r1,&dummy);},wr::FaultKind::floating);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);
    cpu.fp.put32(24,0x1f80);wr::sse_execute(cpu,wr_sse_243_94_r1,&dummy);CHECK(cpu.fp.get32(160)==0x7f800000 && (cpu.fp.get32(24)&4u));
    // Reserved MXCSR and incorrectly aligned operands are rejected before native execution.
    cpu.fp.put32(24,0x10000);fault([&]{wr::sse_execute(cpu,wr_sse_243_94_r1,&dummy);},wr::FaultKind::unsupported);
    fault([&]{wr::sse_memory(cpu,memory,wr_sse_243_94_r1,0x10001,16,false,16);},wr::FaultKind::memory);

    // Conversion results commit only after checking the operation's MXCSR status.
    const auto xmm3=wr::xmm_offset(3);
    cpu.fp.put32(wr::xmm_offset(0),0xdeadbeef);
    cpu.fp.put32(xmm3+4,0x12345678);
    cpu.fp.put64(xmm3+8,0x8765432112345678ull);
    const auto conversion_flags=cpu.flags;
    constexpr wr::U32 rounded[]{0x4b800000,0x4b800000,0x4b800001,0x4b800000};
    for(unsigned mode=0;mode<4;++mode) {
        cpu.fp.put32(24,0x1f80u|(mode<<13));
        wr::cvtsi2ss(cpu,3,16777217u);
        CHECK(cpu.fp.get32(xmm3)==rounded[mode] && (cpu.fp.get32(24)&0x20u));
        CHECK(cpu.fp.get32(xmm3+4)==0x12345678 && cpu.fp.get64(xmm3+8)==0x8765432112345678ull);
        CHECK(cpu.fp.get32(wr::xmm_offset(0))==0xdeadbeef);
        wr::cvtt_to_i32(cpu,wr::EBX,0xbff8000000000000ull,true); // -1.5
        CHECK(cpu.r[wr::EBX]==0xffffffffu && cpu.flags==conversion_flags);
    }
    cpu.fp.put32(24,0x1f80);
    memory.store(0x10001,0x7fc00000,32);
    wr::cvtt_to_i32(cpu,wr::EBX,wr::sse_scalar_load(memory,0x10001,4),false);
    CHECK(cpu.r[wr::EBX]==0x80000000u && (cpu.fp.get32(24)&1u));
    cpu.fp.put32(24,0x1f00);before=cpu;
    fault([&]{wr::cvtt_to_i32(cpu,wr::EBX,0x7f800000,false);},wr::FaultKind::floating);
    CHECK(cpu.r==before.r && cpu.fp.bytes==before.fp.bytes);
    cpu.fp.put32(24,0x0f80);before=cpu;
    fault([&]{wr::cvtsi2ss(cpu,3,16777217u);},wr::FaultKind::floating);
    fault([&]{wr::cvtt_to_i32(cpu,wr::EBX,wr::sse_scalar_load(memory,0x10ffc,8),true);},wr::FaultKind::memory);
    CHECK(cpu.r==before.r && cpu.fp.bytes==before.fp.bytes);
    // SHUFPS copies raw lane bits even with invalid FP exceptions unmasked.
    const std::array<wr::U32,4> left{0x7fa12345,0x80000000,1,0x7f800000};
    const std::array<wr::U32,4> right{0x12345678,0x7fc00123,0xff800000,0xdeadbeef};
    for(unsigned lane=0;lane<4;++lane) {
        cpu.fp.put32(wr::xmm_offset(1)+lane*4,right[lane]);
        memory.store(0x10000+lane*4,right[lane],32);
    }
    for(unsigned control=0;control<256;++control) {
        for(unsigned mode=0;mode<3;++mode) {
            for(unsigned lane=0;lane<4;++lane)cpu.fp.put32(wr::xmm_offset(0)+lane*4,left[lane]);
            before=cpu;
            if(mode==2)wr::shufps(cpu,memory,0,0x10000,control);
            else wr::shufps(cpu,0,mode,control);
            for(unsigned lane=0;lane<4;++lane) {
                const auto& source=(lane<2 || mode==0)?left:right;
                CHECK(cpu.fp.get32(wr::xmm_offset(0)+lane*4)==source[(control>>(lane*2))&3u]);
                CHECK(cpu.fp.get32(wr::xmm_offset(1)+lane*4)==right[lane]);
            }
            CHECK(cpu.fp.get32(24)==before.fp.get32(24) && cpu.flags==before.flags &&
                  cpu.defined_flags==before.defined_flags);
        }
    }
    before=cpu;
    fault([&]{wr::shufps(cpu,memory,0,0x10001,0);},wr::FaultKind::memory);
    fault([&]{wr::shufps(cpu,memory,0,0x11000,0);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes);
    {
        const auto xmm7=wr::xmm_offset(7);
        for(const auto shift:{0u,16u,31u,255u}) {
            cpu.fp.put32(xmm7,0x80008000u);
            cpu.fp.put32(xmm7+4,0x12345u);
            cpu.fp.put32(xmm7+8,0xffffffffu);
            cpu.fp.put32(xmm7+12,0);
            before=cpu;
            wr::psrad(cpu.fp,7,shift);
            CHECK(cpu.fp.get32(xmm7)==(shift==0?0x80008000u:shift==16?0xffff8000u:0xffffffffu));
            CHECK(cpu.fp.get32(xmm7+4)==(shift==0?0x12345u:shift==16?1u:0u));
            CHECK(cpu.fp.get32(xmm7+8)==0xffffffffu && cpu.fp.get32(xmm7+12)==0);
            CHECK(cpu.flags==before.flags && cpu.fp.get32(24)==before.fp.get32(24));
        }
    }
    // Legacy packed compare predicates produce all-ones lanes and retain XMM0.
    const std::array<wr::X87Native,8> compares{wr_cmpps_0,wr_cmpps_1,wr_cmpps_2,wr_cmpps_3,
                                             wr_cmpps_4,wr_cmpps_5,wr_cmpps_6,wr_cmpps_7};
    constexpr wr::U32 expected_masks[]{2,9,11,0,13,6,4,15};
    constexpr wr::U32 lhs[]{0xbf800000,0x40000000,0x40400000,0x40800000};
    constexpr wr::U32 rhs[]{0,0x40000000,0x40000000,0x40a00000};
    const auto xmm2=wr::xmm_offset(2);
    for(unsigned lane=0;lane<4;++lane) {
        cpu.fp.put32(xmm2+lane*4,rhs[lane]);
        memory.store(0x10000+lane*4,rhs[lane],32);
    }
    for(unsigned predicate=0;predicate<compares.size();++predicate) {
        for(unsigned lane=0;lane<4;++lane)cpu.fp.put32(xmm3+lane*4,lhs[lane]);
        cpu.fp.put32(24,0x1f80);
        before=cpu;
        if(predicate%2)wr::cmpps(cpu,memory,compares[predicate],3,0x10000);
        else wr::cmpps(cpu,compares[predicate],3,2);
        CHECK(wr::movmskps(cpu.fp,3)==expected_masks[predicate]);
        for(unsigned lane=0;lane<4;++lane) {
            CHECK(cpu.fp.get32(xmm3+lane*4)==(expected_masks[predicate]&(1u<<lane)?0xffffffffu:0u));
            CHECK(cpu.fp.get32(xmm2+lane*4)==rhs[lane]);
        }
        CHECK(cpu.fp.get64(wr::xmm_offset(0))==before.fp.get64(wr::xmm_offset(0)));
        CHECK(cpu.fp.get32(24)==before.fp.get32(24) && cpu.flags==before.flags &&
              cpu.defined_flags==before.defined_flags);
    }
    cpu.fp.put32(xmm3,0x7fc12345);
    cpu.fp.put32(24,0x1f00);
    before=cpu;
    fault([&]{wr::cmpps(cpu,wr_cmpps_1,3,2);},wr::FaultKind::floating);
    fault([&]{wr::cmpps(cpu,memory,wr_cmpps_1,3,0x10001);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);
    cpu.fp.put32(24,0x1f80);
    wr::cmpps(cpu,wr_cmpps_1,3,2);
    CHECK((cpu.fp.get32(24)&1u) && cpu.fp.get32(xmm3)==0);
    before=cpu;
    // Streaming XMM stores require alignment and writable guest memory.
    memory.map(0x12000,4096,wr::Memory::Read);
    memory.store(0x1000c,0x11223344,32);
    memory.store(0x10020,0x55667788,32);
    wr::stream_xmm_store(cpu,memory,0x10010,1);
    for(unsigned lane=0;lane<4;++lane)CHECK(memory.load(0x10010+lane*4,32)==right[lane]);
    fault([&]{wr::stream_xmm_store(cpu,memory,0x10011,1);},wr::FaultKind::memory);
    fault([&]{wr::stream_xmm_store(cpu,memory,0x11000,1);},wr::FaultKind::memory);
    fault([&]{wr::stream_xmm_store(cpu,memory,0x12000,1);},wr::FaultKind::memory);
    CHECK(memory.load(0x1000c,32)==0x11223344 && memory.load(0x10020,32)==0x55667788);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags && cpu.defined_flags==before.defined_flags);
    // Legacy environment pointers are guest addresses; host selector values
    // must not leak in or be silently discarded on restore.
    wr::x87_init(cpu);cpu.fp.put64(8,0x412345);cpu.fp.put64(16,0x501234);cpu.fp.put16(6,0x321);
    wr::x87_env(cpu,memory,0x10100,false,false);
    CHECK(memory.load(0x1010c,32)==0x412345 && memory.load(0x10114,32)==0x501234);
    CHECK(memory.load(0x10110,16)==0 && memory.load(0x10118,16)==0);
    CHECK(memory.load(0x10112,16)==0x321 && memory.load(0x1011a,16)==0xffff);
    for(auto offset:{16u,24u}) {
        before=cpu;memory.store(0x10100+offset,0x2b,16);
        fault([&]{wr::x87_env(cpu,memory,0x10100,true,false);},wr::FaultKind::unsupported);
        CHECK(cpu.fp.bytes==before.fp.bytes);memory.store(0x10100+offset,0,16);
    }
    wr::x87_env(cpu,memory,0x10100,true,false);
    CHECK(cpu.fp.get64(8)==0x412345 && cpu.fp.get64(16)==0x501234 && cpu.fp.get16(6)==0x321);
    std::cout<<"unmasked/pending FP faults, masked recovery, state preservation and alignment checks passed\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
