#include "win2win/compiled.hpp"
#include "win2win/cpuid.hpp"
#include "win2win/sse.hpp"
#include <emmintrin.h>
#include <iostream>
#include <thread>
#define CHECK(x) do {if(!(x))throw std::runtime_error("check failed: " #x);}while(0)
template<class F> void fault(wr::FaultKind kind,F&& fn){bool caught=false;try{fn();}catch(const wr::GuestFault& e){CHECK(e.kind==kind);caught=true;}CHECK(caught);}
int main(){try{
    using namespace wr;
    Memory m;m.reserve(0x10000,0x3000);
    fault(FaultKind::memory,[&]{m.load(0x10000,8);});
    m.commit(0x10000,0x2000,Memory::Read|Memory::Write);CHECK(m.load(0x10000,32)==0);
    m.store(0x10000,0x12345678,32);m.commit(0x10000,0x1000,Memory::Read);CHECK(m.load(0x10000,32)==0x12345678);CHECK(m.permissions(0x10000)&Memory::Write);
    m.protect(0x11000,0x1000,Memory::Read);fault(FaultKind::memory,[&]{m.store(0x10fff,0x1234,16);});CHECK(m.load(0x10fff,8)==0);
    fault(FaultKind::memory,[&]{m.protect(0x10000,0x3000,Memory::Read);});CHECK(m.permissions(0x10000)&Memory::Write);
    std::array<std::uint8_t,4> out{1,2,3,4};fault(FaultKind::memory,[&]{m.copy_out(0x11ffe,out);});CHECK((out==std::array<std::uint8_t,4>{1,2,3,4}));
    m.decommit(0x10000,0x1000);m.commit(0x10000,0x1000,Memory::Read|Memory::Write);CHECK(m.load(0x10000,32)==0);
    fault(FaultKind::memory,[&]{m.release(0x11000);});m.release(0x10000);CHECK(m.available(0x10000,0x3000));
    for(const bool fast:{false,true}) {
        Memory code;
        code.set_single_threaded(fast);
        code.map(0x30000,0x2000,Memory::Read|Memory::Write|Memory::Execute);
        const std::array<std::uint8_t,2> bytes{0x90,0xc3};
        code.copy_in(0x30fff,bytes);
        for(const auto address:{0x30fffu,0x31000u}) {
            bool cacheable=true;
            const auto expected=address==0x30fff?std::span<const std::uint8_t>(bytes):
                                                std::span<const std::uint8_t>(bytes).last(1);
            CHECK(code.verify_code(address,expected,&cacheable) && !cacheable);
        }
        code.protect(0x30000,0x2000,Memory::Read|Memory::Execute);
        bool cacheable=false;
        CHECK(code.verify_code(0x30fff,bytes,&cacheable) && cacheable);
        constexpr U32 instruction_pc=0x30fff;
        const std::array<std::uint8_t,5> records{0xff,0x0f,2,0x90,0xc3};
        std::array<std::uint64_t,1> verified_bits{};
        std::uint64_t verified_epoch=0;
        bool region_verified=false;
        LiftedCodeGuard guard(code,verified_epoch,region_verified,verified_bits,0x30000,records);
        std::uint64_t guard_budget=1;
        guard.before(instruction_pc,0,records.data()+2,guard_budget,false);
        CHECK(guard_budget==1 && guard.region_current()==fast);
        guard.before(instruction_pc,0,records.data()+2,guard_budget,true);
        CHECK(guard_budget==0);
        const auto epoch=code.exec_epoch();
        code.protect(0x31000,0x1000,Memory::Read|Memory::Write|Memory::Execute);
        code.store(0x31000,0x90,8);
        CHECK(code.exec_epoch()!=epoch);
        CHECK(!code.verify_code(0x30fff,bytes));
        for(const auto expected:{FaultKind::budget,FaultKind::unsupported}) {
            bool caught=false;
            try {
                guard.before(instruction_pc,0,records.data()+2,guard_budget,true);
            } catch(const GuestFault& e) {
                CHECK(e.kind==expected && e.address==instruction_pc && guard_budget==0);
                caught=true;
            }
            CHECK(caught);
            if(expected==FaultKind::budget) guard_budget=1;
        }
        CHECK(!guard.region_current() && !region_verified && verified_bits[0]==0);
    }
    Memory movq_memory;movq_memory.map(0x20000,0x1000,Memory::Read|Memory::Write);
    const U32 movq_edge=0x20ff8;const std::uint64_t movq_value=0x8877665544332211ull;
    sse_movq_to_memory(movq_memory,movq_edge,movq_value);CHECK(sse_scalar_load(movq_memory,movq_edge,8)==movq_value);
    Cpu movq_cpu;movq_cpu.fp.put64(xmm_offset(3)+8,0xffffffffffffffffull);sse_movq_to_xmm(movq_cpu,3,movq_value);
    CHECK(movq_cpu.fp.get64(xmm_offset(3))==movq_value && movq_cpu.fp.get64(xmm_offset(3)+8)==0);
    m.map(0xfffffffcu,4,Memory::Read|Memory::Write);m.store(0xfffffffcu,0x12345678,32);CHECK(m.load(0xfffffffcu,32)==0x12345678);
    fault(FaultKind::memory,[&]{m.store(0xfffffffeu,0,32);});CHECK(m.load(0xfffffffcu,32)==0x12345678);
    Cpu s;s.r[EAX]=0x12345678;s.r[EDX]=0x01234567;s.eip=0x401000;
    const auto before=s;fault(FaultKind::divide,[&]{divide(s,0,32,false);});CHECK(s.r==before.r && s.flags==before.flags);
    s.r[EDX]=0xffffffff;s.r[EAX]=0x80000000;const auto divbefore=s;
    fault(FaultKind::divide,[&]{divide(s,0xffffffff,32,true);});CHECK(s.r==divbefore.r && s.flags==divbefore.flags);
    fault(FaultKind::unsupported,[&]{segment_address(s,0,1);});s.fs_valid=true;s.fs_base=0x7000;CHECK(segment_address(s,4,1)==0x7004);
    s.flags=0x8d7;s.defined_flags=STATUS_FLAGS;const auto old=s;CHECK(shift(s,0x98765432,0,32,0)==0x98765432);CHECK(s.flags==old.flags && s.defined_flags==old.defined_flags);
    Cpu ef;ef.flags=0x202|0x10000|0x20000;CHECK(pushfd_image(ef)==0x202);auto first=pushfd_image(ef);popfd_image(ef,first^0x200000);CHECK((pushfd_image(ef)^first)==0x200000);
    ef.flags=0x202;popfd_image(ef,0xffffffff);CHECK((ef.flags&0x200)==0x200);CHECK((ef.flags&0x3000)==0);CHECK((ef.flags&(STATUS_FLAGS|0x100|DF|0x4000))==(STATUS_FLAGS|0x100|DF|0x4000));CHECK((ef.flags&0x240000)==0x240000);CHECK(!(ef.flags&0x10000));
    popfd_image(ef,0);CHECK((ef.flags&0x200)==0x200);CHECK((ef.flags&(STATUS_FLAGS|0x100|DF|0x4000|0x40000|0x200000))==0);CHECK((ef.defined_flags&STATUS_FLAGS)==STATUS_FLAGS);
    Cpu id;id.flags=0x8d7;id.defined_flags=STATUS_FLAGS;const auto id_flags=id.flags;cpuid(id);CHECK(id.r[EAX]==1 && id.r[EBX]==0x756e6547 && id.r[EDX]==0x49656e69 && id.r[ECX]==0x6c65746e && id.flags==id_flags);
    id.r[EAX]=1;id.r[ECX]=0xabcdef;cpuid(id);CHECK(id.r[EAX]==0x6f6 && id.r[EBX]==0 && id.r[ECX]==0 && id.r[EDX]==0x07008111 && id.flags==id_flags);
    id.r[EAX]=0x12345678;id.r[EBX]=id.r[ECX]=id.r[EDX]=0xffffffff;cpuid(id);CHECK(id.r[EAX]==0 && id.r[EBX]==0 && id.r[ECX]==0 && id.r[EDX]==0 && id.flags==id_flags);
    Cpu timestamp = s;
    const auto first_tick = __rdtsc();
    _mm_lfence();
    rdtsc(timestamp);
    _mm_lfence();
    const auto last_tick = __rdtsc();
    const auto sample = (std::uint64_t(timestamp.r[EDX]) << 32) | timestamp.r[EAX];
    CHECK(first_tick <= sample && sample <= last_tick);
    timestamp.r[EAX] = s.r[EAX];
    timestamp.r[EDX] = s.r[EDX];
    CHECK(timestamp.r == s.r && timestamp.eip == s.eip && timestamp.flags == s.flags);
    CHECK(timestamp.defined_flags == s.defined_flags && timestamp.fp.bytes == s.fp.bytes);

    Memory exchange;
    exchange.map(0x3000,0x2000,Memory::Read|Memory::Write);
    constexpr U32 pair_address=0x3ffc;
    exchange.store(pair_address,0x11223344,32);
    exchange.store(pair_address+4,0x55667788,32);
    Cpu compare;
    compare.r[EAX]=0x11223344;
    compare.r[EDX]=0x55667788;
    compare.r[EBX]=0xffffffffu;
    compare.r[ECX]=0;
    compare.flags=0x202u|CF|OF|SF;
    compare.defined_flags=CF|OF;
    const auto original=compare;
    exchange.protect(0x4000,0x1000,Memory::Read);
    fault(FaultKind::memory,[&]{cmpxchg8b(compare,exchange,pair_address);});
    CHECK(compare.r==original.r && compare.flags==original.flags && compare.defined_flags==original.defined_flags);
    CHECK(exchange.load(pair_address,32)==0x11223344 && exchange.load(pair_address+4,32)==0x55667788);
    compare.r[EAX]=0;
    fault(FaultKind::memory,[&]{cmpxchg8b(compare,exchange,pair_address);});
    CHECK(compare.r[EAX]==0 && compare.r[EDX]==original.r[EDX] && compare.flags==original.flags);
    compare=original;
    exchange.protect(0x4000,0x1000,Memory::Read|Memory::Write);
    cmpxchg8b(compare,exchange,pair_address);
    CHECK(compare.r==original.r && compare.flags==(original.flags|ZF) && compare.defined_flags==(original.defined_flags|ZF));
    CHECK(exchange.load(pair_address,32)==0xffffffffu && exchange.load(pair_address+4,32)==0);
    cmpxchg8b(compare,exchange,pair_address);
    CHECK(compare.r[EAX]==0xffffffffu && compare.r[EDX]==0 && compare.flags==original.flags);
    CHECK(exchange.load(pair_address,32)==0xffffffffu && exchange.load(pair_address+4,32)==0);
    std::vector<std::thread> exchangers;
    for(int worker=0;worker<4;++worker)exchangers.emplace_back([&]{
        Cpu counter;
        for(int n=0;n<1000;++n){
            do {
                const auto expected=(std::uint64_t(counter.r[EDX])<<32)|counter.r[EAX];
                counter.r[EBX]=U32(expected+1);
                counter.r[ECX]=U32((expected+1)>>32);
                cmpxchg8b(counter,exchange,pair_address);
            } while(!(counter.flags&ZF));
        }
    });
    for(auto& thread:exchangers)thread.join();
    CHECK(exchange.load(pair_address,32)==3999 && exchange.load(pair_address+4,32)==1);
    Memory strings;strings.map(0x1000,6,Memory::Read|Memory::Write);strings.map(0x2000,4,Memory::Read|Memory::Write);strings.store(0x1000,0x44332211,32);
    Cpu rep;rep.r[ESI]=0x1000;rep.r[EDI]=0x2000;rep.r[ECX]=3;rep.eip=0x401100;std::uint64_t budget=10;
    fault(FaultKind::memory,[&]{string_op(rep,strings,0,16,32,1,0,budget);});CHECK(rep.r[ECX]==1 && rep.r[ESI]==0x1004 && rep.r[EDI]==0x2004 && rep.eip==0x401100);CHECK(strings.load(0x2000,32)==0x44332211);
    rep.r[ECX]=0;rep.r[ESI]=0;rep.r[EDI]=0;string_op(rep,strings,0,32,32,1,0,budget);
    rep.r[ECX]=20;rep.r[ESI]=0x1000;rep.r[EDI]=0x2000;budget=0;fault(FaultKind::budget,[&]{string_op(rep,strings,0,8,32,1,0,budget);});CHECK(rep.r[ECX]==20 && rep.r[ESI]==0x1000);
    Memory forward;
    forward.map(0x3000,0x1000,Memory::Read|Memory::Write);
    forward.map(0x4000,0x1000,Memory::Read|Memory::Write);
    for(U32 i=0;i<8;++i)forward.store(0x3000+i*4,0x12340000+i,32);
    rep.r[ESI]=0x3000;
    rep.r[EDI]=0x3020;
    rep.r[ECX]=8;
    rep.flags=CF|ZF|OF;
    rep.defined_flags=CF|ZF;
    budget=9;
    string_op(rep,forward,0,32,32,1,0,budget);
    CHECK(rep.r[ESI]==0x3020 && rep.r[EDI]==0x3040 && rep.r[ECX]==0);
    CHECK(rep.flags==(CF|ZF|OF) && rep.defined_flags==(CF|ZF) && budget==1);
    for(U32 i=0;i<8;++i)CHECK(forward.load(0x3020+i*4,32)==0x12340000+i);

    rep.r[ESI]=0x3000;
    rep.r[EDI]=0x3004;
    rep.r[ECX]=8;
    budget=8;
    string_op(rep,forward,0,32,32,1,0,budget);
    for(U32 i=1;i<=8;++i)CHECK(forward.load(0x3000+i*4,32)==0x12340000);
    CHECK(rep.r[ECX]==0 && budget==0);

    rep.r[ESI]=0x3020;
    rep.r[EDI]=0x3100;
    rep.r[ECX]=8;
    budget=4;
    fault(FaultKind::budget,[&]{string_op(rep,forward,0,32,32,1,0,budget);});
    CHECK(rep.r[ESI]==0x3030 && rep.r[EDI]==0x3110 && rep.r[ECX]==4);
    CHECK(forward.load(0x310c,32)==0x12340003 && forward.load(0x3110,32)==0);

    forward.protect(0x4000,0x1000,Memory::Read);
    rep.r[ESI]=0x3020;
    rep.r[EDI]=0x3ff0;
    rep.r[ECX]=8;
    budget=10;
    fault(FaultKind::memory,[&]{string_op(rep,forward,0,32,32,1,0,budget);});
    CHECK(rep.r[ESI]==0x3030 && rep.r[EDI]==0x4000 && rep.r[ECX]==4 && budget==5);
    CHECK(forward.load(0x3ffc,32)==0x12340003 && forward.load(0x4000,32)==0);

    // LOCK scope shares the exact mutex used by normal guest memory accesses.
    Memory shared;shared.map(0x1000,4,Memory::Read|Memory::Write);std::vector<std::thread> workers;
    for(int n=0;n<4;++n)workers.emplace_back([&]{Cpu cpu;for(int k=0;k<10000;++k){auto lock=shared.lock();auto v=add(cpu,shared.load(0x1000,32),1,32);shared.store(0x1000,v,32);}});
    for(auto& t:workers)t.join();CHECK(shared.load(0x1000,32)==40000);
    std::cout<<"sparse memory, atomic ranges, precise faults, REP restart and LOCK checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
