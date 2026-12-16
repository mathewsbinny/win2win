#include "win2win/compiled.hpp"
#include "win2win/cpuid.hpp"
#include "win2win/sse.hpp"
#include <algorithm>
#include <emmintrin.h>
#include <iostream>
#include <iterator>
#include <thread>
#include <vector>

#ifdef _WIN32
extern "C" __declspec(dllimport) void write_executable_byte(wr::Memory&, wr::U32, std::uint8_t);
#endif
#define CHECK(x) do {if(!(x))throw std::runtime_error("check failed: " #x);}while(0)
template<class F> void fault(wr::FaultKind kind,F&& fn){bool caught=false;try{fn();}catch(const wr::GuestFault& e){CHECK(e.kind==kind);caught=true;}CHECK(caught);}
int main(){try{
    using namespace wr;
    {
        const auto first=+[](FastCpu& cpu,Cpu&,FlatMem&,Memory&,std::uint64_t&,PageSliceRun&) { cpu.r[EAX]=1; };
        const auto second=+[](FastCpu& cpu,Cpu&,FlatMem&,Memory&,std::uint64_t&,PageSliceRun&) { cpu.r[EAX]=2; };
        const std::array table{
            FunctionDispatchEntry{0x401000,0x401008,first},
            FunctionDispatchEntry{0x401010,0x401013,second},
            FunctionDispatchEntry{0x401021,0x401034,first},
            FunctionDispatchEntry{0x43fff00,0x43fff04,second}
        };
        const FunctionDispatchIndex index(table);
        CHECK(index.lookup(0x400fff)==nullptr);
        CHECK(index.lookup(0x401000)==first);
        CHECK(index.lookup(0x401007)==first);
        CHECK(index.lookup(0x401008)==nullptr);
        CHECK(index.lookup(0x401010)==second);
        CHECK(index.lookup(0x401020)==nullptr);
        CHECK(index.lookup(0x401021)==first);
        CHECK(index.lookup(0x401030)==first);
        CHECK(index.lookup(0x43fff00)==second);
        CHECK(index.lookup(0x43fff04)==nullptr);
        const FunctionDispatchIndex empty({});
        CHECK(empty.lookup(0x401000)==nullptr);

#if defined(WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS)
        // The leading gap puts all populated windows beyond the legacy dense prefix.
        constexpr U32 dense_base=0x00500000u;
        std::vector<FunctionDispatchEntry> dense{{0x00400000u,0x00400008u,first}};
        // The first populated page has 255 rows including a duplicate.
        for(U32 page=0;page<5u;++page) {
            const U32 count=page==0u?254u:256u;
            for(U32 slot=0;slot<count;++slot) {
                const U32 start=dense_base+page*0x1000u+slot*16u;
                // The later duplicate is empty and must hide the earlier owner.
                if(page==0u && slot==7u)dense.push_back({start,start+4u,first});
                dense.push_back({start,start+(page==0u && slot==7u?0u:5u),second});
            }
        }
        const FunctionDispatchIndex page_heads(dense);
        CHECK(page_heads.lookup(dense_base)==second);
        CHECK(page_heads.lookup(dense_base+7u*16u)==nullptr);
        CHECK(page_heads.lookup(dense_base+7u*16u+1u)==nullptr);
        CHECK(page_heads.lookup(dense_base+8u*16u+4u)==second);
        CHECK(page_heads.lookup(dense_base+8u*16u+5u)==nullptr);
        CHECK(page_heads.lookup(dense_base+0x1000u+255u*16u)==second);
#endif

        // Exercise the bounded lookup, a function spanning an empty window,
        // unaligned heads, holes, the sparse suffix and the 32-bit limit.
        for(const U32 base:{0x00400000u,0xfffc0000u}) {
            std::vector<FunctionDispatchEntry> ranges;
            for(U32 i=0;i<1152;++i) {
                const auto start=base+i*48u+(i/384u)*0x8000u+(i%2u?3u:0u);
                const auto extent=i==383u ? 0x6000u : 9u+i%7u;
                ranges.push_back({start,start+extent,i%2u?first:second});
            }
            const auto contiguous_end=ranges.back().end;
            {
                // The directory ends at the window containing the last
                // start even when that function extends past the window.
                auto without_suffix=ranges;
                without_suffix.back().end=base+0x24000u;
                const FunctionDispatchIndex tail(without_suffix);
                CHECK(tail.lookup(base+0x23fffu)==without_suffix.back().function);
                CHECK(tail.lookup(base+0x24000u)==nullptr);
                CHECK(tail.lookup(0xffffffffu)==nullptr);
            }
            constexpr U32 directory_limit=0x04400000u;
            if(base==0x00400000u)
                ranges.push_back({directory_limit-0x11u,directory_limit+0x10u,second});
            const U32 suffix=base==0x00400000u ? 0x08000003u : 0xffffff00u;
            ranges.push_back({suffix,suffix+0xffu,first});
            const FunctionDispatchIndex bounded(ranges);
            const auto reference=[&](U32 pc) -> FastPageSliceFunction {
                const auto owner=std::upper_bound(ranges.begin(),ranges.end(),pc,
                    [](U32 address,const FunctionDispatchEntry& entry){return address<entry.start;});
                if(owner==ranges.begin())return nullptr;
                const auto& candidate=*std::prev(owner);
                return pc<candidate.end ? candidate.function : nullptr;
            };
            for(auto pc=base-8u;pc<contiguous_end+8u;++pc)
                CHECK(bounded.lookup(pc)==reference(pc));
            for(const U32 pc:{0u,suffix-1u,suffix,suffix+0xfeu,suffix+0xffu,0xffffffffu})
                CHECK(bounded.lookup(pc)==reference(pc));
            if(base==0x00400000u) {
                for(const U32 pc:{directory_limit-0x12u,directory_limit-0x11u,directory_limit-1u,
                                  directory_limit,directory_limit+0x0fu,directory_limit+0x10u})
                    CHECK(bounded.lookup(pc)==reference(pc));
                auto exact_limit=ranges;
                exact_limit[exact_limit.size()-2].end=directory_limit;
                exact_limit.insert(std::prev(exact_limit.end()),{directory_limit,directory_limit+0x10u,first});
                const FunctionDispatchIndex exact(exact_limit);
                CHECK(exact.lookup(directory_limit-1u)==second);
                CHECK(exact.lookup(directory_limit)==first);
                CHECK(exact.lookup(directory_limit+0x0fu)==first);
                CHECK(exact.lookup(directory_limit+0x10u)==nullptr);
            }
        }
    }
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
        CodeRegionProof proof;
        LiftedCodeGuard guard(code,0x30000,records,true,&proof);
        std::uint64_t guard_budget=1;
        guard.before(instruction_pc,0,records.data()+2,guard_budget,false);
        CHECK(guard_budget==1 && guard.region_current()==fast);
        guard.before(instruction_pc,0,records.data()+2,guard_budget,true);
        CHECK(guard_budget==0);
        const auto epoch=code.exec_epoch();
        code.protect(0x31000,0x1000,Memory::Read|Memory::Write|Memory::Execute);
        CHECK(code.exec_epoch()>epoch);
        const auto writable_epoch=code.exec_epoch();
#ifdef _WIN32
        write_executable_byte(code,0x31000,0x90);
#else
        code.store(0x31000,0x90,8);
#endif
        CHECK(code.exec_epoch()>writable_epoch);
        CHECK(!code.verify_code(0x30fff,bytes));

        Memory other;
        CHECK(other.exec_epoch()>code.exec_epoch());
        const auto other_epoch=other.exec_epoch();
        code.protect(0x31000,0x1000,Memory::Read|Memory::Execute);
        CHECK(code.exec_epoch()>other_epoch);
        CHECK(other.exec_epoch()==other_epoch);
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
        CHECK(!guard.region_current());
        LiftedCodeGuard changed(code,0x30000,records,true,&proof);
        CHECK(!changed.region_current());
        fault(FaultKind::unsupported,[&]{changed.before(instruction_pc,0,records.data()+2,guard_budget,false);});
    }
    {
        constexpr U32 base=0x35fffu;
        constexpr std::array<std::uint8_t,9> records{2,0x66,0x90,1,0x90,0,5,0,1};
        constexpr std::array<std::uint8_t,10> complete{2,0x66,0x90,1,0x90,0,5,0,1,0xc3};
        Memory code;
        code.set_single_threaded(true);
        code.map(base&~(Memory::PAGE-1),2*Memory::PAGE,Memory::Read|Memory::Execute);
        code.initialize(base,std::span(complete).subspan(1,2));
        code.initialize(base+2,std::span(complete).subspan(4,1));
        code.initialize(base+5,std::span(complete).last(1));
        CodeRegionProof proof;
        LiftedCodeGuard guard(code,base,complete,CodeGuardRecords::contiguous,&proof);
        CHECK(guard.region_current());
        LiftedCodeGuard truncated(code,base,records,CodeGuardRecords::contiguous,nullptr);
        CHECK(!truncated.region_current());
        const std::array<std::uint8_t,1> changed{0xcc};
        code.initialize(base+5,changed);
        std::uint64_t budget=2;
        guard.before(base+2,1,complete.data()+3,budget,true);
        CHECK(!guard.region_current() && budget==1);
        fault(FaultKind::unsupported,[&]{guard.before(base+5,2,complete.data()+8,budget,true);});
        CHECK(budget==0);
    }
    {
        constexpr U32 base=0x36000, second=base+Memory::PAGE;
        Memory memory;
        memory.set_single_threaded(true);
        CHECK(memory.enable_flat_arena());
        memory.map(base,2*Memory::PAGE,Memory::Read|Memory::Write);
        memory.store(second-1,0x44332211u,32);
        FlatMem flat(memory);
        memory.protect(second,Memory::PAGE,Memory::Read);
        const auto read_only_epoch=memory.exec_epoch();
        fault(FaultKind::memory,[&]{flat.store(second-1,0xaabbccddu,32);});
        CHECK(memory.load(second-1,32)==0x44332211u && memory.exec_epoch()==read_only_epoch);

        memory.protect(second,Memory::PAGE,Memory::Read|Memory::Write|Memory::Execute);
        const auto code_epoch=memory.exec_epoch();
        flat.store(second-1,0xaabbccddu,32);
        CHECK(memory.load(second-1,32)==0xaabbccddu && memory.exec_epoch()>code_epoch);

        memory.protect(second,Memory::PAGE,Memory::Write);
        fault(FaultKind::memory,[&]{(void)flat.load(second,8);});
        fault(FaultKind::memory,[&]{(void)flat.load(second-1,32);});
    }
    {
        constexpr U32 base=0x40000;
        constexpr std::array<std::uint8_t,4> first{0,0,1,0x90}, mismatch{0,0,1,0xcc};
        Memory code;
        code.set_single_threaded(true);
        code.map(base,Memory::PAGE,Memory::Read|Memory::Execute);
        code.initialize(base,std::span(first).last(1));
        std::uint64_t budget=3;
        CodeRegionProof proof;
        LiftedCodeGuard outer(code,base,first,true,&proof);
        CHECK(outer.region_current());

        // The same guest address may refer to different bytes in another
        // image. Occupy both ways and evict the original table while the outer
        // slice is still active.
        std::array<std::uint8_t,4> alternate=first;
        LiftedCodeGuard inner(code,base,mismatch);
        CHECK(!inner.region_current());
        fault(FaultKind::unsupported,[&]{inner.before(base,0,mismatch.data()+2,budget,false);});
        LiftedCodeGuard evict(code,base,alternate);
        CHECK(evict.region_current());
        outer.before(base,0,first.data()+2,budget,true);

        Memory other;
        other.set_single_threaded(true);
        other.map(base,Memory::PAGE,Memory::Read|Memory::Execute);
        other.initialize(base,std::span(mismatch).last(1));
        CHECK(proof.matches(code.exec_epoch_domain(),code.exec_epoch()));
        LiftedCodeGuard separate(other,base,first,true,&proof);
        CHECK(!separate.region_current());
        fault(FaultKind::unsupported,[&]{separate.before(base,0,first.data()+2,budget,false);});
        LiftedCodeGuard sparse(code,base,first,false);
        CHECK(!sparse.region_current());
        sparse.before(base,300,first.data()+2,budget,true);
        CHECK(budget==1);

        code.protect(base,Memory::PAGE,Memory::Read|Memory::Write|Memory::Execute);
        outer.before(base,0,first.data()+2,budget,false);
        CHECK(!outer.region_current() && budget==1);
        code.protect(base,Memory::PAGE,Memory::Read|Memory::Execute);
        outer.before(base,0,first.data()+2,budget,true);
        CHECK(!outer.region_current() && budget==0);
    }
    {
        constexpr U32 base=0x50000;
        constexpr U32 marker=0xa5b60c12u;
        constexpr auto size=Memory::PAGE-1; // Partial pages use sparse backing.
        Memory memory;
        CHECK(memory.enable_flat_arena());
        memory.set_multithreaded(true);
        memory.map(base,size,Memory::Read|Memory::Write);
        std::atomic<bool> initialized{false}, failed{false};
        std::jthread reader([&](std::stop_token stop) {
            while(!stop.stop_requested()) {
                try {
                    const auto value=memory.load(base,32);
                    if(value!=0 && value!=marker)failed=true;
                    U32 expected=3;
                    if(memory.atomic_cmpxchg(base,32,expected,4) ||
                       (expected!=0 && expected!=marker))failed=true;
                } catch(const GuestFault& fault) {
                    if(fault.kind!=FaultKind::memory)failed=true;
                }
                initialized=true;
            }
        });
        while(!initialized.load())std::this_thread::yield();
        for(unsigned i=0;i<512;++i) {
            memory.store(base,marker,32);
            if(i&1u) {
                memory.release(base);
                memory.map(base,size,Memory::Read|Memory::Write);
            } else {
                memory.decommit(base,size);
                memory.commit(base,size,Memory::Read|Memory::Write);
            }
            CHECK(memory.load(base,32)==0);
        }
        reader.request_stop();
        reader.join();
        CHECK(!failed.load());
        memory.release(base);
        memory.map(base,Memory::PAGE,Memory::Read|Memory::Write);
        CHECK(memory.atomic_xchg(base,32,marker)==0);
        CHECK(memory.atomic_rmw(base,32,[](U32 value){return value+1;})==marker);
        CHECK(memory.load(base,32)==marker+1);
    }
    {
        constexpr U32 base=0x60000;
        constexpr auto permissions=Memory::Read|Memory::Write;
        Memory memory;
        CHECK(memory.enable_flat_arena());
        memory.set_multithreaded(true);
        memory.map(base,2*Memory::PAGE,permissions);
        memory.store(base,0x12345678,32);
        {
            const auto old=memory.pin_flat_arena();
            CHECK(old.data());
            const FlatMem held_slice(memory);
            memory.decommit(base,Memory::PAGE);
            // A view on another thread cannot enter while a retired page is
            // still visible to the older view.
            std::atomic<bool> refused{false};
            std::jthread contender([&] {
                const auto fresh=memory.pin_flat_arena();
                refused=!fresh.data();
            });
            contender.join();
            CHECK(refused);
            CHECK(old.data()[base]==0x78);
            fault(FaultKind::memory,[&]{memory.load(base,32);});
            memory.commit(base,Memory::PAGE,permissions);
            CHECK(memory.load(base,32)==0);
            memory.store(base,0xa5c03412u,32);
            memory.decommit(base+Memory::PAGE,Memory::PAGE);
            const auto increment=[&](const FlatMem& slice) {
                for(unsigned i=0;i<4096;++i)
                    slice.atomic_rmw<32>(base,[](U32 value){return value+1;});
            };
            std::jthread concurrent([&]{
                const FlatMem fallback_slice(memory);
                increment(fallback_slice);
            });
            increment(held_slice);
            concurrent.join();
        }
        const auto fresh=memory.pin_flat_arena();
        CHECK(fresh.data() && memory.load(base,32)==0xa5c03412u+8192);
        fault(FaultKind::memory,[&]{memory.load(base+Memory::PAGE,32);});
        memory.release(base);
    }
    {
        constexpr U32 base=0x60000;
        Memory memory;
        CHECK(memory.enable_flat_arena());
        memory.set_multithreaded(true);
        memory.map(base,Memory::PAGE,Memory::Read|Memory::Write);
        auto older=std::unique_ptr<Memory::FlatArenaView>(new Memory::FlatArenaView(memory.pin_flat_arena()));
        const auto newer=memory.pin_flat_arena();
        CHECK(older->data() && newer.data());
        older.reset();
        memory.store(base,0x45,8);
        memory.release(base);
        CHECK(newer.data()[base]==0x45);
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
