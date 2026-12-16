#include "win2win/process.hpp"
#include "win2win/interpreter.hpp"
#include "win2win/hotspots.hpp"
#include "win2win/win32_state.hpp"
#include "win2win/hash.hpp"
#include <iostream>
#include <random>
#include <fstream>
#include <stdexcept>
#include <cstdlib>
#include <limits>
#include <thread>
#include <sstream>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <d3d11.h>
#endif
#define CHECK(x) do{if(!(x))throw std::runtime_error("check failed: " #x);}while(0)
namespace {
wr::Image image(){wr::Image x;x.base=0x400000;x.entry=0x401000;x.size=0x4000;x.headers_size=512;x.bytes.resize(1536);x.sections={{".text",0x1000,512,512,512,0x60000020},{".data",0x2000,0x1800,1024,512,0xc0000040}};x.bytes[512]=0xc3;return x;}
wr::Image resource_image() {
    auto result=image();
    result.directories[2]={0x2000,512};
    result.sections[1].characteristics=0x40000040;
    const auto put=[&](std::size_t offset,wr::U32 value,unsigned bytes=4) {
        for(unsigned i=0;i<bytes;++i)result.bytes.at(1024+offset+i)=std::uint8_t(value>>(8*i));
    };
    const auto text=[&](std::size_t offset,std::u16string_view value) {
        put(offset,wr::U32(value.size()),2);
        for(std::size_t i=0;i<value.size();++i)put(offset+2+i*2,value[i],2);
    };
    put(12,1,2);put(14,1,2);
    put(16,0x80000120);put(20,0x80000020);
    put(24,10);put(28,0x80000040);
    put(0x2c,1,2);put(0x30,0x80000140);put(0x34,0x80000060);
    put(0x4e,1,2);put(0x50,17);put(0x54,0x80000080);
    put(0x6e,1,2);put(0x70,0x0409);put(0x74,0xa0);
    put(0x8e,2,2);put(0x90,0);put(0x94,0xb0);put(0x98,0x0409);put(0x9c,0xc0);
    put(0xa0,0x2160);put(0xa4,2);put(0x160,2525,2);
    put(0xb0,0x2162);put(0xb4,2);put(0x162,1717,2);
    put(0xc0,0x2164);put(0xc4,2);put(0x164,1740,2);
    text(0x120,u"TESTTYPE");text(0x140,u"TITLE");
    return result;
}
bool step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {if(cpu.eip==0x401000){wr::check_code(memory,cpu.eip,{0xc3});cpu.eip=wr::pop(cpu,memory);return true;}return false;}

constexpr wr::U32 traced_call=0x401040, traced_target_base=0x500000, traced_worker_done=0x402080;
bool indirect_trace_step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
    switch(cpu.eip) {
    case 0x401010:
        cpu.r[wr::EDI]=1;
        [[fallthrough]];
    case 0x401000:
        cpu.eip=traced_call;
        return true;
    case 0x401020:
        if(memory.load(traced_worker_done,32))cpu.eip=wr::pop(cpu,memory);
        return true;
    case traced_call: {
        const auto target=memory.load(cpu.r[wr::ESP]+4,32);
        wr::push(cpu,memory,traced_call+1);
        cpu.eip=target;
        if(cpu.trace_indirect)wr::observe_lifted(cpu,wr::LiftedTransfer::indirect_call,traced_call,target);
        return true;
    }
    case traced_call+1:
        if(cpu.r[wr::EDI])memory.store(traced_worker_done,1,32);
        cpu.eip=wr::pop(cpu,memory);
        cpu.r[wr::ESP]+=4;
        return true;
    default:
        if(cpu.eip<traced_target_base || cpu.eip>traced_target_base+4096)return false;
        cpu.r[wr::EAX]=cpu.eip;
        cpu.eip=wr::pop(cpu,memory);
        return true;
    }
}

void test_callback_lock_handoff() {
    constexpr wr::U32 entry = 0x401000, main_return = 0x401004;
    constexpr wr::U32 callback = 0x401010, callback_wait = 0x401014;
    constexpr wr::U32 worker = 0x401020, worker_return = 0x401024;
    constexpr wr::U32 invoke_thunk = 0x402000, probe_thunk = 0x402004;
    constexpr wr::U32 callback_started = 0x402008, worker_result = 0x40200c;
    const auto step_callback = [](wr::Cpu& cpu, wr::Memory& memory, std::uint64_t&) {
        switch (cpu.eip) {
        case entry:
            wr::push(cpu, memory, main_return);
            cpu.eip = memory.load(invoke_thunk, 32);
            return true;
        case main_return:
            cpu.eip = wr::pop(cpu, memory);
            return true;
        case callback:
            CHECK(cpu.thread_id == 1 && cpu.callback_depth == 1);
            memory.store(callback_started, 1, 32);
            cpu.eip = callback_wait;
            return true;
        case callback_wait: {
            const auto result = memory.load(worker_result, 32);
            if (result) {
                cpu.r[wr::EAX] = result + memory.load(cpu.r[wr::ESP] + 4, 32);
                cpu.eip = wr::pop(cpu, memory);
                cpu.r[wr::ESP] += 4;
            } else {
                std::this_thread::yield();
            }
            return true;
        }
        case worker:
            if (memory.load(callback_started, 32)) {
                wr::push(cpu, memory, worker_return);
                cpu.eip = memory.load(probe_thunk, 32);
            } else {
                std::this_thread::yield();
            }
            return true;
        case worker_return:
            cpu.eip = wr::pop(cpu, memory);
            return true;
        }
        return false;
    };

    wr::ProcessOptions options;
    options.multithreaded = true;
    options.instruction_budget = 3000000;
    options.profile_boundaries = true;
    wr::Process process(step_callback, options);
    process.load(image());
    const auto teb = process.cpu.fs_base;
    process.register_api("fixture.dll", "Invoke", 0, [=](wr::Process& p) {
        CHECK(p.cpu.thread_id == 1 && p.cpu.fs_base == teb);
        const auto stack = p.cpu.r[wr::ESP];
        p.last_error = 87;
        const std::array<wr::U32, 1> args{16};
        const auto result = p.callback(callback, args);
        CHECK(p.cpu.r[wr::ESP] == stack && p.cpu.callback_depth == 0);
        CHECK(p.cpu.thread_id == 1 && p.cpu.fs_base == teb && p.last_error == 87);
        return result;
    });
    process.register_api("fixture.dll", "Probe", 0, [=](wr::Process& p) {
        CHECK(p.cpu.thread_id != 1 && p.cpu.fs_base != teb && p.cpu.callback_depth == 0);
        p.last_error = 5;
        p.memory.store(worker_result, 26, 32);
        return 0u;
    });
    process.memory.store(invoke_thunk, process.resolve("fixture.dll", "Invoke"), 32);
    process.memory.store(probe_thunk, process.resolve("fixture.dll", "Probe"), 32);
    CHECK(process.create_guest_thread(worker, 0, 0, false, 0));
    CHECK(process.run() == 42);
    const auto report = process.report();
    const auto invoke = report.find("\"api\":\"fixture.dll!Invoke\",\"calls\":1,\"fast_calls\":0,");
    CHECK(invoke != std::string::npos);
    const auto callback_time = report.find("\"callback_ns\":", invoke);
    CHECK(callback_time < report.find('}', invoke));
    CHECK(std::stoull(report.substr(callback_time + sizeof("\"callback_ns\":") - 1)) > 0);
}

void test_indirect_site_trace() {
    const auto invoke=[](wr::Process& p,wr::U32 target) {
        const std::array args{target};
        CHECK(p.callback(0x401000,args)==target);
    };
    {
        wr::Process untraced(indirect_trace_step);
        untraced.load(image());
        invoke(untraced,traced_target_base);
        const auto report=untraced.report();
        CHECK(report.find("indirect_site_trace")==std::string::npos);
        CHECK(report.find("boundary_profile")==std::string::npos);
    }
    wr::ProcessOptions options;
    options.indirect_trace_sites={traced_call,0x401030};
    {
        wr::Process traced(indirect_trace_step,options);
        traced.load(image());
        invoke(traced,traced_target_base);
        invoke(traced,traced_target_base);
        invoke(traced,traced_target_base+1);
        const auto worker=traced.create_guest_thread(0x401010,traced_target_base,0,false,0);
        CHECK(worker);
        traced.cpu.eip=0x401020;
        traced.run();
        CHECK(traced.guest_thread_signaled(worker)==true);

        const auto report=traced.report();
        std::ostringstream expected;
        expected<<"\"indirect_site_trace\":{\"sites\":["<<0x401030<<','<<traced_call
                <<"],\"record_limit\":4096,\"omitted_observations\":0,\"rows\":[";
        const auto row=[&](wr::U32 target,wr::U32 thread,wr::U32 start,const char* creator,unsigned instruction) {
            expected<<"{\"source\":"<<traced_call<<",\"target\":"<<target
                    <<",\"kind\":\"call\",\"thread_id\":"<<thread<<",\"thread_start\":"<<start
                    <<",\"creator_thread_id\":"<<creator<<",\"native_instructions\":"<<instruction<<'}';
        };
        row(traced_target_base,1,0x401000,"null",2);
        expected<<',';
        row(traced_target_base+1,1,0x401000,"null",10);
        expected<<',';
        row(traced_target_base,2,0x401010,"1",16);
        expected<<"]}";
        CHECK(report.find(expected.str())!=std::string::npos);
    }
    {
        wr::Process capped(indirect_trace_step,options);
        capped.load(image());
        for(wr::U32 n=0;n<4096;++n)invoke(capped,traced_target_base+n);
        invoke(capped,traced_target_base+4096);
        invoke(capped,traced_target_base+4096);
        invoke(capped,traced_target_base);
        const auto report=capped.report();
        CHECK(report.find("\"omitted_observations\":2")!=std::string::npos);
        CHECK(report.find("\"target\":"+std::to_string(traced_target_base+4096))==std::string::npos);
    }
}

bool hot_worker_order_step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
    constexpr wr::U32 log=0x402100;
    if(cpu.eip==0x401000) {
        memory.store(log,1,32);
        cpu.eip=0x401001;
        return true;
    }
    if(cpu.eip==0x401010) {
        CHECK(memory.load(log,32)==1);
        memory.store(log,2,32);
        cpu.eip=wr::pop(cpu,memory);
        cpu.r[wr::ESP]+=4;
        return true;
    }
    if(cpu.eip!=0x401001)return false;
    CHECK(memory.load(log,32)==2);
    cpu.r[wr::EAX]=19;
    cpu.eip=wr::pop(cpu,memory);
    return true;
}
void unexpected_hot_block(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::HotBlockRun&) {
    throw std::runtime_error("hot block attempted while a guest worker could run");
}

constexpr wr::U32 sleep_data=0x402180;
bool cooperative_sleep_step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
    const auto load=[&](wr::U32 offset){return memory.load(sleep_data+offset,32);};
    const auto store=[&](wr::U32 offset,wr::U32 value){memory.store(sleep_data+offset,value,32);};
    const auto invoke=[&](wr::U32 target,wr::U32 next,std::initializer_list<wr::U32> arguments) {
        for(auto it=arguments.end();it!=arguments.begin();)wr::push(cpu,memory,*--it);
        wr::push(cpu,memory,next);
        cpu.eip=target;
    };
    switch(cpu.eip) {
    case 0x401000: case 0x401001:
        ++cpu.eip;
        return true;
    case 0x401002: invoke(load(12),0x401003,{load(4)});return true;
    case 0x401003: invoke(load(16),0x401004,{load(0),0xffffffffu});return true;
    case 0x401004: invoke(load(16),0x401005,{load(4),0xffffffffu});return true;
    case 0x401005:
        cpu.r[wr::EAX]=0;
        cpu.eip=wr::pop(cpu,memory);
        return true;
    case 0x401010: invoke(load(8),0x401011,{load(28),load(24)});return true;
    case 0x401011:
        store(36,cpu.r[wr::EAX]);
        store(40,load(32));
        store(44,load(48));
        break;
    case 0x401020:
        store(32,1);
        invoke(load(20),0x401021,{0x401030,load(0),7});
        return true;
    case 0x401021: break;
    case 0x401030:
        store(48,memory.load(cpu.r[wr::ESP]+4,32));
        break;
    default: return false;
    }
    cpu.eip=wr::pop(cpu,memory);
    cpu.r[wr::ESP]+=4;
    return true;
}

bool apc_step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
    if (cpu.eip!=0x401000) return false;
    constexpr wr::U32 log=0x402100;
    const auto argument=memory.load(cpu.r[wr::ESP]+4,32);
    memory.store(log,memory.load(log,32)*10+argument,32);
    cpu.eip=wr::pop(cpu,memory);
    cpu.r[wr::ESP]+=4;
    return true;
}
bool tls_step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
    constexpr wr::U32 log=0x402110;
    const auto append=[&](wr::U32 value){memory.store(log,memory.load(log,32)*10+value,32);};
    if(cpu.eip==0x401000) {
        append(3);
        if(memory.load(0x402114,32)) {
            wr::push(cpu,memory,38);wr::push(cpu,memory,0xffffffffu);wr::push(cpu,memory,0x401001);
            cpu.eip=memory.load(0x402130,32);
        } else {
            cpu.r[wr::EAX]=37;
            cpu.eip=wr::pop(cpu,memory);
        }
        return true;
    }
    if(cpu.eip!=0x401010 && cpu.eip!=0x401020)return false;
    const auto stack=cpu.r[wr::ESP];
    const auto index=memory.load(0x402100,32);
    const auto block=memory.load(memory.load(cpu.fs_base+0x2c,32)+index*4,32);
    CHECK(memory.load(block,32)==0x44332211 && memory.load(block+4,32)==0);
    CHECK(memory.load(stack+4,32)==0x400000 && memory.load(stack+12,32)==0);
    const auto reason=memory.load(stack+8,32);
    CHECK(reason==0 || reason==1);
    append(cpu.eip==0x401020?(reason?2:4):(reason?1:5));
    if(cpu.eip==0x401020 && reason && memory.load(0x402118,32))memory.store(0x402124,0,32);
    cpu.eip=wr::pop(cpu,memory);
    cpu.r[wr::ESP]+=12;
    return true;
}
wr::U32 call(wr::Process& p,const std::string& name,std::initializer_list<wr::U32> args={}) {
    // Flush the API boundary before calling host code so native CI faults retain
    // their last known operation rather than leaving an empty test log.
    std::cerr<<"process API: "<<name<<'\n';
    const auto sp=p.cpu.r[wr::ESP],pc=p.cpu.eip;auto nonvolatile=p.cpu.r;
    const auto separator=name.find('!');const auto dll=separator==std::string::npos?"kernel32.dll":name.substr(0,separator);const auto symbol=separator==std::string::npos?name:name.substr(separator+1);
    for(auto it=args.end();it!=args.begin();)wr::push(p.cpu,p.memory,*--it);wr::push(p.cpu,p.memory,pc);p.cpu.eip=p.resolve(dll,symbol);
    CHECK(p.cpu.eip!=0);CHECK(p.dispatch_api());if(dll=="msvcr80.dll")p.cpu.r[wr::ESP]+=wr::U32(args.size()*4);CHECK(p.cpu.r[wr::ESP]==sp);CHECK(p.cpu.eip==pc);
    for(auto r:{wr::EBX,wr::ESI,wr::EDI,wr::EBP})CHECK(p.cpu.r[r]==nonvolatile[r]);return p.cpu.r[wr::EAX];
}
void test_cached_file_seek(const std::filesystem::path& root) {
    constexpr wr::U32 entry=0x401000, returned=0x401004;
    constexpr wr::U32 file=0x402000, read=0x402004, seek=0x402008;
    constexpr wr::U32 output=0x402010, transferred=0x402018;
    constexpr std::uint64_t unchanged=0xaabbccdd11223344ull;
    constexpr auto min_pos=std::numeric_limits<std::int64_t>::min();
    constexpr auto max_pos=std::numeric_limits<std::int64_t>::max();
    struct Operation {
        bool read;
        std::int64_t distance;
        wr::U32 origin;
        wr::U32 expected_success;
        std::uint64_t expected_output;
    };
    static constexpr Operation operations[]{
        {true, 4, 0, 1, 0x44434241}, // Fill the read-ahead cache with ABCDEFGHIJ.
        {false, -5, 1, 0, unchanged},
        {false, min_pos, 1, 0, unchanged},
        {false, 0, 1, 1, 4},
        {true, 1, 0, 1, 'E'}, // Failed seeks preserve the logical cursor.
        {false, 1, 1, 1, 6},
        {false, -6, 1, 1, 0},
        {false, max_pos, 0, 1, std::uint64_t(max_pos)},
        {false, 1, 1, 0, unchanged},
        {false, 0, 1, 1, std::uint64_t(max_pos)},
        {false, -1, 1, 1, std::uint64_t(max_pos)-1},
    };
    const auto fixture_step=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
        const auto index=cpu.r[wr::EDI];
        if(cpu.eip==returned) {
            const auto& op=operations[index];
            CHECK(cpu.r[wr::EAX]==op.expected_success);
            if(op.read) {
                CHECK(memory.load(transferred,32)==op.distance);
                CHECK(memory.load(output,op.distance==1 ? 8 : 32)==op.expected_output);
            } else {
                const auto value=std::uint64_t(memory.load(output,32))|
                                 (std::uint64_t(memory.load(output+4,32))<<32);
                CHECK(value==op.expected_output);
                if(!op.expected_success)CHECK(memory.load(cpu.fs_base+0x34,32)==131u);
            }
            if(++cpu.r[wr::EDI]==std::size(operations)) {
                cpu.r[wr::EAX]=0;
                cpu.eip=wr::pop(cpu,memory);
            } else cpu.eip=entry;
            return true;
        }
        if(cpu.eip!=entry)return false;
        const auto& op=operations[index];
        const auto distance=std::uint64_t(op.distance);
        const auto handle=memory.load(file,32);
        memory.store(output,wr::U32(unchanged),32);
        memory.store(output+4,wr::U32(unchanged>>32),32);
        const std::array<wr::U32,5> args=op.read
            ? std::array<wr::U32,5>{handle,output,wr::U32(distance),transferred,0}
            : std::array<wr::U32,5>{handle,wr::U32(distance),wr::U32(distance>>32),output,op.origin};
        for(auto it=args.rbegin();it!=args.rend();++it)wr::push(cpu,memory,*it);
        wr::push(cpu,memory,returned);
        cpu.eip=memory.load(op.read?read:seek,32);
        return true;
    };
    wr::ProcessOptions options;
    options.data_root=root;
    options.multithreaded=true;
    options.play_mode=true;
    options.profile_boundaries=true;
    wr::Process process(fixture_step,options);
    process.load(image());
    const auto name=process.put_string("sample.bin");
    const auto handle=call(process,"CreateFileA",{name,0x80000000u,1,0,3,0,0});
    CHECK(handle!=0xffffffffu);
    process.cpu.r[wr::EDI]=0;
    process.memory.store(file,handle,32);
    process.memory.store(read,process.resolve("kernel32.dll","ReadFile"),32);
    process.memory.store(seek,process.resolve("kernel32.dll","SetFilePointerEx"),32);
    CHECK(process.run()==0);
    const auto report=process.report();
    CHECK(report.find("\"api\":\"kernel32.dll!ReadFile\",\"calls\":2,\"fast_calls\":2,")!=std::string::npos);
    CHECK(report.find("\"api\":\"kernel32.dll!SetFilePointerEx\",\"calls\":9,\"fast_calls\":9,")!=std::string::npos);
}
void test_mixed_file_cursor(const std::filesystem::path& root) {
    constexpr wr::U32 entry=0x401000, width=8, callback_entry=entry+4*width;
    constexpr wr::U32 file=0x402000, alias=0x402004, read=0x402008, seek=0x40200c, invoke=0x402010;
    constexpr wr::U32 output=0x402018, transferred=0x402020;
    constexpr wr::U32 untouched=0x12345678;
    struct Operation {
        wr::U32 thunk, handle;
        std::int32_t amount;
        wr::U32 expected_data;
        bool success;
    };
    static constexpr Operation operations[]{
        {read, file, 4, 0x44434241, true}, // Fast read leaves the host cursor at EOF.
        {invoke, 0, 0, 1, true},
        {read, file, 1, 'D', true},
        {seek, file, 0, 4, true},
        {read, alias, 1, 'E', true}, // Slow callback read through a duplicate handle.
        {seek, alias, -2, 3, true},
        {seek, alias, -4, untouched, false},
    };
    const auto fixture_step=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
        if(cpu.eip<entry || cpu.eip>=entry+std::size(operations)*width)return false;
        const auto index=(cpu.eip-entry)/width;
        const auto& op=operations[index];
        if((cpu.eip-entry)%width==4u) {
            CHECK(cpu.r[wr::EAX]==(op.success?1u:0u));
            if(op.thunk==read) {
                CHECK(memory.load(transferred,32)==wr::U32(op.amount));
                CHECK(memory.load(output,op.amount==1?8:32)==op.expected_data);
            } else if(op.thunk==seek) {
                CHECK(memory.load(output,32)==op.expected_data);
                CHECK(memory.load(output+4,32)==(op.success?0u:untouched));
                if(!op.success)CHECK(memory.load(cpu.fs_base+0x34,32)==131u);
            }
            if(index==3 || index==std::size(operations)-1) {
                cpu.r[wr::EAX]=index==3?0u:1u;
                cpu.eip=wr::pop(cpu,memory);
            } else cpu.eip=entry+(index+1)*width;
            return true;
        }
        if(op.thunk!=invoke) {
            const auto handle=memory.load(op.handle,32);
            memory.store(output,untouched,32);
            memory.store(output+4,untouched,32);
            const auto low=wr::U32(op.amount);
            const auto high=op.amount<0?0xffffffffu:0u;
            const std::array<wr::U32,5> args=op.thunk==read
                ? std::array<wr::U32,5>{handle,output,low,transferred,0}
                : std::array<wr::U32,5>{handle,low,high,output,1};
            for(auto it=args.rbegin();it!=args.rend();++it)wr::push(cpu,memory,*it);
        }
        wr::push(cpu,memory,cpu.eip+4u);
        cpu.eip=memory.load(op.thunk,32);
        return true;
    };
    wr::ProcessOptions options;
    options.data_root=root;
    options.multithreaded=true;
    options.play_mode=true;
    options.profile_boundaries=true;
    wr::Process process(fixture_step,options);
    process.load(image());
    const auto name=process.put_string("sample.bin");
    const auto handle=call(process,"CreateFileA",{name,0x80000000u,1,0,3,0,0});
    CHECK(handle!=0xffffffffu);
    const auto self=call(process,"GetCurrentProcess");
    CHECK(call(process,"DuplicateHandle",{self,handle,self,alias,0,0,2})==1);
    process.register_api("fixture.dll","Invoke",0,[](wr::Process& p){return p.callback(callback_entry,{});});
    process.memory.store(file,handle,32);
    process.memory.store(read,process.resolve("kernel32.dll","ReadFile"),32);
    process.memory.store(seek,process.resolve("kernel32.dll","SetFilePointerEx"),32);
    process.memory.store(invoke,process.resolve("fixture.dll","Invoke"),32);
    CHECK(process.run()==0);
    const auto report=process.report();
    CHECK(report.find("\"api\":\"kernel32.dll!ReadFile\",\"calls\":3,\"fast_calls\":2,")!=std::string::npos);
    CHECK(report.find("\"api\":\"kernel32.dll!SetFilePointerEx\",\"calls\":3,\"fast_calls\":1,")!=std::string::npos);
}


template<class F> void fault(F&& f,wr::FaultKind kind){bool caught=false;try{f();}catch(const wr::GuestFault& e){caught=true;CHECK(e.kind==kind);}CHECK(caught);}
}
void test_callback_fault_retry() {
    enum Mode : wr::U32 { read, write, decline, redirect, move_stack, move_frame, nested, execute };
    constexpr wr::U32 entry=0x401000, api_return=0x401004, callback=0x401010;
    constexpr wr::U32 handler=0x401020, frame_handler=0x401030;
    constexpr wr::U32 page=0x402000, target=page+0x100, value=0x12345678;
    constexpr wr::U32 thunk=0x403100, test_mode=0x403104, handler_count=0x403108;
    const auto guest_step=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
        const auto mode=memory.load(test_mode,32);
        switch(cpu.eip) {
        case entry:
            if(mode==decline) {
                wr::push(cpu,memory,frame_handler);
                wr::push(cpu,memory,memory.load(cpu.fs_base,32));
                memory.store(cpu.fs_base,cpu.r[wr::ESP],32);
            }
            wr::push(cpu,memory,api_return);
            cpu.eip=memory.load(thunk,32);
            return true;
        case api_return:
            cpu.eip=wr::pop(cpu,memory);
            return true;
        case callback:
            CHECK(cpu.callback_depth==1);
            if(mode==write)memory.store(target,value,32);
            else if(mode==execute)memory.check(target,1,wr::Memory::Execute);
            cpu.r[wr::EAX]=memory.load(target,32);
            cpu.eip=wr::pop(cpu,memory);
            return true;
        case handler: {
            CHECK(cpu.callback_depth==2);
            memory.store(handler_count,memory.load(handler_count,32)+1,32);
            const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
            const auto record=memory.load(pointers,32);
            const auto context=memory.load(pointers+4,32);
            CHECK(memory.load(record,32)==0xc0000005u);
            CHECK(memory.load(record+12,32)==callback && memory.load(record+16,32)==2);
            CHECK(memory.load(record+20,32)==(mode==write?1u:0u) && memory.load(record+24,32)==target);
            CHECK(memory.load(context+184,32)==callback);
            if(mode==nested)(void)memory.load(target,32);
            if(mode==redirect)memory.store(context+184,api_return,32);
            if(mode==move_stack)memory.store(context+196,memory.load(context+196,32)+4,32);
            if(mode==move_frame)memory.store(context+180,memory.load(context+180,32)+4,32);
            if(mode==read || mode==write)memory.protect(page,4096,wr::Memory::Read|wr::Memory::Write);
            cpu.r[wr::EAX]=mode==decline?0u:0xffffffffu;
            cpu.eip=wr::pop(cpu,memory);
            cpu.r[wr::ESP]+=4;
            return true;
        }
        case frame_handler:
            throw std::logic_error("a callback instruction fault dispatched a frame handler");
        }
        return false;
    };

    for(const Mode mode : {read,write,decline,redirect,move_stack,move_frame,nested,execute}) {
        wr::Process process(guest_step);
        process.load(image());
        const auto teb=process.cpu.fs_base;
        process.register_api("fixture.dll","InvokeCallback",0,[=](wr::Process& guest) {
            const auto esp=guest.cpu.r[wr::ESP];
            const auto result=guest.callback(callback,{});
            CHECK(guest.cpu.r[wr::ESP]==esp && guest.cpu.fs_base==teb);
            CHECK(guest.cpu.callback_depth==0 && guest.cpu.thread_id==1);
            return result;
        });
        process.memory.store(thunk,process.resolve("fixture.dll","InvokeCallback"),32);
        process.memory.store(test_mode,mode,32);
        process.memory.store(target,mode==write?0u:value,32);
        process.memory.protect(page,4096,0);
        CHECK(call(process,"AddVectoredExceptionHandler",{1,handler}));
        try {
            CHECK(process.run()==value);
            CHECK(mode==read || mode==write);
        } catch(const wr::GuestFault& fault) {
            CHECK(mode!=read && mode!=write);
            if(mode==redirect || mode==move_stack || mode==move_frame) {
                CHECK(fault.kind==wr::FaultKind::unsupported);
                CHECK(std::string_view(fault.what()).find("must retry at the original instruction")!=std::string_view::npos);
            } else {
                CHECK(fault.kind==wr::FaultKind::memory && fault.address==target);
                CHECK(fault.memory_access==(mode==execute?wr::Memory::Execute:wr::Memory::Read));
            }
        }
        CHECK(process.memory.load(handler_count,32)==(mode==execute?0u:1u));
        CHECK(process.cpu.callback_depth==0);
    }
}

int main(){
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    // MSVC/UCRT offers a thread-local handler; the MinGW CRT exposes the
    // process-wide form. This single-fixture executable aborts on either path.
#if defined(_MSC_VER)
    _set_thread_local_invalid_parameter_handler(
#else
    _set_invalid_parameter_handler(
#endif
    [](const wchar_t*,const wchar_t*,const wchar_t*,unsigned,uintptr_t){
        std::cerr<<"CRT rejected a native argument in process fixture\n";std::abort();
    });
#endif
try{
    std::cerr<<"process fixture started\n";
    {
        const wr::Process runtime([](wr::Cpu&, wr::Memory&, std::uint64_t&) { return false; });
        for (const auto& [key, entry] : runtime.registered_bridge_imports()) {
            const auto separator = key.find('!');
            const auto dll = key.substr(0, separator);
            const auto name = key.substr(separator + 1);
            const auto actual = wr::bridge_import(dll, name);
            CHECK(actual.support == runtime.import_support(dll, name));
            CHECK(actual.signature == runtime.import_stack_signature(dll, name));
            const auto method = name.find("::");
            if (method != std::string::npos) {
                const auto interface_name = name.substr(0, method);
                CHECK(wr::has_bridge_com_registration(name) == runtime.has_com_registration(name));
                CHECK(wr::has_bridge_com_registration(interface_name) == runtime.has_com_registration(interface_name));
            }
        }
        CHECK(wr::bridge_import("KERNEL32.DLL", "GetLastError").support == wr::ImportSupport::function);
        CHECK(wr::bridge_import("KERNEL32.DLL", "getlasterror").support == wr::ImportSupport::missing);
        CHECK(!wr::has_bridge_com_registration("IUnknown::NotARealMethod"));
    }
#ifdef _WIN32
    for(bool play:{false,true}) {
        wr::ProcessOptions options;
        options.play_mode=play;
        wr::Process graphics(step,options);
        graphics.load(image());
        const auto scratch=graphics.allocate_bytes(4096);
        const auto result=call(graphics,"d3d11.dll!D3D11CreateDevice",
            {0,D3D_DRIVER_TYPE_WARP,0,0,0,0,D3D11_SDK_VERSION,scratch,0,scratch+4});
        if(result==wr::U32(E_NOINTERFACE) || result==wr::U32(DXGI_ERROR_UNSUPPORTED)) {
            std::cerr<<"D3D11 WARP is unavailable\n";
            break;
        }
        CHECK(result==0);
        const auto device=graphics.memory.load(scratch,32),context=graphics.memory.load(scratch+4,32);
        const auto method=[&]<typename... Words>(wr::U32 object,unsigned slot,Words... words) {
            const std::array<wr::U32,sizeof...(words)+1> args{object,wr::U32(words)...};
            const auto table=graphics.memory.load(object,32);
            return graphics.callback(graphics.memory.load(table+4*slot,32),args);
        };
        constexpr unsigned size=256;
        const auto desc=scratch+32,mapping=scratch+128,buffer_out=scratch+16;
        const auto make_buffer=[&](D3D11_USAGE usage,wr::U32 bind,wr::U32 access) {
            const std::array<wr::U32,6> fields{size,wr::U32(usage),bind,access,0,0};
            for(unsigned i=0;i<fields.size();++i)graphics.memory.store(desc+4*i,fields[i],32);
            CHECK(method(device,3,desc,0,buffer_out)==0);
            return graphics.memory.load(buffer_out,32);
        };
        const auto dynamic=make_buffer(D3D11_USAGE_DYNAMIC,D3D11_BIND_VERTEX_BUFFER,D3D11_CPU_ACCESS_WRITE);
        const auto staging=make_buffer(D3D11_USAGE_STAGING,0,D3D11_CPU_ACCESS_READ);
        std::array<std::uint8_t,size> expected{},actual{};
        for(unsigned i=0;i<size;++i)expected[i]=std::uint8_t(i*29u+7u);
        CHECK(method(context,14,dynamic,0,D3D11_MAP_WRITE_DISCARD,0,mapping)==0);
        graphics.memory.copy_in(graphics.memory.load(mapping,32),expected);
        method(context,15,dynamic,0);
        method(context,47,staging,dynamic);
        CHECK(method(context,14,staging,0,D3D11_MAP_READ,0,mapping)==0);
        const auto view=graphics.memory.load(mapping,32);
        graphics.memory.copy_out(view,actual);
        CHECK(actual==expected);
        if(!play)fault([&]{graphics.memory.store(view,0,8);},wr::FaultKind::memory);
        method(context,15,staging,0);
        for(auto handle:{staging,dynamic,context,device})method(handle,2);
        std::cerr<<"D3D11 WARP transfer matched all bytes in "<<(play?"play":"checked")<<" mode\n";
    }
#endif
    CHECK(wr::sha256({})=="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::string abc="abc";CHECK(wr::sha256(std::span(reinterpret_cast<const std::uint8_t*>(abc.data()),abc.size()))=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    std::vector<std::uint8_t> million(1000000,'a');CHECK(wr::sha256(million)=="cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    test_indirect_site_trace();
    test_callback_lock_handoff();
    test_callback_fault_retry();
    {
        wr::Process startup(step);
        startup.load(image());
        const auto output=startup.allocate_bytes(160);
        startup.memory.fill(output,160,0xa5);
        startup.set_error(123);
        call(startup,"GetStartupInfoA",{output});
        call(startup,"GetStartupInfoW",{output+80});
        CHECK(startup.last_error==123);
        CHECK(startup.memory.load(output,32)==68);
        CHECK(startup.memory.load(output+68,32)==0xa5a5a5a5u);
        CHECK(startup.memory.load(output+148,32)==0xa5a5a5a5u);
        for(wr::U32 offset=0;offset<68;offset+=4)
            CHECK(startup.memory.load(output+offset,32)==startup.memory.load(output+80+offset,32));
        CHECK(startup.memory.load(output+56,32)==call(startup,"GetStdHandle",{0xfffffff6u}));
        CHECK(startup.memory.load(output+60,32)==call(startup,"GetStdHandle",{0xfffffff5u}));
        CHECK(startup.memory.load(output+64,32)==call(startup,"GetStdHandle",{0xfffffff4u}));
        startup.set_error(123);
        CHECK(call(startup,"IsValidCodePage",{1252})==1);
        CHECK(call(startup,"IsValidCodePage",{437})==1);
        CHECK(call(startup,"IsValidCodePage",{0})==0);
        CHECK(call(startup,"IsValidCodePage",{0xffffffffu})==0);
        CHECK(startup.last_error==123);
    }
    {
        constexpr wr::U32 fls_cleanup = 0x401020, recorded = 0x402100;
        const auto fls_step=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t& budget) {
            if (cpu.eip != fls_cleanup) return step(cpu,memory,budget);
            memory.store(recorded,memory.load(cpu.r[wr::ESP]+4,32),32);
            cpu.eip=wr::pop(cpu,memory);
            cpu.r[wr::ESP]+=4;
            return true;
        };
        wr::Process with_fls(fls_step);
        with_fls.load(image());
        const auto slot=call(with_fls,"FlsAlloc",{fls_cleanup});
        CHECK(slot==1);
        CHECK(call(with_fls,"FlsGetValue",{slot})==0 && with_fls.last_error==87);
        CHECK(call(with_fls,"FlsSetValue",{slot,0x12345678})==1);
        CHECK(call(with_fls,"FlsGetValue",{slot})==0x12345678 && with_fls.last_error==0);
        {
            const auto path=std::filesystem::temp_directory_path()/("w2w-fls-"+
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            const auto malformed=std::filesystem::path(path.string()+".malformed");
            const auto second=call(with_fls,"FlsAlloc",{0});
            CHECK(second==2 && call(with_fls,"FlsSetValue",{second,0xabcd1234})==1);
            const auto error_handle=call(with_fls,"GetStdHandle",{0xfffffff4u});
            const auto error_type=call(with_fls,"GetFileType",{error_handle});
            CHECK(call(with_fls,"SetStdHandle",{0xfffffff5u,error_handle})==1);
            const auto lock=with_fls.allocate_bytes(24);
            call(with_fls,"InitializeCriticalSection",{lock});
            call(with_fls,"EnterCriticalSection",{lock});
            with_fls.save_snapshot(path);
            std::ifstream file(path,std::ios::binary);
            std::string blob(std::istreambuf_iterator<char>{file},{});
            file.close();
            CHECK(blob.starts_with("W2WPROC8"));
            constexpr wr::U32 saved_value=0xabcd1234;
            const std::string bytes(reinterpret_cast<const char*>(&saved_value),sizeof(saved_value));
            const auto value_position=blob.find(bytes);
            CHECK(value_position>=sizeof(wr::U32) && value_position<blob.find("W2WSNAP1"));
            blob.replace(value_position-sizeof(wr::U32),sizeof(wr::U32),sizeof(wr::U32),'\0');
            const auto crc=wr::crc32(0,std::span(reinterpret_cast<const std::uint8_t*>(blob.data()),blob.size()-sizeof(wr::U32)));
            blob.replace(blob.size()-sizeof(crc),sizeof(crc),reinterpret_cast<const char*>(&crc),sizeof(crc));
            { std::ofstream out(malformed,std::ios::binary); out.write(blob.data(),std::streamsize(blob.size())); }

            wr::Process restored(fls_step);
            restored.load(image());
            CHECK(call(restored,"FlsAlloc",{0})==1 && call(restored,"FlsSetValue",{1,0x756})==1);
            bool rejected=false;
            try {
                restored.load_snapshot(malformed);
            } catch (const std::runtime_error& error) {
                rejected=std::string_view(error.what()).find("invalid fiber-local storage")!=std::string_view::npos;
            }
            CHECK(rejected && call(restored,"FlsGetValue",{1})==0x756);
            restored.load_snapshot(path);
            CHECK(call(restored,"FlsGetValue",{slot})==0x12345678);
            CHECK(call(restored,"FlsGetValue",{second})==saved_value);
            CHECK(call(restored,"GetStdHandle",{0xfffffff5u})==error_handle);
            CHECK(call(restored,"GetFileType",{error_handle})==error_type);
            CHECK(call(restored,"TryEnterCriticalSection",{lock})==1);
            CHECK(restored.memory.load(lock+8,32)==2);
            call(restored,"LeaveCriticalSection",{lock});
            call(restored,"LeaveCriticalSection",{lock});
            call(restored,"DeleteCriticalSection",{lock});
            call(with_fls,"LeaveCriticalSection",{lock});
            call(with_fls,"DeleteCriticalSection",{lock});
            CHECK(call(restored,"FlsAlloc",{0})==3);
            CHECK(call(restored,"FlsFree",{slot})==1 && restored.memory.load(recorded,32)==0x12345678);
            CHECK(call(restored,"FlsAlloc",{0})==slot);
            CHECK(call(with_fls,"FlsFree",{second})==1);
            std::filesystem::remove(malformed);
            std::filesystem::remove(path);
        }
        CHECK(call(with_fls,"FlsFree",{slot})==1);
        CHECK(with_fls.memory.load(recorded,32)==0x12345678);
        CHECK(call(with_fls,"FlsGetValue",{slot})==0 && with_fls.last_error==0);
        CHECK(call(with_fls,"FlsFree",{slot})==0 && with_fls.last_error==87);
        CHECK(call(with_fls,"FlsAlloc",{0})==slot);
        CHECK(call(with_fls,"FlsSetValue",{4080,1})==0 && with_fls.last_error==87);
        CHECK(call(with_fls,"FlsFree",{slot})==1);
    }
    {
        constexpr wr::U32 handler=0x401040, continuing=0x401060, landing=0x401080;
        constexpr wr::U32 recorded=0x402100, thunk=0x402150, deferred_target=0xfedc9876;
        auto fixture=image();
        fixture.imports.push_back({"kernel32.dll","RaiseException",thunk,{}});
        const auto vectored_step=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
            switch(cpu.eip) {
            case 0x401000:
                cpu.fp.put16(0,0x077f);
                cpu.fp.put16(2,0x3800);
                cpu.fp.bytes[4]=0x80;
                cpu.fp.put64(32,0x8000000000000000ull);
                cpu.fp.put16(40,0x3fff);
                cpu.fp.put32(24,0x3f80);
                cpu.fp.put32(272,0x89abcdef);
                for (const auto value : {0u,0u,0u,0xe1234567u,0x401020u}) wr::push(cpu,memory,value);
                cpu.eip=memory.load(thunk,32);
                return true;
            case handler: {
                const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
                CHECK(memory.load(memory.load(pointers,32),32)==0xe1234567u);
                const auto context=memory.load(pointers+4,32);
                CHECK(memory.load(context,32)==0x0001002fu);
                CHECK(memory.load(context+28,32)==0x077f && memory.load(context+36,32)==0x3fff);
                CHECK(memory.load(context+60,32)==0x80000000u && memory.load(context+476,32)==0x89abcdefu);
                memory.store(context+28,0x0b7f,32); // Legacy x87 view.
                memory.store(context+204,0x0f7f,16);
                memory.store(context+240,0xc0000000u,32);
                memory.store(context+228,0x5f80,32);
                memory.store(recorded,1,32);
                memory.store(context+176,0xaabbccddu,32);
                memory.store(context+172,0x11223344u,32);
                memory.store(context+184,landing,32);
                memory.store(context+192,memory.load(context+192,32)|wr::CF,32);
                cpu.r[wr::EAX]=0xffffffffu;
                cpu.eip=wr::pop(cpu,memory);
                cpu.r[wr::ESP]+=4;
                return true;
            }
            case continuing: {
                const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
                const auto context=memory.load(pointers+4,32);
                CHECK(memory.load(context+176,32)==0xaabbccddu && memory.load(recorded,32)==1);
                CHECK(memory.load(context+228,32)==0x5f80);
                memory.store(context+476,0x1234abcd,32);
                memory.store(recorded,2,32);
                cpu.r[wr::EAX]=0;
                cpu.eip=wr::pop(cpu,memory);
                cpu.r[wr::ESP]+=4;
                return true;
            }
            case landing:
                CHECK(cpu.r[wr::EAX]==0xaabbccddu && cpu.r[wr::ECX]==0x11223344u && (cpu.flags&wr::CF));
                CHECK(memory.load(recorded,32)==2);
                CHECK(cpu.fp.get16(0)==0x0f7f && cpu.fp.get16(2)==0x3800 && cpu.fp.bytes[4]==0x80);
                CHECK(cpu.fp.get64(32)==0xc000000000000000ull && cpu.fp.get16(40)==0x3fff);
                CHECK(cpu.fp.get32(24)==0x5f80 && cpu.fp.get32(272)==0x1234abcdu);
                cpu.r[wr::EAX]=0;
                cpu.eip=wr::pop(cpu,memory);
                return true;
            default:
                return false;
            }
        };
        wr::Process vectored(vectored_step);
        vectored.load(fixture);
        const auto removed=call(vectored,"AddVectoredExceptionHandler",{1,0x401020});
        CHECK(removed && call(vectored,"RemoveVectoredExceptionHandler",{removed})==1);
        CHECK(call(vectored,"RemoveVectoredExceptionHandler",{removed})==0);
        const auto first=call(vectored,"AddVectoredExceptionHandler",{0,handler});
        const auto last=call(vectored,"AddVectoredExceptionHandler",{0,deferred_target});
        const auto continuation=call(vectored,"AddVectoredContinueHandler",{0,continuing});
        CHECK(first && last && continuation);
        const auto checkpoint=std::filesystem::temp_directory_path()/("w2w-vectored-"+
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        const auto invalid=std::filesystem::path(checkpoint.string()+".malformed");
        vectored.save_snapshot(checkpoint);
        std::ifstream snapshot(checkpoint,std::ios::binary);
        std::string blob(std::istreambuf_iterator<char>{snapshot},{});
        snapshot.close();
        CHECK(blob.starts_with("W2WPROC9"));
        const std::string needle(reinterpret_cast<const char*>(&deferred_target),sizeof(deferred_target));
        const auto position=blob.find(needle);
        CHECK(position>=sizeof(last) && position<blob.find("W2WSNAP1"));
        blob.replace(position-sizeof(last),sizeof(first),reinterpret_cast<const char*>(&first),sizeof(first));
        const auto checksum=wr::crc32(0,std::span(reinterpret_cast<const std::uint8_t*>(blob.data()),blob.size()-sizeof(wr::U32)));
        blob.replace(blob.size()-sizeof(checksum),sizeof(checksum),reinterpret_cast<const char*>(&checksum),sizeof(checksum));
        {std::ofstream output(invalid,std::ios::binary);output.write(blob.data(),std::streamsize(blob.size()));}

        wr::Process restored(vectored_step);
        restored.load(fixture);
        const auto extra=call(restored,"AddVectoredContinueHandler",{1,0x401020});
        CHECK(extra);
        bool rejected=false;
        try {
            restored.load_snapshot(invalid);
        } catch (const std::runtime_error& error) {
            rejected=std::string_view(error.what()).find("invalid vectored handler")!=std::string_view::npos;
        }
        CHECK(rejected && restored.memory.load(recorded,32)==0);
        CHECK(call(restored,"RemoveVectoredContinueHandler",{extra})==1);
        restored.load_snapshot(checkpoint);
        CHECK(call(restored,"RemoveVectoredContinueHandler",{last})==0);
        CHECK(call(restored,"RemoveVectoredExceptionHandler",{last})==1);
        const auto allocated=call(restored,"AddVectoredExceptionHandler",{0,deferred_target});
        CHECK(allocated==continuation+16);
        CHECK(call(restored,"RemoveVectoredExceptionHandler",{allocated})==1);
        CHECK(restored.run()==0);
        CHECK(vectored.run()==0);
        std::filesystem::remove(invalid);
        std::filesystem::remove(checkpoint);
    }
    {
        constexpr wr::U32 target=0x402100, handler=0x401040, faulting=0x401000;
        for (const bool handled : {true,false}) {
            const auto dispatch=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
                if (cpu.eip==faulting) {
                    CHECK(memory.load(target,32)==0x12345678u);
                    cpu.r[wr::EAX]=0;
                } else if (cpu.eip==handler) {
                    const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
                    const auto record=memory.load(pointers,32);
                    CHECK(memory.load(record,32)==0xc0000005u);
                    CHECK(memory.load(record+12,32)==faulting && memory.load(record+16,32)==2);
                    CHECK(memory.load(record+20,32)==0 && memory.load(record+24,32)==target);
                    const bool resume=memory.load(0x403100,32)!=0;
                    if (resume) {
                        memory.protect(0x402000,4096,wr::Memory::Read|wr::Memory::Write);
                        memory.store(target,0x12345678u,32);
                    }
                    cpu.r[wr::EAX]=resume?0xffffffffu:0u;
                    cpu.eip=wr::pop(cpu,memory);
                    cpu.r[wr::ESP]+=4;
                    return true;
                } else return false;
                cpu.eip=wr::pop(cpu,memory);
                return true;
            };
            wr::Process guest(dispatch);
            guest.load(image());
            CHECK(call(guest,"AddVectoredExceptionHandler",{1,handler}));
            guest.memory.store(0x403100,wr::U32(handled),32);
            guest.memory.protect(0x402000,4096,0);
            bool original_fault=false;
            try {
                CHECK(guest.run()==0);
            } catch (const wr::GuestFault& error) {
                CHECK(error.kind==wr::FaultKind::memory && error.address==target);
                original_fault=true;
            }
            CHECK(original_fault==!handled);
        }
    }
    {
        constexpr wr::U32 denied=0x402100, handler=0x401040, alternate=0x401060;
        const auto dispatch=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
            switch(cpu.eip) {
            case 0x401000:
                cpu.eip=denied;
                return true;
            case handler: {
                const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
                const auto record=memory.load(pointers,32), context=memory.load(pointers+4,32);
                CHECK(memory.load(record,32)==0xc0000005u && memory.load(record+16,32)==2);
                CHECK(memory.load(record+12,32)==denied && memory.load(record+24,32)==denied);
                CHECK(memory.load(record+20,32)==8 && memory.load(context+184,32)==denied);
                memory.store(context+184,alternate,32);
                cpu.r[wr::EAX]=0xffffffffu;
                cpu.eip=wr::pop(cpu,memory);
                cpu.r[wr::ESP]+=4;
                return true;
            }
            case alternate:
                cpu.r[wr::EAX]=42;
                cpu.eip=wr::pop(cpu,memory);
                return true;
            default:
                return false;
            }
        };
        for (const bool mt : {false,true}) {
            wr::ProcessOptions options;
            options.multithreaded=mt;
            wr::Process guest(dispatch,options);
            guest.load(image());
            CHECK(call(guest,"AddVectoredExceptionHandler",{1,handler}));
            CHECK(guest.run()==42);
        }
    }
    {
        constexpr wr::U32 division=0x401000, handler=0x401040;
        const auto translated_handler=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
            if (cpu.eip!=handler) return false;
            const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
            const auto record=memory.load(pointers,32), context=memory.load(pointers+4,32);
            const auto edx=memory.load(context+168,32), ecx=memory.load(context+172,32);
            CHECK((edx==0 && ecx==0) || (edx==1 && ecx==1));
            CHECK(memory.load(context+176,32)==10 && memory.load(context+184,32)==division);
            CHECK(memory.load(record,32)==(ecx?0xc0000095u:0xc0000094u));
            CHECK(memory.load(record+12,32)==division && memory.load(record+16,32)==0);
            memory.store(context+168,0,32);
            memory.store(context+172,2,32);
            cpu.r[wr::EAX]=0xffffffffu;
            cpu.eip=wr::pop(cpu,memory);
            cpu.r[wr::ESP]+=4;
            return true;
        };
        auto fixture=image();
        const std::uint8_t instructions[]={0xf7,0xf1,0xc3}; // div ecx; ret
        const auto offset=fixture.offset(division,sizeof(instructions));
        CHECK(offset);
        std::copy(std::begin(instructions),std::end(instructions),fixture.bytes.begin()+*offset);
        for (const bool mt : {false,true}) {
            wr::ProcessOptions opts;
            opts.multithreaded=mt;
            opts.fallback_interpreter=true;
            for (const wr::U32 divisor : {0u,1u}) {
                wr::Process guest(translated_handler,opts);
                guest.load(fixture);
                CHECK(call(guest,"AddVectoredExceptionHandler",{1,handler}));
                guest.cpu.r[wr::EAX]=10;
                guest.cpu.r[wr::EDX]=divisor;
                guest.cpu.r[wr::ECX]=divisor;
                CHECK(guest.run()==5);
            }
        }
    }
#if defined(_MSC_VER) && defined(_WIN32)
    {
        constexpr wr::U32 division=0x401000, handler=0x401040;
        const auto translated_handler=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
            if (cpu.eip!=handler)return false;
            const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
            const auto record=memory.load(pointers,32),context=memory.load(pointers+4,32);
            CHECK(memory.load(record,32)==0xc00002b5u && memory.load(record+16,32)==2);
            CHECK(memory.load(record+12,32)==division && memory.load(context+184,32)==division);
            CHECK(memory.load(record+20,32)==0 && memory.load(record+24,32)==0x1d84u);
            CHECK(memory.load(context+228,32)==0x1d84u);
            CHECK(memory.load(context+364,32)==0x3f800000 && memory.load(context+380,32)==0);
            memory.store(context+228,0x1f80,32);
            memory.store(context+380,0x40000000,32);
            cpu.r[wr::EAX]=0xffffffffu;
            cpu.eip=wr::pop(cpu,memory);
            cpu.r[wr::ESP]+=4;
            return true;
        };
        auto fixture=image();
        const std::uint8_t instructions[]={0xf3,0x0f,0x5e,0xc1,0xc3}; // divss xmm0,xmm1; ret
        const auto offset=fixture.offset(division,sizeof(instructions));
        CHECK(offset);
        std::copy(std::begin(instructions),std::end(instructions),fixture.bytes.begin()+*offset);
        for (const bool mt : {false,true}) {
            wr::ProcessOptions opts;
            opts.multithreaded=mt;
            opts.fallback_interpreter=true;
            wr::Process guest(translated_handler,opts);
            guest.load(fixture);
            CHECK(call(guest,"AddVectoredExceptionHandler",{1,handler}));
            guest.cpu.r[wr::EAX]=42;
            guest.cpu.fp.put32(160,0x3f800000);
            guest.cpu.fp.put32(176,0);
            guest.cpu.fp.put32(24,0x1d80);
            CHECK(guest.run()==42);
            CHECK(guest.cpu.fp.get32(160)==0x3f000000 && guest.cpu.fp.get32(24)==0x1f80);
        }
    }
#endif
    {
        constexpr wr::U32 divide_pc=0x401004, waiter=0x401008, handler=0x401040;
        const auto translated_handler=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
            if (cpu.eip!=handler)return false;
            const auto pointers=memory.load(cpu.r[wr::ESP]+4,32);
            const auto record=memory.load(pointers,32),context=memory.load(pointers+4,32);
            CHECK(memory.load(record,32)==0xc000008eu && memory.load(record+16,32)==1);
            CHECK(memory.load(record+12,32)==waiter && memory.load(record+20,32)==0);
            CHECK(memory.load(context+184,32)==waiter && memory.load(context+40,32)==divide_pc);
            const auto status=memory.load(context+206,16);
            CHECK(status==0xb084u || status==0xb886u);
            CHECK(memory.load(context+176,32)==status);
            memory.store(context+206,status&0x3800u,16);
            cpu.r[wr::EAX]=0xffffffffu;
            cpu.eip=wr::pop(cpu,memory);
            cpu.r[wr::ESP]+=4;
            return true;
        };
        auto fixture=image();
        // fld1; fldz; fdivp; fnstsw ax; fwait; ret
        const std::uint8_t instructions[]={0xd9,0xe8,0xd9,0xee,0xde,0xf9,0xdf,0xe0,0x9b,0xc3};
        const auto offset=fixture.offset(fixture.entry,sizeof(instructions));
        CHECK(offset);
        std::copy(std::begin(instructions),std::end(instructions),fixture.bytes.begin()+*offset);
        for (const bool mt : {false,true}) {
            wr::ProcessOptions opts;
            opts.multithreaded=mt;
            opts.fallback_interpreter=true;
            wr::Process guest(translated_handler,opts);
            guest.load(fixture);
            CHECK(call(guest,"AddVectoredExceptionHandler",{1,handler}));
            guest.cpu.r[wr::EAX]=0;
            guest.cpu.fp.put16(0,0x037b);
            CHECK(guest.run()==0xb084u);
            CHECK(guest.cpu.fp.get16(2)==0x3000 && guest.cpu.fp.bytes[4]==0xc0);

            // Win32 selects zero-divide when denormal and zero-divide are both pending.
            auto seeded=fixture;
            seeded.entry=waiter;
            wr::Process multiple(translated_handler,opts);
            multiple.load(seeded);
            CHECK(call(multiple,"AddVectoredExceptionHandler",{1,handler}));
            multiple.cpu.r[wr::EAX]=0xb886u;
            multiple.cpu.fp.put16(0,0x0379);
            multiple.cpu.fp.put16(2,0xb886);
            multiple.cpu.fp.put64(8,divide_pc);
            CHECK(multiple.run()==0xb886u && multiple.cpu.fp.get16(2)==0x3800u);
        }
    }
    {
        const auto branch=[](wr::Cpu& cpu,wr::Memory&,std::uint64_t&) {
            if(cpu.eip!=0x401000)return false;
            cpu.eip=0x401020;
            return true;
        };
        wr::Process main(branch);
        main.load(image());
        bool caught=false;
        try {
            main.run();
        } catch(const wr::GuestFault& e) {
            caught=true;
            CHECK(e.kind==wr::FaultKind::untranslated && e.address==0x401020);
            CHECK(e.previous_guest_pc==0x401000 && !e.callback_entry);
        }
        CHECK(caught);

        wr::Process worker([](wr::Cpu& cpu,wr::Memory&,std::uint64_t&) {
            if(cpu.eip==0x401000)return true; // Keep the main thread runnable.
            if(cpu.eip!=0x401010)return false;
            cpu.eip=0x401020;
            return true;
        });
        worker.load(image());
        CHECK(worker.create_guest_thread(0x401010,0,0,false,0));
        caught=false;
        try {
            worker.run();
        } catch(const wr::GuestFault& e) {
            caught=true;
            CHECK(e.kind==wr::FaultKind::untranslated && e.address==0x401020);
            CHECK(e.previous_guest_pc==0x401010 && !e.callback_entry);
            CHECK(e.thread_id!=0 && e.thread_id!=worker.current_guest_thread_id());
            CHECK(worker.cpu.eip==0x401000);
        }
        CHECK(caught);

        wr::Process after_api([](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
            if(cpu.eip!=0x401000)return false;
            wr::push(cpu,memory,0x401020);
            cpu.eip=memory.load(0x402000,32);
            return true;
        });
        after_api.load(image());
        after_api.register_api("test.dll","Noop",0,[](auto&){return 0u;});
        after_api.memory.store(0x402000,after_api.resolve("test.dll","Noop"),32);
        caught=false;
        try {
            after_api.run();
        } catch(const wr::GuestFault& e) {
            caught=true;
            CHECK(e.kind==wr::FaultKind::untranslated && e.address==0x401020);
            CHECK(!e.previous_guest_pc && !e.callback_entry);
            CHECK(after_api.recent_transfers.back().completed);
        }
        CHECK(caught);

        wr::Process callback(branch);
        callback.load(image());
        caught=false;
        try {
            callback.callback(0x401020,{});
        } catch(const wr::GuestFault& e) {
            caught=true;
            CHECK(e.kind==wr::FaultKind::untranslated && e.address==0x401020);
            CHECK(!e.previous_guest_pc && e.callback_entry==0x401020);
            CHECK(e.callback_depth==1);
        }
        CHECK(caught);
    }
    {
        wr::Process crt_search(step);
        crt_search.load(image());
        const auto abc = crt_search.put_string("xabababa");
        const auto aba = crt_search.put_string("aba");
        const auto empty = crt_search.put_string("");
        const auto missing = crt_search.put_string("z");
        CHECK(call(crt_search, "msvcr80.dll!strstr", {abc, aba}) == abc + 1);
        CHECK(call(crt_search, "msvcr80.dll!strstr", {abc, empty}) == abc);
        CHECK(call(crt_search, "msvcr80.dll!strstr", {abc, missing}) == 0);
        const auto high_byte = crt_search.put_string("\x80");
        const auto haystack = crt_search.put_string("ab\x80z");
        const auto choices = crt_search.put_string("z\x80");
        CHECK(call(crt_search, "msvcr80.dll!strpbrk", {haystack, choices}) == haystack + 2);
        CHECK(call(crt_search, "msvcr80.dll!strpbrk", {abc, high_byte}) == 0);
        CHECK(call(crt_search, "msvcr80.dll!strpbrk", {abc, empty}) == 0);

        const auto wide_text = crt_search.put_wstring(u"x\U0001f602x\U0001f602");
        const auto wide_needle = crt_search.put_wstring(u"\U0001f602");
        const auto wide_empty = crt_search.put_wstring(u"");
        CHECK(call(crt_search, "msvcr80.dll!wcsstr", {wide_text, wide_needle}) == wide_text + 2);
        CHECK(call(crt_search, "msvcr80.dll!wcsstr", {wide_text, wide_empty}) == wide_text);
        const auto wide_missing = crt_search.put_wstring(u"z");
        CHECK(call(crt_search, "msvcr80.dll!wcsstr", {wide_text, wide_missing}) == 0);

        CHECK(call(crt_search, "msvcr80.dll!abs", {0xfffffff9u}) == 7);
        CHECK(call(crt_search, "msvcr80.dll!abs", {0x80000000u}) == 0x80000000u);
        CHECK(call(crt_search, "msvcr80.dll!_finite", {0, 0x80000000u}) == 1);
        CHECK(call(crt_search, "msvcr80.dll!_finite", {1, 0}) == 1);
        CHECK(call(crt_search, "msvcr80.dll!_finite", {0, 0xfff00000u}) == 0);
        CHECK(call(crt_search, "msvcr80.dll!_finite", {0, 0x7ff80000u}) == 0);
        CHECK(call(crt_search, "msvcr80.dll!_isnan", {0, 0x7ff00000u}) == 0);
        CHECK(call(crt_search, "msvcr80.dll!_isnan", {1, 0xfff00000u}) == 1);
        CHECK(call(crt_search, "msvcr80.dll!_isnan", {0, 0x7ff80000u}) == 1);
    }
    {
        wr::Process invalid(step);
        invalid.load(image());
        CHECK(call(invalid,"msvcr80.dll!strtol",{invalid.put_string("1"),0,1})==0);
        CHECK(invalid.exited() && invalid.run()==0xc000000du);
    }
    {
        wr::Process watson(step);
        watson.load(image());
        CHECK(call(watson,"msvcr80.dll!_invoke_watson",{0,0,0,0,0})==0);
        CHECK(watson.exited() && watson.run()==0xc000000du);
    }
    {
        wr::Process aligned(step);
        aligned.load(image());
        const auto pointer=call(aligned,"msvcr80.dll!_aligned_malloc",{32,64});
        const auto error=call(aligned,"msvcr80.dll!_errno");
        CHECK(pointer && !(pointer & 63u));
        aligned.memory.store(pointer,0x12345678u,32);
        CHECK(call(aligned,"msvcr80.dll!_aligned_realloc",{pointer,0xfffffff0u,64})==0);
        CHECK(aligned.memory.load(pointer,32)==0x12345678u);
        CHECK(aligned.memory.load(error,32)==12);
        CHECK(call(aligned,"msvcr80.dll!_aligned_recalloc",{pointer,0x80000000u,4,64})==0);
        CHECK(aligned.memory.load(pointer,32)==0x12345678u);
        CHECK(aligned.memory.load(error,32)==12);
        CHECK(call(aligned,"msvcr80.dll!_aligned_free",{pointer})==0);
        fault([&]{(void)aligned.memory.load(pointer,8);},wr::FaultKind::memory);
    }
    {
        wr::ProcessOptions options;
        options.play_mode = true;
        wr::Process aligned(step, options);
        aligned.load(image());
        const auto pointer = call(aligned, "msvcr80.dll!_aligned_offset_malloc", {16, 16, 3});
        const auto neighbor = call(aligned, "msvcr80.dll!_aligned_offset_malloc", {16, 16, 3});
        const auto reusable = call(aligned, "msvcr80.dll!_aligned_offset_malloc", {96, 16, 3});
        CHECK(pointer && neighbor && reusable && ((pointer + 3) & 15u) == 0u);
        aligned.memory.fill(pointer, 16, 0x12);
        aligned.memory.fill(neighbor, 16, 0x34);
        aligned.memory.fill(reusable, 96, 0x56);
        CHECK(call(aligned, "msvcr80.dll!_aligned_free", {reusable}) == 0);
        CHECK(call(aligned, "msvcr80.dll!_aligned_offset_recalloc", {pointer, 32, 1, 16, 3}) == pointer);
        CHECK(aligned.memory.load(pointer + 16, 32) == 0);
        const auto grown = call(aligned, "msvcr80.dll!_aligned_offset_recalloc", {pointer, 96, 1, 16, 3});
        CHECK(grown == reusable);
        for (wr::U32 i = 0; i < 96; ++i)
            CHECK(aligned.memory.load(grown + i, 8) == (i < 16 ? 0x12u : 0u));
        CHECK(aligned.memory.load(neighbor, 32) == 0x34343434u);
        CHECK(call(aligned, "msvcr80.dll!_aligned_free", {grown}) == 0);
        CHECK(call(aligned, "msvcr80.dll!_aligned_free", {neighbor}) == 0);
    }
    {
        wr::Process read_only(step);
        read_only.load(image());
        const auto path=read_only.put_string("denied-crt-stream.bin");
        const auto mode=read_only.put_string("wb");
        CHECK(call(read_only,"msvcr80.dll!fopen",{path,mode})==0);
        const auto error=call(read_only,"msvcr80.dll!_errno");
        CHECK(read_only.memory.load(error,32)==13);
        const auto standard=call(read_only,"msvcr80.dll!__iob_func");
        CHECK(standard==read_only.resolve("msvcr80.dll","_iob"));
        CHECK(call(read_only,"msvcr80.dll!freopen",{path,mode,standard+32})==0);
        CHECK(read_only.memory.load(error,32)==13);
        CHECK(read_only.memory.load(standard+32+12,32)==2);
    }
    wr::Process p(step);p.load(image());CHECK(p.cpu.fs_valid);CHECK(p.memory.load(p.cpu.fs_base,32)==0xffffffffu);
    {
        wr::Process input(step);
        input.load(image());
        CHECK(input.report().find("\"buffered_input\"")==std::string::npos);
        auto& profile=input.state().buffered_input_profile.emplace();
        profile.keyboard.record_transitions(0,0,0);
        for(std::int64_t elapsed=0;elapsed<66;++elapsed)
            profile.keyboard.record_transitions(elapsed,1,2);
        using Input=wr::Win32State::BufferedInputCounters;
        profile.keyboard.record_sample({0,Input::Operation::acquire,7,8,0});
        for(std::int64_t elapsed=0;elapsed<514;++elapsed)
            profile.keyboard.record_sample({elapsed,Input::Operation::read,7,8,0});
        const auto report=input.report();
        CHECK(report.find("\"timeline_samples\":515,\"timeline\":[{\"elapsed_ms\":0,\"operation\":\"acquire\"")!=std::string::npos);
        CHECK(report.find("{\"elapsed_ms\":2,\"operation\":\"get_device_data\"")!=std::string::npos);
        CHECK(report.find("{\"elapsed_ms\":1,\"operation\":\"get_device_data\"")==std::string::npos);
        CHECK(report.find("{\"elapsed_ms\":513,\"operation\":\"get_device_data\"")!=std::string::npos);
        CHECK(report.find("\"button_down\":66,\"button_up\":132,\"transition_batches\":66")!=std::string::npos);
        CHECK(report.find("\"recent_transitions\":[{\"elapsed_ms\":2,\"down\":1,\"up\":2}")!=std::string::npos);
        CHECK(report.find("{\"elapsed_ms\":65,\"down\":1,\"up\":2}]")!=std::string::npos);
        CHECK(report.find("{\"elapsed_ms\":1,\"down\":1,\"up\":2}")==std::string::npos);
    }
    {
        wr::Process apcs(apc_step);
        apcs.load(image());
        const auto thread=call(apcs,"GetCurrentThread");
        const auto event=call(apcs,"CreateEventA",{0,0,1,0});
        constexpr wr::U32 callback=0x401000,log=0x402100;
        CHECK(event);
        CHECK(call(apcs,"QueueUserAPC",{callback,0,9})==0 && apcs.last_error==6);
        CHECK(call(apcs,"QueueUserAPC",{callback,thread,1})==1);
        CHECK(call(apcs,"QueueUserAPC",{callback,thread,2})==1);
        CHECK(call(apcs,"SleepEx",{0,0})==0 && apcs.memory.load(log,32)==0);
        CHECK(call(apcs,"WaitForSingleObjectEx",{event,0xffffffffu,1})==0xc0);
        CHECK(apcs.memory.load(log,32)==12);
        CHECK(call(apcs,"WaitForSingleObjectEx",{event,0,1})==0);
        CHECK(call(apcs,"WaitForSingleObjectEx",{event,0,1})==258);
        CHECK(call(apcs,"QueueUserAPC",{callback,thread,3})==1);
        CHECK(call(apcs,"SleepEx",{0xffffffffu,1})==0xc0 && apcs.memory.load(log,32)==123);
        CHECK(call(apcs,"CloseHandle",{event})==1);
    }
    {
        std::ostringstream live;
        struct RestoreClog {
            std::streambuf* old;
            ~RestoreClog(){std::clog.rdbuf(old);}
        } restore{std::clog.rdbuf(live.rdbuf())};
        wr::ProcessOptions options;
        options.diagnostics_ms=10;
        options.trace_apis={"Sleep"};
        wr::Process diagnostics(step,options);
        diagnostics.load(image());
        CHECK(call(diagnostics,"Sleep",{150})==0);
        diagnostics.finish_diagnostics();
        const auto events=live.str();
        const auto report=diagnostics.report();
        CHECK(events.find("\"schema\":\"win2win.diagnostics.v1\"")!=std::string::npos);
        CHECK(events.find("\"active_apis\":[{\"kind\":\"api-active\",\"sequence\":1,\"api\":\"kernel32.dll!Sleep\"")!=std::string::npos);
        CHECK(report.find("\"kind\":\"api-return\",\"sequence\":1,\"api\":\"kernel32.dll!Sleep\"")!=std::string::npos);
        CHECK(report.find("\"active_apis\":[]")!=std::string::npos);
    }
    {
        constexpr wr::U32 main_entry=0x401000,main_after=0x401004,main_done=0x401008,main_after_wait=0x40100c;
        constexpr wr::U32 worker_entry=0x401010,worker_wait=0x401014,worker_done=0x401018;
        constexpr wr::U32 callback_entry=0x401020;
        constexpr wr::U32 hold_api=0x402000,probe_api=0x402004,fast_api=0x402008,sleep_api=0x40201c;
        constexpr wr::U32 ready=0x40200c,holding=0x402010,attempting=0x402014,called=0x402018;
        auto profile_step=[](wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&)->bool {
            switch(cpu.eip) {
            case main_entry:
                if(memory.load(ready,32)) {
                    wr::push(cpu,memory,25);
                    wr::push(cpu,memory,main_after);
                    cpu.eip=memory.load(hold_api,32);
                }
                return true;
            case main_after:
                if(memory.load(called,32)) {
                    wr::push(cpu,memory,25);
                    wr::push(cpu,memory,main_after_wait);
                    cpu.eip=memory.load(sleep_api,32);
                }
                return true;
            case main_after_wait:
                wr::push(cpu,memory,main_done);
                cpu.eip=memory.load(fast_api,32);
                return true;
            case main_done:
                CHECK(cpu.r[wr::EAX]==1);
                cpu.r[wr::EAX]=0;
                cpu.eip=wr::pop(cpu,memory);
                return true;
            case worker_entry:
                memory.store(ready,1,32);
                cpu.eip=worker_wait;
                return true;
            case worker_wait:
                if(memory.load(holding,32)) {
                    wr::push(cpu,memory,worker_done);
                    cpu.eip=memory.load(probe_api,32);
                    memory.store(attempting,1,32);
                }
                return true;
            case worker_done:
                cpu.eip=wr::pop(cpu,memory);
                return true;
            case callback_entry:
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                cpu.r[wr::EAX]=0;
                cpu.eip=wr::pop(cpu,memory);
                return true;
            }
            return false;
        };
        wr::ProcessOptions options;
        options.multithreaded=true;
        options.play_mode=true;
        options.api_lock_stats=true;
        options.profile_boundaries=true;
        options.worker_quantum=256;
        options.instruction_budget=30000000;
        wr::Process profiled(profile_step,options);
        profiled.load(image());
        profiled.register_api("fixture.dll","Hold",1,[=](wr::Process& p) {
            CHECK(p.memory.load(p.cpu.r[wr::ESP]+4u,32)==25);
            p.memory.store(holding,1,32);
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
            while(!p.memory.load(attempting,32)) {
                CHECK(std::chrono::steady_clock::now()<deadline);
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(60));
            return p.callback(callback_entry,{});
        });
        profiled.register_api("fixture.dll","Probe",0,[=](wr::Process& p) {
            p.memory.store(called,1,32);
            return 0u;
        });
        profiled.memory.store(hold_api,profiled.resolve("fixture.dll","Hold"),32);
        profiled.memory.store(probe_api,profiled.resolve("fixture.dll","Probe"),32);
        profiled.memory.store(fast_api,profiled.resolve("kernel32.dll","GetCurrentThreadId"),32);
        profiled.memory.store(sleep_api,profiled.resolve("kernel32.dll","Sleep"),32);
        CHECK(profiled.create_guest_thread(worker_entry,0,0,false,0));
        CHECK(profiled.run()==0);
        const auto report=profiled.report();
        CHECK(report.find("\"api\":\"kernel32.dll!GetCurrentThreadId\",\"calls\":1,\"fast_calls\":1,")!=std::string::npos);
        const auto hold=report.find("\"api\":\"fixture.dll!Hold\",\"calls\":1,\"fast_calls\":0,");
        CHECK(hold!=std::string::npos);
        const auto hold_end=report.find('}',hold);
        CHECK(report.substr(hold,hold_end-hold+1).ends_with(",\"argument_bytes\":4}"));
        const auto metric=[](std::string_view row,std::string_view name) {
            const auto offset=row.find(name);
            CHECK(offset!=std::string_view::npos);
            return std::stoull(std::string(row.substr(offset+name.size())));
        };
        const auto hold_profile=std::string_view(report).substr(hold,hold_end-hold);
        const auto service=metric(hold_profile,"\"service_ns\":");
        const auto held=metric(hold_profile,"\"mutex_hold_ns\":");
        CHECK(held>=50000000 && service>=held+80000000);
        const auto probe=report.find("\"api\":\"fixture.dll!Probe\",\"calls\":1,\"fast_calls\":0,");
        CHECK(probe!=std::string::npos);
        const auto wait=report.find("\"mutex_ns\":",probe);
        CHECK(wait<report.find('}',probe));
        CHECK(std::stoull(report.substr(wait+sizeof("\"mutex_ns\":")-1))>0);
        CHECK(report.find("\"api_dispatch_lock\":{\"acquisitions\":3,\"contended\":1,")!=std::string::npos);
        CHECK(report.find("\"api\":\"fixture.dll!Probe\",\"acquisitions\":1,\"contended\":1,")!=std::string::npos);
        const auto wait_pair=report.find("\"waiter_api\":\"fixture.dll!Probe\",");
        CHECK(wait_pair!=std::string::npos);
        const auto pair_profile=std::string_view(report).substr(wait_pair,report.find('}',wait_pair)-wait_pair);
        CHECK(pair_profile.find("\"initial_holder_api\":\"fixture.dll!Hold\",")!=std::string::npos);
        CHECK(metric(pair_profile,"\"contended\":")==1);
        CHECK(metric(pair_profile,"\"total_wait_ns\":")==metric(std::string_view(report).substr(wait),"\"mutex_ns\":"));
        CHECK(report.find("\"unattributed_contended\":0,\"unattributed_wait_ns\":0")!=std::string::npos);
        const auto histogram_count=[&](std::string_view name,std::optional<std::uint64_t> sample={}) {
            const auto start=report.find(name);
            CHECK(start!=std::string::npos);
            const auto finish=report.find(']',start);
            CHECK(finish!=std::string::npos);
            std::uint64_t total=0, previous_upper=0;
            bool includes_sample=!sample;
            auto bucket=report.find('{',start);
            while(bucket<finish) {
                const auto end=report.find('}',bucket);
                CHECK(end<finish);
                const auto row=std::string_view(report).substr(bucket,end-bucket);
                const auto lower=metric(row,"\"lower_ns\":");
                const auto upper=metric(row,"\"upper_ns\":");
                CHECK(lower<=upper && (!total || lower>previous_upper));
                CHECK(lower==0 ? upper==0 : (lower&(lower-1))==0 && upper-lower==lower-1);
                if(sample && lower<=*sample && *sample<=upper)includes_sample=true;
                const auto count=metric(row,"\"count\":");
                CHECK(count>0);
                total+=count;
                previous_upper=upper;
                bucket=report.find('{',end+1);
            }
            CHECK(includes_sample);
            return total;
        };
        CHECK(histogram_count("\"contended_wait_ns_histogram\":[",metric(pair_profile,"\"total_wait_ns\":"))==1);
        const auto lock_profile=std::string_view(report).substr(report.find("\"api_dispatch_lock\":{"));
        CHECK(histogram_count("\"hold_segment_ns_histogram\":[",metric(lock_profile,"\"max_hold_segment_ns\":"))==
              metric(lock_profile,"\"hold_segments\":"));
        const auto lock_hold=report.find("\"api\":\"fixture.dll!Hold\",\"acquisitions\":1,\"contended\":0,");
        CHECK(lock_hold!=std::string::npos);
        CHECK(metric(std::string_view(report).substr(lock_hold,report.find('}',lock_hold)-lock_hold),
                     "\"hold_segments\":")==2);
        const auto lock_sleep=report.find("\"api\":\"kernel32.dll!Sleep\",\"acquisitions\":1,");
        CHECK(lock_sleep!=std::string::npos);
        CHECK(metric(std::string_view(report).substr(lock_sleep,report.find('}',lock_sleep)-lock_sleep),
                     "\"hold_segments\":")>=2);
    }
    for(bool alertable:{true,false}) {
        wr::ProcessOptions options;
        options.trace_apis={"SleepEx","QueueUserAPC"};
        wr::Process sleepers(cooperative_sleep_step,options);
        sleepers.load(image());
        const auto sleeper=sleepers.create_guest_thread(0x401010,0,0,false,0);
        const auto peer=sleepers.create_guest_thread(0x401020,0,0,true,0);
        CHECK(sleeper && peer);
        const std::array<wr::U32,8> fields{sleeper,peer,
            sleepers.resolve("kernel32.dll","SleepEx"),sleepers.resolve("kernel32.dll","ResumeThread"),
            sleepers.resolve("kernel32.dll","WaitForSingleObject"),sleepers.resolve("kernel32.dll","QueueUserAPC"),
            wr::U32(alertable),alertable?800u:100u};
        for(std::size_t index=0;index<fields.size();++index)
            sleepers.memory.store(sleep_data+wr::U32(index*4),fields[index],32);
        CHECK(sleepers.run()==0);
        CHECK(sleepers.memory.load(sleep_data+36,32)==(alertable?0xc0u:0u));
        CHECK(sleepers.memory.load(sleep_data+40,32)==1);
        CHECK(sleepers.memory.load(sleep_data+44,32)==(alertable?7u:0u));
        const auto sleep=std::find_if(sleepers.recent_transfers.begin(),sleepers.recent_transfers.end(),
            [](const auto& transfer){return transfer.api=="kernel32.dll!SleepEx";});
        const auto queue=std::find_if(sleepers.recent_transfers.begin(),sleepers.recent_transfers.end(),
            [](const auto& transfer){return transfer.api=="kernel32.dll!QueueUserAPC";});
        CHECK(sleep!=sleepers.recent_transfers.end() && sleep->completed && sleep->thread_id==2);
        CHECK(sleep->return_address==0x401011 && sleep->result==(alertable?0xc0u:0u));
        CHECK(queue!=sleepers.recent_transfers.end() && queue->completed && queue->thread_id==3);
        CHECK(sleep->sequence<queue->sequence);
    }
    {
        wr::Process ctype(step);ctype.load(image());
        CHECK(call(ctype,"msvcr80.dll!isalnum",{'A'})==1);
        CHECK(call(ctype,"msvcr80.dll!isalnum",{'a'})==2);
        CHECK(call(ctype,"msvcr80.dll!isalnum",{'4'})==4);
        CHECK(call(ctype,"msvcr80.dll!isdigit",{'4'})==4);
        CHECK(call(ctype,"msvcr80.dll!isprint",{'A'})==1);
        CHECK(call(ctype,"msvcr80.dll!isprint",{'a'})==2);
        CHECK(call(ctype,"msvcr80.dll!isprint",{'4'})==4);
        CHECK(call(ctype,"msvcr80.dll!isprint",{'!'})==0x10);
        CHECK(call(ctype,"msvcr80.dll!isprint",{' '})==0x40);
        CHECK(call(ctype,"msvcr80.dll!isspace",{'\t'})==8);
        CHECK(call(ctype,"msvcr80.dll!isspace",{' '})==8);
        CHECK(call(ctype,"msvcr80.dll!isxdigit",{'F'})==0x80);
        CHECK(call(ctype,"msvcr80.dll!isxdigit",{'g'})==0);
        CHECK(call(ctype,"msvcr80.dll!tolower",{'A'})=='a');
        CHECK(call(ctype,"msvcr80.dll!toupper",{'a'})=='A');
        CHECK(call(ctype,"msvcr80.dll!tolower",{0x141})==0x141);
        CHECK(call(ctype,"msvcr80.dll!toupper",{0x161})==0x161);
        CHECK(call(ctype,"msvcr80.dll!isalnum",{0x141})==1);
        CHECK(call(ctype,"msvcr80.dll!isdigit",{0x1234})==4);
        for(auto value:{0xffffffffu,0xfffffffeu,0x80000000u}) {
            CHECK(call(ctype,"msvcr80.dll!isalnum",{value})==0);
            CHECK(call(ctype,"msvcr80.dll!isprint",{value})==0);
            CHECK(call(ctype,"msvcr80.dll!tolower",{value})==value);
            CHECK(call(ctype,"msvcr80.dll!toupper",{value})==value);
        }
    }
    {
        wr::Process strings(step);
        strings.load(image());
        const auto buffer = strings.allocate_bytes(8192);
        const auto target = buffer + 4093;
        const auto abc = strings.put_string("abc");
        const auto xyz = strings.put_string("xyz");
        strings.memory.fill(target, 12, 0x5a);
        CHECK(call(strings, "msvcr80.dll!strcpy", {target, abc}) == target);
        CHECK(strings.read_string(target) == "abc");
        CHECK(strings.memory.load(target + 4, 8) == 0x5a);
        CHECK(call(strings, "msvcr80.dll!strcat", {target, xyz}) == target);
        CHECK(strings.read_string(target) == "abcxyz");
        CHECK(call(strings, "msvcr80.dll!strncat", {target, abc, 2}) == target);
        CHECK(strings.read_string(target) == "abcxyzab");

        strings.memory.fill(target, 12, 0x5a);
        CHECK(call(strings, "msvcr80.dll!strncpy", {target, abc, 2}) == target);
        CHECK(strings.memory.load(target + 2, 8) == 0x5a);
        CHECK(call(strings, "msvcr80.dll!strncpy", {target, abc, 6}) == target);
        CHECK(strings.read_string(target) == "abc");
        for (unsigned i = 3; i < 6; ++i) CHECK(strings.memory.load(target + i, 8) == 0);
        CHECK(strings.memory.load(target + 6, 8) == 0x5a);
        CHECK(call(strings, "msvcr80.dll!strncpy", {0, 0, 0}) == 0);

        // The bounded copies must succeed without reading past the last guest byte.
        strings.memory.map(0xffffffffu, 1, wr::Memory::Read | wr::Memory::Write);
        strings.memory.store(0xffffffffu, 'q', 8);
        CHECK(call(strings, "msvcr80.dll!strncat", {target, 0xffffffffu, 1}) == target);
        CHECK(strings.read_string(target) == "abcq");
        CHECK(call(strings, "msvcr80.dll!strncpy", {target, 0xffffffffu, 1}) == target);
        CHECK(strings.read_string(target) == "qbcq");

        // A fault on the second page leaves the writable prefix unchanged.
        strings.memory.store(target + 2, 0, 8);
        strings.memory.protect(buffer + 4096, 4096, wr::Memory::Read);
        const auto saved_cpu = strings.cpu;
        fault([&] { call(strings, "msvcr80.dll!strcat", {target, xyz}); }, wr::FaultKind::memory);
        strings.cpu = saved_cpu;
        CHECK(strings.read_string(target) == "qb");
        fault([&] { call(strings, "msvcr80.dll!strncpy", {target, abc, 6}); }, wr::FaultKind::memory);
        strings.cpu = saved_cpu;
        CHECK(strings.read_string(target) == "qb");
    }
    {
        wr::Process strings(step);
        strings.load(image());
        const auto pages = strings.allocate_bytes(8192);
        const auto input = pages + 4094;
        const std::array<std::uint8_t, 6> bytes{'a', 0x80, 'b', 0x80, 'c', 0};
        strings.memory.copy_in(input, bytes);
        const auto equal = strings.allocate_bytes(16);
        strings.memory.copy_in(equal, bytes);
        const auto shorter = strings.put_string("a");
        CHECK(call(strings, "msvcr80.dll!strcmp", {input, equal}) == 0);
        CHECK(call(strings, "msvcr80.dll!strcmp", {shorter, input}) == 0xffffffffu);
        CHECK(call(strings, "msvcr80.dll!strcmp", {input, shorter}) == 1);
        strings.memory.store(equal + 1, 0x7f, 8);
        CHECK(call(strings, "msvcr80.dll!strcmp", {input, equal}) == 1);
        CHECK(call(strings, "msvcr80.dll!strncmp", {input, equal, 1}) == 0);
        CHECK(call(strings, "msvcr80.dll!strncmp", {input, equal, 2}) == 1);
        CHECK(call(strings, "msvcr80.dll!strncmp", {0, 0, 0}) == 0);
        CHECK(call(strings, "msvcr80.dll!strchr", {input, 0xffffff80u}) == input + 1);
        CHECK(call(strings, "msvcr80.dll!strrchr", {input, 0x180}) == input + 3);
        CHECK(call(strings, "msvcr80.dll!strchr", {input, 0}) == input + 5);
        CHECK(call(strings, "msvcr80.dll!strrchr", {input, 0}) == input + 5);
        CHECK(call(strings, "msvcr80.dll!strrchr", {input, 'z'}) == 0);

        strings.memory.protect(pages + 4096, 4096, 0);
        CHECK(call(strings, "msvcr80.dll!strncmp", {input, equal, 2}) == 1);
        CHECK(call(strings, "msvcr80.dll!strchr", {input, 0x80}) == input + 1);
        const auto saved = strings.cpu;
        fault([&] { call(strings, "msvcr80.dll!strrchr", {input, 0x80}); }, wr::FaultKind::memory);
        strings.cpu = saved;
        strings.memory.map(0xffffffffu, 1, wr::Memory::Read | wr::Memory::Write);
        CHECK(call(strings, "msvcr80.dll!strchr", {0xffffffffu, 0}) == 0xffffffffu);
        CHECK(call(strings, "msvcr80.dll!strcmp", {0xffffffffu, 0xffffffffu}) == 0);
        strings.memory.store(0xffffffffu, 'b', 8);
        fault([&] { call(strings, "msvcr80.dll!strcmp", {0xffffffffu, 0xffffffffu}); }, wr::FaultKind::memory);
    }
    {
        wr::Process crt_memory(step);crt_memory.load(image());
        const auto work=crt_memory.allocate_bytes(16384), other=crt_memory.allocate_bytes(8192);
        std::array<std::uint8_t,8192> initial{},observed{};
        for(std::size_t i=0;i<initial.size();++i)initial[i]=std::uint8_t((i*7u)^(i>>5));
        crt_memory.memory.copy_in(work,initial);
        CHECK(call(crt_memory,"msvcr80.dll!memcpy",{other,work,8192})==other);
        CHECK(call(crt_memory,"msvcr80.dll!memcmp",{other,work,8192})==0);
        CHECK(call(crt_memory,"msvcr80.dll!memmove",{work+37,work,8192})==work+37);
        crt_memory.memory.copy_out(work+37,observed);CHECK(observed==initial);
        CHECK(call(crt_memory,"msvcr80.dll!memmove",{work,work+37,8192})==work);
        crt_memory.memory.copy_out(work,observed);CHECK(observed==initial);

        CHECK(call(crt_memory,"msvcr80.dll!memset",{work+4093,0x112ff,7})==work+4093);
        for(unsigned i=4093;i<4100;++i)CHECK(crt_memory.memory.load(work+i,8)==0xff);
        CHECK(crt_memory.memory.load(work+4092,8)==initial[4092]);
        CHECK(crt_memory.memory.load(work+4100,8)==initial[4100]);
        CHECK(std::bit_cast<std::int32_t>(call(crt_memory,"msvcr80.dll!memcmp",{work,other,8192}))>0);
        CHECK(std::bit_cast<std::int32_t>(call(crt_memory,"msvcr80.dll!memcmp",{other,work,8192}))<0);
        CHECK(call(crt_memory,"msvcr80.dll!memcpy",{0,0,0})==0);
        CHECK(call(crt_memory,"msvcr80.dll!memcmp",{0,0,0})==0);

        CHECK(call(crt_memory,"msvcr80.dll!memset",{work,65,6000})==work);
        crt_memory.memory.store(work+6000,0,8);
        CHECK(call(crt_memory,"msvcr80.dll!strlen",{work})==6000);
        crt_memory.memory.protect(work+8192,4096,wr::Memory::Read);
        crt_memory.memory.store(work+8190,0x4321,16);
        auto saved_cpu=crt_memory.cpu;
        fault([&]{call(crt_memory,"msvcr80.dll!memmove",{work+8190,other,4});},wr::FaultKind::memory);
        crt_memory.cpu=saved_cpu;
        CHECK(crt_memory.memory.load(work+8190,16)==0x4321);
        fault([&]{call(crt_memory,"msvcr80.dll!memset",{work+8190,0,4});},wr::FaultKind::memory);
        crt_memory.cpu=saved_cpu;
        CHECK(crt_memory.memory.load(work+8190,16)==0x4321);

        crt_memory.memory.map(0xfffffffeu,2,wr::Memory::Read|wr::Memory::Write);
        crt_memory.memory.store(0xfffffffeu,65,8);
        CHECK(call(crt_memory,"msvcr80.dll!strlen",{0xfffffffeu})==1);
        crt_memory.memory.store(0xffffffffu,65,8);
        fault([&]{call(crt_memory,"msvcr80.dll!strlen",{0xfffffffeu});},wr::FaultKind::memory);

        const auto format=crt_memory.put_string("%s:%+06d:%#x:%-5.3s:%*.*u:%%"),word=crt_memory.put_string("alphabet");
        const auto output=crt_memory.allocate_bytes(128);
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,format,word,0xfffffff4u,0x2au,word,7,4,23})==36);
        CHECK(crt_memory.read_string(output)=="alphabet:-00012:0x2a:alp  :   0023:%");
        CHECK(crt_memory.memory.load(output+36,8)==0);
        const auto empty=crt_memory.put_string("%.0d|%#.0o|%08X|%c");
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,empty,0,0,0x12ab,65})==13);
        CHECK(crt_memory.read_string(output)=="|0|000012AB|A");
        const auto narrow=crt_memory.put_string("%hhd|%hhu|%hd|%hu|%.0s");
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,narrow,0x1ff,0x1ff,0x18001,0x18001,0xffffffffu})==20);
        CHECK(crt_memory.read_string(output)=="-1|255|-32767|32769|");
        const auto bounded_string=crt_memory.put_string("%.4s");
        crt_memory.memory.store(0xffffffffu,0,8);
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,bounded_string,0xfffffffeu})==1);
        CHECK(crt_memory.read_string(output)=="A");
        crt_memory.memory.store(0xffffffffu,65,8);
        saved_cpu=crt_memory.cpu;
        fault([&]{call(crt_memory,"msvcr80.dll!sprintf",{output,bounded_string,0xfffffffeu});},wr::FaultKind::memory);
        crt_memory.cpu=saved_cpu;CHECK(crt_memory.read_string(output)=="A");
        const auto unsupported=crt_memory.put_string("%n");
        const auto pointers=crt_memory.put_string("[%p][%p][%#p][%#p][%012p][%-12p][%.3p][%.12p]");
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,pointers,0x12abcd,0,0x12abcd,0,0x12abcd,0x12abcd,0x12abcd,0x12abcd})==90);
        CHECK(crt_memory.read_string(output)=="[0012ABCD][00000000][0X0012ABCD][00000000][    0012ABCD][0012ABCD    ][0012ABCD][0012ABCD]");
        const auto integers=crt_memory.put_string("[%I64d][%I64u][%#I64x][%lld][%Iu][%u]");
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,integers,0,0x80000000,0xffffffff,0xffffffff,0x9abcdef0,0x12345678,1,1,23,17})==84);
        CHECK(crt_memory.read_string(output)=="[-9223372036854775808][18446744073709551615][0x123456789abcdef0][4294967297][23][17]");
#ifdef _WIN32
        const auto floating=crt_memory.put_string("[%.0f][%+010.2f][%.2e][%g][%u]");
        CHECK(call(crt_memory,"msvcr80.dll!sprintf",{output,floating,
            0,0x40040000,0,0xc00a0000,0,0x3ff40000,0,0x7ff80000,123})==40);
        CHECK(crt_memory.read_string(output)=="[3][-000003.25][1.25e+000][1.#QNAN][123]");
#endif
        crt_memory.memory.fill(output,16,0x5a);saved_cpu=crt_memory.cpu;
        fault([&]{call(crt_memory,"msvcr80.dll!sprintf",{output,unsupported,0,0});},wr::FaultKind::unsupported);
        crt_memory.cpu=saved_cpu;CHECK(crt_memory.memory.load(output,8)==0x5a);
        const auto too_wide=crt_memory.put_string("%1048577u");saved_cpu=crt_memory.cpu;
        fault([&]{call(crt_memory,"msvcr80.dll!sprintf",{output,too_wide,1});},wr::FaultKind::unsupported);
        crt_memory.cpu=saved_cpu;CHECK(crt_memory.memory.load(output,8)==0x5a);
        const auto wide_string=crt_memory.put_string("%ls");saved_cpu=crt_memory.cpu;
        fault([&]{call(crt_memory,"msvcr80.dll!sprintf",{output,wide_string,word});},wr::FaultKind::unsupported);
        crt_memory.cpu=saved_cpu;CHECK(crt_memory.memory.load(output,8)==0x5a);
        const auto near_end=crt_memory.allocate_bytes(4096);
        const auto short_format=crt_memory.put_string("abc");saved_cpu=crt_memory.cpu;
        fault([&]{call(crt_memory,"msvcr80.dll!sprintf",{near_end+4094,short_format});},wr::FaultKind::memory);
        crt_memory.cpu=saved_cpu;CHECK(crt_memory.memory.load(near_end+4094,16)==0);
    }
    {
        auto delayed_image=image();
        delayed_image.directories[13]={0x2000,64};
        delayed_image.delay_imports.push_back({{"ADVAPI32.dll","GetUserNameA",0x402100,{}},0x401000});
        delayed_image.bytes[1024+0x101]=0x10;
        delayed_image.bytes[1024+0x102]=0x40;
        wr::Process delayed(step);delayed.load(delayed_image);
        const auto ansi=delayed.put_string("ADVAPI32.dll"),wide=delayed.put_wstring(u"advapi32.dll");
        CHECK(delayed.memory.load(0x402100,32)==0x401000);
        CHECK(call(delayed,"GetModuleHandleW",{wide})==0 && delayed.last_error==126);
        CHECK(call(delayed,"LoadLibraryExA",{ansi,0,1})==0 && delayed.last_error==87);
        CHECK(call(delayed,"LoadLibraryExW",{wide,1,0x800})==0 && delayed.last_error==87);
        CHECK(call(delayed,"LoadLibraryExW",{wide,0,0x80000000u})==0 && delayed.last_error==87);
        const auto missing=delayed.put_wstring(u"win2win-fixture-absent-8373.dll");
        CHECK(call(delayed,"LoadLibraryExW",{missing,0,0x800})==0 && delayed.last_error==126);
        delayed.set_error(123);
        const auto module=call(delayed,"LoadLibraryExW",{wide,0,0x800});
        CHECK(module && delayed.last_error==123);
        CHECK(call(delayed,"GetModuleHandleW",{wide})==module);
        CHECK(call(delayed,"LoadLibraryA",{ansi})==module);
        const auto symbol=delayed.put_string("GetUserNameA");
        const auto address=call(delayed,"GetProcAddress",{module,symbol});
        CHECK(address);
        const auto output=delayed.allocate_bytes(4);
        CHECK(call(delayed,"GetModuleHandleExA",{4,address,output})==1);
        CHECK(delayed.memory.load(output,32)==module);
        CHECK(call(delayed,"GetModuleHandleExW",{2,wide,output})==1);
        CHECK(delayed.memory.load(output,32)==module);
        CHECK(call(delayed,"GetModuleHandleExA",{3,ansi,output})==0 && delayed.last_error==87);
        CHECK(delayed.memory.load(output,32)==0);
        CHECK(call(delayed,"FreeLibrary",{module})==1 && call(delayed,"GetModuleHandleW",{wide})==module);
        CHECK(call(delayed,"FreeLibrary",{module})==1 && call(delayed,"GetModuleHandleW",{wide})==module);
        CHECK(call(delayed,"FreeLibrary",{module})==1);
        CHECK(call(delayed,"GetModuleHandleW",{wide})==0 && delayed.last_error==126);
        CHECK(call(delayed,"GetProcAddress",{module,symbol})==0 && delayed.last_error==6);
        CHECK(call(delayed,"GetModuleHandleExA",{4,address,output})==0 && delayed.last_error==126);
        CHECK(delayed.memory.load(output,32)==0);
        CHECK(call(delayed,"FreeLibrary",{module})==0 && delayed.last_error==193);

        const auto reloaded=call(delayed,"LoadLibraryExA",{ansi,0,0x800});
        CHECK(reloaded && reloaded!=module);
        CHECK(call(delayed,"GetModuleHandleExA",{1,ansi,output})==1);
        CHECK(delayed.memory.load(output,32)==reloaded);
        CHECK(call(delayed,"FreeLibrary",{reloaded})==1 && call(delayed,"FreeLibrary",{reloaded})==1);
        CHECK(call(delayed,"GetModuleHandleW",{wide})==reloaded);
        CHECK(call(delayed,"GetModuleHandleExA",{4,delayed.image_base+0x1000,output})==1);
        CHECK(delayed.memory.load(output,32)==delayed.image_base);
        CHECK(call(delayed,"GetModuleHandleA",{delayed.put_string("PROGRAM.EXE")})==delayed.image_base);
        CHECK(call(delayed,"LoadLibraryA",{delayed.put_string("unknown-win2win-test.dll")})==0 && delayed.last_error==126);
    }
    {
        wr::Process resources(step);
        resources.load(resource_image());
        resources.set_error(123);
        const auto info=call(resources,"FindResourceA",{0,17,10});
        CHECK(info==resources.image_base+0x20b0 && resources.last_error==123);
        CHECK(call(resources,"FindResourceA",{resources.image_base,resources.put_string("#17"),resources.put_string("#10")})==info);
        CHECK(call(resources,"SizeofResource",{0,info})==2);
        CHECK(call(resources,"LockResource",{info})==0);
        const auto loaded=call(resources,"LoadResource",{resources.image_base,info});
        CHECK(loaded==resources.image_base+0x2162);
        CHECK(call(resources,"LoadResource",{0,info})==loaded);
        CHECK(call(resources,"LockResource",{loaded})==loaded && resources.memory.load(loaded,16)==1717);
        fault([&]{resources.memory.store(loaded,0,16);},wr::FaultKind::memory);

        const auto named=call(resources,"FindResourceA",{0,resources.put_string("title"),resources.put_string("testtype")});
        CHECK(named && call(resources,"FindResourceW",{0,resources.put_wstring(u"TITLE"),resources.put_wstring(u"TestType")})==named);
        const auto named_data=call(resources,"LoadResource",{0,named});
        CHECK(named_data && resources.memory.load(call(resources,"LockResource",{named_data}),16)==2525);
        CHECK(call(resources,"FindResourceA",{0,24,10})==0 && resources.last_error==1814);
        CHECK(call(resources,"FindResourceA",{0,resources.put_string("#abc"),10})==0 && resources.last_error==1814);
        CHECK(call(resources,"FindResourceA",{0,17,24})==0 && resources.last_error==1813);
        CHECK(call(resources,"FindResourceA",{0xff,17,10})==0 && resources.last_error==6);
        CHECK(call(resources,"LoadResource",{0,loaded})==0 && resources.last_error==1812);
        CHECK(call(resources,"SizeofResource",{0,info+4})==0 && resources.last_error==1812);

        wr::Process malformed(step);
        auto broken=resource_image();
        broken.directories[2].size=8;
        malformed.load(broken);
        CHECK(call(malformed,"FindResourceA",{0,17,10})==0 && malformed.last_error==1812);
    }
    {
        wr::ProcessOptions topo;
        topo.guest_processor_count=16;
        wr::Process system(step,topo);
        system.load(image());
        const auto output=system.allocate_bytes(4096);
        const auto process_handle=call(system,"GetCurrentProcess");
        const auto thread_handle=call(system,"GetCurrentThread");
        call(system,"GetSystemInfo",{output});
        CHECK(system.memory.load(output+16,32)==0xffff && system.memory.load(output+20,32)==16);
        CHECK(call(system,"GetProcessAffinityMask",{process_handle,output+40,output+44})==1);
        CHECK(system.memory.load(output+40,32)==0xffff && system.memory.load(output+44,32)==0xffff);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,1})==0xffff);
        CHECK(call(system,"SetProcessAffinityMask",{process_handle,3})==1);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,2})==3);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,4})==0 && system.last_error==87);
        CHECK(call(system,"SetProcessAffinityMask",{process_handle,1})==1);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,1})==1);
        CHECK(call(system,"SetProcessAffinityMask",{process_handle,3})==1);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,2})==3);
        CHECK(call(system,"SetProcessAffinityMask",{process_handle,7})==1);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,1})==7);
        CHECK(call(system,"GetProcessAffinityMask",{process_handle,output+40,output+44})==1);
        CHECK(system.memory.load(output+40,32)==7 && system.memory.load(output+44,32)==0xffff);
        CHECK(call(system,"SetThreadIdealProcessor",{thread_handle,2})==0);
        CHECK(call(system,"SetThreadIdealProcessor",{thread_handle,32})==2);
        CHECK(call(system,"SetThreadIdealProcessor",{thread_handle,16})==0xffffffffu && system.last_error==87);
        topo.guest_processor_count=32;
        const wr::Process maximum(step,topo);
        CHECK(maximum.guest_system_affinity_mask()==0xffffffffu);
    }
    CHECK(p.cpu.segment_selectors[wr::SEG_CS]==0x23 && p.cpu.segment_selectors[wr::SEG_FS]==0x53);
    for(auto segment:{wr::SEG_ES,wr::SEG_SS,wr::SEG_DS,wr::SEG_GS})CHECK(p.cpu.segment_selectors[segment]==0x2b);
    CHECK(wr::segment_address(p.cpu,0x1234,2)==0x1234);
    CHECK(p.memory.load(0x403700,32)==0);fault([&]{p.memory.store(0x401000,0,8);},wr::FaultKind::memory);
    CHECK(p.memory.permissions(0x401000)==(wr::Memory::Read|wr::Memory::Execute));fault([&]{p.memory.store(p.options.stack_base,0,8);},wr::FaultKind::memory);
    call(p,"SetLastError",{123});CHECK(call(p,"GetLastError")==123);CHECK(p.memory.load(p.cpu.fs_base+0x34,32)==123);CHECK(p.report().find("\"completed\":true,\"result\":123")!=std::string::npos);
    {
        wr::Process system(step);
        system.load(image());
        const auto output=system.allocate_bytes(4096);
        system.memory.store(output+36,0xfeedface,32);
        const auto saved_cpu=system.cpu;
        call(system,"GetSystemInfo",{output});
        const std::array<wr::U32,9> expected{0,4096,0x10000,0x7ffeffff,1,1,586,65536,0x0f060006};
        for (unsigned i=0;i<expected.size();++i) CHECK(system.memory.load(output+4*i,32)==expected[i]);
        CHECK(system.memory.load(output+36,32)==0xfeedface);
        const auto process_handle=call(system,"GetCurrentProcess");
        const auto thread_handle=call(system,"GetCurrentThread");
        CHECK(call(system,"GetProcessAffinityMask",{process_handle,output+40,output+44})==1);
        CHECK(system.memory.load(output+40,32)==1 && system.memory.load(output+44,32)==1);
        CHECK(call(system,"SetProcessAffinityMask",{process_handle,1})==1);
        CHECK(call(system,"SetThreadAffinityMask",{thread_handle,1})==1);
        CHECK(call(system,"SetProcessAffinityMask",{process_handle,2})==0 && system.last_error==87);
        CHECK(call(system,"SetThreadAffinityMask",{process_handle,1})==0 && system.last_error==6);
        const std::array<std::array<std::int32_t,4>,13> muldiv_cases{{
            {{1,1,2,1}},{{-1,1,2,-1}},{{5,1,2,3}},{{-5,1,2,-3}},
            {{1,-1,2,-1}},{{5,1,-2,-3}},{{-5,1,-2,3}},
            {{std::numeric_limits<std::int32_t>::min(),1,std::numeric_limits<std::int32_t>::min(),-1}},
            {{std::numeric_limits<std::int32_t>::min(),1,2,-1}},
            {{2147483647,2147483647,2147483647,2147483647}},
            {{2147483647,2,1,-1}},{{std::numeric_limits<std::int32_t>::min(),1,-1,-1}},{{1,1,0,-1}}
        }};
        for(const auto& values:muldiv_cases) {
            const auto result=call(system,"MulDiv",{wr::U32(values[0]),wr::U32(values[1]),wr::U32(values[2])});
            CHECK(result==wr::U32(values[3]));
#ifdef _WIN32
            CHECK(result==wr::U32(::MulDiv(values[0],values[1],values[2])));
#endif
        }
        const auto creation=output+128,exit=output+136,kernel_time=output+144,user_time=output+152;
        for(const auto address:{creation,exit,kernel_time,user_time}) {
            system.memory.store(address,0xaaaaaaaa,32);system.memory.store(address+4,0xbbbbbbbb,32);
        }
        CHECK(call(system,"GetProcessTimes",{process_handle,creation,exit,kernel_time,user_time})==1);
        CHECK(system.memory.load(creation,32)!=0 || system.memory.load(creation+4,32)!=0);
        CHECK(system.memory.load(exit,32)==0 && system.memory.load(exit+4,32)==0);
        system.memory.store(creation,0x11111111,32);system.memory.store(exit,0x22222222,32);
        CHECK(call(system,"GetProcessTimes",{thread_handle,creation,exit,kernel_time,user_time})==0 && system.last_error==6);
        CHECK(system.memory.load(creation,32)==0x11111111 && system.memory.load(exit,32)==0x22222222);
        const auto before_bad_creation=system.memory.load(creation,32),before_bad_exit=system.memory.load(exit,32);
        const auto before_bad_kernel=system.memory.load(kernel_time,32);
        fault([&]{call(system,"GetProcessTimes",{process_handle,creation,exit,kernel_time,1});},wr::FaultKind::memory);
        CHECK(system.memory.load(creation,32)==before_bad_creation && system.memory.load(exit,32)==before_bad_exit);
        CHECK(system.memory.load(kernel_time,32)==before_bad_kernel);
        system.cpu=saved_cpu;
        CHECK(call(system,"IsDebuggerPresent")==0);
        CHECK(call(system,"SwitchToThread")==0);
        CHECK(call(system,"SleepEx",{0,0})==0 && call(system,"SleepEx",{0,1})==0);
        const auto sleep_start=call(system,"GetTickCount");call(system,"Sleep",{2});
        CHECK(call(system,"GetTickCount")-sleep_start>=1);
        {const auto saved=system.cpu;fault([&]{call(system,"Sleep",{1001});},wr::FaultKind::budget);system.cpu=saved;}
        {const auto saved=system.cpu;fault([&]{call(system,"SleepEx",{1001,1});},wr::FaultKind::budget);system.cpu=saved;}
        system.memory.store(output+40,0xabcdef,32);
        fault([&]{call(system,"GetProcessAffinityMask",{process_handle,output+40,1});},wr::FaultKind::memory);
        CHECK(system.memory.load(output+40,32)==0xabcdef);
        system.cpu=saved_cpu;
        system.memory.store(output+4092,0x12345678,32);
        fault([&]{call(system,"GetSystemInfo",{output+4092});},wr::FaultKind::memory);
        CHECK(system.memory.load(output+4092,32)==0x12345678);
    }
    CHECK(call(p,"SetUnhandledExceptionFilter",{0x401000})==0);CHECK(call(p,"SetUnhandledExceptionFilter",{0})==0x401000);CHECK(call(p,"UnhandledExceptionFilter",{0})==0);
    auto base=call(p,"VirtualAlloc",{0,12345,0x2000,4});CHECK(base && base%65536==0);fault([&]{p.memory.load(base,8);},wr::FaultKind::memory);
    CHECK(call(p,"VirtualAlloc",{base+4097,4096,0x1000,4})==base+4096);CHECK(p.memory.load(base+8192,32)==0);
    p.memory.store(base+4100,0xabcdef12,32);CHECK(call(p,"VirtualAlloc",{base+4096,4096,0x1000,2})==base+4096);CHECK(p.memory.load(base+4100,32)==0xabcdef12);p.memory.store(base+4100,1,32);
    auto output=p.allocate_bytes(4096);CHECK(call(p,"VirtualProtect",{base+4097,1,2,output})==1);CHECK(p.memory.load(output,32)==4);
    {
        wr::Process vm(step);
        vm.load(image());
        const auto buffer=vm.allocate_bytes(4096);
        const auto region=call(vm,"VirtualAlloc",{0x20000,4*4096,0x2000,4});
        CHECK(region==0x20000);
        auto query=[&](wr::U32 address,const std::array<wr::U32,7>& expected) {
            CHECK(call(vm,"VirtualQuery",{address,buffer,32})==28);
            for(unsigned i=0;i<expected.size();++i)CHECK(vm.memory.load(buffer+i*4,32)==expected[i]);
        };
        vm.memory.store(buffer+28,0x12345678,32);
        vm.set_error(123);
        query(region+31,{region,region,4,4*4096,0x2000,0,0x20000});
        CHECK(vm.last_error==123 && vm.memory.load(buffer+28,32)==0x12345678);
        query(region-5,{region-4096,0,0,4096,0x10000,1,0});

        CHECK(call(vm,"VirtualAlloc",{region+4096,8192,0x1000,2})==region+4096);
        query(region+4097,{region+4096,region,4,8192,0x1000,2,0x20000});
        query(region+8192,{region+8192,region,4,4096,0x1000,2,0x20000});
        CHECK(call(vm,"VirtualProtect",{region+8192,4096,1,buffer+28})==1);
        query(region+4097,{region+4096,region,4,4096,0x1000,2,0x20000});
        query(region+8192,{region+8192,region,4,4096,0x1000,1,0x20000});
        CHECK(call(vm,"VirtualFree",{region+4096,2*4096,0x4000})==1);
        query(region,{region,region,4,4*4096,0x2000,0,0x20000});
        CHECK(call(vm,"VirtualFree",{region,0,0x8000})==1);
        query(region,{region,0,0,vm.image_base-region,0x10000,1,0});
        query(vm.image_base+4097,{vm.image_base+4096,vm.image_base,0x80,4096,0x1000,0x20,0x1000000});
        query(wr::guest_application_address_max,{0x7ffef000,0,0,4096,0x10000,1,0});

        vm.memory.store(buffer,0xabcdef01,32);
        CHECK(call(vm,"VirtualQuery",{region,buffer,27})==0 && vm.last_error==24);
        CHECK(call(vm,"VirtualQuery",{wr::guest_application_address_max+1,buffer,28})==0 && vm.last_error==87);
        CHECK(vm.memory.load(buffer,32)==0xabcdef01);
        CHECK(call(vm,"VirtualQuery",{region,0,28})==0 && vm.last_error==998);
        vm.memory.store(buffer+4092,0xabcdef02,32);
        CHECK(call(vm,"VirtualQuery",{region,buffer+4092,28})==0 && vm.last_error==998);
        CHECK(vm.memory.load(buffer+4092,32)==0xabcdef02);
    }
    p.memory.store(output+8,10,32);CHECK(call(p,"InterlockedExchangeAdd",{output+8,5})==10);CHECK(p.memory.load(output+8,32)==15);
    CHECK(call(p,"InterlockedCompareExchange",{output+8,20,14})==15);CHECK(p.memory.load(output+8,32)==15);
    CHECK(call(p,"InterlockedCompareExchange",{output+8,20,15})==15);CHECK(p.memory.load(output+8,32)==20);
    p.memory.store(output+16,0x401000,32);p.memory.store(output+20,0,32);p.cpu.r[wr::EAX]=0;
    CHECK(call(p,"msvcr80.dll!_initterm_e",{output+16,output+24})==0);call(p,"msvcr80.dll!_initterm",{output+16,output+24});
    {
        const auto zero_malloc=call(p,"msvcr80.dll!malloc",{0});CHECK(zero_malloc);
        const auto zero_calloc=call(p,"msvcr80.dll!calloc",{0,9}),other_zero_calloc=call(p,"msvcr80.dll!calloc",{9,0});CHECK(zero_calloc && other_zero_calloc);
        const auto null_zero_realloc=call(p,"msvcr80.dll!realloc",{0,0});CHECK(null_zero_realloc);
        call(p,"msvcr80.dll!free",{0});
        const auto foreign_heap=call(p,"HeapCreate",{0,0,0}),foreign=call(p,"HeapAlloc",{foreign_heap,0,8});
        call(p,"msvcr80.dll!free",{foreign});CHECK(call(p,"HeapSize",{foreign_heap,0,foreign})==8);
        CHECK(call(p,"HeapFree",{foreign_heap,0,foreign})==1);CHECK(call(p,"HeapDestroy",{foreign_heap})==1);
        auto memory=call(p,"msvcr80.dll!malloc",{4});CHECK(memory);p.memory.store(memory,0x44434241,32);
        const auto grown=call(p,"msvcr80.dll!realloc",{memory,9000});CHECK(grown && p.memory.load(grown,32)==0x44434241);
        CHECK(call(p,"msvcr80.dll!realloc",{grown,0x10000000})==0);
        CHECK(p.memory.load(grown,32)==0x44434241 && p.state().heaps.at(p.state().crt_heap).blocks.at(grown)==9000);
        CHECK(call(p,"msvcr80.dll!realloc",{grown,0})==0);CHECK(!p.state().heaps.at(p.state().crt_heap).blocks.contains(grown));
        auto cleared=call(p,"msvcr80.dll!calloc",{4,2});CHECK(cleared);
        for(unsigned n=0;n<8;++n)CHECK(p.memory.load(cleared+n,8)==0);p.memory.store(cleared,0x55,8);
        const auto regrown=call(p,"msvcr80.dll!_recalloc",{cleared,8,2});CHECK(regrown && p.memory.load(regrown,8)==0x55);
        for(unsigned n=8;n<16;++n)CHECK(p.memory.load(regrown+n,8)==0);
        CHECK(call(p,"msvcr80.dll!_recalloc",{regrown,0xffffffffu,2})==0);
        CHECK(p.memory.load(regrown,8)==0x55 && p.state().heaps.at(p.state().crt_heap).blocks.at(regrown)==16);
        CHECK(call(p,"msvcr80.dll!_recalloc",{regrown,0,2})==0);CHECK(call(p,"msvcr80.dll!calloc",{0xffffffffu,2})==0);
        const auto source=p.put_string("heap duplicate"),duplicate=call(p,"msvcr80.dll!_strdup",{source});
        CHECK(duplicate && duplicate!=source && p.read_string(duplicate)=="heap duplicate");
        p.memory.store(source,'H',8);CHECK(p.read_string(duplicate)=="heap duplicate");CHECK(call(p,"msvcr80.dll!_strdup",{0})==0);
        call(p,"msvcr80.dll!free",{duplicate});call(p,"msvcr80.dll!free",{zero_malloc});call(p,"msvcr80.dll!free",{zero_calloc});
        call(p,"msvcr80.dll!free",{other_zero_calloc});call(p,"msvcr80.dll!free",{null_zero_realloc});
        CHECK(p.state().heaps.at(p.state().crt_heap).blocks.empty());
    }
    call(p,"msvcr80.dll!__set_app_type",{1});CHECK(p.state().crt_app_type==1);
    const auto encoded=call(p,"msvcr80.dll!_encode_pointer",{0x12345678});CHECK(encoded!=0x12345678);CHECK(call(p,"msvcr80.dll!_decode_pointer",{encoded})==0x12345678);
    const auto fmode=call(p,"msvcr80.dll!__p__fmode"),commode=call(p,"msvcr80.dll!__p__commode");CHECK(fmode && commode && fmode!=commode);p.memory.store(fmode,0x4000,32);CHECK(p.memory.load(fmode,32)==0x4000);
    const auto before_onexit=p.executed_instructions;CHECK(call(p,"msvcr80.dll!_onexit",{0x401000})==0x401000);CHECK(call(p,"msvcr80.dll!_onexit",{0})==0);call(p,"msvcr80.dll!_cexit");CHECK(p.executed_instructions==before_onexit+1);call(p,"msvcr80.dll!_cexit");CHECK(p.executed_instructions==before_onexit+1);
    const auto adjust_fdiv=p.resolve("msvcr80.dll","_adjust_fdiv");CHECK(adjust_fdiv && p.memory.load(adjust_fdiv,32)==0);p.memory.store(adjust_fdiv,1,32);CHECK(p.memory.load(adjust_fdiv,32)==1);CHECK(!p.dispatch_api());
    CHECK(call(p,"msvcr80.dll!__getmainargs",{output+32,output+36,output+40,0,output+44})==0);CHECK(p.memory.load(output+32,32)==1);const auto argv=p.memory.load(output+36,32);CHECK(argv && p.read_string(p.memory.load(argv,32))==p.options.image_name && p.memory.load(argv+4,32)==0);CHECK(p.memory.load(p.resolve("msvcr80.dll","__argc"),32)==1 && p.memory.load(p.resolve("msvcr80.dll","__argv"),32)==argv);const auto penv=call(p,"msvcr80.dll!__p__environ");CHECK(penv && p.memory.load(penv,32)==p.memory.load(output+40,32) && p.memory.load(p.memory.load(penv,32),32)==0);
    {
        wr::ProcessOptions crt_options;
        crt_options.command_line=R"crt("C:\Test Folder\tool.exe" "two words" "" a\"b "trailing\\" "open quote)crt";
        wr::Process crt(step,crt_options);
        crt.load(image());
        CHECK(call(crt,"msvcr80.dll!_putenv_s",{crt.put_string("MODE"),crt.put_string("fixture")})==0);
        const auto outputs=crt.allocate_bytes(16);
        CHECK(call(crt,"msvcr80.dll!__getmainargs",{outputs,outputs+4,outputs+8,0,outputs+12})==0);
        const std::array<std::string,6> expected{R"(C:\Test Folder\tool.exe)","two words","",R"(a"b)","trailing\\","open quote"};
        const auto guest_argv=crt.memory.load(outputs+4,32);
        CHECK(crt.memory.load(outputs,32)==expected.size());
        for(unsigned index=0;index<expected.size();++index)
            CHECK(crt.read_string(crt.memory.load(guest_argv+4*index,32))==expected[index]);
        CHECK(crt.memory.load(guest_argv+4*expected.size(),32)==0);
        const auto guest_env=crt.memory.load(outputs+8,32);
        CHECK(crt.read_string(crt.memory.load(guest_env,32))=="MODE=fixture");
        CHECK(crt.memory.load(guest_env+4,32)==0);
        const auto environ_cell=call(crt,"msvcr80.dll!__p__environ");
        CHECK(crt.memory.load(environ_cell,32)==guest_env);
        CHECK(call(crt,"msvcr80.dll!__getmainargs",{outputs,outputs+4,outputs+8,0,0})==0);
        CHECK(crt.memory.load(outputs+4,32)==guest_argv && crt.memory.load(outputs+8,32)==guest_env);
        crt.memory.store(outputs,0x12345678,32);
        fault([&]{call(crt,"msvcr80.dll!__getmainargs",{outputs,outputs+4,1,0,0});},wr::FaultKind::memory);
        CHECK(crt.memory.load(outputs,32)==0x12345678);
    }
    p.cpu.fp.put16(0,0x037f);CHECK(call(p,"msvcr80.dll!_controlfp_s",{0,0x10000,0x30000})==0);CHECK((p.cpu.fp.get16(0)&0x300)==0x200);CHECK(call(p,"msvcr80.dll!_controlfp_s",{output+24,0,0})==0);CHECK(p.memory.load(output+24,32)==0x10000);CHECK(call(p,"msvcr80.dll!_controlfp_s",{0,0x30000,0x30000})==22);
    for(const bool initially_masked : {false,true}) {
        wr::Process floating(step);
        floating.load(image());
        floating.cpu.fp.put16(0,initially_masked?0x037f:0x0377);
        floating.cpu.fp.put16(2,0x0008);
        const wr::U32 mask=initially_masked?0x04:0;
        fault([&]{call(floating,"msvcr80.dll!_control87",{0,mask});},wr::FaultKind::floating);
        CHECK((floating.cpu.fp.get16(0)&0x08)==0);
    }
    CHECK(call(p,"msvcr80.dll!_configthreadlocale",{1})==0);CHECK(call(p,"msvcr80.dll!_configthreadlocale",{0})==1);CHECK(call(p,"msvcr80.dll!_configthreadlocale",{3})==0xffffffffu);
    fault([&]{p.memory.store(base+4100,3,8);},wr::FaultKind::memory);CHECK(call(p,"VirtualFree",{base+4096,1,0x4000})==1);
    CHECK(call(p,"VirtualAlloc",{base+4096,4096,0x1000,4})==base+4096);CHECK(p.memory.load(base+4100,32)==0);
    CHECK(call(p,"VirtualFree",{base,0,0x8000})==1);CHECK(call(p,"VirtualFree",{base,0,0x8000})==0);
    CHECK(call(p,"VirtualAlloc",{0,0,0x3000,4})==0);CHECK(call(p,"VirtualAlloc",{0,4096,0x3000,0x100})==0);
    // Invalid output pointer cannot partially change protection.
    auto allocation=call(p,"VirtualAlloc",{0,4096,0x3000,4});
    fault([&]{p.virtual_protect(allocation,4096,2,1);},wr::FaultKind::memory);CHECK(p.memory.permissions(allocation)==3);
    auto heap=call(p,"HeapCreate",{0,0,0});CHECK(heap);auto block=call(p,"HeapAlloc",{heap,8,31});CHECK(block);CHECK(call(p,"HeapSize",{heap,0,block})==31);
    for(unsigned n=0;n<31;++n)CHECK(p.memory.load(block+n,8)==0);p.memory.store(block,0x12345678,32);
    auto grow=call(p,"HeapReAlloc",{heap,8,block,9000});CHECK(grow);CHECK(p.memory.load(grow,32)==0x12345678);CHECK(p.memory.load(grow+8500,32)==0);
    CHECK(call(p,"HeapFree",{heap,0,grow})==1);CHECK(call(p,"HeapFree",{heap,0,grow})==0);CHECK(call(p,"HeapDestroy",{heap})==1);
    // Internal/API-owned pages must not acquire public VirtualFree ownership.
    CHECK(!p.state().virtual_reservations.contains(output));
    auto bounded=call(p,"HeapCreate",{0,0,4095});CHECK(bounded);
    CHECK(p.state().heaps.at(bounded).maximum==4096);
    auto ba=call(p,"HeapAlloc",{bounded,8,1536}),bb=call(p,"HeapAlloc",{bounded,8,1536});CHECK(ba && bb);
    p.memory.store(ba,0x24681357,32);
    CHECK(call(p,"HeapReAlloc",{bounded,8,ba,3000})==0);
    CHECK(call(p,"HeapSize",{bounded,0,ba})==1536 && p.memory.load(ba,32)==0x24681357);
    CHECK(call(p,"VirtualFree",{ba,0,0x8000})==0);
    CHECK(call(p,"VirtualFree",{ba,4096,0x4000})==0);
    CHECK(!p.state().virtual_reservations.contains(ba));
    CHECK(call(p,"HeapDestroy",{bounded})==1);
    CHECK(!p.state().virtual_reservations.contains(ba));
    auto fixed=call(p,"GlobalAlloc",{0,32});p.memory.store(fixed,0x12345678,32);
    CHECK(!p.state().virtual_reservations.contains(fixed));CHECK(call(p,"VirtualFree",{fixed,0,0x8000})==0);
    CHECK(call(p,"GlobalReAlloc",{fixed,64,0x40})==fixed);CHECK(p.memory.load(fixed+32,32)==0);
    CHECK(call(p,"GlobalReAlloc",{fixed,8192,0})==0);CHECK(p.memory.load(fixed,32)==0x12345678);
    auto moved=call(p,"GlobalReAlloc",{fixed,8192,0x42});CHECK(moved && moved!=fixed);CHECK(p.memory.load(moved,32)==0x12345678);CHECK(p.memory.load(moved+7000,32)==0);CHECK(call(p,"GlobalFree",{moved})==0);
    CHECK(call(p,"VirtualFree",{p.image_base,0,0x8000})==0);CHECK(call(p,"VirtualFree",{p.options.stack_base,0,0x4000})==0);CHECK(p.memory.load(p.image_base+0x1000,8)==0xc3);
    auto kh=p.module("kernel32.dll",true);auto feature=p.put_string("IsProcessorFeaturePresent");CHECK(call(p,"GetProcAddress",{kh,feature})==p.resolve("kernel32.dll","IsProcessorFeaturePresent"));CHECK(call(p,"IsProcessorFeaturePresent",{0})==0);
    CHECK(call(p,"GetProcAddress",{kh,feature})==p.resolve("kernel32.dll","IsProcessorFeaturePresent"));
    CHECK(p.report().find("\"symbol\":\"IsProcessorFeaturePresent\",\"resolver\":\"GetProcAddress\",\"status\":\"resolved\",\"count\":2")!=std::string::npos);
    p.set_error(123);
    for (const wr::U32 available : {2u, 6u, 8u, 10u})
        CHECK(call(p, "IsProcessorFeaturePresent", {available}) == 1);
    for (const wr::U32 unavailable : {1u, 17u, 39u, 64u, 0xffffffffu})
        CHECK(call(p, "IsProcessorFeaturePresent", {unavailable}) == 0);
    CHECK(p.last_error == 123);
#ifdef _WIN32
    {
        const auto legacy=call(p,"LoadLibraryA",{p.put_string("WSOCK32.DLL")});
        CHECK(legacy && p.module_name(legacy)=="wsock32.dll");
        for(const auto* name:{"WSAStartup","socket","sendto","select","recvfrom","bind",
                              "getsockname","closesocket","setsockopt","ioctlsocket",
                              "WSAGetLastError","gethostname","gethostbyname","gethostbyaddr",
                              "getservbyname","inet_addr","inet_ntoa","htonl","htons","ntohl","ntohs"}) {
            const auto address=call(p,"GetProcAddress",{legacy,p.put_string(name)});
            CHECK(address && address==p.resolve("wsock32.dll",name,false));
        }
        const auto ipv4=p.put_string("127.0.0.1");
        CHECK(call(p,"GetProcAddress",{legacy,10})==p.resolve("wsock32.dll","#10",false));
        CHECK(call(p,"wsock32.dll!#10",{ipv4})==0x0100007f);
        CHECK(call(p,"ws2_32.dll!#11",{ipv4})==0x0100007f);
        CHECK(call(p,"wsock32.dll!htons",{0x1234})==0x3412);
        CHECK(p.import_support("wsock32.dll","WSARecv")==wr::Process::ImportSupport::missing);
        CHECK(call(p,"wsock32.dll!WSAStartup",{0x0101,p.allocate_bytes(400)})==0);
        const auto service=call(p,"wsock32.dll!#55",{p.put_string("http"),p.put_string("tcp")});
        CHECK(service);
        CHECK(p.memory.load(service+8,16)==0x5000);
        CHECK(p.read_string(p.memory.load(service+12,32))=="tcp");
        CHECK(call(p,"wsock32.dll!WSACleanup",{})==0);
        CHECK(call(p,"FreeLibrary",{legacy}));
    }
#endif
    {
        wr::Process nested(step);
        nested.register_api("test.dll","Outer",0,[](wr::Process& guest){
            for (unsigned n=0;n<40;++n) call(guest,"GetTickCount");
            return 17u;
        });
        nested.register_api("test.dll","Faulting",0,[](wr::Process& guest)->wr::U32 {
            throw wr::GuestFault(wr::FaultKind::unsupported,guest.cpu.eip,"synthetic API failure");
        });
        nested.load(image());
        CHECK(call(nested,"test.dll!Outer")==17);
        CHECK(nested.recent_transfers.size()==32 && nested.recent_transfers.front().api=="kernel32.dll!GetTickCount");
        fault([&]{call(nested,"test.dll!Faulting");},wr::FaultKind::unsupported);
        const auto report=nested.report();
        CHECK(report.find("\"dll\":\"test.dll\",\"symbol\":\"Outer\",\"attempted\":1,\"completed\":1")!=std::string::npos);
        CHECK(report.find("\"dll\":\"test.dll\",\"symbol\":\"Faulting\",\"attempted\":1,\"completed\":0")!=std::string::npos);
        CHECK(report.find("\"dll\":\"kernel32.dll\",\"symbol\":\"GetTickCount\",\"attempted\":40,\"completed\":40")!=std::string::npos);
    }
    {
        wr::Process unsupported(step);
        auto fixture=image();
        fixture.imports.push_back({"kernel32.dll","",0x402004,42});
        unsupported.load(fixture);
        const auto module=unsupported.module("kernel32.dll");
        CHECK(unsupported.memory.load(0x402004,32)!=0); // IAT placeholder
        fault([&]{call(unsupported,"GetProcAddress",{module,42});},wr::FaultKind::unsupported);
        CHECK(unsupported.report().find("\"symbol\":\"#42\",\"resolver\":\"GetProcAddress\",\"status\":\"missing-bridge\"")!=std::string::npos);
        CHECK(unsupported.last_error==127);
    }
    {
        wr::Process lookups(step);
        using Lookup=wr::Process::ExportLookup;
        CHECK(lookups.lookup_export(Lookup::wgl,"opengl32.dll","unsupported_extension",false)==0);
        CHECK(lookups.report().find("\"resolver\":\"wglGetProcAddress\",\"status\":\"host-unavailable\"")!=std::string::npos);
        for(unsigned index=0;index<256;++index)
            CHECK(lookups.lookup_export(Lookup::win32,"test.dll",std::to_string(index))==0);
        CHECK(lookups.lookup_export(Lookup::wgl,"OPENGL32.DLL","unsupported_extension",false)==0);
        const auto report=lookups.report();
        CHECK(report.find("\"omitted_dynamic_lookups\":1")!=std::string::npos);
        CHECK(report.find("\"status\":\"host-unavailable\",\"count\":2")!=std::string::npos);
    }
    auto tls=call(p,"TlsAlloc");CHECK(tls!=0xffffffffu);CHECK(call(p,"TlsSetValue",{tls,0xabcdef})==1);call(p,"SetLastError",{99});CHECK(call(p,"TlsGetValue",{tls})==0xabcdef);CHECK(call(p,"GetLastError")==0);CHECK(call(p,"TlsFree",{tls})==1);CHECK(call(p,"TlsAlloc")==tls);CHECK(call(p,"TlsGetValue",{tls})==0);
#ifdef _WIN32
    {
        const auto path="Software\\Win2Win-Registry-Test-"+std::to_string(std::random_device{}());
        struct CleanupKey {
            std::string path;
            ~CleanupKey(){::RegDeleteTreeA(HKEY_CURRENT_USER,path.c_str());}
        } cleanup{path};
        const auto scratch=p.allocate_bytes(4096);
        const auto path_pointer=p.put_string(path);
        const auto value_name=p.put_string("fixture");
        const auto out=scratch, disposition=scratch+4, size=scratch+8, type=scratch+12, data=scratch+16;
        constexpr wr::U32 current_user=0x80000001u;
        CHECK(call(p,"advapi32.dll!RegCreateKeyExA",{current_user,path_pointer,0,0,0,KEY_READ|KEY_WRITE,0,out,disposition})==
              ERROR_ACCESS_DENIED);
        HKEY native=nullptr;
        CHECK(::RegOpenKeyExA(HKEY_CURRENT_USER,path.c_str(),0,KEY_READ,&native)==ERROR_FILE_NOT_FOUND);
        p.options.allow_registry_write=true;
        CHECK(call(p,"advapi32.dll!RegCreateKeyExA",{current_user,path_pointer,0,0,REG_OPTION_VOLATILE,
              KEY_READ|KEY_WRITE,0,out,disposition})==ERROR_SUCCESS);
        CHECK(p.memory.load(disposition,32)==REG_CREATED_NEW_KEY);
        const auto guest_key=p.memory.load(out,32);
        p.memory.store(data,0x23f8516c,32);
        CHECK(call(p,"advapi32.dll!RegSetValueExA",{guest_key,value_name,0,REG_DWORD,data,4})==ERROR_SUCCESS);
        CHECK(call(p,"advapi32.dll!RegCloseKey",{guest_key})==ERROR_SUCCESS);
        CHECK(call(p,"advapi32.dll!RegCloseKey",{guest_key})==ERROR_INVALID_HANDLE);
        p.options.allow_registry_write=false;
        CHECK(call(p,"advapi32.dll!RegOpenKeyExA",{current_user,path_pointer,0,KEY_READ,out})==ERROR_SUCCESS);
        const auto reopened=p.memory.load(out,32);
        CHECK(call(p,"advapi32.dll!RegDeleteValueA",{reopened,value_name})==ERROR_ACCESS_DENIED);
        p.memory.store(data,0x402304ab,32);
        p.memory.store(size,1,32);
        CHECK(call(p,"advapi32.dll!RegQueryValueExA",{reopened,value_name,0,type,data,size})==ERROR_MORE_DATA);
        CHECK(p.memory.load(size,32)==4 && p.memory.load(data,32)==0x402304ab);
        CHECK(call(p,"advapi32.dll!RegQueryValueExA",{reopened,value_name,0,type,data,size})==ERROR_SUCCESS);
        CHECK(p.memory.load(type,32)==REG_DWORD && p.memory.load(data,32)==0x23f8516c);
        CHECK(call(p,"advapi32.dll!RegCloseKey",{reopened})==ERROR_SUCCESS);
    }
#endif
#ifdef _WIN32
    {
        const auto parent_name=p.put_string("SOFTWARE\\Microsoft\\Windows");
        const auto child_name=p.put_string("CurrentVersion");
        const auto value=p.put_string("ProgramFilesDir");
        const auto output=p.allocate_bytes(4096);
        const auto size=output+4, bytes=output+8;
        for(const auto view:{KEY_WOW64_32KEY,KEY_WOW64_64KEY}) {
            const auto guest_view=view==KEY_WOW64_32KEY?0:view;
            CHECK(call(p,"advapi32.dll!RegOpenKeyExA",{0x80000002u,parent_name,0,wr::U32(KEY_READ|guest_view),output})==ERROR_SUCCESS);
            const auto parent=p.memory.load(output,32);
            CHECK(call(p,"advapi32.dll!RegOpenKeyExA",{parent,child_name,0,KEY_READ,output})==ERROR_SUCCESS);
            const auto child=p.memory.load(output,32);
            HKEY native=nullptr;
            CHECK(::RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",0,
                                  KEY_READ|view,&native)==ERROR_SUCCESS);
            char oracle[1024]{};
            DWORD oracle_length=sizeof oracle;
            const auto status=::RegQueryValueExA(native,"ProgramFilesDir",nullptr,nullptr,
                                                  reinterpret_cast<BYTE*>(oracle),&oracle_length);
            ::RegCloseKey(native);
            p.memory.store(size,sizeof oracle,32);
            CHECK(call(p,"advapi32.dll!RegQueryValueExA",{child,value,0,0,bytes,size})==wr::U32(status));
            if(status==ERROR_SUCCESS)
                CHECK(p.memory.load(size,32)==oracle_length && p.read_string(bytes,sizeof oracle)==oracle);
            CHECK(call(p,"advapi32.dll!RegCloseKey",{child})==ERROR_SUCCESS);
            CHECK(call(p,"advapi32.dll!RegCloseKey",{parent})==ERROR_SUCCESS);
        }
    }
#endif
    {
        const auto scratch=p.allocate_bytes(4096);
        const auto handle_out=scratch, count=scratch+4, input=scratch+8, output=scratch+12;
        const auto pid=call(p,"GetCurrentProcessId");
        const auto current=call(p,"GetCurrentProcess");
        CHECK(call(p,"OpenProcess",{0x1010,0,pid+1000})==0 && p.last_error==87);
        const auto query=call(p,"OpenProcess",{0x1000,1,pid});
        CHECK(query && call(p,"GetProcessId",{query})==pid);
        CHECK(call(p,"GetHandleInformation",{query,output})==1 && p.memory.load(output,32)==1);
        CHECK(call(p,"TerminateProcess",{query,27})==0 && p.last_error==5 && !p.exited());
        CHECK(call(p,"WaitForSingleObject",{query,0})==0xffffffffu && p.last_error==5);
        CHECK(call(p,"psapi.dll!EnumProcessModules",{query,0,0,count})==0 && p.last_error==5);
        CHECK(call(p,"DuplicateHandle",{current,query,current,handle_out,0x10,0,0})==0 && p.last_error==5);
        CHECK(call(p,"DuplicateHandle",{current,query,current,handle_out,0,0,2})==1);
        const auto duplicate=p.memory.load(handle_out,32);
        CHECK(call(p,"ReadProcessMemory",{duplicate,input,output,4,count})==0 && p.last_error==5);
        CHECK(call(p,"CloseHandle",{duplicate})==1 && call(p,"CloseHandle",{query})==1);

        CHECK(call(p,"psapi.dll!EnumProcesses",{0,0,count})==1 && p.memory.load(count,32)==0);
        CHECK(call(p,"psapi.dll!EnumProcesses",{output,4,count})==1 &&
              p.memory.load(count,32)==4 && p.memory.load(output,32)==pid);
        CHECK(call(p,"K32EnumProcessModules",{current,0,0,count})==1 && p.memory.load(count,32)>=4);
        p.memory.store(output+4,0x33aaccdd,32);
        CHECK(call(p,"psapi.dll!EnumProcessModules",{current,output,4,count})==1);
        CHECK(p.memory.load(output,32)==p.image_base && p.memory.load(output+4,32)==0x33aaccdd);
        const auto reader=call(p,"OpenProcess",{0x410,0,pid});
        p.memory.store(input,0x7aa851c2,32);
        CHECK(reader && call(p,"ReadProcessMemory",{reader,input,output,4,count})==1);
        CHECK(p.memory.load(output,32)==0x7aa851c2 && p.memory.load(count,32)==4);
        CHECK(call(p,"ReadProcessMemory",{reader,1,output,4,count})==0 && p.last_error==299);
        CHECK(p.memory.load(output,32)==0x7aa851c2 && p.memory.load(count,32)==0);
        CHECK(call(p,"IsBadWritePtr",{p.image_base,1})==1 && call(p,"IsBadWritePtr",{0,0})==0);
        CHECK(call(p,"CloseHandle",{reader})==1);
#ifdef _WIN32
        p.memory.store(output+40,0x93aaadce,32);
        CHECK(call(p,"psapi.dll!GetProcessMemoryInfo",{current,output,39})==0 &&
              p.last_error==ERROR_INSUFFICIENT_BUFFER);
        CHECK(call(p,"psapi.dll!GetProcessMemoryInfo",{current,output,43})==1);
        CHECK(p.memory.load(output,32)==40 && p.memory.load(output+12,32)>0 &&
              p.memory.load(output+40,32)==0x93aaadce);
        CHECK(call(p,"K32GetProcessMemoryInfo",{current,output,56})==1);
        const auto written=p.memory.load(output,32);
        CHECK(written==56 || written==44);
#endif
    }

    auto mutex_name=p.put_string("Local\\Win2Win-test-"+std::to_string(std::random_device{}()));
    auto mutex=call(p,"CreateMutexA",{0,0,mutex_name});
    CHECK(mutex && p.recent_transfers.back().last_error==0);
    auto same=call(p,"CreateMutexA",{0,1,mutex_name});
    CHECK(same && same!=mutex);
    CHECK(p.recent_transfers.back().completed && p.recent_transfers.back().last_error==183);
    CHECK(p.recent_transfers.back().thread_id==1 && p.recent_transfers.back().callback_depth==0);
    CHECK(call(p,"GetLastError")==183);
    CHECK(call(p,"WaitForSingleObject",{mutex,0xffffffffu})==0);
    CHECK(call(p,"WaitForSingleObject",{same,0xffffffffu})==0);
    CHECK(call(p,"ReleaseMutex",{same})==1 && call(p,"ReleaseMutex",{mutex})==1);
    CHECK(call(p,"ReleaseMutex",{mutex})==0);CHECK(call(p,"GetLastError")==288);
    CHECK(call(p,"CloseHandle",{mutex})==1);CHECK(call(p,"CloseHandle",{same})==1);
    {
        const auto name="Local\\Win2Win-owned-closed-"+std::to_string(std::random_device{}());
        const auto address=p.put_string(name);
#ifdef _WIN32
        struct NativeHandle {
            HANDLE value;
            ~NativeHandle(){if(value) ::CloseHandle(value);}
        };
        const auto native_wait=[](HANDLE handle) {
            DWORD result=WAIT_FAILED;
            std::thread waiter([&] {
                result=::WaitForSingleObject(handle,0);
                if(result==WAIT_OBJECT_0 || result==WAIT_ABANDONED) ::ReleaseMutex(handle);
            });
            waiter.join();
            return result;
        };

        // Native Windows keeps the owning thread's lock after its handle closes.
        const auto oracle_name=name+"-native";
        NativeHandle native_owner{::CreateMutexA(nullptr,TRUE,oracle_name.c_str())};
        NativeHandle native_alias{::OpenMutexA(SYNCHRONIZE,FALSE,oracle_name.c_str())};
        CHECK(native_owner.value && native_alias.value);
        CHECK(::CloseHandle(native_owner.value));
        native_owner.value=nullptr;
        CHECK(native_wait(native_alias.value)==WAIT_TIMEOUT);
        NativeHandle native_reopened{::OpenMutexA(SYNCHRONIZE,FALSE,oracle_name.c_str())};
        CHECK(native_reopened.value && ::ReleaseMutex(native_reopened.value));
        CHECK(native_wait(native_alias.value)==WAIT_OBJECT_0);
#endif
        const auto original=call(p,"CreateMutexA",{0,1,address});
        CHECK(original && call(p,"WaitForSingleObject",{original,0})==0);
#ifdef _WIN32
        NativeHandle observer{::OpenMutexA(SYNCHRONIZE,FALSE,name.c_str())};
        CHECK(observer.value);
        CHECK(native_wait(observer.value)==WAIT_TIMEOUT);
#endif
        CHECK(call(p,"CloseHandle",{original})==1);
#ifdef _WIN32
        CHECK(native_wait(observer.value)==WAIT_TIMEOUT);
#endif
        const auto reopened=call(p,"OpenMutexA",{0x100000,0,address});
        CHECK(reopened && call(p,"ReleaseMutex",{reopened})==1);
#ifdef _WIN32
        CHECK(native_wait(observer.value)==WAIT_TIMEOUT);
#endif
        CHECK(call(p,"ReleaseMutex",{reopened})==1);
#ifdef _WIN32
        CHECK(native_wait(observer.value)==WAIT_OBJECT_0);
#endif
        CHECK(call(p,"CloseHandle",{reopened})==1);
    }
    {
        const auto name=p.put_string("Local\\Win2Win-owned-unobserved-"+std::to_string(std::random_device{}()));
        const auto mutex=call(p,"CreateMutexA",{0,1,name});
        CHECK(mutex && p.last_error==0);
        CHECK(call(p,"CloseHandle",{mutex})==1);
        CHECK(call(p,"OpenMutexA",{0x100000,0,name})==0 && p.last_error==2);
        const auto recreated=call(p,"CreateMutexA",{0,0,name});
        CHECK(recreated && p.last_error==0);
        CHECK(call(p,"ReleaseMutex",{recreated})==0 && p.last_error==288);
        CHECK(call(p,"CloseHandle",{recreated})==1);
    }
    const auto automatic=call(p,"CreateEventA",{0,0,1,0});
    CHECK(automatic && call(p,"WaitForSingleObject",{automatic,0xffffffffu})==0);
    CHECK(call(p,"WaitForSingleObject",{automatic,0})==258);
    {
        const auto saved=p.cpu;
        fault([&]{call(p,"WaitForSingleObject",{automatic,0xffffffffu});},wr::FaultKind::budget);
        p.cpu=saved;
        CHECK(call(p,"WaitForSingleObject",{automatic,0})==258);
    }
    CHECK(call(p,"SetEvent",{automatic})==1 && call(p,"ResetEvent",{automatic})==1);
    CHECK(call(p,"WaitForSingleObject",{automatic,0})==258);
    CHECK(call(p,"SetEvent",{automatic})==1 && call(p,"WaitForSingleObject",{automatic,0})==0);
    CHECK(call(p,"CloseHandle",{automatic})==1);
    CHECK(call(p,"SetEvent",{automatic})==0 && p.last_error==6);

    const auto event_name=p.put_string("Win2Win-test-event");
    const auto manual=call(p,"CreateEventA",{0,1,0,event_name});
    const auto alias=call(p,"CreateEventA",{0,0,1,event_name});
    CHECK(manual && alias && manual!=alias && p.last_error==183);
    CHECK(call(p,"WaitForSingleObject",{alias,0})==258); // reopening ignores initial state
    CHECK(call(p,"CreateMutexA",{0,0,event_name})==0 && p.last_error==6);
    CHECK(call(p,"SetEvent",{manual})==1);
    CHECK(call(p,"WaitForSingleObject",{manual,0})==0 && call(p,"WaitForSingleObject",{alias,0})==0);
    CHECK(call(p,"CloseHandle",{manual})==1 && call(p,"ResetEvent",{alias})==1);
    CHECK(call(p,"WaitForSingleObject",{alias,1})==258);
    CHECK(call(p,"CloseHandle",{alias})==1);
    const auto reused=call(p,"CreateEventA",{0,0,1,event_name});
    CHECK(reused && p.last_error==0 && call(p,"WaitForSingleObject",{reused,0})==0);
    CHECK(call(p,"WaitForSingleObject",{reused,0})==258 && call(p,"CloseHandle",{reused})==1);
    {
        const auto first=call(p,"CreateEventA",{0,0,1,0});
        const auto second=call(p,"CreateEventA",{0,0,0,0});
        const auto mutex=call(p,"CreateMutexA",{0,0,0});
        const auto handles=p.allocate_bytes(4096);
        CHECK(first && second && mutex);
        p.memory.store(handles,first,32);
        p.memory.store(handles+4,second,32);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,1,0})==258);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==0); // timed-out wait-all leaves first signaled
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==258);
        CHECK(call(p,"SetEvent",{second})==1);
        CHECK(call(p,"WaitForMultipleObjectsEx",{2,handles,0,0,0})==1);
        CHECK(call(p,"SetEvent",{first})==1 && call(p,"SetEvent",{second})==1);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==0);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==1);
        CHECK(call(p,"SetEvent",{first})==1 && call(p,"SetEvent",{second})==1);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,1,0})==0);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==258);

        p.memory.store(handles,mutex,32);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,1,0})==258);
        CHECK(call(p,"ReleaseMutex",{mutex})==0 && p.last_error==288);
        CHECK(call(p,"SetEvent",{second})==1 && call(p,"WaitForMultipleObjects",{2,handles,1,0xffffffffu})==0);
        CHECK(call(p,"ReleaseMutex",{mutex})==1);

        p.memory.store(handles,first,32);
        p.memory.store(handles+4,first,32);
        CHECK(call(p,"SetEvent",{first})==1);
        call(p,"SetLastError",{0x1234});
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==0 && p.last_error==0x1234);
        CHECK(call(p,"WaitForSingleObject",{first,0})==258);
        CHECK(call(p,"SetEvent",{first})==1);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,1,0})==0xffffffffu && p.last_error==87);
        CHECK(call(p,"WaitForSingleObject",{first,0})==0);
        const auto current_thread=call(p,"GetCurrentThread");
        const auto current_process=call(p,"GetCurrentProcess");
        CHECK(call(p,"WaitForSingleObject",{current_thread,0})==258);
        CHECK(call(p,"WaitForSingleObjectEx",{current_process,0,1})==258);
        p.memory.store(handles+4,current_thread,32);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,1,0})==0xffffffffu && p.last_error==6);
        p.memory.store(handles+4,0xffffffffu,32);
        CHECK(call(p,"SetEvent",{first})==1);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,0,0})==0xffffffffu && p.last_error==6);
        CHECK(call(p,"WaitForSingleObject",{first,0})==0);
        CHECK(call(p,"WaitForMultipleObjects",{65,handles,0,0})==0xffffffffu && p.last_error==87);
        CHECK(call(p,"CloseHandle",{first})==1 && call(p,"CloseHandle",{second})==1 && call(p,"CloseHandle",{mutex})==1);
    }
    {
        const auto name=p.put_string("Win2Win-guest-semaphore");
        const auto own=call(p,"CreateSemaphoreA",{0,1,2,name});
        const auto wait_only=call(p,"OpenSemaphoreA",{0x100000,0,name});
        const auto release_only=call(p,"OpenSemaphoreA",{2,0,name});
        CHECK(own && wait_only && release_only);
        const auto alias=call(p,"CreateSemaphoreA",{0,2,2,name});
        CHECK(alias && p.last_error==183);
        CHECK(call(p,"CreateEventA",{0,0,0,name})==0 && p.last_error==6);
        CHECK(call(p,"ReleaseSemaphore",{wait_only,1,0})==0 && p.last_error==5);
        CHECK(call(p,"WaitForSingleObject",{release_only,0})==0xffffffffu && p.last_error==5);
        CHECK(call(p,"WaitForSingleObject",{wait_only,0})==0);
        CHECK(call(p,"WaitForSingleObject",{own,0})==258);
        const auto previous=p.allocate_bytes(4);
        CHECK(call(p,"ReleaseSemaphore",{release_only,2,previous})==1 && p.memory.load(previous,32)==0);
        p.memory.store(previous,0xdeadbeef,32);
        CHECK(call(p,"ReleaseSemaphore",{own,1,previous})==0 && p.last_error==298);
        CHECK(p.memory.load(previous,32)==0xdeadbeef);

        const auto gate=call(p,"CreateEventA",{0,0,0,0});
        const auto handles=p.allocate_bytes(8);
        p.memory.store(handles,wait_only,32);
        p.memory.store(handles+4,gate,32);
        CHECK(call(p,"WaitForMultipleObjects",{2,handles,1,0})==258);
        CHECK(call(p,"SetEvent",{gate})==1 && call(p,"WaitForMultipleObjects",{2,handles,1,0})==0);
        CHECK(call(p,"WaitForSingleObject",{alias,0})==0);
        CHECK(call(p,"WaitForSingleObject",{own,0})==258);

        CHECK(call(p,"CloseHandle",{own})==1 && call(p,"CloseHandle",{alias})==1);
        CHECK(call(p,"ReleaseSemaphore",{release_only,1,0})==1);
        CHECK(call(p,"WaitForSingleObject",{wait_only,0})==0);
        CHECK(call(p,"CloseHandle",{wait_only})==1 && call(p,"CloseHandle",{release_only})==1);
        CHECK(call(p,"CloseHandle",{gate})==1);
        CHECK(call(p,"OpenSemaphoreA",{0x100000,0,name})==0 && p.last_error==2);
    }
    {
        wr::ProcessOptions options;
        options.guest_processor_count = 2;
        wr::Process locks(step, options);
        locks.load(image());
        const auto address = locks.allocate_bytes(24);
        constexpr wr::U32 debug_flag = 0x01000000u;
        for (const auto flags : {0u,1u,debug_flag}) {
            locks.set_error(123);
            CHECK(call(locks,"InitializeCriticalSectionEx",{address,4000,flags})==1);
            CHECK(locks.last_error==123);
            CHECK(locks.memory.load(address,32)==0xffffffffu);
            CHECK(locks.memory.load(address+4,32)==0xffffffffu);
            CHECK(locks.memory.load(address+8,32)==0);
            CHECK(locks.memory.load(address+20,32)==(4000u|(flags&debug_flag)));
            CHECK(call(locks,"SetCriticalSectionSpinCount",{address,1234})==4000);
            CHECK(locks.memory.load(address+20,32)==(1234u|(flags&debug_flag)));
            CHECK(call(locks,"TryEnterCriticalSection",{address})==1);
            call(locks,"LeaveCriticalSection",{address});
            call(locks,"DeleteCriticalSection",{address});
        }
        locks.memory.fill(address,24,0xa5);
        CHECK(call(locks,"InitializeCriticalSectionEx",{address,4000,0x80000000u})==0 && locks.last_error==87);
        CHECK(call(locks,"InitializeCriticalSectionEx",{address,0xab000fa0u,0})==0 && locks.last_error==87);
        for (wr::U32 offset=0; offset<24; offset+=4)
            CHECK(locks.memory.load(address+offset,32)==0xa5a5a5a5u);
        CHECK(call(locks,"InitializeCriticalSectionAndSpinCount",{address,500})==1);
        CHECK(call(locks,"SetCriticalSectionSpinCount",{address,1234})==500);
        call(locks,"DeleteCriticalSection",{address});
    }
    {
        const auto storage=p.allocate_bytes(24);
        for (const auto [dll,name] : {
                 std::pair{"kernel32.dll","InitializeSListHead"},
                 std::pair{"ntdll.dll","RtlInitializeSListHead"}}) {
            p.memory.fill(storage,24,0xa5);
            p.set_error(123);
            const auto initializer=p.resolve(dll,name,false);
            CHECK(initializer!=0);
            const auto signature=p.import_stack_signature(dll,name);
            CHECK(signature && signature->argument_slots==1 && !signature->caller_cleans_stack);
            const std::array<wr::U32,1> args{storage+8};
            p.callback(initializer,args);
            CHECK(p.last_error==123);
            for (wr::U32 offset=0; offset<24; offset+=4)
                CHECK(p.memory.load(storage+offset,32)==(offset==8 || offset==12 ? 0u : 0xa5a5a5a5u));
        }
    }
    {
        wr::ProcessOptions options;
        options.image_name="module-test.exe";
        wr::Process modules(step,options);
        modules.load(image());
        const auto output=modules.allocate_bytes(128);
        const std::u16string_view main=u"C:\\Win2Win\\module-test.exe";
        const auto length=wr::U32(main.size());
        for (const auto capacity : {0u,1u,3u,length,length+1}) {
            modules.memory.fill(output,128,0xa5);
            modules.set_error(123);
            const auto result=call(modules,"GetModuleFileNameW",{0,output,capacity});
            CHECK(result==std::min(capacity,length));
            CHECK(modules.last_error==(capacity<=length?122u:0u));
            if (capacity) CHECK(modules.read_wstring(output)==main.substr(0,capacity-1));
            CHECK(modules.memory.load(output+capacity*2,16)==0xa5a5u);
        }
        CHECK(call(modules,"GetModuleFileNameW",{modules.image_base,output,64})==length);
        CHECK(modules.read_wstring(output)==main);
        const auto kernel=modules.module("kernel32.dll",true);
        CHECK(call(modules,"GetModuleFileNameW",{kernel,output,64})==23);
        CHECK(modules.read_wstring(output)==u"C:\\Win2Win\\kernel32.dll");
        modules.memory.fill(output,128,0xa5);
        CHECK(call(modules,"GetModuleFileNameW",{0x12340000u,output,2})==0);
        CHECK(modules.last_error==126 && modules.memory.load(output,32)==0xa5a50000u);
    }
    {
        const auto storage=p.allocate_bytes(32);
        const auto head=storage+8, a=storage+16, b=storage+24;
        constexpr wr::U32 tag=0x34120000;
        p.memory.fill(storage,32,0xa5);
        call(p,"InitializeSListHead",{head});
        p.memory.store(head+4,tag,32);
        const auto first=p.resolve("ntdll.dll","RtlFirstEntrySList",false);
        CHECK(first!=0);
        const std::array<wr::U32,1> args{head};
        p.set_error(123);
        CHECK(call(p,"InterlockedPushEntrySList",{head,a})==0);
        CHECK(call(p,"InterlockedPushEntrySList",{head,b})==a);
        CHECK(p.callback(first,args)==b);
        CHECK(call(p,"QueryDepthSList",{head})==2);
        CHECK(p.memory.load(head+4,32)==(tag|2) && p.memory.load(b,32)==a);
        CHECK(call(p,"InterlockedPopEntrySList",{head})==b);
        CHECK(p.memory.load(b,32)==a && p.memory.load(head+4,32)==(tag|1));
        CHECK(call(p,"InterlockedFlushSList",{head})==a);
        CHECK(call(p,"InterlockedFlushSList",{head})==0);
        CHECK(call(p,"InterlockedPopEntrySList",{head})==0);
        CHECK(p.callback(first,args)==0 && call(p,"QueryDepthSList",{head})==0);
        CHECK(p.last_error==123 && p.memory.load(head+4,32)==tag);
        CHECK(p.memory.load(storage+4,32)==0xa5a5a5a5u);
        CHECK(p.memory.load(b+4,32)==0xa5a5a5a5u);
    }
    auto cs=p.allocate_bytes(24);call(p,"InitializeCriticalSection",{cs});call(p,"EnterCriticalSection",{cs});call(p,"EnterCriticalSection",{cs});CHECK(p.memory.load(cs+8,32)==2);call(p,"LeaveCriticalSection",{cs});call(p,"LeaveCriticalSection",{cs});CHECK(p.memory.load(cs+4,32)==0xffffffffu);call(p,"DeleteCriticalSection",{cs});
    {
        wr::Process locks(step);
        locks.load(image());
        const auto page=locks.allocate_bytes(8192);
        const auto address=page+4096;
        CHECK(call(locks,"InitializeCriticalSectionAndSpinCount",{address,4000})==1);
        CHECK(locks.memory.load(address+20,32)==0);
        CHECK(call(locks,"SetCriticalSectionSpinCount",{address,1234})==0);
        CHECK(call(locks,"TryEnterCriticalSection",{address})==1);
        CHECK(call(locks,"TryEnterCriticalSection",{address})==1);
        CHECK(locks.memory.load(address+8,32)==2 && locks.memory.load(address+12,32)==1);
        const auto saved_cpu=locks.cpu;
        locks.memory.protect(address,4096,wr::Memory::Read);
        fault([&]{call(locks,"TryEnterCriticalSection",{address});},wr::FaultKind::memory);
        locks.cpu=saved_cpu;
        CHECK(locks.memory.load(address+8,32)==2);
        locks.memory.protect(address,4096,wr::Memory::Read|wr::Memory::Write);
        call(locks,"LeaveCriticalSection",{address});
        call(locks,"LeaveCriticalSection",{address});
        CHECK(locks.memory.load(address+4,32)==0xffffffffu && locks.memory.load(address+12,32)==0);
        call(locks,"DeleteCriticalSection",{address});
        fault([&]{call(locks,"TryEnterCriticalSection",{address});},wr::FaultKind::unsupported);
    }
    auto env=call(p,"GetEnvironmentStringsW");CHECK(p.memory.load(env,32)==0);CHECK(call(p,"FreeEnvironmentStringsA",{env})==0);CHECK(call(p,"FreeEnvironmentStringsW",{env})==1);
    auto name=p.put_string("ALPHA"),value=p.put_string("beta");CHECK(call(p,"SetEnvironmentVariableA",{name,value})==1);env=call(p,"GetEnvironmentStringsA");CHECK(p.read_string(env)=="ALPHA=beta");CHECK(call(p,"FreeEnvironmentStringsA",{env})==1);
    {
        wr::Process variables(step);
        variables.load(image());
        const auto buffer=variables.allocate_bytes(4096);
        const auto ansi_name=variables.put_string("N\xc9");
        const auto wide_name=variables.put_wstring(u"n\u00e9");
        const auto ansi_value=variables.put_string("caf\xe9");
        CHECK(call(variables,"SetEnvironmentVariableA",{ansi_name,ansi_value})==1);
        variables.set_error(123);
        CHECK(call(variables,"GetEnvironmentVariableA",{ansi_name,0,0})==5);
        CHECK(call(variables,"GetEnvironmentVariableW",{wide_name,0,0})==5);
        variables.memory.store(buffer,0x12345678,32);
        CHECK(call(variables,"GetEnvironmentVariableA",{ansi_name,buffer,4})==5);
        CHECK(variables.memory.load(buffer,32)==0x12345678);
        CHECK(call(variables,"GetEnvironmentVariableW",{wide_name,buffer,5})==4);
        CHECK(variables.read_wstring(buffer)==u"caf\u00e9" && variables.last_error==123);

        const auto oem=call(variables,"GetEnvironmentStringsA");
        CHECK(variables.read_string(oem)=="N\x90=caf\x82" && variables.memory.load(oem+8,8)==0);
        CHECK(call(variables,"FreeEnvironmentStringsA",{oem})==1);
        CHECK(call(variables,"SetEnvironmentVariableW",{wide_name,variables.put_wstring(u"\u20ac")})==1);
        CHECK(variables.state().environment.size()==1);
        CHECK(call(variables,"GetEnvironmentVariableA",{ansi_name,buffer,2})==1);
        CHECK(variables.memory.load(buffer,16)==0x80);

        CHECK(call(variables,"SetEnvironmentVariableW",{wide_name,variables.put_wstring(u"")})==1);
        variables.set_error(99);
        CHECK(call(variables,"GetEnvironmentVariableW",{wide_name,0,0})==1);
        CHECK(call(variables,"GetEnvironmentVariableW",{wide_name,buffer,1})==0);
        CHECK(variables.memory.load(buffer,16)==0 && variables.last_error==99);
        CHECK(call(variables,"SetEnvironmentVariableA",{ansi_name,0})==1);
        variables.memory.store(buffer,0xabcdef01,32);
        CHECK(call(variables,"GetEnvironmentVariableW",{wide_name,buffer,10})==0);
        CHECK(variables.last_error==203 && variables.memory.load(buffer,32)==0xabcdef01);
        CHECK(call(variables,"SetEnvironmentVariableW",{wide_name,0})==1);
        CHECK(call(variables,"GetEnvironmentVariableA",{0,buffer,10})==0 && variables.last_error==203);
    }
    auto source=p.put_string("Hello"),destination=p.allocate_bytes(64);CHECK(call(p,"MultiByteToWideChar",{1252,0,source,0xffffffffu,0,0})==6);
    CHECK(call(p,"MultiByteToWideChar",{1252,0,source,0xffffffffu,destination,5})==0);CHECK(call(p,"GetLastError")==122);
    CHECK(call(p,"MultiByteToWideChar",{1252,0,source,0xffffffffu,destination,6})==6);CHECK(p.read_wstring(destination)==u"Hello");
    CHECK(call(p,"WideCharToMultiByte",{1252,0,destination,0xffffffffu,output,64,0,0})==6);CHECK(p.read_string(output)=="Hello");

    auto drive=p.put_string("C:\\"),volume=p.allocate_bytes(1024);
    CHECK(call(p,"GetLogicalDrives")==4);CHECK(call(p,"GetDriveTypeA",{drive})>=2);
    CHECK(call(p,"GetVolumeInformationA",{drive,volume,256,volume+512,volume+516,volume+520,volume+256,256})==1);CHECK(p.memory.load(volume+516,32)>0);CHECK(!p.read_string(volume+256).empty());
#ifdef _WIN32
    // Compare the marshalled virtual C: information against its actual host root.
    // The native API documents MAX_PATH+1 as its maximum output buffer size.
    char native_label[MAX_PATH+1]{},native_fs[MAX_PATH+1]{};DWORD serial{},max_component{},volume_flags{};
    auto host_root=p.options.data_root.root_path().string();
    CHECK(::GetVolumeInformationA(host_root.c_str(),native_label,sizeof(native_label),&serial,&max_component,&volume_flags,native_fs,sizeof(native_fs)));
    CHECK(p.read_string(volume)==native_label && p.read_string(volume+256)==native_fs);
    CHECK(p.memory.load(volume+512,32)==serial && p.memory.load(volume+516,32)==max_component && p.memory.load(volume+520,32)==volume_flags);
#endif
    // Optional buffers stay optional; a size error cannot corrupt guest outputs.
    CHECK(call(p,"GetVolumeInformationA",{drive,0,0,0,0,0,0,0})==1);
    p.memory.store(volume,0x12345678,32);
    CHECK(call(p,"GetVolumeInformationA",{drive,volume,0,0,0,0,0,0})==0);
    CHECK(call(p,"GetLastError")==122 && p.memory.load(volume,32)==0x12345678);
    constexpr char plain_message[]="Win2Win plain message";
    constexpr auto plain_message_size=sizeof(plain_message)-1;
    auto message=p.put_string(plain_message);CHECK(call(p,"FormatMessageA",{0x600,message,0,0,volume,256,0})==plain_message_size);CHECK(p.read_string(volume)==plain_message);
    CHECK(call(p,"FormatMessageA",{0x600,message,0,0,volume,1,0})==0);CHECK(call(p,"GetLastError")==122);
    CHECK(call(p,"FormatMessageA",{0x700,message,0,0,volume,256,0})==plain_message_size);auto allocated_message=p.memory.load(volume,32);CHECK(p.read_string(allocated_message)==plain_message);CHECK(call(p,"LocalFree",{allocated_message})==0);
    {auto saved=p.cpu;auto name_buf=p.allocate_bytes(512);p.memory.store(name_buf,1,32);const auto user=p.resolve("advapi32.dll","GetUserNameA");
     for(auto capacity:{1u,256u}){p.memory.store(name_buf,capacity,32);wr::push(p.cpu,p.memory,name_buf);wr::push(p.cpu,p.memory,name_buf+8);wr::push(p.cpu,p.memory,saved.eip);p.cpu.eip=user;CHECK(p.dispatch_api());CHECK(p.memory.load(name_buf,32)==p.options.user_name.size()+1);CHECK(p.cpu.r[wr::EAX]==(capacity>1?1u:0u));CHECK(p.cpu.r[wr::ESP]==saved.r[wr::ESP]);}
     CHECK(p.read_string(name_buf+8)==p.options.user_name);}
#ifdef _WIN32
    auto a=p.put_string("alpha"),b=p.put_string("ALPHA");auto aw=p.put_wstring(u"alpha"),bw=p.put_wstring(u"ALPHA");
    for(auto flags:{0u,1u}){CHECK(call(p,"CompareStringA",{0x409,flags,a,0xffffffffu,b,0xffffffffu})==unsigned(::CompareStringA(0x409,flags,"alpha",-1,"ALPHA",-1)));CHECK(call(p,"CompareStringW",{0x409,flags,aw,5,bw,5})==unsigned(::CompareStringW(0x409,flags,L"alpha",5,L"ALPHA",5)));}
    char native_message[512]{};auto native_size=::FormatMessageA(0x1200,nullptr,2,0x409,native_message,512,nullptr);CHECK(native_size);
    CHECK(call(p,"FormatMessageA",{0x1200,0,2,0x409,volume,512,0})==native_size);CHECK(p.read_string(volume)==native_message);
#endif
    auto time_buffer=p.allocate_bytes(256);const std::uint64_t epoch=116444736000000000ull;
    p.state().clock_start-=std::chrono::milliseconds(1234);
    const auto before_milliseconds=call(p,"GetTickCount"),multimedia_milliseconds=call(p,"winmm.dll!timeGetTime"),after_milliseconds=call(p,"GetTickCount");
    CHECK(multimedia_milliseconds-before_milliseconds<=after_milliseconds-before_milliseconds);
    p.memory.store(time_buffer,0xa5a5a5a5u,32);p.memory.store(time_buffer+4,0x5a5a5a5au,32);p.memory.store(time_buffer+8,0x12345678u,32);
    CHECK(call(p,"winmm.dll!timeGetDevCaps",{time_buffer,8})==0);
    const auto minimum_period=p.memory.load(time_buffer,32),maximum_period=p.memory.load(time_buffer+4,32);
    CHECK(minimum_period && minimum_period<=maximum_period && p.memory.load(time_buffer+8,32)==0x12345678u);
    p.memory.store(time_buffer,0xa5a5a5a5u,32);p.memory.store(time_buffer+4,0x5a5a5a5au,32);
    CHECK(call(p,"winmm.dll!timeGetDevCaps",{time_buffer,7})==97);
    CHECK(p.memory.load(time_buffer,32)==0xa5a5a5a5u && p.memory.load(time_buffer+4,32)==0x5a5a5a5au);
    CHECK(call(p,"winmm.dll!timeGetDevCaps",{0,8})==97);
    {const auto saved=p.cpu;fault([&]{call(p,"winmm.dll!timeGetDevCaps",{0xfffffffcu,8});},wr::FaultKind::memory);p.cpu=saved;}
    CHECK(call(p,"winmm.dll!timeEndPeriod",{minimum_period})==97);
    CHECK(call(p,"winmm.dll!timeBeginPeriod",{minimum_period})==0);CHECK(call(p,"winmm.dll!timeBeginPeriod",{minimum_period})==0);
    CHECK(p.state().timer_periods.at(minimum_period)==2);
    CHECK(call(p,"winmm.dll!timeEndPeriod",{minimum_period})==0);CHECK(call(p,"winmm.dll!timeEndPeriod",{minimum_period})==0);
    CHECK(p.state().timer_periods.empty());CHECK(call(p,"winmm.dll!timeEndPeriod",{minimum_period})==97);
    if(minimum_period)CHECK(call(p,"winmm.dll!timeBeginPeriod",{minimum_period-1})==97);
    if(maximum_period!=0xffffffffu)CHECK(call(p,"winmm.dll!timeBeginPeriod",{maximum_period+1})==97);
    CHECK(call(p,"QueryPerformanceFrequency",{time_buffer})==1);const auto frequency=std::uint64_t(p.memory.load(time_buffer,32))|(std::uint64_t(p.memory.load(time_buffer+4,32))<<32);CHECK(frequency>0);
    CHECK(call(p,"QueryPerformanceCounter",{time_buffer})==1);const auto counter=std::uint64_t(p.memory.load(time_buffer,32))|(std::uint64_t(p.memory.load(time_buffer+4,32))<<32);CHECK(counter>0);
    call(p,"GetSystemTimeAsFileTime",{time_buffer});const auto now_ticks=std::uint64_t(p.memory.load(time_buffer,32))|(std::uint64_t(p.memory.load(time_buffer+4,32))<<32);CHECK(now_ticks>epoch);
    p.memory.store(time_buffer,wr::U32(epoch),32);p.memory.store(time_buffer+4,wr::U32(epoch>>32),32);
    CHECK(call(p,"FileTimeToSystemTime",{time_buffer,time_buffer+32})==1);CHECK(p.memory.load(time_buffer+32,16)==1970);CHECK(p.memory.load(time_buffer+34,16)==1);CHECK(p.memory.load(time_buffer+36,16)==4);CHECK(p.memory.load(time_buffer+38,16)==1);
    {
        const auto system=p.allocate_bytes(32), filetime=system+16, dos=system+24;
        const std::array<wr::U32,8> leap{2000,2,99,29,12,34,3,999};
        for(unsigned i=0;i<leap.size();++i)p.memory.store(system+i*2,leap[i],16);
        CHECK(call(p,"SystemTimeToFileTime",{system,filetime})==1);
        CHECK(call(p,"FileTimeToDosDateTime",{filetime,dos,dos+2})==1);
        CHECK(p.memory.load(dos,16)==0x285d && p.memory.load(dos+2,16)==0x6442);
        CHECK(call(p,"DosDateTimeToFileTime",{0x285d,0x6442,filetime})==1);
        CHECK(p.memory.load(filetime,32)==0x43530600u && p.memory.load(filetime+4,32)==0x01bf82b1u);
        CHECK(call(p,"DosDateTimeToFileTime",{0x285e,0x6442,filetime})==0 && p.last_error==87);
        p.memory.store(system,1900,16);
        CHECK(call(p,"SystemTimeToFileTime",{system,filetime})==0 && p.last_error==87);
        CHECK(p.memory.load(filetime,32)==0x43530600u && p.memory.load(filetime+4,32)==0x01bf82b1u);
    }
    CHECK(call(p,"GetTimeZoneInformation",{time_buffer+64})!=0xffffffffu);
    {
        wr::ProcessOptions options;
        options.run_hot_blocks=true;
        constexpr wr::U32 watched[]{0x401000};
        wr::Process process(hot_worker_order_step,options,unexpected_hot_block,watched);
        process.load(image());
        CHECK(process.create_guest_thread(0x401010,0,0,false,0));
        CHECK(process.run()==19);
        CHECK(process.executed_instructions==3);
    }
    auto path=std::filesystem::temp_directory_path()/("win2win-process-"+std::to_string(std::random_device{}())+"-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(path);{std::ofstream out(path/"sample.bin",std::ios::binary);out<<"ABCDEFGHIJ";}
    test_cached_file_seek(path);
    test_mixed_file_cursor(path);
    wr::ProcessOptions file_options;file_options.data_root=path;wr::Process files(step,file_options);files.load(image());
    const auto filename=files.put_string("sample.bin"),file_buffer=files.allocate_bytes(128),count=files.allocate_bytes(4);
    {
        const auto mode_root=path/"file-mode";
        std::filesystem::create_directories(mode_root);
        { std::ofstream out(mode_root/u8"mode-\u201a.bin",std::ios::binary); out << 'A'; }
        { std::ofstream out(mode_root/u8"mode-\u00e9.bin",std::ios::binary); out << 'O'; }
        auto mode_options=file_options;
        mode_options.data_root=mode_root;
        wr::Process process(step,mode_options);
        process.load(image());
        const auto name=process.put_string("mode-\x82.bin");
        const auto wide=process.put_wstring(u"mode-\u00e9.bin");
        const auto output=process.allocate_bytes(4096);
        const auto read=[&](const char* api,wr::U32 filename) {
            const auto handle=call(process,api,{filename,0x80000000u,1,0,3,0,0});
            CHECK(handle!=0xffffffffu);
            CHECK(call(process,"ReadFile",{handle,output,1,output+4,0})==1);
            CHECK(process.memory.load(output+4,32)==1);
            CHECK(call(process,"CloseHandle",{handle})==1);
            return process.memory.load(output,8);
        };
        process.set_error(123);
        CHECK(call(process,"AreFileApisANSI")==1 && process.last_error==123);
        CHECK(read("CreateFileA",name)=='A');
        process.set_error(123);
        call(process,"SetFileApisToOEM");
        CHECK(call(process,"AreFileApisANSI")==0 && process.last_error==123);
        CHECK(call(files,"AreFileApisANSI")==1);
        CHECK(read("CreateFileA",name)=='O' && read("CreateFileW",wide)=='O');
        const auto enumeration=call(process,"FindFirstFileA",{name,output});
        CHECK(enumeration!=0xffffffffu && process.read_string(output+44)=="mode-\xe9.bin");
        CHECK(call(process,"FindClose",{enumeration})==1);
        const auto filename_part=output+1024;
        CHECK(call(process,"SearchPathA",{process.put_string("."),name,0,512,output,filename_part})>0);
        CHECK(process.read_string(process.memory.load(filename_part,32))=="mode-\xe9.bin");
        const auto snapshot=mode_root/"mode.w2wsnap";
        process.save_snapshot(snapshot);
        process.set_error(123);
        call(process,"SetFileApisToANSI");
        CHECK(call(process,"AreFileApisANSI")==1 && process.last_error==123);
        CHECK(read("CreateFileA",name)=='A');
        process.load_snapshot(snapshot);
        CHECK(call(process,"AreFileApisANSI")==0);
        CHECK(read("CreateFileA",name)=='O');
    }
    const auto absolute_filename=files.put_string("C:\\Win2Win\\sample.bin");
    auto absolute_handle=call(files,"CreateFileA",{absolute_filename,0x80000000u,1,0,3,0x80,0});
    CHECK(absolute_handle!=0xffffffffu);CHECK(call(files,"CloseHandle",{absolute_handle})==1);
    auto handle=call(files,"CreateFileA",{filename,0x80000000u,1,0,3,0x08000080u,0});CHECK(handle!=0xffffffffu);
    CHECK(call(files,"GetFileSize",{handle,0})==10);CHECK(call(files,"SetFilePointer",{handle,3,0,0})==3);
    CHECK(call(files,"ReadFile",{handle,file_buffer,4,count,0})==1);CHECK(files.memory.load(count,32)==4);CHECK(files.memory.load(file_buffer,32)==0x47464544u);
    CHECK(call(files,"SetFilePointer",{handle,0xfffffffeu,0,2})==8);CHECK(call(files,"ReadFile",{handle,file_buffer,16,count,0})==1);CHECK(files.memory.load(count,32)==2);
    CHECK(call(files,"SetFilePointerEx",{handle,3,1,file_buffer,0})==1);
    CHECK(files.memory.load(file_buffer,32)==3 && files.memory.load(file_buffer+4,32)==1);
    CHECK(call(files,"GetFileSize",{handle,0})==10);
    CHECK(call(files,"SetFilePointerEx",{handle,0xfffffffeu,0xffffffffu,file_buffer,1})==1);
    CHECK(files.memory.load(file_buffer,32)==1 && files.memory.load(file_buffer+4,32)==1);
    CHECK(call(files,"SetFilePointerEx",{handle,0xfffffff4u,0xffffffffu,0,2})==0 && files.last_error==131);
    CHECK(call(files,"SetFilePointerEx",{handle,0,0,file_buffer,1})==1 && files.memory.load(file_buffer,32)==1);
    CHECK(call(files,"SetFileTime",{handle,0,0,file_buffer})==0 && files.last_error==5);
    auto info=files.allocate_bytes(512);CHECK(call(files,"GetFileInformationByHandle",{handle,info})==1);CHECK(files.memory.load(info+36,32)==10);
    const auto pattern=files.put_string("*.bin");auto found=call(files,"FindFirstFileA",{pattern,info});CHECK(found!=0xffffffffu);CHECK(files.read_string(info+44)=="sample.bin");CHECK(files.memory.load(info+32,32)==10);CHECK(call(files,"FindNextFileA",{found,info})==0);CHECK(call(files,"GetLastError")==18);CHECK(call(files,"FindClose",{found})==1);CHECK(call(files,"FindClose",{found})==0);
    CHECK(call(files,"WriteFile",{handle,file_buffer,2,count,0})==0);CHECK(call(files,"GetLastError")==5);CHECK(call(files,"CloseHandle",{handle})==1);
    CHECK(call(files,"CreateFileA",{filename,0x40000000u,3,0,2,0x80,0})==0xffffffffu);CHECK(std::filesystem::file_size(path/"sample.bin")==10);
    file_options.allow_file_write=true;wr::Process writer(step,file_options);writer.load(image());const auto wn=writer.put_string("sample.bin"),wd=writer.put_string("xyz"),wc=writer.allocate_bytes(4);
    handle=call(writer,"CreateFileA",{wn,0xc0000000u,3,0,3,0x80,0});CHECK(handle!=0xffffffffu);CHECK(call(writer,"WriteFile",{handle,wd,3,wc,0})==1);
    CHECK(call(writer,"FlushFileBuffers",{handle})==1);CHECK(call(writer,"SetEndOfFile",{handle})==1);CHECK(call(writer,"GetFileSize",{handle,0})==3);CHECK(call(writer,"CloseHandle",{handle})==1);
    {
        const auto stamp=writer.allocate_bytes(128);
        CHECK(call(writer,"DosDateTimeToFileTime",{0x285d,0x6442,stamp})==1);
        const auto file=call(writer,"CreateFileA",{wn,0x40000000u,3,0,3,0x80,0});
        CHECK(file!=0xffffffffu && call(writer,"SetFileTime",{file,0,0,stamp})==1);
        CHECK(call(writer,"CloseHandle",{file})==1);
        const auto reader=call(writer,"CreateFileA",{wn,0x80000000u,3,0,3,0x80,0});
        CHECK(reader!=0xffffffffu && call(writer,"GetFileInformationByHandle",{reader,stamp+16})==1);
        CHECK(writer.memory.load(stamp+36,32)==writer.memory.load(stamp,32));
        CHECK(writer.memory.load(stamp+40,32)==writer.memory.load(stamp+4,32));
        CHECK(call(writer,"CloseHandle",{reader})==1);
    }
    std::ifstream file_read(path/"sample.bin",std::ios::binary);std::string file_text((std::istreambuf_iterator<char>(file_read)),{});CHECK(file_text=="xyz");file_read.close();
    {
        auto tracing_options=file_options;
        tracing_options.trace_apis={"CreateFileW"};
        wr::Process tracing(step,tracing_options);tracing.load(image());
        const auto missing=tracing.put_wstring(u"\\absent-\u96ea.bin");
        CHECK(call(tracing,"CreateFileW",{missing,0x80000000u,3,0,3,0x80,0})==0xffffffffu);
        for(unsigned n=0;n<40;++n)CHECK(call(tracing,"GetLastError")==2);
        const auto report=tracing.report();
        CHECK(report.find("\"api\":\"kernel32.dll!CreateFileW\"")>report.find("\"traced_transfers\":["));
        CHECK(report.find("\"detail\":\"\\\\absent-\\u96ea.bin\",\"completed\":true,\"result\":4294967295,\"last_error\":2")!=std::string::npos);
        CHECK(report.find("\"omitted_traced_transfers\":0")!=std::string::npos);
    }
    const auto readonly_copy=files.put_string("readonly-copy.bin");
    CHECK(call(files,"CopyFileA",{filename,readonly_copy,0})==0 && files.last_error==5);
    CHECK(!std::filesystem::exists(path/"readonly-copy.bin"));
    const auto copied=writer.put_string("copied.bin"),blocked=writer.put_string("blocked-copy.bin");
    const auto guest_root=writer.put_string("C:\\Win2Win");
    CHECK(call(writer,"CopyFileA",{wn,guest_root,0})==0 && writer.last_error==5);
    CHECK(call(writer,"CopyFileA",{guest_root,blocked,0})==0 && writer.last_error==5);
    auto copy_source=call(writer,"CreateFileA",{wn,0x80000000u,0,0,3,0x80,0});CHECK(copy_source!=0xffffffffu);
    CHECK(call(writer,"CopyFileA",{wn,blocked,0})==0 && writer.last_error==32);
    CHECK(!std::filesystem::exists(path/"blocked-copy.bin"));CHECK(call(writer,"CloseHandle",{copy_source})==1);
    {std::ofstream collision(path/"copied.bin",std::ios::binary);collision<<"preserve";}
    CHECK(call(writer,"CopyFileA",{wn,copied,1})==0 && writer.last_error==80);
    {std::ifstream preserved(path/"copied.bin",std::ios::binary);std::string text((std::istreambuf_iterator<char>(preserved)),{});CHECK(text=="preserve");}
    CHECK(call(writer,"CopyFileA",{wn,copied,0})==1);
    {std::ifstream copy_read(path/"copied.bin",std::ios::binary);std::string text((std::istreambuf_iterator<char>(copy_read)),{});CHECK(text=="xyz");}
    auto copy_destination=call(writer,"CreateFileA",{copied,0x80000000u,1,0,3,0x80,0});CHECK(copy_destination!=0xffffffffu);
    CHECK(call(writer,"CopyFileA",{wn,copied,0})==0 && writer.last_error==32);
    CHECK(call(writer,"CloseHandle",{copy_destination})==1);
    CHECK(call(writer,"DeleteFileA",{copied})==1);
    auto renamed=writer.put_string("renamed.bin");CHECK(call(writer,"MoveFileA",{wn,renamed})==1);CHECK(!std::filesystem::exists(path/"sample.bin"));
    {std::ofstream collision(path/"sample.bin");collision<<"preserve";}CHECK(call(writer,"MoveFileA",{renamed,wn})==0);CHECK(std::filesystem::file_size(path/"sample.bin")==8);CHECK(call(writer,"DeleteFileA",{wn})==1);CHECK(call(writer,"MoveFileA",{renamed,wn})==1);
    CHECK(call(writer,"SetFileAttributesA",{wn,1})==1);CHECK(call(writer,"GetFileAttributesA",{wn})&1u);CHECK(call(writer,"SetFileAttributesA",{wn,0x80})==1);CHECK(!(call(writer,"GetFileAttributesA",{wn})&1u));
    auto folder=writer.put_string("directory");CHECK(call(writer,"CreateDirectoryA",{folder,0})==1);CHECK(call(writer,"CreateDirectoryA",{folder,0})==0);CHECK(call(writer,"GetLastError")==183);CHECK(call(writer,"RemoveDirectoryA",{folder})==1);
    {
        const auto relative=writer.put_string("rooted");
        const auto rooted=writer.put_wstring(u"\\rooted\\");
        CHECK(call(files,"CreateDirectoryA",{files.put_string("\\rooted\\"),0})==0 && files.last_error==5);
        CHECK(!std::filesystem::exists(path/"rooted"));
        CHECK(call(writer,"CreateDirectoryW",{rooted,0})==1);
        CHECK(std::filesystem::is_directory(path/"rooted"));
        CHECK(call(writer,"GetFileAttributesA",{relative})&16u);
        CHECK(call(writer,"RemoveDirectoryA",{relative})==1);
        CHECK(call(writer,"RemoveDirectoryA",{writer.put_string("\\")})==0 && writer.last_error==5);
        for(const auto invalid:{"\\\\server\\share","\\\\.\\device","\\..\\outside"}) {
            const auto name=writer.put_string(invalid);
            const auto saved_cpu=writer.cpu;
            fault([&]{call(writer,"CreateDirectoryA",{name,0});},wr::FaultKind::unsupported);
            writer.cpu=saved_cpu;
        }
    }
    auto exclusive=call(writer,"CreateFileA",{wn,0x80000000u,0,0,3,0x80,0});CHECK(exclusive!=0xffffffffu);CHECK(call(writer,"CreateFileA",{wn,0x80000000u,3,0,3,0x80,0})==0xffffffffu);CHECK(call(writer,"GetLastError")==32);CHECK(call(writer,"DeleteFileA",{wn})==0);CHECK(call(writer,"GetLastError")==32);CHECK(call(writer,"CloseHandle",{exclusive})==1);CHECK(call(writer,"DeleteFileA",{wn})==1);
    {
        const auto directory=writer.put_wstring(u"unicod\u00e9");
        CHECK(call(files,"CreateDirectoryW",{files.put_wstring(u"unicod\u00e9"),0})==0 && files.last_error==5);
        CHECK(call(writer,"CreateDirectoryW",{directory,0})==1);
        const auto cafe=writer.put_wstring(u"C:\\Win2Win\\unicod\u00e9\\caf\u00e9.bin");
        const auto cafe_ansi=writer.put_string("unicod\xe9\\caf\xe9.bin");
        const auto snow=writer.put_wstring(u"unicod\u00e9\\\u96ea.bin");
        auto wide=call(writer,"CreateFileW",{cafe,0xc0000000u,0,0,1,0x80,0});
        CHECK(wide!=0xffffffffu);
        CHECK(call(writer,"WriteFile",{wide,wd,3,wc,0})==1);
        const auto wide_info=writer.allocate_bytes(4096);
        writer.memory.store(wide_info+4,0x12345678,32);
        CHECK(call(writer,"GetFileSizeEx",{wide,wide_info})==1);
        CHECK(writer.memory.load(wide_info,32)==3 && writer.memory.load(wide_info+4,32)==0);
        CHECK(call(writer,"CreateFileA",{cafe_ansi,0x80000000u,3,0,3,0x80,0})==0xffffffffu && writer.last_error==32);
        CHECK(call(writer,"DeleteFileW",{cafe})==0 && writer.last_error==32);
        CHECK(call(writer,"CloseHandle",{wide})==1);
        CHECK(call(writer,"GetFileSizeEx",{wide,wide_info})==0 && writer.last_error==6);
        wide=call(writer,"CreateFileW",{snow,0x40000000u,3,0,1,0x80,0});
        CHECK(wide!=0xffffffffu && call(writer,"CloseHandle",{wide})==1);

        const auto mask=writer.put_wstring(u"unicod\u00e9\\*.bin");
        writer.memory.store(wide_info+592,0xabcdef12,32);
        const auto wide_search=call(writer,"FindFirstFileW",{mask,wide_info});
        CHECK(wide_search!=0xffffffffu);
        std::set<std::u16string> filenames{writer.read_wstring(wide_info+44)};
        const auto saved_cpu=writer.cpu;
        fault([&]{call(writer,"FindNextFileW",{wide_search,wide_info+4000});},wr::FaultKind::memory);
        writer.cpu=saved_cpu;
        CHECK(call(writer,"FindNextFileW",{wide_search,wide_info})==1);
        filenames.insert(writer.read_wstring(wide_info+44));
        const std::set<std::u16string> expected{u"caf\u00e9.bin",u"\u96ea.bin"};
        CHECK(filenames==expected && writer.memory.load(wide_info+592,32)==0xabcdef12);
        CHECK(call(writer,"FindNextFileW",{wide_search,wide_info})==0 && writer.last_error==18);
        CHECK(call(writer,"FindClose",{wide_search})==1);

        const auto wide_copy=writer.put_wstring(u"unicod\u00e9\\copi\u00e9-\u96ea.bin");
        CHECK(call(writer,"CopyFileW",{cafe,wide_copy,1})==1);
        {std::ifstream copy_read(path/u8"unicod\u00e9/copi\u00e9-\u96ea.bin",std::ios::binary);std::string text((std::istreambuf_iterator<char>(copy_read)),{});CHECK(text=="xyz");}
        CHECK(call(writer,"DeleteFileW",{wide_copy})==1);
        const auto moved=writer.put_wstring(u"unicod\u00e9\\moved-\u96ea.bin");
        CHECK(call(writer,"MoveFileW",{snow,cafe})==0);
        CHECK(call(writer,"MoveFileW",{snow,moved})==1);
        CHECK(call(writer,"DeleteFileW",{moved})==1 && call(writer,"DeleteFileW",{cafe})==1);
        CHECK(call(writer,"RemoveDirectoryW",{directory})==1);
        const auto escape=writer.put_wstring(u"..\\outside-\u96ea.bin");
        fault([&]{call(writer,"CreateFileW",{escape,0x40000000u,3,0,1,0x80,0});},wr::FaultKind::unsupported);
        writer.cpu=saved_cpu;
    }
#ifdef _WIN32
    {
        const auto fixture=path/"Windows"/"win2win-profile-fixture.ini";
        std::filesystem::create_directory(fixture.parent_path());
        {std::ofstream ini(fixture,std::ios::binary);ini<<"[General]\r\nCount=0x18\r\n[Video]\r\nMode=1\r\n";}

        const auto profile=files.put_string("win2win-profile-fixture.ini");
        const auto section=files.put_string("general"),entry=files.put_string("count");
        CHECK(call(files,"GetPrivateProfileIntA",{section,entry,42,profile})==24);
        CHECK(call(files,"GetPrivateProfileSectionNamesA",{file_buffer,32,profile})==14);
        CHECK(files.read_string(file_buffer)=="General" && files.read_string(file_buffer+8)=="Video");
        const auto profile_w=files.put_wstring(u"win2win-profile-fixture.ini");
        const auto section_w=files.put_wstring(u"General");
        CHECK(call(files,"GetPrivateProfileSectionW",{section_w,file_buffer,32,profile_w})==11);
        CHECK(files.read_wstring(file_buffer)==u"Count=0x18" && files.memory.load(file_buffer+22,16)==0);
        files.memory.store(file_buffer,0x76767676,32);
        CHECK(call(files,"GetPrivateProfileStringA",{0,0,0,file_buffer,3,profile})==1);
        CHECK(files.memory.load(file_buffer,32)==0x76000047u && files.last_error==ERROR_MORE_DATA);
        CHECK(call(files,"WritePrivateProfileStringA",{section,entry,files.put_string("7"),profile})==0 &&
              files.last_error==ERROR_ACCESS_DENIED);
        CHECK(call(files,"GetPrivateProfileIntA",{section,entry,42,profile})==24);

        const auto relative=writer.put_wstring(u"win2win-profile-fixture.ini");
        const auto full=writer.put_wstring(u"C:\\Win2Win\\Windows\\win2win-profile-fixture.ini");
        const auto wsection=writer.put_wstring(u"General"),wentry=writer.put_wstring(u"Count");
        const auto new_value=writer.put_wstring(u"7");
        const auto reader=call(writer,"CreateFileW",{full,GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0});
        CHECK(reader!=0xffffffffu);
        CHECK(call(writer,"WritePrivateProfileStringW",{wsection,wentry,new_value,relative})==0 &&
              writer.last_error==ERROR_SHARING_VIOLATION);
        CHECK(call(writer,"CloseHandle",{reader})==1);
        CHECK(call(writer,"WritePrivateProfileStringW",{wsection,wentry,new_value,relative})==1);
        CHECK(call(writer,"GetPrivateProfileIntW",{wsection,wentry,42,relative})==7);
        CHECK(call(writer,"WritePrivateProfileStringW",{wsection,wentry,0,relative})==1);
        CHECK(call(writer,"GetPrivateProfileIntW",{wsection,wentry,42,relative})==42);
    }
#endif
    std::filesystem::remove_all(path);
    // Existing code can execute; modified code and unregistered targets cannot.
    auto saved=p.cpu;p.cpu.r[wr::EAX]=7;CHECK(p.run()==7);
    wr::Process q(step);q.load(image());q.memory.protect(0x401000,4096,7);q.memory.store(0x401000,0x90,8);fault([&]{q.run();},wr::FaultKind::unsupported);
    wr::Process u(step);u.load(image());u.cpu.eip=u.resolve("unknown.dll","Missing",true);fault([&]{u.run();},wr::FaultKind::unsupported);
    auto with_tls=image();with_tls.directories[9]={0x2000,24};with_tls.tls=wr::TlsDirectory{0x402000,0x402004,0x402100,0,4,0};
    with_tls.bytes[1024]=0x11;with_tls.bytes[1025]=0x22;with_tls.bytes[1026]=0x33;with_tls.bytes[1027]=0x44;
    wr::Process t(step);t.load(with_tls);const auto static_index=t.memory.load(0x402100,32);CHECK(static_index==0);
    const auto tls_vector=t.memory.load(t.cpu.fs_base+0x2c,32),tls_block=t.memory.load(tls_vector+static_index*4,32);
    CHECK(tls_block==t.state().tls.at(static_index));CHECK(t.memory.load(tls_block,32)==0x44332211);CHECK(t.memory.load(tls_block+4,32)==0);
    CHECK(call(t,"TlsGetValue",{static_index})==tls_block);CHECK(call(t,"TlsAlloc")==1);
    auto with_callbacks=with_tls;
    with_callbacks.tls->callbacks=0x402120;
    with_callbacks.tls_callbacks={0x401020,0x401010,0x401010};
    with_callbacks.imports.push_back({"kernel32.dll","TerminateProcess",0x402130,{}});
    for(std::size_t i=0;i<with_callbacks.tls_callbacks.size();++i) {
        const auto address=with_callbacks.tls_callbacks[i];
        for(unsigned byte=0;byte<4;++byte)with_callbacks.bytes[1024+0x120+i*4+byte]=std::uint8_t(address>>(8*byte));
    }
    wr::Process tls_lifecycle(tls_step);tls_lifecycle.load(with_callbacks);
    CHECK(tls_lifecycle.memory.load(0x402110,32)==0);
    CHECK(tls_lifecycle.run()==37 && tls_lifecycle.memory.load(0x402110,32)==2113455);
    CHECK(tls_lifecycle.run()==37 && tls_lifecycle.memory.load(0x402110,32)==2113455);
    wr::Process tls_forced(tls_step);tls_forced.load(with_callbacks);
    tls_forced.memory.store(0x402114,1,32);
    CHECK(tls_forced.run()==38 && tls_forced.memory.load(0x402110,32)==2113);
    wr::Process tls_live(tls_step);tls_live.load(with_callbacks);
    tls_live.memory.store(0x402118,1,32);
    CHECK(tls_live.run()==37 && tls_live.memory.load(0x402110,32)==234);
    wr::Process tls_fault(tls_step);tls_fault.load(with_callbacks);
    tls_fault.memory.store(0x402124,0x402000,32);
    fault([&]{tls_fault.run();},wr::FaultKind::memory);
    CHECK(tls_fault.memory.load(0x402110,32)==2);
    bool interrupted=false;
    try{tls_fault.run();}catch(const std::runtime_error& e){interrupted=std::string_view(e.what()).find("interrupted TLS")!=std::string_view::npos;}
    CHECK(interrupted && tls_fault.memory.load(0x402110,32)==2);
    {
        // Hot blocks execute while live workers are suspended/parked, and fall back to single-step while runnable.
        wr::U32 worker_handle_value=0;
        const auto hot_step_fn=[](wr::Cpu& s,wr::Memory& m,std::uint64_t&) {
            if(s.eip==0x400fff){s.eip=0x401000;return true;}
            if(s.eip==0x401000){s.r[wr::EAX]+=1;s.eip=0x401001;return true;}
            if(s.eip==0x401001){s.r[wr::EAX]+=2;s.eip=0x401002;return true;}
            if(s.eip==0x401002){
                // After executing 0x401000..0x401001 once (while worker is suspended), resume worker and jump to 0x401004.
                s.eip=0x401004;return true;
            }
            if(s.eip==0x401004){s.eip=wr::pop(s,m);return true;}
            if(s.eip==0x401010){s.r[wr::EDX]=99;s.eip=wr::pop(s,m);return true;}
            return false;
        };
        const auto hot_block_fn=[](wr::Cpu& s,wr::Memory&,std::uint64_t& budget,wr::HotBlockRun& run) {
            if(s.eip!=0x401000)return;
            if(run.completed==run.limit || s.eip==run.stop_before)return;
            s.r[wr::EAX]+=1;s.eip=0x401001;run.last_pc=0x401000;++run.completed;
            if(run.completed==run.limit || s.eip==run.stop_before)return;
            wr::tick(budget,s.eip);
            s.r[wr::EAX]+=2;s.eip=0x401002;run.last_pc=0x401001;++run.completed;
        };
        constexpr wr::U32 hot_entries[]={0x401000};
        wr::ProcessOptions hot_opts;hot_opts.run_hot_blocks=true;
        wr::Process hp(hot_step_fn,hot_opts,hot_block_fn,hot_entries);
        hp.register_api("kernel32.dll","TestResumeWorker",0,[&](wr::Process& q)->wr::U32 {
            CHECK(q.has_live_guest_workers() && !q.has_runnable_guest_worker());
            CHECK(q.suspend_guest_thread(worker_handle_value,false)==1);
            CHECK(q.has_runnable_guest_worker());
            while(q.schedule_guest_worker()){}
            return q.cpu.r[wr::EAX];
        });
        hp.load(image());
        worker_handle_value=hp.create_guest_thread(0x401010,0,0,true,0);
        CHECK(hp.has_live_guest_workers() && !hp.has_runnable_guest_worker());
        const auto resume_stub=hp.resolve("kernel32.dll","TestResumeWorker",true);
        // Primary runs 0x401000 (hot block while worker is live+suspended) -> 0x401002 -> 0x401004 -> pops resume_stub -> pops PROCESS_RETURN.
        hp.cpu.r[wr::EAX]=10;
        hp.cpu.r[wr::ESP]-=4;
        hp.memory.store(hp.cpu.r[wr::ESP],resume_stub,32);
        hp.cpu.eip=0x401000;
        CHECK(hp.run()==13);
        CHECK(hp.report().find("\"hot_blocks\":{\"runs\":1,\"instructions\":2}")!=std::string::npos);

        // Now verify hot block is bypassed while a worker is runnable (not suspended/parked).
        wr::Process hp2(hot_step_fn,hot_opts,hot_block_fn,hot_entries);
        hp2.load(image());
        const auto w2=hp2.create_guest_thread(0x401010,0,0,false,0);
        (void)w2;
        CHECK(hp2.has_live_guest_workers() && hp2.has_runnable_guest_worker());
        hp2.cpu.r[wr::EAX]=10;
        hp2.cpu.eip=0x401000;
        CHECK(hp2.run()==13);
        CHECK(hp2.report().find("\"hot_blocks\":{\"runs\":0,\"instructions\":0}")!=std::string::npos);

        // Also verify hot block executes while a live worker is genuinely parked in a wait.
        bool release_parked=false;
        wr::Process hp3(hot_step_fn,hot_opts,hot_block_fn,hot_entries);
        hp3.register_api("kernel32.dll","TestParkWorker",0,[&](wr::Process& q)->wr::U32 {
            if(q.can_park_guest_worker()) {
                q.park_guest_worker([&]()->std::optional<wr::U32>{
                    if(!release_parked)return std::nullopt;
                    return 0u;
                });
            }
            return 0u;
        });
        hp3.register_api("kernel32.dll","TestReleaseParked",0,[&](wr::Process& q)->wr::U32 {
            CHECK(q.has_live_guest_workers() && !q.has_runnable_guest_worker());
            release_parked=true;
            while(q.schedule_guest_worker()){}
            return q.cpu.r[wr::EAX];
        });
        hp3.load(image());
        const auto park_stub=hp3.resolve("kernel32.dll","TestParkWorker",true);
        const auto release_stub=hp3.resolve("kernel32.dll","TestReleaseParked",true);
        hp3.create_guest_thread(park_stub,0,0,false,0);
        // Primary runs 0x400fff -> schedule_guest_worker parks worker in TestParkWorker -> primary hits 0x401000 hot block.
        hp3.cpu.r[wr::EAX]=10;
        hp3.cpu.r[wr::ESP]-=4;
        hp3.memory.store(hp3.cpu.r[wr::ESP],release_stub,32);
        hp3.cpu.eip=0x400fff;
        CHECK(hp3.run()==13);
        CHECK(hp3.report().find("\"hot_blocks\":{\"runs\":1,\"instructions\":2}")!=std::string::npos);
    }
    {
        const auto sandbox=std::filesystem::temp_directory_path()/("win2win_profile_root_"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        const auto ro_root=sandbox/"game_root", prof_root=sandbox/"profile_root";
        std::filesystem::create_directories(ro_root);
        wr::ProcessOptions prof_opts;
        prof_opts.data_root=ro_root;
        prof_opts.profile_root=prof_root;
        prof_opts.allow_file_write=false;
        wr::Process pp(step,prof_opts);
        pp.load(image());
        const auto docs_dir=pp.put_string("C:\\Win2Win\\Users\\Current\\Documents");
        const auto users_dir=pp.put_string("C:\\Win2Win\\Users");
        const auto cur_dir=pp.put_string("C:\\Win2Win\\Users\\Current");
        CHECK(call(pp,"CreateDirectoryA",{users_dir,0})==1);
        CHECK(call(pp,"CreateDirectoryA",{cur_dir,0})==1);
        CHECK(call(pp,"CreateDirectoryA",{docs_dir,0})==1);
        const auto save_path=pp.put_string("C:\\Win2Win\\Users\\Current\\Documents\\settings.ini");
        const auto fh=call(pp,"CreateFileA",{save_path,0x40000000u,0,0,2,0,0});
        CHECK(fh!=0xffffffffu);
        CHECK(call(pp,"CloseHandle",{fh})==1);
        CHECK(std::filesystem::exists(prof_root/"Users"/"Current"/"Documents"/"settings.ini"));
        CHECK(!std::filesystem::exists(ro_root/"Users"));
        // Writes to data_root must still be denied when allow_file_write is false.
        const auto game_path=pp.put_string("C:\\Win2Win\\game.ini");
        CHECK(call(pp,"CreateFileA",{game_path,0x40000000u,0,0,2,0,0})==0xffffffffu);
        CHECK(pp.last_error==5);
        CHECK(!std::filesystem::exists(ro_root/"game.ini"));
        std::error_code ec;
        std::filesystem::remove_all(sandbox,ec);
    }
    {
        // True multi-threaded guest execution test: 4 concurrent guest workers
        // performing lock-free atomic RMWs + WaitForMultipleObjects synchronization.
        constexpr wr::U32 counter_va=0x402000;
        constexpr wr::U32 worker_pc=0x401050;
        constexpr wr::U32 main_pc=0x401000;
        constexpr wr::U32 iters=2000;
        auto mt_step=[](wr::Cpu& s,wr::Memory& m,std::uint64_t&)->bool {
            if(s.eip==worker_pc) {
                if(s.r[wr::ECX]==0) {
                    s.eip=wr::pop(s,m);
                    s.r[wr::EAX]=42;
                    return true;
                }
                (void)m.atomic_rmw(counter_va,32,[](wr::U32 v){return v+1;});
                --s.r[wr::ECX];
                return true;
            }
            if(s.eip==main_pc) {
                // Main thread returns after WaitForMultipleObjects completes.
                s.r[wr::EAX]=m.load(counter_va,32);
                s.eip=wr::pop(s,m);
                return true;
            }
            return false;
        };
        wr::ProcessOptions mt_opts;
        mt_opts.multithreaded=true;
        mt_opts.worker_quantum=256;
        mt_opts.instruction_budget=5000000;
        mt_opts.wait_budget_ms=5000;
        wr::Process mp(mt_step,mt_opts);
        mp.load(image());
        mp.memory.store(counter_va,0,32);
        const auto handles_va=mp.allocate_bytes(16);
        for(unsigned i=0;i<4;++i) {
            const auto h=mp.create_guest_thread(worker_pc,iters,0,true,0);
            CHECK(h!=0);
            mp.memory.store(handles_va+i*4,h,32);
        }
        // Set each worker's ECX=iters via a small setup? Wait: worker receives argument on stack!
        // Instead, read argument from [ESP+4] at worker_pc when ECX==0? Even simpler: use a second PC!
        std::array<wr::U32,4> hs{};
        for(unsigned i=0;i<4;++i)hs[i]=mp.memory.load(handles_va+i*4,32);
        // Verify atomic_xchg, atomic_cmpxchg, atomic_cmpxchg64 on committed page.
        const auto scratch=mp.allocate_bytes(16);
        mp.memory.store(scratch,10,32);
        CHECK(mp.memory.atomic_xchg(scratch,32,20)==10);
        CHECK(mp.memory.load(scratch,32)==20);
        wr::U32 exp=20;
        CHECK(mp.memory.atomic_cmpxchg(scratch,32,exp,30));
        CHECK(mp.memory.load(scratch,32)==30);
        std::uint64_t exp64=30;
        CHECK(mp.memory.atomic_cmpxchg64(scratch,exp64,0x1122334455667788ull));
        CHECK(mp.memory.load(scratch,32)==0x55667788u);
        CHECK(mp.memory.load(scratch+4,32)==0x11223344u);
        // Resume workers (they will pop and exit immediately since ECX==0),
        // then test WaitForMultipleObjects with real worker threads!
        for(auto h:hs)CHECK(mp.suspend_guest_thread(h,false)==1);
        const auto wait_stub=mp.resolve("kernel32.dll","WaitForMultipleObjects",true);
        wr::push(mp.cpu,mp.memory,5000u);
        wr::push(mp.cpu,mp.memory,1u);
        wr::push(mp.cpu,mp.memory,handles_va);
        wr::push(mp.cpu,mp.memory,4u);
        wr::push(mp.cpu,mp.memory,main_pc);
        mp.cpu.eip=wait_stub;
        CHECK(mp.run()==0u);
        for(auto h:hs)CHECK(mp.close_guest_thread(h));
    }
    {
        // Concurrent LOCK-equivalent atomic_rmw counter across 4 real host threads!
        constexpr wr::U32 counter_va=0x402000;
        constexpr wr::U32 worker_init=0x401040;
        constexpr wr::U32 worker_loop=0x401050;
        constexpr wr::U32 main_done=0x401000;
        constexpr wr::U32 iters=2500;
        auto mt_step=[](wr::Cpu& s,wr::Memory& m,std::uint64_t&)->bool {
            if(s.eip==worker_init) {
                s.r[wr::ECX]=m.load(s.r[wr::ESP]+4,32);
                s.eip=worker_loop;
                return true;
            }
            if(s.eip==worker_loop) {
                if(s.r[wr::ECX]==0) {
                    s.r[wr::EAX]=0;
                    s.eip=wr::pop(s,m);
                    return true;
                }
                (void)m.atomic_rmw(counter_va,32,[](wr::U32 v){return v+1;});
                --s.r[wr::ECX];
                return true;
            }
            if(s.eip==main_done) {
                s.r[wr::EAX]=m.load(counter_va,32);
                s.eip=wr::pop(s,m);
                return true;
            }
            return false;
        };
        wr::ProcessOptions mt_opts;
        mt_opts.multithreaded=true;
        mt_opts.worker_quantum=256;
        mt_opts.instruction_budget=5000000;
        mt_opts.wait_budget_ms=5000;
        wr::Process mp(mt_step,mt_opts);
        mp.load(image());
        mp.memory.store(counter_va,0,32);
        const auto handles_va=mp.allocate_bytes(16);
        for(unsigned i=0;i<4;++i) {
            const auto h=mp.create_guest_thread(worker_init,iters,0,false,0);
            CHECK(h!=0);
            mp.memory.store(handles_va+i*4,h,32);
        }
        const auto wait_stub=mp.resolve("kernel32.dll","WaitForMultipleObjects",true);
        wr::push(mp.cpu,mp.memory,5000u);
        wr::push(mp.cpu,mp.memory,1u);
        wr::push(mp.cpu,mp.memory,handles_va);
        wr::push(mp.cpu,mp.memory,4u);
        wr::push(mp.cpu,mp.memory,main_done);
        mp.cpu.eip=wait_stub;
        CHECK(mp.run()==4u*iters);
    }
    {
        // Guest-VA function hook registry: intercept, pass-through, unregister, both ST and MT!
        constexpr wr::U32 entry_pc=0x401000;
        constexpr wr::U32 callee_pc=0x401020;
        constexpr wr::U32 after_call=0x401005;
        for(bool mt : {false, true}) {
            auto hook_step=[](wr::Cpu& s,wr::Memory& m,std::uint64_t&)->bool {
                if(s.eip==entry_pc) {
                    wr::push(s,m,after_call);
                    s.eip=callee_pc;
                    return true;
                }
                if(s.eip==callee_pc) {
                    s.r[wr::EAX]=0x1111u;
                    s.eip=wr::pop(s,m);
                    return true;
                }
                if(s.eip==after_call) {
                    s.eip=wr::pop(s,m);
                    return true;
                }
                return false;
            };
            wr::ProcessOptions opts;
            opts.multithreaded=mt;
            opts.instruction_budget=10000;
            // 1. Intercept and override return value
            wr::Process hp(hook_step,opts);
            hp.load(image());
            unsigned hook_hits=0;
            hp.register_guest_hook(callee_pc,[&](wr::Process& proc)->bool {
                ++hook_hits;
                proc.return_from_guest_hook(0x2222u);
                return true;
            });
            CHECK(hp.has_guest_hook(callee_pc));
            CHECK(hp.run()==0x2222u && hook_hits==1u);
            // 2. Pass-through hook (returns false -> runs original guest code)
            wr::Process hp2(hook_step,opts);
            hp2.load(image());
            unsigned passthrough_hits=0;
            hp2.register_guest_hook(callee_pc,[&](wr::Process&)->bool {
                ++passthrough_hits;
                return false;
            });
            CHECK(hp2.run()==0x1111u && passthrough_hits==1u);
            CHECK(hp2.unregister_guest_hook(callee_pc) && !hp2.has_guest_hook(callee_pc));
        }
    }
    const auto replay_path = std::filesystem::temp_directory_path() /
        ("w2w-process-replay-" + std::to_string(std::random_device{}()) + "-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    CHECK(std::filesystem::create_directory(replay_path));
    // Verify built-in Zydis fallback interpreter executes untranslated x86 code & logs missed seeds
    {
        auto fb_img=image();
        // Write raw x86: b8 28 00 00 00 (mov eax, 40); 83 c0 02 (add eax, 2); c3 (ret) at 0x401000
        const std::uint8_t prog[]={0xb8,0x28,0x00,0x00,0x00,0x83,0xc0,0x02,0xc3};
        const auto off=fb_img.offset(0x401000,sizeof(prog));
        CHECK(off.has_value());
        std::copy(std::begin(prog),std::end(prog),fb_img.bytes.begin()+*off);
        const auto never_step=[](wr::Cpu&,wr::Memory&,std::uint64_t&)->bool { return false; };
        for(const bool mt:{false,true}) {
            const auto log_path=replay_path/("missed_seeds_"+std::to_string(mt)+".txt");
            std::error_code ec;
            std::filesystem::remove(log_path,ec);
            wr::ProcessOptions opts;
            opts.multithreaded=mt;
            opts.fallback_interpreter=true;
            opts.missed_seeds_log=log_path;
            opts.missed_edges_log=replay_path/("missed_edges_"+std::to_string(mt)+".jsonl");
            opts.instruction_budget=1000;
            wr::Process fp(never_step,opts);
            fp.load(fb_img);
            fp.memory.protect(0x401000,4096,wr::Memory::Execute);
            CHECK(fp.run()==42u);
            CHECK(fp.executed_instructions==3u && fp.budget==997u);
            const auto report=fp.report();
            CHECK(report.find("\"native_instructions\":0")!=std::string::npos);
            CHECK(report.find("\"fallback_interpreted_instructions\":3")!=std::string::npos);
            CHECK(report.find("\"guest_instructions\":3")!=std::string::npos);
            std::ifstream in(log_path);
            std::string logged;
            std::getline(in,logged);
            CHECK(logged=="0x00401000");
            std::ifstream edges(opts.missed_edges_log);
            const auto identity=",\"input_sha256\":\""+fp.input_sha256+"\"}";
            CHECK(fp.input_sha256==wr::sha256(fb_img.bytes));
            std::getline(edges,logged);
            CHECK(logged==R"({"schema":"win2win.missed-edge.v1","previous_guest_pc":null,"target_guest_pc":4198400)"+identity);
            std::getline(edges,logged);
            CHECK(logged==R"({"schema":"win2win.missed-edge.v1","previous_guest_pc":4198400,"target_guest_pc":4198405)"+identity);
            std::getline(edges,logged);
            CHECK(logged==R"({"schema":"win2win.missed-edge.v1","previous_guest_pc":4198405,"target_guest_pc":4198408)"+identity);
            std::filesystem::remove(log_path,ec);
        }
    }
    {
        auto fallback_image = image();
        // BX + SI wraps to 0x18 before either segment base is added.
        const std::uint8_t program[] = {
            0xbb, 0xf0, 0xff, 0x22, 0x11, // mov ebx, 0x1122fff0
            0xbe, 0x28, 0x00, 0x44, 0x33, // mov esi, 0x33440028
            0x64, 0x67, 0x8b, 0x00,       // mov eax, fs:[bx+si] (TEB self pointer)
            0x65, 0x67, 0x8d, 0x10,       // lea edx, gs:[bx+si] (no segment addition)
            0x65, 0x67, 0x8b, 0x38,       // mov edi, gs:[bx+si]
            0x01, 0xd0,                   // add eax, edx
            0x01, 0xf8,                   // add eax, edi
            0xc3,                         // ret
        };
        const auto offset = fallback_image.offset(0x401000, sizeof(program));
        CHECK(offset.has_value());
        std::copy(std::begin(program), std::end(program), fallback_image.bytes.begin() + *offset);
        const auto never_step = [](wr::Cpu&, wr::Memory&, std::uint64_t&) { return false; };
        for (const bool multithreaded : {false, true}) {
            wr::ProcessOptions options;
            options.multithreaded = multithreaded;
            options.fallback_interpreter = true;
            options.instruction_budget = 100;
            wr::Process process(never_step, options);
            process.load(fallback_image);
            const auto teb = process.cpu.fs_base;
            process.cpu.gs_base = 0x402000;
            process.cpu.gs_valid = true;
            process.memory.store(0x402018, 18u, 32);
            CHECK(process.run() == teb + 42u);
            CHECK(process.report().find("\"fallback_interpreted_instructions\":8") != std::string::npos);
        }
    }
    {
        constexpr wr::U32 base = 0x480000;
        constexpr wr::U32 boundary = base + wr::Memory::PAGE;
        constexpr wr::U32 entry = boundary - 2;
        constexpr std::array<std::uint8_t, 2> prefix{0xb8, 42};
        for(const unsigned permissions : {0u, unsigned(wr::Memory::Read),
                                          unsigned(wr::Memory::Read | wr::Memory::Execute)}) {
            wr::Memory memory;
            memory.map(base, wr::Memory::PAGE, wr::Memory::Read | wr::Memory::Execute);
            memory.initialize(entry, prefix);
            if(permissions)memory.map(boundary, wr::Memory::PAGE, permissions);
            wr::Cpu state{};
            state.eip = entry;
            state.r[wr::EAX] = 17;
            std::uint64_t budget = 8;
            if(permissions & wr::Memory::Execute) {
                CHECK(wr::interpret_one(state, memory, budget));
                CHECK(state.eip == entry + 5 && state.r[wr::EAX] == 42 && budget == 7);
            } else {
                bool caught = false;
                try {
                    wr::interpret_one(state, memory, budget);
                } catch(const wr::GuestFault& fault) {
                    CHECK(fault.kind == wr::FaultKind::memory && fault.address == boundary);
                    CHECK(fault.memory_access == wr::Memory::Execute);
                    caught = true;
                }
                CHECK(caught && state.eip == entry && state.r[wr::EAX] == 17 && budget == 8);

                constexpr std::array<std::uint8_t, 2> invalid{0xf0, 0x90}; // LOCK NOP
                memory.initialize(entry, invalid);
                CHECK(!wr::interpret_one(state, memory, budget));
                CHECK(state.eip == entry && budget == 8);
                constexpr std::array<std::uint8_t, 2> complete{0x31, 0xc0}; // xor eax, eax
                memory.initialize(entry, complete);
                CHECK(wr::interpret_one(state, memory, budget));
                CHECK(state.eip == boundary && state.r[wr::EAX] == 0 && budget == 7);
            }
        }
    }
    // Verify HotspotRegistry native_adler32 / native_crc32 & --hotspot override execution
    {
        const std::uint8_t msg[]="123456789";
        CHECK(wr::native_adler32(1u,msg,9u)==0x091e01deu);
        CHECK(wr::native_adler32(0u,nullptr,0u)==1u);
        CHECK(wr::native_crc32(0u,msg,9u)==0xcbf43926u);
        CHECK(wr::native_crc32(0u,nullptr,0u)==0u);
        wr::ProcessOptions opts;
        opts.hotspot_overrides["crc32"]=0x401000u;
        opts.instruction_budget=100;
        const auto never_step=[](wr::Cpu&,wr::Memory&,std::uint64_t&)->bool { return false; };
        wr::Process hp(never_step,opts);
        hp.load(image());
        const wr::U32 buf=0x402000u;
        hp.memory.copy_in(buf,std::span<const std::uint8_t>(msg,9u));
        // Push cdecl args: crc=0, buf, len=9; return address = PROCESS_RETURN
        const wr::U32 sp=hp.cpu.r[wr::ESP];
        hp.memory.store(sp+4u,0u,32);
        hp.memory.store(sp+8u,buf,32);
        hp.memory.store(sp+12u,9u,32);
        CHECK(hp.run()==0xcbf43926u);
        // Verify native_zlib_decompress and --hotspot inflate=0x401000 (Z_FINISH -> Z_STREAM_END == 1)
        const std::uint8_t zbuf[]={0x78,0xda,0xf3,0x48,0xcd,0xc9,0xc9,0xd7,0x51,0x08,0xcf,0xcc,0x33,0x02,0x62,0x45,0x05,0x8f,0x11,0xc6,0x07,0x00,0xce,0xc8,0x50,0xf1};
        std::array<std::uint8_t,256> zout{};
        const auto zres=wr::native_zlib_decompress(zbuf,sizeof(zbuf),zout.data(),zout.size());
        CHECK(zres.ok && zres.consumed==sizeof(zbuf) && zres.produced==256u);
        CHECK(std::string_view(reinterpret_cast<const char*>(zout.data()),16)=="Hello, Win2Win! ");
        wr::ProcessOptions iopts;
        iopts.hotspot_overrides["inflate"]=0x401000u;
        iopts.instruction_budget=100;
        wr::Process ip(never_step,iopts);
        ip.load(image());
        const wr::U32 strm_va=0x402100u, in_va=0x402200u, out_va=0x402300u;
        ip.memory.copy_in(in_va,zbuf);
        ip.memory.fill(strm_va,56u,0);
        ip.memory.store(strm_va+0u,in_va,32);
        ip.memory.store(strm_va+4u,wr::U32(sizeof(zbuf)),32);
        ip.memory.store(strm_va+12u,out_va,32);
        ip.memory.store(strm_va+16u,256u,32);
        const wr::U32 isp=ip.cpu.r[wr::ESP];
        ip.memory.store(isp+4u,strm_va,32);
        ip.memory.store(isp+8u,4u,32); // Z_FINISH
        CHECK(ip.run()==1u); // Z_STREAM_END
        CHECK(ip.memory.load(strm_va+8u,32)==sizeof(zbuf) && ip.memory.load(strm_va+20u,32)==256u);
        std::array<std::uint8_t,16> head{};
        ip.memory.copy_out(out_va,head);
        CHECK(std::string_view(reinterpret_cast<const char*>(head.data()),16)=="Hello, Win2Win! ");
        // Verify streaming NativeZlibStream with tiny 1-byte input / 3-byte output chunks
        {
            wr::NativeZlibStream zs;
            std::vector<std::uint8_t> streamed;
            std::size_t in_pos=0;
            wr::NativeInflateStatus st=wr::NativeInflateStatus::Ok;
            for(int guard=0; guard<1000 && st!=wr::NativeInflateStatus::StreamEnd; ++guard) {
                std::uint8_t chunk[3]{};
                std::size_t c=0, p=0;
                const std::size_t in_take=(in_pos<sizeof(zbuf))?1u:0u;
                st=zs.step(zbuf+in_pos,in_take,chunk,sizeof(chunk),c,p);
                CHECK(st!=wr::NativeInflateStatus::DataError);
                in_pos+=c;
                streamed.insert(streamed.end(),chunk,chunk+p);
            }
            CHECK(st==wr::NativeInflateStatus::StreamEnd);
            CHECK(in_pos==sizeof(zbuf));
            CHECK(streamed.size()==256u);
            CHECK(std::memcmp(streamed.data(),zout.data(),256u)==0);
            CHECK(zs.adler()==zres.adler);
        }
    }
    // Verify Process::save_snapshot / load_snapshot + --snapshot-before-api round-trip
    {
        const auto snap_path=replay_path/"process.w2wsnap";
        std::error_code ec;
        std::filesystem::remove(snap_path,ec);
        const auto step_snap=[](wr::Cpu& s,wr::Memory& m,std::uint64_t&)->bool {
            if(s.eip==0x401000u) {
                // Store 0x12345678 into writable .data and jump to GetCurrentThreadId thunk stored at 0x402000
                m.store(0x402010u,0x12345678u,32);
                s.r[wr::EBX]=0x55aau;
                s.r[wr::ESP]-=4u;
                m.store(s.r[wr::ESP],0x401004u,32);
                s.eip=m.load(0x402000u,32);
                return true;
            }
            if(s.eip==0x401004u) {
                // Return EAX (thread id == 1) + EBX (0x55aa) + [0x402010] (0x12345678)
                s.r[wr::EAX]=s.r[wr::EAX]+s.r[wr::EBX]+m.load(0x402010u,32);
                const wr::U32 ret=m.load(s.r[wr::ESP],32);
                s.r[wr::ESP]+=4u;
                s.eip=ret;
                return true;
            }
            return false;
        };
        const auto img=image();
        auto helper = image();
        helper.base = helper.entry = 0x500000u;
        helper.dll = true;
        const std::array modules{wr::LiftedImage{"helper.dll", {}, helper}};
        {
            wr::ProcessOptions opts;
            opts.save_snapshot_path=snap_path;
            opts.snapshot_before_api="kernel32.dll!GetCurrentThreadId";
            opts.snapshot_only=true;
            wr::Process p1(step_snap,opts);
            p1.load(img, modules);
            p1.memory.store(0x402000u,p1.resolve("kernel32.dll","GetCurrentThreadId"),32);
            CHECK(p1.run()==0u);
            CHECK(std::filesystem::exists(snap_path));
        }
        {
            wr::ProcessOptions opts;
            wr::Process p2(step_snap,opts);
            p2.load(img, modules);
            (void)p2.resolve("kernel32.dll","GetCurrentThreadId");
            p2.load_snapshot(snap_path);
            CHECK(p2.memory.load(0x402010u,32)==0x12345678u);
            CHECK(p2.cpu.r[wr::EBX]==0x55aau);
            CHECK(p2.run()==(1u+0x55aau+0x12345678u));
        }
        const auto reject_identity = [&](const auto& input, const auto& dependencies,
                                         wr::ProcessOptions options = {}) {
            wr::Process destination(step_snap, options);
            destination.load(input, dependencies);
            destination.cpu.r[wr::EBX] = 0xabcd;
            destination.memory.store(0x402010u, 0x98989898u, 32);
            const auto epoch = destination.memory.exec_epoch();
            bool rejected = false;
            try {
                destination.load_snapshot(snap_path);
            } catch (const std::runtime_error& error) {
                rejected = std::string_view(error.what()).find("image or load layout does not match") != std::string_view::npos;
            }
            CHECK(rejected && destination.memory.exec_epoch() == epoch);
            CHECK(destination.cpu.r[wr::EBX] == 0xabcdu);
            CHECK(destination.memory.load(0x402010u, 32) == 0x98989898u);
        };
        auto other = img;
        other.bytes.back() ^= 1;
        reject_identity(other, modules);
        auto other_modules = modules;
        other_modules.front().image.bytes.back() ^= 1;
        reject_identity(img, other_modules);
        reject_identity(img, std::span<const wr::LiftedImage>{});
        wr::ProcessOptions different_layout;
        different_layout.stack_size += wr::Memory::PAGE;
        reject_identity(img, modules, different_layout);
        std::filesystem::remove(snap_path,ec);
        // Verify heap slab ownership & bucket metadata survive snapshot restore (sibling slab allocation survives HeapFree)
        {
            const auto slab_snap=replay_path/"heap_slab.w2wsnap";
            std::filesystem::remove(slab_snap,ec);
            wr::ProcessOptions popts;
            popts.play_mode=true;
            wr::Process orig(step,popts);
            orig.load(img);
            const auto h=call(orig,"HeapCreate",{0,0,0});
            const auto a=call(orig,"HeapAlloc",{h,0,32});
            const auto b=call(orig,"HeapAlloc",{h,0,32});
            CHECK(h && a && b && b==a+32u);
            constexpr wr::U32 large_size = 20000;
            const auto large = call(orig, "HeapAlloc", {h, 0, large_size});
            CHECK(large);
            orig.memory.store(large + large_size - 4, 0x87654321u, 32);
            orig.memory.store(b,0x12345678u,32);
            const auto aligned_block = call(orig, "msvcr80.dll!_aligned_malloc", {16, 16});
            CHECK(aligned_block);
            orig.memory.store(aligned_block, 0xfedcba98u, 32);
            const auto reserved = call(orig, "VirtualAlloc", {0, 8192, 0x2000, 4});
            CHECK(reserved);
            CHECK(call(orig, "VirtualAlloc", {reserved, 4096, 0x1000, 4}) == reserved);
            const auto fixture = slab_snap.filename().string() + ".bin";
            const auto fixture_path = slab_snap.parent_path() / fixture;
            { std::ofstream out(fixture_path, std::ios::binary); out << "ABCDEFGH"; }
            orig.options.data_root = slab_snap.parent_path();
            const auto file = call(orig, "CreateFileA", {orig.put_string(fixture), 0x80000000u, 7, 0, 3, 0, 0});
            CHECK(file != 0xffffffffu);
            CHECK(call(orig, "SetFilePointer", {file, 3, 0, 0}) == 3);
            orig.save_snapshot(slab_snap);
            CHECK(call(orig, "CloseHandle", {file}) == 1);
            wr::Process rest(step,popts);
            rest.load(img);
            (void)rest.resolve("kernel32.dll","HeapFree");
            rest.load_snapshot(slab_snap);
            CHECK(rest.memory.load(b,32)==0x12345678u);
            CHECK(rest.memory.load(aligned_block, 32) == 0xfedcba98u);
            CHECK(rest.state().crt_aligned_blocks.contains(aligned_block));
            CHECK(rest.state().virtual_reservations.contains(reserved));
            CHECK(rest.memory.allocation(reserved).size == 8192);
            CHECK(rest.memory.load(large + large_size - 4, 32) == 0x87654321u);
            CHECK(call(rest, "HeapFree", {h, 0, large}) == 1);
            CHECK(call(rest,"HeapFree",{h,0,a})==1u);
            CHECK(rest.memory.load(b,32)==0x12345678u);
            CHECK(call(rest,"HeapFree",{h,0,b})==1u);
            CHECK(call(rest, "SetFilePointer", {file, 0, 0, 1}) == 3);
            CHECK(call(rest, "SetFilePointer", {file, 6, 0, 0}) == 6);
            rest.cpu.r[wr::EBX] = 0xabcdef01u;
            rest.memory.store(0x402010u, 0x5a5a5a5au, 32);
            rest.state().crt_onexit.push_back(0x401000u);

            const auto read_snapshot = [](const auto& file_path) {
                std::ifstream input(file_path, std::ios::binary);
                CHECK(input);
                return std::string(std::istreambuf_iterator<char>{input}, {});
            };
            const auto malformed = slab_snap.parent_path() / "w2w_process_malformed.w2wsnap";
            const auto observed = slab_snap.parent_path() / "w2w_process_observed.w2wsnap";
            rest.save_snapshot(observed);
            const auto expected = read_snapshot(observed);
            const auto sealed = read_snapshot(slab_snap);
            CHECK(sealed.starts_with("W2WPROC5"));
            constexpr std::size_t identity_size = 64;
            auto valid = sealed.substr(0, sealed.size() - sizeof(wr::U32));
            valid.erase(8, identity_size);
            valid[7] = '3';
            const auto write_snapshot = [&](std::string_view bytes) {
                std::ofstream output(malformed, std::ios::binary | std::ios::trunc);
                output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
                CHECK(output);
            };
            const auto reject_snapshot = [&](std::string_view bytes, std::string_view diagnostic = {}) {
                write_snapshot(bytes);
                bool rejected = false;
                try {
                    rest.load_snapshot(malformed);
                } catch (const std::runtime_error& error) {
                    rejected = std::string_view(error.what()).find(diagnostic) != std::string_view::npos;
                }
                CHECK(rejected);
                rest.save_snapshot(observed);
                CHECK(read_snapshot(observed) == expected);
            };
            reject_snapshot(std::string_view(valid).substr(0, 10));
            reject_snapshot(std::string_view(valid).substr(0, valid.size() - 1));

            const auto reject_metadata = [&](std::string_view message) {
                orig.save_snapshot(malformed);
                reject_snapshot(read_snapshot(malformed), message);
            };
            // These records are internally well-formed and carry correct CRCs.
            orig.state().virtual_reservations.insert(reserved + 1);
            reject_metadata("missing allocation");
            orig.state().virtual_reservations.erase(reserved + 1);
            auto& source_heap = orig.state().heaps.at(h);
            source_heap.free_lists.at(source_heap.block_buckets.at(a)).push_back(a);
            reject_metadata("invalid Win2Win process snapshot heap slot");
            source_heap.free_lists.at(source_heap.block_buckets.at(a)).pop_back();
            source_heap.blocks.at(a) = 33;
            reject_metadata("invalid Win2Win process snapshot heap slot");
            source_heap.blocks.at(a) = 32;
            source_heap.blocks.erase(large);
            source_heap.blocks.emplace(large + 16, large_size);
            reject_metadata("missing allocation");
            source_heap.blocks.erase(large + 16);
            source_heap.blocks.emplace(large, large_size);
            auto& metadata = orig.state().crt_aligned_blocks.at(aligned_block);
            metadata.size = 200;
            reject_metadata("aligned allocation bounds");
            metadata.size = 16;

            const auto memory_header = valid.find("W2WSNAP1");
            CHECK(memory_header != std::string::npos);
            auto corrupt = sealed;
            corrupt[8 + identity_size] ^= 1; // First byte of EAX, structurally valid metadata.
            reject_snapshot(corrupt, "checksum or trailer");
            corrupt = sealed;
            corrupt[sealed.size() - sizeof(wr::U32) - 1] ^= 1; // Last committed-page byte.
            reject_snapshot(corrupt, "checksum or trailer");
            reject_snapshot(std::string_view(sealed).substr(0, sealed.size() - 1), "checksum or trailer");
            reject_snapshot(sealed + 'x', "checksum or trailer");
            reject_snapshot(std::string_view(valid).substr(0, memory_header - 2));
            const auto file_path_size = fixture_path.u8string().size();
            const auto file_path_length = memory_header - 3 - 2 * sizeof(wr::U32) -
                sizeof(std::int64_t) - file_path_size - sizeof(wr::U32);
            auto short_path = valid.substr(0, file_path_length);
            short_path.append(sizeof(wr::U32), static_cast<char>(0xff));
            reject_snapshot(short_path);

            // V2 predates the interpreter fallback counter. The rest of the
            // heap and file records have the same layout.
            const auto fallback_offset = 8 + sizeof(orig.cpu.r) + 4 * sizeof(wr::U32) + 1 +
                sizeof(orig.cpu.fp.bytes) + sizeof(orig.cpu.segment_selectors) +
                sizeof(orig.last_error) + sizeof(orig.executed_instructions);
            write_snapshot(valid);
            rest.load_snapshot(malformed);
            CHECK(rest.memory.load(b, 32) == 0x12345678u);
            auto legacy = valid;
            legacy[7] = '4';
            const auto v4_crc = wr::crc32(0, std::span(reinterpret_cast<const std::uint8_t*>(legacy.data()), legacy.size()));
            legacy.append(reinterpret_cast<const char*>(&v4_crc), sizeof(v4_crc));
            write_snapshot(legacy);
            rest.load_snapshot(malformed);
            CHECK(rest.memory.load(b, 32) == 0x12345678u);
            legacy = valid;
            legacy[7] = '2';
            legacy.erase(fallback_offset, sizeof(std::uint64_t));
            write_snapshot(legacy);
            rest.load_snapshot(malformed);
            CHECK(rest.memory.load(b, 32) == 0x12345678u);
            CHECK(call(rest, "SetFilePointer", {file, 0, 0, 1}) == 3);

            // A snapshot without heaps also shares V1's record layout after
            // removing the fallback counter.
            rest.state().heaps.clear();
            rest.state().crt_aligned_blocks.clear();
            rest.save_snapshot(observed);
            legacy = read_snapshot(observed);
            legacy.resize(legacy.size() - sizeof(wr::U32));
            legacy.erase(8, identity_size);
            legacy[7] = '1';
            legacy.erase(fallback_offset, sizeof(std::uint64_t));
            write_snapshot(legacy);
            rest.load_snapshot(malformed);
            CHECK(rest.memory.load(b, 32) == 0x12345678u);
            CHECK(call(rest, "SetFilePointer", {file, 0, 0, 1}) == 3);
            CHECK(call(rest, "CloseHandle", {file}) == 1);
            std::filesystem::remove(fixture_path, ec);
            std::filesystem::remove(malformed, ec);
            std::filesystem::remove(observed, ec);
            std::filesystem::remove(slab_snap,ec);
        }
    }
    std::filesystem::remove_all(replay_path);
    std::cout<<"process, image, virtual-memory, heap, static/dynamic TLS, ABI and text checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
