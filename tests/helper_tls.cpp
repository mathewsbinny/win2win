#include "win2win/process.hpp"
#include <array>
#include <thread>
#include <iostream>
#include <stdexcept>
#include <string_view>
#define CHECK(x) do{if(!(x))throw std::runtime_error("check failed: " #x);}while(0)

namespace {
wr::Image image() {
    wr::Image result;
    result.base=0x400000;result.entry=0x401000;result.size=0x4000;result.headers_size=512;
    result.bytes.resize(1536);
    result.sections={{".text",0x1000,512,512,512,0x60000020},
                     {".data",0x2000,0x1800,1024,512,0xc0000040}};
    result.bytes[512]=0xc3;
    return result;
}

bool step(wr::Cpu& cpu,wr::Memory& memory,std::uint64_t&) {
    constexpr wr::U32 log=0x402110,index_address=0x502100,disable_iat=0x502130;
    const auto append=[&](wr::U32 value){memory.store(log,memory.load(log,32)*10+value,32);};
    const auto tls_value=[&] {
        const auto index=memory.load(index_address,32);
        const auto vector=memory.load(cpu.fs_base+0x2c,32);
        CHECK(vector && memory.load(vector+index*4,32));
        return memory.load(memory.load(vector+index*4,32),32);
    };
    constexpr wr::U32 late_worker_ready = 0x402180, late_worker_done = 0x402184;
    constexpr wr::U32 late_published = 0x402188;
    constexpr wr::U32 late_driver = 0x401050, late_loaded = 0x401054, late_worker = 0x401058;
    constexpr wr::U32 load_iat = 0x402140, dll_name = 0x402194;
    if (cpu.eip == late_driver) {
        if (!memory.load(late_worker_ready, 32)) return true;
        CHECK(memory.load(log, 32) == 0);
        wr::push(cpu, memory, dll_name);
        wr::push(cpu, memory, late_loaded);
        cpu.eip = memory.load(load_iat, 32);
        return true;
    }
    if (cpu.eip == late_loaded) {
        CHECK(cpu.r[wr::EAX] == 0x600000);
        CHECK(tls_value() == 0x44332211);
        memory.store(late_published, 1, 32);
        if (memory.load(log, 32) != 12567) return true;
        cpu.r[wr::EAX] = 0;
        cpu.eip = wr::pop(cpu, memory);
        return true;
    }
    if (cpu.eip == late_worker) {
        memory.store(late_worker_ready, 1, 32);
        if (!memory.load(late_published, 32)) return true;
        memory.store(late_worker_done, 1, 32);
        cpu.eip = 0x401020;
        return true;
    }
    if(cpu.eip==0x401000) {
        cpu.r[wr::EAX]=0;cpu.eip=wr::pop(cpu,memory);return true;
    }
    if(cpu.eip==0x401020) {
        CHECK(tls_value()==0x44332211);
        const auto index=memory.load(index_address,32);
        memory.store(memory.load(memory.load(cpu.fs_base+0x2c,32)+index*4,32),0x99,32);
        append(5);cpu.r[wr::EAX]=0;cpu.eip=wr::pop(cpu,memory);cpu.r[wr::ESP]+=4;return true;
    }
    if(cpu.eip==0x501010) {
        const auto reason=memory.load(cpu.r[wr::ESP]+8,32);
        CHECK(memory.load(cpu.r[wr::ESP]+4,32)==0x500000 && memory.load(cpu.r[wr::ESP]+12,32)==0);
        if(reason==1){CHECK(tls_value()==0x44332211);append(1);}
        else if(reason==2){CHECK(tls_value()==0x44332211);append(3);}
        else if(reason==3){CHECK(tls_value()==0x99);append(6);}
        else if(reason==0){CHECK(tls_value()==0x44332211);append(8);}
        else CHECK(false);
        cpu.eip=wr::pop(cpu,memory);cpu.r[wr::ESP]+=12;return true;
    }
    if(cpu.eip==0x501001) {
        CHECK(cpu.r[wr::EAX]==0 && memory.load(cpu.fs_base+0x34,32)==87);
        cpu.r[wr::EAX]=!memory.load(0x40218c,32);cpu.eip=wr::pop(cpu,memory);cpu.r[wr::ESP]+=12;return true;
    }
    if(cpu.eip==0x501000) {
        const auto reason=memory.load(cpu.r[wr::ESP]+8,32);
        CHECK(tls_value()==(reason==3?0x99:0x44332211));
        append(reason==1?2u:reason==2?4u:reason==3?7u:9u);
        if(reason==1) {
            wr::push(cpu,memory,0x500000);wr::push(cpu,memory,0x501001);
            cpu.eip=memory.load(disable_iat,32);
        } else {
            cpu.r[wr::EAX]=1;cpu.eip=wr::pop(cpu,memory);cpu.r[wr::ESP]+=12;
        }
        return true;
    }
    return false;
}
bool concurrent_loader_step(wr::Cpu& cpu, wr::Memory& memory, std::uint64_t&) {
    constexpr wr::U32 main_entry=0x401080, main_after=0x401084;
    constexpr wr::U32 worker_entry=0x401090, worker_after=0x401094;
    constexpr wr::U32 import=0x402140, dll_name=0x402194, dll_base=0x500000;
    constexpr wr::U32 ready=0x4021b0, entered=0x4021b4, requested=0x4021b8;
    constexpr wr::U32 initialized=0x4021bc, returned=0x4021c0;
    const auto enter_loader=[&](wr::U32 resume) {
        wr::push(cpu,memory,dll_name);
        wr::push(cpu,memory,resume);
        cpu.eip=memory.load(import,32);
    };
    switch(cpu.eip) {
    case main_entry:
        if (memory.load(ready,32)) enter_loader(main_after);
        return true;
    case main_after:
        CHECK(cpu.r[wr::EAX]==dll_base && memory.load(initialized,32)==1);
        if (memory.load(returned,32)) {
            cpu.r[wr::EAX]=0;
            cpu.eip=wr::pop(cpu,memory);
        }
        return true;
    case worker_entry:
        memory.store(ready,1,32);
        if (memory.load(entered,32)) {
            memory.store(requested,1,32);
            enter_loader(worker_after);
        }
        return true;
    case worker_after:
        CHECK(cpu.r[wr::EAX]==dll_base && memory.load(initialized,32)==1);
        memory.store(returned,1,32);
        cpu.r[wr::EAX]=0;
        cpu.eip=wr::pop(cpu,memory);
        cpu.r[wr::ESP]+=4;
        return true;
    case 0x501000:
        if (memory.load(cpu.r[wr::ESP]+8,32)==1) {
            memory.store(entered,1,32);
            cpu.eip=0x501004;
            return true;
        }
        break;
    case 0x501004:
        if (!memory.load(requested,32)) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        CHECK(!memory.load(returned,32));
        memory.store(initialized,1,32);
        break;
    default:
        return false;
    }
    cpu.r[wr::EAX]=1;
    cpu.eip=wr::pop(cpu,memory);
    cpu.r[wr::ESP]+=12;
    return true;
}

}

int main() try {
    auto primary=image();
    primary.directories[9]={0x2000,24};
    primary.tls=wr::TlsDirectory{0x402000,0x402004,0x402100,0,4,0};
    primary.bytes[1024]=0xaa;primary.bytes[1025]=0xbb;primary.bytes[1026]=0xcc;primary.bytes[1027]=0xdd;
    primary.imports.push_back({"helper.dll","_touch@0",0x402140,{}});
    auto helper=image();
    helper.base=0x500000;helper.entry=0x501000;helper.dll=true;
    helper.directories[9]={0x2000,24};
    helper.tls=wr::TlsDirectory{0x502000,0x502004,0x502100,0x502120,4,0};
    helper.tls_callbacks={0x501010};
    helper.imports.push_back({"kernel32.dll","DisableThreadLibraryCalls",0x502130,{}});
    helper.export_symbols.emplace("_touch@0",wr::Export{0x501030,true,{}});
    helper.exports.insert(0x501030);
    helper.bytes[1024]=0x11;helper.bytes[1025]=0x22;helper.bytes[1026]=0x33;helper.bytes[1027]=0x44;
    const auto put=[&](std::size_t offset,wr::U32 value) {
        for(unsigned byte=0;byte<4;++byte)helper.bytes[1024+offset+byte]=std::uint8_t(value>>(8*byte));
    };
    put(0x120,0x501010);put(0x124,0);
    auto dormant_helper=helper;
    const std::array modules{wr::LiftedImage{"helper.dll","fixture",std::move(helper)}};
    wr::Process process(step);process.load(primary,modules);
    CHECK(process.memory.load(0x402100,32)==0 && process.memory.load(0x502100,32)==1);
    const auto main_vector=process.memory.load(process.cpu.fs_base+0x2c,32);
    CHECK(process.memory.load(process.memory.load(main_vector,32),32)==0xddccbbaa);
    CHECK(process.memory.load(process.memory.load(main_vector+4,32),32)==0x44332211);
    const auto worker=process.create_guest_thread(0x401020,0,0,false,0);
    CHECK(worker && process.run()==0);
    CHECK(process.memory.load(0x402110,32)==123456789);
    CHECK(process.guest_thread_signaled(worker)==true);
    auto transitively_linked = primary;
    transitively_linked.imports.front() = {"bridge.dll", "_bridge@0", 0x402140, {}};
    auto bridge = image();
    bridge.base = 0x600000;
    bridge.entry = bridge.base;
    bridge.dll = true;
    bridge.imports.push_back({"helper.dll", "_touch@0", 0x602140, {}});
    bridge.export_symbols.emplace("_bridge@0", wr::Export{0x601030, true, {}});
    bridge.exports.insert(0x601030);
    const std::array transitive_modules{
        wr::LiftedImage{"bridge.dll", "fixture", std::move(bridge)},
        wr::LiftedImage{"helper.dll", "fixture", dormant_helper},
    };
    wr::Process transitive(step);
    transitive.load(transitively_linked, transitive_modules);
    CHECK(transitive.memory.load(0x602140, 32) == 0x501030);
    CHECK(transitive.memory.load(0x502100, 32) == 1);
    CHECK(transitive.create_guest_thread(0x401020, 0, 0, false, 0));
    CHECK(transitive.run() == 0);
    CHECK(transitive.memory.load(0x402110, 32) == 123456789);

    auto dynamic = image();
    dynamic.entry = 0x401050;
    dynamic.imports.push_back({"kernel32.dll", "LoadLibraryA", 0x402140, {}});
    const auto name = std::string_view("bridge.dll");
    for (std::size_t offset = 0; offset < name.size(); ++offset)
        dynamic.bytes[1024 + 0x194 + offset] = static_cast<std::uint8_t>(name[offset]);
    for (const bool multithreaded : {false, true}) {
        wr::ProcessOptions options;
        options.multithreaded = multithreaded;
        wr::Process late(step, options);
        late.load(dynamic, transitive_modules);
        CHECK(late.memory.load(late.cpu.fs_base + 0x2c, 32) == 0);
        CHECK(late.create_guest_thread(0x401058, 0, 0, false, 0));
        CHECK(late.run() == 0);
        CHECK(late.memory.load(0x402184, 32) == 1);
        CHECK(late.memory.load(0x402110, 32) == 1256789);
    }
    wr::Process retry(step);
    retry.load(dynamic, transitive_modules);
    retry.memory.store(0x40218c, 1, 32);
    CHECK(!retry.load_library("bridge.dll") && retry.last_error == 1114);
    CHECK(!retry.module("helper.dll", false));
    const auto retry_vector = retry.memory.load(retry.cpu.fs_base + 0x2c, 32);
    CHECK(retry_vector && retry.memory.load(retry_vector, 32) == 0);
    retry.memory.store(0x40218c, 0, 32);
    CHECK(retry.load_library("bridge.dll") == 0x600000);
    CHECK(retry.memory.load(retry_vector, 32) != 0);
    CHECK(retry.load_library("bridge.dll")==0x600000);
    CHECK(retry.load_library("helper.dll")==0x500000);
    retry.memory.store(0x502000,0x0badc0de,32);
    {
        const auto filename="w2w-lifted-checkpoint-"+std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count());
        const auto snapshot=std::filesystem::temp_directory_path()/filename;
        const auto malformed=std::filesystem::temp_directory_path()/(filename+".malformed");
        const auto tls_block=retry.memory.load(retry_vector,32);
        const auto log=retry.memory.load(0x402110,32);
        const auto synthetic=retry.module("dynamic-fixture.dll",true);
        retry.memory.store(tls_block,0x12345678,32);
        retry.save_snapshot(snapshot);
        retry.memory.store(retry_vector,0,32);
        retry.save_snapshot(malformed);
        retry.memory.store(retry_vector,tls_block,32);
        retry.memory.store(tls_block,0x44332211,32);

        wr::Process restored(step);
        restored.load(dynamic, transitive_modules);
        bool rejected=false;
        try {
            restored.load_snapshot(malformed);
        } catch (const std::runtime_error& error) {
            rejected=std::string_view(error.what()).find("invalid lifted DLL state")!=std::string_view::npos;
        }
        CHECK(rejected && restored.memory.load(0x402110,32)==0);
        CHECK(restored.module("helper.dll",false)==0);
        restored.load_snapshot(snapshot);
        CHECK(restored.module("dynamic-fixture.dll",false)==synthetic);
        CHECK(restored.module("bridge.dll",false)==0x600000);
        CHECK(restored.module("helper.dll",false)==0x500000);
        CHECK(restored.memory.load(0x402110,32)==log);
        CHECK(restored.memory.load(0x502000,32)==0x0badc0de);
        CHECK(restored.memory.load(retry_vector,32)==tls_block);
        CHECK(restored.memory.load(tls_block,32)==0x12345678);
        CHECK(restored.memory.load(0x602140,32)==0x501030);
        restored.memory.store(tls_block,0x44332211,32);
        CHECK(restored.free_library(0x600000));
        CHECK(restored.module("bridge.dll",false)==0x600000);
        CHECK(restored.free_library(0x600000));
        CHECK(restored.module("bridge.dll",false)==0 && restored.module("helper.dll",false)==0x500000);
        CHECK(restored.free_library(0x500000));
        CHECK(restored.module("helper.dll",false)==0);
        CHECK(restored.memory.load(retry_vector,32)==0);
        CHECK(restored.load_library("bridge.dll")==0x600000);
        CHECK(restored.memory.load(0x502000,32)==0x44332211);
        CHECK(restored.memory.load(restored.memory.load(retry_vector,32),32)==0x44332211);
        restored.load_snapshot(snapshot);
        CHECK(restored.memory.load(0x502000,32)==0x0badc0de);
        CHECK(restored.memory.load(restored.memory.load(retry_vector,32),32)==0x12345678);
        std::filesystem::remove(malformed);
        std::filesystem::remove(snapshot);
    }
    CHECK(retry.free_library(0x600000));
    CHECK(retry.module("bridge.dll",false)==0x600000 && retry.module("helper.dll",false)==0x500000);
    CHECK(retry.free_library(0x600000));
    CHECK(!retry.module("bridge.dll",false) && retry.module("helper.dll",false)==0x500000);
    CHECK(retry.free_library(0x500000));
    CHECK(!retry.module("helper.dll",false));
    CHECK(retry.memory.load(retry_vector,32)==0);
    bool dormant_code_protected=false;
    try {
        retry.memory.check(0x501000,1,wr::Memory::Execute);
    } catch(const wr::GuestFault& error) {
        dormant_code_protected=error.kind==wr::FaultKind::memory;
    }
    CHECK(dormant_code_protected);
    CHECK(retry.load_library("bridge.dll")==0x600000);
    CHECK(retry.memory.load(0x502000,32)==0x44332211);
    CHECK(retry.memory.load(retry.memory.load(retry_vector,32),32)==0x44332211);
    CHECK(retry.memory.load(0x602140,32)==0x501030);
    CHECK(retry.free_library(0x600000));
    CHECK(!retry.module("bridge.dll",false) && !retry.module("helper.dll",false));

    auto concurrent_image=image();
    concurrent_image.entry=0x401080;
    concurrent_image.imports.push_back({"kernel32.dll","LoadLibraryA",0x402140,{}});
    const std::string_view concurrent_name("lock.dll");
    std::copy(concurrent_name.begin(),concurrent_name.end(),concurrent_image.bytes.begin()+1024+0x194);
    auto library=image();
    library.base=0x500000;
    library.entry=0x501000;
    library.dll=true;
    const std::array concurrent_modules{wr::LiftedImage{"lock.dll","fixture",std::move(library)}};
    wr::ProcessOptions options;
    options.multithreaded=true;
    options.instruction_budget=30000000;
    wr::Process concurrent(concurrent_loader_step,options);
    concurrent.load(concurrent_image,concurrent_modules);
    CHECK(concurrent.create_guest_thread(0x401090,0,0,false,0));
    CHECK(concurrent.run()==0);
    CHECK(concurrent.memory.load(0x4021c0,32)==1);
    std::cout<<"helper static TLS main/worker blocks and callback lifecycle passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';return 1;
}
