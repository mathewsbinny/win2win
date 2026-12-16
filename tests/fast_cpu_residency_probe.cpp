#include "win2win/dispatch.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string_view>
#include <vector>

void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&);

namespace {
constexpr wr::U32 entry=0x401000, boundary=0x401040, load_fault=0x401080;
constexpr wr::U32 stop=0x401100, stack_top=0x20800, data_address=0x30000;
constexpr unsigned iterations=3000000;

void check(bool condition,const char* message) {
    if(!condition)throw std::runtime_error(message);
}

void initialize(wr::Memory& memory,wr::Cpu& cpu,const std::vector<std::uint8_t>& code,wr::U32 pc) {
    memory.set_single_threaded(true);
    check(memory.enable_flat_arena(),"could not enable flat arena");
    memory.map(entry,4096,wr::Memory::Read|wr::Memory::Execute);
    memory.initialize(entry,code);
    memory.map(0x20000,4096,wr::Memory::Read|wr::Memory::Write);
    memory.store(stack_top,stop,32);
    cpu.eip=pc;
    cpu.r[wr::ESP]=stack_top;
}

struct Snapshot {
    std::array<wr::U32,8> regs{};
    wr::U32 eip{},flags{},defined_flags{},last_pc{},data{};
    unsigned completed{},access{},kind{},address{},guest_pc{};
    std::uint64_t budget{};
    bool operator==(const Snapshot&) const = default;
};

Snapshot snapshot(const std::vector<std::uint8_t>& code,wr::U32 pc,unsigned limit,
                  std::uint64_t budget,bool step,unsigned permissions) {
    wr::Memory memory;
    wr::Cpu cpu{};
    initialize(memory,cpu,code,pc);
    if(permissions)memory.map(data_address,4096,permissions);
    cpu.r[wr::EAX]=7;
    cpu.r[wr::ECX]=9;
    cpu.r[wr::EDX]=0xffffffff;
    cpu.r[wr::EBX]=2;
    cpu.flags=0x203;
    Snapshot result;
    while(cpu.eip!=stop && result.completed<limit) {
        wr::PageSliceRun run{.limit=step?1u:limit-result.completed,.first_instruction_prepaid=false};
        try {
            compiled_step_slice(cpu,memory,budget,run);
            check(run.completed!=0,"no instruction retired");
        } catch(const wr::GuestFault& fault) {
#ifdef WIN2WIN_HW_FAULT_MEM
            if(fault.kind==wr::FaultKind::memory)
                check(std::string_view(fault.what()).starts_with("hardware flat-arena "),
                      "expected hardware flat-arena fault");
#endif
            result.kind=static_cast<unsigned>(fault.kind)+1;
            result.access=fault.memory_access;
            result.address=fault.address;
            result.guest_pc=fault.guest_pc;
        }
        if(run.completed)result.last_pc=run.last_pc;
        result.completed+=run.completed;
        if(result.kind)break;
    }
    result.regs=cpu.r;
    result.eip=cpu.eip;
    result.flags=cpu.flags;
    result.defined_flags=cpu.defined_flags;
    result.budget=budget;
    if(permissions)result.data=memory.load(data_address,32);
    return result;
}

void compare(const std::vector<std::uint8_t>& code) {
    for(wr::U32 pc:{boundary,load_fault}) {
        for(unsigned permissions:{0u,unsigned(wr::Memory::Read),unsigned(wr::Memory::Read|wr::Memory::Write)}) {
            for(unsigned budget=0;budget<=10;++budget) {
                for(unsigned limit=1;limit<=9;++limit) {
                    const auto actual=snapshot(code,pc,limit,budget,false,permissions);
                    check(actual==snapshot(code,pc,limit,budget,true,permissions),"grouped and single-step snapshots differ");
                    if(budget==10 && limit==9) {
                        check(actual.regs[wr::EAX]==15 && actual.regs[wr::EDX]==7 && actual.regs[wr::EBX]==11,
                              "register prefix did not retire");
                        const auto expected_access=pc==load_fault?wr::Memory::Read:wr::Memory::Write;
                        if(!(permissions&expected_access)) {
                            check(actual.kind==static_cast<unsigned>(wr::FaultKind::memory)+1 &&
                                  actual.address==data_address &&
                                  actual.access==expected_access && actual.eip==pc+7 &&
                                  actual.data==0,"expected memory fault was not observed");
                        } else {
                            const auto expected_value=pc==load_fault?0u:15u;
                            check(actual.kind==0 && actual.eip==stop && actual.data==expected_value &&
                                  actual.regs[wr::ESI]==expected_value,"expected memory result was not observed");
                        }
                    }
                    std::cout<<pc<<','<<permissions<<','<<budget<<','<<limit;
                    for(auto value:actual.regs)std::cout<<','<<value;
                    for(auto value:{actual.eip,actual.flags,actual.defined_flags,actual.last_pc,actual.data,
                                    actual.completed,actual.access,actual.kind,actual.address,actual.guest_pc})
                        std::cout<<','<<value;
                    std::cout<<','<<actual.budget<<'\n';
                }
            }
        }
    }
}

void time_run(const std::vector<std::uint8_t>& code) {
    wr::Memory memory;
    wr::Cpu cpu{};
    initialize(memory,cpu,code,entry);
    const std::uint64_t initial=25000000;
    std::uint64_t budget=initial;
    unsigned completed=0;
    const auto began=std::chrono::steady_clock::now();
    while(cpu.eip!=stop) {
        wr::PageSliceRun run{.limit=256,.first_instruction_prepaid=false};
        compiled_step_slice(cpu,memory,budget,run);
        check(run.completed!=0,"no instruction retired while timing");
        completed+=run.completed;
    }
    const auto elapsed=std::chrono::duration<double>(std::chrono::steady_clock::now()-began).count();
    check(completed==7*iterations+3 && initial-budget==completed && cpu.r[wr::EAX]==iterations &&
          cpu.r[wr::EDX]==iterations && cpu.r[wr::ECX]==0 && cpu.r[wr::EBX]==iterations &&
          cpu.r[wr::ESP]==stack_top+4,"unexpected timed fixture result");
    std::cout<<"{\"seconds\":"<<elapsed<<",\"instructions\":"<<completed<<",\"flags\":"<<cpu.flags<<"}\n";
}
}

int main(int argc,char** argv) {
    if(argc!=3)return 1;
    try {
        std::ifstream input(argv[1],std::ios::binary);
        const std::vector<std::uint8_t> code{std::istreambuf_iterator<char>(input),{}};
        check(code.size()==0x8e,"unexpected fixture size");
        if(std::string_view(argv[2])=="compare")compare(code);
        else if(std::string_view(argv[2])=="time")time_run(code);
        else return 1;
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';
        return 2;
    }
}
