#include "win2win/dispatch.hpp"
#include <exception>
#include <functional>
#include <iostream>
#include <thread>
#if defined(_WIN32) && defined(WIN2WIN_HW_FAULT_MEM)
#include <barrier>
#include <eh.h>
#endif

namespace {
unsigned checks=0;
void check(bool ok,const char* message) {
    ++checks;
    if(!ok)throw std::runtime_error(message);
}
struct Lifetime {
    unsigned& destroyed;
    ~Lifetime() { ++destroyed; }
};
// The automatic object is intentionally outside a local try block. MSVC's
// partial default EH can catch the throw without running this destructor.
void throw_with_lifetime(unsigned& destroyed) {
    Lifetime scope{destroyed};
    throw std::runtime_error("unwind probe");
}
void other_thread_can_enter(wr::Memory& memory) {
    std::recursive_mutex* mutex=nullptr;
    { auto guard=memory.lock();mutex=guard.mutex(); }
    bool acquired=false;
    std::exception_ptr failure;
    std::thread worker([&] {
        try {
            // Never wait for a leaked lock: report a regression, not a timeout.
            std::unique_lock<std::recursive_mutex> guard(*mutex,std::try_to_lock);
            if(!guard.owns_lock())return;
            acquired=true;
            check(memory.load(0x10000,32)==0x13572468,"memory damaged after fault");
            memory.store(0x10004,0x24681357,32);
        } catch(...) { failure=std::current_exception(); }
    });
    worker.join();
    if(failure)std::rethrow_exception(failure);
    check(acquired,"handled exception retained the guest memory mutex");
    check(memory.load(0x10004,32)==0x24681357,"post-fault cross-thread write failed");
}
void guest_fault(wr::Memory& memory,const std::function<void()>& operation,unsigned access=0) {
    bool caught=false;
    try { operation(); }
    catch(const wr::GuestFault& error) {
        check(error.kind==wr::FaultKind::memory,"wrong guest fault kind");
        if(access)check(error.memory_access==access,"guest fault lost its memory access");
        caught=true;
    }
    check(caught,"expected guest memory fault");
    other_thread_can_enter(memory);
}
void llvm_memory_bridge(wr::Memory& memory) {
    wr::FlatMem flat(memory);
    using namespace wr::detail;
    check(wr_llvm_memory_store32(&flat,0x10008,0xffffffffu)==0,"LLVM bridge rejected a writable page");
    check(wr_llvm_memory_load32(&flat,0x10008)==0xffffffffu,"LLVM bridge misread all-ones data");
    guest_fault(memory,[&] {
        check(wr_llvm_memory_load32(&flat,0x12000)==(std::uint64_t{1}<<32),"LLVM bridge lost load failure");
        rethrow_llvm_memory_fault();
    },wr::Memory::Read);
    guest_fault(memory,[&] {
        check(wr_llvm_memory_store32(&flat,0x11000,0xffffffffu)==1,"LLVM bridge lost store failure");
        rethrow_llvm_memory_fault();
    },wr::Memory::Write);
    bool consumed=false;
    try { rethrow_llvm_memory_fault(); }
    catch(const std::logic_error&) { consumed=true; }
    check(consumed,"LLVM bridge retained a consumed fault");
    check(wr_llvm_memory_load32(&flat,0x11000)==0,"LLVM bridge changed a read-only page");
}
#if defined(_WIN32) && defined(WIN2WIN_HW_FAULT_MEM)
void __cdecl test_se_translator(unsigned int, _EXCEPTION_POINTERS*) {}

bool has_hardware_fault(wr::FlatMem& memory, wr::Memory::U32 address, unsigned access,
                        bool bridge=false) {
    try {
        if(bridge) {
            const bool failed=access==wr::Memory::Write
                ? wr::detail::wr_llvm_memory_store32(&memory,address,0x12345678)!=0
                : (wr::detail::wr_llvm_memory_load32(&memory,address)>>32)!=0;
            if(failed)wr::detail::rethrow_llvm_memory_fault();
        } else if (access == wr::Memory::Write) memory.store(address, 0x12345678, 32);
        else (void)memory.load(address, 32);
    } catch (const wr::GuestFault& fault) {
        return fault.kind == wr::FaultKind::memory && fault.address == address &&
               fault.memory_access == access &&
               std::string_view(fault.what()).starts_with("hardware flat-arena ");
    }
    return false;
}

void hardware_fault_arenas() {
    wr::Memory first, second;
    check(first.enable_flat_arena() && second.enable_flat_arena(), "could not reserve two hardware fault arenas");
    first.set_single_threaded(true);
    second.set_single_threaded(true);
    first.map(0x60000,wr::Memory::PAGE,0);
    first.map(0x61000,wr::Memory::PAGE,wr::Memory::Read);
    {
        wr::FlatMem committed(first);
        check(has_hardware_fault(committed,0x60000,wr::Memory::Read),"new no-access page allowed a hardware read");
        check(has_hardware_fault(committed,0x61000,wr::Memory::Write),"new read-only page allowed a hardware write");
        check(has_hardware_fault(committed,0x60000,wr::Memory::Read,true),
              "LLVM bridge lost a translated hardware read fault");
        check(has_hardware_fault(committed,0x61000,wr::Memory::Write,true),
              "LLVM bridge lost a translated hardware write fault");
        first.protect(0x60000,wr::Memory::PAGE,wr::Memory::Read|wr::Memory::Write);
        check(committed.load(0x60000,32)==0,"newly accessible page was not zero-initialized");
    }
    const auto previous = ::_set_se_translator(test_se_translator);
    {
        auto older = std::make_unique<wr::FlatMem>(first);
        const auto newer = std::make_unique<wr::FlatMem>(second);
        check(has_hardware_fault(*older, 0x10100, wr::Memory::Read), "nested arena masked original read fault");
        check(has_hardware_fault(*newer, 0x20200, wr::Memory::Write), "nested arena lost its write fault");
        older.reset();
        check(has_hardware_fault(*newer, 0x30300, wr::Memory::Read), "retiring older arena broke the active arena");
    }
    check(::_set_se_translator(previous) == test_se_translator, "hardware arena retained the caller's SEH translator");

    std::barrier<> ready(2);
    bool first_caught = false, second_caught = false;
    const auto run = [&](wr::Memory& memory, wr::Memory::U32 address, bool& caught) {
        wr::FlatMem flat(memory);
        const auto status=wr::detail::wr_llvm_memory_store32(&flat,address,0x12345678);
        // Both faults must be pending before either thread consumes its own.
        ready.arrive_and_wait();
        if(status) {
            try { wr::detail::rethrow_llvm_memory_fault(); }
            catch(const wr::GuestFault& fault) {
                caught=fault.kind==wr::FaultKind::memory && fault.address==address &&
                       fault.memory_access==wr::Memory::Write;
            }
        }
    };
    std::thread a(run, std::ref(first), 0x40400u, std::ref(first_caught));
    std::thread b(run, std::ref(second), 0x50500u, std::ref(second_caught));
    a.join();
    b.join();
    check(first_caught && second_caught, "concurrent host threads attributed faults to the wrong guest arena");
}
#endif
}
int main() {
    try {
        unsigned destroyed=0;
        bool caught=false;
        try { throw_with_lifetime(destroyed); }
        catch(const std::runtime_error&) { caught=true; }
        check(caught && destroyed==1,"C++ automatic-object unwinding is not enabled");
        wr::Memory memory;
        memory.reserve(0x10000,0x3000);
        memory.commit(0x10000,0x1000,wr::Memory::Read|wr::Memory::Write);
        memory.commit(0x11000,0x1000,wr::Memory::Read);
        memory.store(0x10000,0x13572468,32);
        llvm_memory_bridge(memory);
        std::array<std::uint8_t,4> bytes{1,2,3,4};
        guest_fault(memory,[&]{(void)memory.load(0,32);},wr::Memory::Read);
        guest_fault(memory,[&]{memory.store(0,0,32);},wr::Memory::Write);
        guest_fault(memory,[&]{memory.fetch(0,bytes);},wr::Memory::Execute);
        guest_fault(memory,[&]{memory.store(0x11000,0,32);});
        guest_fault(memory,[&]{memory.store(0x10fff,0,32);});
        guest_fault(memory,[&]{memory.check(0x11fff,2,wr::Memory::Read);});
        guest_fault(memory,[&]{memory.copy_in(0x11000,bytes);});
        guest_fault(memory,[&]{memory.copy_out(0x12000,bytes);});
        guest_fault(memory,[&]{memory.fetch(0x10000,bytes);});
        guest_fault(memory,[&]{memory.release(0x10004);});
        guest_fault(memory,[&]{memory.reserve(0x10000,0x1000);});
        guest_fault(memory,[&]{memory.map(0x10000,0x1000,wr::Memory::Read);});
        guest_fault(memory,[&]{memory.protect(0x12000,0x1000,wr::Memory::Read);});
        guest_fault(memory,[&]{memory.store(0xfffffffeu,0,32);});
        guest_fault(memory,[&]{
            auto outer=memory.lock();
            auto inner=memory.lock();
            memory.store(0x11000,0,32);
        });
        bool width_fault=false;
        try {(void)memory.load(0x10000,7);}
        catch(const std::runtime_error&) {width_fault=true;}
        check(width_fault,"invalid-width exception missing");
        other_thread_can_enter(memory);
#if defined(_WIN32) && defined(WIN2WIN_HW_FAULT_MEM)
        hardware_fault_arenas();
#endif
        std::cout<<checks<<" exception-unwind and post-fault cross-thread assertions passed\n";
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';return 1;
    }
}
