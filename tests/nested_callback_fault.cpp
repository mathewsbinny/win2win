#include "win2win/process.hpp"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

void compiled_step_slice(wr::Cpu&, wr::Memory&, std::uint64_t&, wr::PageSliceRun&);

namespace {

constexpr wr::U32 entry = 0x401000, direct_caller = 0x401020;
constexpr wr::U32 outer_callback = 0x401040, inner_callback = 0x401060;
constexpr wr::U32 leaf_entry = 0x401080, push_pc = 0x401086, fault_pc = 0x401087;
constexpr wr::U32 leaf_return = 0x401092, outer_return = 0x401046, inner_return = 0x401065;
constexpr wr::U32 marker_address = 0x402180, marker = 0x13572468, pushed_value = 0x24681357;
constexpr wr::U32 stack_page = 0x30000, protected_word = stack_page + wr::Memory::PAGE - 4, sentinel = 0x6a6a6a6a;
constexpr wr::U32 callback_return = 0xffffffd0;
constexpr std::uint64_t budget_start = 1000, budget_at_fault = 991;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct Event {
    std::string_view kind;
    wr::U32 pc, esp, stack_word;
};

struct Probe {
    bool repair{}, saw_direct_chain{}, saw_fault{};
    wr::U32 last_retired{};
    std::vector<Event> events;

    void event(std::string_view kind, const wr::Cpu& cpu, wr::Memory& memory) {
        events.push_back(Event{kind, cpu.eip, cpu.r[wr::ESP], memory.load(cpu.r[wr::ESP], 32)});
    }
};
thread_local Probe* probe{};

void batch_step(wr::Cpu& cpu, wr::Memory& memory, std::uint64_t& budget, wr::PageSliceRun& run) {
    const auto start = cpu.eip;
    compiled_step_slice(cpu, memory, budget, run);
    if (start == entry) {
        require(run.completed == 2 && run.last_pc == direct_caller && run.call_depth == 0,
                "entry did not chain into the direct caller before import dispatch");
        require(cpu.eip >= 0xf0000000u && memory.load(cpu.r[wr::ESP], 32) == direct_caller + 6,
                "direct caller did not publish its imported return address");
        probe->saw_direct_chain = true;
    }
}

bool callback_step(wr::Cpu& cpu, wr::Memory& memory, std::uint64_t& budget) {
    const auto start = cpu.eip;
    wr::PageSliceRun run{.limit=1};
    if (start == leaf_return || start == inner_return || start == outer_return)
        probe->event(start == leaf_return ? "leaf-ret" :
                     start == inner_return ? "inner-callback-ret" : "outer-callback-ret", cpu, memory);
    try {
        compiled_step_slice(cpu, memory, budget, run);
    } catch (const wr::GuestFault& fault) {
        const bool hardware_fault = std::string_view(fault.what()).starts_with("hardware flat-arena ");
#ifdef WIN2WIN_HW_FAULT_MEM
        require(hardware_fault, "expected a native hardware write fault");
#else
        require(!hardware_fault, "expected a software write permission fault");
#endif
        require(start == fault_pc && cpu.eip == fault_pc && fault.kind == wr::FaultKind::memory &&
                fault.address == protected_word && fault.memory_access == wr::Memory::Write,
                "wrong faulting instruction or write address");
        require(!probe->saw_fault && probe->last_retired == push_pc && cpu.callback_depth == 2,
                "the nested callback did not reach the fault after the prefix retired");
        const auto stack = cpu.r[wr::ESP];
        require(memory.load(stack, 32) == pushed_value && run.completed == 0 &&
                !run.llvm_memory_fault_pending && budget == budget_at_fault,
                "fault changed stack pointer, progress, or budget");
        require(memory.load(marker_address, 32) == marker &&
                memory.load(protected_word, 32) == sentinel,
                "fault replayed the prefix or committed the stack write");
        require(memory.load(stack + 4, 32) == inner_return,
                "fault lost the leaf's original return address");
        probe->event("fault", cpu, memory);
        probe->saw_fault = true;
        if (!probe->repair) throw;

        // Model a debugger repairing access before retrying the same guest PC.
        // The outer Process already paid for the failed attempt.
        memory.protect(stack_page, wr::Memory::PAGE, wr::Memory::Read | wr::Memory::Write);
        probe->event("retry", cpu, memory);
        run = wr::PageSliceRun{.limit=1, .first_instruction_prepaid=false};
        compiled_step_slice(cpu, memory, budget, run);
        require(cpu.eip == fault_pc + 5 && cpu.r[wr::ESP] == stack &&
                memory.load(protected_word, 32) == pushed_value && budget == budget_at_fault - 1,
                "retry did not retire one store with one budget charge");
    }
    if (run.completed) {
        require(run.completed == 1 && run.last_pc == start, "wrong single-step progress");
        if (start == leaf_entry) probe->event("prefix-retired", cpu, memory);
        probe->last_retired = run.last_pc;
    }
    return run.completed != 0;
}

void exercise(const wr::Image& image, bool repair) {
    Probe observation{.repair=repair};
    probe = &observation;
    wr::ProcessOptions options;
    options.instruction_budget = budget_start;
    options.offline = true;
    options.indirect_trace_sites = {direct_caller, outer_callback};
    wr::Process guest(callback_step, options, nullptr, {}, batch_step);
    guest.register_api("fake.dll", "Thing", 0, [&](wr::Process& nested) {
        observation.event("outer-import", nested.cpu, nested.memory);
        const auto value = nested.callback(outer_callback, {});
        observation.event("outer-import-return", nested.cpu, nested.memory);
        return value;
    });
    guest.register_api("fake.dll", "#42", 0, [&](wr::Process& nested) {
        observation.event("inner-import", nested.cpu, nested.memory);
        const auto value = nested.callback(inner_callback, {});
        observation.event("inner-import-return", nested.cpu, nested.memory);
        return value;
    });
    guest.load(image);
    require(guest.memory.has_flat_arena(), "fixture needs a flat arena");
    guest.cpu.r[wr::EAX] = pushed_value;
    const auto initial_esp = guest.cpu.r[wr::ESP];
    guest.memory.store(marker_address, marker - 1, 32);
    guest.memory.map(stack_page, 2 * wr::Memory::PAGE, wr::Memory::Read | wr::Memory::Write);
    for (auto address : {protected_word - 4, protected_word, protected_word + 4})
        guest.memory.store(address, sentinel, 32);
    guest.memory.protect(stack_page, wr::Memory::PAGE, wr::Memory::Read);

    try {
        require(guest.run() == marker && repair, "the uncaught fault unexpectedly completed");
    } catch (const wr::GuestFault& fault) {
        require(!repair && observation.saw_fault && fault.kind == wr::FaultKind::memory &&
                fault.guest_pc == fault_pc && fault.callback_depth == 2 &&
                fault.active_api == "fake.dll!#42", "fault propagation lost the nested import context");
    }

    require(observation.saw_direct_chain && observation.saw_fault, "fixture missed the chained caller or fault");
    require(guest.executed_instructions == (repair ? 14u : 6u) &&
            guest.budget == (repair ? 983u : budget_at_fault), "retired instruction or budget totals differ");
    require(guest.memory.load(marker_address, 32) == marker &&
            guest.memory.load(protected_word, 32) == (repair ? pushed_value : sentinel) &&
            guest.memory.load(protected_word - 4, 32) == sentinel &&
            guest.memory.load(protected_word + 4, 32) == sentinel, "wrong final bytes or stack guards");
    require(guest.cpu.r[wr::ESP] == (repair ? initial_esp + 4 : initial_esp - 28), "wrong final ESP");
    require(guest.recent_transfers.size() == 2, "wrong import observer count");
    const auto& outer = guest.recent_transfers[0];
    const auto& inner = guest.recent_transfers[1];
    require(outer.api == "fake.dll!Thing" && inner.api == "fake.dll!#42" && outer.sequence < inner.sequence &&
            outer.return_address == direct_caller + 6 && inner.return_address == outer_return &&
            outer.callback_depth == 0 && inner.callback_depth == 1 &&
            outer.completed == repair && inner.completed == repair &&
            (!repair || (outer.result == marker && inner.result == marker)),
            "wrong import observer sequence or return attribution");

    const auto& events = observation.events;
    require(events.size() == (repair ? 10u : 4u) && events[0].kind == "outer-import" &&
            events[1].kind == "inner-import" && events[2].kind == "prefix-retired" && events[3].kind == "fault",
            "wrong nested call/fault ordering");
    require(events[0].esp == initial_esp - 8 && events[0].stack_word == direct_caller + 6 &&
            events[1].esp == initial_esp - 16 && events[1].stack_word == outer_return &&
            events[2].esp == initial_esp - 24 && events[2].stack_word == inner_return &&
            events[3].esp == initial_esp - 28 && events[3].stack_word == pushed_value,
            "original nested return stack did not match guest CALL order");
    if (repair) {
        require(events[4].kind == "retry" && events[4].pc == fault_pc && events[4].esp == events[3].esp &&
                events[5].kind == "leaf-ret" && events[5].esp == events[2].esp &&
                events[5].stack_word == inner_return &&
                events[6].kind == "inner-callback-ret" && events[6].stack_word == callback_return &&
                events[7].kind == "inner-import-return" && events[7].esp == events[1].esp &&
                events[7].stack_word == events[1].stack_word &&
                events[8].kind == "outer-callback-ret" && events[8].stack_word == callback_return &&
                events[9].kind == "outer-import-return" && events[9].esp == events[0].esp &&
                events[9].stack_word == events[0].stack_word, "wrong repaired return order or stack");
    }

    std::cout << "{\"repaired\":" << (repair ? "true" : "false") << ",\"events\":[";
    bool first = true;
    for (const auto& item : events) {
        if (!first) std::cout << ',';
        first = false;
        std::cout << "{\"kind\":\"" << item.kind << "\",\"pc\":" << item.pc << ",\"esp\":" << item.esp
                  << ",\"stack_word\":" << item.stack_word << '}';
    }
    std::cout << "],\"process\":" << guest.report() << "}\n";
    probe = nullptr;
}

} // namespace

int main(int argc, char** argv) try {
    if (argc != 2) return 2;
    const auto image = wr::Image::load(argv[1]);
    exercise(image, false);
    exercise(image, true);
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
