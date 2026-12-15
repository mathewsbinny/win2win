#include "cfg_callbacks.hpp"
#include "cfg_seed_analysis.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <deque>
#include <iterator>
#include <utility>

namespace wr::cfg_callbacks {
namespace {

using cfg_seed_analysis::pushes_address;

std::optional<Address> pushed_callback_value(
    const Graph& graph,std::map<Address,Instruction>::const_iterator push,
    const std::set<Address>& nonlocal_entries
) {
    const auto& argument=push->second.operands[0];
    if(pushes_address(push->second))return Address(argument.imm.value.u);
    if(argument.type!=ZYDIS_OPERAND_TYPE_REGISTER || argument.size!=32 ||
       argument.reg.value==ZYDIS_REGISTER_ESP)return {};
    const auto reg=argument.reg.value;

    // An optimizing compiler can materialize the callback in a register
    // and push that register later. Only recover a same-block definition.
    for(unsigned scanned=0;scanned<64 && push!=graph.instructions.begin();++scanned) {
        if(nonlocal_entries.contains(push->first))return {};
        const auto previous=std::prev(push);
        const auto& instruction=previous->second;
        if(instruction.next()!=push->first || instruction.flow!=Flow::normal)return {};
        for(unsigned index=0;index<instruction.decoded.operand_count;++index) {
            const auto& dst=instruction.operands[index];
            if(dst.type!=ZYDIS_OPERAND_TYPE_REGISTER ||
               !(dst.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) ||
               ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,dst.reg.value)!=reg)continue;
            const auto& src=instruction.operands[1];
            if(index==0 && instruction.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
               dst.reg.value==reg && dst.size==32 && src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE &&
               !src.imm.is_relative)return Address(src.imm.value.u);
            return {};
        }
        push=previous;
    }
    return {};
}

} // namespace

std::map<Address, CallbackImport> callback_imports(const Image& image) {
    std::map<Address, CallbackImport> imports;
    using Kind = CallbackImport::Kind;
    for (const auto& entry : image.imports) {
        const bool initializer = entry.name == "_initterm" || entry.name == "_initterm_e";
        const bool invalid_parameter = entry.name == "_set_invalid_parameter_handler";
        const bool purecall = entry.name == "_set_purecall_handler";
        const bool crt_signal = entry.name == "signal";
        const bool crt_sort = entry.name == "qsort";
        const bool dsound_enum = entry.name == "DirectSoundEnumerateA" || entry.name == "#2";
        const bool dbghelp_enum = entry.name == "EnumerateLoadedModules" || entry.name == "EnumerateLoadedModules64";
        const bool winhttp_status = entry.name == "WinHttpSetStatusCallback";
        const bool crt_thread = entry.name == "_beginthread" || entry.name == "_beginthreadex";
        const bool win32_thread = entry.name == "CreateThread";
        const bool fls_cleanup = entry.name == "FlsAlloc";
        const bool vectored_handler = entry.name == "AddVectoredExceptionHandler" ||
            entry.name == "AddVectoredContinueHandler";
        const bool waveform=entry.name=="waveOutOpen" || entry.name=="waveInOpen";
        const bool winsock=entry.name=="WSARecv" || entry.name=="WSARecvFrom" || entry.name=="WSAIoctl";
        if(!initializer && !invalid_parameter && !purecall && !crt_signal && !crt_sort && !crt_thread && !win32_thread && !fls_cleanup && !vectored_handler && !waveform && !winsock && !winhttp_status && !dsound_enum && !dbghelp_enum && entry.name!="QueueUserAPC")continue;
        auto dll = entry.dll;
        for (auto& c : dll) c = char(std::tolower(static_cast<unsigned char>(c)));
        const bool crt_dll = cfg_seed_analysis::is_msvc_crt_dll(dll);
        if (initializer && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::initializer});
        else if (winhttp_status && dll == "winhttp.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::winhttp_status,1});
        else if (invalid_parameter && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::invalid_parameter});
        else if (purecall && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::purecall});
        else if (crt_signal && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::crt_signal,1});
        else if (crt_sort && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::crt_sort,3});
        else if (dsound_enum && dll == "dsound.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::directsound_enum});
        else if (dbghelp_enum && dll == "dbghelp.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::dbghelp_enum,1});
        else if (fls_cleanup && dll == "kernel32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::fls_cleanup});
        else if (vectored_handler && dll == "kernel32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::vectored_handler,1});
        else if (entry.name == "QueueUserAPC" && dll == "kernel32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::user_apc});
        else if(winsock && dll=="ws2_32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::winsock_completion,entry.name=="WSARecv"?6u:8u});
        else if (waveform && dll=="winmm.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::wave_callback,3});
        else if ((crt_thread && crt_dll) || (win32_thread && dll == "kernel32.dll"))
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::thread_start,entry.name=="_beginthread"?0u:2u});
    }
    return imports;
}

const CallbackImport* called_callback_import(const Graph& graph, const Instruction& call,
                                     const std::map<Address, CallbackImport>& imports,
                                     const std::set<Address>& nonlocal_entries) {
    const Instruction* transfer = &call;
    if (call.target) {
        const auto thunk = graph.instructions.find(*call.target);
        if (thunk == graph.instructions.end() || thunk->second.flow != Flow::jump) return nullptr;
        transfer = &thunk->second;
    }
    if (transfer->operands[0].size != 32) return nullptr;
    const auto import_at = [&](Address slot) -> const CallbackImport* {
        const auto found = imports.find(slot);
        return found == imports.end() ? nullptr : &found->second;
    };
    if (transfer->absolute_slot) return import_at(*transfer->absolute_slot);
    if (transfer != &call || call.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return nullptr;
    const auto reg = call.operands[0].reg.value;
    if (reg != ZYDIS_REGISTER_EBX && reg != ZYDIS_REGISTER_EBP &&
        reg != ZYDIS_REGISTER_ESI && reg != ZYDIS_REGISTER_EDI) return nullptr;

    // Optimized x86 often caches an IAT slot in a callee-saved register.
    // Follow the contiguous fallthrough chain up to its last definition.
    auto cursor = graph.instructions.find(call.address);
    for (unsigned scanned=0; scanned<128 && cursor!=graph.instructions.begin(); ++scanned) {
        if (nonlocal_entries.contains(cursor->first)) return nullptr;
        const auto previous = std::prev(cursor);
        const auto& instruction = previous->second;
        if (instruction.next() != cursor->first || instruction.flow==Flow::jump ||
            instruction.flow==Flow::ret || instruction.flow==Flow::stop) return nullptr;
        for (unsigned index=0; index<instruction.decoded.operand_count; ++index) {
            const auto& written=instruction.operands[index];
            if (written.type!=ZYDIS_OPERAND_TYPE_REGISTER ||
                !(written.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) ||
                ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,written.reg.value)!=reg) continue;
            const auto& value=instruction.operands[1];
            if (index!=0 || instruction.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV ||
                written.reg.value!=reg || written.size!=32 || value.type!=ZYDIS_OPERAND_TYPE_MEMORY ||
                value.size!=32 || value.mem.base!=ZYDIS_REGISTER_NONE || value.mem.index!=ZYDIS_REGISTER_NONE ||
                value.mem.segment==ZYDIS_REGISTER_FS || value.mem.segment==ZYDIS_REGISTER_GS) return nullptr;
            auto slot=Address(value.mem.disp.value);
            if (instruction.decoded.address_width==16) slot&=0xffffu;
            return import_at(slot);
        }
        cursor=previous;
    }
    return nullptr;
}

std::optional<Address> stack_callback_target(const Image& image, const Graph& graph, Address pc,
                                             unsigned argument, const std::set<Address>& nonlocal_entries,
                                             bool require_executable) {
    auto cursor=graph.instructions.find(pc);
    std::optional<Address> target;
    std::vector<std::pair<std::int64_t,unsigned>> frame_writes;
    unsigned pushed=0;
    // x86 stdcall and cdecl push arguments right to left. Frame-local stores
    // can be interleaved; only accept them once their ranges are proved separate
    // from the argument slot in the same straight-line EBP frame.
    for (unsigned scanned=0;scanned<64 && cursor!=graph.instructions.begin();++scanned) {
        if (nonlocal_entries.contains(cursor->first)) return {};
        const auto previous=std::prev(cursor);
        const auto& instruction=previous->second;
        if (instruction.next()!=cursor->first || instruction.flow!=Flow::normal) return {};
        cursor=previous;
        if (instruction.decoded.mnemonic==ZYDIS_MNEMONIC_PUSH) {
            if (instruction.decoded.operand_width!=32) return {};
            const auto slot=pushed++;
            if (!target && slot==argument) {
                target=pushed_callback_value(graph,cursor,nonlocal_entries);
                if(!target)return {};
                if (require_executable && image.code(*target).empty()) return {};
                if (frame_writes.empty()) return target;
            }
            continue;
        }
        const auto& dst=instruction.operands[0];
        const auto& src=instruction.operands[1];
        if (instruction.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
            dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.reg.value==ZYDIS_REGISTER_EBP &&
            src.type==ZYDIS_OPERAND_TYPE_REGISTER && src.reg.value==ZYDIS_REGISTER_ESP) {
            if (!target) return {};
            const auto slot=4*(std::int64_t(argument)-pushed);
            for (const auto& [start,size]:frame_writes)
                if (start<slot+4 && slot<start+size) return {};
            return target;
        }
        for (unsigned index=0;index<instruction.decoded.operand_count;++index) {
            const auto& operand=instruction.operands[index];
            if (!(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
            if (operand.type==ZYDIS_OPERAND_TYPE_REGISTER) {
                const auto reg=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,operand.reg.value);
                // Changing EBP only breaks the proof if a later store used it as a frame base.
                if (reg==ZYDIS_REGISTER_ESP || (reg==ZYDIS_REGISTER_EBP && !frame_writes.empty())) return {};
            } else if (operand.type==ZYDIS_OPERAND_TYPE_MEMORY) {
                if (instruction.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV || instruction.decoded.address_width!=32 ||
                    operand.mem.index!=ZYDIS_REGISTER_NONE || !operand.size || operand.size%8) return {};
                const auto width=operand.size/8;
                const auto displacement=operand.mem.disp.value;
                if(operand.mem.base==ZYDIS_REGISTER_ESP && operand.mem.segment==ZYDIS_REGISTER_SS) {
                    // Each later push lowers ESP by four bytes by the time of the call.
                    const auto start=displacement+4*std::int64_t(pushed);
                    const auto slot=4*std::int64_t(argument);
                    if(target || start>=slot+4 || slot>=start+width)continue;
                    // An immediate store can fill a reserved outgoing slot without PUSH.
                    if(start!=slot || width!=4 || index!=0 ||
                       src.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || src.imm.is_relative)return {};
                    target=Address(src.imm.value.u);
                    if(require_executable && image.code(*target).empty())return {};
                    if(frame_writes.empty())return target;
                    continue;
                }
                if(operand.mem.base==ZYDIS_REGISTER_NONE && operand.mem.segment==ZYDIS_REGISTER_DS) {
                    const auto address=std::uint64_t(Address(displacement));
                    if(address>=image.base && address+width<=std::uint64_t(image.base)+image.size)continue;
                }
                if(operand.mem.base!=ZYDIS_REGISTER_EBP || operand.mem.segment!=ZYDIS_REGISTER_SS)return {};
                if(!target)frame_writes.emplace_back(displacement,width);
            }
        }
    }
    return {};
}

std::set<Address> initializer_targets(const Image& image, const Graph& graph, Address pc,
                                      const std::set<Address>& nonlocal_entries) {
    // The compiler may reuse a reserved stack slot for either table bound.
    const auto begin_value=stack_callback_target(image,graph,pc,0,nonlocal_entries,false);
    const auto end_value=stack_callback_target(image,graph,pc,1,nonlocal_entries,false);
    if(!begin_value || !end_value)return {};
    const auto begin=*begin_value, end=*end_value;
    if (begin >= end || ((begin | end) & 3u) || end - begin > 4u * 65536u) return {};
    const auto offset = image.offset(begin, end - begin);
    if (!offset) return {};

    std::set<Address> targets;
    for (std::size_t pos = *offset; pos < *offset + (end - begin); pos += 4) {
        const auto& b = image.bytes;
        const auto target = Address(b[pos]) | (Address(b[pos + 1]) << 8) |
            (Address(b[pos + 2]) << 16) | (Address(b[pos + 3]) << 24);
        if (!target) continue;
        if (image.code(target).empty()) return {};
        targets.insert(target);
    }
    return targets;
}
namespace forwarded {
namespace {

constexpr unsigned max_arguments = 12;
constexpr unsigned max_states = 512;
constexpr unsigned max_calls = 3;
constexpr std::int32_t offset_limit = 4096;

enum class ValueKind { unknown, callback, member, object, stack, return_address };
struct Value {
    ValueKind kind{};
    std::int32_t offset{};
    Address store{};
    auto operator<=>(const Value&) const = default;
};

struct Return {
    Address pc;
    std::int32_t stack_slot;
    auto operator<=>(const Return&) const = default;
};

struct State {
    Address pc{};
    std::int32_t esp{};
    std::array<Value, 8> registers{};
    std::map<std::int32_t, Value> stack;
    std::map<std::int32_t, Address> fields;
    std::vector<Return> returns;
    auto operator<=>(const State&) const = default;
};

bool bounded(std::int64_t offset) {
    return offset >= -offset_limit && offset <= offset_limit;
}

bool general(ZydisRegister reg) {
    return reg >= ZYDIS_REGISTER_EAX && reg <= ZYDIS_REGISTER_EDI;
}

Value reg(const State& state, ZydisRegister name) {
    if (name == ZYDIS_REGISTER_ESP) return {ValueKind::stack, state.esp};
    if (!general(name)) return {};
    return state.registers[unsigned(name - ZYDIS_REGISTER_EAX)];
}

Value address(const State& state, const Instruction& ins, const ZydisDecodedOperand& operand) {
    if (ins.decoded.address_width != 32 || operand.type != ZYDIS_OPERAND_TYPE_MEMORY ||
        operand.mem.index != ZYDIS_REGISTER_NONE ||
        operand.mem.segment == ZYDIS_REGISTER_FS || operand.mem.segment == ZYDIS_REGISTER_GS)
        return {};
    const auto base = reg(state, operand.mem.base);
    if (base.kind != ValueKind::object && base.kind != ValueKind::stack) return {};
    const auto offset = std::int64_t(base.offset) + operand.mem.disp.value;
    return bounded(offset) ? Value{base.kind, std::int32_t(offset)} : Value{};
}

Value read(const State& state, const Instruction& ins, const ZydisDecodedOperand& operand) {
    if (operand.size != 32) return {};
    if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER) return reg(state, operand.reg.value);
    const auto location = address(state, ins, operand);
    if (location.kind == ValueKind::stack) {
        const auto found = state.stack.find(location.offset);
        if (found != state.stack.end()) return found->second;
    }
    if (location.kind == ValueKind::object) {
        const auto found = state.fields.find(location.offset);
        if (found != state.fields.end()) return {ValueKind::member, location.offset, found->second};
    }
    return {};
}

template <typename Map>
void erase_overlap(Map& values, std::int32_t start, unsigned width) {
    auto entry = values.lower_bound(start - 3);
    while (entry != values.end() && entry->first < start + std::int32_t(width))
        entry = values.erase(entry);
}

void write_memory(State& state, Value location, unsigned width, Value value, Address pc) {
    if (location.kind == ValueKind::stack) {
        erase_overlap(state.stack, location.offset, width);
        if (width == 4 && value.kind != ValueKind::unknown)
            state.stack[location.offset] = value;
    } else if (location.kind == ValueKind::object) {
        erase_overlap(state.fields, location.offset, width);
        if (width == 4 && (value.kind == ValueKind::callback || value.kind == ValueKind::member))
            state.fields[location.offset] = pc;
    } else {
        // An unresolved write could alias either the receiver or an argument.
        state.fields.clear();
        state.stack.clear();
    }
}

bool write_register(State& state, ZydisRegister name, Value value) {
    if (name == ZYDIS_REGISTER_ESP) {
        if (value.kind != ValueKind::stack || !bounded(value.offset)) return false;
        state.esp = value.offset;
    } else if (general(name)) {
        state.registers[unsigned(name - ZYDIS_REGISTER_EAX)] = value;
    }
    return true;
}

bool write(State& state, const Instruction& ins, const ZydisDecodedOperand& operand, Value value) {
    if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        if (operand.mem.segment == ZYDIS_REGISTER_FS || operand.mem.segment == ZYDIS_REGISTER_GS)
            return true;
        write_memory(state, address(state, ins, operand), std::max(1u, unsigned(operand.size) / 8),
                     operand.size == 32 ? value : Value{}, ins.address);
        return true;
    }
    if (operand.type != ZYDIS_OPERAND_TYPE_REGISTER) return true;
    return write_register(state, ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, operand.reg.value),
                          operand.size == 32 ? value : Value{});
}

bool step(State& state, const Instruction& ins) {
    const auto& dst = ins.operands[0];
    const auto& src = ins.operands[1];
    switch (ins.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_PUSH: {
        if (ins.decoded.operand_width != 32 || !bounded(state.esp - 4)) return false;
        const auto value = read(state, ins, dst);
        state.esp -= 4;
        write_memory(state, {ValueKind::stack, state.esp}, 4, value, ins.address);
        return true;
    }
    case ZYDIS_MNEMONIC_POP: {
        if (ins.decoded.operand_width != 32 || dst.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            dst.reg.value == ZYDIS_REGISTER_ESP || !bounded(state.esp + 4)) return false;
        const auto found=state.stack.find(state.esp);
        const auto value=found == state.stack.end() ? Value{} : found->second;
        if (found != state.stack.end()) state.stack.erase(found);
        state.esp += 4;
        return write(state,ins,dst,value);
    }
    case ZYDIS_MNEMONIC_MOV:
        return write(state, ins, dst, read(state, ins, src));
    case ZYDIS_MNEMONIC_LEA:
        return write(state, ins, dst, address(state, ins, src));
    case ZYDIS_MNEMONIC_ADD:
    case ZYDIS_MNEMONIC_SUB:
        if (dst.type == ZYDIS_OPERAND_TYPE_REGISTER && dst.reg.value == ZYDIS_REGISTER_ESP &&
            src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative) {
            const auto delta = std::int64_t(std::int32_t(src.imm.value.u));
            const auto next = state.esp + (ins.decoded.mnemonic == ZYDIS_MNEMONIC_ADD ? delta : -delta);
            if (!bounded(next)) return false;
            // A deallocated local cannot be used as an outgoing argument later.
            if(next > state.esp)
                state.stack.erase(state.stack.lower_bound(state.esp),state.stack.lower_bound(std::int32_t(next)));
            else
                state.stack.erase(state.stack.lower_bound(std::int32_t(next)),state.stack.lower_bound(state.esp));
            state.esp = std::int32_t(next);
            return true;
        }
        break;
    default:
        break;
    }
    for (unsigned index = 0; index < ins.decoded.operand_count; ++index) {
        const auto& operand = ins.operands[index];
        if ((operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && !write(state, ins, operand, {}))
            return false;
    }
    return true;
}

} // namespace

std::set<Site> trace(const Graph& graph, Address entry, unsigned argument) {
    State initial;
    initial.pc = entry;
    write_register(initial, ZYDIS_REGISTER_ECX, {ValueKind::object});
    initial.stack.emplace(std::int32_t((argument + 1) * 4), Value{ValueKind::callback});
    std::deque<State> queue{std::move(initial)};
    std::set<State> visited;
    std::set<Site> sites;
    while (!queue.empty() && visited.size() < max_states) {
        auto state = std::move(queue.front());
        queue.pop_front();
        const auto carries_callback=[](const Value& value) {
            return value.kind == ValueKind::callback || value.kind == ValueKind::member;
        };
        if (state.fields.empty() &&
            std::none_of(state.registers.begin(),state.registers.end(),carries_callback) &&
            std::none_of(state.stack.begin(),state.stack.end(),[&](const auto& slot) { return carries_callback(slot.second); }))
            continue;
        if (!visited.insert(state).second) continue;
        const auto found = graph.instructions.find(state.pc);
        if (found == graph.instructions.end()) continue;
        const auto& ins = found->second;
        if (ins.flow == Flow::call && !ins.target) {
            if (ins.decoded.meta.branch_type != ZYDIS_BRANCH_TYPE_FAR) {
                const auto value = read(state, ins, ins.operands[0]);
                if (value.kind == ValueKind::member) sites.insert({ins.address, value.store, true});
                else if (value.kind == ValueKind::callback) sites.insert({ins.address, ins.address, false});
            }
            continue;
        }
        if (ins.flow == Flow::call) {
            if (state.returns.size() == max_calls || !bounded(state.esp - 4)) continue;
            state.esp -= 4;
            write_memory(state, {ValueKind::stack, state.esp}, 4,
                         {ValueKind::return_address, 0, ins.next()}, ins.address);
            state.returns.push_back({ins.next(), state.esp});
            state.pc = *ins.target;
        } else if (ins.flow == Flow::ret) {
            if (state.returns.empty() || ins.decoded.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR) continue;
            const auto result = state.returns.back();
            const auto cleanup = ins.decoded.operand_count_visible ? ins.operands[0].imm.value.u : 0;
            const auto saved = state.stack.find(result.stack_slot);
            if (state.esp != result.stack_slot || saved == state.stack.end() ||
                saved->second.kind != ValueKind::return_address || saved->second.store != result.pc ||
                cleanup > unsigned(offset_limit) ||
                !bounded(state.esp + 4 + std::int64_t(cleanup))) continue;
            const auto next = state.esp + 4 + std::int32_t(cleanup);
            state.stack.erase(state.stack.lower_bound(state.esp),state.stack.lower_bound(next));
            state.esp = next;
            state.returns.pop_back();
            state.pc = result.pc;
        } else if (ins.flow == Flow::jump) {
            if (!ins.target) continue;
            state.pc = *ins.target;
        } else if (ins.flow == Flow::conditional) {
            if (!ins.target) continue;
            auto alternative = state;
            alternative.pc = *ins.target;
            queue.push_back(std::move(alternative));
            state.pc = ins.next();
        } else if (ins.flow == Flow::normal && step(state, ins)) {
            state.pc = ins.next();
        } else {
            continue;
        }
        queue.push_back(std::move(state));
    }
    return sites;
}

std::map<unsigned, Address> arguments(const Image& image, const Graph& graph, Address call,
                                    const std::set<Address>& entries) {
    auto cursor = graph.instructions.find(call);
    std::set<unsigned> candidates;
    unsigned pushes = 0;
    for (unsigned examined = 0; examined < 48 && cursor != graph.instructions.begin(); ++examined) {
        if (entries.contains(cursor->first)) break;
        const auto previous = std::prev(cursor);
        const auto& ins = previous->second;
        if (ins.next() != cursor->first || ins.flow != Flow::normal) break;
        if (ins.decoded.mnemonic == ZYDIS_MNEMONIC_PUSH && ins.decoded.operand_width == 32) {
            if (pushes == max_arguments) break;
            const auto value = pushed_callback_value(graph, previous, entries);
            if (value && !image.code(*value).empty()) candidates.insert(pushes);
            ++pushes;
        }
        const auto& dst = ins.operands[0];
        const auto& src = ins.operands[1];
        if (ins.decoded.mnemonic == ZYDIS_MNEMONIC_MOV && dst.type == ZYDIS_OPERAND_TYPE_MEMORY &&
            dst.mem.base == ZYDIS_REGISTER_ESP && dst.mem.index == ZYDIS_REGISTER_NONE && dst.size == 32 &&
            src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative &&
            !image.code(Address(src.imm.value.u)).empty()) {
            const auto offset = dst.mem.disp.value + 4 * std::int64_t(pushes);
            if (offset >= 0 && offset % 4 == 0 && offset < 4 * max_arguments)
                candidates.insert(unsigned(offset / 4));
        }
        cursor = previous;
    }
    std::map<unsigned, Address> result;
    for (const auto argument : candidates)
        if (const auto value = stack_callback_target(image, graph, call, argument, entries))
            result.emplace(argument,*value);
    return result;
}

} // namespace forwarded

} // namespace wr::cfg_callbacks
