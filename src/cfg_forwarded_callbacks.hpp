namespace forwarded_callbacks {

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

struct Site {
    Address invocation, store;
    bool member{true};
    auto operator<=>(const Site&) const = default;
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

} // namespace forwarded_callbacks
