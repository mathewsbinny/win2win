struct Handler4Prolog {
    Address registration, cookie_check;
};

std::optional<Handler4Prolog> handler4_prolog(const Image& image, const Decoder& decoder, Address target) {
    const auto code = image.code(target);
    constexpr std::array<std::uint8_t, 7> chain_push{0x64,0xff,0x35,0,0,0,0};
    constexpr std::array<std::uint8_t, 6> chain_install{0x64,0xa3,0,0,0,0};
    if (code.size() < 64 || code[0] != 0x68 ||
        !std::equal(chain_push.begin(), chain_push.end(), code.begin()+5))
        return {};
    // Match the VC x86 SEH4 prolog's scope-table encoding and TEB link installation.
    constexpr std::array<std::uint8_t, 3> encode_scope{0x31,0x45,0xfc};
    const auto prefix = code.first(std::min<std::size_t>(code.size(), 112));
    if (std::search(prefix.begin()+12, prefix.end(), encode_scope.begin(), encode_scope.end()) == prefix.end() ||
        std::search(prefix.begin()+12, prefix.end(), chain_install.begin(), chain_install.end()) == prefix.end())
        return {};

    const auto registration = seh_word(code, 1);
    Address check = 0;
    auto current = registration;
    for (unsigned count = 0; count < 24; ++count) {
        const auto bytes = image.code(current);
        if (bytes.empty()) break;
        const auto ins = decoder.decode(bytes, current);
        if (!ins) break;
        if (pushes_address(*ins)) {
            const auto candidate = Address(ins->operands[0].imm.value.u);
            if (!image.code(candidate).empty()) check = candidate;
        }
        if (ins->flow == Flow::call || ins->flow == Flow::jump) {
            auto slot = ins->absolute_slot;
            if (!slot && ins->target) {
                const auto thunk = image.code(*ins->target);
                if (thunk.size() >= 6 && thunk[0] == 0xff && thunk[1] == 0x25)
                    slot = seh_word(thunk, 2);
            }
            const auto* import = slot ? image.import_at(*slot) : nullptr;
            if (import && import->name == "_except_handler4_common" && check) {
                auto dll = import->dll;
                for (auto& c : dll) c = char(std::tolower(static_cast<unsigned char>(c)));
                if (dll == "msvcr80.dll") return Handler4Prolog{registration, check};
            }
            break;
        }
        if (ins->flow != Flow::normal) break;
        current = ins->next();
    }
    return {};
}

std::vector<std::pair<Address, const char*>> handler4_funclets(
    const Image& image, const Graph& graph, Address pc, const std::set<Address>& loader_slots) {
    const auto call = graph.instructions.find(pc);
    if (call == graph.instructions.begin()) return {};
    const auto table_push = std::prev(call);
    if (table_push == graph.instructions.begin() || table_push->second.next() != pc ||
        !pushes_address(table_push->second))
        return {};
    const auto size_push = std::prev(table_push);
    if (size_push->second.next() != table_push->first || !pushes_address(size_push->second)) return {};
    const auto table = Address(table_push->second.operands[0].imm.value.u);
    if (!table || table % 4 || !image.offset(table, 16)) return {};
    const auto local = [pc](Address address) { return address >= pc && address - pc < 0x10000u; };
    std::vector<std::pair<Address, const char*>> funclets;
    for (unsigned level = 0; level < 32; ++level) {
        const auto slot = std::uint64_t(table) + 16 + 12 * level;
        if (slot + 12 > 0x100000000ull) break;
        const auto offset = image.offset(Address(slot), 12);
        if (!offset) break;
        const auto row = std::span(image.bytes).subspan(*offset, 12);
        const auto enclosing = seh_word(row, 0);
        if (enclosing != 0xfffffffeu && enclosing >= level) break;
        const auto handler = readonly_pointer(image, Address(slot)+8, loader_slots);
        if (!handler || !local(*handler)) break;
        if (seh_word(row, 4)) {
            const auto filter = readonly_pointer(image, Address(slot)+4, loader_slots);
            if (!filter || !local(*filter)) break;
            funclets.emplace_back(*filter, "seh_filter_static");
            funclets.emplace_back(*handler, "seh_handler_static");
        } else {
            funclets.emplace_back(*handler, "seh_finally_static");
        }
    }
    return funclets;
}
