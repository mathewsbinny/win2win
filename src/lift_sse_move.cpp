#include "lift_sse_move.hpp"

namespace wr::lift_sse_move {
namespace {

std::optional<unsigned> xmm_index(const ZydisDecodedOperand& operand) {
    if (operand.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        operand.reg.value < ZYDIS_REGISTER_XMM0 || operand.reg.value > ZYDIS_REGISTER_XMM7)
        return std::nullopt;
    return unsigned(operand.reg.value - ZYDIS_REGISTER_XMM0);
}

std::string load_xmm(const char* suffix, unsigned index) {
    return std::string("wr::xmm_load_") + suffix + "(s.fp," + std::to_string(index) + ")";
}

std::string store_xmm(const char* suffix, unsigned index, const std::string& value) {
    return std::string("wr::xmm_store_") + suffix + "(s.fp," + std::to_string(index) + "," + value + ");";
}

} // namespace

std::optional<Operation> lower(const Instruction& instruction) {
    const auto& decoded = instruction.decoded;
    if (decoded.opcode_map != ZYDIS_OPCODE_MAP_0F || decoded.operand_count_visible < 2)
        return std::nullopt;

    Kind kind;
    unsigned width = 128;
    switch (decoded.mnemonic) {
    case ZYDIS_MNEMONIC_MOVUPS:
    case ZYDIS_MNEMONIC_MOVUPD:
    case ZYDIS_MNEMONIC_MOVDQU:
        kind = Kind::packed;
        break;
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVDQA:
        kind = Kind::packed_aligned;
        break;
    case ZYDIS_MNEMONIC_MOVSS:
        kind = Kind::scalar_single;
        width = 32;
        break;
    case ZYDIS_MNEMONIC_MOVSD:
        kind = Kind::scalar_double;
        width = 64;
        break;
    default:
        return std::nullopt;
    }

    const auto& destination = instruction.operands[0];
    const auto& source = instruction.operands[1];
    const auto dst = xmm_index(destination);
    const auto src = xmm_index(source);
    if (dst && src) return Operation{kind, RegisterMove{*dst, *src}};
    if (dst && source.type == ZYDIS_OPERAND_TYPE_MEMORY && source.size == width)
        return Operation{kind, MemoryLoad{*dst, lift_operands::lower_address(instruction, source)}};
    if (destination.type == ZYDIS_OPERAND_TYPE_MEMORY && destination.size == width && src)
        return Operation{kind, MemoryStore{lift_operands::lower_address(instruction, destination), *src}};
    return std::nullopt;
}

std::string render(const Operation& operation) {
    const bool single = operation.kind == Kind::scalar_single;
    const bool scalar = single || operation.kind == Kind::scalar_double;
    const char* suffix = scalar ? (single ? "ps" : "pd") : "si";
    const char* memory_suffix = scalar ? (single ? "32_ps" : "64_pd") : "128";
    const char* alignment = operation.kind == Kind::packed_aligned ? ",16" : ",0";
    if (const auto* move = std::get_if<RegisterMove>(&operation.operands)) {
        auto value = load_xmm(suffix, move->source);
        // Legacy scalar register moves preserve the destination's upper lanes.
        if (scalar)
            value = std::string(single ? "_mm_move_ss(" : "_mm_move_sd(") +
                    load_xmm(suffix, move->destination) + "," + value + ")";
        return store_xmm(suffix, move->destination, value);
    }
    if (const auto* load = std::get_if<MemoryLoad>(&operation.operands)) {
        auto value = std::string("wr::sse_mem_load") + memory_suffix + "(m," +
                     lift_operands::render_address(load->source) + (scalar ? "" : alignment) + ")";
        return store_xmm(suffix, load->destination, value);
    }
    const auto& store = std::get<MemoryStore>(operation.operands);
    return std::string("wr::sse_mem_store") + memory_suffix + "(m," +
           lift_operands::render_address(store.destination) + (scalar ? "" : alignment) + "," +
           load_xmm(suffix, store.source) + ");";
}

const char* packed_memory_bridge(Kind kind,bool load) {
    if(kind==Kind::packed_aligned)
        return load?"wr_llvm_sse_load_aligned128":"wr_llvm_sse_store_aligned128";
    return load?"wr_llvm_sse_load_unaligned128":"wr_llvm_sse_store_unaligned128";
}

std::optional<std::string> render_deferred_packed(const Operation& operation) {
    if(operation.kind!=Kind::packed && operation.kind!=Kind::packed_aligned)return std::nullopt;
    const auto* load=std::get_if<MemoryLoad>(&operation.operands);
    const auto* store=std::get_if<MemoryStore>(&operation.operands);
    if(!load && !store)return std::nullopt;
    const auto& address=load?load->source:store->destination;
    if(address.segment!=x86_operands::SegmentOverride::none)return std::nullopt;
    const auto xmm=load?load->destination:store->source;
    return std::string("if(wr::detail::")+packed_memory_bridge(operation.kind,load)+
        "(&fm,"+lift_operands::render_address(address)+",s.fp.bytes.data()+wr::xmm_offset("+
        std::to_string(xmm)+")"+lift_operands::defer_memory_failure;
}

} // namespace wr::lift_sse_move
