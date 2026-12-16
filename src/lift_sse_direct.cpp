#include "lift_sse_direct.hpp"
#include <stdexcept>

namespace wr::lift_sse_direct {
namespace {

unsigned xmm(const ZydisDecodedOperand& operand) {
    return unsigned(operand.reg.value - ZYDIS_REGISTER_XMM0);
}

bool is_xmm(const ZydisDecodedOperand& operand) {
    return operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
           operand.reg.value >= ZYDIS_REGISTER_XMM0 && operand.reg.value <= ZYDIS_REGISTER_XMM7;
}

bool is_memory(const ZydisDecodedOperand& operand, unsigned width) {
    return operand.type == ZYDIS_OPERAND_TYPE_MEMORY && operand.size == width;
}

Source lower_source(const Instruction& i, const ZydisDecodedOperand& operand) {
    if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY) return lift_operands::lower_address(i, operand);
    return xmm(operand);
}

std::optional<ShiftKind> shift_kind(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_PSLLW: return ShiftKind::left_words;
    case ZYDIS_MNEMONIC_PSRLW: return ShiftKind::right_words;
    case ZYDIS_MNEMONIC_PSLLD: return ShiftKind::left_dwords;
    case ZYDIS_MNEMONIC_PSRLD: return ShiftKind::right_dwords;
    case ZYDIS_MNEMONIC_PSRAD: return ShiftKind::arithmetic_right_dwords;
    default: return std::nullopt;
    }
}

using lift_operands::render_address;
using lift_operands::render_read;
using lift_operands::render_write;
using lift_operands::number;
using std::to_string;

std::string xmm_offset(unsigned reg) { return "wr::xmm_offset(" + to_string(reg) + ")"; }

unsigned lane_offset(Lane lane) { return lane == Lane::high ? 8u : 0u; }

std::string scalar_load(const Address& address, unsigned bytes) {
    return "wr::sse_scalar_load(m," + render_address(address) + "," + to_string(bytes) + ")";
}

std::string scalar_bits(const Source& source, unsigned bytes) {
    if (const auto* memory = std::get_if<Address>(&source)) return scalar_load(*memory, bytes);
    return std::string(bytes == 8 ? "s.fp.get64(" : "s.fp.get32(") +
           xmm_offset(std::get<unsigned>(source)) + ")";
}

std::string render_op(const PackedBytes& op) {
    const auto* memory = std::get_if<Address>(&op.source);
    const auto source = memory ? "wr::xmm_bytes(m," + render_address(*memory) + ")" :
        "wr::xmm_bytes(s.fp," + to_string(std::get<unsigned>(op.source)) + ")";
    const auto* helper = op.kind == ByteOperation::shuffle ? "pshufb" : "pmaxud";
    return std::string("wr::") + helper + "(s.fp," + to_string(op.destination) + "," + source + ");";
}

std::string render_op(const ComparePacked& op) {
    const auto args = "wr_cmpps_" + to_string(op.predicate) + "," + to_string(op.destination) + ",";
    if (const auto* memory = std::get_if<Address>(&op.source))
        return "wr::cmpps(s,m," + args + render_address(*memory) + ");";
    return "wr::cmpps(s," + args + to_string(std::get<unsigned>(op.source)) + ");";
}

std::string render_op(const MoveMask& op) {
    return render_write(op.destination, "wr::movmskps(s.fp," + to_string(op.source) + ")");
}

std::string render_op(const LaneCopy& op) {
    const auto* dst_lane = op.destination_lane == Lane::high ? "+8" : "";
    const auto* src_lane = op.source_lane == Lane::high ? "+8" : "";
    return "s.fp.put64(" + xmm_offset(op.destination) + dst_lane +
           ",s.fp.get64(" + xmm_offset(op.source) + src_lane + "));";
}

std::string render_op(const LaneLoad& op) {
    return "s.fp.put64(" + xmm_offset(op.destination) + "+" + to_string(lane_offset(op.lane)) +
           "," + scalar_load(op.source, 8) + ");";
}

std::string render_op(const LaneStore& op) {
    return "wr::sse_store_xmm_half(s,m," + render_address(op.destination) + "," +
           to_string(op.source) + "," + to_string(lane_offset(op.lane)) + ");";
}

std::string render_op(const ImmediateShift& op) {
    constexpr const char* helpers[]{"psllw", "psrlw", "pslld", "psrld", "psrad"};
    return std::string("wr::") + helpers[static_cast<unsigned>(op.kind)] + "(s.fp," +
           to_string(op.destination) + "," + number(op.count) + ");";
}

std::string render_op(const StreamingStore& op) {
    return "wr::stream_xmm_store(s,m," + render_address(op.destination) + "," +
           to_string(op.source) + ");";
}

std::string render_op(const ShuffleDwords& op) {
    const auto destination = to_string(op.destination);
    const auto control = number(op.control);
    if (const auto* memory = std::get_if<Address>(&op.source))
        return "wr::pshufd(s,m," + render_address(*memory) + "," + destination + "," + control + ");";
    return "wr::pshufd(s," + destination + "," + to_string(std::get<unsigned>(op.source)) +
           "," + control + ");";
}

std::string render_movq_to_xmm(unsigned destination, const std::string& source, bool register_source) {
    return std::string(register_source ? "wr::sse_movq_to_xmm(s.fp," : "wr::sse_movq_to_xmm(s,") +
           to_string(destination) + "," + source + ");";
}

std::string render_op(const MoveDwordIn& op) {
    return render_movq_to_xmm(op.destination, render_read(op.source),
                              std::holds_alternative<x86_operands::Register>(op.source));
}

std::string render_op(const MoveDwordOut& op) {
    return render_write(op.destination, "s.fp.get32(" + xmm_offset(op.source) + ")");
}

std::string render_op(const MoveQwordIn& op) {
    return render_movq_to_xmm(op.destination, scalar_bits(op.source, 8),
                              std::holds_alternative<unsigned>(op.source));
}

std::string render_op(const MoveQwordOut& op) {
    return "wr::sse_movq_to_memory(m," + render_address(op.destination) +
           ",s.fp.get64(" + xmm_offset(op.source) + "));";
}

std::string xmm_single_source(const Source& source, bool packed) {
    if (const auto* memory = std::get_if<Address>(&source)) {
        const auto address = render_address(*memory);
        return packed ? "_mm_castsi128_ps(wr::sse_mem_load128(m," + address + ",16))" :
                        "wr::sse_mem_load32_ps(m," + address + ")";
    }
    return "wr::xmm_load_ps(s.fp," + to_string(std::get<unsigned>(source)) + ")";
}

std::string render_op(const CompareScalar& op) {
    return "wr::cmpss_op(s," + to_string(op.destination) + "," + xmm_single_source(op.source, false) +
           "," + to_string(op.predicate) + ");";
}

std::string render_op(const HorizontalAdd& op) {
    return "wr::haddps_op(s," + to_string(op.destination) + "," + xmm_single_source(op.source, true) + ");";
}

std::string render_op(const LoadControl& op) {
    return "{auto value=" + render_read(op.source) +
           ";if(value&0xffff0000u)throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,\"reserved MXCSR bits\");"
           "s.fp.put32(24,value);}";
}

std::string render_op(const StoreControl& op) { return render_write(op.destination, "s.fp.get32(24)"); }

std::string render_op(const IntegerToSingle& op) {
    return "wr::cvtsi2ss(s," + to_string(op.destination) + "," + render_read(op.source) + ");";
}

std::string render_op(const TruncateToInteger& op) {
    const bool wide = op.precision == Precision::double_precision;
    return "wr::cvtt_to_i32(s," + to_string(op.destination) + "," + scalar_bits(op.source, wide ? 8 : 4) +
           "," + (wide ? "true" : "false") + ");";
}

} // namespace

bool is_scalar_conversion(ZydisMnemonic op) {
    return op == ZYDIS_MNEMONIC_CVTSI2SS || op == ZYDIS_MNEMONIC_CVTTSS2SI ||
           op == ZYDIS_MNEMONIC_CVTTSD2SI;
}

bool is_streaming_xmm_store(ZydisMnemonic op) {
    return op == ZYDIS_MNEMONIC_MOVNTPS || op == ZYDIS_MNEMONIC_MOVNTPD || op == ZYDIS_MNEMONIC_MOVNTDQ;
}

bool is_inline_xmm_immediate_shift(const Instruction& i) {
    return i.decoded.encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY && is_xmm(i.operands[0]) &&
           i.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && shift_kind(i.decoded.mnemonic).has_value();
}

std::optional<Lowering> lower(const Instruction& i) {
    using lift_operands::lower_address;
    using lift_operands::lower_read;
    using lift_operands::lower_write;
    const auto op = i.decoded.mnemonic;
    const bool legacy = i.decoded.encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY;
    const auto& dst = i.operands[0];
    const auto& src = i.operands[1];

    if (is_scalar_conversion(op)) {
        if (!legacy) throw std::runtime_error("only legacy scalar SSE conversions are supported");
        if (op == ZYDIS_MNEMONIC_CVTSI2SS)
            return Lowering{IntegerToSingle{xmm(dst), lower_read(i, src)}, true};
        const auto precision = op == ZYDIS_MNEMONIC_CVTTSD2SI ? Precision::double_precision : Precision::single;
        return Lowering{TruncateToInteger{unsigned(dst.reg.value - ZYDIS_REGISTER_EAX),
                                        lower_source(i, src), precision}, true};
    }
    if (is_streaming_xmm_store(op)) {
        if (!legacy || !is_memory(dst, 128) || !is_xmm(src))
            throw std::runtime_error("unsupported streaming XMM store form");
        return Lowering{StreamingStore{lower_address(i, dst), xmm(src)}, true};
    }
    if (op == ZYDIS_MNEMONIC_MOVLPD || op == ZYDIS_MNEMONIC_MOVHPD ||
        op == ZYDIS_MNEMONIC_MOVLPS || op == ZYDIS_MNEMONIC_MOVHPS) {
        const auto lane = (op == ZYDIS_MNEMONIC_MOVHPD || op == ZYDIS_MNEMONIC_MOVHPS) ? Lane::high : Lane::low;
        if (legacy && is_xmm(dst) && is_memory(src, 64))
            return Lowering{LaneLoad{xmm(dst), lower_address(i, src), lane}};
        if (legacy && is_memory(dst, 64) && is_xmm(src))
            return Lowering{LaneStore{lower_address(i, dst), xmm(src), lane}, true};
        throw std::runtime_error("unsupported SSE packed half move form");
    }
    if (op == ZYDIS_MNEMONIC_STMXCSR) return Lowering{StoreControl{lower_write(i, dst)}};
    if (op == ZYDIS_MNEMONIC_LDMXCSR) return Lowering{LoadControl{lower_read(i, dst)}};
    if (!legacy) return std::nullopt;
    if (is_xmm(dst) && src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
        if (auto kind = shift_kind(op)) return Lowering{ImmediateShift{*kind, xmm(dst), std::uint32_t(src.imm.value.u)}};
    const auto predicate = [&] { return unsigned(i.operands[2].imm.value.u & 7u); };
    switch (op) {
    case ZYDIS_MNEMONIC_PSHUFB:
    case ZYDIS_MNEMONIC_PMAXUD: {
        if (!is_xmm(dst) || src.size != 128 || (!is_xmm(src) && src.type != ZYDIS_OPERAND_TYPE_MEMORY))
            throw std::runtime_error("unsupported packed SIMD form");
        const auto kind = op == ZYDIS_MNEMONIC_PSHUFB ? ByteOperation::shuffle : ByteOperation::maximum_unsigned_dwords;
        return Lowering{PackedBytes{kind, xmm(dst), lower_source(i, src)}};
    }
    case ZYDIS_MNEMONIC_CMPPS: return Lowering{ComparePacked{xmm(dst), lower_source(i, src), predicate()}, true};
    case ZYDIS_MNEMONIC_MOVMSKPS: return Lowering{MoveMask{lower_write(i, dst), xmm(src)}};
    case ZYDIS_MNEMONIC_MOVHLPS: return Lowering{LaneCopy{xmm(dst), xmm(src), Lane::low, Lane::high}};
    case ZYDIS_MNEMONIC_MOVLHPS: return Lowering{LaneCopy{xmm(dst), xmm(src), Lane::high, Lane::low}};
    case ZYDIS_MNEMONIC_MOVD:
        if (is_xmm(dst) && src.size == 32)
            return Lowering{MoveDwordIn{xmm(dst), lower_read(i, src)}, src.type != ZYDIS_OPERAND_TYPE_REGISTER};
        if (is_xmm(src) && dst.size == 32)
            return Lowering{MoveDwordOut{lower_write(i, dst), xmm(src)}};
        throw std::runtime_error("unsupported SSE2 MOVD form");
    case ZYDIS_MNEMONIC_PSHUFD:
        return Lowering{ShuffleDwords{xmm(dst), lower_source(i, src), std::uint32_t(i.operands[2].imm.value.u)}, true};
    case ZYDIS_MNEMONIC_MOVQ: {
        const auto prefix = lift_sse_arithmetic::mandatory_prefix(i);
        if (prefix == 0xf3 && i.decoded.opcode == 0x7e && is_xmm(dst) && src.size == 64 &&
            (src.type == ZYDIS_OPERAND_TYPE_MEMORY || is_xmm(src)))
            return Lowering{MoveQwordIn{xmm(dst), lower_source(i, src)}, !is_xmm(src)};
        if (prefix == 0x66 && i.decoded.opcode == 0xd6 && is_xmm(src)) {
            if (is_memory(dst, 64)) return Lowering{MoveQwordOut{lower_address(i, dst), xmm(src)}, true};
            if (is_xmm(dst)) return Lowering{MoveQwordIn{xmm(dst), xmm(src)}};
        }
        throw std::runtime_error("unsupported SSE2 MOVQ form");
    }
    case ZYDIS_MNEMONIC_CMPSS:
        return Lowering{CompareScalar{xmm(dst), lower_source(i, src), predicate()}, false, true};
    case ZYDIS_MNEMONIC_HADDPS:
        return Lowering{HorizontalAdd{xmm(dst), lower_source(i, src)}, false, true};
    default: return std::nullopt;
    }
}

std::string render(const Operation& operation) {
    return std::visit([](const auto& op) { return render_op(op); }, operation);
}

} // namespace wr::lift_sse_direct
