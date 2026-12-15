#include "lift_fp.hpp"

namespace wr::lift_fp {
namespace {

using lift_simd_native::is_mmx;
using lift_sse_direct::is_inline_xmm_immediate_shift;
using lift_sse_direct::is_scalar_conversion;
using lift_sse_direct::is_streaming_xmm_store;

bool is_sse(const Instruction& instruction) {
    for (unsigned n = 0; n < instruction.decoded.operand_count_visible; ++n) {
        const auto& operand = instruction.operands[n];
        if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            operand.reg.value >= ZYDIS_REGISTER_XMM0 && operand.reg.value <= ZYDIS_REGISTER_XMM7)
            return true;
    }
    const auto op = instruction.decoded.mnemonic;
    return op == ZYDIS_MNEMONIC_LDMXCSR || op == ZYDIS_MNEMONIC_STMXCSR;
}

bool is_x87(const Instruction& instruction) {
    return instruction.decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
           instruction.decoded.opcode >= 0xd8 && instruction.decoded.opcode <= 0xdf;
}

std::string sse_native_name(const Instruction& instruction) {
    if (instruction.decoded.mnemonic == ZYDIS_MNEMONIC_CMPPS)
        return "wr_cmpps_"+std::to_string(instruction.operands[2].imm.value.u&7u);
    return lift_sse_arithmetic::native_name(lift_sse_arithmetic::native_encoding(instruction));
}

void lower_direct(lift_sse_direct::Lowering&& direct, Lowering& lowered) {
    lowered.needs_full_cpu = direct.needs_full_cpu;
    lowered.may_fault = direct.may_fault;
    lowered.sse_direct = std::move(direct.operation);
}

void lower_sse(const Instruction& instruction, Lowering& lowered) {
    if (auto direct = lift_sse_direct::lower(instruction)) {
        lower_direct(std::move(*direct), lowered);
    } else if (auto arithmetic = lift_sse_arithmetic::lower(instruction)) {
        lowered.needs_full_cpu = lift_sse_arithmetic::needs_full_cpu(*arithmetic);
        lowered.sse_arithmetic = std::move(arithmetic);
    } else if (auto move = lift_sse_move::lower(instruction)) {
        lowered.sse_move = std::move(move);
    } else {
        lowered.simd_native = lift_simd_native::lower_sse(instruction);
        lowered.needs_full_cpu = true;
    }
}

} // namespace

std::optional<Lowering> lower(const Instruction& instruction, bool fast_x87) {
    Lowering lowered;
    const auto op = instruction.decoded.mnemonic;
    if (is_scalar_conversion(op)) {
        lower_direct(lift_sse_direct::lower(instruction).value(), lowered);
    } else if (is_x87(instruction) || op == ZYDIS_MNEMONIC_FWAIT) {
        auto x87 = lift_x87::lower(instruction, fast_x87);
        lowered.needs_full_cpu = x87.needs_full_cpu;
        lowered.may_fault = x87.may_fault;
        lowered.uses_fast_x87 = x87.uses_fast_x87;
        lowered.x87 = std::move(x87.operation);
    } else if (is_mmx(instruction)) {
        lowered.simd_native = lift_simd_native::lower_mmx(instruction);
        lowered.needs_full_cpu = true;
    } else if (is_sse(instruction)) {
        lower_sse(instruction, lowered);
    } else {
        return std::nullopt;
    }
    return lowered;
}

std::optional<std::string> native_declaration(const Instruction& instruction, Emission emission) {
    if (is_x87(instruction)) return lift_x87::native_declaration(instruction);
    if (is_mmx(instruction)) return lift_simd_native::mmx_native_declaration(instruction);
    if (!is_sse(instruction)) return std::nullopt;

    const auto op = instruction.decoded.mnemonic;
    if (emission == Emission::generated_project) {
        if (lift_sse_move::lower(instruction)) return std::nullopt;
        if (const auto arithmetic = lift_sse_arithmetic::lower(instruction);
            arithmetic && lift_sse_arithmetic::omit_generated_native_declaration(*arithmetic))
            return std::nullopt;
        if (op == ZYDIS_MNEMONIC_CMPSS || op == ZYDIS_MNEMONIC_HADDPS)
            return std::nullopt;
    }
    if (is_scalar_conversion(op) || is_streaming_xmm_store(op) ||
        op == ZYDIS_MNEMONIC_MOVMSKPS || op == ZYDIS_MNEMONIC_MOVHLPS ||
        op == ZYDIS_MNEMONIC_MOVLHPS || is_inline_xmm_immediate_shift(instruction) ||
        op == ZYDIS_MNEMONIC_LDMXCSR || op == ZYDIS_MNEMONIC_STMXCSR)
        return std::nullopt;
    return sse_native_name(instruction);
}

} // namespace wr::lift_fp
