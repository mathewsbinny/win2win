#include "lift_instruction.hpp"
#include "lift_fp.hpp"
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace wr::lift_instruction {
namespace {

BranchCondition lower_branch_condition(const Instruction& i) {
    switch(i.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_JO:return {BranchPredicate::overflow};
    case ZYDIS_MNEMONIC_JNO:return {BranchPredicate::no_overflow};
    case ZYDIS_MNEMONIC_JB:return {BranchPredicate::below};
    case ZYDIS_MNEMONIC_JNB:return {BranchPredicate::not_below};
    case ZYDIS_MNEMONIC_JZ:return {BranchPredicate::zero};
    case ZYDIS_MNEMONIC_JNZ:return {BranchPredicate::nonzero};
    case ZYDIS_MNEMONIC_JBE:return {BranchPredicate::below_or_equal};
    case ZYDIS_MNEMONIC_JNBE:return {BranchPredicate::above};
    case ZYDIS_MNEMONIC_JS:return {BranchPredicate::sign};
    case ZYDIS_MNEMONIC_JNS:return {BranchPredicate::no_sign};
    case ZYDIS_MNEMONIC_JP:return {BranchPredicate::parity};
    case ZYDIS_MNEMONIC_JNP:return {BranchPredicate::no_parity};
    case ZYDIS_MNEMONIC_JL:return {BranchPredicate::less};
    case ZYDIS_MNEMONIC_JNL:return {BranchPredicate::greater_or_equal};
    case ZYDIS_MNEMONIC_JLE:return {BranchPredicate::less_or_equal};
    case ZYDIS_MNEMONIC_JNLE:return {BranchPredicate::greater};
    case ZYDIS_MNEMONIC_JECXZ:return {BranchPredicate::ecx_zero};
    case ZYDIS_MNEMONIC_JCXZ:return {BranchPredicate::cx_zero};
    case ZYDIS_MNEMONIC_LOOP:return {BranchPredicate::count_nonzero,i.decoded.address_width};
    case ZYDIS_MNEMONIC_LOOPE:return {BranchPredicate::count_nonzero_and_equal,i.decoded.address_width};
    case ZYDIS_MNEMONIC_LOOPNE:return {BranchPredicate::count_nonzero_and_not_equal,i.decoded.address_width};
    default:throw std::runtime_error("unsupported conditional branch");
    }
}
bool is_scalar_alu_mnemonic(ZydisMnemonic mnemonic) noexcept {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_ADD:
    case ZYDIS_MNEMONIC_ADC:
    case ZYDIS_MNEMONIC_SUB:
    case ZYDIS_MNEMONIC_SBB:
    case ZYDIS_MNEMONIC_CMP:
    case ZYDIS_MNEMONIC_AND:
    case ZYDIS_MNEMONIC_OR:
    case ZYDIS_MNEMONIC_XOR:
    case ZYDIS_MNEMONIC_TEST:
    case ZYDIS_MNEMONIC_NEG:
    case ZYDIS_MNEMONIC_INC:
    case ZYDIS_MNEMONIC_DEC:
        return true;
    default:
        return false;
    }
}

bool try_lower_operation(const Instruction& i, bool skip_flags, bool fast_x87,
                         LoweredInstruction& lowered, std::string* reason) {
    const auto fail = [&](const char* message) {
        if (reason) *reason = message;
        return false;
    };
    auto& needs_full_cpu = lowered.needs_full_cpu;
    if (i.decoded.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR)
        return fail("far control flow not implemented");
    const auto op = i.decoded.mnemonic;
    if (auto fp = lift_fp::lower(i, fast_x87)) {
        lowered.needs_full_cpu = fp->needs_full_cpu;
        lowered.may_fault |= fp->may_fault;
        lowered.uses_fast_x87 = fp->uses_fast_x87;
        lowered.x87 = std::move(fp->x87);
        lowered.sse_move = std::move(fp->sse_move);
        lowered.sse_arithmetic = std::move(fp->sse_arithmetic);
        lowered.sse_direct = std::move(fp->sse_direct);
        lowered.simd_native = std::move(fp->simd_native);
        return true;
    }
    // String opcodes are distinguished from SSE MOVSD by instruction category.
    if (i.decoded.meta.category == ZYDIS_CATEGORY_STRINGOP ||
        i.decoded.meta.category == ZYDIS_CATEGORY_IOSTRINGOP) {
        StringKind kind;
        unsigned element_width;
        switch (op) {
        case ZYDIS_MNEMONIC_MOVSB: kind = StringKind::move; element_width = 8; break;
        case ZYDIS_MNEMONIC_MOVSW: kind = StringKind::move; element_width = 16; break;
        case ZYDIS_MNEMONIC_MOVSD: kind = StringKind::move; element_width = 32; break;
        case ZYDIS_MNEMONIC_STOSB: kind = StringKind::store; element_width = 8; break;
        case ZYDIS_MNEMONIC_STOSW: kind = StringKind::store; element_width = 16; break;
        case ZYDIS_MNEMONIC_STOSD: kind = StringKind::store; element_width = 32; break;
        case ZYDIS_MNEMONIC_LODSB: kind = StringKind::load; element_width = 8; break;
        case ZYDIS_MNEMONIC_LODSW: kind = StringKind::load; element_width = 16; break;
        case ZYDIS_MNEMONIC_LODSD: kind = StringKind::load; element_width = 32; break;
        case ZYDIS_MNEMONIC_CMPSB: kind = StringKind::compare; element_width = 8; break;
        case ZYDIS_MNEMONIC_CMPSW: kind = StringKind::compare; element_width = 16; break;
        case ZYDIS_MNEMONIC_CMPSD: kind = StringKind::compare; element_width = 32; break;
        case ZYDIS_MNEMONIC_SCASB: kind = StringKind::scan; element_width = 8; break;
        case ZYDIS_MNEMONIC_SCASW: kind = StringKind::scan; element_width = 16; break;
        case ZYDIS_MNEMONIC_SCASD: kind = StringKind::scan; element_width = 32; break;
        default: return fail("port I/O strings are not supported");
        }
        const auto attributes = i.decoded.attributes;
        auto repeat = StringRepeat::none;
        if (attributes & ZYDIS_ATTRIB_HAS_REPNE) repeat = StringRepeat::repne;
        else if (attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE))
            repeat = StringRepeat::rep_or_repe;
        auto segment = StringSegment::default_segment;
        for (const auto& operand : std::span(i.operands).first(i.decoded.operand_count)) {
            if (operand.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
            if (operand.mem.segment == ZYDIS_REGISTER_FS) segment = StringSegment::fs;
            if (operand.mem.segment == ZYDIS_REGISTER_GS) segment = StringSegment::gs;
        }
        lowered.string_operation =
            StringOperation{kind, element_width, i.decoded.address_width, repeat, segment};
        needs_full_cpu = true;
        return true;
    }
    if (op != ZYDIS_MNEMONIC_FXSAVE && op != ZYDIS_MNEMONIC_CRC32 &&
        (i.decoded.attributes &
         (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE)))
        return fail("unsupported repeated instruction");
    if (i.flow == Flow::conditional) {
        if (!i.target) return fail("conditional branch without a target");
        lowered.branch = lower_branch_condition(i);
        return true;
    }
    if (op == ZYDIS_MNEMONIC_JMP || op == ZYDIS_MNEMONIC_CALL || op == ZYDIS_MNEMONIC_RET) {
        lowered.control_transfer = lift_control_transfer::lower(i);
        return true;
    }
    if (auto operation = lift_scalar_misc::lower(i)) {
        needs_full_cpu = operation->needs_full_cpu;
        lowered.may_fault |= operation->may_fault;
        lowered.scalar_misc = std::move(*operation);
        return true;
    }
    if (auto transfer = lift_scalar_transfer::lower(i)) {
        lowered.scalar_transfer = std::move(*transfer);
        return true;
    }
    if (auto integer = lift_scalar_integer::lower(i)) {
        needs_full_cpu = integer->needs_full_cpu;
        lowered.may_fault |= integer->may_fault;
        lowered.scalar_integer = std::move(*integer);
        return true;
    }
    if (auto operation = lift_bit_operations::lower(i)) {
        lowered.may_fault |= lift_bit_operations::count_may_fault(*operation);
        lowered.bit_operation = std::move(*operation);
        return true;
    }
    if (!is_scalar_alu_mnemonic(op)) return fail("instruction semantics not implemented");
    lowered.scalar_alu = lift_scalar_alu::lower(i, skip_flags);
    return true;
}
} // namespace

std::optional<LoweredInstruction> try_lower(const Instruction& i, bool skip_flags,
                                            bool fast_x87, std::string* reason) {
    LoweredInstruction result;
    // Include implicit operands such as the stack access of register PUSH and POP.
    const auto operands = std::span(i.operands).first(i.decoded.operand_count);
    result.may_fault = i.decoded.mnemonic != ZYDIS_MNEMONIC_LEA &&
        std::ranges::any_of(operands, [](const auto& operand) {
            return operand.type == ZYDIS_OPERAND_TYPE_MEMORY;
        });
    try {
        if (!try_lower_operation(i, skip_flags, fast_x87, result, reason)) return std::nullopt;
        return result;
    } catch (const std::runtime_error& error) {
        if (reason) *reason = error.what();
        return std::nullopt;
    }
}

LoweredInstruction lower(const Instruction& i, bool skip_flags, bool fast_x87) {
    std::string reason;
    if (auto lowered = try_lower(i, skip_flags, fast_x87, &reason)) return std::move(*lowered);
    throw std::runtime_error(reason);
}

bool can_lower(const Instruction& instruction) {
    return try_lower(instruction).has_value();
}

} // namespace wr::lift_instruction
