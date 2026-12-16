#include "lift_control_transfer.hpp"

#include <stdexcept>

namespace wr::lift_control_transfer {
namespace {

lift_operands::ScalarOperand lower_target(const Instruction& instruction) {
    if(instruction.target)return *instruction.target;
    return lift_operands::lower_read(instruction,instruction.operands[0]);
}

std::string render_operation(const Jump& op) {
    return "{auto target="+lift_operands::render_read(op.target)+";s.eip=target;}";
}

std::string render_operation(const Call& op) {
    // The target can read ESP or the current stack before the return push.
    return "{auto target="+lift_operands::render_read(op.target)+
        ";wr::push(s,m,"+lift_operands::number(op.return_address)+"); s.eip=target;}";
}

std::string render_operation(const Return& op) {
    auto code=std::string("s.eip=wr::pop(s,m);");
    if(op.stack_adjustment)code+="s.r[wr::ESP]+="+lift_operands::number(*op.stack_adjustment)+";";
    return code;
}

} // namespace

Transfer lower(const Instruction& instruction) {
    const auto mnemonic=instruction.decoded.mnemonic;
    if(instruction.decoded.operand_width!=32)
        throw std::runtime_error(mnemonic==ZYDIS_MNEMONIC_RET?
            "16-bit return not implemented":"16-bit control transfer not implemented");
    switch(mnemonic) {
    case ZYDIS_MNEMONIC_CALL:return Call{lower_target(instruction),instruction.next()};
    case ZYDIS_MNEMONIC_JMP:return Jump{lower_target(instruction)};
    case ZYDIS_MNEMONIC_RET:
        if(instruction.decoded.operand_count_visible)
            return Return{std::uint32_t(instruction.operands[0].imm.value.u)};
        return Return{};
    default:throw std::logic_error("invalid unconditional control transfer");
    }
}

std::string render(const Transfer& transfer) {
    return std::visit([](const auto& instruction){return render_operation(instruction);},transfer);
}

std::optional<std::string> render_deferred(const Transfer& transfer) {
    using lift_operands::defer_memory_failure;
    using lift_operands::render_deferred_read;
    if(const auto* call=std::get_if<Call>(&transfer))
        return "{"+render_deferred_read(call->target,"target")+
            "if(!wr::detail::push_stack_deferred(s,fm,"+lift_operands::number(call->return_address)+
            defer_memory_failure+"s.eip=target;}";
    if(const auto* ret=std::get_if<Return>(&transfer)) {
        std::string body="{const auto target=wr::detail::pop_stack_deferred(s,fm);"
            "if(target>>32) [[unlikely]] {run.llvm_memory_fault_pending=true;return;}s.eip=wr::U32(target);";
        if(ret->stack_adjustment)body+="s.r[wr::ESP]+="+lift_operands::number(*ret->stack_adjustment)+";";
        return body+"}";
    }
    const auto& jump=std::get<Jump>(transfer);
    if(!std::holds_alternative<lift_operands::MemoryOperand>(jump.target))return std::nullopt;
    return "{"+render_deferred_read(jump.target,"target")+"s.eip=target;}";
}

} // namespace wr::lift_control_transfer
