#include "lift_scalar_alu.hpp"

#include <stdexcept>

namespace wr::lift_scalar_alu {
namespace {

Operation operation_for(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_ADD: return Operation::add;
    case ZYDIS_MNEMONIC_ADC: return Operation::adc;
    case ZYDIS_MNEMONIC_SUB: return Operation::sub;
    case ZYDIS_MNEMONIC_SBB: return Operation::sbb;
    case ZYDIS_MNEMONIC_CMP: return Operation::compare;
    case ZYDIS_MNEMONIC_AND: return Operation::bit_and;
    case ZYDIS_MNEMONIC_OR: return Operation::bit_or;
    case ZYDIS_MNEMONIC_XOR: return Operation::bit_xor;
    case ZYDIS_MNEMONIC_TEST: return Operation::test;
    case ZYDIS_MNEMONIC_NEG: return Operation::negate;
    case ZYDIS_MNEMONIC_INC: return Operation::increment;
    case ZYDIS_MNEMONIC_DEC: return Operation::decrement;
    default: throw std::runtime_error("instruction semantics not implemented");
    }
}

bool can_omit_flags(Operation operation) {
    return operation != Operation::adc && operation != Operation::sbb &&
           operation != Operation::compare && operation != Operation::test;
}

std::string render_value(const AluInstruction& instruction, const std::string& width) {
    const auto op = instruction.operation;
    if (instruction.flags == Flags::omit) {
        switch (op) {
        case Operation::add: return "a+b";
        case Operation::sub: return "a-b";
        case Operation::bit_and: return "a&b";
        case Operation::bit_or: return "a|b";
        case Operation::bit_xor: return "a^b";
        case Operation::negate: return "0u-a";
        case Operation::increment: return "a+1u";
        case Operation::decrement: return "a-1u";
        default: throw std::logic_error("flag-dependent operation marked as flag-free");
        }
    }
    const std::string state = instruction.flags == Flags::update ? "s" : "f";
    switch (op) {
    case Operation::add: return "wr::add("+state+",a,b,"+width+")";
    case Operation::adc: return "wr::add("+state+",a,b,"+width+",s.flags&wr::CF)";
    case Operation::sub:
    case Operation::compare: return "wr::sub("+state+",a,b,"+width+")";
    case Operation::sbb: return "wr::sub("+state+",a,b,"+width+",s.flags&wr::CF)";
    case Operation::bit_and:
    case Operation::test: return "wr::logic("+state+",a&b,"+width+")";
    case Operation::bit_or: return "wr::logic("+state+",a|b,"+width+")";
    case Operation::bit_xor: return "wr::logic("+state+",a^b,"+width+")";
    case Operation::negate: return "wr::sub("+state+",0,a,"+width+")";
    case Operation::increment: return "wr::incdec("+state+",a,"+width+",false)";
    case Operation::decrement: return "wr::incdec("+state+",a,"+width+",true)";
    }
    throw std::logic_error("invalid scalar operation");
}

bool supported_deferred_operand(const lift_operands::MemoryOperand& memory, unsigned width) {
    return memory.address.segment == x86_operands::SegmentOverride::none && memory.width == width &&
           (width == 8 || width == 16 || width == 32);
}

std::string render_plain(const AluInstruction& instruction, const std::string& operation,
                         std::string operands, const std::string& write) {
    auto statement = "{" + std::move(operands);
    if (instruction.flags == Flags::after_store) statement += "auto f=wr::capture_flag_state(s);";
    statement += "auto v="+operation+";";
    statement += write;
    if (instruction.flags == Flags::after_store) statement += "wr::commit_flag_state(s,f);";
    return statement+"}";
}

} // namespace

AluInstruction lower(const Instruction& instruction, bool skip_flags) {
    const auto operation = operation_for(instruction.decoded.mnemonic);
    const auto& operand = instruction.operands[0];
    const bool store = operation != Operation::compare && operation != Operation::test;
    const bool writes_memory = store && operand.type == ZYDIS_OPERAND_TYPE_MEMORY;
    const bool lock = (instruction.decoded.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0;
    auto flags = Flags::update;
    if (skip_flags && !lock && can_omit_flags(operation)) flags = Flags::omit;
    else if (!skip_flags && writes_memory) flags = Flags::after_store;

    const bool atomic = lock && writes_memory;
    AluInstruction result{operation, flags, operand.size, atomic, {}, {}, {}};
    if (!atomic) result.left = lift_operands::lower_read(instruction, operand);
    if (instruction.decoded.operand_count_visible > 1)
        result.right = lift_operands::lower_read(instruction, instruction.operands[1]);
    if (store) result.destination = lift_operands::lower_write(instruction, operand);
    return result;
}

std::string render(const AluInstruction& instruction) {
    const auto width = std::to_string(instruction.width);
    const auto operation = render_value(instruction, width);
    const auto right = instruction.right ? "auto b="+lift_operands::render_read(*instruction.right)+";" : "";
    if (instruction.atomic) {
        const auto& memory = std::get<lift_operands::MemoryOperand>(*instruction.destination);
        return "{auto at="+lift_operands::render_address(memory.address)+";"+right+
            "wr::FlagState f{};(void)fm.atomic_rmw<"+width+
            ">(at,[&](wr::U32 a){f=wr::capture_flag_state(s);return "+operation+
            ";});wr::commit_flag_state(s,f);}";
    }
    const auto write = instruction.destination ? lift_operands::render_write(*instruction.destination,"v") : "(void)v;";
    return render_plain(instruction, operation, "auto a="+lift_operands::render_read(*instruction.left)+";"+right, write);
}

std::optional<std::string> render_deferred(const AluInstruction& instruction) {
    using lift_operands::MemoryOperand;
    if (instruction.atomic || !instruction.left) return std::nullopt;
    const auto* left = std::get_if<MemoryOperand>(&*instruction.left);
    const auto* right = instruction.right ? std::get_if<MemoryOperand>(&*instruction.right) : nullptr;
    const auto* destination = instruction.destination ? std::get_if<MemoryOperand>(&*instruction.destination) : nullptr;
    if (instruction.flags == Flags::after_store && left && !right && destination &&
        supported_deferred_operand(*destination, instruction.width)) {
        const auto width = std::to_string(instruction.width);
        // Both accesses use the address of the same x86 operand. The pending
        // flag state is committed only once the whole write succeeds.
        auto operands = "const auto at="+lift_operands::render_address(destination->address)+
            ";wr::U32 a;if(!wr::detail::load_flat_deferred(fm,at,"+width+",a"+lift_operands::defer_memory_failure;
        if (instruction.right) operands += lift_operands::render_deferred_read(*instruction.right, "b");
        const auto write = "if(!wr::detail::store_flat_deferred(fm,at,v,"+width+lift_operands::defer_memory_failure;
        return render_plain(instruction, render_value(instruction,width), std::move(operands), write);
    }
    if (instruction.flags != Flags::update || destination || !instruction.right || bool(left) == bool(right))
        return std::nullopt;
    if (!supported_deferred_operand(left ? *left : *right, instruction.width)) return std::nullopt;

    // Read the operand before committing flags or a partial register write.
    const auto write = instruction.destination ? lift_operands::render_write(*instruction.destination,"v") : "(void)v;";
    return render_plain(instruction, render_value(instruction, std::to_string(instruction.width)),
                        lift_operands::render_deferred_read(*instruction.left, "a") +
                        lift_operands::render_deferred_read(*instruction.right, "b"), write);
}

} // namespace wr::lift_scalar_alu
