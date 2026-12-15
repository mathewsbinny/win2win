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
            ">(at,[&](wr::U32 a){f={s.flags,s.defined_flags};return "+operation+
            ";});s.flags=f.flags;s.defined_flags=f.defined_flags;}";
    }
    auto statement = "{auto a="+lift_operands::render_read(*instruction.left)+";"+right;
    if (instruction.flags == Flags::after_store) statement += "wr::FlagState f{s.flags,s.defined_flags};";
    statement += "auto v="+operation+";";
    statement += instruction.destination ? lift_operands::render_write(*instruction.destination,"v") : "(void)v;";
    if (instruction.flags == Flags::after_store) statement += "s.flags=f.flags;s.defined_flags=f.defined_flags;";
    return statement+"}";
}

} // namespace wr::lift_scalar_alu
