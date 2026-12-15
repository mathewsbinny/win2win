#include "lift_operands.hpp"
#include "x86_operands.hpp"

#include <stdexcept>
#include <variant>

namespace wr::lift_operands {
namespace {

using x86_operands::AddressWidth;
using x86_operands::EffectiveAddress;
using x86_operands::Register;
using x86_operands::SegmentOverride;

struct MemoryOperand {
    EffectiveAddress address;
    unsigned width;
};

using ScalarOperand = std::variant<Register, std::uint32_t, MemoryOperand>;
using Destination = std::variant<Register, MemoryOperand>;

Register reginfo(ZydisRegister r) {
    if (const auto reg = x86_operands::decode_register(r)) return *reg;
    throw std::runtime_error("unsupported register");
}

EffectiveAddress lower_address(const Instruction& instruction, const ZydisDecodedOperand& operand) {
    if (operand.type != ZYDIS_OPERAND_TYPE_MEMORY) throw std::runtime_error("expected memory operand");
    const auto width = instruction.decoded.address_width;
    if (width != 16 && width != 32) throw std::runtime_error("unsupported address width");
    if (const auto address = x86_operands::decode_address(width, operand)) return *address;
    throw std::runtime_error("unsupported register");
}

bool scalar_memory_width(unsigned width) {
    return width == 8 || width == 16 || width == 32;
}

ScalarOperand lower_read(const Instruction& instruction, const ZydisDecodedOperand& operand) {
    switch (operand.type) {
    case ZYDIS_OPERAND_TYPE_REGISTER:
        return reginfo(operand.reg.value);
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
        if (operand.imm.is_relative) throw std::runtime_error("relative immediate used as data");
        return std::uint32_t(operand.imm.value.u);
    case ZYDIS_OPERAND_TYPE_MEMORY:
        if (!scalar_memory_width(operand.size)) throw std::runtime_error("unsupported memory operand width");
        return MemoryOperand{lower_address(instruction, operand), operand.size};
    default:
        throw std::runtime_error("unsupported operand");
    }
}

Destination lower_write(const Instruction& instruction, const ZydisDecodedOperand& operand) {
    if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER) return reginfo(operand.reg.value);
    if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY && scalar_memory_width(operand.size))
        return MemoryOperand{lower_address(instruction, operand), operand.size};
    throw std::runtime_error("unsupported destination");
}

std::string render_register(const Register& reg, const std::string& state) {
    return "wr::reg(" + state + "," + std::to_string(reg.index) + "," +
        std::to_string(reg.width) + "," + std::to_string(reg.shift) + ")";
}

std::string render_address(const EffectiveAddress& address, AddressUse use, const std::string& state) {
    auto offset = number(address.displacement);
    if (address.base) offset += "+" + render_register(*address.base, state);
    if (address.index)
        offset += "+" + render_register(address.index->reg, state) + "*" + std::to_string(address.index->scale) + "u";
    auto result = "((" + offset + ")&" + (address.width == AddressWidth::bits16 ? "0xffffu" : "0xffffffffu") + ")";
    if (use == AddressUse::memory_access && address.segment != SegmentOverride::none)
        result = "wr::segment_address(" + state + "," + result + "," +
            (address.segment == SegmentOverride::fs ? "1" : "2") + ")";
    return result;
}

} // namespace

std::string address(const Instruction& instruction, const ZydisDecodedOperand& operand,
                    AddressUse use, const std::string& state) {
    return render_address(lower_address(instruction, operand), use, state);
}

std::string read(const Instruction& instruction, const ZydisDecodedOperand& operand) {
    const auto lowered = lower_read(instruction, operand);
    if (const auto* reg = std::get_if<Register>(&lowered)) return render_register(*reg, "s");
    if (const auto* value = std::get_if<std::uint32_t>(&lowered)) return number(*value);
    const auto& memory = std::get<MemoryOperand>(lowered);
    return "fm.load(" + render_address(memory.address, AddressUse::memory_access, "s") + "," +
        std::to_string(memory.width) + ")";
}

std::string write(const Instruction& instruction, const ZydisDecodedOperand& operand,
                  const std::string& value, const std::string& state) {
    const auto lowered = lower_write(instruction, operand);
    if (const auto* reg = std::get_if<Register>(&lowered))
        return "wr::set_reg(" + state + "," + std::to_string(reg->index) + "," + value + "," +
            std::to_string(reg->width) + "," + std::to_string(reg->shift) + ");";
    const auto& memory = std::get<MemoryOperand>(lowered);
    return "fm.store(" + render_address(memory.address, AddressUse::memory_access, state) + "," + value + "," +
        std::to_string(memory.width) + ");";
}

} // namespace wr::lift_operands
