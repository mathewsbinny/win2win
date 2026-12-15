#include "lift_operands.hpp"

#include <stdexcept>
#include <variant>

namespace wr::lift_operands {
namespace {

struct Register { unsigned index, width, shift; };

enum class AddressWidth { bits16, bits32 };
enum class SegmentOverride { none, fs, gs };

struct ScaledRegister {
    Register reg;
    unsigned scale;
};

struct EffectiveAddress {
    std::uint32_t displacement;
    AddressWidth width;
    SegmentOverride segment;
    std::optional<Register> base;
    std::optional<ScaledRegister> index;
};

struct MemoryOperand {
    EffectiveAddress address;
    unsigned width;
};

using ScalarOperand = std::variant<Register, std::uint32_t, MemoryOperand>;
using Destination = std::variant<Register, MemoryOperand>;

Register reginfo(ZydisRegister r) {
    switch(r) {
#define R(name,idx,w,s) case ZYDIS_REGISTER_##name:return {idx,w,s};
    R(EAX,0,32,0) R(ECX,1,32,0) R(EDX,2,32,0) R(EBX,3,32,0) R(ESP,4,32,0) R(EBP,5,32,0) R(ESI,6,32,0) R(EDI,7,32,0)
    R(AX,0,16,0) R(CX,1,16,0) R(DX,2,16,0) R(BX,3,16,0) R(SP,4,16,0) R(BP,5,16,0) R(SI,6,16,0) R(DI,7,16,0)
    R(AL,0,8,0) R(CL,1,8,0) R(DL,2,8,0) R(BL,3,8,0) R(AH,0,8,8) R(CH,1,8,8) R(DH,2,8,8) R(BH,3,8,8)
#undef R
    default:throw std::runtime_error("unsupported register");
    }
}

EffectiveAddress lower_address(const Instruction& instruction, const ZydisDecodedOperand& operand) {
    if (operand.type != ZYDIS_OPERAND_TYPE_MEMORY) throw std::runtime_error("expected memory operand");
    const auto width = instruction.decoded.address_width;
    if (width != 16 && width != 32) throw std::runtime_error("unsupported address width");

    const auto& memory = operand.mem;
    auto segment = SegmentOverride::none;
    if (memory.segment == ZYDIS_REGISTER_FS) segment = SegmentOverride::fs;
    if (memory.segment == ZYDIS_REGISTER_GS) segment = SegmentOverride::gs;

    EffectiveAddress address{std::uint32_t(memory.disp.value),
                             width == 16 ? AddressWidth::bits16 : AddressWidth::bits32, segment, {}, {}};
    if (memory.base != ZYDIS_REGISTER_NONE) address.base = reginfo(memory.base);
    if (memory.index != ZYDIS_REGISTER_NONE) address.index = ScaledRegister{reginfo(memory.index), memory.scale};
    return address;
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
