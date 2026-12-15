#pragma once

#include <Zydis/Zydis.h>
#include <cstdint>
#include <optional>

namespace wr::x86_operands {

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

inline std::optional<Register> decode_register(ZydisRegister r) noexcept {
    switch(r) {
#define R(name,idx,w,s) case ZYDIS_REGISTER_##name:return Register{idx,w,s};
    R(EAX,0,32,0) R(ECX,1,32,0) R(EDX,2,32,0) R(EBX,3,32,0) R(ESP,4,32,0) R(EBP,5,32,0) R(ESI,6,32,0) R(EDI,7,32,0)
    R(AX,0,16,0) R(CX,1,16,0) R(DX,2,16,0) R(BX,3,16,0) R(SP,4,16,0) R(BP,5,16,0) R(SI,6,16,0) R(DI,7,16,0)
    R(AL,0,8,0) R(CL,1,8,0) R(DL,2,8,0) R(BL,3,8,0) R(AH,0,8,8) R(CH,1,8,8) R(DH,2,8,8) R(BH,3,8,8)
#undef R
    default:return std::nullopt;
    }
}

inline std::optional<EffectiveAddress> decode_address(unsigned width,
                                                     const ZydisDecodedOperand& operand) noexcept {
    if (operand.type != ZYDIS_OPERAND_TYPE_MEMORY || (width != 16 && width != 32)) return std::nullopt;

    const auto& memory = operand.mem;
    auto segment = SegmentOverride::none;
    if (memory.segment == ZYDIS_REGISTER_FS) segment = SegmentOverride::fs;
    if (memory.segment == ZYDIS_REGISTER_GS) segment = SegmentOverride::gs;

    EffectiveAddress address{std::uint32_t(memory.disp.value),
                             width == 16 ? AddressWidth::bits16 : AddressWidth::bits32, segment, {}, {}};
    if (memory.base != ZYDIS_REGISTER_NONE) {
        address.base = decode_register(memory.base);
        if (!address.base) return std::nullopt;
    }
    if (memory.index != ZYDIS_REGISTER_NONE) {
        const auto index = decode_register(memory.index);
        if (!index) return std::nullopt;
        address.index = ScaledRegister{*index, memory.scale};
    }
    return address;
}

} // namespace wr::x86_operands
