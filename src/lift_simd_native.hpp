#pragma once

#include "lift_sse_arithmetic.hpp"

namespace wr::lift_simd_native {

struct MmxEncoding {
    unsigned opcode{};
    unsigned operand{};
    enum class Form { emms, memory, registers } form;
};

struct MemoryOperand {
    x86_operands::EffectiveAddress address;
    unsigned width_bytes;
    bool store;
};

struct MmxOperation {
    MmxEncoding encoding;
    std::optional<MemoryOperand> memory;
};

struct MmxSseConversion {
    MmxEncoding encoding;
    std::optional<x86_operands::EffectiveAddress> source;
    bool wait_for_x87;
};

struct MmxShift {
    MmxEncoding encoding;
    std::uint32_t count;
};

struct MmxMoveIn {
    MmxEncoding encoding;
    lift_operands::ScalarOperand source;
};

struct MmxMoveOut {
    MmxEncoding encoding;
    lift_operands::Destination destination;
};

struct SseOperation {
    lift_sse_arithmetic::NativeEncoding encoding;
    std::optional<MemoryOperand> memory;
    unsigned alignment;
    bool writes_eflags;
};

using Operation = std::variant<MmxOperation, MmxSseConversion, MmxShift, MmxMoveIn, MmxMoveOut, SseOperation>;

bool is_mmx(const Instruction& instruction);
std::string mmx_native_declaration(const Instruction& instruction);
Operation lower_mmx(const Instruction& instruction);
Operation lower_sse(const Instruction& instruction);
std::string render(const Operation& operation);

} // namespace wr::lift_simd_native
