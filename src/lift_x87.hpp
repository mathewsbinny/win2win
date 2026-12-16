#pragma once

#include "lift_operands.hpp"

namespace wr::lift_x87 {

struct Encoding {
    std::uint8_t opcode;
    std::uint8_t modrm;
};

enum class StateOperation { wait, clear, initialize };
enum class Word { status, control, fast_status };
struct ReadWord {
    Word word;
    lift_operands::Destination destination;
};
struct Environment {
    x86_operands::EffectiveAddress address;
    bool restore;
    bool includes_registers;
};
struct NativeRegister {
    Encoding encoding;
    bool writes_integer_flags;
};
struct NativeMemory {
    Encoding encoding;
    x86_operands::EffectiveAddress address;
    unsigned bytes;
    bool store;
    bool loads_control;
};

enum class Unary { zero, one, square_root, negate, absolute };
struct FastUnary {
    Encoding encoding;
    Unary kind;
};
enum class Move { duplicate, store, store_pop, exchange };
struct FastMove {
    Encoding encoding;
    Move kind;
    unsigned index;
};
struct FastCompare {
    Encoding encoding;
    unsigned index;
    unsigned pops;
    bool writes_integer_flags;
};
enum class Arithmetic { add, subtract, reverse_subtract, multiply, divide, reverse_divide };
struct FastArithmetic {
    Encoding encoding;
    Arithmetic operation;
    unsigned destination;
    unsigned source;
    bool pop;
};

enum class Format { float32, float64, float80, int16, int32, int64 };
struct Memory {
    Encoding encoding;
    x86_operands::EffectiveAddress address;
    Format format;
};
enum class Transfer { load, store, store_pop };
struct FastMemoryTransfer {
    Memory operand;
    Transfer direction;
};
struct FastMemoryCompare {
    Memory operand;
    bool pop;
};
struct FastMemoryArithmetic {
    Memory operand;
    Arithmetic operation;
};

using Operation = std::variant<StateOperation, ReadWord, Environment, NativeRegister, NativeMemory,
                               FastUnary, FastMove, FastCompare, FastArithmetic, FastMemoryTransfer,
                               FastMemoryCompare, FastMemoryArithmetic>;

struct Lowering {
    Operation operation;
    bool needs_full_cpu{};
    bool may_fault{};
    bool uses_fast_x87{};
};

struct RegisterEdit {
    std::string expression;
    unsigned opcode;
};

Lowering lower(const Instruction& instruction, bool fast_x87);
std::optional<RegisterEdit> register_edit(const Operation& operation);
std::string render(const Operation& operation);
std::string native_declaration(const Instruction& instruction);

} // namespace wr::lift_x87
