#pragma once

#include "lift_x87.hpp"
#include "lift_sse_move.hpp"
#include "lift_sse_arithmetic.hpp"
#include "lift_sse_direct.hpp"
#include "lift_simd_native.hpp"

namespace wr::lift_fp {

struct Lowering {
    std::optional<lift_x87::Operation> x87;
    std::optional<lift_sse_move::Operation> sse_move;
    std::optional<lift_sse_arithmetic::Operation> sse_arithmetic;
    std::optional<lift_sse_direct::Operation> sse_direct;
    std::optional<lift_simd_native::Operation> simd_native;
    bool needs_full_cpu{};
    bool may_fault{};
    bool uses_fast_x87{};
};

enum class Emission { standalone, generated_project };

std::optional<Lowering> lower(const Instruction& instruction, bool fast_x87);
std::optional<std::string> native_declaration(const Instruction& instruction, Emission emission);

} // namespace wr::lift_fp
