#pragma once

#include "lift_sse_arithmetic.hpp"

namespace wr::lift_sse_direct {

using Source = lift_sse_arithmetic::Source;
using Address = x86_operands::EffectiveAddress;

enum class ByteOperation { shuffle, maximum_unsigned_dwords };
struct PackedBytes { ByteOperation kind; unsigned destination; Source source; };
struct ComparePacked { unsigned destination; Source source; unsigned predicate; };
struct MoveMask { lift_operands::Destination destination; unsigned source; };

enum class Lane { low, high };
struct LaneCopy { unsigned destination; unsigned source; Lane destination_lane; Lane source_lane; };
struct LaneLoad { unsigned destination; Address source; Lane lane; };
struct LaneStore { Address destination; unsigned source; Lane lane; };

enum class ShiftKind { left_words, right_words, left_dwords, right_dwords, arithmetic_right_dwords };
struct ImmediateShift { ShiftKind kind; unsigned destination; std::uint32_t count; };
struct StreamingStore { Address destination; unsigned source; };
struct ShuffleDwords { unsigned destination; Source source; std::uint32_t control; };

struct MoveDwordIn { unsigned destination; lift_operands::ScalarOperand source; };
struct MoveDwordOut { lift_operands::Destination destination; unsigned source; };
struct MoveQwordIn { unsigned destination; Source source; };
struct MoveQwordOut { Address destination; unsigned source; };

struct CompareScalar { unsigned destination; Source source; unsigned predicate; };
struct HorizontalAdd { unsigned destination; Source source; };
struct LoadControl { lift_operands::ScalarOperand source; };
struct StoreControl { lift_operands::Destination destination; };
struct IntegerToSingle { unsigned destination; lift_operands::ScalarOperand source; };
enum class Precision { single, double_precision };
struct TruncateToInteger { unsigned destination; Source source; Precision precision; };

using Operation = std::variant<PackedBytes, ComparePacked, MoveMask, LaneCopy, LaneLoad, LaneStore,
                               ImmediateShift, StreamingStore, ShuffleDwords, MoveDwordIn,
                               MoveDwordOut, MoveQwordIn, MoveQwordOut, CompareScalar, HorizontalAdd,
                               LoadControl, StoreControl, IntegerToSingle, TruncateToInteger>;

struct Lowering {
    Operation operation;
    bool needs_full_cpu{};
    bool may_fault{};
};

bool is_scalar_conversion(ZydisMnemonic mnemonic);
bool is_streaming_xmm_store(ZydisMnemonic mnemonic);
bool is_inline_xmm_immediate_shift(const Instruction& instruction);
std::optional<Lowering> lower(const Instruction& instruction);
std::string render(const Operation& operation);

} // namespace wr::lift_sse_direct
