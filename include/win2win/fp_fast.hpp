#pragma once
#include "win2win/x87.hpp"
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <optional>
#include <utility>

namespace wr {

// Inline fast-x87 operations and compatibility helpers for previously emitted code.
// Keeps FpState in exact FXSAVE binary format (logical ST(0)..ST(7) at bytes[32 + 16*i],
// FSW at bytes[2..3], abridged FTW at bytes[4]) so rare transcendentals/control ops
// can seamlessly fall back to exact 80-bit MASM x87_execute at any instruction boundary.

inline unsigned f87_slot(unsigned index) noexcept { return 32u+16u*index; }

struct X87Value {
    std::uint64_t significand;
    std::uint16_t sign_exponent;
};

inline X87Value f87_value(const FpState& fp, unsigned index) {
    const auto slot = f87_slot(index);
    return {fp.get64(slot), fp.get16(slot + 8)};
}

inline void f87_write_value(FpState& fp, unsigned index, X87Value value) {
    const auto slot = f87_slot(index);
    fp.put64(slot, value.significand);
    fp.put16(slot + 8, value.sign_exponent);
}

inline X87Value f87_integer_value(std::uint64_t magnitude, bool negative) {
    if (!magnitude) return {};
    const unsigned shift = unsigned(std::countl_zero(magnitude));
    const auto exponent = 16383u + 63u - shift;
    return {magnitude << shift, std::uint16_t(exponent | (negative ? 0x8000u : 0u))};
}

inline unsigned f87_tag(unsigned top,unsigned index) noexcept { return 1u<<((top+index)&7u); }

inline bool f87_pending_exception(const FpState& fp) {
    return x87_pending_flags(fp)!=0;
}

inline bool f87_has_fast_value(const FpState& fp,unsigned top,unsigned index) {
    if(!(fp.bytes[4]&f87_tag(top,index)))return false;
    const auto slot=f87_slot(index);
    const auto exponent=fp.get16(slot+8)&0x7fffu;
    const auto significand=fp.get64(slot);
    const bool finite_normal=exponent && exponent!=0x7fffu && (significand>>63);
    const bool zero=!exponent && !significand;
    return finite_normal || zero;
}

template<class State>
inline void f87_execute_native(State& s,Cpu& backing,X87Native native,unsigned opcode,
                               bool integer_flags=false,void* operand=nullptr,U32 address=0) {
    if constexpr(std::is_same_v<State,FastCpu>) {
        FullCpuScope scope(backing,s);
        x87_execute(backing,native,operand,opcode,false,integer_flags,address,operand!=nullptr);
    } else {
        x87_execute(s,native,operand,opcode,false,integer_flags,address,operand!=nullptr);
    }
}

inline void f87_record_register(FpState& fp,U32 eip,unsigned opcode,unsigned top,bool clear_c1=true) {
    const auto replaced=0x3800u|(clear_c1?0x0200u:0u);
    fp.put16(2,std::uint16_t((fp.get16(2)&~replaced)|(top<<11)));
    fp.put16(6,std::uint16_t(opcode&0x7ffu));
    fp.put64(8,eip);
}

// Keep the full significand for sign changes and register transfers.
template<class State>
inline void f87_change_sign(State& s,Cpu& backing,X87Native native,unsigned opcode,bool absolute) {
    auto& fp=s.fp;
    const auto top=fp.top();
    if(f87_pending_exception(fp) || !f87_has_fast_value(fp,top,0u)) {
        f87_execute_native(s,backing,native,opcode);
        return;
    }
    if(absolute)fp.bytes[41]&=0x7fu;
    else fp.bytes[41]^=0x80u;
    f87_record_register(fp,s.eip,opcode,top);
}

namespace detail {

// FXSAVE stores the x87 values in eight 16-byte logical slots. Copy one
// non-overlapping slot at a time, starting at the appropriate end.
inline void shift_x87_slots_for_push(FpState& fp) noexcept {
    auto* const slots = fp.bytes.data();
    for (unsigned index = 7; index > 0; --index)
        std::memcpy(slots + f87_slot(index), slots + f87_slot(index - 1), 16);
}

inline void shift_x87_slots_for_pop(FpState& fp) noexcept {
    auto* const slots = fp.bytes.data();
    for (unsigned index = 0; index < 7; ++index)
        std::memcpy(slots + f87_slot(index), slots + f87_slot(index + 1), 16);
}

} // namespace detail

inline unsigned f87_pop_register(FpState& fp,unsigned top) {
    // FXSAVE numbers slots relative to TOP. Keep the popped physical
    // register value in the tail slot even though its tag is empty.
    constexpr unsigned slot_size=16;
    auto* const st0=fp.bytes.data()+f87_slot(0);
    std::array<std::uint8_t,slot_size> retired;
    std::memcpy(retired.data(),st0,slot_size);
    detail::shift_x87_slots_for_pop(fp);
    std::memcpy(st0+7u*slot_size,retired.data(),slot_size);
    fp.bytes[4]&=std::uint8_t(~f87_tag(top,0));
    return (top+1u)&7u;
}

inline void f87_push_value(FpState& fp, unsigned next_top, X87Value value) {
    detail::shift_x87_slots_for_push(fp);
    f87_write_value(fp, 0, value);
    fp.bytes[4] |= std::uint8_t(f87_tag(next_top, 0));
}

template<class State>
inline void f87_push_constant(State& s, Cpu& backing, X87Native native, unsigned opcode, bool one) {
    auto& fp = s.fp;
    const auto next_top = (fp.top() + 7u) & 7u;
    if (f87_pending_exception(fp) || (fp.bytes[4] & f87_tag(next_top, 0))) {
        f87_execute_native(s, backing, native, opcode);
        return;
    }
    const X87Value value = one ? X87Value{0x8000000000000000ull, 0x3fffu} : X87Value{};
    f87_push_value(fp, next_top, value);
    f87_record_register(fp, s.eip, opcode, next_top);
}

enum class X87RegisterMove { duplicate, store, store_pop, exchange };

template<class State>
inline void f87_move_register(State& s,Cpu& backing,X87Native native,unsigned opcode,
                              unsigned index,X87RegisterMove move) {
    auto& fp=s.fp;
    auto top=fp.top();
    auto& tags=fp.bytes[4];
    auto* const st0=fp.bytes.data()+f87_slot(0);
    auto* const target=fp.bytes.data()+f87_slot(index);
    const auto source_index=move==X87RegisterMove::duplicate?index:0u;
    const auto push_top=(top+7u)&7u;
    if(f87_pending_exception(fp) || !f87_has_fast_value(fp,top,source_index) ||
       (move==X87RegisterMove::duplicate && (tags&f87_tag(push_top,0))) ||
       (move==X87RegisterMove::exchange && !f87_has_fast_value(fp,top,index))) {
        f87_execute_native(s,backing,native,opcode);
        return;
    }

    constexpr unsigned value_size=10;
    if(move==X87RegisterMove::duplicate) {
        f87_push_value(fp,push_top,f87_value(fp,index));
        top=push_top;
    } else if(move==X87RegisterMove::exchange) {
        if(index!=0)std::swap_ranges(st0,st0+value_size,target);
    } else {
        if(index!=0)std::memcpy(target,st0,value_size);
        tags|=std::uint8_t(f87_tag(top,index));
        if(move==X87RegisterMove::store_pop)top=f87_pop_register(fp,top);
    }
    f87_record_register(fp,s.eip,opcode,top);
}

enum class X87RegisterEdit : unsigned { negate, absolute, exchange0, exchange7=exchange0+7, invalid };

constexpr X87RegisterEdit f87_exchange_edit(unsigned index) noexcept {
    if(index>=8)return X87RegisterEdit::invalid;
    return static_cast<X87RegisterEdit>(static_cast<unsigned>(X87RegisterEdit::exchange0)+index);
}

namespace detail {

template<X87RegisterEdit Edit>
inline constexpr unsigned x87_edit_slot=Edit==X87RegisterEdit::negate || Edit==X87RegisterEdit::absolute
    ? 0u : static_cast<unsigned>(Edit)-static_cast<unsigned>(X87RegisterEdit::exchange0);

enum class X87Sign : unsigned {
    absolute=0, negate=1, identity=2, negative_absolute=3,
};

constexpr X87Sign f87_negate_routed_sign(X87Sign sign) noexcept {
    // In X87Sign order: positive constant, inverted input, input, negative constant.
    constexpr std::array opposite{X87Sign::negative_absolute,X87Sign::identity,
                                  X87Sign::negate,X87Sign::absolute};
    return opposite[unsigned(sign)];
}

struct X87LaneRoute {
    unsigned source;
    X87Sign sign;
};

template<std::size_t Count>
constexpr auto f87_register_route_plan(const std::array<X87RegisterEdit,Count>& edits) noexcept {
    std::array<X87LaneRoute,8> routes{};
    for(unsigned i=0;i<routes.size();++i)routes[i]={i,X87Sign::identity};
    for(const auto edit:edits) {
        auto& sign=routes[0].sign;
        if(edit==X87RegisterEdit::negate)sign=f87_negate_routed_sign(sign);
        else if(edit==X87RegisterEdit::absolute)sign=X87Sign::absolute;
        else std::swap(routes[0],routes[unsigned(edit)-unsigned(X87RegisterEdit::exchange0)]);
    }
    return routes;
}

template<X87Sign Sign,unsigned Mask,class Word>
constexpr Word f87_route_sign(Word word) noexcept {
    if constexpr(Sign==X87Sign::negate)return Word(word^Mask);
    if constexpr(Sign==X87Sign::absolute)return Word(word&~Mask);
    if constexpr(Sign==X87Sign::negative_absolute)return Word(word|Mask);
    return word;
}

template<auto Routes>
inline constexpr bool x87_routes_move_value=[] {
    for(unsigned lane=0;lane<Routes.size();++lane) {
        if(Routes[lane].source!=lane)return true;
    }
    return false;
}();

template<unsigned Touched,std::size_t Lane>
inline X87Value f87_capture_register_lane(const FpState& fp) noexcept {
    if constexpr(Touched&(1u<<Lane))return f87_value(fp,Lane);
    return {};
}

inline bool f87_captured_value_is_fast(X87Value value) noexcept {
    const auto exponent=value.sign_exponent&0x7fffu;
    if(exponent==0)return value.significand==0;
    return exponent!=0x7fffu && (value.significand>>63);
}

template<X87LaneRoute Route,std::size_t Lane,bool Captured>
inline void f87_apply_register_route(FpState& fp,const std::array<X87Value,8>* inputs) noexcept {
    if constexpr(Route.source!=Lane) {
        static_assert(Captured);
        auto value=(*inputs)[Route.source];
        value.sign_exponent=f87_route_sign<Route.sign,0x8000u>(value.sign_exponent);
        f87_write_value(fp,Lane,value);
    } else if constexpr(Route.sign!=X87Sign::identity) {
        auto& high_byte=fp.bytes[f87_slot(Lane)+9];
        if constexpr(Captured) {
            const auto input=std::uint8_t((*inputs)[Lane].sign_exponent>>8);
            high_byte=f87_route_sign<Route.sign,0x80u>(input);
        } else high_byte=f87_route_sign<Route.sign,0x80u>(high_byte);
    }
}

template<auto Routes,bool Captured,std::size_t... Lanes>
inline void f87_apply_register_routes(FpState& fp,const std::array<X87Value,8>* inputs,
                                      std::index_sequence<Lanes...>) noexcept {
    (f87_apply_register_route<Routes[Lanes],Lanes,Captured>(fp,inputs),...);
}

} // namespace detail

// All admitted operations preserve TOP, tags, value classes, and exception bits.
// Check each distinct logical slot before mutating state, so the caller can run
// the original instruction sequence after any failed check.
template<X87RegisterEdit... Edits>
inline bool f87_try_register_group(FpState& fp,U32 last_pc,unsigned last_opcode) noexcept {
    static_assert(sizeof...(Edits)>=2 && sizeof...(Edits)<=4);
    static_assert(((Edits<=X87RegisterEdit::exchange7) && ...));
    constexpr auto touched=(1u | ... | (1u<<detail::x87_edit_slot<Edits>));
    const auto status=fp.get16(2);
    if(status&~fp.get16(0)&0x3fu)return false;
    const auto top=(status>>11)&7u;
    constexpr auto routes=detail::f87_register_route_plan(std::array{Edits...});
    constexpr auto lanes=std::make_index_sequence<routes.size()>{};
    if constexpr(detail::x87_routes_move_value<routes>) {
        // The abridged FXSAVE tag is physical, while the route uses logical lanes.
        const auto logical_tags=std::rotr(fp.bytes[4],int(top));
        if((logical_tags&touched)!=touched)return false;
        // All route sources belong to the touched lanes. Keep the exact
        // validated values until every check succeeds, then write the routes.
        const auto st0=detail::f87_capture_register_lane<touched,0>(fp);
        if(!detail::f87_captured_value_is_fast(st0))return false;
        const auto st1=detail::f87_capture_register_lane<touched,1>(fp);
        if(!detail::f87_captured_value_is_fast(st1))return false;
        const auto st2=detail::f87_capture_register_lane<touched,2>(fp);
        if(!detail::f87_captured_value_is_fast(st2))return false;
        const auto st3=detail::f87_capture_register_lane<touched,3>(fp);
        if(!detail::f87_captured_value_is_fast(st3))return false;
        const auto st4=detail::f87_capture_register_lane<touched,4>(fp);
        if(!detail::f87_captured_value_is_fast(st4))return false;
        const auto st5=detail::f87_capture_register_lane<touched,5>(fp);
        if(!detail::f87_captured_value_is_fast(st5))return false;
        const auto st6=detail::f87_capture_register_lane<touched,6>(fp);
        if(!detail::f87_captured_value_is_fast(st6))return false;
        const auto st7=detail::f87_capture_register_lane<touched,7>(fp);
        if(!detail::f87_captured_value_is_fast(st7))return false;
        const std::array inputs{st0,st1,st2,st3,st4,st5,st6,st7};
        detail::f87_apply_register_routes<routes,true>(fp,&inputs,lanes);
    } else {
        const auto valid=[&]<std::size_t... Slots>(std::index_sequence<Slots...>) {
            return ((!(touched&(1u<<Slots)) || f87_has_fast_value(fp,top,Slots)) && ...);
        };
        if(!valid(lanes))return false;
        detail::f87_apply_register_routes<routes,false>(fp,nullptr,lanes);
    }
    fp.put16(2,std::uint16_t(status&~0x0200u));
    fp.put16(6,std::uint16_t(last_opcode&0x7ffu));
    fp.put64(8,last_pc);
    return true;
}


inline double f87_f80_to_f64(const std::uint8_t* p) noexcept {
    std::uint64_t sig{};
    std::uint16_t exp_sign{};
    std::memcpy(&sig, p, 8);
    std::memcpy(&exp_sign, p + 8, 2);
    const std::uint64_t sign = std::uint64_t(exp_sign >> 15) << 63;
    const int exp80 = int(exp_sign & 0x7fffu);
    if (exp80 == 0) {
        if (sig == 0) return std::bit_cast<double>(sign);
        // Subnormal 80-bit -> underflows to signed 0.0 in double
        return std::bit_cast<double>(sign);
    }
    if (exp80 == 0x7fff) {
        if ((sig & 0x7fffffffffffffffull) == 0)
            return std::bit_cast<double>(sign | 0x7ff0000000000000ull); // +/-Inf
        return std::bit_cast<double>(sign | 0x7ff8000000000000ull | ((sig >> 11) & 0x0007ffffffffffffull)); // NaN
    }
    const int exp64 = exp80 - 16383 + 1023;
    if (exp64 >= 0x7ff) return std::bit_cast<double>(sign | 0x7ff0000000000000ull);
    if (exp64 <= 0) {
        if (exp64 < -52) return std::bit_cast<double>(sign);
        const int shift = 11 + (1 - exp64);
        const std::uint64_t frac = (shift < 64) ? (sig >> shift) : 0ull;
        return std::bit_cast<double>(sign | frac);
    }
    // Round-to-nearest-even from 64-bit significand (bit 63 explicit 1) to 52-bit fraction.
    const std::uint64_t frac = (sig >> 11) & 0x000fffffffffffffull;
    const std::uint64_t rem = sig & 0x7ffu;
    std::uint64_t bits = sign | (std::uint64_t(exp64) << 52) | frac;
    if (rem > 0x400u || (rem == 0x400u && (bits & 1u))) ++bits;
    return std::bit_cast<double>(bits);
}

inline void f87_f64_to_f80(double v, std::uint8_t* p) noexcept {
    const std::uint64_t bits = std::bit_cast<std::uint64_t>(v);
    const std::uint16_t sign = std::uint16_t((bits >> 48) & 0x8000u);
    const int exp64 = int((bits >> 52) & 0x7ffu);
    const std::uint64_t frac = bits & 0x000fffffffffffffull;
    std::uint64_t sig = 0;
    std::uint16_t exp_sign = sign;
    if (exp64 == 0) {
        if (frac != 0) {
            // Subnormal double -> normalize into 80-bit normal!
            std::uint64_t f = frac;
            int e = 16383 - 1022;
            while ((f & 0x0010000000000000ull) == 0) { f <<= 1; --e; }
            sig = f << 11;
            exp_sign = std::uint16_t(sign | std::uint16_t(e));
        }
    } else if (exp64 == 0x7ff) {
        exp_sign = std::uint16_t(sign | 0x7fffu);
        sig = (frac == 0) ? 0x8000000000000000ull : (0xc000000000000000ull | (frac << 11));
    } else {
        exp_sign = std::uint16_t(sign | std::uint16_t(exp64 - 1023 + 16383));
        sig = 0x8000000000000000ull | (frac << 11);
    }
    std::memcpy(p, &sig, 8);
    std::memcpy(p + 8, &exp_sign, 2);
}

inline double f87_get(const FpState& fp, unsigned i) noexcept {
    return f87_f80_to_f64(fp.bytes.data() + 32u + (i & 7u) * 16u);
}

inline void f87_set(FpState& fp, unsigned i, double v) noexcept {
    f87_f64_to_f80(v, fp.bytes.data() + 32u + (i & 7u) * 16u);
}

enum class X87BinaryOperation { add, subtract, reverse_subtract, multiply, divide, reverse_divide };

namespace detail {

// Represent a normal value as a signed odd coefficient times a power of two.
// A 26-bit coefficient bounds the product and permits aligning sums in int64_t.
struct X87Dyadic {
    std::int64_t coefficient{};
    int scale{};
};

inline X87Dyadic f87_small_dyadic(X87Value operand) {
    const auto [significand, sign_exponent] = operand;
    const auto exponent = sign_exponent & 0x7fffu;
    if (!exponent || exponent == 0x7fffu || !(significand >> 63)) return {};
    const auto shift = std::countr_zero(significand);
    if (shift < 38) return {};
    const auto magnitude = std::int64_t(significand >> shift);
    return {(sign_exponent & 0x8000u) ? -magnitude : magnitude, int(exponent) - 16383 - 63 + shift};
}

inline X87Dyadic f87_read_dyadic(const FpState& fp, unsigned top, unsigned index) {
    if (!(fp.bytes[4] & f87_tag(top,index))) return {};
    return f87_small_dyadic(f87_value(fp,index));
}

inline X87Dyadic f87_exact_dyadic_result(X87Dyadic left, X87Dyadic right,
                                        X87BinaryOperation operation) {
    if (!left.coefficient || !right.coefficient) return {};
    switch (operation) {
    case X87BinaryOperation::reverse_divide:
        std::swap(left,right);
        [[fallthrough]];
    case X87BinaryOperation::divide:
        // A normalized coefficient of one in magnitude is division by a power of two.
        if (right.coefficient == 1) return {left.coefficient, left.scale - right.scale};
        if (right.coefficient == -1) return {-left.coefficient, left.scale - right.scale};
        if (left.coefficient % right.coefficient) return {};
        return {left.coefficient / right.coefficient, left.scale - right.scale};
    case X87BinaryOperation::multiply:
        return {left.coefficient * right.coefficient, left.scale + right.scale};
    case X87BinaryOperation::reverse_subtract:
        left.coefficient = -left.coefficient;
        break;
    case X87BinaryOperation::subtract:
        right.coefficient = -right.coefficient;
        break;
    case X87BinaryOperation::add:
        break;
    }

    // Each aligned term is less than 2^52, including negative coefficients.
    if (left.scale < right.scale) std::swap(left,right);
    const auto shift = left.scale - right.scale;
    if (shift > 26) return {};
    return {left.coefficient * (std::int64_t{1} << shift) + right.coefficient, right.scale};
}

inline bool f87_write_exact_result(FpState& fp, unsigned destination, X87Dyadic left,
                                   X87Dyadic right, X87BinaryOperation operation) {
    const auto precision = (fp.get16(0) >> 8) & 3u;
    if (precision == 1u) return false;
    const auto [coefficient, scale] = f87_exact_dyadic_result(left,right,operation);
    // Leave cancellation to native x87 because the sign of zero can depend on rounding.
    if (!coefficient) return false;
    const auto magnitude = std::uint64_t(coefficient < 0 ? -coefficient : coefficient);
    const auto width = int(std::bit_width(magnitude));
    if (precision == 0u && width - std::countr_zero(magnitude) > 24) return false;
    const auto exponent = 16383 + scale + width - 1;
    if (exponent <= 0 || exponent >= 0x7fff) return false;
    f87_write_value(fp, destination, {magnitude << (64-width),
                    std::uint16_t(exponent | (coefficient < 0 ? 0x8000u : 0u))});
    return true;
}

inline bool f87_write_exact_zero_operand(FpState& fp, unsigned destination, X87Value left,
                                        X87Value right, X87BinaryOperation operation) {
    const auto is_zero = [](X87Value value) {
        return !value.significand && !(value.sign_exponent & 0x7fffu);
    };
    const bool left_zero = is_zero(left), right_zero = is_zero(right);
    if (!left_zero && !right_zero) return false;

    auto nonzero = left_zero ? right : left;
    if (left_zero != right_zero) {
        const auto exponent = nonzero.sign_exponent & 0x7fffu;
        if (!exponent || exponent == 0x7fffu || !(nonzero.significand >> 63)) return false;
    }
    const auto precision = (fp.get16(0) >> 8) & 3u;
    if (precision == 1u) return false;

    switch (operation) {
    case X87BinaryOperation::divide:
    case X87BinaryOperation::reverse_divide:
        if (left_zero == right_zero || left_zero != (operation == X87BinaryOperation::divide)) return false;
        [[fallthrough]];
    case X87BinaryOperation::multiply:
        f87_write_value(fp, destination, {0, std::uint16_t((left.sign_exponent ^ right.sign_exponent) & 0x8000u)});
        return true;
    case X87BinaryOperation::add:
    case X87BinaryOperation::subtract:
    case X87BinaryOperation::reverse_subtract:
        // Two zeros can depend on both operand signs and the rounding mode.
        if (left_zero && right_zero) return false;
        // A surviving nonzero operand still rounds at the selected precision.
        const int discarded = precision == 0u ? 40 : precision == 2u ? 11 : 0;
        if (std::countr_zero(nonzero.significand) < discarded) return false;
        if ((operation == X87BinaryOperation::subtract && left_zero) ||
            (operation == X87BinaryOperation::reverse_subtract && right_zero))
            nonzero.sign_exponent ^= 0x8000u;
        f87_write_value(fp, destination, nonzero);
        return true;
    }
    return false;
}

} // namespace detail

template<class State>
inline void f87_arithmetic_register(State& s,Cpu& backing,X87Native native,unsigned opcode,
                                    unsigned destination,unsigned source,X87BinaryOperation operation,bool pop) {
    auto& fp=s.fp;
    auto top=fp.top();
    const auto operand_tags=f87_tag(top,destination)|f87_tag(top,source);
    if(!f87_pending_exception(fp) &&
       (detail::f87_write_exact_result(fp,destination,detail::f87_read_dyadic(fp,top,destination),
                                       detail::f87_read_dyadic(fp,top,source),operation) ||
        ((fp.bytes[4]&operand_tags)==operand_tags &&
         detail::f87_write_exact_zero_operand(fp,destination,f87_value(fp,destination),f87_value(fp,source),operation)))) {
        if(pop)top=f87_pop_register(fp,top);
        f87_record_register(fp,s.eip,opcode,top);
        return;
    }
    f87_execute_native(s,backing,native,opcode);
}

template<class State>
inline void f87_square_root(State& s, Cpu& backing, X87Native native, unsigned opcode) {
    auto& fp = s.fp;
    const auto top = fp.top();
    const auto value = f87_value(fp, 0);
    const int unbiased = int(value.sign_exponent) - 16383;
    // A positive normal power of four has a one-bit result at every
    // supported precision. Delegate rounding and special cases to x87.
    if (!f87_pending_exception(fp) && ((fp.get16(0) >> 8) & 3u) != 1u &&
        f87_has_fast_value(fp, top, 0) && value.sign_exponent < 0x8000u &&
        value.significand == 0x8000000000000000ull && unbiased % 2 == 0) {
        f87_write_value(fp, 0, {value.significand, std::uint16_t(16383 + unbiased / 2)});
        f87_record_register(fp, s.eip, opcode, top);
        return;
    }
    f87_execute_native(s, backing, native, opcode);
}

inline void f87_push(FpState& fp, double v) noexcept {
    const std::uint16_t fsw = fp.get16(2);
    const unsigned new_top = (((fsw >> 11) & 7u) - 1u) & 7u;
    detail::shift_x87_slots_for_push(fp);
    f87_f64_to_f80(v, fp.bytes.data() + 32u);
    fp.put16(2, std::uint16_t((fsw & ~0x3800u) | (new_top << 11)));
    fp.bytes[4] |= std::uint8_t(1u << new_top);
}

inline void f87_pop(FpState& fp) noexcept {
    const std::uint16_t fsw = fp.get16(2);
    const unsigned old_top = (fsw >> 11) & 7u;
    const unsigned new_top = (old_top + 1u) & 7u;
    fp.bytes[4] &= std::uint8_t(~(1u << old_top));
    detail::shift_x87_slots_for_pop(fp);
    fp.put16(2, std::uint16_t((fsw & ~0x3800u) | (new_top << 11)));
}

inline double f87_load_f32(FlatMem& fm, U32 ea) {
    const U32 bits = fm.load(ea, 32);
    return double(std::bit_cast<float>(bits));
}

inline double f87_load_f64(FlatMem& fm, U32 ea) {
    const std::uint64_t lo = fm.load(ea, 32);
    const std::uint64_t hi = fm.load(ea + 4u, 32);
    return std::bit_cast<double>(lo | (hi << 32));
}

inline void f87_store_f32(FlatMem& fm, U32 ea, double v) {
    const float f = float(v);
    fm.store(ea, std::bit_cast<U32>(f), 32);
}

inline void f87_store_f64(FlatMem& fm, U32 ea, double v) {
    const std::uint64_t bits = std::bit_cast<std::uint64_t>(v);
    fm.store(ea, U32(bits), 32);
    fm.store(ea + 4u, U32(bits >> 32), 32);
}

inline std::int32_t f87_round_i32(const FpState& fp, double v) noexcept {
    if (std::isnan(v) || v < -2147483648.0 || v >= 2147483648.0) return std::int32_t(0x80000000u);
    const unsigned rc = (fp.get16(0) >> 10) & 3u;
    double r = v;
    if (rc == 0u) r = std::nearbyint(v);
    else if (rc == 1u) r = std::floor(v);
    else if (rc == 2u) r = std::ceil(v);
    else r = std::trunc(v);
    if (r < -2147483648.0 || r >= 2147483648.0) return std::int32_t(0x80000000u);
    return std::int32_t(r);
}

inline void f87_xchg(FpState& fp, unsigned i) noexcept {
    if ((i & 7u) == 0u) return;
    std::uint8_t tmp[16];
    std::uint8_t* a = fp.bytes.data() + 32u;
    std::uint8_t* b = fp.bytes.data() + 32u + (i & 7u) * 16u;
    std::memcpy(tmp, a, 16);
    std::memcpy(a, b, 16);
    std::memcpy(b, tmp, 16);
}

inline void f87_com_fsw(FpState& fp, double a, double b) noexcept {
    std::uint16_t fsw = std::uint16_t(fp.get16(2) & ~0x4500u); // clear C3(14), C2(10), C0(8)
    if (std::isnan(a) || std::isnan(b)) fsw |= 0x4500u;
    else if (a < b) fsw |= 0x0100u;
    else if (a == b) fsw |= 0x4000u;
    fp.put16(2, fsw);
}

// Retained for generated projects that still use the original double helper.
inline void f87_comi(FastCpu& s, double a, double b) noexcept {
    U32 f = s.flags & ~(ZF | PF | CF | OF | SF | AF);
    if (std::isnan(a) || std::isnan(b)) f |= (ZF | PF | CF);
    else if (a < b) f |= CF;
    else if (a == b) f |= ZF;
    s.flags = f;
    update_flag_definitions(s,(ZF | PF | CF | OF | SF | AF));
}

// Compare normal values and signed zero without rounding the significands.
inline int f87_compare_finite(X87Value left, X87Value right) {
    const auto [lhs_sig, lhs_exp] = left;
    const auto [rhs_sig, rhs_exp] = right;
    if (!lhs_sig && !rhs_sig) return 0;
    const bool lhs_negative = (lhs_exp & 0x8000u) != 0;
    const bool rhs_negative = (rhs_exp & 0x8000u) != 0;
    if (lhs_negative != rhs_negative) return lhs_negative ? -1 : 1;
    if (lhs_exp == rhs_exp && lhs_sig == rhs_sig) return 0;
    const bool smaller_magnitude = lhs_exp == rhs_exp ? lhs_sig < rhs_sig : lhs_exp < rhs_exp;
    return smaller_magnitude != lhs_negative ? -1 : 1;
}

inline void f87_compare_status(FpState& fp, int order) {
    const auto comparison = order < 0 ? 0x0100u : order == 0 ? 0x4000u : 0u;
    fp.put16(2, std::uint16_t((fp.get16(2) & ~0x4500u) | comparison));
}

template<class State>
inline void f87_compare_register(State& s, Cpu& backing, X87Native native, unsigned opcode,
                                 unsigned index, unsigned pops, bool integer_flags) {
    auto& fp = s.fp;
    auto top = fp.top();
    if (f87_pending_exception(fp) || !f87_has_fast_value(fp, top, 0) ||
        !f87_has_fast_value(fp, top, index)) {
        f87_execute_native(s, backing, native, opcode, integer_flags);
        return;
    }

    const auto order = f87_compare_finite(f87_value(fp, 0), f87_value(fp, index));
    if (integer_flags) {
        const auto comparison = order < 0 ? CF : order == 0 ? ZF : 0u;
        s.flags = (s.flags & ~STATUS_FLAGS) | comparison;
        update_flag_definitions(s,STATUS_FLAGS);
    } else {
        f87_compare_status(fp, order);
    }
    for (unsigned i = 0; i < pops; ++i) top = f87_pop_register(fp, top);
    // The native EFLAGS compare leaves the x87 condition field intact.
    f87_record_register(fp, s.eip, opcode, top, !integer_flags);
}

enum class X87MemoryFormat { float32, float64, float80, int16, int32, int64 };
using X87CompareOperand = X87MemoryFormat;

template<X87MemoryFormat Format>
inline constexpr unsigned f87_operand_size = Format == X87MemoryFormat::float80 ? 10 :
    Format == X87MemoryFormat::float64 || Format == X87MemoryFormat::int64 ? 8 :
    Format == X87MemoryFormat::int16 ? 2 : 4;

template<X87MemoryFormat Format>
inline std::optional<X87Value> f87_decode_memory_operand(const std::uint8_t* operand) {
    constexpr unsigned size = f87_operand_size<Format>;
    std::uint64_t bits{};
    std::memcpy(&bits, operand, std::min<unsigned>(size, 8));
    if constexpr (Format == X87MemoryFormat::float80) {
        std::uint16_t sign_exponent{};
        std::memcpy(&sign_exponent, operand + 8, 2);
        const auto exponent = sign_exponent & 0x7fffu;
        if ((!exponent && !bits) || (exponent && exponent != 0x7fffu && (bits >> 63)))
            return X87Value{bits, sign_exponent};
        return std::nullopt;
    } else if constexpr (Format == X87MemoryFormat::int16 || Format == X87MemoryFormat::int32 ||
                         Format == X87MemoryFormat::int64) {
        const std::uint64_t sign_bit = std::uint64_t{1} << (size * 8u - 1u);
        const bool negative = (bits & sign_bit) != 0;
        // Unsigned subtraction also covers INT64_MIN at the full width.
        const auto magnitude = negative ? (sign_bit << 1) - bits : bits;
        return f87_integer_value(magnitude, negative);
    } else {
        constexpr bool narrow = Format == X87MemoryFormat::float32;
        constexpr unsigned fraction_bits = narrow ? 23 : 52;
        constexpr unsigned exponent_mask = narrow ? 0xffu : 0x7ffu;
        constexpr unsigned bias = narrow ? 127 : 1023;
        constexpr auto integer_bit = std::uint64_t{1} << fraction_bits;
        const auto fraction = bits & (integer_bit - 1);
        const auto exponent = (bits >> fraction_bits) & exponent_mask;
        const auto sign = std::uint16_t((bits >> (narrow ? 31 : 63)) << 15);
        // The native helper handles the denormal and invalid-operation rules.
        if (exponent == exponent_mask || (!exponent && fraction)) return std::nullopt;
        if (!exponent) return X87Value{0, sign};
        return X87Value{
            (integer_bit | fraction) << (63u - fraction_bits),
            std::uint16_t(sign | (exponent + (16383u - bias))),
        };
    }
}

template<X87CompareOperand Format, class State>
inline void f87_compare_memory(State& s, Cpu& backing, Memory& m, X87Native native,
                                unsigned opcode, U32 address, bool pop) {
    // Match the native helper's fault order and read the exact operand once.
    x87_wait(s.fp, s.eip);
    auto guard = m.lock();
    alignas(16) std::array<std::uint8_t, f87_operand_size<Format>> operand{};
    m.copy_out(address, operand);
    const auto right = f87_decode_memory_operand<Format>(operand.data());
    auto& fp = s.fp;
    auto top = fp.top();
    if (!right || !f87_has_fast_value(fp, top, 0)) {
        f87_execute_native(s, backing, native, opcode, false, operand.data(), address);
        return;
    }

    f87_compare_status(fp, f87_compare_finite(f87_value(fp, 0), *right));
    if (pop) top = f87_pop_register(fp, top);
    f87_record_register(fp, s.eip, opcode, top);
    fp.put64(16, address);
}

template<X87MemoryFormat Format, class State>
inline void f87_arithmetic_memory(State& s, Cpu& backing, Memory& m, X87Native native,
                                   unsigned opcode, U32 address, X87BinaryOperation operation) {
    x87_wait(s.fp, s.eip);
    auto guard = m.lock();
    alignas(16) std::array<std::uint8_t, f87_operand_size<Format>> operand{};
    m.copy_out(address, operand);
    auto& fp = s.fp;
    const auto top = fp.top();
    const auto right = f87_decode_memory_operand<Format>(operand.data());
    if (right && (detail::f87_write_exact_result(fp, 0, detail::f87_read_dyadic(fp, top, 0),
                                                detail::f87_small_dyadic(*right), operation) ||
                  ((fp.bytes[4]&f87_tag(top,0)) &&
                   detail::f87_write_exact_zero_operand(fp,0,f87_value(fp,0),*right,operation)))) {
        f87_record_register(fp, s.eip, opcode, top);
        fp.put64(16, address);
        return;
    }
    f87_execute_native(s, backing, native, opcode, false, operand.data(), address);
}

template<X87MemoryFormat Format, class State>
inline void f87_load_memory(State& s, Cpu& backing, Memory& m, X87Native native,
                             unsigned opcode, U32 address) {
    x87_wait(s.fp, s.eip);
    auto guard = m.lock();
    alignas(16) std::array<std::uint8_t, f87_operand_size<Format>> operand{};
    // copy_out checks the complete read span before any x87 state changes.
    m.copy_out(address, operand);
    const auto value = f87_decode_memory_operand<Format>(operand.data());

    auto& fp = s.fp;
    const auto next_top = (fp.top() + 7u) & 7u;
    if (!value || (fp.bytes[4] & f87_tag(next_top, 0))) {
        f87_execute_native(s, backing, native, opcode, false, operand.data(), address);
        return;
    }
    f87_push_value(fp, next_top, *value);
    f87_record_register(fp, s.eip, opcode, next_top);
    fp.put64(16, address);
}

// The caller has already checked that ST(0) is a normal value or zero.
template<X87MemoryFormat Format>
inline bool f87_encode_exact_store(X87Value value, std::uint8_t* operand) {
    constexpr unsigned size = f87_operand_size<Format>;
    const auto [significand, sign_exponent] = value;
    const bool negative = (sign_exponent & 0x8000u) != 0;
    const int exponent = int(sign_exponent & 0x7fffu) - 16383;
    if constexpr (Format == X87MemoryFormat::float80) {
        std::memcpy(operand, &significand, 8);
        std::memcpy(operand + 8, &sign_exponent, 2);
        return true;
    } else {
        std::uint64_t bits{};
        if constexpr (Format == X87MemoryFormat::int16 || Format == X87MemoryFormat::int32 ||
                      Format == X87MemoryFormat::int64) {
            constexpr unsigned width = size * 8u;
            if (significand) {
                if (exponent < 0 || exponent >= int(width)) return false;
                const unsigned discarded = 63u - unsigned(exponent);
                const auto fraction_mask = (std::uint64_t{1} << discarded) - 1u;
                if (significand & fraction_mask) return false;
                const auto magnitude = significand >> discarded;
                constexpr auto sign_bit = std::uint64_t{1} << (width - 1u);
                if (negative ? magnitude > sign_bit : magnitude >= sign_bit) return false;
                bits = negative ? std::uint64_t{0} - magnitude : magnitude;
            }
        } else {
            constexpr bool narrow = Format == X87MemoryFormat::float32;
            constexpr int bias = narrow ? 127 : 1023;
            constexpr unsigned fraction_bits = narrow ? 23 : 52;
            bits = std::uint64_t(negative) << (size * 8u - 1u);
            if (significand) {
                // Delegate subnormal destinations and all rounded results to
                // native x87, including their exception and C1 behavior.
                if (exponent < 1 - bias || exponent > bias) return false;
                constexpr unsigned discarded = 63u - fraction_bits;
                constexpr auto low_mask = (std::uint64_t{1} << discarded) - 1u;
                if (significand & low_mask) return false;
                constexpr auto fraction_mask = (std::uint64_t{1} << fraction_bits) - 1u;
                bits |= (std::uint64_t(exponent + bias) << fraction_bits) |
                        ((significand >> discarded) & fraction_mask);
            }
        }
        std::memcpy(operand, &bits, size);
        return true;
    }
}

template<X87MemoryFormat Format, class State>
inline void f87_store_memory(State& s, Cpu& backing, Memory& m, X87Native native,
                              unsigned opcode, U32 address, bool pop) {
    x87_wait(s.fp, s.eip);
    auto guard = m.lock();
    alignas(16) std::array<std::uint8_t, f87_operand_size<Format>> operand{};

    auto& fp = s.fp;
    auto top = fp.top();
    if (!f87_has_fast_value(fp, top, 0) ||
        !f87_encode_exact_store<Format>(f87_value(fp, 0), operand.data())) {
        // Native execution can update x87 state even when it suppresses the write.
        m.check(address, operand.size(), Memory::Write);
        f87_execute_native(s, backing, native, opcode, false, operand.data(), address);
        if (x87_store_completed(fp))m.copy_in(address, operand);
        return;
    }
    // The checked copy validates the full span before committing the exact store.
    m.copy_in(address, operand);
    if (pop) top = f87_pop_register(fp, top);
    f87_record_register(fp, s.eip, opcode, top);
    fp.put64(16, address);
}

} // namespace wr
