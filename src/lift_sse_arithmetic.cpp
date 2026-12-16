#include "lift_sse_arithmetic.hpp"

#include <stdexcept>

namespace wr::lift_sse_arithmetic {
namespace {

std::optional<unsigned> xmm_index(const ZydisDecodedOperand& operand) {
    if (operand.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        operand.reg.value < ZYDIS_REGISTER_XMM0 || operand.reg.value > ZYDIS_REGISTER_XMM7)
        return std::nullopt;
    return unsigned(operand.reg.value - ZYDIS_REGISTER_XMM0);
}

std::optional<Operands> lower_operands(const Instruction& instruction, unsigned memory_width) {
    const auto destination = xmm_index(instruction.operands[0]);
    if (!destination) return std::nullopt;
    const auto& source = instruction.operands[1];
    if (const auto reg = xmm_index(source)) return Operands{*destination, *reg};
    if (source.type == ZYDIS_OPERAND_TYPE_MEMORY && source.size == memory_width)
        return Operands{*destination, lift_operands::lower_address(instruction, source)};
    return std::nullopt;
}

std::optional<IntegerKind> integer_kind(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
        return IntegerKind::bit_xor;
    case ZYDIS_MNEMONIC_ANDPS: case ZYDIS_MNEMONIC_ANDPD: case ZYDIS_MNEMONIC_PAND:
        return IntegerKind::bit_and;
    case ZYDIS_MNEMONIC_ANDNPS: case ZYDIS_MNEMONIC_ANDNPD: case ZYDIS_MNEMONIC_PANDN:
        return IntegerKind::bit_and_not;
    case ZYDIS_MNEMONIC_ORPS: case ZYDIS_MNEMONIC_ORPD: case ZYDIS_MNEMONIC_POR:
        return IntegerKind::bit_or;
    case ZYDIS_MNEMONIC_PADDB: return IntegerKind::add_bytes;
    case ZYDIS_MNEMONIC_PADDW: return IntegerKind::add_words;
    case ZYDIS_MNEMONIC_PADDD: return IntegerKind::add_dwords;
    case ZYDIS_MNEMONIC_PADDQ: return IntegerKind::add_qwords;
    case ZYDIS_MNEMONIC_PSUBB: return IntegerKind::subtract_bytes;
    case ZYDIS_MNEMONIC_PSUBW: return IntegerKind::subtract_words;
    case ZYDIS_MNEMONIC_PSUBD: return IntegerKind::subtract_dwords;
    case ZYDIS_MNEMONIC_PSUBQ: return IntegerKind::subtract_qwords;
    case ZYDIS_MNEMONIC_PMULLW: return IntegerKind::multiply_words;
    case ZYDIS_MNEMONIC_PMADDWD: return IntegerKind::multiply_add_words;
    default: return std::nullopt;
    }
}

struct FloatForm {
    FloatKind kind;
    Shape shape;
};

std::optional<FloatForm> float_form(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_ADDPS: return FloatForm{FloatKind::add, Shape::packed_single};
    case ZYDIS_MNEMONIC_SUBPS: return FloatForm{FloatKind::subtract, Shape::packed_single};
    case ZYDIS_MNEMONIC_MULPS: return FloatForm{FloatKind::multiply, Shape::packed_single};
    case ZYDIS_MNEMONIC_DIVPS: return FloatForm{FloatKind::divide, Shape::packed_single};
    case ZYDIS_MNEMONIC_MINPS: return FloatForm{FloatKind::minimum, Shape::packed_single};
    case ZYDIS_MNEMONIC_MAXPS: return FloatForm{FloatKind::maximum, Shape::packed_single};
    case ZYDIS_MNEMONIC_ADDSS: return FloatForm{FloatKind::add, Shape::scalar_single};
    case ZYDIS_MNEMONIC_SUBSS: return FloatForm{FloatKind::subtract, Shape::scalar_single};
    case ZYDIS_MNEMONIC_MULSS: return FloatForm{FloatKind::multiply, Shape::scalar_single};
    case ZYDIS_MNEMONIC_DIVSS: return FloatForm{FloatKind::divide, Shape::scalar_single};
    case ZYDIS_MNEMONIC_MINSS: return FloatForm{FloatKind::minimum, Shape::scalar_single};
    case ZYDIS_MNEMONIC_MAXSS: return FloatForm{FloatKind::maximum, Shape::scalar_single};
    case ZYDIS_MNEMONIC_ADDPD: return FloatForm{FloatKind::add, Shape::packed_double};
    case ZYDIS_MNEMONIC_SUBPD: return FloatForm{FloatKind::subtract, Shape::packed_double};
    case ZYDIS_MNEMONIC_MULPD: return FloatForm{FloatKind::multiply, Shape::packed_double};
    case ZYDIS_MNEMONIC_DIVPD: return FloatForm{FloatKind::divide, Shape::packed_double};
    case ZYDIS_MNEMONIC_ADDSD: return FloatForm{FloatKind::add, Shape::scalar_double};
    case ZYDIS_MNEMONIC_SUBSD: return FloatForm{FloatKind::subtract, Shape::scalar_double};
    case ZYDIS_MNEMONIC_MULSD: return FloatForm{FloatKind::multiply, Shape::scalar_double};
    case ZYDIS_MNEMONIC_DIVSD: return FloatForm{FloatKind::divide, Shape::scalar_double};
    default: return std::nullopt;
    }
}

const char* integer_intrinsic(IntegerKind kind) {
    switch (kind) {
    case IntegerKind::bit_xor: return "_mm_xor_si128";
    case IntegerKind::bit_and: return "_mm_and_si128";
    case IntegerKind::bit_and_not: return "_mm_andnot_si128";
    case IntegerKind::bit_or: return "_mm_or_si128";
    case IntegerKind::add_bytes: return "_mm_add_epi8";
    case IntegerKind::add_words: return "_mm_add_epi16";
    case IntegerKind::add_dwords: return "_mm_add_epi32";
    case IntegerKind::add_qwords: return "_mm_add_epi64";
    case IntegerKind::subtract_bytes: return "_mm_sub_epi8";
    case IntegerKind::subtract_words: return "_mm_sub_epi16";
    case IntegerKind::subtract_dwords: return "_mm_sub_epi32";
    case IntegerKind::subtract_qwords: return "_mm_sub_epi64";
    case IntegerKind::multiply_words: return "_mm_mullo_epi16";
    case IntegerKind::multiply_add_words: return "_mm_madd_epi16";
    }
    throw std::logic_error("invalid lowered packed integer arithmetic");
}

const char* float_intrinsic_root(FloatKind kind) {
    switch (kind) {
    case FloatKind::add: return "_mm_add_";
    case FloatKind::subtract: return "_mm_sub_";
    case FloatKind::multiply: return "_mm_mul_";
    case FloatKind::divide: return "_mm_div_";
    case FloatKind::minimum: return "_mm_min_";
    case FloatKind::maximum: return "_mm_max_";
    }
    throw std::logic_error("invalid lowered SIMD floating-point arithmetic");
}

std::string load_xmm(const std::string& suffix, unsigned index) {
    return "wr::xmm_load_"+suffix+"(s.fp,"+std::to_string(index)+")";
}

std::string load_source(const Source& source, const std::string& register_suffix,
                        const std::string& memory_suffix, const std::string& alignment = "") {
    if (const auto* reg = std::get_if<unsigned>(&source)) return load_xmm(register_suffix,*reg);
    return "wr::sse_mem_load"+memory_suffix+"(m,"+
        lift_operands::render_address(std::get<x86_operands::EffectiveAddress>(source))+alignment+")";
}

std::string render_operation(const PackedInteger& operation) {
    const auto dst = std::to_string(operation.operands.destination);
    const auto rhs = load_source(operation.operands.source,"si","128",",16");
    return "wr::xmm_store_si(s.fp,"+dst+","+integer_intrinsic(operation.kind)+
        "(wr::xmm_load_si(s.fp,"+dst+"),"+rhs+"));";
}

std::string render_operation(const UnpackSingles& operation) {
    const auto dst = std::to_string(operation.operands.destination);
    const auto rhs = load_source(operation.operands.source,"si","128",",16");
    const char* fn = operation.high ? "_mm_unpackhi_ps" : "_mm_unpacklo_ps";
    return "wr::xmm_store_ps(s.fp,"+dst+","+fn+"(wr::xmm_load_ps(s.fp,"+dst+"),_mm_castsi128_ps("+rhs+")));";
}

std::string render_operation(const ShuffleSingles& operation) {
    const auto dst = std::to_string(operation.operands.destination);
    const auto control = lift_operands::number(operation.control);
    if (const auto* reg = std::get_if<unsigned>(&operation.operands.source))
        return "wr::shufps(s.fp,"+dst+","+std::to_string(*reg)+","+control+");";
    return "wr::shufps(s,m,"+dst+","+
        lift_operands::render_address(std::get<x86_operands::EffectiveAddress>(operation.operands.source))+
        ","+control+");";
}

std::string render_operation(const FloatArithmetic& operation) {
    const bool scalar = operation.shape == Shape::scalar_single || operation.shape == Shape::scalar_double;
    const bool wide = operation.shape == Shape::packed_double || operation.shape == Shape::scalar_double;
    const std::string vector_suffix = wide ? "pd" : "ps";
    const std::string intrinsic = std::string(float_intrinsic_root(operation.kind))+
        (scalar ? (wide ? "sd" : "ss") : vector_suffix);
    const auto dst = std::to_string(operation.operands.destination);
    const auto& source = operation.operands.source;
    const auto store = "wr::xmm_store_"+vector_suffix;
    const auto cast = "_mm_castsi128_"+vector_suffix;
    if (operation.overlapping_nan_fallback) {
        const std::string lane = wide ? "std::uint64_t" : "wr::U32";
        const auto rhs = load_source(source,"si","128",",16");
        const char* operand = std::holds_alternative<unsigned>(source) ? "nullptr" : "&_rhs";
        return "{alignas(16) __m128i _rhs="+rhs+";const auto _lhs=wr::xmm_load_si(s.fp,"+dst+");"
            "if(wr::sse_overlapping_nans<"+lane+">(_lhs,_rhs))wr::sse_execute(s,"+
            native_name(*operation.overlapping_nan_fallback)+","+operand+");"
            "else wr::sse_fp_guard(s,[&]{"+store+"(s.fp,"+dst+","+intrinsic+
            "("+cast+"(_lhs),"+cast+"(_rhs)));});}";
    }

    const auto rhs = scalar ? load_source(source,vector_suffix,wide ? "64_pd" : "32_ps") :
        cast+"("+load_source(source,"si","128",",16")+")";
    const std::string type = wide ? "__m128d" : "__m128";
    return "{const "+type+" _rhs="+rhs+";wr::sse_fp_guard(s,[&]{"+store+"(s.fp,"+
        dst+","+intrinsic+"("+load_xmm(vector_suffix,operation.operands.destination)+",_rhs));});}";
}

} // namespace

unsigned mandatory_prefix(const Instruction& instruction) {
    unsigned prefix = 0;
    for (unsigned n = 0; n < instruction.decoded.raw.prefix_count; ++n)
        if (instruction.decoded.raw.prefixes[n].type == ZYDIS_PREFIX_TYPE_MANDATORY)
            prefix = instruction.decoded.raw.prefixes[n].value;
    return prefix;
}

NativeEncoding native_encoding(const Instruction& instruction) {
    return {mandatory_prefix(instruction), instruction.decoded.opcode,
            instruction.bytes.at(instruction.decoded.raw.modrm.offset)};
}

std::string native_name(const NativeEncoding& encoding) {
    const auto modrm = encoding.modrm;
    return "wr_sse_"+std::to_string(encoding.prefix)+"_"+std::to_string(encoding.opcode)+
        (modrm >= 0xc0 ? "_r"+std::to_string(modrm-0xc0) : "_m"+std::to_string((modrm>>3)&7));
}

std::optional<Operation> lower(const Instruction& instruction) {
    const auto& decoded = instruction.decoded;
    if (decoded.opcode_map != ZYDIS_OPCODE_MAP_0F || decoded.operand_count_visible < 2)
        return std::nullopt;

    const auto mnemonic = decoded.mnemonic;
    if (mnemonic == ZYDIS_MNEMONIC_SHUFPS && decoded.encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        if (const auto operands = lower_operands(instruction,128))
            return ShuffleSingles{*operands,std::uint32_t(instruction.operands[2].imm.value.u)};
        return std::nullopt;
    }
    if (const auto kind = integer_kind(mnemonic)) {
        if (const auto operands = lower_operands(instruction,128)) return PackedInteger{*kind,*operands};
        return std::nullopt;
    }
    if (mnemonic == ZYDIS_MNEMONIC_UNPCKLPS || mnemonic == ZYDIS_MNEMONIC_UNPCKHPS) {
        if (const auto operands = lower_operands(instruction,128))
            return UnpackSingles{mnemonic == ZYDIS_MNEMONIC_UNPCKHPS,*operands};
        return std::nullopt;
    }
    if (const auto form = float_form(mnemonic)) {
        const unsigned width = form->shape == Shape::scalar_single ? 32 :
            form->shape == Shape::scalar_double ? 64 : 128;
        if (const auto operands = lower_operands(instruction,width)) {
            const bool commutative = form->kind == FloatKind::add || form->kind == FloatKind::multiply;
            const auto fallback = width == 128 && commutative ? std::optional(native_encoding(instruction)) : std::nullopt;
            return FloatArithmetic{form->kind,form->shape,*operands,fallback};
        }
    }
    return std::nullopt;
}

bool needs_full_cpu(const Operation& operation) {
    if (const auto* shuffle = std::get_if<ShuffleSingles>(&operation))
        return !std::holds_alternative<unsigned>(shuffle->operands.source);
    return std::holds_alternative<FloatArithmetic>(operation);
}

bool omit_generated_native_declaration(const Operation& operation) {
    // Retain SHUFPS's existing declaration even though its statement uses a direct runtime helper.
    if (std::holds_alternative<ShuffleSingles>(operation)) return false;
    if (const auto* arithmetic = std::get_if<FloatArithmetic>(&operation))
        return !arithmetic->overlapping_nan_fallback;
    return true;
}

std::string render(const Operation& operation) {
    return std::visit([](const auto& typed) { return render_operation(typed); }, operation);
}

} // namespace wr::lift_sse_arithmetic
