#include "lift_simd_native.hpp"

#include <stdexcept>

namespace wr::lift_simd_native {
namespace {

using lift_operands::lower_address;
using lift_operands::number;
using lift_operands::render_address;
using lift_operands::render_read;
using lift_operands::render_write;

bool mmx_register(const ZydisDecodedOperand& operand) {
    return operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        operand.reg.value >= ZYDIS_REGISTER_MM0 && operand.reg.value <= ZYDIS_REGISTER_MM7;
}

bool xmm_register(const ZydisDecodedOperand& operand) {
    return operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        operand.reg.value >= ZYDIS_REGISTER_XMM0 && operand.reg.value <= ZYDIS_REGISTER_XMM7;
}

unsigned mmx_immediate_shift_opcode(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_PSRLW: return 0xd1;
    case ZYDIS_MNEMONIC_PSRAW: return 0xe1;
    case ZYDIS_MNEMONIC_PSLLW: return 0xf1;
    case ZYDIS_MNEMONIC_PSRLD: return 0xd2;
    case ZYDIS_MNEMONIC_PSRAD: return 0xe2;
    case ZYDIS_MNEMONIC_PSLLD: return 0xf2;
    case ZYDIS_MNEMONIC_PSRLQ: return 0xd3;
    case ZYDIS_MNEMONIC_PSLLQ: return 0xf3;
    default: return 0;
    }
}

MmxEncoding mmx_encoding(const Instruction& instruction) {
    const auto mnemonic = instruction.decoded.mnemonic;
    if (mnemonic == ZYDIS_MNEMONIC_EMMS) return {0,0,MmxEncoding::Form::emms};
    const unsigned modrm = instruction.bytes.at(instruction.decoded.raw.modrm.offset);
    if (instruction.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        if (const auto opcode = mmx_immediate_shift_opcode(mnemonic))
            return {opcode,modrm&7u,MmxEncoding::Form::memory};
    }
    // Guest memory has no cache-type model, so MOVNTQ uses the checked MOVQ store.
    const auto opcode = mnemonic == ZYDIS_MNEMONIC_MOVNTQ ? 0x7fu : instruction.decoded.opcode;
    if (modrm < 0xc0 || opcode == 0x6e || opcode == 0x7e)
        return {opcode,(modrm>>3)&7u,MmxEncoding::Form::memory};
    return {opcode,modrm-0xc0,MmxEncoding::Form::registers};
}

std::string native_name(const MmxEncoding& encoding) {
    if (encoding.form == MmxEncoding::Form::emms) return "wr_mmx_emms";
    const char* addressing = encoding.form == MmxEncoding::Form::memory ? "_m" : "_r";
    return "wr_mmx_"+std::to_string(encoding.opcode)+addressing+std::to_string(encoding.operand);
}

Operation lower_mixed_conversion(const Instruction& instruction, MmxEncoding encoding) {
    const bool pi_to_ps = instruction.decoded.opcode == 0x2a;
    const auto& destination = instruction.operands[0];
    const auto& source = instruction.operands[1];
    const auto& xmm = pi_to_ps ? destination : source;
    const bool memory = source.type == ZYDIS_OPERAND_TYPE_MEMORY;
    const bool destination_ok = pi_to_ps ? xmm_register(xmm) : mmx_register(destination);
    const bool source_ok = memory ? source.size == 64 :
        (pi_to_ps ? mmx_register(source) : xmm_register(xmm));
    const auto mnemonic = pi_to_ps ? ZYDIS_MNEMONIC_CVTPI2PS : ZYDIS_MNEMONIC_CVTPS2PI;
    if (instruction.decoded.mnemonic != mnemonic || !destination_ok || !source_ok)
        throw std::runtime_error("unsupported MMX/SSE conversion form");
    // CVTPI2PS from memory does not enter MMX state.
    if (memory) return MmxSseConversion{encoding,lower_address(instruction,source),!pi_to_ps};
    return MmxSseConversion{encoding,std::nullopt,true};
}

const char* boolean(bool value) { return value ? "true" : "false"; }

std::string render_operation(const MmxOperation& operation) {
    const auto helper = native_name(operation.encoding);
    if (const auto& memory = operation.memory)
        return "wr::x87_memory(s,m,"+helper+","+render_address(memory->address)+","+
            std::to_string(memory->width_bytes)+","+boolean(memory->store)+",0,true);";
    return "wr::x87_execute(s,"+helper+",nullptr,0,true);";
}

std::string render_operation(const MmxSseConversion& operation) {
    const std::string wait = operation.wait_for_x87 ? "wr::x87_wait(s);" : "";
    const auto helper = native_name(operation.encoding);
    if (operation.source)
        return wait+"wr::sse_memory(s,m,"+helper+","+render_address(*operation.source)+",8,false,0);";
    return wait+"wr::sse_execute(s,"+helper+",nullptr);";
}

std::string render_operation(const MmxShift& operation) {
    return "wr::mmx_shift_count(s,"+native_name(operation.encoding)+","+number(operation.count)+");";
}

std::string render_operation(const MmxMoveIn& operation) {
    return "wr::mmx_movd_in(s,"+native_name(operation.encoding)+","+render_read(operation.source)+");";
}

std::string render_operation(const MmxMoveOut& operation) {
    return render_write(operation.destination,"wr::mmx_movd_out(s,"+native_name(operation.encoding)+")");
}

std::string render_operation(const SseOperation& operation) {
    const auto helper = lift_sse_arithmetic::native_name(operation.encoding);
    if (const auto& memory = operation.memory)
        return "wr::sse_memory(s,m,"+helper+","+render_address(memory->address)+","+
            std::to_string(memory->width_bytes)+","+boolean(memory->store)+","+
            std::to_string(operation.alignment)+","+boolean(operation.writes_eflags)+");";
    return "wr::sse_execute(s,"+helper+",nullptr,"+boolean(operation.writes_eflags)+");";
}

} // namespace

bool is_mmx(const Instruction& instruction) {
    const auto mnemonic = instruction.decoded.mnemonic;
    return mnemonic == ZYDIS_MNEMONIC_EMMS || mnemonic == ZYDIS_MNEMONIC_CVTPI2PS ||
        mmx_register(instruction.operands[0]) || mmx_register(instruction.operands[1]);
}

std::string mmx_native_declaration(const Instruction& instruction) { return native_name(mmx_encoding(instruction)); }

Operation lower_mmx(const Instruction& instruction) {
    const auto& decoded = instruction.decoded;
    if (decoded.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY || decoded.opcode_map != ZYDIS_OPCODE_MAP_0F)
        throw std::runtime_error("unsupported MMX encoding");
    if (decoded.mnemonic == ZYDIS_MNEMONIC_EMMS) return MmxOperation{mmx_encoding(instruction),std::nullopt};
    const auto opcode = decoded.opcode;
    static const std::set<unsigned> supported = {
        0x2a,0x2d,0x60,0x61,0x62,0x65,0x67,0x68,0x69,0x6a,0x6b,0x6e,0x6f,0x71,0x72,0x73,
        0x7e,0x7f,0xd1,0xd2,0xd5,0xd8,0xd9,0xdb,0xe2,0xe5,0xe7,0xeb,0xed,0xef,0xf1,0xf2,
        0xf9,0xfa,0xfd,0xfe,
    };
    if (!supported.contains(opcode)) throw std::runtime_error("unsupported MMX operation");
    const auto encoding = mmx_encoding(instruction);
    if (opcode == 0x2a || opcode == 0x2d) return lower_mixed_conversion(instruction,encoding);

    const auto& destination = instruction.operands[0];
    const auto& source = instruction.operands[1];
    if ((opcode == 0x71 || opcode == 0x72 || opcode == 0x73) &&
        mmx_immediate_shift_opcode(decoded.mnemonic) && mmx_register(destination) &&
        source.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return MmxShift{encoding,std::uint32_t(source.imm.value.u)};
    if (opcode == 0x6e && source.type == ZYDIS_OPERAND_TYPE_REGISTER)
        return MmxMoveIn{encoding,lift_operands::lower_read(instruction,source)};
    if (opcode == 0x7e && destination.type == ZYDIS_OPERAND_TYPE_REGISTER)
        return MmxMoveOut{encoding,lift_operands::lower_write(instruction,destination)};
    if (source.type == ZYDIS_OPERAND_TYPE_MEMORY || destination.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const bool store = destination.type == ZYDIS_OPERAND_TYPE_MEMORY;
        const auto& memory = store ? destination : source;
        const unsigned width = (opcode == 0x60 || opcode == 0x61 || opcode == 0x62 || opcode == 0x6e || opcode == 0x7e)
            ? 32u : 64u;
        if (memory.size != width) throw std::runtime_error("unsupported MMX operand width");
        return MmxOperation{encoding,MemoryOperand{lower_address(instruction,memory),width/8,store}};
    }
    if (!mmx_register(destination) || !mmx_register(source)) throw std::runtime_error("unsupported MMX operand");
    return MmxOperation{encoding,std::nullopt};
}

Operation lower_sse(const Instruction& instruction) {
    const auto& decoded = instruction.decoded;
    if (decoded.opcode_map != ZYDIS_OPCODE_MAP_0F) throw std::runtime_error("SIMD opcode map not supported");
    static const std::set<unsigned> recipes = {
        0x10,0x11,0x14,0x15,0x28,0x29,0x2e,0x2f,0x51,0x52,0x53,0x54,0x55,0x56,0x57,
        0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,
        0x6610,0x6611,0x6628,0x6629,0x662e,0x662f,0x6651,0x6654,0x6655,0x6656,0x6657,
        0x6658,0x6659,0x665a,0x665b,0x665c,0x665d,0x665e,0x665f,0x6660,0x6661,0x6662,
        0x6663,0x6664,0x6665,0x6666,0x6667,0x6668,0x6669,0x666a,0x666b,0x666c,0x666d,
        0x6674,0x6675,0x6676,0x667f,0x66d1,0x66d2,0x66d3,0x66d4,0x66d5,0x66d8,0x66d9,
        0x66da,0x66db,0x66dc,0x66dd,0x66de,0x66df,0x66e0,0x66e1,0x66e2,0x66e3,0x66e4,
        0x66e5,0x66e6,0x66e8,0x66e9,0x66ea,0x66eb,0x66ec,0x66ed,0x66ee,0x66ef,0x66f1,
        0x66f2,0x66f3,0x66f4,0x66f5,0x66f6,0x66f8,0x66f9,0x66fa,0x66fb,0x66fc,0x66fd,0x66fe,
        0xf210,0xf211,0xf251,0xf258,0xf259,0xf25a,0xf25c,0xf25d,0xf25e,0xf25f,0xf2e6,
        0xf310,0xf311,0xf351,0xf352,0xf353,0xf358,0xf359,0xf35a,0xf35b,0xf35c,0xf35d,0xf35e,
        0xf35f,0xf36f,0xf37f,0xf3e6,
    };
    if (!recipes.contains((lift_sse_arithmetic::mandatory_prefix(instruction)<<8)|decoded.opcode))
        throw std::runtime_error("SIMD instruction recipe not implemented");
    const auto op = decoded.mnemonic;
    const bool writes_eflags = op == ZYDIS_MNEMONIC_COMISS || op == ZYDIS_MNEMONIC_COMISD ||
        op == ZYDIS_MNEMONIC_UCOMISS || op == ZYDIS_MNEMONIC_UCOMISD;
    for (unsigned n = 0; n < decoded.operand_count_visible; ++n) {
        const auto& operand = instruction.operands[n];
        if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER && !xmm_register(operand))
            throw std::runtime_error("SSE/GPR transfer not implemented");
        if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            throw std::runtime_error("SIMD immediate not implemented");
    }
    const auto encoding = lift_sse_arithmetic::native_encoding(instruction);
    for (unsigned n = 0; n < decoded.operand_count_visible; ++n) {
        const auto& operand = instruction.operands[n];
        if (operand.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
        const bool store = (operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
        const unsigned alignment = operand.size == 128 && op != ZYDIS_MNEMONIC_MOVUPS &&
            op != ZYDIS_MNEMONIC_MOVUPD && op != ZYDIS_MNEMONIC_MOVDQU ? 16u : 0u;
        return SseOperation{encoding,MemoryOperand{lower_address(instruction,operand),operand.size/8u,store},
                            alignment,writes_eflags};
    }
    return SseOperation{encoding,std::nullopt,0,writes_eflags};
}

std::string render(const Operation& operation) {
    return std::visit([](const auto& typed) { return render_operation(typed); },operation);
}

} // namespace wr::lift_simd_native
