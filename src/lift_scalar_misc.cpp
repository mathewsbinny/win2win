#include "lift_scalar_misc.hpp"
#include <stdexcept>

namespace wr::lift_scalar_misc {
namespace {

std::string render_operation(Implicit operation) {
    switch (operation) {
    case Implicit::nop:
    case Implicit::prefetch:
        // A cache locality hint may be ignored, including for unmapped addresses.
        return ";";
    case Implicit::pause: return "wr::cpu_pause();";
    case Implicit::load_fence: return "_mm_lfence();";
    case Implicit::memory_fence: return "_mm_mfence();";
    case Implicit::store_fence: return "_mm_sfence();";
    case Implicit::cpu_id: return "wr::cpuid(s);";
    case Implicit::read_timestamp: return "wr::rdtsc(s);";
    case Implicit::cbw: return "wr::set_reg(s,wr::EAX,wr::sign_extend(s.r[wr::EAX],8),16);";
    case Implicit::cwde: return "s.r[wr::EAX]=wr::sign_extend(s.r[wr::EAX],16);";
    case Implicit::cwd: return "wr::set_reg(s,wr::EDX,(s.r[wr::EAX]&0x8000u)?0xffffu:0u,16);";
    case Implicit::cdq: return "s.r[wr::EDX]=(s.r[wr::EAX]&0x80000000u)?0xffffffffu:0u;";
    case Implicit::lahf: return "wr::set_reg(s,wr::EAX,(s.flags&0xd5u)|2u,8,8);";
    case Implicit::sahf:
        return "s.flags=(s.flags&~0xd5u)|(wr::reg(s,wr::EAX,8,8)&0xd5u);wr::update_flag_definitions(s,0xd5u);";
    case Implicit::clear_direction: return "s.flags&=~wr::DF;";
    case Implicit::set_direction: return "s.flags|=wr::DF;";
    case Implicit::clear_carry: return "s.flags&=~wr::CF;wr::update_flag_definitions(s,wr::CF);";
    case Implicit::set_carry: return "s.flags|=wr::CF;wr::update_flag_definitions(s,wr::CF);";
    case Implicit::complement_carry: return "s.flags^=wr::CF;";
    case Implicit::push_flags16: return "wr::push(s,m,wr::pushfd_image(s)&0xffffu,16);";
    case Implicit::push_flags32: return "wr::push(s,m,wr::pushfd_image(s));";
    case Implicit::pop_flags16:
        return "wr::popfd_image(s,(s.flags&0xffff0000u)|(wr::pop(s,m,16)&0xffffu));";
    case Implicit::pop_flags32: return "wr::popfd_image(s,wr::pop(s,m));";
    case Implicit::push_all:
        return "{const wr::U32 _sp=s.r[wr::ESP];"
               "wr::push(s,m,s.r[wr::EAX]);wr::push(s,m,s.r[wr::ECX]);"
               "wr::push(s,m,s.r[wr::EDX]);wr::push(s,m,s.r[wr::EBX]);wr::push(s,m,_sp);"
               "wr::push(s,m,s.r[wr::EBP]);wr::push(s,m,s.r[wr::ESI]);wr::push(s,m,s.r[wr::EDI]);}";
    case Implicit::pop_all:
        return "{const wr::U32 _di=wr::pop(s,m);const wr::U32 _si=wr::pop(s,m);"
               "const wr::U32 _bp=wr::pop(s,m);(void)wr::pop(s,m);"
               "const wr::U32 _bx=wr::pop(s,m);const wr::U32 _dx=wr::pop(s,m);"
               "const wr::U32 _cx=wr::pop(s,m);const wr::U32 _ax=wr::pop(s,m);"
               "s.r[wr::EDI]=_di;s.r[wr::ESI]=_si;s.r[wr::EBP]=_bp;s.r[wr::EBX]=_bx;"
               "s.r[wr::EDX]=_dx;s.r[wr::ECX]=_cx;s.r[wr::EAX]=_ax;}";
    case Implicit::leave:
        return "{auto p=s.r[wr::EBP];auto v=fm.load(p,32);s.r[wr::ESP]=p+4;s.r[wr::EBP]=v;}";
    }
    throw std::logic_error("invalid lowered implicit scalar operation");
}

std::string render_operation(Trap trap) {
    switch (trap) {
    case Trap::breakpoint:
        return "throw wr::GuestFault(wr::FaultKind::breakpoint,s.eip,\"guest breakpoint\");";
    case Trap::fast_fail:
        return "throw wr::GuestFault(wr::FaultKind::fast_fail,s.eip,\"guest Windows fast-fail reason \"+std::to_string(s.r[wr::ECX]));";
    case Trap::privileged_port_io:
        return "throw wr::GuestFault(wr::FaultKind::privileged_instruction,s.eip,\"user-mode port I/O\");";
    }
    throw std::logic_error("invalid lowered guest trap");
}

std::string render_operation(const SelectorStore& operation) {
    static constexpr const char* selectors[]{"SEG_ES","SEG_CS","SEG_SS","SEG_DS","SEG_FS","SEG_GS"};
    return lift_operands::render_write(operation.destination,
        std::string("s.segment_selectors[wr::")+selectors[static_cast<unsigned>(operation.selector)]+"]");
}

std::string render_operation(const SaveFloatingState& operation) {
    return "wr::fxsave32(s.fp,m,"+lift_operands::render_address(operation.address)+");";
}

std::string render_operation(const UpdateCrc& operation) {
    return lift_operands::render_write(operation.accumulator,
        "wr::crc32c("+lift_operands::render_read(operation.accumulator)+","+
        lift_operands::render_read(operation.source)+","+std::to_string(operation.width)+")");
}

std::string render_operation(const TranslateByte& operation) {
    const auto offset=operation.short_address
        ? "((wr::reg(s,wr::EBX,16)+wr::reg(s,wr::EAX,8))&0xffffu)"
        : "(s.r[wr::EBX]+wr::reg(s,wr::EAX,8))";
    return "wr::set_reg(s,wr::EAX,fm.load(wr::segment_address(s,"+std::string(offset)+","+
        std::to_string(static_cast<unsigned>(operation.segment))+"),8),8);";
}

std::optional<Lowering> lower_operation(const Instruction& instruction) {
    const auto& decoded=instruction.decoded;
    const auto& destination=instruction.operands[0];
    const auto& source=instruction.operands[1];
    switch (decoded.mnemonic) {
    case ZYDIS_MNEMONIC_NOP: return Lowering{Implicit::nop};
    case ZYDIS_MNEMONIC_PREFETCHNTA:
    case ZYDIS_MNEMONIC_PREFETCHT0:
    case ZYDIS_MNEMONIC_PREFETCHT1:
    case ZYDIS_MNEMONIC_PREFETCHT2: return Lowering{Implicit::prefetch};
    case ZYDIS_MNEMONIC_PAUSE: return Lowering{Implicit::pause};
    case ZYDIS_MNEMONIC_LFENCE: return Lowering{Implicit::load_fence};
    case ZYDIS_MNEMONIC_MFENCE: return Lowering{Implicit::memory_fence};
    case ZYDIS_MNEMONIC_SFENCE: return Lowering{Implicit::store_fence};
    case ZYDIS_MNEMONIC_CPUID: return Lowering{Implicit::cpu_id, true};
    case ZYDIS_MNEMONIC_RDTSC: return Lowering{Implicit::read_timestamp, true};
    case ZYDIS_MNEMONIC_CBW: return Lowering{Implicit::cbw};
    case ZYDIS_MNEMONIC_CWDE: return Lowering{Implicit::cwde};
    case ZYDIS_MNEMONIC_CWD: return Lowering{Implicit::cwd};
    case ZYDIS_MNEMONIC_CDQ: return Lowering{Implicit::cdq};
    case ZYDIS_MNEMONIC_LAHF: return Lowering{Implicit::lahf};
    case ZYDIS_MNEMONIC_SAHF: return Lowering{Implicit::sahf};
    case ZYDIS_MNEMONIC_CLD: return Lowering{Implicit::clear_direction};
    case ZYDIS_MNEMONIC_STD: return Lowering{Implicit::set_direction};
    case ZYDIS_MNEMONIC_CLC: return Lowering{Implicit::clear_carry};
    case ZYDIS_MNEMONIC_STC: return Lowering{Implicit::set_carry};
    case ZYDIS_MNEMONIC_CMC: return Lowering{Implicit::complement_carry};
    case ZYDIS_MNEMONIC_PUSHF: return Lowering{Implicit::push_flags16};
    case ZYDIS_MNEMONIC_PUSHFD:
        if (decoded.operand_width!=32) throw std::runtime_error("unsupported PUSHFD width");
        return Lowering{Implicit::push_flags32};
    case ZYDIS_MNEMONIC_POPF: return Lowering{Implicit::pop_flags16};
    case ZYDIS_MNEMONIC_POPFD:
        if (decoded.operand_width!=32) throw std::runtime_error("unsupported POPFD width");
        return Lowering{Implicit::pop_flags32};
    case ZYDIS_MNEMONIC_PUSHAD: return Lowering{Implicit::push_all};
    case ZYDIS_MNEMONIC_POPAD: return Lowering{Implicit::pop_all};
    case ZYDIS_MNEMONIC_LEAVE:
        if (decoded.operand_width!=32) throw std::runtime_error("16-bit LEAVE not implemented");
        return Lowering{Implicit::leave, false, true};
    case ZYDIS_MNEMONIC_INT3: return Lowering{Trap::breakpoint, false, true};
    case ZYDIS_MNEMONIC_INT:
        if (destination.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && destination.imm.value.u==0x29)
            return Lowering{Trap::fast_fail, false, true};
        return std::nullopt;
    case ZYDIS_MNEMONIC_IN:
    case ZYDIS_MNEMONIC_OUT:
        return Lowering{Trap::privileged_port_io, false, true};
    case ZYDIS_MNEMONIC_MOV:
        if (decoded.opcode_map!=ZYDIS_OPCODE_MAP_DEFAULT || decoded.opcode!=0x8c)
            return std::nullopt;
        if (source.type!=ZYDIS_OPERAND_TYPE_REGISTER || source.reg.value<ZYDIS_REGISTER_ES ||
            source.reg.value>ZYDIS_REGISTER_GS)
            throw std::runtime_error("unsupported segment selector");
        return Lowering{SelectorStore{lift_operands::lower_write(instruction,destination),
                       static_cast<Selector>(source.reg.value-ZYDIS_REGISTER_ES)}, true};
    case ZYDIS_MNEMONIC_FXSAVE:
        if (destination.type!=ZYDIS_OPERAND_TYPE_MEMORY || destination.size!=4096)
            throw std::runtime_error("unsupported FXSAVE form");
        return Lowering{SaveFloatingState{lift_operands::lower_address(instruction,destination)}};
    case ZYDIS_MNEMONIC_CRC32:
        if (destination.type!=ZYDIS_OPERAND_TYPE_REGISTER || destination.size!=32 ||
            (source.type!=ZYDIS_OPERAND_TYPE_REGISTER && source.type!=ZYDIS_OPERAND_TYPE_MEMORY) ||
            (source.size!=8 && source.size!=16 && source.size!=32))
            throw std::runtime_error("unsupported CRC32 form");
        return Lowering{UpdateCrc{
            std::get<x86_operands::Register>(lift_operands::lower_write(instruction,destination)),
            lift_operands::lower_read(instruction,source),source.size}};
    case ZYDIS_MNEMONIC_XLAT: {
        auto segment=TableSegment::flat;
        for (const auto& operand : std::span(instruction.operands).first(decoded.operand_count)) {
            if (operand.type!=ZYDIS_OPERAND_TYPE_MEMORY) continue;
            if (operand.mem.segment==ZYDIS_REGISTER_FS) segment=TableSegment::fs;
            if (operand.mem.segment==ZYDIS_REGISTER_GS) segment=TableSegment::gs;
        }
        return Lowering{TranslateByte{decoded.address_width==16, segment}, false, true};
    }
    default: return std::nullopt;
    }
}

} // namespace

std::optional<Lowering> lower(const Instruction& instruction) {
    auto result=lower_operation(instruction);
    if (result && (instruction.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)) {
        result->may_fault=true;
        result->memory_guard=true;
    }
    return result;
}

std::string render(const Lowering& lowering) {
    auto code=std::visit([](const auto& operation) { return render_operation(operation); },
                         lowering.operation);
    if (lowering.memory_guard) code="{auto memory_guard=m.lock();"+code+"}";
    return code;
}

} // namespace wr::lift_scalar_misc
