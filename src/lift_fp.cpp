#include "lift_fp.hpp"
#include "lift_operands.hpp"
#include <stdexcept>

namespace wr::lift_fp {
namespace {

using lift_operands::address;
using lift_operands::number;
using lift_operands::read;
using lift_operands::write;

std::string require_full_cpu(std::string code,bool& needs_full_cpu) {
    needs_full_cpu=true;
    return code;
}

using lift_sse_arithmetic::mandatory_prefix;

bool mmx_register(const ZydisDecodedOperand& operand) {
    return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
        operand.reg.value>=ZYDIS_REGISTER_MM0 && operand.reg.value<=ZYDIS_REGISTER_MM7;
}

bool is_mmx(const Instruction& i) {
    return i.decoded.mnemonic==ZYDIS_MNEMONIC_EMMS || i.decoded.mnemonic==ZYDIS_MNEMONIC_CVTPI2PS ||
        mmx_register(i.operands[0]) || mmx_register(i.operands[1]);
}

unsigned mmx_immediate_shift_opcode(ZydisMnemonic mnemonic) {
    switch(mnemonic) {
    case ZYDIS_MNEMONIC_PSRLW:return 0xd1;
    case ZYDIS_MNEMONIC_PSRAW:return 0xe1;
    case ZYDIS_MNEMONIC_PSLLW:return 0xf1;
    case ZYDIS_MNEMONIC_PSRLD:return 0xd2;
    case ZYDIS_MNEMONIC_PSRAD:return 0xe2;
    case ZYDIS_MNEMONIC_PSLLD:return 0xf2;
    case ZYDIS_MNEMONIC_PSRLQ:return 0xd3;
    case ZYDIS_MNEMONIC_PSLLQ:return 0xf3;
    default:return 0;
    }
}

std::string mmx_native_name(const Instruction& i) {
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_EMMS)return "wr_mmx_emms";
    const unsigned modrm=i.bytes.at(i.decoded.raw.modrm.offset);
    if(i.operands[1].type==ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        if(const auto opcode=mmx_immediate_shift_opcode(i.decoded.mnemonic))
            return "wr_mmx_"+std::to_string(opcode)+"_m"+std::to_string(modrm&7u);
    }
    // Guest memory has no cache-type model, so MOVNTQ uses the checked MOVQ store.
    const auto opcode=i.decoded.mnemonic==ZYDIS_MNEMONIC_MOVNTQ?0x7fu:i.decoded.opcode;
    const bool memory=modrm<0xc0 || opcode==0x6e || opcode==0x7e;
    return "wr_mmx_"+std::to_string(opcode)+(memory?"_m":"_r")+
        std::to_string(memory?((modrm>>3)&7u):modrm-0xc0);
}

std::string translate_mmx(const Instruction& i) {
    if(i.decoded.encoding!=ZYDIS_INSTRUCTION_ENCODING_LEGACY ||
       i.decoded.opcode_map!=ZYDIS_OPCODE_MAP_0F)
        throw std::runtime_error("unsupported MMX encoding");
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_EMMS)
        return "wr::x87_execute(s,wr_mmx_emms,nullptr,0,true);";
    const auto opcode=i.decoded.opcode;
    static const std::set<unsigned> supported={0x2a,0x2d,0x60,0x61,0x62,0x65,0x67,0x68,0x69,0x6a,0x6b,0x6e,0x6f,0x71,0x72,0x73,0x7e,0x7f,0xd1,0xd2,0xd5,0xd8,0xd9,0xdb,0xe2,0xe5,0xe7,0xeb,0xed,0xef,0xf1,0xf2,0xf9,0xfa,0xfd,0xfe};
    if(!supported.contains(opcode))throw std::runtime_error("unsupported MMX operation");
    const auto helper=mmx_native_name(i);
    const auto& dst=i.operands[0];
    const auto& src=i.operands[1];
    if(opcode==0x2a || opcode==0x2d) {
        const bool pi_to_ps=opcode==0x2a;
        const auto& xmm=pi_to_ps?dst:src;
        const bool xmm_ok=xmm.type==ZYDIS_OPERAND_TYPE_REGISTER &&
            xmm.reg.value>=ZYDIS_REGISTER_XMM0 && xmm.reg.value<=ZYDIS_REGISTER_XMM7;
        const bool memory=src.type==ZYDIS_OPERAND_TYPE_MEMORY;
        const bool destination_ok=pi_to_ps?xmm_ok:mmx_register(dst);
        const bool source_ok=memory?src.size==64:(pi_to_ps?mmx_register(src):xmm_ok);
        if(i.decoded.mnemonic!=(pi_to_ps?ZYDIS_MNEMONIC_CVTPI2PS:ZYDIS_MNEMONIC_CVTPS2PI) ||
           !destination_ok || !source_ok)
            throw std::runtime_error("unsupported MMX/SSE conversion form");
        // CVTPI2PS with a memory source does not enter MMX state. The other
        // forms check pending x87 faults before executing under guest MXCSR.
        if(memory)
            return std::string(pi_to_ps?"":"wr::x87_wait(s);")+
                "wr::sse_memory(s,m,"+helper+","+address(i,src)+",8,false,0);";
        return "wr::x87_wait(s);wr::sse_execute(s,"+helper+",nullptr);";
    }
    if((opcode==0x71 || opcode==0x72 || opcode==0x73) &&
       mmx_immediate_shift_opcode(i.decoded.mnemonic) && mmx_register(dst) &&
       src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return "wr::mmx_shift_count(s,"+helper+","+number(std::uint32_t(src.imm.value.u))+");";
    if(opcode==0x6e && src.type==ZYDIS_OPERAND_TYPE_REGISTER)
        return "wr::mmx_movd_in(s,"+helper+","+read(i,src)+");";
    if(opcode==0x7e && dst.type==ZYDIS_OPERAND_TYPE_REGISTER)
        return write(i,dst,"wr::mmx_movd_out(s,"+helper+")");
    if(src.type==ZYDIS_OPERAND_TYPE_MEMORY || dst.type==ZYDIS_OPERAND_TYPE_MEMORY) {
        const bool store=dst.type==ZYDIS_OPERAND_TYPE_MEMORY;
        const auto& memory=store?dst:src;
        const auto width=(opcode==0x60 || opcode==0x61 || opcode==0x62 || opcode==0x6e || opcode==0x7e)?32u:64u;
        if(memory.size!=width)throw std::runtime_error("unsupported MMX operand width");
        return "wr::x87_memory(s,m,"+helper+","+address(i,memory)+","+
            std::to_string(width/8)+","+(store?"true":"false")+",0,true);";
    }
    if(!mmx_register(dst) || !mmx_register(src))throw std::runtime_error("unsupported MMX operand");
    return "wr::x87_execute(s,"+helper+",nullptr,0,true);";
}

bool is_sse(const Instruction& i) {
    for(unsigned n=0;n<i.decoded.operand_count_visible;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_REGISTER && i.operands[n].reg.value>=ZYDIS_REGISTER_XMM0 && i.operands[n].reg.value<=ZYDIS_REGISTER_XMM7)return true;
    return i.decoded.mnemonic==ZYDIS_MNEMONIC_LDMXCSR || i.decoded.mnemonic==ZYDIS_MNEMONIC_STMXCSR;
}
bool is_streaming_xmm_store(ZydisMnemonic mnemonic) {
    return mnemonic==ZYDIS_MNEMONIC_MOVNTPS || mnemonic==ZYDIS_MNEMONIC_MOVNTPD
        || mnemonic==ZYDIS_MNEMONIC_MOVNTDQ;
}
bool is_scalar_conversion(ZydisMnemonic mnemonic) {
    return mnemonic == ZYDIS_MNEMONIC_CVTSI2SS || mnemonic == ZYDIS_MNEMONIC_CVTTSS2SI
        || mnemonic == ZYDIS_MNEMONIC_CVTTSD2SI;
}

bool is_inline_xmm_immediate_shift(const Instruction& i) {
    if(i.decoded.encoding!=ZYDIS_INSTRUCTION_ENCODING_LEGACY ||
       i.operands[0].type!=ZYDIS_OPERAND_TYPE_REGISTER ||
       i.operands[0].reg.value<ZYDIS_REGISTER_XMM0 ||
       i.operands[0].reg.value>ZYDIS_REGISTER_XMM7 ||
       i.operands[1].type!=ZYDIS_OPERAND_TYPE_IMMEDIATE)return false;
    switch(i.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_PSLLW:case ZYDIS_MNEMONIC_PSRLW:
    case ZYDIS_MNEMONIC_PSLLD:case ZYDIS_MNEMONIC_PSRLD:
    case ZYDIS_MNEMONIC_PSRAD:return true;
    default:return false;
    }
}

std::string translate_scalar_conversion(const Instruction& i) {
    const auto& destination=i.operands[0];
    const auto& source=i.operands[1];
    if (i.decoded.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY)
        throw std::runtime_error("only legacy scalar SSE conversions are supported");
    if (i.decoded.mnemonic == ZYDIS_MNEMONIC_CVTSI2SS) {
        const auto xmm=unsigned(destination.reg.value-ZYDIS_REGISTER_XMM0);
        return "wr::cvtsi2ss(s," + std::to_string(xmm) + "," + read(i,source) + ");";
    }
    const bool double_precision=i.decoded.mnemonic == ZYDIS_MNEMONIC_CVTTSD2SI;
    const auto size=double_precision ? 8 : 4;
    std::string value;
    if (source.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        value="wr::sse_scalar_load(m," + address(i,source) + "," + std::to_string(size) + ")";
    } else {
        const auto xmm=unsigned(source.reg.value-ZYDIS_REGISTER_XMM0);
        value=std::string(double_precision?"s.fp.get64(":"s.fp.get32(")
            + "wr::xmm_offset(" + std::to_string(xmm) + "))";
    }
    const auto reg=unsigned(destination.reg.value-ZYDIS_REGISTER_EAX);
    return "wr::cvtt_to_i32(s," + std::to_string(reg) + "," + value + ","
        + (double_precision?"true":"false") + ");";
}
std::string sse_native_name(const Instruction& i) {
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_CMPPS)return "wr_cmpps_"+std::to_string(i.operands[2].imm.value.u&7u);
    return lift_sse_arithmetic::native_name(lift_sse_arithmetic::native_encoding(i));
}

std::string translate_sse(const Instruction& i,Lowering& lowered) {
    auto& needs_full_cpu=lowered.needs_full_cpu;
    const auto op=i.decoded.mnemonic;
    if((op==ZYDIS_MNEMONIC_PSHUFB || op==ZYDIS_MNEMONIC_PMAXUD) &&
       i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto& destination=i.operands[0];
        const auto& source=i.operands[1];
        const auto xmm=[](const ZydisDecodedOperand& operand) {
            return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
                operand.reg.value>=ZYDIS_REGISTER_XMM0 && operand.reg.value<=ZYDIS_REGISTER_XMM7;
        };
        if(!xmm(destination) || source.size!=128 ||
           (!xmm(source) && source.type!=ZYDIS_OPERAND_TYPE_MEMORY))
            throw std::runtime_error("unsupported packed SIMD form");
        const auto input=xmm(source)
            ?"wr::xmm_bytes(s.fp,"+std::to_string(unsigned(source.reg.value-ZYDIS_REGISTER_XMM0))+")"
            :"wr::xmm_bytes(m,"+address(i,source)+")";
        const char* helper=op==ZYDIS_MNEMONIC_PSHUFB?"pshufb":"pmaxud";
        return "wr::"+std::string(helper)+"(s.fp,"+
            std::to_string(unsigned(destination.reg.value-ZYDIS_REGISTER_XMM0))+","+input+");";
    }
    if((op==ZYDIS_MNEMONIC_CMPPS || op==ZYDIS_MNEMONIC_MOVMSKPS) &&
       i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto& destination=i.operands[0];
        const auto& source=i.operands[1];
        if(op==ZYDIS_MNEMONIC_MOVMSKPS)
            return write(i,destination,"wr::movmskps(s.fp,"+
                         std::to_string(source.reg.value-ZYDIS_REGISTER_XMM0)+")");
        const auto arguments=sse_native_name(i)+","+std::to_string(destination.reg.value-ZYDIS_REGISTER_XMM0)+",";
        if(source.type==ZYDIS_OPERAND_TYPE_MEMORY)
            return require_full_cpu("wr::cmpps(s,m,"+arguments+address(i,source)+");",needs_full_cpu);
        return require_full_cpu("wr::cmpps(s,"+arguments+std::to_string(source.reg.value-ZYDIS_REGISTER_XMM0)+");",needs_full_cpu);
    }
    if((op==ZYDIS_MNEMONIC_MOVHLPS || op==ZYDIS_MNEMONIC_MOVLHPS) &&
       i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto dst=std::to_string(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0);
        const auto src=std::to_string(i.operands[1].reg.value-ZYDIS_REGISTER_XMM0);
        const bool high_to_low=op==ZYDIS_MNEMONIC_MOVHLPS;
        const auto dst_lane=high_to_low?"":"+8";
        const auto src_lane=high_to_low?"+8":"";
        return "s.fp.put64(wr::xmm_offset("+dst+")"+dst_lane+
            ",s.fp.get64(wr::xmm_offset("+src+")"+src_lane+"));";
    }
    if(is_inline_xmm_immediate_shift(i)) {
        const auto dst=std::to_string(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0);
        const char* helper=nullptr;
        switch(op) {
        case ZYDIS_MNEMONIC_PSLLW:helper="psllw";break;
        case ZYDIS_MNEMONIC_PSRLW:helper="psrlw";break;
        case ZYDIS_MNEMONIC_PSLLD:helper="pslld";break;
        case ZYDIS_MNEMONIC_PSRLD:helper="psrld";break;
        case ZYDIS_MNEMONIC_PSRAD:helper="psrad";break;
        default:throw std::logic_error("invalid inline XMM shift");
        }
        return "wr::"+std::string(helper)+"(s.fp,"+dst+","+
            number(std::uint32_t(i.operands[1].imm.value.u))+");";
    }
    if(is_streaming_xmm_store(op)) {
        const auto& destination=i.operands[0];
        const auto& source=i.operands[1];
        if(i.decoded.encoding!=ZYDIS_INSTRUCTION_ENCODING_LEGACY ||
           destination.type!=ZYDIS_OPERAND_TYPE_MEMORY || destination.size!=128 ||
           source.type!=ZYDIS_OPERAND_TYPE_REGISTER ||
           source.reg.value<ZYDIS_REGISTER_XMM0 || source.reg.value>ZYDIS_REGISTER_XMM7)
            throw std::runtime_error("unsupported streaming XMM store form");
        const auto xmm=unsigned(source.reg.value-ZYDIS_REGISTER_XMM0);
        return require_full_cpu("wr::stream_xmm_store(s,m,"+address(i,destination)+","+std::to_string(xmm)+");",needs_full_cpu);
    }
    if(op==ZYDIS_MNEMONIC_MOVD && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto& dst=i.operands[0];
        const auto& src=i.operands[1];
        const auto xmm=[](const ZydisDecodedOperand& operand){
            return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
                   operand.reg.value>=ZYDIS_REGISTER_XMM0 && operand.reg.value<=ZYDIS_REGISTER_XMM7;
        };
        if(xmm(dst) && src.size==32)
            return require_full_cpu("wr::sse_movq_to_xmm(s,"+std::to_string(dst.reg.value-ZYDIS_REGISTER_XMM0)+","+read(i,src)+");",needs_full_cpu);
        if(xmm(src) && dst.size==32)
            return write(i,dst,"s.fp.get32(wr::xmm_offset("+std::to_string(src.reg.value-ZYDIS_REGISTER_XMM0)+"))");
        throw std::runtime_error("unsupported SSE2 MOVD form");
    }
    if(op==ZYDIS_MNEMONIC_PSHUFD && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto dst=std::to_string(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0);
        const auto& src=i.operands[1];
        const auto control=number(std::uint32_t(i.operands[2].imm.value.u));
        if(src.type==ZYDIS_OPERAND_TYPE_MEMORY)
            return require_full_cpu("wr::pshufd(s,m,"+address(i,src)+","+dst+","+control+");",needs_full_cpu);
        return require_full_cpu("wr::pshufd(s,"+dst+","+std::to_string(src.reg.value-ZYDIS_REGISTER_XMM0)+","+control+");",needs_full_cpu);
    }
    if(op==ZYDIS_MNEMONIC_MOVQ && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto prefix=mandatory_prefix(i);
        const auto& destination=i.operands[0];const auto& source=i.operands[1];
        const auto xmm=[](const ZydisDecodedOperand& operand){return unsigned(operand.reg.value-ZYDIS_REGISTER_XMM0);};
        const auto is_xmm=[](const ZydisDecodedOperand& operand){return operand.type==ZYDIS_OPERAND_TYPE_REGISTER && operand.reg.value>=ZYDIS_REGISTER_XMM0 && operand.reg.value<=ZYDIS_REGISTER_XMM7;};
        if(prefix==0xf3 && i.decoded.opcode==0x7e && is_xmm(destination) && source.size==64) {
            const auto value=source.type==ZYDIS_OPERAND_TYPE_MEMORY?"wr::sse_scalar_load(m,"+address(i,source)+",8)":is_xmm(source)?"s.fp.get64(wr::xmm_offset("+std::to_string(xmm(source))+"))":std::string{};
            if(!value.empty())return require_full_cpu("wr::sse_movq_to_xmm(s,"+std::to_string(xmm(destination))+","+value+");",needs_full_cpu);
        }
        if(prefix==0x66 && i.decoded.opcode==0xd6 && is_xmm(source)) {
            const auto value="s.fp.get64(wr::xmm_offset("+std::to_string(xmm(source))+"))";
            if(destination.type==ZYDIS_OPERAND_TYPE_MEMORY && destination.size==64)return require_full_cpu("wr::sse_movq_to_memory(m,"+address(i,destination)+","+value+");",needs_full_cpu);
            if(is_xmm(destination))return require_full_cpu("wr::sse_movq_to_xmm(s,"+std::to_string(xmm(destination))+","+value+");",needs_full_cpu);
        }
        throw std::runtime_error("unsupported SSE2 MOVQ form");
    }
    if(op==ZYDIS_MNEMONIC_MOVLPD || op==ZYDIS_MNEMONIC_MOVHPD ||
       op==ZYDIS_MNEMONIC_MOVLPS || op==ZYDIS_MNEMONIC_MOVHPS) {
        const auto& destination=i.operands[0];
        const auto& source=i.operands[1];
        const auto is_xmm=[](const ZydisDecodedOperand& operand){
            return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
                operand.reg.value>=ZYDIS_REGISTER_XMM0 && operand.reg.value<=ZYDIS_REGISTER_XMM7;
        };
        const auto is_m64=[](const ZydisDecodedOperand& operand){
            return operand.type==ZYDIS_OPERAND_TYPE_MEMORY && operand.size==64;
        };
        const auto lane=(op==ZYDIS_MNEMONIC_MOVHPD || op==ZYDIS_MNEMONIC_MOVHPS)?8u:0u;
        if(i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
            if(is_xmm(destination) && is_m64(source)) {
                const auto reg=std::to_string(unsigned(destination.reg.value-ZYDIS_REGISTER_XMM0));
                return "s.fp.put64(wr::xmm_offset("+reg+")+"+std::to_string(lane)+
                    ",wr::sse_scalar_load(m,"+address(i,source)+",8));";
            }
            if(is_m64(destination) && is_xmm(source)) {
                const auto reg=std::to_string(unsigned(source.reg.value-ZYDIS_REGISTER_XMM0));
                return require_full_cpu("wr::sse_store_xmm_half(s,m,"+address(i,destination)+","+reg+","+
                    std::to_string(lane)+");",needs_full_cpu);
            }
        }
        throw std::runtime_error("unsupported SSE packed half move form");
    }
    if (auto arithmetic = lift_sse_arithmetic::lower(i)) {
        needs_full_cpu = lift_sse_arithmetic::needs_full_cpu(*arithmetic);
        lowered.sse_arithmetic = std::move(arithmetic);
        return {};
    }
    if(op==ZYDIS_MNEMONIC_CMPSS && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        lowered.may_fault=true;
        const auto dst=std::to_string(unsigned(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0));
        const auto imm=std::to_string(unsigned(i.operands[2].imm.value.u&7u));
        const auto& src=i.operands[1];
        const auto sexpr=(src.type==ZYDIS_OPERAND_TYPE_MEMORY)
            ?("wr::sse_mem_load32_ps(m,"+address(i,src)+")")
            :("wr::xmm_load_ps(s.fp,"+std::to_string(unsigned(src.reg.value-ZYDIS_REGISTER_XMM0))+")");
        return "wr::cmpss_op(s,"+dst+","+sexpr+","+imm+");";
    }
    if(op==ZYDIS_MNEMONIC_HADDPS && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        lowered.may_fault=true;
        const auto dst=std::to_string(unsigned(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0));
        const auto& src=i.operands[1];
        const auto sexpr=(src.type==ZYDIS_OPERAND_TYPE_MEMORY)
            ?("_mm_castsi128_ps(wr::sse_mem_load128(m,"+address(i,src)+",16))")
            :("wr::xmm_load_ps(s.fp,"+std::to_string(unsigned(src.reg.value-ZYDIS_REGISTER_XMM0))+")");
        return "wr::haddps_op(s,"+dst+","+sexpr+");";
    }
    if(op==ZYDIS_MNEMONIC_STMXCSR)return write(i,i.operands[0],"s.fp.get32(24)");
    if(op==ZYDIS_MNEMONIC_LDMXCSR)return "{auto value="+read(i,i.operands[0])+";if(value&0xffff0000u)throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,\"reserved MXCSR bits\");s.fp.put32(24,value);}";
    if(i.decoded.opcode_map!=ZYDIS_OPCODE_MAP_0F)throw std::runtime_error("SIMD opcode map not supported");
    if (auto move = lift_sse_move::lower(i)) {
        lowered.sse_move = std::move(move);
        return {};
    }
    needs_full_cpu=true;
    static const std::set<unsigned> recipes={0x10,0x11,0x14,0x15,0x28,0x29,0x2e,0x2f,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x6610,0x6611,0x6628,0x6629,0x662e,0x662f,0x6651,0x6654,0x6655,0x6656,0x6657,0x6658,0x6659,0x665a,0x665b,0x665c,0x665d,0x665e,0x665f,0x6660,0x6661,0x6662,0x6663,0x6664,0x6665,0x6666,0x6667,0x6668,0x6669,0x666a,0x666b,0x666c,0x666d,0x666f,0x6674,0x6675,0x6676,0x667f,0x66d1,0x66d2,0x66d3,0x66d4,0x66d5,0x66d8,0x66d9,0x66da,0x66db,0x66dc,0x66dd,0x66de,0x66df,0x66e0,0x66e1,0x66e2,0x66e3,0x66e4,0x66e5,0x66e6,0x66e8,0x66e9,0x66ea,0x66eb,0x66ec,0x66ed,0x66ee,0x66ef,0x66f1,0x66f2,0x66f3,0x66f4,0x66f5,0x66f6,0x66f8,0x66f9,0x66fa,0x66fb,0x66fc,0x66fd,0x66fe,0xf210,0xf211,0xf251,0xf258,0xf259,0xf25a,0xf25c,0xf25d,0xf25e,0xf25f,0xf2e6,0xf310,0xf311,0xf351,0xf352,0xf353,0xf358,0xf359,0xf35a,0xf35b,0xf35c,0xf35d,0xf35e,0xf35f,0xf36f,0xf37f,0xf3e6};
    if(!recipes.contains((mandatory_prefix(i)<<8)|i.decoded.opcode))throw std::runtime_error("SIMD instruction recipe not implemented");
    bool integer_flags=false;const auto name=std::string(ZydisMnemonicGetString(op));
    integer_flags=name=="comiss" || name=="comisd" || name=="ucomiss" || name=="ucomisd";
    for(unsigned n=0;n<i.decoded.operand_count_visible;++n) {
        const auto& operand=i.operands[n];
        if(operand.type==ZYDIS_OPERAND_TYPE_REGISTER && (operand.reg.value<ZYDIS_REGISTER_XMM0 || operand.reg.value>ZYDIS_REGISTER_XMM7))throw std::runtime_error("SSE/GPR transfer not implemented");
        if(operand.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)throw std::runtime_error("SIMD immediate not implemented");
    }
    for(unsigned n=0;n<i.decoded.operand_count_visible;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_MEMORY) {
        const auto& operand=i.operands[n];const bool store=(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE)!=0;
        const unsigned align=operand.size==128 && name!="movups" && name!="movupd" && name!="movdqu"?16u:0u;
        return "wr::sse_memory(s,m,"+sse_native_name(i)+","+address(i,operand)+","+std::to_string(operand.size/8)+","+(store?"true":"false")+","+std::to_string(align)+","+(integer_flags?"true":"false")+");";
    }
    return "wr::sse_execute(s,"+sse_native_name(i)+",nullptr,"+(integer_flags?"true":"false")+");";
}
bool is_x87(const Instruction& instruction) {
    return instruction.decoded.opcode_map == ZYDIS_OPCODE_MAP_DEFAULT &&
           instruction.decoded.opcode >= 0xd8 && instruction.decoded.opcode <= 0xdf;
}

} // namespace

std::optional<Lowering> lower(const Instruction& instruction, bool fast_x87) {
    Lowering lowered;
    const auto op = instruction.decoded.mnemonic;
    if (is_scalar_conversion(op))
        lowered.code = require_full_cpu(translate_scalar_conversion(instruction), lowered.needs_full_cpu);
    else if (is_x87(instruction) || op == ZYDIS_MNEMONIC_FWAIT) {
        auto x87 = lift_x87::lower(instruction, fast_x87);
        lowered.needs_full_cpu = x87.needs_full_cpu;
        lowered.may_fault = x87.may_fault;
        lowered.uses_fast_x87 = x87.uses_fast_x87;
        lowered.x87 = std::move(x87.operation);
    }
    else if (is_mmx(instruction))
        lowered.code = require_full_cpu(translate_mmx(instruction), lowered.needs_full_cpu);
    else if (is_sse(instruction))
        lowered.code = translate_sse(instruction, lowered);
    else
        return std::nullopt;
    return lowered;
}

std::optional<std::string> native_declaration(const Instruction& instruction, Emission emission) {
    if (is_x87(instruction)) return lift_x87::native_declaration(instruction);
    if (is_mmx(instruction)) return mmx_native_name(instruction);
    if (!is_sse(instruction)) return std::nullopt;

    const auto op = instruction.decoded.mnemonic;
    if (emission == Emission::generated_project) {
        if (lift_sse_move::lower(instruction)) return std::nullopt;
        if (const auto arithmetic = lift_sse_arithmetic::lower(instruction);
            arithmetic && lift_sse_arithmetic::omit_generated_native_declaration(*arithmetic))
            return std::nullopt;
        if (op == ZYDIS_MNEMONIC_CMPSS || op == ZYDIS_MNEMONIC_HADDPS)
            return std::nullopt;
    }

    if (is_scalar_conversion(op) || is_streaming_xmm_store(op) ||
        op == ZYDIS_MNEMONIC_MOVMSKPS || op == ZYDIS_MNEMONIC_MOVHLPS ||
        op == ZYDIS_MNEMONIC_MOVLHPS || is_inline_xmm_immediate_shift(instruction) ||
        op == ZYDIS_MNEMONIC_LDMXCSR || op == ZYDIS_MNEMONIC_STMXCSR)
        return std::nullopt;
    return sse_native_name(instruction);
}

} // namespace wr::lift_fp
