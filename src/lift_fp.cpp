#include "lift_fp.hpp"
#include "lift_operands.hpp"
#include <stdexcept>

namespace wr::lift_fp {
namespace {

using lift_operands::address;
using lift_operands::number;
using lift_operands::read;
using lift_operands::write;

std::string fp_native_name(const Instruction& i) {
    const auto modrm=i.bytes.at(i.decoded.raw.modrm.offset);
    return "wr_x87_"+std::to_string(i.decoded.opcode)+(modrm>=0xc0?"_r"+std::to_string(modrm):"_m"+std::to_string((modrm>>3)&7u));
}

std::optional<std::string> try_translate_fast_x87(const Instruction& i,const std::string& name,bool& may_fault) {
    auto st_idx=[](const ZydisDecodedOperand& op)->std::optional<unsigned> {
        if(op.type==ZYDIS_OPERAND_TYPE_REGISTER && op.reg.value>=ZYDIS_REGISTER_ST0 && op.reg.value<=ZYDIS_REGISTER_ST7)
            return unsigned(op.reg.value-ZYDIS_REGISTER_ST0);
        return std::nullopt;
    };
    const unsigned nops=i.decoded.operand_count_visible;
    const auto& op0=i.operands[0];
    const auto& op1=i.operands[1];
    if(name=="fldz" || name=="fld1") {
        const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
        may_fault=true;
        return "wr::f87_push_constant(s,cpu_out,"+fp_native_name(i)+","+std::to_string(opcode)+
            ","+(name=="fld1"?"true":"false")+");";
    }
    if(name=="fsqrt") {
        const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
        may_fault=true;
        return "wr::f87_square_root(s,cpu_out,"+fp_native_name(i)+","+std::to_string(opcode)+");";
    }
    if(name=="fnstsw" && nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_REGISTER && op0.reg.value==ZYDIS_REGISTER_AX)
        return "wr::set_reg(s,0,cpu_out.fp.get16(2),16,0);";
    const bool floating_load=name=="fld";
    const bool integer_load=name=="fild";
    const bool floating_store=name=="fst" || name=="fstp";
    const bool integer_store=name=="fist" || name=="fistp";
    if((floating_load || integer_load || floating_store || integer_store) &&
       nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY) {
        const char* format=nullptr;
        if(floating_load || floating_store) {
            if(op0.size==32)format="float32";
            if(op0.size==64)format="float64";
            if(op0.size==80)format="float80";
        } else {
            if(op0.size==16)format="int16";
            if(op0.size==32)format="int32";
            if(op0.size==64)format="int64";
        }
        if(!format)return std::nullopt;
        const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
        const bool store=floating_store || integer_store;
        may_fault=true;
        auto code="wr::"+std::string(store?"f87_store_memory":"f87_load_memory")+
            "<wr::X87MemoryFormat::"+format+">(s,cpu_out,m,"+fp_native_name(i)+","+
            std::to_string(opcode)+","+address(i,op0);
        if(store)code+=name.back()=='p'?",true":",false";
        return code+");";
    }
    const bool integer_compare=name=="fcomi" || name=="fcomip" || name=="fucomi" || name=="fucomip";
    const bool stack_compare=name=="fcom" || name=="fcomp" || name=="fucom" || name=="fucomp";
    const bool double_pop=name=="fcompp" || name=="fucompp";
    const bool integer_memory_compare=name=="ficom" || name=="ficomp";
    if(integer_compare || stack_compare || double_pop || integer_memory_compare) {
        const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
        const bool single_pop=name=="fcomp" || name=="fucomp" || name=="fcomip" || name=="fucomip" || name=="ficomp";
        if(nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            const char* format=nullptr;
            if(integer_memory_compare) {
                if(op0.size==16)format="int16";
                if(op0.size==32)format="int32";
            } else if(stack_compare) {
                if(op0.size==32)format="float32";
                if(op0.size==64)format="float64";
            }
            if(!format)return std::nullopt;
            may_fault=true;
            return "wr::f87_compare_memory<wr::X87CompareOperand::"+std::string(format)+
                ">(s,cpu_out,m,"+fp_native_name(i)+","+std::to_string(opcode)+","+address(i,op0)+
                ","+(single_pop?"true":"false")+");";
        }
        if(integer_memory_compare)return std::nullopt;

        // Register encodings specify ST(i) in ModRM. The double-pop forms
        // instead have a fixed ST(1) operand.
        const auto rhs=double_pop?1u:(opcode&7u);
        const auto pops=double_pop?2u:(single_pop?1u:0u);
        may_fault=true;
        return "wr::f87_compare_register(s,cpu_out,"+fp_native_name(i)+","+std::to_string(opcode)+
            ","+std::to_string(rhs)+","+std::to_string(pops)+","+(integer_compare?"true":"false")+");";
    }
    const char* binary=nullptr;
    if(name=="fadd" || name=="faddp" || name=="fiadd")binary="add";
    if(name=="fsub" || name=="fsubp" || name=="fisub")binary="subtract";
    if(name=="fsubr" || name=="fsubrp" || name=="fisubr")binary="reverse_subtract";
    if(name=="fmul" || name=="fmulp" || name=="fimul")binary="multiply";
    if(name=="fdiv" || name=="fdivp" || name=="fidiv")binary="divide";
    if(name=="fdivr" || name=="fdivrp" || name=="fidivr")binary="reverse_divide";
    if(!binary)return std::nullopt;

    const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
    const auto operation="wr::X87BinaryOperation::"+std::string(binary);
    if(nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY) {
        const bool integer=name.starts_with("fi");
        const char* format=nullptr;
        if(integer) {
            if(op0.size==16)format="int16";
            if(op0.size==32)format="int32";
        } else {
            if(op0.size==32)format="float32";
            if(op0.size==64)format="float64";
        }
        if(!format)return std::nullopt;
        may_fault=true;
        return "wr::f87_arithmetic_memory<wr::X87MemoryFormat::"+std::string(format)+
            ">(s,cpu_out,m,"+fp_native_name(i)+","+std::to_string(opcode)+","+address(i,op0)+","+operation+");";
    }
    if(nops>=2) {
        const auto destination=st_idx(op0), source=st_idx(op1);
        if(!destination || !source)return std::nullopt;
        may_fault=true;
        return "wr::f87_arithmetic_register(s,cpu_out,"+fp_native_name(i)+","+std::to_string(opcode)+
            ","+std::to_string(*destination)+","+std::to_string(*source)+","+operation+
            ","+(name.back()=='p'?"true":"false")+");";
    }
    return std::nullopt;
}

std::string require_full_cpu(std::string code,bool& needs_full_cpu) {
    needs_full_cpu=true;
    return code;
}

std::string translate_fp(const Instruction& i,bool fast_x87,Lowering& lowered) {
    auto& needs_full_cpu=lowered.needs_full_cpu;
    const auto name=std::string(ZydisMnemonicGetString(i.decoded.mnemonic));const auto& d=i.operands[0];
    if(fast_x87) {
        if(name=="fchs" || name=="fabs") {
            const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
            lowered.may_fault=true;
            lowered.uses_fast_x87=true;
            return "wr::f87_change_sign(s,cpu_out,"+fp_native_name(i)+","+std::to_string(opcode)+
                ","+(name=="fabs"?"true":"false")+");";
        }
        if(d.type==ZYDIS_OPERAND_TYPE_REGISTER && d.reg.value>=ZYDIS_REGISTER_ST0 &&
           d.reg.value<=ZYDIS_REGISTER_ST7) {
            const char* move=nullptr;
            if(name=="fld")move="duplicate";
            if(name=="fst")move="store";
            if(name=="fstp")move="store_pop";
            if(name=="fxch")move="exchange";
            if(move) {
                const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
                lowered.may_fault=true;
                lowered.uses_fast_x87=true;
                return "wr::f87_move_register(s,cpu_out,"+fp_native_name(i)+","+std::to_string(opcode)+
                    ","+std::to_string(opcode&7u)+
                    ",wr::X87RegisterMove::"+move+");";
            }
        }
        if(const auto fast=try_translate_fast_x87(i,name,lowered.may_fault)) {
            lowered.uses_fast_x87=true;
            return *fast;
        }
    }
    if(name=="fwait")return require_full_cpu("wr::x87_wait(s);",needs_full_cpu);
    if(name=="fnclex")return require_full_cpu("wr::x87_clear(s);",needs_full_cpu);
    if(name=="fninit")return require_full_cpu("wr::x87_init(s);",needs_full_cpu);
    if(name=="fnstsw")return write(i,d,"s.fp.get16(2)");
    if(name=="fnstcw")return write(i,d,"s.fp.get16(0)");
    needs_full_cpu=true;
    if(name=="fnsave" || name=="frstor" || name=="fnstenv" || name=="fldenv") {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit x87 environments not implemented");
        const bool restore=name=="frstor" || name=="fldenv",registers=name=="fnsave" || name=="frstor";
        return (restore?"wr::x87_wait(s);":"")+std::string("wr::x87_env(s,m,")+address(i,d)+","+(restore?"true":"false")+","+(registers?"true":"false")+");";
    }
    static const std::set<std::string> supported={
        "f2xm1","fabs","fadd","faddp","fchs","fcmovb","fcmovbe","fcmove","fcmovnb","fcmovnbe","fcmovne","fcmovnu","fcmovu",
        "fcom","fcomi","fcomip","fcomp","fcompp","fcos","fdecstp","fdiv","fdivp","fdivr","fdivrp","ffree",
        "fiadd","ficom","ficomp","fidiv","fidivr","fild","fimul","fincstp","fist","fistp","fisub","fisubr",
        "fld","fld1","fldl2e","fldl2t","fldlg2","fldln2","fldpi","fldz","fldcw","fmul","fmulp","fnop",
        "fpatan","fprem","fprem1","fptan","frndint","fscale","fsin","fsincos","fsqrt","fst","fstp","fsub","fsubp","fsubr","fsubrp",
        "ftst","fucom","fucomi","fucomip","fucomp","fucompp","fxam","fxch","fxtract","fyl2x","fyl2xp1"};
    if(!supported.contains(name) || i.decoded.opcode<0xd8 || i.decoded.opcode>0xdf)throw std::runtime_error("unsupported x87 operation");
    const auto opcode=((unsigned(i.decoded.opcode)&7u)<<8)|i.bytes.at(i.decoded.raw.modrm.offset);
    const auto native=fp_native_name(i);
    for(unsigned n=0;n<i.decoded.operand_count_visible;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_MEMORY) {
        const auto& op=i.operands[n];const bool store=(op.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE)!=0;
        return "wr::x87_memory(s,m,"+native+","+address(i,op)+","+std::to_string(op.size/8)+","+(store?"true":"false")+","+std::to_string(opcode)+","+(name=="fldcw"?"true":"false")+");";
    }
    const bool integer_flags=name=="fcomi" || name=="fucomi" || name=="fcomip" || name=="fucomip";
    return "wr::x87_execute(s,"+native+",nullptr,"+std::to_string(opcode)+",false,"+(integer_flags?"true":"false")+");";
}

unsigned sse_prefix(const Instruction& i) {
    unsigned prefix=0;
    for(unsigned n=0;n<i.decoded.raw.prefix_count;++n)if(i.decoded.raw.prefixes[n].type==ZYDIS_PREFIX_TYPE_MANDATORY)prefix=i.decoded.raw.prefixes[n].value;
    return prefix;
}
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
    const unsigned modrm=i.bytes.at(i.decoded.raw.modrm.offset);
    return "wr_sse_"+std::to_string(sse_prefix(i))+"_"+std::to_string(i.decoded.opcode)+(modrm>=0xc0?"_r"+std::to_string(modrm-0xc0):"_m"+std::to_string((modrm>>3)&7));
}
bool packed_commutative_fp(ZydisMnemonic op) {
    return op==ZYDIS_MNEMONIC_ADDPS || op==ZYDIS_MNEMONIC_MULPS ||
           op==ZYDIS_MNEMONIC_ADDPD || op==ZYDIS_MNEMONIC_MULPD;
}
std::optional<std::string> try_inline_sse(const Instruction& i,bool& needs_full_cpu) {
    if(i.decoded.opcode_map!=ZYDIS_OPCODE_MAP_0F || i.decoded.operand_count_visible<2)return {};
    const auto op=i.decoded.mnemonic;
    const auto& d=i.operands[0];
    const auto& src=i.operands[1];
    const auto is_xmm=[](const ZydisDecodedOperand& o){
        return o.type==ZYDIS_OPERAND_TYPE_REGISTER && o.reg.value>=ZYDIS_REGISTER_XMM0 && o.reg.value<=ZYDIS_REGISTER_XMM7;
    };
    const auto xmm_i=[](const ZydisDecodedOperand& o){ return std::to_string(unsigned(o.reg.value-ZYDIS_REGISTER_XMM0)); };

    // 1. 128-bit moves (MOVAPS/MOVUPS/MOVAPD/MOVUPD/MOVDQA/MOVDQU)
    if(op==ZYDIS_MNEMONIC_MOVAPS || op==ZYDIS_MNEMONIC_MOVUPS ||
       op==ZYDIS_MNEMONIC_MOVAPD || op==ZYDIS_MNEMONIC_MOVUPD ||
       op==ZYDIS_MNEMONIC_MOVDQA || op==ZYDIS_MNEMONIC_MOVDQU) {
        const unsigned align=(op==ZYDIS_MNEMONIC_MOVAPS || op==ZYDIS_MNEMONIC_MOVAPD || op==ZYDIS_MNEMONIC_MOVDQA)?16u:0u;
        if(is_xmm(d) && is_xmm(src))
            return "wr::xmm_store_si(s.fp,"+xmm_i(d)+",wr::xmm_load_si(s.fp,"+xmm_i(src)+"));";
        if(is_xmm(d) && src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==128)
            return "wr::xmm_store_si(s.fp,"+xmm_i(d)+",wr::sse_mem_load128(m,"+address(i,src)+","+std::to_string(align)+"));";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY && d.size==128 && is_xmm(src))
            return "wr::sse_mem_store128(m,"+address(i,d)+","+std::to_string(align)+",wr::xmm_load_si(s.fp,"+xmm_i(src)+"));";
        return {};
    }
    // 2. Scalar moves (MOVSS / MOVSD)
    if(op==ZYDIS_MNEMONIC_MOVSS) {
        if(is_xmm(d) && is_xmm(src))
            return "wr::xmm_store_ps(s.fp,"+xmm_i(d)+",_mm_move_ss(wr::xmm_load_ps(s.fp,"+xmm_i(d)+"),wr::xmm_load_ps(s.fp,"+xmm_i(src)+")));";
        if(is_xmm(d) && src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==32)
            return "wr::xmm_store_ps(s.fp,"+xmm_i(d)+",wr::sse_mem_load32_ps(m,"+address(i,src)+"));";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY && d.size==32 && is_xmm(src))
            return "wr::sse_mem_store32_ps(m,"+address(i,d)+",wr::xmm_load_ps(s.fp,"+xmm_i(src)+"));";
        return {};
    }
    if(op==ZYDIS_MNEMONIC_MOVSD) {
        if(is_xmm(d) && is_xmm(src))
            return "wr::xmm_store_pd(s.fp,"+xmm_i(d)+",_mm_move_sd(wr::xmm_load_pd(s.fp,"+xmm_i(d)+"),wr::xmm_load_pd(s.fp,"+xmm_i(src)+")));";
        if(is_xmm(d) && src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==64)
            return "wr::xmm_store_pd(s.fp,"+xmm_i(d)+",wr::sse_mem_load64_pd(m,"+address(i,src)+"));";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY && d.size==64 && is_xmm(src))
            return "wr::sse_mem_store64_pd(m,"+address(i,d)+",wr::xmm_load_pd(s.fp,"+xmm_i(src)+"));";
        return {};
    }
    if(!is_xmm(d))return {};
    const auto di=xmm_i(d);
    auto rhs_si=[&]()->std::optional<std::string> {
        if(is_xmm(src))return "wr::xmm_load_si(s.fp,"+xmm_i(src)+")";
        if(src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==128)return "wr::sse_mem_load128(m,"+address(i,src)+",16)";
        return {};
    };
    // 3. Non-FP-exception bitwise & integer packed SIMD ops
    const char* int_fn=nullptr;
    switch(op) {
    case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR: int_fn="_mm_xor_si128";break;
    case ZYDIS_MNEMONIC_ANDPS: case ZYDIS_MNEMONIC_ANDPD: case ZYDIS_MNEMONIC_PAND: int_fn="_mm_and_si128";break;
    case ZYDIS_MNEMONIC_ANDNPS: case ZYDIS_MNEMONIC_ANDNPD: case ZYDIS_MNEMONIC_PANDN: int_fn="_mm_andnot_si128";break;
    case ZYDIS_MNEMONIC_ORPS: case ZYDIS_MNEMONIC_ORPD: case ZYDIS_MNEMONIC_POR: int_fn="_mm_or_si128";break;
    case ZYDIS_MNEMONIC_PADDB: int_fn="_mm_add_epi8";break;
    case ZYDIS_MNEMONIC_PADDW: int_fn="_mm_add_epi16";break;
    case ZYDIS_MNEMONIC_PADDD: int_fn="_mm_add_epi32";break;
    case ZYDIS_MNEMONIC_PADDQ: int_fn="_mm_add_epi64";break;
    case ZYDIS_MNEMONIC_PSUBB: int_fn="_mm_sub_epi8";break;
    case ZYDIS_MNEMONIC_PSUBW: int_fn="_mm_sub_epi16";break;
    case ZYDIS_MNEMONIC_PSUBD: int_fn="_mm_sub_epi32";break;
    case ZYDIS_MNEMONIC_PSUBQ: int_fn="_mm_sub_epi64";break;
    case ZYDIS_MNEMONIC_PMULLW: int_fn="_mm_mullo_epi16";break;
    case ZYDIS_MNEMONIC_PMADDWD: int_fn="_mm_madd_epi16";break;
    default:break;
    }
    if(int_fn) {
        if(auto r=rhs_si())return "wr::xmm_store_si(s.fp,"+di+","+std::string(int_fn)+"(wr::xmm_load_si(s.fp,"+di+"),"+*r+"));";
        return {};
    }
    if(op==ZYDIS_MNEMONIC_UNPCKLPS || op==ZYDIS_MNEMONIC_UNPCKHPS) {
        if(auto r=rhs_si()) {
            const char* fn=op==ZYDIS_MNEMONIC_UNPCKLPS?"_mm_unpacklo_ps":"_mm_unpackhi_ps";
            return "wr::xmm_store_ps(s.fp,"+di+","+std::string(fn)+"(wr::xmm_load_ps(s.fp,"+di+"),_mm_castsi128_ps("+*r+")));";
        }
        return {};
    }
    // 4. Hot FP arithmetic ops guarded by exact inline MXCSR check/merge
    const char* ps_fn=nullptr;
    const char* ss_fn=nullptr;
    const char* pd_fn=nullptr;
    const char* sd_fn=nullptr;
    switch(op) {
    case ZYDIS_MNEMONIC_ADDPS: ps_fn="_mm_add_ps";break;
    case ZYDIS_MNEMONIC_SUBPS: ps_fn="_mm_sub_ps";break;
    case ZYDIS_MNEMONIC_MULPS: ps_fn="_mm_mul_ps";break;
    case ZYDIS_MNEMONIC_DIVPS: ps_fn="_mm_div_ps";break;
    case ZYDIS_MNEMONIC_MINPS: ps_fn="_mm_min_ps";break;
    case ZYDIS_MNEMONIC_MAXPS: ps_fn="_mm_max_ps";break;
    case ZYDIS_MNEMONIC_ADDSS: ss_fn="_mm_add_ss";break;
    case ZYDIS_MNEMONIC_SUBSS: ss_fn="_mm_sub_ss";break;
    case ZYDIS_MNEMONIC_MULSS: ss_fn="_mm_mul_ss";break;
    case ZYDIS_MNEMONIC_DIVSS: ss_fn="_mm_div_ss";break;
    case ZYDIS_MNEMONIC_MINSS: ss_fn="_mm_min_ss";break;
    case ZYDIS_MNEMONIC_MAXSS: ss_fn="_mm_max_ss";break;
    case ZYDIS_MNEMONIC_ADDPD: pd_fn="_mm_add_pd";break;
    case ZYDIS_MNEMONIC_SUBPD: pd_fn="_mm_sub_pd";break;
    case ZYDIS_MNEMONIC_MULPD: pd_fn="_mm_mul_pd";break;
    case ZYDIS_MNEMONIC_DIVPD: pd_fn="_mm_div_pd";break;
    case ZYDIS_MNEMONIC_ADDSD: sd_fn="_mm_add_sd";break;
    case ZYDIS_MNEMONIC_SUBSD: sd_fn="_mm_sub_sd";break;
    case ZYDIS_MNEMONIC_MULSD: sd_fn="_mm_mul_sd";break;
    case ZYDIS_MNEMONIC_DIVSD: sd_fn="_mm_div_sd";break;
    default:break;
    }
    if(packed_commutative_fp(op)) {
        const auto rhs=rhs_si();
        if(!rhs)return {};
        const bool packed_double=pd_fn!=nullptr;
        const std::string cast=packed_double?"_mm_castsi128_pd":"_mm_castsi128_ps";
        const std::string lane=packed_double?"std::uint64_t":"wr::U32";
        const std::string store=packed_double?"wr::xmm_store_pd":"wr::xmm_store_ps";
        const std::string fn=packed_double?pd_fn:ps_fn;
        const std::string operand=is_xmm(src)?"nullptr":"&_rhs";
        // A compiler may commute the intrinsic operands, which can change
        // the selected NaN payload. Execute the exact guest form in that case.
        return require_full_cpu("{alignas(16) __m128i _rhs="+*rhs+";const auto _lhs=wr::xmm_load_si(s.fp,"+di+");"
               "if(wr::sse_overlapping_nans<"+lane+">(_lhs,_rhs))wr::sse_execute(s,"+sse_native_name(i)+","+operand+");"
               "else wr::sse_fp_guard(s,[&]{"+store+"(s.fp,"+di+","+fn+"("+cast+"(_lhs),"+cast+"(_rhs)));});}",needs_full_cpu);
    }
    if(ps_fn) {
        if(auto r=rhs_si())
            return require_full_cpu("{const __m128 _rhs=_mm_castsi128_ps("+*r+");wr::sse_fp_guard(s,[&]{wr::xmm_store_ps(s.fp,"+di+","+std::string(ps_fn)+"(wr::xmm_load_ps(s.fp,"+di+"),_rhs));});}",needs_full_cpu);
    }
    if(ss_fn) {
        std::string r;
        if(is_xmm(src))r="wr::xmm_load_ps(s.fp,"+xmm_i(src)+")";
        else if(src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==32)r="wr::sse_mem_load32_ps(m,"+address(i,src)+")";
        if(!r.empty())
            return require_full_cpu("{const __m128 _rhs="+r+";wr::sse_fp_guard(s,[&]{wr::xmm_store_ps(s.fp,"+di+","+std::string(ss_fn)+"(wr::xmm_load_ps(s.fp,"+di+"),_rhs));});}",needs_full_cpu);
    }
    if(pd_fn) {
        if(auto r=rhs_si())
            return require_full_cpu("{const __m128d _rhs=_mm_castsi128_pd("+*r+");wr::sse_fp_guard(s,[&]{wr::xmm_store_pd(s.fp,"+di+","+std::string(pd_fn)+"(wr::xmm_load_pd(s.fp,"+di+"),_rhs));});}",needs_full_cpu);
    }
    if(sd_fn) {
        std::string r;
        if(is_xmm(src))r="wr::xmm_load_pd(s.fp,"+xmm_i(src)+")";
        else if(src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==64)r="wr::sse_mem_load64_pd(m,"+address(i,src)+")";
        if(!r.empty())
            return require_full_cpu("{const __m128d _rhs="+r+";wr::sse_fp_guard(s,[&]{wr::xmm_store_pd(s.fp,"+di+","+std::string(sd_fn)+"(wr::xmm_load_pd(s.fp,"+di+"),_rhs));});}",needs_full_cpu);
    }
    return {};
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
        const auto prefix=sse_prefix(i);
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
    if(op==ZYDIS_MNEMONIC_SHUFPS && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto& destination=i.operands[0];
        const auto& source=i.operands[1];
        const auto dst=std::to_string(unsigned(destination.reg.value-ZYDIS_REGISTER_XMM0));
        const auto control=number(std::uint32_t(i.operands[2].imm.value.u));
        if(source.type==ZYDIS_OPERAND_TYPE_MEMORY)
            return require_full_cpu("wr::shufps(s,m,"+dst+","+address(i,source)+","+control+");",needs_full_cpu);
        const auto src=std::to_string(unsigned(source.reg.value-ZYDIS_REGISTER_XMM0));
        return require_full_cpu("wr::shufps(s,"+dst+","+src+","+control+");",needs_full_cpu);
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
    if(auto fast=try_inline_sse(i,needs_full_cpu))return *fast;
    needs_full_cpu=true;
    static const std::set<unsigned> recipes={0x10,0x11,0x14,0x15,0x28,0x29,0x2e,0x2f,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x6610,0x6611,0x6628,0x6629,0x662e,0x662f,0x6651,0x6654,0x6655,0x6656,0x6657,0x6658,0x6659,0x665a,0x665b,0x665c,0x665d,0x665e,0x665f,0x6660,0x6661,0x6662,0x6663,0x6664,0x6665,0x6666,0x6667,0x6668,0x6669,0x666a,0x666b,0x666c,0x666d,0x666f,0x6674,0x6675,0x6676,0x667f,0x66d1,0x66d2,0x66d3,0x66d4,0x66d5,0x66d8,0x66d9,0x66da,0x66db,0x66dc,0x66dd,0x66de,0x66df,0x66e0,0x66e1,0x66e2,0x66e3,0x66e4,0x66e5,0x66e6,0x66e8,0x66e9,0x66ea,0x66eb,0x66ec,0x66ed,0x66ee,0x66ef,0x66f1,0x66f2,0x66f3,0x66f4,0x66f5,0x66f6,0x66f8,0x66f9,0x66fa,0x66fb,0x66fc,0x66fd,0x66fe,0xf210,0xf211,0xf251,0xf258,0xf259,0xf25a,0xf25c,0xf25d,0xf25e,0xf25f,0xf2e6,0xf310,0xf311,0xf351,0xf352,0xf353,0xf358,0xf359,0xf35a,0xf35b,0xf35c,0xf35d,0xf35e,0xf35f,0xf36f,0xf37f,0xf3e6};
    if(!recipes.contains((sse_prefix(i)<<8)|i.decoded.opcode))throw std::runtime_error("SIMD instruction recipe not implemented");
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
    else if (is_x87(instruction) || op == ZYDIS_MNEMONIC_FWAIT)
        lowered.code = translate_fp(instruction, fast_x87, lowered);
    else if (is_mmx(instruction))
        lowered.code = require_full_cpu(translate_mmx(instruction), lowered.needs_full_cpu);
    else if (is_sse(instruction))
        lowered.code = translate_sse(instruction, lowered);
    else
        return std::nullopt;
    return lowered;
}

std::optional<std::string> native_declaration(const Instruction& instruction, Emission emission) {
    if (is_x87(instruction)) return fp_native_name(instruction);
    if (is_mmx(instruction)) return mmx_native_name(instruction);
    if (!is_sse(instruction)) return std::nullopt;

    const auto op = instruction.decoded.mnemonic;
    if (emission == Emission::generated_project) {
        bool needs_full_cpu = false;
        if (try_inline_sse(instruction, needs_full_cpu) && !packed_commutative_fp(op))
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
