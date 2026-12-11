#include "win2win/core.hpp"
#include "win2win/hash.hpp"
#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <tuple>

namespace wr {
namespace {
struct Register { unsigned index,width,shift; };
Register reginfo(ZydisRegister r) {
    switch(r) {
#define R(name,idx,w,s) case ZYDIS_REGISTER_##name:return {idx,w,s};
    R(EAX,0,32,0) R(ECX,1,32,0) R(EDX,2,32,0) R(EBX,3,32,0) R(ESP,4,32,0) R(EBP,5,32,0) R(ESI,6,32,0) R(EDI,7,32,0)
    R(AX,0,16,0) R(CX,1,16,0) R(DX,2,16,0) R(BX,3,16,0) R(SP,4,16,0) R(BP,5,16,0) R(SI,6,16,0) R(DI,7,16,0)
    R(AL,0,8,0) R(CL,1,8,0) R(DL,2,8,0) R(BL,3,8,0) R(AH,0,8,8) R(CH,1,8,8) R(DH,2,8,8) R(BH,3,8,8)
#undef R
    default:throw std::runtime_error("unsupported register");
    }
}
std::string number(std::uint32_t v){return hex(v)+"u";}
std::string readreg(ZydisRegister r,const std::string& state="s") {
    const auto x=reginfo(r);return "wr::reg("+state+","+std::to_string(x.index)+","+std::to_string(x.width)+","+std::to_string(x.shift)+")";
}
std::string address(const Instruction& i,const ZydisDecodedOperand& op,bool lea=false,const std::string& state="s") {
    if(op.type!=ZYDIS_OPERAND_TYPE_MEMORY)throw std::runtime_error("expected memory operand");
    if(i.decoded.address_width!=16 && i.decoded.address_width!=32)throw std::runtime_error("unsupported address width");
    std::string e=number(std::uint32_t(op.mem.disp.value));
    if(op.mem.base!=ZYDIS_REGISTER_NONE)e+="+"+readreg(op.mem.base,state);
    if(op.mem.index!=ZYDIS_REGISTER_NONE)e+="+"+readreg(op.mem.index,state)+"*"+std::to_string(op.mem.scale)+"u";
    auto result="(("+e+")&"+(i.decoded.address_width==16?"0xffffu":"0xffffffffu")+")";
    if(!lea && (op.mem.segment==ZYDIS_REGISTER_FS || op.mem.segment==ZYDIS_REGISTER_GS))
        result="wr::segment_address("+state+","+result+","+(op.mem.segment==ZYDIS_REGISTER_FS?"1":"2")+")";
    return result;
}
std::string read(const Instruction& i,const ZydisDecodedOperand& op) {
    switch(op.type) {
    case ZYDIS_OPERAND_TYPE_REGISTER:return readreg(op.reg.value);
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:if(op.imm.is_relative)throw std::runtime_error("relative immediate used as data");return number(std::uint32_t(op.imm.value.u));
    case ZYDIS_OPERAND_TYPE_MEMORY:
        if(op.size!=8 && op.size!=16 && op.size!=32)throw std::runtime_error("unsupported memory operand width");
        return "fm.load("+address(i,op)+","+std::to_string(op.size)+")";
    default:throw std::runtime_error("unsupported operand");
    }
}
std::string write(const Instruction& i,const ZydisDecodedOperand& op,const std::string& v,const std::string& state="s") {
    if(op.type==ZYDIS_OPERAND_TYPE_REGISTER) {
        const auto x=reginfo(op.reg.value);
        return "wr::set_reg("+state+","+std::to_string(x.index)+","+v+","+std::to_string(x.width)+","+std::to_string(x.shift)+");";
    }
    if(op.type==ZYDIS_OPERAND_TYPE_MEMORY && (op.size==8 || op.size==16 || op.size==32))return "fm.store("+address(i,op,false,state)+","+v+","+std::to_string(op.size)+");";
    throw std::runtime_error("unsupported destination");
}
std::string fp_native_name(const Instruction& i) {
    const auto modrm=i.bytes.at(i.decoded.raw.modrm.offset);
    return "wr_x87_"+std::to_string(i.decoded.opcode)+(modrm>=0xc0?"_r"+std::to_string(modrm):"_m"+std::to_string((modrm>>3)&7u));
}

std::optional<std::string> try_translate_fast_x87(const Instruction& i,const std::string& name) {
    auto st_idx=[](const ZydisDecodedOperand& op)->std::optional<unsigned> {
        if(op.type==ZYDIS_OPERAND_TYPE_REGISTER && op.reg.value>=ZYDIS_REGISTER_ST0 && op.reg.value<=ZYDIS_REGISTER_ST7)
            return unsigned(op.reg.value-ZYDIS_REGISTER_ST0);
        return std::nullopt;
    };
    const unsigned nops=i.decoded.operand_count_visible;
    const auto& op0=i.operands[0];
    const auto& op1=i.operands[1];
    if(name=="fldz")return "wr::f87_push(cpu_out.fp,0.0);";
    if(name=="fld1")return "wr::f87_push(cpu_out.fp,1.0);";
    if(name=="fchs")return "wr::f87_set(cpu_out.fp,0u,-wr::f87_get(cpu_out.fp,0u));";
    if(name=="fabs")return "wr::f87_set(cpu_out.fp,0u,std::fabs(wr::f87_get(cpu_out.fp,0u)));";
    if(name=="fsqrt")return "wr::f87_set(cpu_out.fp,0u,std::sqrt(wr::f87_get(cpu_out.fp,0u)));";
    if(name=="fnop")return "";
    if(name=="fnstsw" && nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_REGISTER && op0.reg.value==ZYDIS_REGISTER_AX)
        return "wr::set_reg(s,0,cpu_out.fp.get16(2),16,0);";
    if(name=="fxch") {
        unsigned idx=1u;
        if(nops>=1) { if(const auto k=st_idx(op0))idx=*k; else return std::nullopt; }
        return "wr::f87_xchg(cpu_out.fp,"+std::to_string(idx)+"u);";
    }
    if(name=="fld" && nops>=1) {
        if(op0.type==ZYDIS_OPERAND_TYPE_MEMORY && (op0.size==32 || op0.size==64)) {
            return "wr::f87_push(cpu_out.fp,wr::f87_load_f"+std::to_string(op0.size)+"(fm,"+address(i,op0)+"));";
        }
        if(const auto k=st_idx(op0))
            return "wr::f87_push(cpu_out.fp,wr::f87_get(cpu_out.fp,"+std::to_string(*k)+"u));";
        return std::nullopt;
    }
    if(name=="fild" && nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY && op0.size==32) {
        return "wr::f87_push(cpu_out.fp,double(std::int32_t(fm.load("+address(i,op0)+",32))));";
    }
    if((name=="fst" || name=="fstp") && nops>=1) {
        const std::string pop=(name=="fstp")?"wr::f87_pop(cpu_out.fp);":"";
        if(op0.type==ZYDIS_OPERAND_TYPE_MEMORY && (op0.size==32 || op0.size==64)) {
            return "wr::f87_store_f"+std::to_string(op0.size)+"(fm,"+address(i,op0)+",wr::f87_get(cpu_out.fp,0u));"+pop;
        }
        if(const auto k=st_idx(op0))
            return "wr::f87_set(cpu_out.fp,"+std::to_string(*k)+"u,wr::f87_get(cpu_out.fp,0u));"+pop;
        return std::nullopt;
    }
    if((name=="fist" || name=="fistp") && nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY && op0.size==32) {
        const std::string pop=(name=="fistp")?"wr::f87_pop(cpu_out.fp);":"";
        return "fm.store("+address(i,op0)+",wr::U32(wr::f87_round_i32(cpu_out.fp,wr::f87_get(cpu_out.fp,0u))),32);"+pop;
    }
    if(name=="fcomi" || name=="fcomip" || name=="fucomi" || name=="fucomip") {
        unsigned rhs=1u;
        if(nops>=2) { if(const auto k=st_idx(op1))rhs=*k; else return std::nullopt; }
        else if(nops==1) { if(const auto k=st_idx(op0))rhs=*k; else return std::nullopt; }
        const std::string pop=(name=="fcomip" || name=="fucomip")?"wr::f87_pop(cpu_out.fp);":"";
        return "wr::f87_comi(s,wr::f87_get(cpu_out.fp,0u),wr::f87_get(cpu_out.fp,"+std::to_string(rhs)+"u));"+pop;
    }
    if(name=="fcompp" || name=="fucompp") {
        return "wr::f87_com_fsw(cpu_out.fp,wr::f87_get(cpu_out.fp,0u),wr::f87_get(cpu_out.fp,1u));wr::f87_pop(cpu_out.fp);wr::f87_pop(cpu_out.fp);";
    }
    if(name=="fcom" || name=="fcomp" || name=="fucom" || name=="fucomp") {
        const std::string pop=(name=="fcomp" || name=="fucomp")?"wr::f87_pop(cpu_out.fp);":"";
        if(nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY && (op0.size==32 || op0.size==64)) {
            return "wr::f87_com_fsw(cpu_out.fp,wr::f87_get(cpu_out.fp,0u),wr::f87_load_f"+std::to_string(op0.size)+"(fm,"+address(i,op0)+"));"+pop;
        }
        unsigned rhs=1u;
        if(nops>=1) { if(const auto k=st_idx(op0))rhs=*k; else return std::nullopt; }
        return "wr::f87_com_fsw(cpu_out.fp,wr::f87_get(cpu_out.fp,0u),wr::f87_get(cpu_out.fp,"+std::to_string(rhs)+"u));"+pop;
    }
    // Binary arithmetic: fadd/faddp, fsub/fsubp/fsubr/fsubrp, fmul/fmulp, fdiv/fdivp/fdivr/fdivrp
    const bool is_add=(name=="fadd" || name=="faddp");
    const bool is_sub=(name=="fsub" || name=="fsubp");
    const bool is_subr=(name=="fsubr" || name=="fsubrp");
    const bool is_mul=(name=="fmul" || name=="fmulp");
    const bool is_div=(name=="fdiv" || name=="fdivp");
    const bool is_divr=(name=="fdivr" || name=="fdivrp");
    if(is_add || is_sub || is_subr || is_mul || is_div || is_divr) {
        const bool do_pop=(name.back()=='p');
        const char* op_ch=(is_add?"+":(is_mul?"*":((is_sub||is_subr)?"-":"/")));
        const bool rev=(is_subr || is_divr);
        if(nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_MEMORY && (op0.size==32 || op0.size==64)) {
            const std::string rhs="wr::f87_load_f"+std::to_string(op0.size)+"(fm,"+address(i,op0)+")";
            const std::string expr=rev?(rhs+op_ch+"wr::f87_get(cpu_out.fp,0u)"):("wr::f87_get(cpu_out.fp,0u)"+std::string(op_ch)+rhs);
            return "wr::f87_set(cpu_out.fp,0u,"+expr+");";
        }
        if(nops>=2) {
            const auto d_i=st_idx(op0), s_i=st_idx(op1);
            if(!d_i || !s_i)return std::nullopt;
            const std::string a="wr::f87_get(cpu_out.fp,"+std::to_string(*d_i)+"u)";
            const std::string b="wr::f87_get(cpu_out.fp,"+std::to_string(*s_i)+"u)";
            const std::string expr=rev?(b+op_ch+a):(a+op_ch+b);
            return "wr::f87_set(cpu_out.fp,"+std::to_string(*d_i)+"u,"+expr+");"+(do_pop?"wr::f87_pop(cpu_out.fp);":"");
        }
    }
    return std::nullopt;
}

std::string translate_fp(const Instruction& i,bool fast_x87) {
    const auto name=std::string(ZydisMnemonicGetString(i.decoded.mnemonic));const auto& d=i.operands[0];
    if(fast_x87) {
        if(const auto fast=try_translate_fast_x87(i,name))return *fast;
    }
    if(name=="fwait")return "wr::x87_wait(s);";
    if(name=="fnclex")return "wr::x87_clear(s);";
    if(name=="fninit")return "wr::x87_init(s);";
    if(name=="fnstsw")return write(i,d,"s.fp.get16(2)");
    if(name=="fnstcw")return write(i,d,"s.fp.get16(0)");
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
std::optional<std::string> try_inline_sse(const Instruction& i) {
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
        return "{alignas(16) __m128i _rhs="+*rhs+";const auto _lhs=wr::xmm_load_si(s.fp,"+di+");"
               "if(wr::sse_overlapping_nans<"+lane+">(_lhs,_rhs))wr::sse_execute(s,"+sse_native_name(i)+","+operand+");"
               "else wr::sse_fp_guard(s,[&]{"+store+"(s.fp,"+di+","+fn+"("+cast+"(_lhs),"+cast+"(_rhs)));});}";
    }
    if(ps_fn) {
        if(auto r=rhs_si())
            return "{const __m128 _rhs=_mm_castsi128_ps("+*r+");wr::sse_fp_guard(s,[&]{wr::xmm_store_ps(s.fp,"+di+","+std::string(ps_fn)+"(wr::xmm_load_ps(s.fp,"+di+"),_rhs));});}";
    }
    if(ss_fn) {
        std::string r;
        if(is_xmm(src))r="wr::xmm_load_ps(s.fp,"+xmm_i(src)+")";
        else if(src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==32)r="wr::sse_mem_load32_ps(m,"+address(i,src)+")";
        if(!r.empty())
            return "{const __m128 _rhs="+r+";wr::sse_fp_guard(s,[&]{wr::xmm_store_ps(s.fp,"+di+","+std::string(ss_fn)+"(wr::xmm_load_ps(s.fp,"+di+"),_rhs));});}";
    }
    if(pd_fn) {
        if(auto r=rhs_si())
            return "{const __m128d _rhs=_mm_castsi128_pd("+*r+");wr::sse_fp_guard(s,[&]{wr::xmm_store_pd(s.fp,"+di+","+std::string(pd_fn)+"(wr::xmm_load_pd(s.fp,"+di+"),_rhs));});}";
    }
    if(sd_fn) {
        std::string r;
        if(is_xmm(src))r="wr::xmm_load_pd(s.fp,"+xmm_i(src)+")";
        else if(src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==64)r="wr::sse_mem_load64_pd(m,"+address(i,src)+")";
        if(!r.empty())
            return "{const __m128d _rhs="+r+";wr::sse_fp_guard(s,[&]{wr::xmm_store_pd(s.fp,"+di+","+std::string(sd_fn)+"(wr::xmm_load_pd(s.fp,"+di+"),_rhs));});}";
    }
    return {};
}

std::string translate_sse(const Instruction& i) {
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
            return "wr::cmpps(s,m,"+arguments+address(i,source)+");";
        return "wr::cmpps(s,"+arguments+std::to_string(source.reg.value-ZYDIS_REGISTER_XMM0)+");";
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
        return "wr::stream_xmm_store(s,m,"+address(i,destination)+","+std::to_string(xmm)+");";
    }
    if(op==ZYDIS_MNEMONIC_MOVD && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto& dst=i.operands[0];
        const auto& src=i.operands[1];
        const auto xmm=[](const ZydisDecodedOperand& operand){
            return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
                   operand.reg.value>=ZYDIS_REGISTER_XMM0 && operand.reg.value<=ZYDIS_REGISTER_XMM7;
        };
        if(xmm(dst) && src.size==32)
            return "wr::sse_movq_to_xmm(s,"+std::to_string(dst.reg.value-ZYDIS_REGISTER_XMM0)+","+read(i,src)+");";
        if(xmm(src) && dst.size==32)
            return write(i,dst,"s.fp.get32(wr::xmm_offset("+std::to_string(src.reg.value-ZYDIS_REGISTER_XMM0)+"))");
        throw std::runtime_error("unsupported SSE2 MOVD form");
    }
    if(op==ZYDIS_MNEMONIC_PSHUFD && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto dst=std::to_string(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0);
        const auto& src=i.operands[1];
        const auto control=number(std::uint32_t(i.operands[2].imm.value.u));
        if(src.type==ZYDIS_OPERAND_TYPE_MEMORY)
            return "wr::pshufd(s,m,"+address(i,src)+","+dst+","+control+");";
        return "wr::pshufd(s,"+dst+","+std::to_string(src.reg.value-ZYDIS_REGISTER_XMM0)+","+control+");";
    }
    if(op==ZYDIS_MNEMONIC_MOVQ && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto prefix=sse_prefix(i);
        const auto& destination=i.operands[0];const auto& source=i.operands[1];
        const auto xmm=[](const ZydisDecodedOperand& operand){return unsigned(operand.reg.value-ZYDIS_REGISTER_XMM0);};
        const auto is_xmm=[](const ZydisDecodedOperand& operand){return operand.type==ZYDIS_OPERAND_TYPE_REGISTER && operand.reg.value>=ZYDIS_REGISTER_XMM0 && operand.reg.value<=ZYDIS_REGISTER_XMM7;};
        if(prefix==0xf3 && i.decoded.opcode==0x7e && is_xmm(destination) && source.size==64) {
            const auto value=source.type==ZYDIS_OPERAND_TYPE_MEMORY?"wr::sse_scalar_load(m,"+address(i,source)+",8)":is_xmm(source)?"s.fp.get64(wr::xmm_offset("+std::to_string(xmm(source))+"))":std::string{};
            if(!value.empty())return "wr::sse_movq_to_xmm(s,"+std::to_string(xmm(destination))+","+value+");";
        }
        if(prefix==0x66 && i.decoded.opcode==0xd6 && is_xmm(source)) {
            const auto value="s.fp.get64(wr::xmm_offset("+std::to_string(xmm(source))+"))";
            if(destination.type==ZYDIS_OPERAND_TYPE_MEMORY && destination.size==64)return "wr::sse_movq_to_memory(m,"+address(i,destination)+","+value+");";
            if(is_xmm(destination))return "wr::sse_movq_to_xmm(s,"+std::to_string(xmm(destination))+","+value+");";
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
                return "wr::sse_store_xmm_half(s,m,"+address(i,destination)+","+reg+","+
                    std::to_string(lane)+");";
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
            return "wr::shufps(s,m,"+dst+","+address(i,source)+","+control+");";
        const auto src=std::to_string(unsigned(source.reg.value-ZYDIS_REGISTER_XMM0));
        return "wr::shufps(s,"+dst+","+src+","+control+");";
    }
    if(op==ZYDIS_MNEMONIC_CMPSS && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        const auto dst=std::to_string(unsigned(i.operands[0].reg.value-ZYDIS_REGISTER_XMM0));
        const auto imm=std::to_string(unsigned(i.operands[2].imm.value.u&7u));
        const auto& src=i.operands[1];
        const auto sexpr=(src.type==ZYDIS_OPERAND_TYPE_MEMORY)
            ?("wr::sse_mem_load32_ps(m,"+address(i,src)+")")
            :("wr::xmm_load_ps(s.fp,"+std::to_string(unsigned(src.reg.value-ZYDIS_REGISTER_XMM0))+")");
        return "wr::cmpss_op(s,"+dst+","+sexpr+","+imm+");";
    }
    if(op==ZYDIS_MNEMONIC_HADDPS && i.decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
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
    if(auto fast=try_inline_sse(i))return *fast;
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
std::string condition(ZydisMnemonic mnemonic) {
    switch(mnemonic){
    case ZYDIS_MNEMONIC_JO:return "(s.flags&wr::OF)!=0";
    case ZYDIS_MNEMONIC_JNO:return "(s.flags&wr::OF)==0";
    case ZYDIS_MNEMONIC_JB:return "(s.flags&wr::CF)!=0";
    case ZYDIS_MNEMONIC_JNB:return "(s.flags&wr::CF)==0";
    case ZYDIS_MNEMONIC_JZ:return "(s.flags&wr::ZF)!=0";
    case ZYDIS_MNEMONIC_JNZ:return "(s.flags&wr::ZF)==0";
    case ZYDIS_MNEMONIC_JBE:return "(s.flags&(wr::CF|wr::ZF))!=0";
    case ZYDIS_MNEMONIC_JNBE:return "(s.flags&(wr::CF|wr::ZF))==0";
    case ZYDIS_MNEMONIC_JS:return "(s.flags&wr::SF)!=0";
    case ZYDIS_MNEMONIC_JNS:return "(s.flags&wr::SF)==0";
    case ZYDIS_MNEMONIC_JP:return "(s.flags&wr::PF)!=0";
    case ZYDIS_MNEMONIC_JNP:return "(s.flags&wr::PF)==0";
    case ZYDIS_MNEMONIC_JL:return "bool(s.flags&wr::SF)!=bool(s.flags&wr::OF)";
    case ZYDIS_MNEMONIC_JNL:return "bool(s.flags&wr::SF)==bool(s.flags&wr::OF)";
    case ZYDIS_MNEMONIC_JLE:return "(s.flags&wr::ZF)!=0 || bool(s.flags&wr::SF)!=bool(s.flags&wr::OF)";
    case ZYDIS_MNEMONIC_JNLE:return "(s.flags&wr::ZF)==0 && bool(s.flags&wr::SF)==bool(s.flags&wr::OF)";
    case ZYDIS_MNEMONIC_JECXZ:return "s.r[wr::ECX]==0";
    case ZYDIS_MNEMONIC_JCXZ:return "(s.r[wr::ECX]&0xffffu)==0";
    default:throw std::runtime_error("unsupported conditional branch");
    }
}
std::pair<std::string,std::string> conditional_parts(const Instruction& i) {
    const auto op=i.decoded.mnemonic;
    if(op==ZYDIS_MNEMONIC_LOOP || op==ZYDIS_MNEMONIC_LOOPE || op==ZYDIS_MNEMONIC_LOOPNE) {
        const auto aw=std::to_string(i.decoded.address_width);
        const std::string extra=op==ZYDIS_MNEMONIC_LOOPE?" && (s.flags&wr::ZF)":op==ZYDIS_MNEMONIC_LOOPNE?" && !(s.flags&wr::ZF)":"";
        return {"wr::set_reg(s,wr::ECX,wr::reg(s,wr::ECX,"+aw+")-1,"+aw+");",
                "wr::reg(s,wr::ECX,"+aw+")!=0"+extra};
    }
    return {"",condition(op)};
}
std::string translate_unlocked(const Instruction& i,bool skip_flags,bool fast_x87) {
    if(i.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)throw std::runtime_error("far control flow not implemented");
    const auto& d=i.operands[0];const auto& src=i.operands[1];const auto op=i.decoded.mnemonic;
    if(op==ZYDIS_MNEMONIC_FXSAVE) {
        if(d.type!=ZYDIS_OPERAND_TYPE_MEMORY || d.size!=4096)
            throw std::runtime_error("unsupported FXSAVE form");
        return "wr::fxsave32(s.fp,m,"+address(i,d)+");";
    }
    if(op==ZYDIS_MNEMONIC_CRC32) {
        if(d.type!=ZYDIS_OPERAND_TYPE_REGISTER || d.size!=32 ||
           (src.type!=ZYDIS_OPERAND_TYPE_REGISTER && src.type!=ZYDIS_OPERAND_TYPE_MEMORY) ||
           (src.size!=8 && src.size!=16 && src.size!=32))
            throw std::runtime_error("unsupported CRC32 form");
        return write(i,d,"wr::crc32c("+read(i,d)+","+read(i,src)+","+std::to_string(src.size)+")");
    }
    if(is_scalar_conversion(op))return translate_scalar_conversion(i);
    if((i.decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && i.decoded.opcode>=0xd8 && i.decoded.opcode<=0xdf) || op==ZYDIS_MNEMONIC_FWAIT)return translate_fp(i,fast_x87);
    if(is_mmx(i))return translate_mmx(i);
    if(is_sse(i))return translate_sse(i);
    auto width=std::to_string(d.size);
    // String opcodes are distinguished from SSE MOVSD by instruction category.
    if(i.decoded.meta.category==ZYDIS_CATEGORY_STRINGOP || i.decoded.meta.category==ZYDIS_CATEGORY_IOSTRINGOP) {
        unsigned kind=0,w=8;
        switch(op) {
        case ZYDIS_MNEMONIC_MOVSB:kind=0;w=8;break;case ZYDIS_MNEMONIC_MOVSW:kind=0;w=16;break;case ZYDIS_MNEMONIC_MOVSD:kind=0;w=32;break;
        case ZYDIS_MNEMONIC_STOSB:kind=1;w=8;break;case ZYDIS_MNEMONIC_STOSW:kind=1;w=16;break;case ZYDIS_MNEMONIC_STOSD:kind=1;w=32;break;
        case ZYDIS_MNEMONIC_LODSB:kind=2;w=8;break;case ZYDIS_MNEMONIC_LODSW:kind=2;w=16;break;case ZYDIS_MNEMONIC_LODSD:kind=2;w=32;break;
        case ZYDIS_MNEMONIC_CMPSB:kind=3;w=8;break;case ZYDIS_MNEMONIC_CMPSW:kind=3;w=16;break;case ZYDIS_MNEMONIC_CMPSD:kind=3;w=32;break;
        case ZYDIS_MNEMONIC_SCASB:kind=4;w=8;break;case ZYDIS_MNEMONIC_SCASW:kind=4;w=16;break;case ZYDIS_MNEMONIC_SCASD:kind=4;w=32;break;
        default:throw std::runtime_error("port I/O strings are not supported");
        }
        const unsigned repeat=(i.decoded.attributes&ZYDIS_ATTRIB_HAS_REPNE)?2u:(i.decoded.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE))?1u:0u;
        unsigned segment=0;
        for(unsigned n=0;n<i.decoded.operand_count;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_MEMORY){if(i.operands[n].mem.segment==ZYDIS_REGISTER_FS)segment=1;if(i.operands[n].mem.segment==ZYDIS_REGISTER_GS)segment=2;}
        return "wr::string_op(s,m,"+std::to_string(kind)+","+std::to_string(w)+","+std::to_string(i.decoded.address_width)+","+std::to_string(repeat)+","+std::to_string(segment)+",budget);";
    }
    if(i.decoded.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REPNE))throw std::runtime_error("unsupported repeated instruction");
    if(i.flow==Flow::conditional) {
        if(!i.target)throw std::runtime_error("conditional branch without a target");
        const auto [prefix,cond]=conditional_parts(i);
        return prefix+"s.eip=("+cond+")?"+number(*i.target)+":"+number(i.next())+";";
    }
    if(op==ZYDIS_MNEMONIC_JMP || op==ZYDIS_MNEMONIC_CALL) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit control transfer not implemented");
        const auto target=i.target?number(*i.target):read(i,d);
        return "{auto target="+target+";"+(op==ZYDIS_MNEMONIC_CALL?"wr::push(s,m,"+number(i.next())+"); ":"")+"s.eip=target;}";
    }
    if(op==ZYDIS_MNEMONIC_RET) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit return not implemented");
        auto result=std::string("s.eip=wr::pop(s,m);");
        if(i.decoded.operand_count_visible)result+="s.r[wr::ESP]+="+number(std::uint32_t(d.imm.value.u))+";";
        return result;
    }
    if(op==ZYDIS_MNEMONIC_NOP)return ";";
    if(op==ZYDIS_MNEMONIC_PAUSE)return "wr::cpu_pause();";
    if(op==ZYDIS_MNEMONIC_MOV && i.decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && i.decoded.opcode==0x8c) {
        static constexpr const char* selectors[]{"SEG_ES","SEG_CS","SEG_SS","SEG_DS","SEG_FS","SEG_GS"};
        if(src.type!=ZYDIS_OPERAND_TYPE_REGISTER || src.reg.value<ZYDIS_REGISTER_ES || src.reg.value>ZYDIS_REGISTER_GS)
            throw std::runtime_error("unsupported segment selector");
        const auto selector=selectors[src.reg.value-ZYDIS_REGISTER_ES];
        return write(i,d,std::string("s.segment_selectors[wr::")+selector+"]");
    }
    if(op==ZYDIS_MNEMONIC_MOV || op==ZYDIS_MNEMONIC_MOVZX || op==ZYDIS_MNEMONIC_MOVSX) {
        auto value=read(i,src);
        if(op==ZYDIS_MNEMONIC_MOVSX)value="wr::sign_extend("+value+","+std::to_string(src.size)+")";
        return "{auto value="+value+";"+write(i,d,"value")+"}";
    }
    if(op==ZYDIS_MNEMONIC_LEA)return write(i,d,address(i,src,true));
    if(op==ZYDIS_MNEMONIC_PUSH) {
        if(i.decoded.operand_width!=16 && i.decoded.operand_width!=32)throw std::runtime_error("unsupported push width");
        return "{auto value="+read(i,d)+";wr::push(s,m,value,"+std::to_string(i.decoded.operand_width)+");}";
    }
    if(op==ZYDIS_MNEMONIC_POP) {
        const auto w=std::to_string(i.decoded.operand_width);
        if(d.type==ZYDIS_OPERAND_TYPE_REGISTER)
            return "{auto value=wr::pop(s,m,"+w+");"+write(i,d,"value")+"}";
        const bool uses_esp=d.type==ZYDIS_OPERAND_TYPE_MEMORY &&
            (d.mem.base==ZYDIS_REGISTER_ESP || d.mem.base==ZYDIS_REGISTER_SP ||
             d.mem.index==ZYDIS_REGISTER_ESP || d.mem.index==ZYDIS_REGISTER_SP);
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY && !uses_esp)
            return "{auto value=fm.load(s.r[wr::ESP],"+w+");"+write(i,d,"value")+"s.r[wr::ESP]+="+std::to_string(i.decoded.operand_width/8)+";}";
        return "{const auto old_esp=s.r[wr::ESP];auto value=wr::pop(s,m,"+w+");try{"+write(i,d,"value")+"}catch(...){s.r[wr::ESP]=old_esp;throw;}}";
    }
    if(op==ZYDIS_MNEMONIC_PUSHFD) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("unsupported PUSHFD width");
        return "wr::push(s,m,wr::pushfd_image(s));";
    }
    if(op==ZYDIS_MNEMONIC_POPFD) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("unsupported POPFD width");
        return "wr::popfd_image(s,wr::pop(s,m));";
    }
    if(op==ZYDIS_MNEMONIC_PUSHF) {
        return "wr::push(s,m,wr::pushfd_image(s)&0xffffu,16);";
    }
    if(op==ZYDIS_MNEMONIC_POPF) {
        return "wr::popfd_image(s,(s.flags&0xffff0000u)|(wr::pop(s,m,16)&0xffffu));";
    }
    if(op==ZYDIS_MNEMONIC_PUSHAD) {
        return "{const wr::U32 _sp=s.r[wr::ESP];wr::push(s,m,s.r[wr::EAX]);wr::push(s,m,s.r[wr::ECX]);wr::push(s,m,s.r[wr::EDX]);wr::push(s,m,s.r[wr::EBX]);wr::push(s,m,_sp);wr::push(s,m,s.r[wr::EBP]);wr::push(s,m,s.r[wr::ESI]);wr::push(s,m,s.r[wr::EDI]);}";
    }
    if(op==ZYDIS_MNEMONIC_POPAD) {
        return "{const wr::U32 _di=wr::pop(s,m);const wr::U32 _si=wr::pop(s,m);const wr::U32 _bp=wr::pop(s,m);(void)wr::pop(s,m);const wr::U32 _bx=wr::pop(s,m);const wr::U32 _dx=wr::pop(s,m);const wr::U32 _cx=wr::pop(s,m);const wr::U32 _ax=wr::pop(s,m);s.r[wr::EDI]=_di;s.r[wr::ESI]=_si;s.r[wr::EBP]=_bp;s.r[wr::EBX]=_bx;s.r[wr::EDX]=_dx;s.r[wr::ECX]=_cx;s.r[wr::EAX]=_ax;}";
    }
    if(op==ZYDIS_MNEMONIC_LEAVE) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit LEAVE not implemented");
        return "{auto p=s.r[wr::EBP];auto v=fm.load(p,32);s.r[wr::ESP]=p+4;s.r[wr::EBP]=v;}";
    }
    if(i.decoded.meta.category==ZYDIS_CATEGORY_SETCC)return write(i,d,"wr::test_condition(s,"+std::to_string(i.decoded.opcode&15u)+")?1u:0u");
    if(i.decoded.meta.category==ZYDIS_CATEGORY_CMOV) {
        // CMOV's source load occurs even when the condition is false.
        return "{auto value="+read(i,src)+";if(wr::test_condition(s,"+std::to_string(i.decoded.opcode&15u)+")){"+write(i,d,"value")+"}}";
    }
    switch(op) {
    case ZYDIS_MNEMONIC_PREFETCHNTA:
    case ZYDIS_MNEMONIC_PREFETCHT0:
    case ZYDIS_MNEMONIC_PREFETCHT1:
    case ZYDIS_MNEMONIC_PREFETCHT2:
        // A cache locality hint may be ignored, including for unmapped addresses.
        return ";";
    case ZYDIS_MNEMONIC_LFENCE:return "_mm_lfence();";
    case ZYDIS_MNEMONIC_MFENCE:return "_mm_mfence();";
    case ZYDIS_MNEMONIC_SFENCE:return "_mm_sfence();";
    case ZYDIS_MNEMONIC_CPUID:return "wr::cpuid(s);";
    case ZYDIS_MNEMONIC_RDTSC:return "wr::rdtsc(s);";
    case ZYDIS_MNEMONIC_CDQ:return "s.r[wr::EDX]=(s.r[wr::EAX]&0x80000000u)?0xffffffffu:0u;";
    case ZYDIS_MNEMONIC_CWD:return "wr::set_reg(s,wr::EDX,(s.r[wr::EAX]&0x8000u)?0xffffu:0u,16);";
    case ZYDIS_MNEMONIC_CWDE:return "s.r[wr::EAX]=wr::sign_extend(s.r[wr::EAX],16);";
    case ZYDIS_MNEMONIC_CBW:return "wr::set_reg(s,wr::EAX,wr::sign_extend(s.r[wr::EAX],8),16);";
    case ZYDIS_MNEMONIC_CLD:return "s.flags&=~wr::DF;";
    case ZYDIS_MNEMONIC_STD:return "s.flags|=wr::DF;";
    case ZYDIS_MNEMONIC_LAHF:return "wr::set_reg(s,wr::EAX,(s.flags&0xd5u)|2u,8,8);";
    case ZYDIS_MNEMONIC_SAHF:return "s.flags=(s.flags&~0xd5u)|(wr::reg(s,wr::EAX,8,8)&0xd5u);s.defined_flags|=0xd5u;";
    case ZYDIS_MNEMONIC_INT:
        if(d.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && d.imm.value.u==0x29)
            return "throw wr::GuestFault(wr::FaultKind::fast_fail,s.eip,\"guest Windows fast-fail reason \"+std::to_string(s.r[wr::ECX]));";
        break;
    case ZYDIS_MNEMONIC_INT3:return "throw wr::GuestFault(wr::FaultKind::breakpoint,s.eip,\"guest breakpoint\");";
    default:break;
    }
    if(op==ZYDIS_MNEMONIC_BSWAP){if(d.size!=32)throw std::runtime_error("undefined 16-bit BSWAP");return "{auto a="+read(i,d)+";auto v=(a>>24)|((a>>8)&0xff00u)|((a<<8)&0xff0000u)|(a<<24);"+write(i,d,"v")+"}";}
    if(op==ZYDIS_MNEMONIC_XLAT) {
        auto off=i.decoded.address_width==16?"((wr::reg(s,wr::EBX,16)+wr::reg(s,wr::EAX,8))&0xffffu)":"(s.r[wr::EBX]+wr::reg(s,wr::EAX,8))";
        unsigned segment=0;for(unsigned n=0;n<i.decoded.operand_count;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_MEMORY){if(i.operands[n].mem.segment==ZYDIS_REGISTER_FS)segment=1;if(i.operands[n].mem.segment==ZYDIS_REGISTER_GS)segment=2;}
        return "wr::set_reg(s,wr::EAX,fm.load(wr::segment_address(s,"+std::string(off)+","+std::to_string(segment)+"),8),8);";
    }
    if(op==ZYDIS_MNEMONIC_MUL || (op==ZYDIS_MNEMONIC_IMUL && i.decoded.operand_count_visible==1))
        return "wr::multiply(s,"+read(i,d)+","+width+","+(op==ZYDIS_MNEMONIC_IMUL?"true":"false")+");";
    if(op==ZYDIS_MNEMONIC_DIV || op==ZYDIS_MNEMONIC_IDIV)
        return "wr::divide(s,"+read(i,d)+","+width+","+(op==ZYDIS_MNEMONIC_IDIV?"true":"false")+");";
    if(op==ZYDIS_MNEMONIC_IMUL) {
        const bool three=i.decoded.operand_count_visible==3;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,three?src:d)+";auto b="+read(i,three?i.operands[2]:src)+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::imul(f,a,b,"+width+");":
                   "auto v=wr::imul(s,a,b,"+width+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_SHLD || op==ZYDIS_MNEMONIC_SHRD) {
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,d)+";auto b="+read(i,src)+";auto c="+read(i,i.operands[2])+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::double_shift_at(f,s.eip,a,b,c,"+width+","+(op==ZYDIS_MNEMONIC_SHRD?"true":"false")+");":
                   "auto v=wr::double_shift(s,a,b,c,"+width+","+(op==ZYDIS_MNEMONIC_SHRD?"true":"false")+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_SHL || op==ZYDIS_MNEMONIC_SHR || op==ZYDIS_MNEMONIC_SAR || op==ZYDIS_MNEMONIC_ROL || op==ZYDIS_MNEMONIC_ROR || op==ZYDIS_MNEMONIC_RCL || op==ZYDIS_MNEMONIC_RCR) {
        const unsigned kind=op==ZYDIS_MNEMONIC_SHL?0u:op==ZYDIS_MNEMONIC_SHR?1u:op==ZYDIS_MNEMONIC_SAR?2u:op==ZYDIS_MNEMONIC_ROL?3u:op==ZYDIS_MNEMONIC_ROR?4u:op==ZYDIS_MNEMONIC_RCL?5u:6u;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,d)+";auto c="+read(i,src)+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::shift(f,a,c,"+width+","+std::to_string(kind)+");":
                   "auto v=wr::shift(s,a,c,"+width+","+std::to_string(kind)+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_BSF || op==ZYDIS_MNEMONIC_BSR)
        return "{auto source="+read(i,src)+";auto old="+read(i,d)+";auto v=wr::scan(s,source,old,"+width+","+(op==ZYDIS_MNEMONIC_BSR?"true":"false")+");"+write(i,d,"v")+"}";
    if(op==ZYDIS_MNEMONIC_BT || op==ZYDIS_MNEMONIC_BTS || op==ZYDIS_MNEMONIC_BTR || op==ZYDIS_MNEMONIC_BTC) {
        const unsigned kind=op==ZYDIS_MNEMONIC_BT?0u:op==ZYDIS_MNEMONIC_BTS?1u:op==ZYDIS_MNEMONIC_BTR?2u:3u;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY && kind!=0;
        std::string result="{auto bit="+read(i,src)+";";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            result+="auto at="+address(i,d)+";";
            if(src.type==ZYDIS_OPERAND_TYPE_REGISTER)result+="at=wr::bit_address(at,bit,"+width+");";
            result+="auto value=fm.load(at,"+width+");";
            result+=stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::bit_op(f,value,bit,"+width+","+std::to_string(kind)+");":
                          "auto v=wr::bit_op(s,value,bit,"+width+","+std::to_string(kind)+");";
            if(kind)result+="fm.store(at,v,"+width+");";else result+="(void)v;";
        } else {
            result+="auto value="+read(i,d)+";auto v=wr::bit_op(s,value,bit,"+width+","+std::to_string(kind)+");";
            if(kind)result+=write(i,d,"v");else result+="(void)v;";
        }
        return result+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_CMPXCHG8B) {
        if(d.type!=ZYDIS_OPERAND_TYPE_MEMORY || d.size!=64)
            throw std::runtime_error("CMPXCHG8B needs a 64-bit memory operand");
        return "wr::cmpxchg8b(s,m,"+address(i,d)+");";
    }
    if(op==ZYDIS_MNEMONIC_XCHG || op==ZYDIS_MNEMONIC_XADD || op==ZYDIS_MNEMONIC_CMPXCHG) {
        const bool locked=(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)!=0;
        if(op==ZYDIS_MNEMONIC_XCHG && (d.type==ZYDIS_OPERAND_TYPE_MEMORY || src.type==ZYDIS_OPERAND_TYPE_MEMORY)) {
            const auto& mem=d.type==ZYDIS_OPERAND_TYPE_MEMORY?d:src;
            const auto& reg_op=d.type==ZYDIS_OPERAND_TYPE_MEMORY?src:d;
            return "{auto at="+address(i,mem)+";auto b="+read(i,reg_op)+";auto a=m.atomic_xchg(at,"+width+",b);"+write(i,reg_op,"a")+"}";
        }
        if(locked && op==ZYDIS_MNEMONIC_XADD && d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            return "{auto at="+address(i,d)+";auto b="+read(i,src)+";wr::FlagState f{};auto a=m.atomic_rmw(at,"+width+",[&](wr::U32 cur){f={s.flags,s.defined_flags};return wr::add(f,cur,b,"+width+");});"+write(i,src,"a")+"s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        }
        if(locked && op==ZYDIS_MNEMONIC_CMPXCHG && d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            return "{auto at="+address(i,d)+";auto b="+read(i,src)+";auto exp=wr::reg(s,wr::EAX,"+width+");const auto acc=exp;const bool ok=m.atomic_cmpxchg(at,"+width+",exp,b);wr::FlagState f{s.flags,s.defined_flags};(void)wr::sub(f,acc,exp,"+width+");if(!ok)wr::set_reg(s,wr::EAX,exp,"+width+");s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        }
        auto destwrite=[&](const std::string& v){return d.type==ZYDIS_OPERAND_TYPE_MEMORY?"fm.store(at,"+v+","+width+");":write(i,d,v);};
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        std::string result="{";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY)result+="auto at="+address(i,d)+";auto a=fm.load(at,"+width+");";
        else result+="auto a="+read(i,d)+";";
        result+="auto b="+read(i,src)+";";
        if(op==ZYDIS_MNEMONIC_XCHG)result+=destwrite("b")+write(i,src,"a");
        else if(op==ZYDIS_MNEMONIC_XADD) {
            result+=stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::add(f,a,b,"+width+");":
                          "auto v=wr::add(s,a,b,"+width+");";
            if(d.type==ZYDIS_OPERAND_TYPE_MEMORY)result+=destwrite("v")+write(i,src,"a");
            else result+=write(i,src,"a")+destwrite("v");
            if(stage)result+="s.flags=f.flags;s.defined_flags=f.defined_flags;";
        }else {
            result+=stage?"wr::FlagState f{s.flags,s.defined_flags};auto acc=wr::reg(s,wr::EAX,"+width+");(void)wr::sub(f,acc,a,"+width+");":
                          "auto acc=wr::reg(s,wr::EAX,"+width+");(void)wr::sub(s,acc,a,"+width+");";
            result+="if(acc==a){"+destwrite("b")+"}else{";
            // A failed CMPXCHG still performs a destination write cycle.
            if(d.type==ZYDIS_OPERAND_TYPE_MEMORY)result+=destwrite("a");
            result+="wr::set_reg(s,wr::EAX,a,"+width+");}";
            if(stage)result+="s.flags=f.flags;s.defined_flags=f.defined_flags;";
        }
        return result+"}";
    }

    if(op==ZYDIS_MNEMONIC_NOT) {
        if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) && d.type==ZYDIS_OPERAND_TYPE_MEMORY)
            return "{auto at="+address(i,d)+";(void)m.atomic_rmw(at,"+width+",[](wr::U32 a){return ~a;});}";
        return write(i,d,"~("+read(i,d)+")");
    }
    if(op==ZYDIS_MNEMONIC_CLC)return "s.flags&=~wr::CF;s.defined_flags|=wr::CF;";
    if(op==ZYDIS_MNEMONIC_STC)return "s.flags|=wr::CF;s.defined_flags|=wr::CF;";
    if(op==ZYDIS_MNEMONIC_CMC)return "s.flags^=wr::CF;";
    std::string operation;
    bool store=true;
    const bool stage_flags=!skip_flags && d.type==ZYDIS_OPERAND_TYPE_MEMORY && op!=ZYDIS_MNEMONIC_CMP && op!=ZYDIS_MNEMONIC_TEST;
    const std::string st=stage_flags?"f":"s";
    if(skip_flags && !(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)) {
        switch(op) {
        case ZYDIS_MNEMONIC_ADD:operation="a+b";break;
        case ZYDIS_MNEMONIC_SUB:operation="a-b";break;
        case ZYDIS_MNEMONIC_AND:operation="a&b";break;
        case ZYDIS_MNEMONIC_OR:operation="a|b";break;
        case ZYDIS_MNEMONIC_XOR:operation="a^b";break;
        case ZYDIS_MNEMONIC_NEG:operation="0u-a";break;
        case ZYDIS_MNEMONIC_INC:operation="a+1u";break;
        case ZYDIS_MNEMONIC_DEC:operation="a-1u";break;
        default:break;
        }
    }
    if(operation.empty()) {
        switch(op) {
        case ZYDIS_MNEMONIC_ADD:operation="wr::add("+st+",a,b,"+width+")";break;
        case ZYDIS_MNEMONIC_ADC:operation="wr::add("+st+",a,b,"+width+",s.flags&wr::CF)";break;
        case ZYDIS_MNEMONIC_SUB:operation="wr::sub("+st+",a,b,"+width+")";break;
        case ZYDIS_MNEMONIC_SBB:operation="wr::sub("+st+",a,b,"+width+",s.flags&wr::CF)";break;
        case ZYDIS_MNEMONIC_CMP:operation="wr::sub("+st+",a,b,"+width+")";store=false;break;
        case ZYDIS_MNEMONIC_AND:operation="wr::logic("+st+",a&b,"+width+")";break;
        case ZYDIS_MNEMONIC_OR:operation="wr::logic("+st+",a|b,"+width+")";break;
        case ZYDIS_MNEMONIC_XOR:operation="wr::logic("+st+",a^b,"+width+")";break;
        case ZYDIS_MNEMONIC_TEST:operation="wr::logic("+st+",a&b,"+width+")";store=false;break;
        case ZYDIS_MNEMONIC_NEG:operation="wr::sub("+st+",0,a,"+width+")";break;
        case ZYDIS_MNEMONIC_INC:operation="wr::incdec("+st+",a,"+width+",false)";break;
        case ZYDIS_MNEMONIC_DEC:operation="wr::incdec("+st+",a,"+width+",true)";break;
        default:throw std::runtime_error("instruction semantics not implemented");
        }
    }
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) && d.type==ZYDIS_OPERAND_TYPE_MEMORY && store) {
        std::string result="{auto at="+address(i,d)+";";
        if(i.decoded.operand_count_visible>1)result+="auto b="+read(i,src)+";";
        result+="wr::FlagState f{};(void)m.atomic_rmw(at,"+width+",[&](wr::U32 a){f={s.flags,s.defined_flags};return "+operation+";});s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        return result;
    }
    auto result="{auto a="+read(i,d)+";";
    if(i.decoded.operand_count_visible>1)result+="auto b="+read(i,src)+";";
    if(stage_flags)result+="wr::FlagState f{s.flags,s.defined_flags};";
    result+="auto v="+operation+";";
    result+=store?write(i,d,"v"):"(void)v;";
    if(stage_flags)result+="s.flags=f.flags;s.defined_flags=f.defined_flags;";
    result+="}";
    return result;
}
std::string translate(const Instruction& i,bool skip_flags=false,bool fast_x87=false) {
    const auto statement=translate_unlocked(i,skip_flags,fast_x87);
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_CMPXCHG8B)return statement; // the helper holds the memory lock
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_XCHG && (i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY || i.operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY))
        return statement; // handled via Memory::atomic_xchg
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) && i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY) {
        switch(i.decoded.mnemonic) {
        case ZYDIS_MNEMONIC_XADD:
        case ZYDIS_MNEMONIC_CMPXCHG:
        case ZYDIS_MNEMONIC_NOT:
        case ZYDIS_MNEMONIC_ADD:
        case ZYDIS_MNEMONIC_ADC:
        case ZYDIS_MNEMONIC_SUB:
        case ZYDIS_MNEMONIC_SBB:
        case ZYDIS_MNEMONIC_AND:
        case ZYDIS_MNEMONIC_OR:
        case ZYDIS_MNEMONIC_XOR:
        case ZYDIS_MNEMONIC_NEG:
        case ZYDIS_MNEMONIC_INC:
        case ZYDIS_MNEMONIC_DEC:
            return statement; // handled via Memory::atomic_cmpxchg / atomic_rmw
        default:break;
        }
    }
    const bool implicit=i.decoded.mnemonic==ZYDIS_MNEMONIC_XCHG && (i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY || i.operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY);
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) || implicit)
        return "{auto memory_guard=m.lock();"+statement+"}";
    return statement;
}

std::set<Address> compute_dead_flags(const Graph& g) {
    std::set<Address> dead;
    for(const auto& [start,block]:g.blocks) {
        (void)start;
        bool flags_live=true;
        for(auto it=block.instructions.rbegin();it!=block.instructions.rend();++it) {
            const auto& i=g.instructions.at(*it);
            const auto op=i.decoded.mnemonic;
            const bool reads_flags=(i.decoded.cpu_flags && i.decoded.cpu_flags->tested!=0) ||
                op==ZYDIS_MNEMONIC_PUSHFD || op==ZYDIS_MNEMONIC_PUSHF || op==ZYDIS_MNEMONIC_LAHF ||
                op==ZYDIS_MNEMONIC_ADC || op==ZYDIS_MNEMONIC_SBB ||
                op==ZYDIS_MNEMONIC_RCL || op==ZYDIS_MNEMONIC_RCR ||
                op==ZYDIS_MNEMONIC_CMC || i.flow!=Flow::normal;
            if(reads_flags) {
                flags_live=true;
                continue;
            }
            const bool full_overwrite=
                op==ZYDIS_MNEMONIC_ADD || op==ZYDIS_MNEMONIC_SUB || op==ZYDIS_MNEMONIC_CMP ||
                op==ZYDIS_MNEMONIC_AND || op==ZYDIS_MNEMONIC_OR || op==ZYDIS_MNEMONIC_XOR ||
                op==ZYDIS_MNEMONIC_TEST || op==ZYDIS_MNEMONIC_NEG;
            const bool can_elide=!(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) &&
                (op==ZYDIS_MNEMONIC_ADD || op==ZYDIS_MNEMONIC_SUB || op==ZYDIS_MNEMONIC_AND ||
                 op==ZYDIS_MNEMONIC_OR || op==ZYDIS_MNEMONIC_XOR || op==ZYDIS_MNEMONIC_NEG ||
                 op==ZYDIS_MNEMONIC_INC || op==ZYDIS_MNEMONIC_DEC);
            if(!flags_live && can_elide)dead.insert(*it);
            if(full_overwrite && !(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK))flags_live=false;
        }
    }
    return dead;
}

std::set<Address> compute_flag_killing_blocks(const Graph& g) {
    std::set<Address> kills;
    for(const auto& [start,block]:g.blocks) {
        for(const auto pc:block.instructions) {
            const auto& i=g.instructions.at(pc);
            const auto op=i.decoded.mnemonic;
            const bool reads_flags=(i.decoded.cpu_flags && i.decoded.cpu_flags->tested!=0) ||
                op==ZYDIS_MNEMONIC_PUSHFD || op==ZYDIS_MNEMONIC_PUSHF || op==ZYDIS_MNEMONIC_LAHF ||
                op==ZYDIS_MNEMONIC_ADC || op==ZYDIS_MNEMONIC_SBB ||
                op==ZYDIS_MNEMONIC_RCL || op==ZYDIS_MNEMONIC_RCR ||
                op==ZYDIS_MNEMONIC_CMC;
            if(reads_flags)break;
            const bool full_overwrite=!(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) &&
                (op==ZYDIS_MNEMONIC_ADD || op==ZYDIS_MNEMONIC_SUB || op==ZYDIS_MNEMONIC_CMP ||
                 op==ZYDIS_MNEMONIC_AND || op==ZYDIS_MNEMONIC_OR || op==ZYDIS_MNEMONIC_XOR ||
                 op==ZYDIS_MNEMONIC_TEST || op==ZYDIS_MNEMONIC_NEG);
            if(full_overwrite){kills.insert(start);break;}
            if(i.flow!=Flow::normal)break;
        }
    }
    return kills;
}

std::optional<std::string> try_fuse_cmp_jcc(const Instruction& cmp_i,const Instruction& jcc_i) {
    const auto op=cmp_i.decoded.mnemonic;
    if(op!=ZYDIS_MNEMONIC_CMP && op!=ZYDIS_MNEMONIC_TEST)return std::nullopt;
    if(cmp_i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)return std::nullopt;
    if(cmp_i.decoded.operand_count_visible<2)return std::nullopt;
    const auto& d=cmp_i.operands[0];
    const auto& src=cmp_i.operands[1];
    const unsigned w=d.size;
    if(w!=8 && w!=16 && w!=32)return std::nullopt;
    const std::string stype=(w==32)?"std::int32_t":((w==16)?"std::int16_t":"std::int8_t");
    const std::string msk=(w==8)?"&0xffu":((w==16)?"&0xffffu":"");
    const auto jop=jcc_i.decoded.mnemonic;
    std::string cond;
    if(op==ZYDIS_MNEMONIC_CMP) {
        switch(jop) {
        case ZYDIS_MNEMONIC_JZ:   cond="_fa==_fb";break;
        case ZYDIS_MNEMONIC_JNZ:  cond="_fa!=_fb";break;
        case ZYDIS_MNEMONIC_JB:   cond="_fa<_fb";break;
        case ZYDIS_MNEMONIC_JNB:  cond="_fa>=_fb";break;
        case ZYDIS_MNEMONIC_JBE:  cond="_fa<=_fb";break;
        case ZYDIS_MNEMONIC_JNBE: cond="_fa>_fb";break;
        case ZYDIS_MNEMONIC_JL:   cond=stype+"(_fa)<"+stype+"(_fb)";break;
        case ZYDIS_MNEMONIC_JNL:  cond=stype+"(_fa)>="+stype+"(_fb)";break;
        case ZYDIS_MNEMONIC_JLE:  cond=stype+"(_fa)<="+stype+"(_fb)";break;
        case ZYDIS_MNEMONIC_JNLE: cond=stype+"(_fa)>"+stype+"(_fb)";break;
        default:return std::nullopt;
        }
        return "const wr::U32 _fa=("+read(cmp_i,d)+")"+msk+";const wr::U32 _fb=("+read(cmp_i,src)+")"+msk+";const bool taken=("+cond+");";
    } else {
        switch(jop) {
        case ZYDIS_MNEMONIC_JZ:   cond="_fr==0u";break;
        case ZYDIS_MNEMONIC_JNZ:  cond="_fr!=0u";break;
        case ZYDIS_MNEMONIC_JS:   cond=stype+"(_fr)<0";break;
        case ZYDIS_MNEMONIC_JNS:  cond=stype+"(_fr)>=0";break;
        case ZYDIS_MNEMONIC_JL:   cond=stype+"(_fr)<0";break;
        case ZYDIS_MNEMONIC_JNL:  cond=stype+"(_fr)>=0";break;
        case ZYDIS_MNEMONIC_JLE:  cond=stype+"(_fr)<="+std::string("0");break;
        case ZYDIS_MNEMONIC_JNLE: cond=stype+"(_fr)>0";break;
        default:return std::nullopt;
        }
        return "const wr::U32 _fr=(("+read(cmp_i,d)+")&("+read(cmp_i,src)+"))"+msk+";const bool taken=("+cond+");";
    }
}
}
bool can_lift_instruction(const Instruction& instruction) {
    try {
        (void)translate(instruction);
        return true;
    } catch(const std::runtime_error&) {
        return false;
    }
}

std::string emit_cpp(const Graph& g,const std::string& name,bool partial) {
    if(name.empty() || !(std::isalpha(static_cast<unsigned char>(name[0])) || name[0]=='_'))throw std::runtime_error("invalid C++ function name");
    for(unsigned char c:name)if(!(std::isalnum(c)||c=='_'))throw std::runtime_error("invalid C++ function name");
    if(g.budget_exhausted || !g.diagnostics.empty())throw std::runtime_error("refusing to lift a graph with discovery errors or an exhausted budget");
    static const std::set<std::string> keywords={"alignas","alignof","and","and_eq","asm","auto","bitand","bitor","bool","break","case","catch","char","char8_t","char16_t","char32_t","class","compl","concept","const","consteval","constexpr","constinit","const_cast","continue","co_await","co_return","co_yield","decltype","default","delete","do","double","dynamic_cast","else","enum","explicit","export","extern","false","float","for","friend","goto","if","inline","int","long","mutable","namespace","new","noexcept","not","not_eq","nullptr","operator","or","or_eq","private","protected","public","register","reinterpret_cast","requires","return","short","signed","sizeof","static","static_assert","static_cast","struct","switch","template","this","thread_local","throw","true","try","typedef","typeid","typename","union","unsigned","using","virtual","void","volatile","wchar_t","while","xor","xor_eq"};
    if(keywords.contains(name) || name[0]=='_' || name.find("__")!=std::string::npos)throw std::runtime_error("reserved C++ function name");
    std::ostringstream out;
    out<<"// Generated by Win2Win. Guest addresses remain 32-bit.\n#include <win2win/sse.hpp>\n";
    if (std::any_of(g.instructions.begin(), g.instructions.end(), [](const auto& item) {
        const auto mnemonic = item.second.decoded.mnemonic;
        return mnemonic == ZYDIS_MNEMONIC_CPUID || mnemonic == ZYDIS_MNEMONIC_RDTSC;
    })) out << "#include <win2win/cpuid.hpp>\n";
    std::set<std::string> fp_declarations;for(const auto& [pc,i]:g.instructions){(void)pc;if(i.decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && i.decoded.opcode>=0xd8 && i.decoded.opcode<=0xdf)fp_declarations.insert(fp_native_name(i));else if(is_mmx(i))fp_declarations.insert(mmx_native_name(i));else if(is_sse(i) && !is_scalar_conversion(i.decoded.mnemonic) && !is_streaming_xmm_store(i.decoded.mnemonic) && i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOVMSKPS && i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOVHLPS && i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOVLHPS && !is_inline_xmm_immediate_shift(i) && i.decoded.mnemonic!=ZYDIS_MNEMONIC_LDMXCSR && i.decoded.mnemonic!=ZYDIS_MNEMONIC_STMXCSR)fp_declarations.insert(sse_native_name(i));}
    for(const auto& declaration:fp_declarations)out<<"extern \"C\" void "<<declaration<<"(void*,void*,std::uint32_t*);\n";
    out<<"void "<<name<<"(wr::Cpu& s,wr::Memory& m,wr::U32 stop,std::uint64_t budget,wr::External external=nullptr,void* user=nullptr) {\nwr::FlatMem fm(m);\nwhile(s.eip!=stop) {\nwr::tick(budget,s.eip);\nswitch(s.eip) {\n";
    for(const auto& [pc,i]:g.instructions) {
        std::string statement;
        try{statement=translate(i);}catch(const std::exception& e){
            const auto message="cannot lift "+hex(pc)+" ("+i.text+"): "+e.what();
            if(!partial)throw std::runtime_error(message);
            statement="throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,"+quote(message)+");";
        }
        out<<"case "<<number(pc)<<": { "<<statement<<"\n";
        if(i.flow==Flow::normal)out<<"s.eip="<<number(i.next())<<";\n";
        out<<"break; }\n";
    }
    out<<"default:if(external && external(s,m,user))break;throw wr::GuestFault(wr::FaultKind::untranslated,s.eip,\"untranslated guest target\");\n}\n}\n}\n";return out.str();
}
namespace {
std::string coverage_form(const Instruction& instruction) {
    const auto& decoded = instruction.decoded;
    std::ostringstream form;
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_LOCK) form << "lock ";
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_REP) form << "rep ";
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_REPE) form << "repe ";
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_REPNE) form << "repne ";
    form << ZydisMnemonicGetString(decoded.mnemonic);
    for (unsigned n = 0; n < decoded.operand_count_visible; ++n) {
        const auto& operand = instruction.operands[n];
        form << (n ? ", " : " ");
        switch (operand.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER:
            switch (ZydisRegisterGetClass(operand.reg.value)) {
            case ZYDIS_REGCLASS_GPR8:
            case ZYDIS_REGCLASS_GPR16:
            case ZYDIS_REGCLASS_GPR32:
            case ZYDIS_REGCLASS_GPR64: form << 'r' << operand.size; break;
            case ZYDIS_REGCLASS_XMM: form << "xmm"; break;
            case ZYDIS_REGCLASS_YMM: form << "ymm"; break;
            case ZYDIS_REGCLASS_ZMM: form << "zmm"; break;
            default: form << ZydisRegisterGetString(operand.reg.value); break;
            }
            break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            if (decoded.attributes & ZYDIS_ATTRIB_HAS_SEGMENT)
                form << ZydisRegisterGetString(operand.mem.segment) << ':';
            form << 'm' << operand.size;
            break;
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            form << (operand.imm.is_relative ? "rel" : "imm") << operand.size;
            break;
        case ZYDIS_OPERAND_TYPE_POINTER: form << "ptr" << operand.size; break;
        default: form << "operand" << unsigned(operand.type) << '/' << operand.size; break;
        }
    }
    form << " [encoding=" << unsigned(decoded.encoding) << ", map="
         << unsigned(decoded.opcode_map) << ", opcode=" << hex(decoded.opcode)
         << ", operand=" << unsigned(decoded.operand_width)
         << ", address=" << unsigned(decoded.address_width) << ']';
    return form.str();
}
}

std::string coverage_json(const Graph& g,std::span<const CoverageImage> images) {
    std::map<std::string, std::size_t> failures;
    std::map<std::pair<std::string, std::string>, std::vector<const Instruction*>> forms;
    struct Counts {std::size_t admitted{},supported{};};
    std::vector<Counts> per_image(images.size());
    std::map<Address,std::size_t> by_base;
    for(std::size_t i=0;i<images.size();++i)by_base.emplace(images[i].base,i);
    std::size_t supported = 0;
    for (const auto& [address, instruction] : g.instructions) {
        Counts* counts=nullptr;
        if(!images.empty()) {
            auto upper=by_base.upper_bound(address);
            if(upper==by_base.begin())throw std::logic_error("coverage instruction outside planned images");
            const auto& [base,index]=*std::prev(upper);
            if(address-base>=images[index].size)throw std::logic_error("coverage instruction outside planned images");
            counts=&per_image[index];
            ++counts->admitted;
        }
        try {
            (void)translate(instruction);
            ++supported;
            if(counts)++counts->supported;
        } catch (const std::exception& error) {
            const auto reason = std::string(ZydisMnemonicGetString(instruction.decoded.mnemonic))
                + ": " + error.what();
            ++failures[reason];
            forms[{coverage_form(instruction), reason}].push_back(&instruction);
        }
    }
    std::ostringstream out;out<<"{\"schema\":\"win2win.coverage.v1\",\"admitted_instructions\":"<<g.instructions.size()<<",\"supported_instruction_forms\":"<<supported<<",\"not_a_game_completion_percentage\":true,\"unsupported\":[";
    bool first=true;for(const auto& [why,n]:failures){if(!first)out<<',';first=false;out<<"{\"reason\":"<<quote(why)<<",\"count\":"<<n<<'}';}
    out << "],\"budget_exhausted\":" << (g.budget_exhausted ? "true" : "false")
        << ",\"discovery_diagnostics\":[";
    first = true;
    for (const auto& diagnostic : g.diagnostics) {
        if (!first) out << ',';
        first = false;
        out << quote(diagnostic);
    }
    out << "],\"unsupported_forms\":[";
    first = true;
    for (const auto& [key, occurrences] : forms) {
        if (!first) out << ',';
        first = false;
        out << "{\"form\":" << quote(key.first) << ",\"reason\":" << quote(key.second)
            << ",\"count\":" << occurrences.size() << ",\"sites\":[";
        bool first_site = true;
        for (const auto* instruction : occurrences) {
            if (!first_site) out << ',';
            first_site = false;
            out << "{\"address\":" << instruction->address << ",\"text\":" << quote(instruction->text)
                << ",\"bytes\":[";
            for (std::size_t n = 0; n < instruction->bytes.size(); ++n) {
                if (n) out << ',';
                out << unsigned(instruction->bytes[n]);
            }
            out << "]}";
        }
        out << "]}";
    }
    out << ']';
    if(!images.empty()) {
        out << ",\"supported_instruction_sites\":" << supported << ",\"images\":[";
        for(std::size_t i=0;i<images.size();++i) {
            const auto& image=images[i];
            const auto& counts=per_image[i];
            if(i)out<<',';
            out << "{\"name\":" << quote(image.name) << ",\"input_sha256\":" << quote(image.sha256)
                << ",\"base\":" << image.base << ",\"size\":" << image.size
                << ",\"kind\":" << quote(image.dll?"dll":"executable")
                << ",\"scanned\":" << (image.scanned?"true":"false")
                << ",\"budget_exhausted\":" << (image.budget_exhausted?"true":"false")
                << ",\"admitted_instructions\":" << counts.admitted
                << ",\"supported_instruction_sites\":" << counts.supported
                << ",\"unsupported_instruction_sites\":" << (counts.admitted-counts.supported) << '}';
        }
        out << ']';
    }
    out << "}\n";
    return out.str();
}
namespace {
using ProjectFiles = std::map<std::string,std::string>;
namespace fs = std::filesystem;
constexpr auto project_index_name = ".win2win-generated";

std::string text_sha256(std::string_view contents) {
    return sha256({reinterpret_cast<const std::uint8_t*>(contents.data()),contents.size()});
}

std::string read_project_file(const fs::path& path) {
    if(!fs::is_regular_file(fs::symlink_status(path)))
        throw std::runtime_error("expected a regular generated file: "+path.string());
    std::ifstream input(path,std::ios::binary);
    if(!input)throw std::runtime_error("cannot read generated file: "+path.string());
    std::ostringstream contents;
    if(input.peek()!=std::char_traits<char>::eof())contents<<input.rdbuf();
    if(input.bad() || !contents)throw std::runtime_error("could not read generated file: "+path.string());
    return contents.str();
}

ProjectFiles parse_project_index(std::string contents,const std::string& identity) {
    std::istringstream input(std::move(contents));
    std::string line;
    if(!std::getline(input,line) || line!=identity)
        throw std::runtime_error("generated project belongs to a different executable or module set");
    ProjectFiles index;
    while(std::getline(input,line)) {
        const auto name=line.size()>65?line.substr(65):std::string{};
        const std::string_view file=name;
        const bool known_file=file=="CMakeLists.txt" || file=="manifest.json" || file=="README.md" ||
            file=="main.cpp" || file=="dispatch.cpp" || file=="hot_blocks.cpp" || file=="functions.hpp" || file=="guest-symbols.tsv" ||
            ((file.starts_with("fn_range_") || file.starts_with("tu_")) &&
             (file.ends_with(".cpp") || file.ends_with(".hpp")));
        if(line.size()<=65 || line[64]!=' ' || line.find_first_not_of("0123456789abcdef")!=64 ||
           !known_file ||
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")!=std::string::npos ||
           !index.emplace(name,line.substr(0,64)).second)
            throw std::runtime_error("invalid generated-project file index");
    }
    if(!index.contains("CMakeLists.txt") || !index.contains("manifest.json"))
        throw std::runtime_error("incomplete generated-project file index");
    return index;
}

void refresh_project_files(const fs::path& output,const ProjectFiles& files,const std::string& identity) {
    auto root=fs::absolute(output).lexically_normal();
    while(root.filename().empty() && root!=root.root_path())root=root.parent_path();
    if(!fs::is_directory(fs::symlink_status(root)) ||
       fs::canonical(root)!=fs::canonical(root.parent_path())/root.filename())
        throw std::runtime_error("--refresh-project requires a generated directory, without a link at its root");
    const auto staging=root/".win2win-refresh";
    if(!fs::create_directory(staging))
        throw std::runtime_error("generated project already has a refresh in progress: "+staging.string());

    struct Change {
        std::string name;
        bool had_old{};
        bool has_new{};
        bool saved{};
        bool installed{};
    };
    std::vector<Change> changes;
    try {
        const auto old_index=read_project_file(root/project_index_name);
        const auto old_files=parse_project_index(old_index,identity);
        for(const auto& [name,hash]:old_files) {
            const auto path=root/name;
            const bool exists=fs::exists(fs::symlink_status(path));
            const auto next=files.find(name);
            if(exists) {
                const auto previous=read_project_file(path);
                if(next!=files.end() && previous==next->second)continue;
                if(text_sha256(previous)!=hash)
                    throw std::runtime_error("generated file was modified: "+path.string());
            }
            if(exists || next!=files.end())changes.push_back({name,exists,next!=files.end()});
        }
        for(const auto& [name,contents]:files) {
            (void)contents;
            if(name==project_index_name || old_files.contains(name))continue;
            if(fs::exists(fs::symlink_status(root/name)))
                throw std::runtime_error("refresh would overwrite a file outside the generated set: "+(root/name).string());
            changes.push_back({name,false,true});
        }
        if(old_index!=files.at(project_index_name))changes.push_back({project_index_name,true,true});

        fs::create_directory(staging/"old");
        fs::create_directory(staging/"new");
        for(const auto& change:changes)
            if(change.has_new)write_file(staging/"new"/change.name,files.at(change.name));
        for(auto& change:changes) {
            if(change.had_old) {
                fs::rename(root/change.name,staging/"old"/change.name);
                change.saved=true;
            }
            if(change.has_new) {
                fs::rename(staging/"new"/change.name,root/change.name);
                change.installed=true;
            }
        }
    } catch(...) {
        bool recovered=true;
        for(auto it=changes.rbegin();it!=changes.rend();++it) {
            std::error_code error;
            if(it->installed)fs::remove(root/it->name,error);
            if(!error && it->saved)fs::rename(staging/"old"/it->name,root/it->name,error);
            if(error)recovered=false;
        }
        if(!recovered)
            throw std::runtime_error("refresh rollback requires recovery from: "+staging.string());
        std::error_code error;
        fs::remove_all(staging,error);
        throw;
    }
    fs::remove_all(staging);
}
}

void emit_project(const Image& image,const Graph& graph,const std::filesystem::path& output,bool partial,
                  std::span<const LiftedImage> modules,const std::set<Address>& hot_entries,
                  const EmitProjectOptions& project_options) {
    if(project_options.incremental_layout && !project_options.function_lift)
        throw std::runtime_error("--incremental-layout requires --function-lift");
    if(project_options.refresh_project && !project_options.incremental_layout)
        throw std::runtime_error("--refresh-project requires --incremental-layout");
    if(!project_options.fast_x87_entries.empty()) {
        if(project_options.fast_x87)
            throw std::runtime_error("--fast-x87 and --fast-x87-entry cannot be combined");
        if(!project_options.function_lift || !project_options.fast_codegen)
            throw std::runtime_error("--fast-x87-entry requires --function-lift and --fast-codegen");
    }
    if(!hot_entries.empty() && partial)throw std::runtime_error("hot blocks require strict project generation");
    if(graph.entry!=image.entry)throw std::runtime_error("program project requires the original PE entry point");
    if(graph.budget_exhausted || !graph.diagnostics.empty())throw std::runtime_error("project generation requires a complete, diagnostic-free graph");
    if(project_options.refresh_project) {
        if(!std::filesystem::is_regular_file(std::filesystem::symlink_status(output/project_index_name)))
            throw std::runtime_error("--refresh-project requires an existing Win2Win project generated with refresh support");
    } else if(std::filesystem::exists(output)) {
        throw std::runtime_error("project output directory already exists; generation never overwrites an existing tree");
    }
    std::set<Address> lifted_slots,lifted_entries;
    std::set<Address> thunk_calls;
    if(!modules.empty()) {
        const auto add_slot=[&](const Import& item) {
            auto dll=pe_module_name(item.dll);
            if(dll.find('.')==std::string::npos)dll+=".dll";
            if(std::none_of(modules.begin(),modules.end(),[&](const auto& module){return module.name==dll;}))return;
            const auto target=resolve_lifted_export(modules,dll,item.name);
            if(target.target.executable)lifted_slots.insert(item.iat);
        };
        const auto add_imports=[&](const Image& source) {
            for(const auto& item:source.imports)add_slot(item);
            for(const auto& item:source.delay_imports)add_slot(item.symbol);
        };
        add_imports(image);
        for(const auto& module:modules) {
            add_imports(module.image);
            lifted_entries.insert(module.image.exports.begin(),module.image.exports.end());
        }
        for(const auto& [pc,instruction]:graph.instructions) {
            if(instruction.flow!=Flow::call || !instruction.target || instruction.decoded.operand_width!=32)continue;
            const auto thunk=graph.instructions.find(*instruction.target);
            if(thunk!=graph.instructions.end() && thunk->second.flow==Flow::jump &&
               thunk->second.absolute_slot && lifted_slots.contains(*thunk->second.absolute_slot))
                thunk_calls.insert(pc);
        }
    }
    std::map<Address,std::vector<Address>> hot_blocks;
    std::map<Address,std::string> hot_bodies;
    for(const auto entry:hot_entries) {
        auto& addresses=hot_blocks[entry];
        auto pc=entry;
        for(unsigned n=0;n<16;++n) {
            const auto at=graph.instructions.find(pc);
            if(at==graph.instructions.end() || (pc>>12)!=(entry>>12))break;
            const auto& instruction=at->second;
            if(instruction.flow!=Flow::normal ||
               (instruction.decoded.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REPNE)) ||
               instruction.decoded.mnemonic==ZYDIS_MNEMONIC_CPUID ||
               instruction.decoded.mnemonic==ZYDIS_MNEMONIC_RDTSC ||
               lifted_entries.contains(pc))break;
            addresses.push_back(pc);
            hot_bodies.try_emplace(pc);
            pc=instruction.next();
        }
        if(addresses.size()<2)
            throw std::runtime_error("hot block requires at least two admitted straight-line instructions at "+hex(entry));
    }
    std::vector<Address> fn_entries;
    std::map<std::string,Address> unity_groups;
    bool stable_fn_groups=false;
    if(project_options.function_lift || project_options.guest_symbols) {
        std::set<Address> entry_set;
        if(graph.instructions.contains(graph.entry))entry_set.insert(graph.entry);
        for(const auto a:graph.function_candidates)if(graph.instructions.contains(a))entry_set.insert(a);
        for(const auto a:graph.roots)if(graph.instructions.contains(a))entry_set.insert(a);
        for(const auto& [a,info]:project_options.semantic_index){(void)info;if(graph.instructions.contains(a))entry_set.insert(a);}
        if(!graph.instructions.empty() && (entry_set.empty() || graph.instructions.begin()->first < *entry_set.begin()))
            entry_set.insert(graph.instructions.begin()->first);
        fn_entries.assign(entry_set.begin(),entry_set.end());
    }
    std::set<Address> fast_x87_sites;
    if(!project_options.fast_x87_entries.empty()) {
        std::map<Address,std::span<const Address>> switch_targets;
        for(const auto& table:graph.recovered_tables)
            switch_targets.emplace(table.branch,table.targets);
        for(const auto entry:project_options.fast_x87_entries) {
            const auto first=std::lower_bound(fn_entries.begin(),fn_entries.end(),entry);
            if(first==fn_entries.end() || *first!=entry)
                throw std::runtime_error("--fast-x87-entry is not an emitted function entry: "+hex(entry));
            const auto end=std::next(first);
            std::vector<Address> work{entry};
            while(!work.empty()) {
                const auto pc=work.back();
                work.pop_back();
                if(pc<entry || (end!=fn_entries.end() && pc>=*end))continue;
                const auto it=graph.instructions.find(pc);
                if(it==graph.instructions.end() || !fast_x87_sites.insert(pc).second)continue;
                const auto& instruction=it->second;
                if(instruction.flow==Flow::normal || instruction.flow==Flow::call ||
                   instruction.flow==Flow::conditional)work.push_back(instruction.next());
                if(instruction.flow==Flow::conditional || instruction.flow==Flow::jump) {
                    if(instruction.target)work.push_back(*instruction.target);
                    else if(const auto table=switch_targets.find(pc);table!=switch_targets.end())
                        work.insert(work.end(),table->second.begin(),table->second.end());
                }
            }
        }
    }
    struct PageInsn {
        Address pc{};
        std::size_t idx{};
        std::vector<std::uint8_t> raw_bytes;
        std::string bytes_str;
        std::string body_str;
        std::string cond_prefix;
        std::string cond_expr;
        std::string fused_setup;
        Address fused_jcc_pc{};
        Address fused_target{};
        Address fused_next{};
        Flow flow{Flow::normal};
        std::optional<Address> target;
        Address next{};
        bool unsupported{false};
        bool observes_entry{false};
    };
    std::map<Address,std::vector<PageInsn>> page_insns;
    const auto dead_flags=compute_dead_flags(graph);
    const auto flag_killing_blocks=compute_flag_killing_blocks(graph);
    std::map<Address,std::size_t> page_counts;std::map<Address,std::set<std::string>> declarations;std::set<Address> cpu_helper_pages;
    for(const auto& [pc,i]:graph.instructions) {
        std::string statement;
        bool unsupported=false;
        const bool fast_x87=project_options.fast_x87 || (!fast_x87_sites.empty() && fast_x87_sites.contains(pc));
        try{statement=translate(i,dead_flags.contains(pc),fast_x87);}catch(const std::exception& e) {
            const auto why="cannot translate "+hex(pc)+" ("+i.text+"): "+e.what();
            if(!partial)throw std::runtime_error(why);
            statement="throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,"+quote(why)+");";
            unsupported=true;
        }
        const auto page=pc>>12;
        if (i.decoded.mnemonic == ZYDIS_MNEMONIC_CPUID || i.decoded.mnemonic == ZYDIS_MNEMONIC_RDTSC)
            cpu_helper_pages.insert(page);
        if(i.decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && i.decoded.opcode>=0xd8 && i.decoded.opcode<=0xdf)declarations[page].insert(fp_native_name(i));
        else if(is_mmx(i))declarations[page].insert(mmx_native_name(i));
        else if(is_sse(i) && (!try_inline_sse(i) || packed_commutative_fp(i.decoded.mnemonic)) && !is_scalar_conversion(i.decoded.mnemonic) && !is_streaming_xmm_store(i.decoded.mnemonic) && i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOVMSKPS && i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOVHLPS && i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOVLHPS && i.decoded.mnemonic!=ZYDIS_MNEMONIC_CMPSS && i.decoded.mnemonic!=ZYDIS_MNEMONIC_HADDPS && !is_inline_xmm_immediate_shift(i) && i.decoded.mnemonic!=ZYDIS_MNEMONIC_LDMXCSR && i.decoded.mnemonic!=ZYDIS_MNEMONIC_STMXCSR)declarations[page].insert(sse_native_name(i));
        const std::size_t idx=page_counts[page]++;
        std::ostringstream bytes_list;
        bool first=true;for(auto byte:i.bytes){if(!first)bytes_list<<',';first=false;bytes_list<<unsigned(byte);}
        const auto bytes_str=bytes_list.str();
        std::ostringstream body;
        const bool obs_entry=lifted_entries.contains(pc);
        if(obs_entry)body<<"wr::observe_lifted(s,wr::LiftedTransfer::entry,"<<number(pc)<<");\n";
        const bool observes_return=!lifted_slots.empty() && i.decoded.mnemonic==ZYDIS_MNEMONIC_RET &&
            i.decoded.operand_width==32;
        if(observes_return)body<<"const auto return_stack=s.r[wr::ESP];\n";
        body<<statement<<"\n";
        if(!i.target && (i.flow==Flow::call || i.flow==Flow::jump)) {
            body<<"if(s.trace_indirect)wr::observe_lifted(s,wr::LiftedTransfer::"
                <<(i.flow==Flow::call?"indirect_call":"indirect_jump")<<','<<number(pc)<<",s.eip);\n";
        }
        if(observes_return)body<<"wr::observe_lifted(s,wr::LiftedTransfer::returned,return_stack);\n";
        if(i.absolute_slot && lifted_slots.contains(*i.absolute_slot)) {
            if(i.flow==Flow::call) {
                body<<"wr::observe_lifted(s,wr::LiftedTransfer::call,"<<number(*i.absolute_slot)
                    <<','<<number(i.next())<<");\n";
            } else if(i.flow==Flow::jump) {
                body<<"wr::observe_lifted_jump(s,"<<number(*i.absolute_slot)<<','<<number(pc)<<");\n";
            }
        } else if(thunk_calls.contains(pc)) {
            body<<"s.pending_lifted_thunk="<<number(*i.target)
                <<";s.pending_lifted_continuation="<<number(i.next())<<";\n";
        }
        if(i.flow==Flow::normal)body<<"s.eip="<<number(i.next())<<";\n";
        const auto body_str=body.str();
        PageInsn pi{pc,idx,i.bytes,bytes_str,body_str,"","","",0,0,0,i.flow,i.target,i.next(),unsupported,obs_entry};
        if(!unsupported && i.flow==Flow::conditional && i.target) {
            auto [cp,ce]=conditional_parts(i);
            pi.cond_prefix=std::move(cp);
            pi.cond_expr=std::move(ce);
        }
        if(!unsupported && !obs_entry && (i.decoded.mnemonic==ZYDIS_MNEMONIC_CMP || i.decoded.mnemonic==ZYDIS_MNEMONIC_TEST)) {
            const auto next_it=graph.instructions.find(i.next());
            if(next_it!=graph.instructions.end() && (next_it->first>>12)==page &&
               !lifted_entries.contains(next_it->first) &&
               next_it->second.flow==Flow::conditional && next_it->second.target &&
               flag_killing_blocks.contains(*next_it->second.target) &&
               flag_killing_blocks.contains(next_it->second.next())) {
                if(auto fused=try_fuse_cmp_jcc(i,next_it->second)) {
                    pi.fused_setup=std::move(*fused);
                    pi.fused_jcc_pc=next_it->first;
                    pi.fused_target=*next_it->second.target;
                    pi.fused_next=next_it->second.next();
                }
            }
        }
        page_insns[page].push_back(std::move(pi));
        const auto hot=hot_bodies.find(pc);
        if(hot!=hot_bodies.end()) {
            hot->second="wr::check_code(m,s.eip,{"+bytes_str+"});\n"+body_str;
        }
    }
    const auto in_page=[&](Address page,Address dst){
        return (dst>>12)==page && graph.instructions.contains(dst);
    };
    const auto label_name=[](Address pc){
        std::ostringstream o;o<<"L_"<<std::hex<<pc;return o.str();
    };
    std::map<std::string,std::string> files;std::ostringstream dispatch,cmake;
    dispatch<<"#include <win2win/compiled.hpp>\n";
    cmake<<"cmake_minimum_required(VERSION 3.20)\nproject(RecompiledProgram LANGUAGES C CXX)\nset(CMAKE_CXX_STANDARD 20)\nset(CMAKE_CXX_STANDARD_REQUIRED ON)\nset(WIN2WIN_SOURCE \"\" CACHE PATH \"Path to the matching Win2Win checkout\")\nif(NOT EXISTS \"${WIN2WIN_SOURCE}/CMakeLists.txt\")\nmessage(FATAL_ERROR \"Set WIN2WIN_SOURCE to the Win2Win source tree\")\nendif()\nset(BUILD_TESTING OFF CACHE BOOL \"\" FORCE)\nadd_subdirectory(\"${WIN2WIN_SOURCE}\" win2win)\nadd_executable(recompiled_program main.cpp dispatch.cpp\n";
    std::vector<std::string> page_files;
    const auto needs_full_cpu=[](const std::string& b)->bool {
        static constexpr std::string_view markers[]={
            "s.segment_selectors","s.trace_indirect","s.pending_lifted",
            "observe_lifted","cmpxchg8b","string_op","cpuid","rdtsc",
            "x87_","sse_execute","sse_memory","sse_movq","sse_store_xmm",
            "mmx_","cmpps","pshufd","shufps","stream_xmm","fp_",
            "cvtsi2ss","cvtt_to_i32"
        };
        for(const auto marker:markers)if(b.find(marker)!=std::string::npos)return true;
        return false;
    };
    const auto emit_body=[&](const std::string& b)->std::string {
        if(needs_full_cpu(b))return "{wr::FullCpuScope _fc(cpu_out,s);auto& s=cpu_out;"+b+"}";
        return b;
    };
    const auto is_nonfaulting_straight=[&](const PageInsn& pi)->bool {
        if(pi.unsupported || pi.observes_entry || pi.flow!=Flow::normal || !pi.fused_setup.empty())return false;
        if(needs_full_cpu(pi.body_str))return false;
        static constexpr std::string_view fault_markers[]={
            "fm.","m.","div","throw","wr::bound","wr::int_"
        };
        for(const auto marker:fault_markers)if(pi.body_str.find(marker)!=std::string::npos)return false;
        return true;
    };
    const auto strip_trailing_eip=[](const std::string& b)->std::string {
        const auto pos=b.rfind("s.eip=");
        if(pos!=std::string::npos && (pos==0 || b[pos-1]=='\n') && b.find('\n',pos)==b.size()-1)return b.substr(0,pos);
        return b;
    };
    const auto sanitize_ident=[](const std::string& raw,std::size_t max_len=56)->std::string {
        std::string out;
        out.reserve(std::min(raw.size(),max_len));
        bool prev_us=false;
        for(unsigned char c:raw) {
            if(std::isalnum(c)){out.push_back(char(c));prev_us=false;}
            else if(!prev_us && !out.empty()){out.push_back('_');prev_us=true;}
            if(out.size()>=max_len)break;
        }
        while(!out.empty() && out.back()=='_')out.pop_back();
        return out;
    };
    if(project_options.function_lift) {

        std::map<Address,std::vector<const PageInsn*>> fn_insns;
        std::map<Address,Address> insn_owner;
        for(const auto& [page,insns]:page_insns) {
            (void)page;
            for(const auto& pi:insns) {
                auto it=std::upper_bound(fn_entries.begin(),fn_entries.end(),pi.pc);
                const Address owner=(it==fn_entries.begin())?fn_entries.front():*std::prev(it);
                fn_insns[owner].push_back(&pi);
                insn_owner[pi.pc]=owner;
            }
        }
        std::map<Address,std::string> fn_symbols;
        for(const auto& [entry_va,vec]:fn_insns) {
            (void)vec;
            std::ostringstream hx;hx<<std::hex<<entry_va;
            std::string sym="fn_";
            if(const auto sem=project_options.semantic_index.find(entry_va); sem!=project_options.semantic_index.end() && !sem->second.name.empty()) {
                const auto clean=sanitize_ident(sem->second.name,48);
                if(!clean.empty())sym+=clean+"_";
            }
            sym+=hx.str();
            fn_symbols[entry_va]=std::move(sym);
        }
        // Preserve recovered source files. Group the remaining functions separately.
        std::map<std::string,std::vector<Address>> file_groups;
        std::vector<Address> unnamed_fns;
        for(const auto& [entry_va,vec]:fn_insns) {
            (void)vec;
            if(const auto sem=project_options.semantic_index.find(entry_va); sem!=project_options.semantic_index.end() && !sem->second.source_file.empty()) {
                const auto stem=sanitize_ident(std::filesystem::path(sem->second.source_file).stem().string(),48);
                if(!stem.empty()){file_groups["tu_"+stem+".cpp"].push_back(entry_va);continue;}
            }
            unnamed_fns.push_back(entry_va);
        }
        constexpr std::size_t shard_threshold=2000;
        if(project_options.incremental_layout) {
            constexpr unsigned source_range_shift=14;
            constexpr unsigned unity_range_shift=17;
            std::map<Address,std::vector<Address>> address_groups;
            for(const auto ea:unnamed_fns)address_groups[ea>>source_range_shift].push_back(ea);
            stable_fn_groups=file_groups.size()+address_groups.size()<=shard_threshold;
            if(stable_fn_groups) {
                for(auto& [range,entries]:address_groups) {
                    const std::string name="fn_range_"+std::to_string(range)+".cpp";
                    unity_groups.emplace(name,entries.front()>>unity_range_shift);
                    file_groups.emplace(name,std::move(entries));
                }
            }
        }
        if(!stable_fn_groups) {
            constexpr std::size_t fns_per_group=128;
            for(std::size_t i=0;i<unnamed_fns.size();i+=fns_per_group) {
                const std::string gname="fn_group_"+std::to_string(i/fns_per_group)+".cpp";
                auto& dst=file_groups[gname];
                const std::size_t end=std::min(unnamed_fns.size(),i+fns_per_group);
                dst.insert(dst.end(),unnamed_fns.begin()+i,unnamed_fns.begin()+end);
            }
        }
        const bool sharded=file_groups.size()>shard_threshold;
        const std::size_t files_per_shard=300; // <= 38,400 exports/DLL (well under PE 65,535 limit)
        std::map<Address,std::size_t> fn_shard;
        {
            std::size_t idx=0;
            for(const auto& [fname,fvec]:file_groups) {
                (void)fname;
                const std::size_t shard_id=sharded?(idx/files_per_shard):0;
                for(const auto ea:fvec)fn_shard[ea]=shard_id;
                ++idx;
            }
        }
        constexpr std::string_view fn_header_start=
            "#pragma once\n#include <win2win/compiled.hpp>\n"
            "wr::FastPageSliceFunction wr_lookup_fn(wr::U32 pc) noexcept;\n";
        const auto declare_function=[](std::ostringstream& out,const std::string& symbol) {
            out<<"void "<<symbol<<"(wr::FastCpu&,wr::Cpu&,wr::FlatMem&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&);\n";
        };
        std::ostringstream fn_header;
        fn_header<<fn_header_start;
        for(const auto& [entry_va,sym]:fn_symbols) {
            (void)entry_va;
            declare_function(fn_header,sym);
        }
        files["functions.hpp"]=fn_header.str();
        for(const auto& [fname,fvec]:file_groups) {
            std::set<std::string> group_decls;
            std::set<Address> direct_callees;
            bool need_cpuid=false;
            for(const auto ea:fvec) {
                for(const auto* pi:fn_insns.at(ea)) {
                    const auto pg=pi->pc>>12;
                    if(cpu_helper_pages.contains(pg))need_cpuid=true;
                    if(const auto dit=declarations.find(pg); dit!=declarations.end())
                        group_decls.insert(dit->second.begin(),dit->second.end());
                }
            }
            std::ostringstream src;
            const auto header_name=stable_fn_groups?std::filesystem::path(fname).stem().string()+".hpp":"functions.hpp";
            src<<"#include <win2win/compiled.hpp>\n#include <win2win/sse.hpp>\n#include \""<<header_name<<"\"\n";
            if(need_cpuid)src<<"#include <win2win/cpuid.hpp>\n";
            for(const auto& symbol:group_decls)src<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
            src<<"#if defined(_MSC_VER)\n#ifndef WR_NOINLINE\n#define WR_NOINLINE __declspec(noinline)\n#endif\n#elif defined(__GNUC__) || defined(__clang__)\n#ifndef WR_NOINLINE\n#define WR_NOINLINE __attribute__((noinline))\n#endif\n#else\n#ifndef WR_NOINLINE\n#define WR_NOINLINE\n#endif\n#endif\n";
            for(const auto ea:fvec) {
                const auto& vec=fn_insns.at(ea);
                const auto& sym=fn_symbols.at(ea);
                const auto in_fn=[&](Address dst){const auto it=insn_owner.find(dst);return it!=insn_owner.end() && it->second==ea;};
                std::set<Address> goto_targets;
                for(const auto* pi:vec) {
                    if(pi->unsupported)continue;
                    if(pi->flow==Flow::normal) {
                        if(in_fn(pi->next))goto_targets.insert(pi->next);
                    } else if(pi->flow==Flow::jump && pi->target) {
                        if(in_fn(*pi->target))goto_targets.insert(*pi->target);
                    } else if(pi->flow==Flow::call) {
                        if(pi->target && in_fn(*pi->target))goto_targets.insert(*pi->target);
                        if(in_fn(pi->next))goto_targets.insert(pi->next);
                    } else if(pi->flow==Flow::conditional && pi->target) {
                        if(in_fn(*pi->target))goto_targets.insert(*pi->target);
                        if(in_fn(pi->next))goto_targets.insert(pi->next);
                    }
                }
                const bool compact_verify=!vec.empty() && (vec.back()->pc - ea) < 65536u;
                std::ostringstream fn_table;
                if(compact_verify) {
                    for(const auto* pi:vec) {
                        const Address off=pi->pc - ea;
                        fn_table<<(off&0xffu)<<','<<((off>>8)&0xffu)<<','<<pi->raw_bytes.size()<<',';
                        for(const auto b:pi->raw_bytes)fn_table<<unsigned(b)<<',';
                    }
                }
                if(project_options.fast_codegen) {
                    src<<"namespace {\n";
                    if(compact_verify) {
                        src<<"static constexpr std::uint8_t kBytes_"<<sym<<"[]={"<<fn_table.str()<<"0};\n"
                           <<"thread_local std::uint64_t verified_epoch_"<<sym<<"=0;\n";
                    }
                    src<<"}\n";
                    if(const auto sem=project_options.semantic_index.find(ea); sem!=project_options.semantic_index.end()) {
                        src<<"// Guest VA: "<<hex(ea);
                        if(!sem->second.class_name.empty())src<<" | Class: "<<sem->second.class_name;
                        if(!sem->second.source_file.empty())src<<" | Source: "<<sem->second.source_file;
                        src<<'\n';
                    }
                    src<<"void "<<sym<<"(wr::FastCpu& s,wr::Cpu& cpu_out,wr::FlatMem& fm,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n"
                       <<"unsigned completed=run.completed;unsigned local_ran=0;const unsigned start_completed=completed;const unsigned limit=run.limit;\n"
                       <<"struct FastSync{wr::PageSliceRun& r;std::uint64_t& b;unsigned& c;unsigned& lr;unsigned sc;~FastSync() noexcept{if(c>r.completed){r.completed=c;}if(lr){const unsigned d=lr-(sc==0?1u:0u);b=(b>d)?(b-d):0u;}}} _ss{run,budget,completed,local_ran,start_completed};\n";
                    if(compact_verify) {
                        src<<"if(m.is_fast_page_table()){const auto _ep=m.exec_epoch();if(verified_epoch_"<<sym<<"!=_ep){"
                           <<"if(!wr::verify_page_bytes(m,"<<number(ea)<<",kBytes_"<<sym<<",sizeof(kBytes_"<<sym<<")-1u))"
                           <<"throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,\"self-modified code differs from its static translation\");"
                           <<"verified_epoch_"<<sym<<"=_ep;}}\n";
                    }
                    src<<"for(;;) {\nswitch(s.eip) {\n";
                    for(std::size_t fi=0;fi<vec.size();++fi) {
                        const auto& pi=*vec[fi];
                        src<<"case "<<number(pi.pc)<<": ";
                        if(goto_targets.contains(pi.pc))src<<label_name(pi.pc)<<": ";
                        src<<"{ ";
                        if(!pi.fused_setup.empty() && in_fn(pi.fused_jcc_pc)) {
                            src<<pi.fused_setup<<"\n"
                               <<"if(taken){";
                            if(in_fn(pi.fused_target)) {
                                if(pi.fused_target<=pi.pc)src<<"++local_ran;if(++completed>=limit){s.eip="<<number(pi.fused_target)<<";return;}";
                                src<<"goto "<<label_name(pi.fused_target)<<";";
                            } else {
                                src<<"s.eip="<<number(pi.fused_target)<<";++local_ran;++completed;return;";
                            }
                            src<<"}else{";
                            if(in_fn(pi.fused_next))src<<"goto "<<label_name(pi.fused_next)<<";";
                            else src<<"s.eip="<<number(pi.fused_next)<<";++local_ran;++completed;return;";
                            src<<"} }\n";
                        } else if(!pi.unsupported && pi.flow==Flow::conditional && pi.target) {
                            if(pi.observes_entry)src<<"{wr::FullCpuScope _fc(cpu_out,s);wr::observe_lifted(cpu_out,wr::LiftedTransfer::entry,"<<number(pi.pc)<<");}";
                            if(!pi.cond_prefix.empty())src<<pi.cond_prefix;
                            src<<"if("<<pi.cond_expr<<"){";
                            if(in_fn(*pi.target)) {
                                if(*pi.target<=pi.pc)src<<"++local_ran;if(++completed>=limit){s.eip="<<number(*pi.target)<<";return;}";
                                src<<"goto "<<label_name(*pi.target)<<";";
                            } else {
                                src<<"s.eip="<<number(*pi.target)<<";++local_ran;++completed;return;";
                            }
                            src<<"}else{";
                            if(in_fn(pi.next))src<<"goto "<<label_name(pi.next)<<";";
                            else src<<"s.eip="<<number(pi.next)<<";++local_ran;++completed;return;";
                            src<<"} }\n";
                        } else if(!pi.unsupported && pi.flow==Flow::normal) {
                            const bool cont_next=(fi+1<vec.size() && vec[fi+1]->pc==pi.next);
                            const bool can_strip=in_fn(pi.next);
                            src<<emit_body(can_strip?strip_trailing_eip(pi.body_str):pi.body_str);
                            if(cont_next)src<<" }\n";
                            else if(in_fn(pi.next))src<<"goto "<<label_name(pi.next)<<"; }\n";
                            else src<<"++local_ran;++completed;return; }\n";
                        } else if(!pi.unsupported && pi.flow==Flow::jump && pi.target) {
                            if(pi.observes_entry)src<<"{wr::FullCpuScope _fc(cpu_out,s);wr::observe_lifted(cpu_out,wr::LiftedTransfer::entry,"<<number(pi.pc)<<");}";
                            if(in_fn(*pi.target)) {
                                if(*pi.target<=pi.pc)src<<"++local_ran;if(++completed>=limit){s.eip="<<number(*pi.target)<<";return;}";
                                src<<"goto "<<label_name(*pi.target)<<"; }\n";
                            } else {
                                src<<"s.eip="<<number(*pi.target)<<";++local_ran;++completed;return; }\n";
                            }
                        } else if(!pi.unsupported && pi.flow==Flow::call && pi.target) {
                            src<<emit_body(pi.body_str)<<"++local_ran;if(++completed>=limit)return;";
                            const auto callee_it=fn_symbols.find(*pi.target);
                            const bool direct_call_ok=callee_it!=fn_symbols.end() && *pi.target!=ea &&
                                fn_shard.at(*pi.target)==fn_shard.at(ea) && in_fn(pi.next);
                            if(in_fn(*pi.target)) {
                                src<<"goto "<<label_name(*pi.target)<<"; }\n";
                            } else if(direct_call_ok) {
                                if(stable_fn_groups)direct_callees.insert(*pi.target);
                                src<<"if(run.allow_cross_page && run.call_depth<64u){"
                                   <<"run.completed=completed;++run.call_depth;"
                                   <<callee_it->second<<"(s,cpu_out,fm,m,budget,run);"
                                   <<"--run.call_depth;completed=run.completed;"
                                   <<"if(s.eip=="<<number(pi.next)<<" && completed<limit)goto "<<label_name(pi.next)<<";"
                                   <<"}return; }\n";
                            } else {
                                src<<"return; }\n";
                            }
                        } else if(!pi.unsupported && pi.flow==Flow::call && !pi.target && in_fn(pi.next)) {
                            src<<emit_body(pi.body_str)<<"++local_ran;if(++completed>=limit)return;"
                               <<"if(run.allow_cross_page && run.call_depth<64u){"
                               <<"static thread_local wr::U32 _ic_va=0u;"
                               <<"static thread_local wr::FastPageSliceFunction _ic_fn=nullptr;"
                               <<"wr::FastPageSliceFunction _fn=(_ic_va==s.eip)?_ic_fn:wr_lookup_fn(s.eip);"
                               <<"if(_fn){_ic_va=s.eip;_ic_fn=_fn;run.completed=completed;++run.call_depth;"
                               <<"_fn(s,cpu_out,fm,m,budget,run);--run.call_depth;completed=run.completed;"
                               <<"if(s.eip=="<<number(pi.next)<<" && completed<limit)goto "<<label_name(pi.next)<<";}}"
                               <<"return; }\n";
                        } else {
                            if(pi.unsupported)src<<"s.eip="<<number(pi.pc)<<";";
                            src<<emit_body(pi.body_str)<<"++local_ran;if(++completed>=limit || s.eip<"<<number(ea)<<" || s.eip>"<<number(vec.back()->pc)<<")return;break; }\n";
                        }
                    }
                    src<<"default:return;\n}}}\n";
                    continue;
                }
                const std::size_t words=std::max<std::size_t>(1,(vec.size()+63)/64);
                src<<"namespace {\n";
                if(compact_verify)src<<"static constexpr std::uint8_t kBytes_"<<sym<<"[]={"<<fn_table.str()<<"0};\n";
                src<<"thread_local std::uint64_t verified_epoch_"<<sym<<"=0;\n"
                   <<"thread_local bool fn_verified_"<<sym<<"=false;\n"
                   <<"thread_local std::uint64_t verified_bits_"<<sym<<"["<<words<<"]{};\n"
                   <<"[[noreturn]] WR_NOINLINE void tick_exhausted_"<<sym<<"(wr::U32 pc){throw wr::GuestFault(wr::FaultKind::budget,pc,\"execution budget exhausted\");}\n"
                   <<"WR_NOINLINE void verify_slow_"<<sym<<"(wr::Memory& m,bool fast,wr::U32 pc,std::size_t w,std::uint64_t mask,std::initializer_list<std::uint8_t> bytes){\n"
                   <<"if(fast){const auto epoch=m.exec_epoch();if(verified_epoch_"<<sym<<"!=epoch){std::memset(verified_bits_"<<sym<<",0,sizeof(verified_bits_"<<sym<<"));fn_verified_"<<sym<<"=false;verified_epoch_"<<sym<<"=epoch;}}\n"
                   <<"if(wr::check_code_cached(m,pc,bytes) && fast)verified_bits_"<<sym<<"[w]|=mask;}\n"
                   <<"}\n";
                if(const auto sem=project_options.semantic_index.find(ea); sem!=project_options.semantic_index.end()) {
                    src<<"// Guest VA: "<<hex(ea);
                    if(!sem->second.class_name.empty())src<<" | Class: "<<sem->second.class_name;
                    if(!sem->second.source_file.empty())src<<" | Source: "<<sem->second.source_file;
                    src<<'\n';
                }
                src<<"void "<<sym<<"(wr::FastCpu& s,wr::Cpu& cpu_out,wr::FlatMem& fm,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n"
                   <<"unsigned completed=run.completed;wr::U32 last_pc=run.last_pc;unsigned local_ran=0;const unsigned start_completed=completed;const unsigned limit=run.limit;\n"
                   <<"const bool budget_safe=(budget>=std::uint64_t(limit-start_completed));\n"
                   <<"struct FnSliceSync{wr::PageSliceRun& r;std::uint64_t& b;unsigned& c;wr::U32& lp;unsigned& lr;unsigned sc;bool bs;~FnSliceSync() noexcept{if(c>r.completed){r.completed=c;r.last_pc=lp;}if(bs && lr){const unsigned d=lr-(sc==0?1u:0u);b-=d;}}} _ss{run,budget,completed,last_pc,local_ran,start_completed,budget_safe};\n"
                   <<"const bool fast=m.is_fast_page_table();\n"
                   <<"bool page_ok=false;\n"
                   <<"std::uint64_t* const vbits=verified_bits_"<<sym<<";\n"
                   <<"if(fast){const auto _ep=m.exec_epoch();if(verified_epoch_"<<sym<<"!=_ep){std::memset(vbits,0,sizeof(verified_bits_"<<sym<<"));"
                   <<(compact_verify?"fn_verified_"+sym+"=wr::verify_page_bytes(m,"+number(ea)+",kBytes_"+sym+",sizeof(kBytes_"+sym+")-1u);":"fn_verified_"+sym+"=false;")
                   <<"verified_epoch_"<<sym<<"=_ep;}page_ok=fn_verified_"<<sym<<";}\n"
                   <<"for(;;) {\nswitch(s.eip) {\n";
                for(std::size_t fi=0;fi<vec.size();++fi) {
                    const auto& pi=*vec[fi];
                    const std::size_t word=fi>>6;
                    const std::uint64_t bit_mask=std::uint64_t{1}<<(fi&63);
                    src<<"case "<<number(pi.pc)<<": ";
                    if(goto_targets.contains(pi.pc))src<<label_name(pi.pc)<<": ";
                    src<<"{ if(!budget_safe && completed){if(!budget)tick_exhausted_"<<sym<<"("<<number(pi.pc)<<");--budget;}"
                       <<"if(!page_ok && (!fast || !(vbits["<<word<<"]&"<<bit_mask<<"ull)))"
                       <<"verify_slow_"<<sym<<"(m,fast,"<<number(pi.pc)<<','<<word<<','<<bit_mask<<"ull,{"<<pi.bytes_str<<"});\n";
                    if(is_nonfaulting_straight(pi) &&
                       (fi==0 || !is_nonfaulting_straight(*vec[fi-1]) || pi.pc!=vec[fi-1]->next || graph.blocks.contains(pi.pc))) {
                        std::size_t end_i=fi+1;
                        while(end_i<vec.size() && (end_i-fi)<16u &&
                              vec[end_i]->pc==vec[end_i-1]->next &&
                              !graph.blocks.contains(vec[end_i]->pc) &&
                              is_nonfaulting_straight(*vec[end_i]))++end_i;
                        const std::size_t clen=end_i-fi;
                        if(clen>=2u) {
                            const Address after_pc=vec[end_i-1]->next;
                            src<<"if(page_ok && budget_safe && completed+"<<clen<<"u<=limit){\n";
                            for(std::size_t k=fi;k<end_i;++k)src<<strip_trailing_eip(vec[k]->body_str);
                            src<<"s.eip="<<number(after_pc)<<";last_pc="<<number(vec[end_i-1]->pc)<<";completed+="<<clen<<"u;local_ran+="<<clen<<"u;"
                               <<"if(completed==limit)return;"<<(in_fn(after_pc)?"goto "+label_name(after_pc)+";":"return;")<<"}\n";
                        }
                    }
                    if(!pi.fused_setup.empty() && in_fn(pi.fused_jcc_pc)) {
                        src<<"if(page_ok && budget_safe && completed+2u<=limit){\n"
                           <<pi.fused_setup<<"\n"
                           <<"s.eip=taken?"<<number(pi.fused_target)<<':'<<number(pi.fused_next)<<";\n"
                           <<"last_pc="<<number(pi.fused_jcc_pc)<<";completed+=2u;local_ran+=2u;if(completed==limit)return;\n"
                           <<"if(taken){"<<(in_fn(pi.fused_target)?"goto "+label_name(pi.fused_target)+";":"return;")
                           <<"}else{"<<(in_fn(pi.fused_next)?"goto "+label_name(pi.fused_next)+";":"return;")<<"}\n}\n";
                    }
                    if(!pi.unsupported && pi.flow==Flow::conditional && pi.target) {
                        if(pi.observes_entry)src<<"{wr::FullCpuScope _fc(cpu_out,s);wr::observe_lifted(cpu_out,wr::LiftedTransfer::entry,"<<number(pi.pc)<<");}\n";
                        if(!pi.cond_prefix.empty())src<<pi.cond_prefix<<"\n";
                        src<<"const bool taken=("<<pi.cond_expr<<");s.eip=taken?"<<number(*pi.target)<<':'<<number(pi.next)<<";\n"
                           <<"last_pc="<<number(pi.pc)<<";++local_ran;if(++completed==limit)return;\n"
                           <<"if(taken){"<<(in_fn(*pi.target)?"goto "+label_name(*pi.target)+";":"return;")
                           <<"}else{"<<(in_fn(pi.next)?"goto "+label_name(pi.next)+";":"return;")<<"}\n}\n";
                    } else if(!pi.unsupported && pi.flow==Flow::normal) {
                        src<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";++local_ran;";
                        if(in_fn(pi.next))src<<"if(++completed==limit)return;goto "<<label_name(pi.next)<<"; }\n";
                        else src<<"++completed;return; }\n";
                    } else if(!pi.unsupported && pi.flow==Flow::jump && pi.target) {
                        src<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";++local_ran;";
                        if(in_fn(*pi.target))src<<"if(++completed==limit)return;goto "<<label_name(*pi.target)<<"; }\n";
                        else src<<"++completed;return; }\n";
                    } else if(!pi.unsupported && pi.flow==Flow::call && pi.target) {
                        src<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";++local_ran;if(++completed==limit)return;";
                        const auto callee_it=fn_symbols.find(*pi.target);
                        const bool direct_call_ok=callee_it!=fn_symbols.end() && *pi.target!=ea &&
                            fn_shard.at(*pi.target)==fn_shard.at(ea) && in_fn(pi.next);
                        if(in_fn(*pi.target)) {
                            src<<"goto "<<label_name(*pi.target)<<"; }\n";
                        } else if(direct_call_ok) {
                            if(stable_fn_groups)direct_callees.insert(*pi.target);
                            src<<"if(budget_safe && run.allow_cross_page && run.call_depth<64u){"
                               <<"run.completed=completed;run.last_pc=last_pc;++run.call_depth;"
                               <<callee_it->second<<"(s,cpu_out,fm,m,budget,run);"
                               <<"--run.call_depth;completed=run.completed;last_pc=run.last_pc;"
                               <<"if(s.eip=="<<number(pi.next)<<" && completed<limit)goto "<<label_name(pi.next)<<";"
                               <<"}return; }\n";
                        } else {
                            src<<"return; }\n";
                        }
                    } else {
                        src<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";++local_ran;if(++completed==limit || s.eip<"<<number(ea)<<" || s.eip>"<<number(vec.back()->pc)<<")return;break; }\n";
                    }
                }
                src<<"default:return;\n}}}\n";
            }
            if(stable_fn_groups) {
                std::ostringstream local_header;
                local_header<<fn_header_start;
                for(const auto callee:direct_callees)declare_function(local_header,fn_symbols.at(callee));
                files[header_name]=local_header.str();
            }
            files[fname]=src.str();
            page_files.push_back(fname);
        }
        dispatch<<"#include <algorithm>\n#include <vector>\n#include \"functions.hpp\"\n";
        if(!fn_insns.empty()) {
            dispatch<<"struct FnTableEntry { wr::U32 start; wr::U32 end; wr::FastPageSliceFunction fn; };\n";
            dispatch<<"static constexpr FnTableEntry kFunctions[]={\n";
            for(const auto& [ea,vec]:fn_insns) {
                dispatch<<"{"<<number(ea)<<','<<number(vec.back()->pc+1u)<<",&"<<fn_symbols.at(ea)<<"},\n";
            }
            dispatch<<"};\n";
            dispatch<<"wr::FastPageSliceFunction wr_lookup_fn(wr::U32 pc) noexcept {\n"
                    <<"static const struct FastTable {\n"
                    <<"wr::U32 base{}; wr::U32 slots{}; std::vector<wr::U32> idx;\n"
                    <<"FastTable() {\n"
                    <<"constexpr std::size_t n=sizeof(kFunctions)/sizeof(kFunctions[0]);\n"
                    <<"base=kFunctions[0].start & ~15u;\n"
                    <<"wr::U32 max_va=base;\n"
                    <<"for(std::size_t i=0;i<n;++i){if(kFunctions[i].start>=base && kFunctions[i].start-base<(64u<<20))max_va=kFunctions[i].start;}\n"
                    <<"slots=((max_va-base)>>4)+1u;\n"
                    <<"idx.assign(slots,0xffffffffu);\n"
                    <<"for(std::size_t i=0;i<n;++i){const wr::U32 st=kFunctions[i].start;if((st&15u)==0u && st>=base){const wr::U32 sl=(st-base)>>4;if(sl<slots)idx[sl]=wr::U32(i);}}\n"
                    <<"}\n} kFast;\n"
                    <<"if((pc&15u)==0u && pc>=kFast.base){const wr::U32 sl=(pc-kFast.base)>>4;if(sl<kFast.slots){const wr::U32 i=kFast.idx[sl];if(i!=0xffffffffu)return kFunctions[i].fn;}}\n"
                    <<"constexpr auto kBegin=kFunctions; constexpr auto kEnd=kFunctions+(sizeof(kFunctions)/sizeof(kFunctions[0]));\n"
                    <<"const auto it=std::upper_bound(kBegin,kEnd,pc,[](wr::U32 v,const FnTableEntry& e){return v<e.start;});\n"
                    <<"if(it==kBegin)return nullptr;\n"
                    <<"const auto& entry=*std::prev(it);\n"
                    <<"return (pc<entry.end)?entry.fn:nullptr;\n}\n";
            dispatch<<"void compiled_step_slice(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n";
            dispatch<<"wr::FastCpu s(cpu_out);\nwr::FastCpuSync _sync{cpu_out,s};\nwr::FlatMem fm(m);\n";
            dispatch<<"while(run.completed<run.limit) {\n";
            dispatch<<"wr::FastPageSliceFunction fn=wr_lookup_fn(s.eip);\n";
            dispatch<<"if(!fn)return;\n";
            dispatch<<"const unsigned before=run.completed;\n";
            dispatch<<"fn(s,cpu_out,fm,m,budget,run);\n";
            dispatch<<"if(run.completed==before || !run.allow_cross_page)return;\n";
            dispatch<<"}\n}\n";
            dispatch<<"bool compiled_step(wr::Cpu& s,wr::Memory& m,std::uint64_t& budget) { wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;compiled_step_slice(s,m,budget,run);return run.completed!=0; }\n";
        } else {
            dispatch<<"wr::FastPageSliceFunction wr_lookup_fn(wr::U32) noexcept { return nullptr; }\n";
            dispatch<<"void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&) {}\n";
            dispatch<<"bool compiled_step(wr::Cpu&,wr::Memory&,std::uint64_t&) { return false; }\n";
        }
    } else {
    page_files.reserve(page_insns.size());
    for(const auto& [page,insns]:page_insns) {
        std::set<Address> goto_targets;
        for(const auto& pi:insns) {
            if(pi.unsupported)continue;
            if(pi.flow==Flow::normal) {
                if(in_page(page,pi.next))goto_targets.insert(pi.next);
            } else if((pi.flow==Flow::jump || pi.flow==Flow::call) && pi.target) {
                if(in_page(page,*pi.target))goto_targets.insert(*pi.target);
            } else if(pi.flow==Flow::conditional && pi.target) {
                if(in_page(page,*pi.target))goto_targets.insert(*pi.target);
                if(in_page(page,pi.next))goto_targets.insert(pi.next);
            }
        }
        const auto ptag=std::to_string(page);
        std::ostringstream body_stream;
        for(std::size_t ii=0;ii<insns.size();++ii) {
            const auto& pi=insns[ii];
            if(const auto sem=project_options.semantic_index.find(pi.pc); sem!=project_options.semantic_index.end()) {
                body_stream<<"// fn: "<<sem->second.name;
                if(!sem->second.source_file.empty())body_stream<<" ("<<sem->second.source_file<<")";
                body_stream<<'\n';
            }
            const std::size_t word=pi.idx>>6;
            const std::uint64_t bit_mask=std::uint64_t{1}<<(pi.idx&63);
            body_stream<<"case "<<number(pi.pc)<<": ";
            if(goto_targets.contains(pi.pc))body_stream<<label_name(pi.pc)<<": ";
            body_stream<<"{ if(!budget_safe && completed){if(!budget)tick_exhausted_"<<ptag<<"("<<number(pi.pc)<<");--budget;}"
                       <<"if(!page_ok && (!fast || !(vbits["<<word<<"]&"<<bit_mask<<"ull)))"
                       <<"verify_slow_"<<ptag<<"(m,fast,"<<number(pi.pc)<<','<<word<<','<<bit_mask<<"ull,{"<<pi.bytes_str<<"});\n";
            if(is_nonfaulting_straight(pi) &&
               (ii==0 || !is_nonfaulting_straight(insns[ii-1]) || pi.pc!=insns[ii-1].next || graph.blocks.contains(pi.pc))) {
                std::size_t end_i=ii+1;
                while(end_i<insns.size() && (end_i-ii)<16u &&
                      insns[end_i].pc==insns[end_i-1].next &&
                      !graph.blocks.contains(insns[end_i].pc) &&
                      is_nonfaulting_straight(insns[end_i]))++end_i;
                const std::size_t clen=end_i-ii;
                if(clen>=2u) {
                    const Address after_pc=insns[end_i-1].next;
                    body_stream<<"if(page_ok && budget_safe && completed+"<<clen<<"u<=limit){\n";
                    for(std::size_t k=ii;k<end_i;++k)body_stream<<strip_trailing_eip(insns[k].body_str);
                    body_stream<<"s.eip="<<number(after_pc)<<";last_pc="<<number(insns[end_i-1].pc)<<";completed+="<<clen<<"u;"
                               <<"if(completed==limit)return;"<<(in_page(page,after_pc)?"goto "+label_name(after_pc)+";":"return;")<<"}\n";
                }
            }
            if(!pi.fused_setup.empty()) {
                body_stream<<"if(page_ok && budget_safe && completed+2u<=limit){\n"
                           <<pi.fused_setup<<"\n"
                           <<"s.eip=taken?"<<number(pi.fused_target)<<':'<<number(pi.fused_next)<<";\n"
                           <<"last_pc="<<number(pi.fused_jcc_pc)<<";completed+=2u;if(completed==limit)return;\n"
                           <<"if(taken){"<<(in_page(page,pi.fused_target)?"goto "+label_name(pi.fused_target)+";":"return;")
                           <<"}else{"<<(in_page(page,pi.fused_next)?"goto "+label_name(pi.fused_next)+";":"return;")<<"}\n}\n";
            }
            if(!pi.unsupported && pi.flow==Flow::conditional && pi.target) {
                if(pi.observes_entry)body_stream<<"{wr::FullCpuScope _fc(cpu_out,s);wr::observe_lifted(cpu_out,wr::LiftedTransfer::entry,"<<number(pi.pc)<<");}\n";
                if(!pi.cond_prefix.empty())body_stream<<pi.cond_prefix<<"\n";
                body_stream<<"const bool taken=("<<pi.cond_expr<<");s.eip=taken?"<<number(*pi.target)<<':'<<number(pi.next)<<";\n"
                           <<"last_pc="<<number(pi.pc)<<";if(++completed==limit)return;\n"
                           <<"if(taken){"<<(in_page(page,*pi.target)?"goto "+label_name(*pi.target)+";":"return;")
                           <<"}else{"<<(in_page(page,pi.next)?"goto "+label_name(pi.next)+";":"return;")<<"}\n}\n";
            } else if(!pi.unsupported && pi.flow==Flow::normal) {
                body_stream<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";";
                if(in_page(page,pi.next))body_stream<<"if(++completed==limit)return;goto "<<label_name(pi.next)<<"; }\n";
                else body_stream<<"++completed;return; }\n";
            } else if(!pi.unsupported && (pi.flow==Flow::jump || pi.flow==Flow::call) && pi.target) {
                body_stream<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";";
                if(in_page(page,*pi.target))body_stream<<"if(++completed==limit)return;goto "<<label_name(*pi.target)<<"; }\n";
                else body_stream<<"++completed;return; }\n";
            } else {
                body_stream<<emit_body(pi.body_str)<<"last_pc="<<number(pi.pc)<<";if(++completed==limit || (s.eip>>12)!="<<page<<"u)return;break; }\n";
            }
        }
        const auto name="code_page_"+std::to_string(page);std::ostringstream source;
        const std::size_t words=std::max<std::size_t>(1,(page_counts[page]+63)/64);
        std::ostringstream page_table;
        for(const auto& pi:insns) {
            const Address off=pi.pc&4095u;
            page_table<<(off&0xffu)<<','<<((off>>8)&0xffu)<<','<<pi.raw_bytes.size()<<',';
            for(const auto b:pi.raw_bytes)page_table<<unsigned(b)<<',';
        }
        source<<"#include <win2win/compiled.hpp>\n#include <win2win/sse.hpp>\n";
        if(cpu_helper_pages.contains(page))source<<"#include <win2win/cpuid.hpp>\n";
        for(const auto& symbol:declarations[page])source<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
        source<<"#if defined(_MSC_VER)\n#ifndef WR_NOINLINE\n#define WR_NOINLINE __declspec(noinline)\n#endif\n#elif defined(__GNUC__) || defined(__clang__)\n#ifndef WR_NOINLINE\n#define WR_NOINLINE __attribute__((noinline))\n#endif\n#else\n#ifndef WR_NOINLINE\n#define WR_NOINLINE\n#endif\n#endif\n"
              <<"namespace {\n"
              <<"static constexpr std::uint8_t kPageBytes_"<<ptag<<"[]={"<<page_table.str()<<"0};\n"
              <<"thread_local std::uint64_t verified_epoch_"<<ptag<<"=0;\n"
              <<"thread_local bool page_verified_"<<ptag<<"=false;\n"
              <<"thread_local std::uint64_t verified_bits_"<<ptag<<"["<<words<<"]{};\n"
              <<"[[noreturn]] WR_NOINLINE void tick_exhausted_"<<ptag<<"(wr::U32 pc){throw wr::GuestFault(wr::FaultKind::budget,pc,\"execution budget exhausted\");}\n"
              <<"WR_NOINLINE void verify_slow_"<<ptag<<"(wr::Memory& m,bool fast,wr::U32 pc,std::size_t w,std::uint64_t mask,std::initializer_list<std::uint8_t> bytes){\n"
              <<"if(fast){const auto epoch=m.exec_epoch();if(verified_epoch_"<<ptag<<"!=epoch){std::memset(verified_bits_"<<ptag<<",0,sizeof(verified_bits_"<<ptag<<"));page_verified_"<<ptag<<"=false;verified_epoch_"<<ptag<<"=epoch;}}\n"
              <<"if(wr::check_code_cached(m,pc,bytes) && fast)verified_bits_"<<ptag<<"[w]|=mask;}\n"
              <<"}\n"
              <<"void "<<name<<"_slice(wr::FastCpu& s,wr::Cpu& cpu_out,wr::FlatMem& fm,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n"
              <<"unsigned completed=run.completed;wr::U32 last_pc=run.last_pc;const unsigned start_completed=completed;const unsigned limit=run.limit;\n"
              <<"const bool budget_safe=(budget>=std::uint64_t(limit-start_completed));\n"
              <<"struct SliceSync{wr::PageSliceRun& r;std::uint64_t& b;unsigned& c;wr::U32& lp;unsigned sc;bool bs;~SliceSync() noexcept{r.completed=c;r.last_pc=lp;if(bs && c>sc){const unsigned d=c-sc-(sc==0?1u:0u);b-=d;}}} _ss{run,budget,completed,last_pc,start_completed,budget_safe};\n"
              <<"const bool fast=m.is_fast_page_table();\n"
              <<"bool page_ok=false;\n"
              <<"std::uint64_t* const vbits=verified_bits_"<<ptag<<";\n"
              <<"if(fast){const auto _ep=m.exec_epoch();if(verified_epoch_"<<ptag<<"!=_ep){std::memset(vbits,0,sizeof(verified_bits_"<<ptag<<"));page_verified_"<<ptag<<"=wr::verify_page_bytes(m,"<<number(page<<12)<<",kPageBytes_"<<ptag<<",sizeof(kPageBytes_"<<ptag<<")-1u);verified_epoch_"<<ptag<<"=_ep;}page_ok=page_verified_"<<ptag<<";}\n"
              <<"for(;;) {\n"
              <<"switch(s.eip) {\n"<<body_stream.str()<<"default:return;\n}}}\n"
              <<"bool "<<name<<"(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget) { wr::FastCpu s(cpu_out);wr::FastCpuSync _sync{cpu_out,s};wr::FlatMem fm(m);wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;"<<name<<"_slice(s,cpu_out,fm,m,budget,run);return run.completed!=0; }\n";
        files[name+".cpp"]=source.str();dispatch<<"void "<<name<<"_slice(wr::FastCpu&,wr::Cpu&,wr::FlatMem&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&);\n";page_files.push_back(name+".cpp");
    }
    if(!page_insns.empty()) {
        const std::uint32_t min_page=page_insns.begin()->first;
        constexpr std::uint32_t max_table_span=16384u;
        std::uint32_t table_end=min_page;
        for(const auto& [page,insns]:page_insns) {
            (void)insns;
            if(page-min_page<max_table_span)table_end=page+1;
        }
        const std::uint32_t table_span=table_end-min_page;
        dispatch<<"static constexpr wr::FastPageSliceFunction kPrimaryPages["<<table_span<<"]={\n";
        for(std::uint32_t p=min_page;p<table_end;++p) {
            if(page_insns.contains(p))dispatch<<"&code_page_"<<p<<"_slice,\n";
            else dispatch<<"nullptr,\n";
        }
        dispatch<<"};\n";
        dispatch<<"void compiled_step_slice(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n";
        dispatch<<"wr::FastCpu s(cpu_out);\n";
        dispatch<<"wr::FastCpuSync _sync{cpu_out,s};\n";
        dispatch<<"wr::FlatMem fm(m);\n";
        dispatch<<"while(run.completed<run.limit) {\n";
        dispatch<<"const wr::U32 page=s.eip>>12;\n";
        dispatch<<"const wr::U32 idx=page-"<<min_page<<"u;\n";
        dispatch<<"wr::FastPageSliceFunction fn=nullptr;\n";
        dispatch<<"if(idx<"<<table_span<<"u)fn=kPrimaryPages[idx];\n";
        bool has_overflow=false;
        for(const auto& [page,insns]:page_insns) {
            (void)insns;
            if(page>=table_end){has_overflow=true;break;}
        }
        if(has_overflow) {
            dispatch<<"else switch(page) {\n";
            for(const auto& [page,insns]:page_insns) {
                (void)insns;
                if(page>=table_end)dispatch<<"case "<<page<<":fn=&code_page_"<<page<<"_slice;break;\n";
            }
            dispatch<<"default:break;\n}\n";
        }
        dispatch<<"if(!fn)return;\n";
        dispatch<<"const unsigned before=run.completed;\n";
        dispatch<<"fn(s,cpu_out,fm,m,budget,run);\n";
        dispatch<<"if(run.completed==before || !run.allow_cross_page)return;\n";
        dispatch<<"}\n}\n";
        dispatch<<"bool compiled_step(wr::Cpu& s,wr::Memory& m,std::uint64_t& budget) { wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;compiled_step_slice(s,m,budget,run);return run.completed!=0; }\n";
    } else {
        dispatch<<"void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&) {}\n";
        dispatch<<"bool compiled_step(wr::Cpu&,wr::Memory&,std::uint64_t&) { return false; }\n";
    }
    }
    files["dispatch.cpp"]=dispatch.str();
    if(!hot_blocks.empty()) {
        std::ostringstream hot;
        hot<<"#include <win2win/compiled.hpp>\n#include <win2win/hot_block.hpp>\n#include <win2win/sse.hpp>\n";
        std::set<std::string> hot_symbols;
        for(const auto& [entry,addresses]:hot_blocks) {
            (void)addresses;
            const auto found=declarations.find(entry>>12);
            if(found!=declarations.end())hot_symbols.insert(found->second.begin(),found->second.end());
        }
        for(const auto& symbol:hot_symbols)hot<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
        hot<<"void compiled_hot_block(wr::Cpu& s,wr::Memory& m,std::uint64_t& budget,wr::HotBlockRun& run) {\n[[maybe_unused]] auto& cpu_out=s;\nwr::FlatMem fm(m);\nswitch(s.eip) {\n";
        for(const auto& [entry,addresses]:hot_blocks) {
            hot<<"case "<<number(entry)<<":\n";
            for(const auto pc:addresses) {
                hot<<"{ if(run.completed==run.limit || s.eip==run.stop_before)return;\n"
                   <<"if(run.completed)wr::tick(budget,s.eip);\n"<<hot_bodies.at(pc)
                   <<"run.last_pc="<<number(pc)<<"; ++run.completed; }\n";
            }
            hot<<"return;\n";
        }
        hot<<"default:return;\n}}\n";
        files["hot_blocks.cpp"]=hot.str();
        cmake<<"hot_blocks.cpp\n";
    }
    const bool use_dll_shards=page_files.size()>2000;
    if(!use_dll_shards) {
        for(const auto& pf:page_files)cmake<<pf<<'\n';
    }
    std::string out_name="recompiled_program";
    if(!project_options.output_name.empty()) {
        std::string clean;
        for(unsigned char c:project_options.output_name) {
            if(c!='"' && c!='\\' && c!='/' && c!='\n' && c!='\r' && c!=';')clean.push_back(char(c));
        }
        if(!clean.empty())out_name=clean;
    }
    cmake<<")\ntarget_link_libraries(recompiled_program PRIVATE win2win_guest)\n"
         <<"set(WIN2WIN_OUTPUT_NAME \""<<out_name<<"\" CACHE STRING \"Output executable base name\")\n"
         <<"set_target_properties(recompiled_program PROPERTIES OUTPUT_NAME \"${WIN2WIN_OUTPUT_NAME}\")\n"
         <<"target_precompile_headers(recompiled_program PRIVATE <win2win/compiled.hpp> <win2win/sse.hpp>)\n"
         <<"option(WIN2WIN_UNITY_BUILD \"Batch generated code_page_*.cpp units for faster full rebuilds\" ON)\n"
         <<"option(WIN2WIN_FAST_AVX2 \"Enable AVX2 codegen on generated pages\" OFF)\n"
         <<"option(WIN2WIN_COMPACT_CODE \"Optimize generated pages for size (/Os / -Os) to improve i-cache and reduce DLL shards\" OFF)\n"
         <<"option(WIN2WIN_PGO_GEN \"Build with MSVC Profile-Guided Optimization instrumentation (/GL /LTCG:PGINSTRUMENT)\" OFF)\n"
         <<"option(WIN2WIN_PGO_USE \"Build with MSVC Profile-Guided Optimization profile (/GL /LTCG:PGOPTIMIZE)\" OFF)\n"
         <<"set(WIN2WIN_UNITY_BATCH_SIZE 16 CACHE STRING \"Pages per unity batch when WIN2WIN_UNITY_BUILD=ON\")\n"
         <<"if(MSVC)\n"
         <<"  target_compile_options(recompiled_program PRIVATE /bigobj)\n"
         <<"  target_link_options(recompiled_program PRIVATE /OPT:REF /OPT:ICF)\n"
         <<"  if(WIN2WIN_FAST_AVX2)\n"
         <<"    target_compile_options(recompiled_program PRIVATE /arch:AVX2)\n"
         <<"  endif()\n"
         <<"  if(WIN2WIN_COMPACT_CODE)\n"
         <<"    target_compile_options(recompiled_program PRIVATE /Os)\n"
         <<"  endif()\n"
         <<"  if(WIN2WIN_PGO_GEN)\n"
         <<"    target_compile_options(recompiled_program PRIVATE /GL)\n"
         <<"    target_link_options(recompiled_program PRIVATE /LTCG:PGINSTRUMENT)\n"
         <<"  elseif(WIN2WIN_PGO_USE)\n"
         <<"    target_compile_options(recompiled_program PRIVATE /GL)\n"
         <<"    target_link_options(recompiled_program PRIVATE /LTCG:PGOPTIMIZE)\n"
         <<"  endif()\n"
         <<"else()\n"
         <<"  if(WIN2WIN_FAST_AVX2)\n"
         <<"    target_compile_options(recompiled_program PRIVATE -mavx2)\n"
         <<"  endif()\n"
         <<"  if(WIN2WIN_COMPACT_CODE)\n"
         <<"    target_compile_options(recompiled_program PRIVATE -Os)\n"
         <<"  endif()\n"
         <<"endif()\n"
         <<"if(WIN2WIN_UNITY_BUILD)\n";
    if(stable_fn_groups) {
        cmake<<"  set_target_properties(recompiled_program PROPERTIES UNITY_BUILD ON UNITY_BUILD_MODE GROUP)\n";
        for(const auto& [file,group]:unity_groups)
            cmake<<"  set_source_files_properties("<<file<<" PROPERTIES UNITY_GROUP range_"<<group<<")\n";
    } else {
        cmake<<"  set_target_properties(recompiled_program PROPERTIES UNITY_BUILD ON UNITY_BUILD_BATCH_SIZE \"${WIN2WIN_UNITY_BATCH_SIZE}\")\n";
    }
    cmake<<"  set_source_files_properties(main.cpp dispatch.cpp PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)\n"
         <<"endif()\n";
    if(use_dll_shards) {
        const std::size_t pages_per_shard=project_options.function_lift?300u:1400u;
        const std::size_t num_shards=(page_files.size()+pages_per_shard-1)/pages_per_shard;
        for(std::size_t s=0;s<num_shards;++s) {
            const std::size_t begin=s*pages_per_shard;
            const std::size_t end=std::min(page_files.size(),begin+pages_per_shard);
            const std::string sname="code_shard_"+std::to_string(s);
            cmake<<"add_library("<<sname<<" SHARED\n";
            for(std::size_t k=begin;k<end;++k)cmake<<page_files[k]<<'\n';
            cmake<<")\n"
                 <<"set_target_properties("<<sname<<" PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)\n"
                 <<"target_link_libraries("<<sname<<" PRIVATE win2win_core win2win_native)\n"
                 <<"target_precompile_headers("<<sname<<" PRIVATE <win2win/compiled.hpp> <win2win/sse.hpp>)\n"
                 <<"if(WIN2WIN_UNITY_BUILD)\n"
                 <<"  set_target_properties("<<sname<<" PROPERTIES UNITY_BUILD ON UNITY_BUILD_BATCH_SIZE \"${WIN2WIN_UNITY_BATCH_SIZE}\")\n"
                 <<"endif()\n"
                 <<"if(MSVC)\n"
                 <<"  target_compile_options("<<sname<<" PRIVATE /bigobj)\n"
                 <<"  target_link_options("<<sname<<" PRIVATE /OPT:REF /OPT:ICF)\n"
                 <<"  if(WIN2WIN_FAST_AVX2)\n"
                 <<"    target_compile_options("<<sname<<" PRIVATE /arch:AVX2)\n"
                 <<"  endif()\n"
                 <<"  if(WIN2WIN_COMPACT_CODE)\n"
                 <<"    target_compile_options("<<sname<<" PRIVATE /Os)\n"
                 <<"  endif()\n"
                 <<"  if(WIN2WIN_PGO_GEN)\n"
                 <<"    target_compile_options("<<sname<<" PRIVATE /GL)\n"
                 <<"    target_link_options("<<sname<<" PRIVATE /LTCG:PGINSTRUMENT)\n"
                 <<"  elseif(WIN2WIN_PGO_USE)\n"
                 <<"    target_compile_options("<<sname<<" PRIVATE /GL)\n"
                 <<"    target_link_options("<<sname<<" PRIVATE /LTCG:PGOPTIMIZE)\n"
                 <<"  endif()\n"
                 <<"else()\n"
                 <<"  if(WIN2WIN_FAST_AVX2)\n"
                 <<"    target_compile_options("<<sname<<" PRIVATE -mavx2)\n"
                 <<"  endif()\n"
                 <<"  if(WIN2WIN_COMPACT_CODE)\n"
                 <<"    target_compile_options("<<sname<<" PRIVATE -Os)\n"
                 <<"  endif()\n"
                 <<"endif()\n"
                 <<"target_link_libraries(recompiled_program PRIVATE "<<sname<<")\n";
        }
    }
    files["CMakeLists.txt"]=cmake.str();
    // Fingerprint the emitted instruction-address set independently of the
    // input PE identity. Encode sorted addresses as little-endian DWORDs.
    std::vector<std::uint8_t> instruction_map;
    instruction_map.reserve(graph.instructions.size()*sizeof(Address));
    for(const auto& [address,instruction]:graph.instructions) {
        (void)instruction;
        for(unsigned shift=0;shift<32;shift+=8)instruction_map.push_back(std::uint8_t(address>>shift));
    }
    const auto image_sha256=sha256(image.bytes);
    const auto instruction_map_sha256=sha256(instruction_map);
    if(project_options.guest_symbols) {
        struct SymbolLocation { std::string_view file,symbol; std::size_t line{}; };
        std::map<Address,SymbolLocation> locations;
        for(const auto& file:page_files) {
            std::string_view source=files.at(file);
            std::string_view symbol;
            std::size_t line=0;
            while(!source.empty()) {
                ++line;
                const auto end=source.find('\n');
                const auto text=source.substr(0,end);
                source=end==std::string_view::npos?std::string_view{}:source.substr(end+1);
                if(text.starts_with("void ")) {
                    const auto signature=text.find("(wr::FastCpu&");
                    if(signature!=std::string_view::npos)symbol=text.substr(5,signature-5);
                }
                if(!text.starts_with("case 0x") || symbol.empty())continue;
                const auto suffix=text.find("u:",7);
                if(suffix==std::string_view::npos)continue;
                Address address{};
                const auto parsed=std::from_chars(text.data()+7,text.data()+suffix,address,16);
                if(parsed.ec!=std::errc{} || parsed.ptr!=text.data()+suffix ||
                   !graph.instructions.contains(address) || !locations.emplace(address,SymbolLocation{file,symbol,line}).second)
                    throw std::runtime_error("unexpected guest symbol case in "+file);
            }
        }
        if(locations.size()!=graph.instructions.size())
            throw std::runtime_error("guest symbol map does not cover the emitted instruction map");
        std::ostringstream symbols;
        symbols<<"win2win.guest-symbols.v1\t"<<image_sha256<<'\t'<<instruction_map_sha256<<'\n';
        symbols<<"guest_address\tguest_function_entry\thost_symbol\tsource\tline\n";
        for(const auto& [address,location]:locations) {
            symbols<<hex(address)<<'\t';
            const auto owner=std::upper_bound(fn_entries.begin(),fn_entries.end(),address);
            if(owner!=fn_entries.begin()) {
                const auto entry=*std::prev(owner);
                const auto shares_section=[&](const Image& current) {
                    if(entry<current.base || std::uint64_t(address)>=std::uint64_t(current.base)+current.size)
                        return false;
                    return std::any_of(current.sections.begin(),current.sections.end(),[&](const auto& section) {
                        const auto begin=std::uint64_t(current.base)+section.rva;
                        return entry>=begin && std::uint64_t(address)<begin+section.span();
                    });
                };
                if(shares_section(image) || std::any_of(modules.begin(),modules.end(),[&](const auto& module) {
                    return shares_section(module.image);
                }))symbols<<hex(entry);
            }
            symbols<<'\t'<<location.symbol<<'\t'<<location.file<<'\t'<<location.line<<'\n';
        }
        files["guest-symbols.tsv"]=symbols.str();
    }
    std::ostringstream main;
    main<<"#include <win2win/process.hpp>\nbool compiled_step(wr::Cpu&,wr::Memory&,std::uint64_t&);\n"
        <<"void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&);\n";
    if(!hot_blocks.empty()) {
        main<<"void compiled_hot_block(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::HotBlockRun&);\n";
        main<<"constexpr wr::U32 hot_entries[]={";
        for(const auto& [entry,addresses]:hot_blocks){(void)addresses;main<<number(entry)<<',';}
        main<<"};\n";
    }
    if(!modules.empty()) {
        main<<"constexpr wr::ModuleExpectation modules[]={\n";
        for(const auto& module:modules)
            main<<"{"<<quote(module.name)<<','<<quote(module.sha256)<<','<<module.image.base<<"},\n";
        main<<"};\n";
    }
    main<<"int main(int argc,char** argv){return wr::run_program(argc,argv,compiled_step,"
        <<quote(image_sha256)<<','<<quote(instruction_map_sha256);
    if(!modules.empty())main<<",modules";
    else main<<",{}";
    if(!hot_blocks.empty())main<<",compiled_hot_block,hot_entries";
    else main<<",nullptr,{}";
    main<<",compiled_step_slice);}\n";
    files["main.cpp"]=main.str();

    std::ostringstream manifest;
    manifest<<"{\"schema\":\"win2win.program.v1\",\"sha256\":"<<quote(image_sha256)
        <<",\"fixed_image_base\":"<<image.base
        <<",\"entry\":"<<graph.entry
        <<",\"instructions\":"<<graph.instructions.size()
        <<",\"instruction_map_sha256\":"<<quote(instruction_map_sha256)
        <<",\"modules\":[";
    bool first_module=true;
    for(const auto& module:modules) {
        if(!first_module)manifest<<',';
        first_module=false;
        manifest<<"{\"name\":"<<quote(module.name)<<",\"sha256\":"<<quote(module.sha256)
                <<",\"fixed_image_base\":"<<module.image.base<<'}';
    }
    manifest<<']';
    if(!project_options.fast_x87_entries.empty()) {
        manifest<<",\"fast_x87_entries\":[";
        bool first=true;
        for(const auto entry:project_options.fast_x87_entries) {
            if(!first)manifest<<',';
            first=false;
            manifest<<entry;
        }
        manifest<<']';
    }
    if(!hot_blocks.empty()) {
        manifest<<",\"hot_blocks\":[";
        bool first=true;
        for(const auto& [entry,addresses]:hot_blocks) {
            if(!first)manifest<<',';
            first=false;
            manifest<<"{\"entry\":"<<entry<<",\"instruction_count\":"<<addresses.size()<<'}';
        }
        manifest<<']';
    }
    if(!modules.empty()) {
        manifest<<",\"lifted_imports\":[";
        bool first_binding=true;
        std::vector<std::pair<const Import*,std::string_view>> unbundled_delays;
        const auto emit_binding=[&](const Import& item,std::string_view importer,bool delay) {
            auto target_module=pe_module_name(item.dll);
            if(target_module.find('.')==std::string::npos)target_module+=".dll";
            const auto module=std::find_if(modules.begin(),modules.end(),
                                          [&](const auto& candidate){return candidate.name==target_module;});
            if(module==modules.end()) {
                if(delay)unbundled_delays.emplace_back(&item,importer);
                return;
            }
            const auto linked=resolve_lifted_export(modules,target_module,item.name);
            if(!first_binding)manifest<<',';
            first_binding=false;
            manifest<<"{\"importer\":"<<(importer.empty()?"null":quote(std::string(importer)))
                    <<",\"dll\":"<<quote(item.dll)
                    <<",\"symbol\":"<<quote(item.name)
                    <<",\"iat\":"<<item.iat
                    <<",\"delay\":"<<(delay?"true":"false")
                    <<",\"kind\":"<<quote(linked.target.executable?"function":"data")
                    <<",\"target\":"<<linked.target.address
                    <<",\"module_chain\":[";
            bool first=true;
            for(const auto& name:linked.modules) {
                if(!first)manifest<<',';
                first=false;
                manifest<<quote(name);
            }
            manifest<<"]}";
        };
        const auto emit_image=[&](const Image& source,std::string_view importer) {
            for(const auto& item:source.imports)emit_binding(item,importer,false);
            for(const auto& item:source.delay_imports)emit_binding(item.symbol,importer,true);
        };
        emit_image(image,{});
        for(const auto& module:modules)emit_image(module.image,module.name);
        manifest<<"],\"unbundled_delay_imports\":[";
        bool first_delay=true;
        for(const auto& [item,importer]:unbundled_delays) {
            if(!first_delay)manifest<<',';
            first_delay=false;
            manifest<<"{\"importer\":"<<(importer.empty()?"null":quote(std::string(importer)))
                    <<",\"dll\":"<<quote(item->dll)
                    <<",\"symbol\":"<<quote(item->name)
                    <<",\"iat\":"<<item->iat<<'}';
        }
        manifest<<']';
    }
    manifest<<",\"roots\":[";
    bool first_root=true;
    for(const auto root:graph.roots) {
        if(!first_root)manifest<<',';
        first_root=false;
        manifest<<root;
    }
    manifest<<"],\"partial\":"<<(partial?"true":"false");
    if(project_options.incremental_layout)
        manifest<<",\"incremental_layout\":"<<(stable_fn_groups?"true":"false");
    manifest<<",\"instruction_guard\":\"compare original bytes before each translated instruction\"}\n";
    files["manifest.json"]=manifest.str();
    files["README.md"]="# Generated native program\n\nThis is private, input-derived output. Do not add it or the input executable to the Win2Win repository. Build with CMake and -DWIN2WIN_SOURCE=<matching source checkout>. Run recompiled_program <original.exe> --root <data-directory> --report <report.json>. The runtime checks the SHA-256 of the original file, then executes generated native code, not its x86 instructions. Unknown imports, unknown code targets, changed code bytes, and unsupported exceptions stop explicitly. Filesystem writes are disabled unless --allow-write is supplied. This is not an OS security sandbox; run only inputs you trust.\n";
    if(!modules.empty())files["README.md"]+=
        "\nThis bundle also requires one --module <original.dll> per DLL listed in manifest.json. "
        "Win2Win verifies each original SHA-256 before loading the statically linked guest bundle.\n";
    if(stable_fn_groups) {
        std::ostringstream identity;
        identity<<"win2win.generated.v1 "<<image_sha256;
        for(const auto& module:modules)
            identity<<' '<<quote(module.name)<<' '<<module.sha256<<' '<<module.image.base;
        const auto project_identity=identity.str();
        std::ostringstream index;
        index<<project_identity<<'\n';
        for(const auto& [name,contents]:files)index<<text_sha256(contents)<<' '<<name<<'\n';
        files[project_index_name]=index.str();
        if(project_options.refresh_project) {
            refresh_project_files(output,files,project_identity);
            return;
        }
    } else if(project_options.refresh_project) {
        throw std::runtime_error("the updated project requires the sharded output layout; generate a fresh project");
    }
    // Preflight every translation before creating any output. A failed write
    // removes only the directory this call created, never a preexisting tree.
    if(!std::filesystem::create_directories(output))throw std::runtime_error("cannot create new project directory");
    try{for(const auto& [path,content]:files)write_file(output/path,content);}catch(...){std::filesystem::remove_all(output);throw;}
}

}
