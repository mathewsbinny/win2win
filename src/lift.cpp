#include "win2win/core.hpp"
#include "win2win/hash.hpp"
#include "lift_fp.hpp"
#include "lift_operands.hpp"
#include "project_output.hpp"
#include <cctype>
#include <sstream>
#include <stdexcept>
#include <tuple>

namespace wr {
namespace {
using lift_operands::address;
using lift_operands::number;
using lift_operands::read;
using lift_operands::write;

enum class BranchPredicate {
    overflow, no_overflow, below, not_below, zero, nonzero, below_or_equal, above,
    sign, no_sign, parity, no_parity, less, greater_or_equal, less_or_equal, greater,
    cx_zero, ecx_zero, count_nonzero, count_nonzero_and_equal, count_nonzero_and_not_equal,
};
struct BranchCondition {
    BranchPredicate predicate;
    unsigned decrement_width{};
};
struct LoweredInstruction {
    std::string code;
    std::optional<BranchCondition> branch;
    bool needs_full_cpu{};
    bool may_fault{};
    bool uses_fast_x87{};
};

std::string require_full_cpu(std::string code,bool& needs_full_cpu) {
    needs_full_cpu=true;
    return code;
}

BranchCondition lower_branch_condition(const Instruction& i) {
    switch(i.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_JO:return {BranchPredicate::overflow};
    case ZYDIS_MNEMONIC_JNO:return {BranchPredicate::no_overflow};
    case ZYDIS_MNEMONIC_JB:return {BranchPredicate::below};
    case ZYDIS_MNEMONIC_JNB:return {BranchPredicate::not_below};
    case ZYDIS_MNEMONIC_JZ:return {BranchPredicate::zero};
    case ZYDIS_MNEMONIC_JNZ:return {BranchPredicate::nonzero};
    case ZYDIS_MNEMONIC_JBE:return {BranchPredicate::below_or_equal};
    case ZYDIS_MNEMONIC_JNBE:return {BranchPredicate::above};
    case ZYDIS_MNEMONIC_JS:return {BranchPredicate::sign};
    case ZYDIS_MNEMONIC_JNS:return {BranchPredicate::no_sign};
    case ZYDIS_MNEMONIC_JP:return {BranchPredicate::parity};
    case ZYDIS_MNEMONIC_JNP:return {BranchPredicate::no_parity};
    case ZYDIS_MNEMONIC_JL:return {BranchPredicate::less};
    case ZYDIS_MNEMONIC_JNL:return {BranchPredicate::greater_or_equal};
    case ZYDIS_MNEMONIC_JLE:return {BranchPredicate::less_or_equal};
    case ZYDIS_MNEMONIC_JNLE:return {BranchPredicate::greater};
    case ZYDIS_MNEMONIC_JECXZ:return {BranchPredicate::ecx_zero};
    case ZYDIS_MNEMONIC_JCXZ:return {BranchPredicate::cx_zero};
    case ZYDIS_MNEMONIC_LOOP:return {BranchPredicate::count_nonzero,i.decoded.address_width};
    case ZYDIS_MNEMONIC_LOOPE:return {BranchPredicate::count_nonzero_and_equal,i.decoded.address_width};
    case ZYDIS_MNEMONIC_LOOPNE:return {BranchPredicate::count_nonzero_and_not_equal,i.decoded.address_width};
    default:throw std::runtime_error("unsupported conditional branch");
    }
}
std::string render_branch_predicate(const BranchCondition& condition) {
    switch(condition.predicate) {
    case BranchPredicate::overflow:return "(s.flags&wr::OF)!=0";
    case BranchPredicate::no_overflow:return "(s.flags&wr::OF)==0";
    case BranchPredicate::below:return "(s.flags&wr::CF)!=0";
    case BranchPredicate::not_below:return "(s.flags&wr::CF)==0";
    case BranchPredicate::zero:return "(s.flags&wr::ZF)!=0";
    case BranchPredicate::nonzero:return "(s.flags&wr::ZF)==0";
    case BranchPredicate::below_or_equal:return "(s.flags&(wr::CF|wr::ZF))!=0";
    case BranchPredicate::above:return "(s.flags&(wr::CF|wr::ZF))==0";
    case BranchPredicate::sign:return "(s.flags&wr::SF)!=0";
    case BranchPredicate::no_sign:return "(s.flags&wr::SF)==0";
    case BranchPredicate::parity:return "(s.flags&wr::PF)!=0";
    case BranchPredicate::no_parity:return "(s.flags&wr::PF)==0";
    case BranchPredicate::less:return "bool(s.flags&wr::SF)!=bool(s.flags&wr::OF)";
    case BranchPredicate::greater_or_equal:return "bool(s.flags&wr::SF)==bool(s.flags&wr::OF)";
    case BranchPredicate::less_or_equal:return "(s.flags&wr::ZF)!=0 || bool(s.flags&wr::SF)!=bool(s.flags&wr::OF)";
    case BranchPredicate::greater:return "(s.flags&wr::ZF)==0 && bool(s.flags&wr::SF)==bool(s.flags&wr::OF)";
    case BranchPredicate::ecx_zero:return "s.r[wr::ECX]==0";
    case BranchPredicate::cx_zero:return "(s.r[wr::ECX]&0xffffu)==0";
    case BranchPredicate::count_nonzero:
        return "wr::reg(s,wr::ECX,"+std::to_string(condition.decrement_width)+")!=0";
    case BranchPredicate::count_nonzero_and_equal:
        return "wr::reg(s,wr::ECX,"+std::to_string(condition.decrement_width)+")!=0 && (s.flags&wr::ZF)";
    case BranchPredicate::count_nonzero_and_not_equal:
        return "wr::reg(s,wr::ECX,"+std::to_string(condition.decrement_width)+")!=0 && !(s.flags&wr::ZF)";
    }
    throw std::logic_error("invalid lowered branch predicate");
}
void emit_branch_counter_update(std::ostream& out,const BranchCondition& condition,std::string_view suffix={}) {
    if(condition.decrement_width)
        out<<"wr::set_reg(s,wr::ECX,wr::reg(s,wr::ECX,"<<condition.decrement_width<<")-1,"<<condition.decrement_width<<");"<<suffix;
}
void emit_lowered_statement(std::ostream& out,const Instruction& i,const LoweredInstruction& lowered) {
    if(lowered.branch) {
        emit_branch_counter_update(out,*lowered.branch);
        out<<"s.eip=("<<render_branch_predicate(*lowered.branch)<<")?"<<number(*i.target)<<':'<<number(i.next())<<';';
    } else out<<lowered.code;
}
std::string translate_unlocked(const Instruction& i,bool skip_flags,bool fast_x87,LoweredInstruction& lowered) {
    auto& needs_full_cpu=lowered.needs_full_cpu;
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
    if(auto fp=lift_fp::lower(i,fast_x87)) {
        lowered.needs_full_cpu=fp->needs_full_cpu;
        lowered.may_fault|=fp->may_fault;
        lowered.uses_fast_x87=fp->uses_fast_x87;
        return std::move(fp->code);
    }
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
        return require_full_cpu("wr::string_op(s,m,"+std::to_string(kind)+","+std::to_string(w)+","+std::to_string(i.decoded.address_width)+","+std::to_string(repeat)+","+std::to_string(segment)+",budget);",needs_full_cpu);
    }
    if(i.decoded.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REPNE))throw std::runtime_error("unsupported repeated instruction");
    if(i.flow==Flow::conditional) {
        if(!i.target)throw std::runtime_error("conditional branch without a target");
        lowered.branch=lower_branch_condition(i);
        return {};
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
    if(op==ZYDIS_MNEMONIC_IN || op==ZYDIS_MNEMONIC_OUT) {
        lowered.may_fault=true;
        return "throw wr::GuestFault(wr::FaultKind::privileged_instruction,s.eip,\"user-mode port I/O\");";
    }
    if(op==ZYDIS_MNEMONIC_NOP)return ";";
    if(op==ZYDIS_MNEMONIC_PAUSE)return "wr::cpu_pause();";
    if(op==ZYDIS_MNEMONIC_MOV && i.decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && i.decoded.opcode==0x8c) {
        static constexpr const char* selectors[]{"SEG_ES","SEG_CS","SEG_SS","SEG_DS","SEG_FS","SEG_GS"};
        if(src.type!=ZYDIS_OPERAND_TYPE_REGISTER || src.reg.value<ZYDIS_REGISTER_ES || src.reg.value>ZYDIS_REGISTER_GS)
            throw std::runtime_error("unsupported segment selector");
        const auto selector=selectors[src.reg.value-ZYDIS_REGISTER_ES];
        return require_full_cpu(write(i,d,std::string("s.segment_selectors[wr::")+selector+"]"),needs_full_cpu);
    }
    if(op==ZYDIS_MNEMONIC_MOV || op==ZYDIS_MNEMONIC_MOVZX || op==ZYDIS_MNEMONIC_MOVSX) {
        auto value=read(i,src);
        if(op==ZYDIS_MNEMONIC_MOVSX)value="wr::sign_extend("+value+","+std::to_string(src.size)+")";
        return "{auto value="+value+";"+write(i,d,"value")+"}";
    }
    if(op==ZYDIS_MNEMONIC_LEA)return write(i,d,address(i,src,lift_operands::AddressUse::effective_address));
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
        lowered.may_fault=true;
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
    case ZYDIS_MNEMONIC_CPUID:return require_full_cpu("wr::cpuid(s);",needs_full_cpu);
    case ZYDIS_MNEMONIC_RDTSC:return require_full_cpu("wr::rdtsc(s);",needs_full_cpu);
    case ZYDIS_MNEMONIC_CDQ:return "s.r[wr::EDX]=(s.r[wr::EAX]&0x80000000u)?0xffffffffu:0u;";
    case ZYDIS_MNEMONIC_CWD:return "wr::set_reg(s,wr::EDX,(s.r[wr::EAX]&0x8000u)?0xffffu:0u,16);";
    case ZYDIS_MNEMONIC_CWDE:return "s.r[wr::EAX]=wr::sign_extend(s.r[wr::EAX],16);";
    case ZYDIS_MNEMONIC_CBW:return "wr::set_reg(s,wr::EAX,wr::sign_extend(s.r[wr::EAX],8),16);";
    case ZYDIS_MNEMONIC_CLD:return "s.flags&=~wr::DF;";
    case ZYDIS_MNEMONIC_STD:return "s.flags|=wr::DF;";
    case ZYDIS_MNEMONIC_LAHF:return "wr::set_reg(s,wr::EAX,(s.flags&0xd5u)|2u,8,8);";
    case ZYDIS_MNEMONIC_SAHF:return "s.flags=(s.flags&~0xd5u)|(wr::reg(s,wr::EAX,8,8)&0xd5u);s.defined_flags|=0xd5u;";
    case ZYDIS_MNEMONIC_INT:
        if(d.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && d.imm.value.u==0x29) {
            lowered.may_fault=true;
            return "throw wr::GuestFault(wr::FaultKind::fast_fail,s.eip,\"guest Windows fast-fail reason \"+std::to_string(s.r[wr::ECX]));";
        }
        break;
    case ZYDIS_MNEMONIC_INT3:
        lowered.may_fault=true;
        return "throw wr::GuestFault(wr::FaultKind::breakpoint,s.eip,\"guest breakpoint\");";
    default:break;
    }
    if(op==ZYDIS_MNEMONIC_BSWAP){if(d.size!=32)throw std::runtime_error("undefined 16-bit BSWAP");return "{auto a="+read(i,d)+";auto v=(a>>24)|((a>>8)&0xff00u)|((a<<8)&0xff0000u)|(a<<24);"+write(i,d,"v")+"}";}
    if(op==ZYDIS_MNEMONIC_XLAT) {
        lowered.may_fault=true;
        auto off=i.decoded.address_width==16?"((wr::reg(s,wr::EBX,16)+wr::reg(s,wr::EAX,8))&0xffffu)":"(s.r[wr::EBX]+wr::reg(s,wr::EAX,8))";
        unsigned segment=0;for(unsigned n=0;n<i.decoded.operand_count;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_MEMORY){if(i.operands[n].mem.segment==ZYDIS_REGISTER_FS)segment=1;if(i.operands[n].mem.segment==ZYDIS_REGISTER_GS)segment=2;}
        return "wr::set_reg(s,wr::EAX,fm.load(wr::segment_address(s,"+std::string(off)+","+std::to_string(segment)+"),8),8);";
    }
    if(op==ZYDIS_MNEMONIC_MUL || (op==ZYDIS_MNEMONIC_IMUL && i.decoded.operand_count_visible==1))
        return "wr::multiply(s,"+read(i,d)+","+width+","+(op==ZYDIS_MNEMONIC_IMUL?"true":"false")+");";
    if(op==ZYDIS_MNEMONIC_DIV || op==ZYDIS_MNEMONIC_IDIV) {
        lowered.may_fault=true;
        return "wr::divide(s,"+read(i,d)+","+width+","+(op==ZYDIS_MNEMONIC_IDIV?"true":"false")+");";
    }
    if(op==ZYDIS_MNEMONIC_IMUL) {
        const bool three=i.decoded.operand_count_visible==3;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,three?src:d)+";auto b="+read(i,three?i.operands[2]:src)+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::imul(f,a,b,"+width+");":
                   "auto v=wr::imul(s,a,b,"+width+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_SHLD || op==ZYDIS_MNEMONIC_SHRD) {
        const auto& count=i.operands[2];
        // Out-of-range 16-bit counts fault in the runtime helper.
        if(d.size==16 && (count.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || (count.imm.value.u&31u)>16))
            lowered.may_fault=true;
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
        return require_full_cpu("wr::cmpxchg8b(s,fm,"+address(i,d)+");",needs_full_cpu);
    }
    if(op==ZYDIS_MNEMONIC_XCHG || op==ZYDIS_MNEMONIC_XADD || op==ZYDIS_MNEMONIC_CMPXCHG) {
        const bool locked=(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)!=0;
        if(op==ZYDIS_MNEMONIC_XCHG && (d.type==ZYDIS_OPERAND_TYPE_MEMORY || src.type==ZYDIS_OPERAND_TYPE_MEMORY)) {
            const auto& mem=d.type==ZYDIS_OPERAND_TYPE_MEMORY?d:src;
            const auto& reg_op=d.type==ZYDIS_OPERAND_TYPE_MEMORY?src:d;
            return "{auto at="+address(i,mem)+";auto b="+read(i,reg_op)+";auto a=fm.atomic_xchg<"+width+">(at,b);"+write(i,reg_op,"a")+"}";
        }
        if(locked && op==ZYDIS_MNEMONIC_XADD && d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            return "{auto at="+address(i,d)+";auto b="+read(i,src)+";wr::FlagState f{};auto a=fm.atomic_rmw<"+width+">(at,[&](wr::U32 cur){f={s.flags,s.defined_flags};return wr::add(f,cur,b,"+width+");});"+write(i,src,"a")+"s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        }
        if(locked && op==ZYDIS_MNEMONIC_CMPXCHG && d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            return "{auto at="+address(i,d)+";auto b="+read(i,src)+";auto exp=wr::reg(s,wr::EAX,"+width+");const auto acc=exp;const bool ok=fm.atomic_cmpxchg<"+width+">(at,exp,b);wr::FlagState f{s.flags,s.defined_flags};(void)wr::sub(f,acc,exp,"+width+");if(!ok)wr::set_reg(s,wr::EAX,exp,"+width+");s.flags=f.flags;s.defined_flags=f.defined_flags;}";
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
            return "{auto at="+address(i,d)+";(void)fm.atomic_rmw<"+width+">(at,[](wr::U32 a){return ~a;});}";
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
        result+="wr::FlagState f{};(void)fm.atomic_rmw<"+width+">(at,[&](wr::U32 a){f={s.flags,s.defined_flags};return "+operation+";});s.flags=f.flags;s.defined_flags=f.defined_flags;}";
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
LoweredInstruction translate(const Instruction& i,bool skip_flags=false,bool fast_x87=false) {
    LoweredInstruction result;
    // Include implicit operands such as the stack access of register PUSH and POP.
    const auto operands=std::span(i.operands).first(i.decoded.operand_count);
    result.may_fault=i.decoded.mnemonic!=ZYDIS_MNEMONIC_LEA &&
        std::ranges::any_of(operands,[](const auto& operand){return operand.type==ZYDIS_OPERAND_TYPE_MEMORY;});
    result.code=translate_unlocked(i,skip_flags,fast_x87,result);
    if(result.branch)return result; // Conditional control transfers do not accept LOCK.
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_CMPXCHG8B)return result; // the helper holds the memory lock
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_XCHG && (i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY || i.operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY))
        return result; // handled via Memory::atomic_xchg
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
            return result; // handled via Memory::atomic_cmpxchg / atomic_rmw
        default:break;
        }
    }
    const bool implicit=i.decoded.mnemonic==ZYDIS_MNEMONIC_XCHG && (i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY || i.operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY);
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) || implicit) {
        result.may_fault=true;
        result.code="{auto memory_guard=m.lock();"+result.code+"}";
    }
    return result;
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
    std::set<std::string> fp_declarations;
    for(const auto& [pc,i]:g.instructions) {
        (void)pc;
        if(auto declaration=lift_fp::native_declaration(i,lift_fp::Emission::standalone))
            fp_declarations.insert(std::move(*declaration));
    }
    for(const auto& declaration:fp_declarations)out<<"extern \"C\" void "<<declaration<<"(void*,void*,std::uint32_t*);\n";
    out<<"void "<<name<<"(wr::Cpu& s,wr::Memory& m,wr::U32 stop,std::uint64_t budget,wr::External external=nullptr,void* user=nullptr) {\nwr::FlatMem fm(m);\nwhile(s.eip!=stop) {\nwr::tick(budget,s.eip);\nswitch(s.eip) {\n";
    for(const auto& [pc,i]:g.instructions) {
        LoweredInstruction lowered;
        try{lowered=translate(i);}catch(const std::exception& e){
            const auto message="cannot lift "+hex(pc)+" ("+i.text+"): "+e.what();
            if(!partial)throw std::runtime_error(message);
            lowered.code="throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,"+quote(message)+");";
        }
        out<<"case "<<number(pc)<<": { ";
        emit_lowered_statement(out,i,lowered);
        out<<'\n';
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
    std::ostringstream out;out<<"{\"schema\":\"win2win.coverage.v1\",\"entry\":"<<g.entry<<",\"admitted_instructions\":"<<g.instructions.size()<<",\"supported_instruction_forms\":"<<supported<<",\"not_a_game_completion_percentage\":true,\"unsupported\":[";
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
        if(!std::filesystem::is_regular_file(std::filesystem::symlink_status(output/project_output::project_index_name)))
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
        std::vector<std::uint8_t> raw_bytes;
        std::string effects;
        std::optional<BranchCondition> condition;
        std::string fused_setup;
        Address fused_jcc_pc{};
        Address fused_target{};
        Address fused_next{};
        Flow flow{Flow::normal};
        std::optional<Address> target;
        Address next{};
        bool unsupported{false};
        bool observes_entry{false};
        bool may_fault{false};
        bool needs_full_cpu{false};
        bool uses_fast_x87{false};
    };
    const auto emit_fallthrough=[](std::ostream& out,const PageInsn& instruction) {
        if(instruction.flow==Flow::normal)out<<"s.eip="<<number(instruction.next)<<";\n";
    };
    std::map<Address,std::vector<PageInsn>> page_insns;
    const auto dead_flags=compute_dead_flags(graph);
    const auto flag_killing_blocks=compute_flag_killing_blocks(graph);
    bool hot_uses_fast_x87=false;
    std::map<Address,std::set<std::string>> declarations;std::set<Address> cpu_helper_pages;
    for(const auto& [pc,i]:graph.instructions) {
        LoweredInstruction lowered;
        bool unsupported=false;
        const bool fast_x87=project_options.fast_x87 || (!fast_x87_sites.empty() && fast_x87_sites.contains(pc));
        try{lowered=translate(i,dead_flags.contains(pc),fast_x87);}catch(const std::exception& e) {
            const auto why="cannot translate "+hex(pc)+" ("+i.text+"): "+e.what();
            if(!partial)throw std::runtime_error(why);
            lowered.code="throw wr::GuestFault(wr::FaultKind::unsupported,s.eip,"+quote(why)+");";
            unsupported=true;
        }
        const auto page=pc>>12;
        if (i.decoded.mnemonic == ZYDIS_MNEMONIC_CPUID || i.decoded.mnemonic == ZYDIS_MNEMONIC_RDTSC)
            cpu_helper_pages.insert(page);
        if(auto declaration=lift_fp::native_declaration(i,lift_fp::Emission::generated_project))
            declarations[page].insert(std::move(*declaration));
        std::ostringstream body;
        const bool obs_entry=lifted_entries.contains(pc);
        if(obs_entry)body<<"wr::observe_lifted(s,wr::LiftedTransfer::entry,"<<number(pc)<<");\n";
        const bool observes_return=!lifted_slots.empty() && i.decoded.mnemonic==ZYDIS_MNEMONIC_RET &&
            i.decoded.operand_width==32;
        if(observes_return)body<<"const auto return_stack=s.r[wr::ESP];\n";
        if(!lowered.branch)body<<lowered.code<<'\n';
        const bool observes_indirect=!i.target && (i.flow==Flow::call || i.flow==Flow::jump);
        const bool observes_slot=i.absolute_slot && lifted_slots.contains(*i.absolute_slot);
        if(observes_indirect) {
            body<<"if(s.trace_indirect)wr::observe_lifted(s,wr::LiftedTransfer::"
                <<(i.flow==Flow::call?"indirect_call":"indirect_jump")<<','<<number(pc)<<",s.eip);\n";
        }
        if(observes_return)body<<"wr::observe_lifted(s,wr::LiftedTransfer::returned,return_stack);\n";
        if(observes_slot) {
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
        PageInsn pi{pc,i.bytes,std::move(body).str(),lowered.branch,"",0,0,0,i.flow,i.target,i.next(),
                    unsupported,obs_entry,lowered.may_fault,
                    lowered.needs_full_cpu || obs_entry || observes_return || observes_indirect ||
                    (observes_slot && (i.flow==Flow::call || i.flow==Flow::jump)) || thunk_calls.contains(pc),
                    lowered.uses_fast_x87};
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
        const auto hot=hot_bodies.find(pc);
        if(hot!=hot_bodies.end()) {
            hot_uses_fast_x87|=pi.uses_fast_x87;
            std::ostringstream source;
            source<<"wr::check_code(m,s.eip,{";
            for(std::size_t n=0;n<i.bytes.size();++n) {
                if(n)source<<',';
                source<<unsigned(i.bytes[n]);
            }
            source<<"});\n"<<pi.effects;
            emit_fallthrough(source,pi);
            hot->second=std::move(source).str();
        }
        page_insns[page].push_back(std::move(pi));
    }
    const auto in_page=[&](Address page,Address dst){
        return (dst>>12)==page && graph.instructions.contains(dst);
    };
    const auto label_name=[](Address pc){
        std::ostringstream o;o<<"L_"<<std::hex<<pc;return o.str();
    };
    project_output::ProjectFiles files;std::ostringstream dispatch,cmake;
    constexpr auto generated_headers="#include <win2win/dispatch.hpp>\n#include <win2win/sse.hpp>\n";
    constexpr auto fast_x87_header="#include <win2win/fp_fast.hpp>\n";
    const auto pch_headers=std::string("<win2win/dispatch.hpp> <win2win/sse.hpp>")+
        (project_options.fast_x87?" <win2win/fp_fast.hpp>":"");
    dispatch<<"#include <win2win/dispatch.hpp>\n";
    cmake<<"cmake_minimum_required(VERSION 3.20)\nproject(RecompiledProgram LANGUAGES C CXX)\nset(CMAKE_CXX_STANDARD 20)\nset(CMAKE_CXX_STANDARD_REQUIRED ON)\nset(WIN2WIN_SOURCE \"\" CACHE PATH \"Path to the matching Win2Win checkout\")\nif(NOT EXISTS \"${WIN2WIN_SOURCE}/CMakeLists.txt\")\nmessage(FATAL_ERROR \"Set WIN2WIN_SOURCE to the Win2Win source tree\")\nendif()\nif(MSVC AND WIN2WIN_SANITIZERS)\ninclude(\"${WIN2WIN_SOURCE}/cmake/MSVCAddressSanitizer.cmake\")\nendif()\nset(BUILD_TESTING OFF CACHE BOOL \"\" FORCE)\nadd_subdirectory(\"${WIN2WIN_SOURCE}\" win2win EXCLUDE_FROM_ALL)\nadd_executable(recompiled_program main.cpp dispatch.cpp\n";
    std::vector<std::string> page_files;
    struct GuestCase { Address pc; std::string_view symbol; std::size_t offset; };
    struct SymbolLocation { std::string_view file,symbol; std::size_t line; };
    std::map<Address,SymbolLocation> locations;
    std::set<std::string> host_symbols;
    const auto record_guest_locations=[&](const std::string& name,const std::vector<GuestCase>& cases,
                                          std::size_t base_offset) {
        if(cases.empty())return;
        const auto file=files.find(name);
        const std::string_view source=file->second;
        std::size_t previous=0,line=1;
        for(const auto& entry:cases) {
            const auto offset=base_offset+entry.offset;
            if(offset<previous || offset>=source.size() || !graph.instructions.contains(entry.pc))
                throw std::runtime_error("invalid guest symbol location in "+name);
            line+=std::size_t(std::ranges::count(source.substr(previous,offset-previous),'\n'));
            if(!locations.emplace(entry.pc,SymbolLocation{file->first,entry.symbol,line}).second)
                throw std::runtime_error("duplicate guest symbol case in "+name);
            previous=offset;
        }
    };
    const auto local_successor_labels=[](std::size_t size,const auto& instruction_at,
                                         const auto& contains,bool chain_calls) {
        std::set<Address> labels;
        const auto add=[&](Address target) {
            if(contains(target))labels.insert(target);
        };
        for(std::size_t n=0;n<size;++n) {
            const auto& pi=instruction_at(n);
            if(pi.unsupported)continue;
            if(pi.flow==Flow::normal || (pi.flow==Flow::call && chain_calls))add(pi.next);
            if(!pi.target)continue;
            if(pi.flow==Flow::jump || pi.flow==Flow::call || pi.flow==Flow::conditional)add(*pi.target);
            if(pi.flow==Flow::conditional)add(pi.next);
        }
        return labels;
    };
    const auto emit_case_header=[&](std::ostream& out,Address pc,std::size_t index,
                                    std::string_view byte_table,std::size_t record,bool label) {
        out<<"case "<<number(pc)<<": ";
        if(label)out<<label_name(pc)<<": ";
        out<<"{ guard.before("<<number(pc)<<','<<index<<','<<byte_table<<'+'<<record
           <<",budget,completed || !run.first_instruction_prepaid);\n";
    };
    const auto emit_body=[&](std::ostream& out,const PageInsn& instruction) {
        const bool full_cpu=instruction.needs_full_cpu;
        if(full_cpu)out<<"{wr::FullCpuScope _fc(cpu_out,s);auto& s=cpu_out;";
        out<<instruction.effects;
        emit_fallthrough(out,instruction);
        if(full_cpu)out<<'}';
    };
    const auto is_nonfaulting_straight=[](const PageInsn& pi) {
        return !pi.unsupported && !pi.may_fault && !pi.needs_full_cpu &&
            pi.flow==Flow::normal && pi.fused_setup.empty();
    };
    const auto emit_straight_run=[&](std::ostream& out,std::size_t begin,std::size_t size,
                                      const auto& instruction_at,const auto& contains) {
        const auto& first=instruction_at(begin);
        if(!is_nonfaulting_straight(first))return;
        if(begin>0 && !graph.blocks.contains(first.pc)) {
            const auto& previous=instruction_at(begin-1);
            if(first.pc==previous.next && is_nonfaulting_straight(previous))return;
        }

        std::size_t end=begin+1;
        while(end<size && end-begin<16u) {
            const auto& next=instruction_at(end);
            if(next.pc!=instruction_at(end-1).next || graph.blocks.contains(next.pc) ||
               !is_nonfaulting_straight(next))break;
            ++end;
        }
        const auto count=end-begin;
        if(count<2u)return;
        const auto& last=instruction_at(end-1);
        out<<"if(guard.region_current() && completed+"<<count<<"u<=limit && budget>="<<(count-1)<<"u){budget-="<<(count-1)<<"u;\n";
        for(auto n=begin;n<end;++n)out<<instruction_at(n).effects;
        out<<"s.eip="<<number(last.next)<<";last_pc="<<number(last.pc)<<";completed+="<<count<<"u;"
           <<"if(completed==limit)return;"<<(contains(last.next)?"goto "+label_name(last.next)+";":"return;")<<"}\n";
    };
    const auto emit_branch_destinations=[&](std::ostream& out,Address taken,Address fallthrough,
                                           const auto& contains) {
        out<<"if(taken){"<<(contains(taken)?"goto "+label_name(taken)+";":"return;")
           <<"}else{"<<(contains(fallthrough)?"goto "+label_name(fallthrough)+";":"return;")<<"}\n}\n";
    };
    const auto emit_fused_branch=[&](std::ostream& out,const PageInsn& pi,const auto& contains) {
        if(pi.fused_setup.empty() || !contains(pi.fused_jcc_pc))return;
        out<<"if(guard.region_current() && completed+2u<=limit && budget){\n"
           <<pi.fused_setup<<"\n--budget;\n"
           <<"s.eip=taken?"<<number(pi.fused_target)<<':'<<number(pi.fused_next)<<";\n"
           <<"last_pc="<<number(pi.fused_jcc_pc)<<";completed+=2u;if(completed==limit)return;\n";
        emit_branch_destinations(out,pi.fused_target,pi.fused_next,contains);
    };
    const auto emit_conditional_branch=[&](std::ostream& out,const PageInsn& pi,const auto& contains) {
        if(pi.observes_entry)
            out<<"{wr::FullCpuScope _fc(cpu_out,s);wr::observe_lifted(cpu_out,wr::LiftedTransfer::entry,"<<number(pi.pc)<<");}\n";
        const auto& condition=*pi.condition;
        emit_branch_counter_update(out,condition,"\n");
        out<<"const bool taken=("<<render_branch_predicate(condition)<<");s.eip=taken?"<<number(*pi.target)<<':'<<number(pi.next)<<";\n"
           <<"last_pc="<<number(pi.pc)<<";if(++completed==limit)return;\n";
        emit_branch_destinations(out,*pi.target,pi.next,contains);
    };
    const auto emit_case_effects=[&](std::ostream& out,const PageInsn& pi) {
        emit_body(out,pi);
        out<<"last_pc="<<number(pi.pc)<<";";
    };
    const auto emit_fixed_successor=[&](std::ostream& out,const PageInsn& pi,Address target,const auto& contains) {
        emit_case_effects(out,pi);
        if(contains(target))out<<"if(++completed==limit)return;goto "<<label_name(target)<<"; }\n";
        else out<<"++completed;return; }\n";
    };
    const auto emit_unhandled_case=[&](std::ostream& out,const PageInsn& pi,std::string_view outside_slice) {
        emit_case_effects(out,pi);
        out<<"if(++completed==limit || "<<outside_slice<<")return;break; }\n";
    };
    const auto emit_call_completion=[&](std::ostream& out,const PageInsn& pi) {
        emit_case_effects(out,pi);
        out<<"if(++completed==limit)return;";
    };
    const auto emit_chained_call=[&](std::ostream& out,std::string_view callee,Address continuation) {
        out<<"run.completed=completed;run.last_pc=last_pc;++run.call_depth;"
           <<callee<<"(s,cpu_out,fm,m,budget,run);"
           <<"--run.call_depth;completed=run.completed;last_pc=run.last_pc;"
           <<"if(s.eip=="<<number(continuation)<<" && completed<limit)goto "<<label_name(continuation)<<";";
    };
    struct SliceCases {
        std::string_view byte_table,host_symbol;
        const std::set<Address>& local_labels;
        std::vector<GuestCase>& guest_cases;
    };
    const auto emit_instruction_case=[&](std::ostream& out,const SliceCases& slice,
                                         std::size_t index,std::size_t size,std::size_t record,
                                         const auto& instruction_at,const auto& contains) {
        const auto& pi=instruction_at(index);
        if(project_options.guest_symbols)
            slice.guest_cases.push_back({pi.pc,slice.host_symbol,std::size_t(out.tellp())});
        emit_case_header(out,pi.pc,index,slice.byte_table,record,slice.local_labels.contains(pi.pc));
        emit_straight_run(out,index,size,instruction_at,contains);
        emit_fused_branch(out,pi,contains);
        if(pi.unsupported)return false;
        if(pi.condition)
            emit_conditional_branch(out,pi,contains);
        else if(pi.flow==Flow::normal)
            emit_fixed_successor(out,pi,pi.next,contains);
        else if(pi.flow==Flow::jump && pi.target)
            emit_fixed_successor(out,pi,*pi.target,contains);
        else return false;
        return true;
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
    const auto emit_guard_record=[](std::ostream& out,const PageInsn& pi,
                                    std::optional<Address> region_base,std::size_t& offset) {
        if(region_base) {
            const Address delta=pi.pc-*region_base;
            out<<(delta&0xffu)<<','<<((delta>>8)&0xffu)<<',';
            offset+=2;
        }
        const auto record=offset;
        out<<pi.raw_bytes.size()<<',';
        for(const auto b:pi.raw_bytes)out<<unsigned(b)<<',';
        offset+=1+pi.raw_bytes.size();
        return record;
    };
    const auto emit_slice_declaration=[](std::ostream& out,std::string_view symbol) {
        out<<"void "<<symbol<<"(wr::FastCpu&,wr::Cpu&,wr::FlatMem&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&);\n";
    };
    const auto emit_slice_guard_table=[](std::ostream& out,std::string_view byte_table,std::string_view proof,
                                         std::string_view records) {
        out<<"namespace {\n"
           <<"static constexpr std::uint8_t "<<byte_table<<"[]={"<<records<<"};\n";
        if(!proof.empty())out<<"constinit wr::CodeRegionProof "<<proof<<";\n";
        out<<"}\n";
    };
    const auto emit_slice_open=[](std::ostream& out,std::string_view symbol,std::string_view sync_type,
                                   Address base,std::string_view byte_table,std::string_view proof) {
        out<<"void "<<symbol<<"(wr::FastCpu& s,wr::Cpu& cpu_out,wr::FlatMem& fm,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n"
           <<"unsigned completed=run.completed;wr::U32 last_pc=run.last_pc;const unsigned limit=run.limit;\n"
           <<"struct "<<sync_type<<"{wr::PageSliceRun& r;unsigned& c;wr::U32& lp;~"<<sync_type
           <<"() noexcept{if(c>r.completed){r.completed=c;r.last_pc=lp;}}} _ss{run,completed,last_pc};\n"
           <<"wr::LiftedCodeGuard guard(m,"<<number(base)<<','<<byte_table;
        if(proof.empty())out<<",false";
        else out<<",true,&"<<proof;
        out<<");\nfor(;;) {\nswitch(s.eip) {\n";
    };
    constexpr std::string_view slice_epilogue="default:return;\n}}}\n";
    const auto emit_slice_dispatch=[](std::ostream& out,const auto& emit_lookup,bool uses_indirect_cache=false) {
        out<<"void compiled_step_slice(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n";
        if(uses_indirect_cache) {
            out<<"static constinit thread_local wr::IndirectDispatchCache cache(wr_lookup_fn);\n"
               <<"wr::IndirectDispatchCache::Scope cache_scope(run,cache);\n";
        }
        out<<"wr::FastCpu s(cpu_out);\nwr::FastCpuSync _sync{cpu_out,s};\nwr::FlatMem fm(m);\n"
           <<"while(run.completed<run.limit) {\n";
        emit_lookup(out);
        out<<"if(!fn)return;\n"
           <<"const unsigned before=run.completed;\n"
           <<"fn(s,cpu_out,fm,m,budget,run);\n"
           <<"if(run.completed==before || !run.allow_cross_page)return;\n"
           <<"}\n}\n"
           <<"bool compiled_step(wr::Cpu& s,wr::Memory& m,std::uint64_t& budget) { wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;compiled_step_slice(s,m,budget,run);return run.completed!=0; }\n";
    };
    const auto emit_empty_slice_dispatch=[](std::ostream& out) {
        out<<"void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&) {}\n"
           <<"bool compiled_step(wr::Cpu&,wr::Memory&,std::uint64_t&) { return false; }\n";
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
            "#pragma once\n#include <win2win/dispatch.hpp>\n"
            "wr::FastPageSliceFunction wr_lookup_fn(wr::U32 pc) noexcept;\n";
        std::ostringstream fn_header;
        fn_header<<fn_header_start;
        for(const auto& [entry_va,sym]:fn_symbols) {
            (void)entry_va;
            emit_slice_declaration(fn_header,sym);
        }
        files["functions.hpp"]=fn_header.str();
        bool uses_indirect_cache=false;
        for(const auto& [fname,fvec]:file_groups) {
            std::set<std::string> group_decls;
            std::set<Address> direct_callees;
            bool need_cpuid=false,need_fast_x87=false;
            for(const auto ea:fvec) {
                for(const auto* pi:fn_insns.at(ea)) {
                    need_fast_x87|=pi->uses_fast_x87;
                    const auto pg=pi->pc>>12;
                    if(cpu_helper_pages.contains(pg))need_cpuid=true;
                    if(const auto dit=declarations.find(pg); dit!=declarations.end())
                        group_decls.insert(dit->second.begin(),dit->second.end());
                }
            }
            std::ostringstream src;
            std::vector<GuestCase> guest_cases;
            const auto header_name=stable_fn_groups?std::filesystem::path(fname).stem().string()+".hpp":"functions.hpp";
            src<<generated_headers;
            if(need_fast_x87)src<<fast_x87_header;
            src<<"#include \""<<header_name<<"\"\n";
            if(need_cpuid)src<<"#include <win2win/cpuid.hpp>\n";
            for(const auto& symbol:group_decls)src<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
            for(const auto ea:fvec) {
                const auto& vec=fn_insns.at(ea);
                const auto& sym=fn_symbols.at(ea);
                const std::string_view host_symbol=project_options.guest_symbols
                    ? std::string_view(*host_symbols.insert(sym).first) : std::string_view{};
                const auto in_fn=[&](Address dst){const auto it=insn_owner.find(dst);return it!=insn_owner.end() && it->second==ea;};
                const auto instruction_at=[&](std::size_t n)->const PageInsn& {return *vec[n];};
                const auto goto_targets=local_successor_labels(vec.size(),instruction_at,in_fn,true);
                const auto byte_table="kBytes_"+sym;
                const bool compact_verify=!vec.empty() && (vec.back()->pc - ea) < 65536u;
                const auto proof=compact_verify?"proof_"+sym:std::string{};
                std::ostringstream fn_table;
                std::vector<std::size_t> guard_records;
                guard_records.reserve(vec.size());
                std::size_t table_offset=0;
                const auto region_base=compact_verify?std::optional<Address>{ea}:std::nullopt;
                for(const auto* pi:vec)
                    guard_records.push_back(emit_guard_record(fn_table,*pi,region_base,table_offset));
                emit_slice_guard_table(src,byte_table,proof,fn_table.view());
                if(const auto sem=project_options.semantic_index.find(ea); sem!=project_options.semantic_index.end()) {
                    src<<"// Guest VA: "<<hex(ea);
                    if(!sem->second.class_name.empty())src<<" | Class: "<<sem->second.class_name;
                    if(!sem->second.source_file.empty())src<<" | Source: "<<sem->second.source_file;
                    src<<'\n';
                }
                emit_slice_open(src,sym,"FnSliceSync",ea,byte_table,proof);
                const auto outside_slice="s.eip<"+number(ea)+" || s.eip>"+number(vec.back()->pc);
                const SliceCases cases{byte_table,host_symbol,goto_targets,guest_cases};
                for(std::size_t fi=0;fi<vec.size();++fi) {
                    const auto& pi=*vec[fi];
                    if(emit_instruction_case(src,cases,fi,vec.size(),guard_records[fi],instruction_at,in_fn))continue;
                    if(!pi.unsupported && pi.flow==Flow::call && pi.target) {
                        if(in_fn(*pi.target)) {
                            emit_fixed_successor(src,pi,*pi.target,in_fn);
                            continue;
                        }
                        emit_call_completion(src,pi);
                        const auto callee_it=fn_symbols.find(*pi.target);
                        const bool direct_call_ok=callee_it!=fn_symbols.end() && *pi.target!=ea &&
                            fn_shard.at(*pi.target)==fn_shard.at(ea) && in_fn(pi.next);
                        if(direct_call_ok) {
                            if(stable_fn_groups)direct_callees.insert(*pi.target);
                            src<<"if(run.allow_cross_page && run.call_depth<64u){";
                            emit_chained_call(src,callee_it->second,pi.next);
                            src<<"}return; }\n";
                        } else {
                            src<<"return; }\n";
                        }
                    } else if(project_options.fast_codegen && !pi.unsupported && pi.flow==Flow::call &&
                              !pi.target && in_fn(pi.next)) {
                        uses_indirect_cache=true;
                        emit_call_completion(src,pi);
                        src<<"if(run.allow_cross_page && run.call_depth<64u && run.indirect_cache){"
                           <<"if(auto fn=run.indirect_cache->lookup(s.eip)){";
                        emit_chained_call(src,"fn",pi.next);
                        src<<"}}return; }\n";
                    } else {
                        emit_unhandled_case(src,pi,outside_slice);
                    }
                }
                src<<slice_epilogue;
            }
            if(stable_fn_groups) {
                std::ostringstream local_header;
                local_header<<fn_header_start;
                for(const auto callee:direct_callees)emit_slice_declaration(local_header,fn_symbols.at(callee));
                files[header_name]=local_header.str();
            }
            files[fname]=src.str();
            record_guest_locations(fname,guest_cases,0);
            page_files.push_back(fname);
        }
        dispatch<<"#include \"functions.hpp\"\n";
        if(!fn_insns.empty()) {
            dispatch<<"static constexpr wr::FunctionDispatchEntry kFunctions[]={\n";
            for(const auto& [ea,vec]:fn_insns) {
                dispatch<<"{"<<number(ea)<<','<<number(vec.back()->pc+1u)<<",&"<<fn_symbols.at(ea)<<"},\n";
            }
            dispatch<<"};\n";
            dispatch<<"wr::FastPageSliceFunction wr_lookup_fn(wr::U32 pc) noexcept {\n"
                    <<"static const wr::FunctionDispatchIndex index(kFunctions);\n"
                    <<"return index.lookup(pc);\n}\n";
            emit_slice_dispatch(dispatch,[](std::ostream& out) {
                out<<"wr::FastPageSliceFunction fn=wr_lookup_fn(s.eip);\n";
            },uses_indirect_cache);
        } else {
            dispatch<<"wr::FastPageSliceFunction wr_lookup_fn(wr::U32) noexcept { return nullptr; }\n";
            emit_empty_slice_dispatch(dispatch);
        }
    } else {
    page_files.reserve(page_insns.size());
    for(const auto& [page,insns]:page_insns) {
        const auto contains=[&](Address target){return in_page(page,target);};
        const auto instruction_at=[&](std::size_t n)->const PageInsn& {return insns[n];};
        const auto goto_targets=local_successor_labels(insns.size(),instruction_at,contains,false);
        const auto ptag=std::to_string(page);
        const auto byte_table="kPageBytes_"+ptag;
        const auto name="code_page_"+ptag;
        const auto slice_name=name+"_slice";
        const auto proof="proof_"+ptag;
        const auto outside_slice="(s.eip>>12)!="+ptag+"u";
        const std::string_view host_symbol=project_options.guest_symbols
            ? std::string_view(*host_symbols.insert(slice_name).first) : std::string_view{};
        std::vector<GuestCase> guest_cases;
        std::ostringstream body_stream;
        std::ostringstream page_table;
        std::size_t table_offset=0;
        const SliceCases cases{byte_table,host_symbol,goto_targets,guest_cases};
        for(std::size_t ii=0;ii<insns.size();++ii) {
            const auto& pi=insns[ii];
            if(const auto sem=project_options.semantic_index.find(pi.pc); sem!=project_options.semantic_index.end()) {
                body_stream<<"// fn: "<<sem->second.name;
                if(!sem->second.source_file.empty())body_stream<<" ("<<sem->second.source_file<<")";
                body_stream<<'\n';
            }
            const auto record=emit_guard_record(page_table,pi,page<<12,table_offset);
            if(emit_instruction_case(body_stream,cases,ii,insns.size(),record,instruction_at,contains))continue;
            if(!pi.unsupported && pi.flow==Flow::call && pi.target) {
                emit_fixed_successor(body_stream,pi,*pi.target,contains);
            } else {
                emit_unhandled_case(body_stream,pi,outside_slice);
            }
        }
        std::ostringstream source;
        source<<generated_headers;
        if(std::ranges::any_of(insns,&PageInsn::uses_fast_x87))source<<fast_x87_header;
        if(cpu_helper_pages.contains(page))source<<"#include <win2win/cpuid.hpp>\n";
        for(const auto& symbol:declarations[page])source<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
        emit_slice_guard_table(source,byte_table,proof,page_table.view());
        emit_slice_open(source,slice_name,"SliceSync",page<<12,byte_table,proof);
        const auto body_offset=guest_cases.empty()?0u:std::size_t(source.tellp());
        source<<body_stream.view()<<slice_epilogue
              <<"bool "<<name<<"(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget) { wr::FastCpu s(cpu_out);wr::FastCpuSync _sync{cpu_out,s};wr::FlatMem fm(m);wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;"<<slice_name<<"(s,cpu_out,fm,m,budget,run);return run.completed!=0; }\n";
        const auto filename=name+".cpp";
        files[filename]=source.str();
        record_guest_locations(filename,guest_cases,body_offset);
        emit_slice_declaration(dispatch,slice_name);
        page_files.push_back(filename);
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
        emit_slice_dispatch(dispatch,[&](std::ostream& out) {
            out<<"const wr::U32 page=s.eip>>12;\n";
            out<<"const wr::U32 idx=page-"<<min_page<<"u;\n";
            out<<"wr::FastPageSliceFunction fn=nullptr;\n";
            out<<"if(idx<"<<table_span<<"u)fn=kPrimaryPages[idx];\n";
            bool has_overflow=false;
            for(const auto& [page,insns]:page_insns) {
                (void)insns;
                if(page>=table_end){has_overflow=true;break;}
            }
            if(has_overflow) {
                out<<"else switch(page) {\n";
                for(const auto& [page,insns]:page_insns) {
                    (void)insns;
                    if(page>=table_end)out<<"case "<<page<<":fn=&code_page_"<<page<<"_slice;break;\n";
                }
                out<<"default:break;\n}\n";
            }
        });
    } else {
        emit_empty_slice_dispatch(dispatch);
    }
    }
    if(!hot_blocks.empty()) {
        std::ostringstream hot;
        hot<<generated_headers<<"#include <win2win/hot_block.hpp>\n";
        if(hot_uses_fast_x87)hot<<fast_x87_header;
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
         <<"target_precompile_headers(recompiled_program PRIVATE "<<pch_headers<<")\n"
         <<"option(WIN2WIN_UNITY_BUILD \"Batch generated guest translation units for faster full builds\" "
         <<(stable_fn_groups?"OFF":"ON")<<")\n"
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
                 <<"target_precompile_headers("<<sname<<" PRIVATE "<<pch_headers<<")\n"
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
    if(stable_fn_groups)
        dispatch<<"extern const char wr_instruction_map_sha256[]="<<quote(instruction_map_sha256)<<";\n";
    files["dispatch.cpp"]=std::move(dispatch).str();
    if(project_options.guest_symbols) {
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
    if(stable_fn_groups)main<<"extern const char wr_instruction_map_sha256[];\n";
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
        <<quote(image_sha256)<<','
        <<(stable_fn_groups?"wr_instruction_map_sha256":quote(instruction_map_sha256));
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
        files[project_output::project_index_name]=project_output::build_project_index(files,project_identity);
        if(project_options.refresh_project) {
            project_output::refresh_project_files(output,files,project_identity);
            return;
        }
    } else if(project_options.refresh_project) {
        throw std::runtime_error("the updated project requires the sharded output layout; generate a fresh project");
    }
    project_output::write_new_project(output,files);
}

}
