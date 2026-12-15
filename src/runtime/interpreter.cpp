#include "win2win/interpreter.hpp"
#include "win2win/core.hpp"
#include "win2win/sse.hpp"
#include "x87_dispatch.hpp"
#include <array>
#include <cstring>
#include <emmintrin.h>

namespace wr {
namespace {

bool map_gpr(ZydisRegister r, unsigned& idx, unsigned& width, unsigned& shift) {
    shift = 0;
    switch(r) {
    case ZYDIS_REGISTER_AL:  idx=EAX; width=8;  return true;
    case ZYDIS_REGISTER_CL:  idx=ECX; width=8;  return true;
    case ZYDIS_REGISTER_DL:  idx=EDX; width=8;  return true;
    case ZYDIS_REGISTER_BL:  idx=EBX; width=8;  return true;
    case ZYDIS_REGISTER_AH:  idx=EAX; width=8;  shift=8; return true;
    case ZYDIS_REGISTER_CH:  idx=ECX; width=8;  shift=8; return true;
    case ZYDIS_REGISTER_DH:  idx=EDX; width=8;  shift=8; return true;
    case ZYDIS_REGISTER_BH:  idx=EBX; width=8;  shift=8; return true;
    case ZYDIS_REGISTER_AX:  idx=EAX; width=16; return true;
    case ZYDIS_REGISTER_CX:  idx=ECX; width=16; return true;
    case ZYDIS_REGISTER_DX:  idx=EDX; width=16; return true;
    case ZYDIS_REGISTER_BX:  idx=EBX; width=16; return true;
    case ZYDIS_REGISTER_SP:  idx=ESP; width=16; return true;
    case ZYDIS_REGISTER_BP:  idx=EBP; width=16; return true;
    case ZYDIS_REGISTER_SI:  idx=ESI; width=16; return true;
    case ZYDIS_REGISTER_DI:  idx=EDI; width=16; return true;
    case ZYDIS_REGISTER_EAX: idx=EAX; width=32; return true;
    case ZYDIS_REGISTER_ECX: idx=ECX; width=32; return true;
    case ZYDIS_REGISTER_EDX: idx=EDX; width=32; return true;
    case ZYDIS_REGISTER_EBX: idx=EBX; width=32; return true;
    case ZYDIS_REGISTER_ESP: idx=ESP; width=32; return true;
    case ZYDIS_REGISTER_EBP: idx=EBP; width=32; return true;
    case ZYDIS_REGISTER_ESI: idx=ESI; width=32; return true;
    case ZYDIS_REGISTER_EDI: idx=EDI; width=32; return true;
    default: return false;
    }
}

bool map_xmm(ZydisRegister r, unsigned& idx) {
    if(r>=ZYDIS_REGISTER_XMM0 && r<=ZYDIS_REGISTER_XMM7) {
        idx=unsigned(r-ZYDIS_REGISTER_XMM0);
        return true;
    }
    return false;
}

bool compute_ea(const Cpu& s, const ZydisDecodedOperand& op, U32& ea) {
    if(op.type!=ZYDIS_OPERAND_TYPE_MEMORY)return false;
    U32 addr=0;
    if(op.mem.base!=ZYDIS_REGISTER_NONE) {
        unsigned idx=0,w=0,sh=0;
        if(!map_gpr(op.mem.base,idx,w,sh) || w!=32)return false;
        addr+=s.r[idx];
    }
    if(op.mem.index!=ZYDIS_REGISTER_NONE) {
        unsigned idx=0,w=0,sh=0;
        if(!map_gpr(op.mem.index,idx,w,sh) || w!=32)return false;
        addr+=s.r[idx]*U32(op.mem.scale);
    }
    if(op.mem.disp.has_displacement)addr+=U32(op.mem.disp.value);
    if(op.mem.segment==ZYDIS_REGISTER_FS) {
        if(!s.fs_valid)return false;
        addr+=s.fs_base;
    } else if(op.mem.segment==ZYDIS_REGISTER_GS) {
        return false;
    }
    ea=addr;
    return true;
}

bool read_op(const Cpu& s, Memory& m, const ZydisDecodedOperand& op, unsigned& width, U32& val) {
    width=op.size;
    if(op.type==ZYDIS_OPERAND_TYPE_REGISTER) {
        unsigned idx=0,w=0,sh=0;
        if(!map_gpr(op.reg.value,idx,w,sh))return false;
        width=w;
        val=reg(s,idx,w,sh);
        return true;
    }
    if(op.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        val=U32(op.imm.value.u)&mask(width?width:32);
        return true;
    }
    if(op.type==ZYDIS_OPERAND_TYPE_MEMORY) {
        if(width!=8 && width!=16 && width!=32)return false;
        U32 ea=0;
        if(!compute_ea(s,op,ea))return false;
        val=m.load(ea,width);
        return true;
    }
    return false;
}

bool write_op(Cpu& s, Memory& m, const ZydisDecodedOperand& op, U32 val) {
    if(op.type==ZYDIS_OPERAND_TYPE_REGISTER) {
        unsigned idx=0,w=0,sh=0;
        if(!map_gpr(op.reg.value,idx,w,sh))return false;
        set_reg(s,idx,val,w,sh);
        return true;
    }
    if(op.type==ZYDIS_OPERAND_TYPE_MEMORY) {
        if(op.size!=8 && op.size!=16 && op.size!=32)return false;
        U32 ea=0;
        if(!compute_ea(s,op,ea))return false;
        m.store(ea,val,op.size);
        return true;
    }
    return false;
}

int condition_code(ZydisMnemonic m) {
    switch(m) {
    case ZYDIS_MNEMONIC_JO:   case ZYDIS_MNEMONIC_SETO:   case ZYDIS_MNEMONIC_CMOVO:   return 0;
    case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_SETNO:  case ZYDIS_MNEMONIC_CMOVNO:  return 1;
    case ZYDIS_MNEMONIC_JB:   case ZYDIS_MNEMONIC_SETB:   case ZYDIS_MNEMONIC_CMOVB:   return 2;
    case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_SETNB:  case ZYDIS_MNEMONIC_CMOVNB:  return 3;
    case ZYDIS_MNEMONIC_JZ:   case ZYDIS_MNEMONIC_SETZ:   case ZYDIS_MNEMONIC_CMOVZ:   return 4;
    case ZYDIS_MNEMONIC_JNZ:  case ZYDIS_MNEMONIC_SETNZ:  case ZYDIS_MNEMONIC_CMOVNZ:  return 5;
    case ZYDIS_MNEMONIC_JBE:  case ZYDIS_MNEMONIC_SETBE:  case ZYDIS_MNEMONIC_CMOVBE:  return 6;
    case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return 7;
    case ZYDIS_MNEMONIC_JS:   case ZYDIS_MNEMONIC_SETS:   case ZYDIS_MNEMONIC_CMOVS:   return 8;
    case ZYDIS_MNEMONIC_JNS:  case ZYDIS_MNEMONIC_SETNS:  case ZYDIS_MNEMONIC_CMOVNS:  return 9;
    case ZYDIS_MNEMONIC_JP:   case ZYDIS_MNEMONIC_SETP:   case ZYDIS_MNEMONIC_CMOVP:   return 10;
    case ZYDIS_MNEMONIC_JNP:  case ZYDIS_MNEMONIC_SETNP:  case ZYDIS_MNEMONIC_CMOVNP:  return 11;
    case ZYDIS_MNEMONIC_JL:   case ZYDIS_MNEMONIC_SETL:   case ZYDIS_MNEMONIC_CMOVL:   return 12;
    case ZYDIS_MNEMONIC_JNL:  case ZYDIS_MNEMONIC_SETNL:  case ZYDIS_MNEMONIC_CMOVNL:  return 13;
    case ZYDIS_MNEMONIC_JLE:  case ZYDIS_MNEMONIC_SETLE:  case ZYDIS_MNEMONIC_CMOVLE:  return 14;
    case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return 15;
    default: return -1;
    }
}

void load_xmm(const Cpu& s, unsigned idx, __m128& out) {
    alignas(16) std::uint8_t buf[16];
    std::memcpy(buf, s.fp.bytes.data() + xmm_offset(idx), 16);
    out = _mm_load_ps(reinterpret_cast<const float*>(buf));
}

void store_xmm(Cpu& s, unsigned idx, __m128 v) {
    alignas(16) std::uint8_t buf[16];
    _mm_store_ps(reinterpret_cast<float*>(buf), v);
    std::memcpy(s.fp.bytes.data() + xmm_offset(idx), buf, 16);
}

bool read_xmm_op(const Cpu& s, Memory& m, const ZydisDecodedOperand& op, unsigned bytes, bool aligned, __m128& out) {
    if(op.type==ZYDIS_OPERAND_TYPE_REGISTER) {
        unsigned idx=0;
        if(!map_xmm(op.reg.value,idx))return false;
        load_xmm(s,idx,out);
        return true;
    }
    if(op.type==ZYDIS_OPERAND_TYPE_MEMORY) {
        U32 ea=0;
        if(!compute_ea(s,op,ea))return false;
        if(aligned && (ea&15u))throw GuestFault(FaultKind::memory,ea,"SSE aligned operand is misaligned");
        alignas(16) std::uint8_t buf[16]{};
        m.copy_out(ea,std::span(buf,bytes));
        out=_mm_load_ps(reinterpret_cast<const float*>(buf));
        return true;
    }
    return false;
}

} // namespace

bool interpret_one(Cpu& s, Memory& m, std::uint64_t& budget,bool prepaid) {
    thread_local Decoder decoder;
    const U32 pc = s.eip;
    // Fetch up to 15 executable bytes from guest memory (clamp at unmapped page boundary).
    std::array<std::uint8_t, 15> buf{};
    std::size_t fetched = 0;
    try {
        for(; fetched < buf.size(); ++fetched) {
            const U32 addr = pc + U32(fetched);
            m.fetch(addr,std::span(buf).subspan(fetched,1));
        }
    } catch(const GuestFault&) {
        if(fetched == 0)throw;
    }
    if(fetched == 0)return false;
    const auto ins = decoder.decode(std::span<const std::uint8_t>(buf.data(), fetched), pc);
    if(!ins)return false;
    // Verify Execute permission on the full decoded instruction length.
    m.check(pc, ins->decoded.length, Memory::Execute);
    if(!prepaid)tick(budget,pc);

    const U32 next_pc = pc + U32(ins->decoded.length);
    const auto mn = ins->decoded.mnemonic;
    const auto& op0 = ins->operands[0];
    const auto& op1 = ins->operands[1];
    const auto& op2 = ins->operands[2];
    const unsigned nops = ins->decoded.operand_count_visible;

    if(mn==ZYDIS_MNEMONIC_FXSAVE) {
        U32 address{};
        if(op0.size!=4096 || !compute_ea(s,op0,address))return false;
        fxsave32(s.fp,m,address);
        s.eip=next_pc;
        return true;
    }
    if(mn==ZYDIS_MNEMONIC_CRC32) {
        U32 value{},prior{};
        unsigned width{},dest_width{};
        if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || op0.size!=32 ||
           !read_op(s,m,op0,dest_width,prior) || !read_op(s,m,op1,width,value) ||
           (width!=8 && width!=16 && width!=32))return false;
        if(!write_op(s,m,op0,crc32c(prior,value,width)))return false;
        s.eip=next_pc;
        return true;
    }
    if((mn==ZYDIS_MNEMONIC_PSHUFB || mn==ZYDIS_MNEMONIC_PMAXUD) &&
       ins->decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY) {
        unsigned destination{};
        if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,destination) ||
           op1.size!=128)return false;
        XmmBytes source;
        if(op1.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned index{};
            if(!map_xmm(op1.reg.value,index))return false;
            source=xmm_bytes(s.fp,index);
        } else {
            U32 address{};
            if(!compute_ea(s,op1,address))return false;
            source=xmm_bytes(m,address);
        }
        if(mn==ZYDIS_MNEMONIC_PSHUFB)pshufb(s.fp,destination,source);
        else pmaxud(s.fp,destination,source);
        s.eip=next_pc;
        return true;
    }

    if(mn==ZYDIS_MNEMONIC_IN || mn==ZYDIS_MNEMONIC_OUT)
        throw GuestFault(FaultKind::privileged_instruction,pc,"user-mode port I/O");
    // 1. NOP / PAUSE / INT3 / Flag ops
    if(mn==ZYDIS_MNEMONIC_NOP || mn==ZYDIS_MNEMONIC_PAUSE) { s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_INT3) { throw GuestFault(FaultKind::breakpoint, pc, "int3"); }
    if(mn==ZYDIS_MNEMONIC_CLD) { s.flags&=~DF; s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_STD) { s.flags|=DF; s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_CLC) { s.flags&=~CF; s.defined_flags|=CF; s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_STC) { s.flags|=CF; s.defined_flags|=CF; s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_CMC) { s.flags^=CF; s.defined_flags|=CF; s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_SAHF) {
        const U32 ah=reg(s,EAX,8,8);
        s.flags=(s.flags&~(SF|ZF|AF|PF|CF))|(ah&(SF|ZF|AF|PF|CF));
        s.defined_flags|=(SF|ZF|AF|PF|CF);
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_LAHF) {
        set_reg(s,EAX,(s.flags&(SF|ZF|AF|PF|CF))|2u,8,8);
        s.eip=next_pc; return true;
    }

    // 2. Control flow: JMP / Jcc / JECXZ / LOOP / CALL / RET / LEAVE
    if(mn==ZYDIS_MNEMONIC_JMP) {
        if(ins->decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return false;
        if(ins->target){ s.eip=*ins->target; return true; }
        unsigned w=0; U32 tgt=0;
        if(!read_op(s,m,op0,w,tgt) || w!=32)return false;
        s.eip=tgt; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CALL) {
        if(ins->decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return false;
        U32 tgt=0;
        if(ins->target) tgt=*ins->target;
        else { unsigned w=0; if(!read_op(s,m,op0,w,tgt) || w!=32)return false; }
        s.r[ESP]-=4; m.store(s.r[ESP],next_pc,32);
        s.eip=tgt; return true;
    }
    if(mn==ZYDIS_MNEMONIC_RET) {
        U32 imm=0;
        if(nops>=1 && op0.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)imm=U32(op0.imm.value.u);
        const U32 ret_pc=m.load(s.r[ESP],32);
        s.r[ESP]+=4+imm;
        s.eip=ret_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_LEAVE) {
        s.r[ESP]=s.r[EBP];
        s.r[EBP]=m.load(s.r[ESP],32);
        s.r[ESP]+=4;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_JECXZ && ins->target) {
        s.eip=(s.r[ECX]==0)?*ins->target:next_pc; return true;
    }
    if((mn==ZYDIS_MNEMONIC_LOOP || mn==ZYDIS_MNEMONIC_LOOPE || mn==ZYDIS_MNEMONIC_LOOPNE) && ins->target) {
        --s.r[ECX];
        const bool cond=(mn==ZYDIS_MNEMONIC_LOOP)?true:(mn==ZYDIS_MNEMONIC_LOOPE?bool(s.flags&ZF):!bool(s.flags&ZF));
        s.eip=(s.r[ECX]!=0 && cond)?*ins->target:next_pc; return true;
    }
    if(const int cc=condition_code(mn); cc>=0) {
        if(ins->flow==Flow::conditional && ins->target) {
            s.eip=test_condition(s,unsigned(cc))?*ins->target:next_pc; return true;
        }
        if(nops==1) { // SETcc
            if(!write_op(s,m,op0,test_condition(s,unsigned(cc))?1u:0u))return false;
            s.eip=next_pc; return true;
        }
        if(nops==2) { // CMOVcc
            unsigned w=0; U32 src=0;
            if(!read_op(s,m,op1,w,src))return false;
            if(test_condition(s,unsigned(cc))) {
                if(!write_op(s,m,op0,src))return false;
            }
            s.eip=next_pc; return true;
        }
    }

    // 3. Data movement: MOV / MOVZX / MOVSX / LEA / XCHG / PUSH / POP / PUSHFD / POPFD / BSWAP / CDQ / CWDE / CBW / CWD
    if(mn==ZYDIS_MNEMONIC_MOV) {
        unsigned w=0; U32 src=0;
        if(!read_op(s,m,op1,w,src))return false;
        if(!write_op(s,m,op0,src))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MOVZX) {
        unsigned w=0; U32 src=0;
        if(!read_op(s,m,op1,w,src))return false;
        if(!write_op(s,m,op0,src&mask(w)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MOVSX) {
        unsigned w=0; U32 src=0;
        if(!read_op(s,m,op1,w,src))return false;
        if(!write_op(s,m,op0,sign_extend(src,w)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_LEA) {
        U32 ea=0;
        if(!compute_ea(s,op1,ea))return false;
        if(!write_op(s,m,op0,ea))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_XCHG) {
        unsigned w0=0,w1=0; U32 v0=0,v1=0;
        if(!read_op(s,m,op0,w0,v0) || !read_op(s,m,op1,w1,v1))return false;
        if(!write_op(s,m,op0,v1) || !write_op(s,m,op1,v0))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_PUSH) {
        unsigned w=0; U32 val=0;
        if(!read_op(s,m,op0,w,val))return false;
        const unsigned push_w=(ins->decoded.operand_width==16)?16u:32u;
        if(op0.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && op0.imm.is_signed && w<push_w)val=sign_extend(val,w);
        s.r[ESP]-=push_w/8;
        m.store(s.r[ESP],val,push_w);
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_POP) {
        const unsigned pop_w=(ins->decoded.operand_width==16)?16u:32u;
        const U32 val=m.load(s.r[ESP],pop_w);
        s.r[ESP]+=pop_w/8;
        if(!write_op(s,m,op0,val))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_PUSHFD) { s.r[ESP]-=4; m.store(s.r[ESP],s.flags,32); s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_POPFD) {
        const U32 v=m.load(s.r[ESP],32); s.r[ESP]+=4;
        s.flags=(v&0x00000dd5u)|2u; s.defined_flags|=STATUS_FLAGS;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_PUSHF) { s.r[ESP]-=2; m.store(s.r[ESP],s.flags&0xffffu,16); s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_POPF) {
        const U32 v=m.load(s.r[ESP],16); s.r[ESP]+=2;
        s.flags=((s.flags&0xffff0000u)|(v&0x0dd5u))|2u; s.defined_flags|=STATUS_FLAGS;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_PUSHAD) {
        const U32 sp=s.r[ESP];
        for(U32 v:{s.r[EAX],s.r[ECX],s.r[EDX],s.r[EBX],sp,s.r[EBP],s.r[ESI],s.r[EDI]}) {
            s.r[ESP]-=4; m.store(s.r[ESP],v,32);
        }
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_POPAD) {
        const U32 di=m.load(s.r[ESP],32); s.r[ESP]+=4;
        const U32 si=m.load(s.r[ESP],32); s.r[ESP]+=4;
        const U32 bp=m.load(s.r[ESP],32); s.r[ESP]+=4;
        s.r[ESP]+=4; // discard saved ESP
        const U32 bx=m.load(s.r[ESP],32); s.r[ESP]+=4;
        const U32 dx=m.load(s.r[ESP],32); s.r[ESP]+=4;
        const U32 cx=m.load(s.r[ESP],32); s.r[ESP]+=4;
        const U32 ax=m.load(s.r[ESP],32); s.r[ESP]+=4;
        s.r[EDI]=di; s.r[ESI]=si; s.r[EBP]=bp; s.r[EBX]=bx; s.r[EDX]=dx; s.r[ECX]=cx; s.r[EAX]=ax;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_BSWAP && op0.type==ZYDIS_OPERAND_TYPE_REGISTER) {
        unsigned idx=0,w=0,sh=0;
        if(!map_gpr(op0.reg.value,idx,w,sh) || w!=32)return false;
        const U32 v=s.r[idx];
        s.r[idx]=((v&0xffu)<<24)|((v&0xff00u)<<8)|((v>>8)&0xff00u)|((v>>24)&0xffu);
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CDQ) { s.r[EDX]=(s.r[EAX]&0x80000000u)?0xffffffffu:0u; s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_CWDE) { s.r[EAX]=sign_extend(s.r[EAX],16); s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_CBW) { set_reg(s,EAX,sign_extend(s.r[EAX],8),16); s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_CWD) { set_reg(s,EDX,(s.r[EAX]&0x8000u)?0xffffu:0u,16); s.eip=next_pc; return true; }

    // 4. ALU: ADD / ADC / SUB / SBB / CMP / AND / OR / XOR / TEST / INC / DEC / NEG / NOT / XADD / CMPXCHG
    if(mn==ZYDIS_MNEMONIC_ADD || mn==ZYDIS_MNEMONIC_ADC || mn==ZYDIS_MNEMONIC_SUB ||
       mn==ZYDIS_MNEMONIC_SBB || mn==ZYDIS_MNEMONIC_CMP || mn==ZYDIS_MNEMONIC_AND ||
       mn==ZYDIS_MNEMONIC_OR  || mn==ZYDIS_MNEMONIC_XOR || mn==ZYDIS_MNEMONIC_TEST) {
        unsigned w0=0,w1=0; U32 a=0,b=0;
        if(!read_op(s,m,op0,w0,a) || !read_op(s,m,op1,w1,b))return false;
        if(op1.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && op1.imm.is_signed && w1<w0)b=sign_extend(b,w1);
        U32 r=0;
        if(mn==ZYDIS_MNEMONIC_ADD)r=add(s,a,b,w0);
        else if(mn==ZYDIS_MNEMONIC_ADC)r=add(s,a,b,w0,(s.flags&CF)?1u:0u);
        else if(mn==ZYDIS_MNEMONIC_SUB || mn==ZYDIS_MNEMONIC_CMP)r=sub(s,a,b,w0);
        else if(mn==ZYDIS_MNEMONIC_SBB)r=sub(s,a,b,w0,(s.flags&CF)?1u:0u);
        else if(mn==ZYDIS_MNEMONIC_AND || mn==ZYDIS_MNEMONIC_TEST)r=logic(s,a&b,w0);
        else if(mn==ZYDIS_MNEMONIC_OR)r=logic(s,a|b,w0);
        else r=logic(s,a^b,w0);
        if(mn!=ZYDIS_MNEMONIC_CMP && mn!=ZYDIS_MNEMONIC_TEST) {
            if(!write_op(s,m,op0,r))return false;
        }
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_INC || mn==ZYDIS_MNEMONIC_DEC || mn==ZYDIS_MNEMONIC_NEG || mn==ZYDIS_MNEMONIC_NOT) {
        unsigned w=0; U32 a=0;
        if(!read_op(s,m,op0,w,a))return false;
        U32 r=0;
        if(mn==ZYDIS_MNEMONIC_INC) { const U32 cf=s.flags&CF; const U32 df=s.defined_flags&CF; r=add(s,a,1,w); s.flags=(s.flags&~CF)|cf; s.defined_flags=(s.defined_flags&~CF)|df; }
        else if(mn==ZYDIS_MNEMONIC_DEC) { const U32 cf=s.flags&CF; const U32 df=s.defined_flags&CF; r=sub(s,a,1,w); s.flags=(s.flags&~CF)|cf; s.defined_flags=(s.defined_flags&~CF)|df; }
        else if(mn==ZYDIS_MNEMONIC_NEG) { r=sub(s,0,a,w); s.flags=(s.flags&~CF)|((a&mask(w))?CF:0u); s.defined_flags|=CF; }
        else r=(~a)&mask(w);
        if(!write_op(s,m,op0,r))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_XADD) {
        unsigned w0=0,w1=0; U32 a=0,b=0;
        if(!read_op(s,m,op0,w0,a) || !read_op(s,m,op1,w1,b))return false;
        const U32 r=add(s,a,b,w0);
        if(!write_op(s,m,op1,a) || !write_op(s,m,op0,r))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CMPXCHG) {
        unsigned w0=0,w1=0; U32 dst=0,src=0;
        if(!read_op(s,m,op0,w0,dst) || !read_op(s,m,op1,w1,src))return false;
        const U32 acc=reg(s,EAX,w0);
        sub(s,acc,dst,w0);
        if(acc==dst) { if(!write_op(s,m,op0,src))return false; }
        else set_reg(s,EAX,dst,w0);
        s.eip=next_pc; return true;
    }

    // 5. Shifts, Rotates, Bit ops, Multiply & Divide
    if(mn==ZYDIS_MNEMONIC_SHL || mn==ZYDIS_MNEMONIC_SHR || mn==ZYDIS_MNEMONIC_SAR ||
       mn==ZYDIS_MNEMONIC_ROL || mn==ZYDIS_MNEMONIC_ROR || mn==ZYDIS_MNEMONIC_RCL || mn==ZYDIS_MNEMONIC_RCR) {
        unsigned w0=0,w1=0; U32 a=0,cnt=1;
        if(!read_op(s,m,op0,w0,a))return false;
        if(nops>=2 && !read_op(s,m,op1,w1,cnt))return false;
        const unsigned kind=(mn==ZYDIS_MNEMONIC_SHL)?0:(mn==ZYDIS_MNEMONIC_SHR)?1:(mn==ZYDIS_MNEMONIC_SAR)?2:
                            (mn==ZYDIS_MNEMONIC_ROL)?3:(mn==ZYDIS_MNEMONIC_ROR)?4:(mn==ZYDIS_MNEMONIC_RCL)?5:6;
        if(!write_op(s,m,op0,shift(s,a,cnt,w0,kind)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_SHLD || mn==ZYDIS_MNEMONIC_SHRD) {
        unsigned w0=0,w1=0,w2=0; U32 a=0,b=0,cnt=0;
        if(!read_op(s,m,op0,w0,a) || !read_op(s,m,op1,w1,b) || !read_op(s,m,op2,w2,cnt))return false;
        if(!write_op(s,m,op0,double_shift_at(s,pc,a,b,cnt,w0,mn==ZYDIS_MNEMONIC_SHRD)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_BT || mn==ZYDIS_MNEMONIC_BTS || mn==ZYDIS_MNEMONIC_BTR || mn==ZYDIS_MNEMONIC_BTC) {
        unsigned w0=0,w1=0; U32 a=0,b=0;
        if(!read_op(s,m,op0,w0,a) || !read_op(s,m,op1,w1,b))return false;
        const unsigned kind=(mn==ZYDIS_MNEMONIC_BT)?0:(mn==ZYDIS_MNEMONIC_BTS)?1:(mn==ZYDIS_MNEMONIC_BTR)?2:3;
        const U32 r=bit_op(s,a,b,w0,kind);
        if(kind!=0 && !write_op(s,m,op0,r))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_BSF || mn==ZYDIS_MNEMONIC_BSR) {
        unsigned w0=0,w1=0; U32 old=0,src=0;
        if(!read_op(s,m,op0,w0,old) || !read_op(s,m,op1,w1,src))return false;
        if(!write_op(s,m,op0,scan(s,src,old,w0,mn==ZYDIS_MNEMONIC_BSR)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MUL || (mn==ZYDIS_MNEMONIC_IMUL && nops==1)) {
        unsigned w=0; U32 b=0;
        if(!read_op(s,m,op0,w,b))return false;
        multiply(s,b,w,mn==ZYDIS_MNEMONIC_IMUL);
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_IMUL && nops>=2) {
        unsigned w0=0,w1=0,w2=0; U32 a=0,b=0;
        if(nops==2) {
            if(!read_op(s,m,op0,w0,a) || !read_op(s,m,op1,w1,b))return false;
        } else {
            if(!read_op(s,m,op1,w0,a) || !read_op(s,m,op2,w2,b))return false;
            if(op2.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && op2.imm.is_signed && w2<w0)b=sign_extend(b,w2);
        }
        if(!write_op(s,m,op0,imul(s,a,b,w0)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_DIV || mn==ZYDIS_MNEMONIC_IDIV) {
        unsigned w=0; U32 d=0;
        if(!read_op(s,m,op0,w,d))return false;
        divide(s,d,w,mn==ZYDIS_MNEMONIC_IDIV);
        s.eip=next_pc; return true;
    }

    // 6. String instructions (MOVSB/W/D, STOSB/W/D, LODSB/W/D) — guard on ZYDIS_CATEGORY_STRINGOP so SSE2 MOVSD is not mis-dispatched!
    if(ins->decoded.meta.category==ZYDIS_CATEGORY_STRINGOP &&
       (mn==ZYDIS_MNEMONIC_MOVSB || mn==ZYDIS_MNEMONIC_MOVSW || mn==ZYDIS_MNEMONIC_MOVSD ||
        mn==ZYDIS_MNEMONIC_STOSB || mn==ZYDIS_MNEMONIC_STOSW || mn==ZYDIS_MNEMONIC_STOSD ||
        mn==ZYDIS_MNEMONIC_LODSB || mn==ZYDIS_MNEMONIC_LODSW || mn==ZYDIS_MNEMONIC_LODSD)) {
        const unsigned w=(mn==ZYDIS_MNEMONIC_MOVSB||mn==ZYDIS_MNEMONIC_STOSB||mn==ZYDIS_MNEMONIC_LODSB)?8u:
                         (mn==ZYDIS_MNEMONIC_MOVSW||mn==ZYDIS_MNEMONIC_STOSW||mn==ZYDIS_MNEMONIC_LODSW)?16u:32u;
        const U32 step=(s.flags&DF)?U32(-std::int32_t(w/8)):U32(w/8);
        const bool rep=(ins->decoded.attributes&ZYDIS_ATTRIB_HAS_REP)!=0;
        if(!rep || s.r[ECX]!=0) {
            if(mn==ZYDIS_MNEMONIC_MOVSB || mn==ZYDIS_MNEMONIC_MOVSW || mn==ZYDIS_MNEMONIC_MOVSD) {
                const U32 v=m.load(s.r[ESI],w); m.store(s.r[EDI],v,w);
                s.r[ESI]+=step; s.r[EDI]+=step;
            } else if(mn==ZYDIS_MNEMONIC_STOSB || mn==ZYDIS_MNEMONIC_STOSW || mn==ZYDIS_MNEMONIC_STOSD) {
                m.store(s.r[EDI],reg(s,EAX,w),w); s.r[EDI]+=step;
            } else {
                set_reg(s,EAX,m.load(s.r[ESI],w),w); s.r[ESI]+=step;
            }
            if(rep && --s.r[ECX]!=0) { s.eip=pc; return true; }
        }
        s.eip=next_pc; return true;
    }
    if(ins->decoded.meta.category==ZYDIS_CATEGORY_STRINGOP &&
       (mn==ZYDIS_MNEMONIC_CMPSB || mn==ZYDIS_MNEMONIC_CMPSW || mn==ZYDIS_MNEMONIC_CMPSD ||
        mn==ZYDIS_MNEMONIC_SCASB || mn==ZYDIS_MNEMONIC_SCASW || mn==ZYDIS_MNEMONIC_SCASD)) {
        const unsigned w=(mn==ZYDIS_MNEMONIC_CMPSB||mn==ZYDIS_MNEMONIC_SCASB)?8u:
                         (mn==ZYDIS_MNEMONIC_CMPSW||mn==ZYDIS_MNEMONIC_SCASW)?16u:32u;
        const U32 step=(s.flags&DF)?U32(-std::int32_t(w/8)):U32(w/8);
        const bool repe=(ins->decoded.attributes&(ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REP))!=0;
        const bool repne=(ins->decoded.attributes&ZYDIS_ATTRIB_HAS_REPNE)!=0;
        const bool has_rep=repe || repne;
        if(!has_rep || s.r[ECX]!=0) {
            if(mn==ZYDIS_MNEMONIC_CMPSB || mn==ZYDIS_MNEMONIC_CMPSW || mn==ZYDIS_MNEMONIC_CMPSD) {
                const U32 a=m.load(s.r[ESI],w), b=m.load(s.r[EDI],w);
                (void)sub(s,a,b,w);
                s.r[ESI]+=step; s.r[EDI]+=step;
            } else {
                const U32 a=reg(s,EAX,w), b=m.load(s.r[EDI],w);
                (void)sub(s,a,b,w);
                s.r[EDI]+=step;
            }
            if(has_rep) {
                --s.r[ECX];
                const bool zf=(s.flags&ZF)!=0;
                const bool cont=repe ? zf : !zf;
                if(s.r[ECX]!=0 && cont) { s.eip=pc; return true; }
            }
        }
        s.eip=next_pc; return true;
    }

    // 7. Common SSE/SSE2/SSE3 ops
    if(mn==ZYDIS_MNEMONIC_MOVAPS || mn==ZYDIS_MNEMONIC_MOVUPS || mn==ZYDIS_MNEMONIC_MOVDQA || mn==ZYDIS_MNEMONIC_MOVDQU ||
       mn==ZYDIS_MNEMONIC_MOVAPD || mn==ZYDIS_MNEMONIC_MOVUPD) {
        const bool aligned=(mn==ZYDIS_MNEMONIC_MOVAPS || mn==ZYDIS_MNEMONIC_MOVDQA || mn==ZYDIS_MNEMONIC_MOVAPD);
        __m128 v{};
        if(!read_xmm_op(s,m,op1,16,aligned,v))return false;
        if(op0.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned idx=0; if(!map_xmm(op0.reg.value,idx))return false;
            store_xmm(s,idx,v);
        } else if(op0.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            U32 ea=0; if(!compute_ea(s,op0,ea))return false;
            if(aligned && (ea&15u))throw GuestFault(FaultKind::memory,ea,"SSE aligned operand is misaligned");
            alignas(16) std::uint8_t out[16];
            _mm_store_ps(reinterpret_cast<float*>(out),v);
            m.copy_in(ea,std::span(out,16));
        } else return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MOVSS) {
        if(op0.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned dst=0; if(!map_xmm(op0.reg.value,dst))return false;
            if(op1.type==ZYDIS_OPERAND_TYPE_REGISTER) {
                unsigned src=0; if(!map_xmm(op1.reg.value,src))return false;
                __m128 a{},b{}; load_xmm(s,dst,a); load_xmm(s,src,b);
                store_xmm(s,dst,_mm_move_ss(a,b));
            } else {
                __m128 v{}; if(!read_xmm_op(s,m,op1,4,false,v))return false;
                store_xmm(s,dst,v);
            }
        } else if(op0.type==ZYDIS_OPERAND_TYPE_MEMORY && op1.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned src=0; U32 ea=0;
            if(!map_xmm(op1.reg.value,src) || !compute_ea(s,op0,ea))return false;
            m.store(ea,s.fp.get32(xmm_offset(src)),32);
        } else return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MOVSD && nops==2) {
        if(op0.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned dst=0; if(!map_xmm(op0.reg.value,dst))return false;
            if(op1.type==ZYDIS_OPERAND_TYPE_REGISTER) {
                unsigned src=0; if(!map_xmm(op1.reg.value,src))return false;
                s.fp.put64(xmm_offset(dst),s.fp.get64(xmm_offset(src)));
            } else if(op1.type==ZYDIS_OPERAND_TYPE_MEMORY) {
                U32 ea=0; if(!compute_ea(s,op1,ea))return false;
                std::uint64_t bits=0; m.copy_out(ea,std::span(reinterpret_cast<std::uint8_t*>(&bits),8));
                s.fp.put64(xmm_offset(dst),bits); s.fp.put64(xmm_offset(dst)+8,0);
            } else return false;
        } else if(op0.type==ZYDIS_OPERAND_TYPE_MEMORY && op1.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned src=0; U32 ea=0;
            if(!map_xmm(op1.reg.value,src) || !compute_ea(s,op0,ea))return false;
            const std::uint64_t bits=s.fp.get64(xmm_offset(src));
            m.copy_in(ea,std::span(reinterpret_cast<const std::uint8_t*>(&bits),8));
        } else return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MOVD && nops==2) {
        unsigned xidx=0;
        if(op0.type==ZYDIS_OPERAND_TYPE_REGISTER && map_xmm(op0.reg.value,xidx)) {
            unsigned w=0; U32 val=0;
            if(!read_op(s,m,op1,w,val))return false;
            s.fp.put64(xmm_offset(xidx),val); s.fp.put64(xmm_offset(xidx)+8,0);
            s.eip=next_pc; return true;
        }
        if(op1.type==ZYDIS_OPERAND_TYPE_REGISTER && map_xmm(op1.reg.value,xidx)) {
            if(!write_op(s,m,op0,s.fp.get32(xmm_offset(xidx))))return false;
            s.eip=next_pc; return true;
        }
        return false;
    }
    if(mn==ZYDIS_MNEMONIC_XORPS || mn==ZYDIS_MNEMONIC_XORPD || mn==ZYDIS_MNEMONIC_PXOR ||
       mn==ZYDIS_MNEMONIC_ANDPS || mn==ZYDIS_MNEMONIC_ANDPD || mn==ZYDIS_MNEMONIC_PAND ||
       mn==ZYDIS_MNEMONIC_ORPS  || mn==ZYDIS_MNEMONIC_ORPD  || mn==ZYDIS_MNEMONIC_POR  ||
       mn==ZYDIS_MNEMONIC_ANDNPS || mn==ZYDIS_MNEMONIC_ANDNPD || mn==ZYDIS_MNEMONIC_PANDN ||
       mn==ZYDIS_MNEMONIC_ADDSS || mn==ZYDIS_MNEMONIC_SUBSS || mn==ZYDIS_MNEMONIC_MULSS || mn==ZYDIS_MNEMONIC_DIVSS ||
       mn==ZYDIS_MNEMONIC_ADDPS || mn==ZYDIS_MNEMONIC_SUBPS || mn==ZYDIS_MNEMONIC_MULPS || mn==ZYDIS_MNEMONIC_DIVPS ||
       mn==ZYDIS_MNEMONIC_ADDSD || mn==ZYDIS_MNEMONIC_SUBSD || mn==ZYDIS_MNEMONIC_MULSD || mn==ZYDIS_MNEMONIC_DIVSD ||
       mn==ZYDIS_MNEMONIC_ADDPD || mn==ZYDIS_MNEMONIC_SUBPD || mn==ZYDIS_MNEMONIC_MULPD || mn==ZYDIS_MNEMONIC_DIVPD ||
       mn==ZYDIS_MNEMONIC_HADDPS) {
        unsigned dst=0; if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst))return false;
        const bool is_ss=(mn==ZYDIS_MNEMONIC_ADDSS||mn==ZYDIS_MNEMONIC_SUBSS||mn==ZYDIS_MNEMONIC_MULSS||mn==ZYDIS_MNEMONIC_DIVSS);
        const bool is_sd=(mn==ZYDIS_MNEMONIC_ADDSD||mn==ZYDIS_MNEMONIC_SUBSD||mn==ZYDIS_MNEMONIC_MULSD||mn==ZYDIS_MNEMONIC_DIVSD);
        __m128 a{},b{}; load_xmm(s,dst,a);
        if(!read_xmm_op(s,m,op1,is_ss?4u:is_sd?8u:16u,!(is_ss||is_sd),b))return false;
        if(mn==ZYDIS_MNEMONIC_XORPS || mn==ZYDIS_MNEMONIC_XORPD || mn==ZYDIS_MNEMONIC_PXOR) {
            store_xmm(s,dst,_mm_xor_ps(a,b));
        } else if(mn==ZYDIS_MNEMONIC_ANDPS || mn==ZYDIS_MNEMONIC_ANDPD || mn==ZYDIS_MNEMONIC_PAND) {
            store_xmm(s,dst,_mm_and_ps(a,b));
        } else if(mn==ZYDIS_MNEMONIC_ORPS || mn==ZYDIS_MNEMONIC_ORPD || mn==ZYDIS_MNEMONIC_POR) {
            store_xmm(s,dst,_mm_or_ps(a,b));
        } else if(mn==ZYDIS_MNEMONIC_ANDNPS || mn==ZYDIS_MNEMONIC_ANDNPD || mn==ZYDIS_MNEMONIC_PANDN) {
            store_xmm(s,dst,_mm_andnot_ps(a,b));
        } else if(mn==ZYDIS_MNEMONIC_HADDPS) {
            haddps_op(s,dst,b);
        } else if(is_sd || mn==ZYDIS_MNEMONIC_ADDPD || mn==ZYDIS_MNEMONIC_SUBPD || mn==ZYDIS_MNEMONIC_MULPD || mn==ZYDIS_MNEMONIC_DIVPD) {
            __m128d ad=_mm_castps_pd(a), bd=_mm_castps_pd(b), rd{};
            sse_fp_guard(s,[&]{
                if(mn==ZYDIS_MNEMONIC_ADDSD)rd=_mm_add_sd(ad,bd);
                else if(mn==ZYDIS_MNEMONIC_SUBSD)rd=_mm_sub_sd(ad,bd);
                else if(mn==ZYDIS_MNEMONIC_MULSD)rd=_mm_mul_sd(ad,bd);
                else if(mn==ZYDIS_MNEMONIC_DIVSD)rd=_mm_div_sd(ad,bd);
                else if(mn==ZYDIS_MNEMONIC_ADDPD)rd=_mm_add_pd(ad,bd);
                else if(mn==ZYDIS_MNEMONIC_SUBPD)rd=_mm_sub_pd(ad,bd);
                else if(mn==ZYDIS_MNEMONIC_MULPD)rd=_mm_mul_pd(ad,bd);
                else rd=_mm_div_pd(ad,bd);
            });
            store_xmm(s,dst,_mm_castpd_ps(rd));
        } else {
            __m128 res{};
            sse_fp_guard(s,[&]{
                if(mn==ZYDIS_MNEMONIC_ADDSS)res=_mm_add_ss(a,b);
                else if(mn==ZYDIS_MNEMONIC_SUBSS)res=_mm_sub_ss(a,b);
                else if(mn==ZYDIS_MNEMONIC_MULSS)res=_mm_mul_ss(a,b);
                else if(mn==ZYDIS_MNEMONIC_DIVSS)res=_mm_div_ss(a,b);
                else if(mn==ZYDIS_MNEMONIC_ADDPS)res=_mm_add_ps(a,b);
                else if(mn==ZYDIS_MNEMONIC_SUBPS)res=_mm_sub_ps(a,b);
                else if(mn==ZYDIS_MNEMONIC_MULPS)res=_mm_mul_ps(a,b);
                else res=_mm_div_ps(a,b);
            });
            store_xmm(s,dst,res);
        }
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_SHUFPS || mn==ZYDIS_MNEMONIC_PSHUFD) {
        unsigned dst=0; if(nops<3 || op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst))return false;
        __m128 a{},b{}; load_xmm(s,dst,a);
        if(!read_xmm_op(s,m,op1,16u,true,b))return false;
        const U32 imm=U32(ins->operands[2].imm.value.u)&0xffu;
        std::array<U32,4> va{},vb{},vo{};
        std::memcpy(va.data(),&a,16); std::memcpy(vb.data(),&b,16);
        if(mn==ZYDIS_MNEMONIC_SHUFPS) {
            vo[0]=va[(imm>>0)&3u]; vo[1]=va[(imm>>2)&3u];
            vo[2]=vb[(imm>>4)&3u]; vo[3]=vb[(imm>>6)&3u];
        } else {
            vo[0]=vb[(imm>>0)&3u]; vo[1]=vb[(imm>>2)&3u];
            vo[2]=vb[(imm>>4)&3u]; vo[3]=vb[(imm>>6)&3u];
        }
        __m128 r{}; std::memcpy(&r,vo.data(),16);
        store_xmm(s,dst,r);
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_UNPCKLPS || mn==ZYDIS_MNEMONIC_UNPCKHPS || mn==ZYDIS_MNEMONIC_MOVLHPS || mn==ZYDIS_MNEMONIC_MOVHLPS ||
       mn==ZYDIS_MNEMONIC_MAXPS || mn==ZYDIS_MNEMONIC_MINPS || mn==ZYDIS_MNEMONIC_MAXSS || mn==ZYDIS_MNEMONIC_MINSS ||
       mn==ZYDIS_MNEMONIC_SQRTSS || mn==ZYDIS_MNEMONIC_SQRTPS || mn==ZYDIS_MNEMONIC_RSQRTSS || mn==ZYDIS_MNEMONIC_RSQRTPS ||
       mn==ZYDIS_MNEMONIC_RCPSS || mn==ZYDIS_MNEMONIC_RCPPS) {
        unsigned dst=0; if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst))return false;
        const bool scalar=(mn==ZYDIS_MNEMONIC_MAXSS||mn==ZYDIS_MNEMONIC_MINSS||mn==ZYDIS_MNEMONIC_SQRTSS||mn==ZYDIS_MNEMONIC_RSQRTSS||mn==ZYDIS_MNEMONIC_RCPSS);
        __m128 a{},b{}; load_xmm(s,dst,a);
        if(!read_xmm_op(s,m,op1,scalar?4u:16u,!scalar,b))return false;
        __m128 r{};
        sse_fp_guard(s,[&]{
            if(mn==ZYDIS_MNEMONIC_UNPCKLPS)r=_mm_unpacklo_ps(a,b);
            else if(mn==ZYDIS_MNEMONIC_UNPCKHPS)r=_mm_unpackhi_ps(a,b);
            else if(mn==ZYDIS_MNEMONIC_MOVLHPS)r=_mm_movelh_ps(a,b);
            else if(mn==ZYDIS_MNEMONIC_MOVHLPS)r=_mm_movehl_ps(a,b);
            else if(mn==ZYDIS_MNEMONIC_MAXPS)r=_mm_max_ps(a,b);
            else if(mn==ZYDIS_MNEMONIC_MINPS)r=_mm_min_ps(a,b);
            else if(mn==ZYDIS_MNEMONIC_MAXSS)r=_mm_max_ss(a,b);
            else if(mn==ZYDIS_MNEMONIC_MINSS)r=_mm_min_ss(a,b);
            else if(mn==ZYDIS_MNEMONIC_SQRTSS)r=_mm_sqrt_ss(b);
            else if(mn==ZYDIS_MNEMONIC_SQRTPS)r=_mm_sqrt_ps(b);
            else if(mn==ZYDIS_MNEMONIC_RSQRTSS)r=_mm_rsqrt_ss(b);
            else if(mn==ZYDIS_MNEMONIC_RSQRTPS)r=_mm_rsqrt_ps(b);
            else if(mn==ZYDIS_MNEMONIC_RCPSS)r=_mm_rcp_ss(b);
            else r=_mm_rcp_ps(b);
            if(mn==ZYDIS_MNEMONIC_SQRTSS||mn==ZYDIS_MNEMONIC_RSQRTSS||mn==ZYDIS_MNEMONIC_RCPSS)
                r=_mm_move_ss(a,r);
        });
        store_xmm(s,dst,r);
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_MOVMSKPS) {
        unsigned src=0; if(op1.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op1.reg.value,src))return false;
        __m128 v{}; load_xmm(s,src,v);
        if(!write_op(s,m,op0,U32(_mm_movemask_ps(v))))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CMPPS || mn==ZYDIS_MNEMONIC_CMPSS || mn==ZYDIS_MNEMONIC_CMPPD || mn==ZYDIS_MNEMONIC_CMPSD) {
        unsigned dst=0; if(nops<3 || op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst))return false;
        const bool is_d=(mn==ZYDIS_MNEMONIC_CMPPD || mn==ZYDIS_MNEMONIC_CMPSD);
        const bool scalar=(mn==ZYDIS_MNEMONIC_CMPSS || mn==ZYDIS_MNEMONIC_CMPSD);
        __m128 a{},b{}; load_xmm(s,dst,a);
        if(!read_xmm_op(s,m,op1,scalar?(is_d?8u:4u):16u,!scalar,b))return false;
        const U32 pred=U32(ins->operands[2].imm.value.u)&7u;
        auto cmp_f=[](auto x,auto y,U32 p)->bool {
            const bool unord=(x!=x)||(y!=y);
            switch(p) {
            case 0: return !unord && x==y;
            case 1: return !unord && x<y;
            case 2: return !unord && x<=y;
            case 3: return unord;
            case 4: return unord || x!=y;
            case 5: return unord || !(x<y);
            case 6: return unord || !(x<=y);
            default: return !unord;
            }
        };
        if(is_d) {
            std::array<double,2> va{},vb{}; std::array<std::uint64_t,2> vo{};
            std::memcpy(va.data(),&a,16); std::memcpy(vb.data(),&b,16); std::memcpy(vo.data(),&a,16);
            const unsigned lanes=scalar?1u:2u;
            sse_fp_guard(s,[&]{
                for(unsigned i=0;i<lanes;++i)vo[i]=cmp_f(va[i],vb[i],pred)?0xffffffffffffffffull:0ull;
            });
            __m128 r{}; std::memcpy(&r,vo.data(),16);
            store_xmm(s,dst,r);
        } else {
            std::array<float,4> va{},vb{}; std::array<U32,4> vo{};
            std::memcpy(va.data(),&a,16); std::memcpy(vb.data(),&b,16); std::memcpy(vo.data(),&a,16);
            const unsigned lanes=scalar?1u:4u;
            sse_fp_guard(s,[&]{
                for(unsigned i=0;i<lanes;++i)vo[i]=cmp_f(va[i],vb[i],pred)?0xffffffffu:0u;
            });
            __m128 r{}; std::memcpy(&r,vo.data(),16);
            store_xmm(s,dst,r);
        }
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_UCOMISS || mn==ZYDIS_MNEMONIC_COMISS || mn==ZYDIS_MNEMONIC_UCOMISD || mn==ZYDIS_MNEMONIC_COMISD) {
        unsigned dst=0; if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst))return false;
        const bool is_d=(mn==ZYDIS_MNEMONIC_UCOMISD||mn==ZYDIS_MNEMONIC_COMISD);
        __m128 a{},b{}; load_xmm(s,dst,a);
        if(!read_xmm_op(s,m,op1,is_d?8u:4u,false,b))return false;
        bool unordered=false, less=false, eq=false;
        sse_fp_guard(s,[&]{
            if(is_d) {
                const double da=_mm_cvtsd_f64(_mm_castps_pd(a)), db=_mm_cvtsd_f64(_mm_castps_pd(b));
                unordered=(da!=da)||(db!=db); less=!unordered && da<db; eq=!unordered && da==db;
            } else {
                const float fa=_mm_cvtss_f32(a), fb=_mm_cvtss_f32(b);
                unordered=(fa!=fa)||(fb!=fb); less=!unordered && fa<fb; eq=!unordered && fa==fb;
            }
        });
        s.flags&=~STATUS_FLAGS;
        if(unordered)s.flags|=(ZF|PF|CF);
        else if(less)s.flags|=CF;
        else if(eq)s.flags|=ZF;
        s.defined_flags|=STATUS_FLAGS;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CVTSI2SS || mn==ZYDIS_MNEMONIC_CVTSI2SD) {
        unsigned dst=0,w=0; U32 iv=0;
        if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst) || !read_op(s,m,op1,w,iv))return false;
        __m128 a{}; load_xmm(s,dst,a);
        sse_fp_guard(s,[&]{
            if(mn==ZYDIS_MNEMONIC_CVTSI2SS)store_xmm(s,dst,_mm_cvtsi32_ss(a,std::int32_t(iv)));
            else store_xmm(s,dst,_mm_castpd_ps(_mm_cvtsi32_sd(_mm_castps_pd(a),std::int32_t(iv))));
        });
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CVTTSS2SI || mn==ZYDIS_MNEMONIC_CVTTSD2SI) {
        const bool is_d=(mn==ZYDIS_MNEMONIC_CVTTSD2SI);
        __m128 b{}; if(!read_xmm_op(s,m,op1,is_d?8u:4u,false,b))return false;
        std::int32_t iv=0;
        sse_fp_guard(s,[&]{
            iv=is_d?_mm_cvttsd_si32(_mm_castps_pd(b)):_mm_cvttss_si32(b);
        });
        if(!write_op(s,m,op0,U32(iv)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CVTSS2SD || mn==ZYDIS_MNEMONIC_CVTSD2SS) {
        unsigned dst=0; if(op0.type!=ZYDIS_OPERAND_TYPE_REGISTER || !map_xmm(op0.reg.value,dst))return false;
        const bool s2d=(mn==ZYDIS_MNEMONIC_CVTSS2SD);
        __m128 a{},b{}; load_xmm(s,dst,a);
        if(!read_xmm_op(s,m,op1,s2d?4u:8u,false,b))return false;
        sse_fp_guard(s,[&]{
            if(s2d)store_xmm(s,dst,_mm_castpd_ps(_mm_cvtss_sd(_mm_castps_pd(a),b)));
            else store_xmm(s,dst,_mm_cvtsd_ss(a,_mm_castps_pd(b)));
        });
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_CMPSS && nops==3 && op0.type==ZYDIS_OPERAND_TYPE_REGISTER) {
        unsigned dst=0; if(!map_xmm(op0.reg.value,dst))return false;
        __m128 b{}; if(!read_xmm_op(s,m,op1,4,false,b))return false;
        cmpss_op(s,dst,b,unsigned(op2.imm.value.u&7u));
        s.eip=next_pc; return true;
    }
    // 8. Core x87 FPU control/status ops (FLDCW/FNSTCW/FNSTSW/FNCLEX/FNINIT/FWAIT)
    if(mn==ZYDIS_MNEMONIC_FWAIT) { x87_wait(s); s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_FNSTCW) {
        if(!write_op(s,m,op0,s.fp.get16(0)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_FLDCW) {
        unsigned w=0; U32 cw=0;
        if(!read_op(s,m,op0,w,cw))return false;
        s.fp.put16(0,std::uint16_t(cw));
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_FNSTSW) {
        if(!write_op(s,m,op0,s.fp.get16(2)))return false;
        s.eip=next_pc; return true;
    }
    if(mn==ZYDIS_MNEMONIC_FNCLEX) { x87_clear(s); s.eip=next_pc; return true; }
    if(mn==ZYDIS_MNEMONIC_FNINIT) { x87_init(s); s.eip=next_pc; return true; }
    // Full 80-bit x87 FPU dispatch (0xD8..0xDF) via win2win_native helpers!
    if(ins->decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && ins->decoded.opcode>=0xd8 && ins->decoded.opcode<=0xdf) {
        const unsigned op=ins->decoded.opcode;
        const unsigned modrm=(unsigned(ins->decoded.raw.modrm.mod)<<6)|(unsigned(ins->decoded.raw.modrm.reg)<<3)|unsigned(ins->decoded.raw.modrm.rm);
        const unsigned fop=((op&7u)<<8)|modrm;
        if(modrm<0xc0) {
            const unsigned digit=(modrm>>3)&7u;
            const auto fn=x87_lookup_mem(op,digit);
            if(!fn)return false;
            for(unsigned k=0;k<nops;++k) {
                if(ins->operands[k].type==ZYDIS_OPERAND_TYPE_MEMORY) {
                    U32 ea=0; if(!compute_ea(s,ins->operands[k],ea))return false;
                    const unsigned bytes=ins->operands[k].size/8;
                    if(!bytes || bytes>10)return false;
                    const bool store=(ins->operands[k].actions&ZYDIS_OPERAND_ACTION_MASK_WRITE)!=0;
                    x87_memory(s,m,fn,ea,bytes,store,fop);
                    s.eip=next_pc; return true;
                }
            }
            return false;
        } else {
            const auto fn=x87_lookup_reg(op,modrm);
            if(!fn)return false;
            const bool int_flags=(mn==ZYDIS_MNEMONIC_FCOMI || mn==ZYDIS_MNEMONIC_FCOMIP ||
                                  mn==ZYDIS_MNEMONIC_FUCOMI || mn==ZYDIS_MNEMONIC_FUCOMIP);
            x87_execute(s,fn,nullptr,fop,false,int_flags);
            s.eip=next_pc; return true;
        }
    }
    // 9. Full MMX ISA dispatch (0x0F map + EMMS) via win2win_native helpers!
    if(mn==ZYDIS_MNEMONIC_EMMS) {
        x87_execute(s,wr_mmx_emms,nullptr,0,true);
        s.eip=next_pc; return true;
    }
    if(ins->decoded.encoding==ZYDIS_INSTRUCTION_ENCODING_LEGACY && ins->decoded.opcode_map==ZYDIS_OPCODE_MAP_0F) {
        auto is_mmx_reg=[](const ZydisDecodedOperand& o){
            return o.type==ZYDIS_OPERAND_TYPE_REGISTER && o.reg.value>=ZYDIS_REGISTER_MM0 && o.reg.value<=ZYDIS_REGISTER_MM7;
        };
        if((nops>=1 && is_mmx_reg(op0)) || (nops>=2 && is_mmx_reg(op1))) {
            const unsigned op=ins->decoded.opcode;
            const unsigned modrm=(unsigned(ins->decoded.raw.modrm.mod)<<6)|(unsigned(ins->decoded.raw.modrm.reg)<<3)|unsigned(ins->decoded.raw.modrm.rm);
            // Immediate MMX shifts (0x71/0x72/0x73 -> map to canonical 0xd1/0xd2/0xd3/0xe1/0xe2/0xf1/0xf2/0xf3)
            if((op==0x71||op==0x72||op==0x73) && is_mmx_reg(op0) && op1.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                unsigned sop=0;
                if(mn==ZYDIS_MNEMONIC_PSRLW)sop=0xd1; else if(mn==ZYDIS_MNEMONIC_PSRLD)sop=0xd2; else if(mn==ZYDIS_MNEMONIC_PSRLQ)sop=0xd3;
                else if(mn==ZYDIS_MNEMONIC_PSRAW)sop=0xe1; else if(mn==ZYDIS_MNEMONIC_PSRAD)sop=0xe2;
                else if(mn==ZYDIS_MNEMONIC_PSLLW)sop=0xf1; else if(mn==ZYDIS_MNEMONIC_PSLLD)sop=0xf2; else if(mn==ZYDIS_MNEMONIC_PSLLQ)sop=0xf3;
                if(const auto fn=mmx_lookup_mem(sop,unsigned(op0.reg.value-ZYDIS_REGISTER_MM0))) {
                    mmx_shift_count(s,fn,op1.imm.value.u);
                    s.eip=next_pc; return true;
                }
            } else if(op==0x6e && is_mmx_reg(op0) && op1.type==ZYDIS_OPERAND_TYPE_REGISTER) {
                unsigned w=0; U32 val=0;
                if(read_op(s,m,op1,w,val)) {
                    if(const auto fn=mmx_lookup_mem(0x6e,unsigned(op0.reg.value-ZYDIS_REGISTER_MM0))) {
                        x87_execute(s,fn,&val,0,true);
                        s.eip=next_pc; return true;
                    }
                }
            } else if(op==0x7e && is_mmx_reg(op1) && op0.type==ZYDIS_OPERAND_TYPE_REGISTER) {
                if(const auto fn=mmx_lookup_mem(0x7e,unsigned(op1.reg.value-ZYDIS_REGISTER_MM0))) {
                    U32 val=0; x87_execute(s,fn,&val,0,true);
                    if(write_op(s,m,op0,val)){ s.eip=next_pc; return true; }
                }
            } else if(op0.type==ZYDIS_OPERAND_TYPE_MEMORY || op1.type==ZYDIS_OPERAND_TYPE_MEMORY) {
                const bool store=(op0.type==ZYDIS_OPERAND_TYPE_MEMORY);
                const auto& mem=store?op0:op1;
                const auto& r=store?op1:op0;
                U32 ea=0;
                if(is_mmx_reg(r) && compute_ea(s,mem,ea)) {
                    const unsigned bytes=mem.size/8;
                    if(const auto fn=mmx_lookup_mem(op,unsigned(r.reg.value-ZYDIS_REGISTER_MM0)); fn && (bytes==4||bytes==8)) {
                        x87_memory(s,m,fn,ea,bytes,store,0,true);
                        s.eip=next_pc; return true;
                    }
                }
            } else if(is_mmx_reg(op0) && is_mmx_reg(op1)) {
                if(const auto fn=mmx_lookup_reg(op,modrm)) {
                    x87_execute(s,fn,nullptr,0,true);
                    s.eip=next_pc; return true;
                }
            }
        }
    }

    return false;
}

} // namespace wr
