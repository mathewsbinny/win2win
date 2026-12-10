"""Emit fixed x64 native x87 helpers for GAS and MASM.

These are build-time instruction helpers, not a runtime decoder/JIT. The lifter
whitelists decoded x87 operations before referencing a helper. Reserved encodings
are never exposed by the public runtime API. Host x87/XMM/MXCSR state is saved and
restored around each operation. The caller supplies checked bounce-buffer data.
"""
from pathlib import Path
import argparse
from sse_recipes import recipes

def helper(name,code,masm,win64=False):
    # All working GPRs are volatile under BOTH Windows x64 and SysV AMD64.
    args=['mov r10, rcx','mov r11, rdx','mov r9, r8'] if masm or win64 else ['mov r10, rdi','mov r11, rsi','mov r9, rdx']
    def db(values):return ('db '+', '.join('0'+f'{v:02X}'+'h' for v in values)) if masm else '.byte '+', '.join(hex(v) for v in values)
    lines=([f'PUBLIC {name}',f'{name} PROC FRAME'] if masm else
           [f'.globl {name}',f'.seh_proc {name}',f'{name}:'] if win64 else
           [f'.globl {name}',f'.type {name}, @function',f'{name}:'])
    lines+=args+['sub rsp, 520']
    if masm:lines+=['.allocstack 520','.endprolog']
    elif win64:lines+=['.seh_stackalloc 520','.seh_endprologue']
    lines += [db([0x48,0x0f,0xae,0x04,0x24]), # FXSAVE64 [RSP]
              db([0x49,0x0f,0xae,0x0a]),      # FXRSTOR64 [R10]
              'pushfq','pop rax','and eax, 0FFFFF72Ah' if masm else 'and eax, 0xfffff72a',
              'mov ecx, DWORD PTR [r9]','and ecx, 08D5h' if masm else 'and ecx, 0x8d5',
              'or eax, ecx','push rax','popfq',db(code),'pushfq','pop rax','mov DWORD PTR [r9], eax',
              db([0x49,0x0f,0xae,0x02]),      # FXSAVE64 [R10]
              db([0x48,0x0f,0xae,0x0c,0x24]), # FXRSTOR64 [RSP]
              'add rsp, 520','ret']
    lines += [f'{name} ENDP'] if masm else ['.seh_endproc'] if win64 else [f'.size {name}, .-{name}']
    return '\n'.join(lines)+'\n'

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--gas-abi',choices=['sysv','win64'],default='sysv')
    a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    win64=a.gas_abi=='win64'
    for masm,ext in [(False,'S'),(True,'asm')]:
        out='option casemap:none\n.code\n' if masm else '.intel_syntax noprefix\n.text\n'
        for opcode in range(0xd8,0xe0):
            for digit in range(8):out+=helper(f'wr_x87_{opcode}_m{digit}',[0x41,opcode,digit*8+3],masm,win64)
            for modrm in range(0xc0,0x100):out+=helper(f'wr_x87_{opcode}_r{modrm}',[opcode,modrm],masm,win64)
        for prefix,opcode in recipes():
            lead=[prefix] if prefix else []
            for dest in range(8):
                for source in range(8):
                    out+=helper(f'wr_sse_{prefix}_{opcode}_r{dest*8+source}',lead+[0x0f,opcode,0xc0+dest*8+source],masm,win64)
                out+=helper(f'wr_sse_{prefix}_{opcode}_m{dest}',lead+[0x41,0x0f,opcode,dest*8+3],masm,win64)
        for predicate in range(8):
            # CMPPS xmm0, [r11], imm8 uses a checked 16-byte bounce buffer.
            out+=helper(f'wr_cmpps_{predicate}',[0x41,0x0f,0xc2,0x03,predicate],masm,win64)
        # MMX uses the same saved FP image as x87. The dword moves use
        # canonical memory forms for both guest registers and guest memory.
        out+=helper('wr_mmx_emms',[0x0f,0x77],masm,win64)
        for opcode in (0x2a,0x2d,0x60,0x61,0x62,0x65,0x67,0x68,0x69,0x6a,0x6b,0x6e,0x6f,0x7e,0x7f,0xd1,0xd2,0xd3,0xd5,0xd8,0xd9,0xdb,0xe1,0xe2,0xe5,0xeb,0xed,0xef,0xf1,0xf2,0xf3,0xf9,0xfa,0xfd,0xfe):
            for reg in range(8):
                if opcode not in (0x6e,0x7e):
                    for operand in range(8):
                        modrm=reg*8+operand
                        out+=helper(f'wr_mmx_{opcode}_r{modrm}',[0x0f,opcode,0xc0+modrm],masm,win64)
                out+=helper(f'wr_mmx_{opcode}_m{reg}',[0x41,0x0f,opcode,reg*8+3],masm,win64)
        # Scalar conversions with GPR operands use one canonical memory form.
        # The helper writes a guest integer result into the caller's scratch buffer.
        out+=helper('wr_cvtsi2ss',[0xf3,0x41,0x0f,0x2a,0x03],masm,win64)
        for prefix,name in [(0xf3,'wr_cvttss2si'),(0xf2,'wr_cvttsd2si')]:
            out+=helper(name,[prefix,0x41,0x0f,0x2c,0x03,0x41,0x89,0x03],masm,win64)
        out+='END\n' if masm else '' if win64 else '.section .note.GNU-stack,"",@progbits\n'
        (a.out/f'x87_helpers.{ext}').write_text(out)
    hdr=['#pragma once','#include "win2win/x87.hpp"','extern "C" {']
    for opcode in range(0xd8,0xe0):
        for digit in range(8):hdr.append(f'void wr_x87_{opcode}_m{digit}(void*,void*,wr::U32*);')
        for modrm in range(0xc0,0x100):hdr.append(f'void wr_x87_{opcode}_r{modrm}(void*,void*,wr::U32*);')
    mmx_ops=(0x60,0x61,0x62,0x65,0x67,0x68,0x69,0x6a,0x6b,0x6e,0x6f,0x7e,0x7f,0xd1,0xd2,0xd3,0xd5,0xd8,0xd9,0xdb,0xe1,0xe2,0xe5,0xeb,0xed,0xef,0xf1,0xf2,0xf3,0xf9,0xfa,0xfd,0xfe)
    hdr.append('void wr_mmx_emms(void*,void*,wr::U32*);')
    for opcode in mmx_ops:
        for reg in range(8):
            if opcode not in (0x6e,0x7e):
                for operand in range(8):hdr.append(f'void wr_mmx_{opcode}_r{reg*8+operand}(void*,void*,wr::U32*);')
            hdr.append(f'void wr_mmx_{opcode}_m{reg}(void*,void*,wr::U32*);')
    hdr+=['}','namespace wr {','inline X87Native x87_lookup_mem(unsigned opcode,unsigned digit) noexcept {',
          'static constexpr X87Native tbl[8][8]={']
    for opcode in range(0xd8,0xe0):
        hdr.append('{'+','.join(f'wr_x87_{opcode}_m{d}' for d in range(8))+'},')
    hdr+=['};','return (opcode>=0xd8 && opcode<=0xdf && digit<8)?tbl[opcode-0xd8][digit]:nullptr;','}',
          'inline X87Native x87_lookup_reg(unsigned opcode,unsigned modrm) noexcept {',
          'static constexpr X87Native tbl[8][64]={']
    for opcode in range(0xd8,0xe0):
        hdr.append('{'+','.join(f'wr_x87_{opcode}_r{m}' for m in range(0xc0,0x100))+'},')
    hdr+=['};','return (opcode>=0xd8 && opcode<=0xdf && modrm>=0xc0 && modrm<=0xff)?tbl[opcode-0xd8][modrm-0xc0]:nullptr;','}',
          'inline X87Native mmx_lookup_mem(unsigned opcode,unsigned reg) noexcept {',
          'if(reg>=8)return nullptr; switch(opcode){']
    for opcode in mmx_ops:
        hdr.append(f'case 0x{opcode:02x}:{{static constexpr X87Native t[8]={{'+','.join(f'wr_mmx_{opcode}_m{r}' for r in range(8))+'};return t[reg];}')
    hdr+=['default:return nullptr;}}',
          'inline X87Native mmx_lookup_reg(unsigned opcode,unsigned modrm) noexcept {',
          'if(modrm<0xc0||modrm>0xff)return nullptr; const unsigned k=modrm-0xc0; switch(opcode){']
    for opcode in mmx_ops:
        if opcode in (0x6e,0x7e):continue
        hdr.append(f'case 0x{opcode:02x}:{{static constexpr X87Native t[64]={{'+','.join(f'wr_mmx_{opcode}_r{k}' for k in range(64))+'};return t[k];}')
    hdr+=['default:return nullptr;}}','}']
    (a.out/'x87_dispatch.hpp').write_text('\n'.join(hdr)+'\n',encoding='ascii')
if __name__=='__main__':main()
