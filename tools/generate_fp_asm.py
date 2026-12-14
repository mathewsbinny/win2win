"""Emit fixed x64 native x87 helpers for GAS and MASM.

These are build-time instruction helpers, not a runtime decoder/JIT. The lifter
whitelists decoded x87 operations before referencing a helper. Reserved encodings
are never exposed by the public runtime API. Host x87/XMM/MXCSR state is saved and
restored around each operation. The caller supplies checked bounce-buffer data.
"""
from pathlib import Path
import argparse
import ast
import re


def load_recipes():
    source = Path(__file__).with_name("fp_recipes.def")
    sse = set()
    mmx = {}
    for lineno, line in enumerate(source.read_text(encoding="ascii").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        row = re.fullmatch(r"WR_FP_(SSE|MMX)\(([0-9a-fx, ]+)\)", line)
        if row is None:
            raise ValueError(f"{source}:{lineno}: invalid floating-point recipe")
        family, data = row.groups()
        operands = [int(field.strip(), 0) for field in data.split(",")]
        if family == "SSE":
            prefix, *opcodes = operands
            for opcode in opcodes:
                recipe = (prefix, opcode)
                if recipe in sse:
                    raise ValueError(f"{source}:{lineno}: duplicate SSE recipe")
                sse.add(recipe)
        else:
            opcode, register_forms, dispatch = operands
            if opcode in mmx or register_forms not in (0, 1) or dispatch not in (0, 1):
                raise ValueError(f"{source}:{lineno}: invalid MMX recipe or duplicate opcode")
            mmx[opcode] = (register_forms, dispatch)
    return sorted(sse), mmx


def instruction_bytes(values, masm):
    if masm:
        return "db " + ", ".join(f"0{value:02X}h" for value in values) + "\n"
    return ".byte " + ", ".join(hex(value) for value in values) + "\n"


def load_wrapper(masm, win64):
    source = Path(__file__).with_name("fp_helper_wrapper.def")
    fragments = []
    for lineno, line in enumerate(source.read_text(encoding="ascii").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        row = re.fullmatch(r"WR_FP_(FORMAT|COMMON|BYTES)(.*)", line)
        if row is None:
            raise ValueError(f"{source}:{lineno}: invalid floating-point wrapper fragment")
        kind, text = row.groups()
        values = ast.literal_eval(text)
        if kind == "FORMAT":
            sysv, windows, masm_text = values
            fragments.append(masm_text if masm else windows if win64 else sysv)
        elif kind == "COMMON":
            fragments.append(values)
        else:
            fragments.append(instruction_bytes(values, masm))
    return "".join(fragments)


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--gas-abi',choices=['sysv','win64'],default='sysv')
    a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    win64=a.gas_abi=='win64'
    sse_recipes, mmx_recipes = load_recipes()
    for masm,ext in [(False,'S'),(True,'asm')]:
        wrapper = load_wrapper(masm, win64)

        def helper(name, code):
            return wrapper.format(symbol=name, instruction=instruction_bytes(code, masm))

        out='option casemap:none\n.code\n' if masm else '.intel_syntax noprefix\n.text\n'
        for opcode in range(0xd8,0xe0):
            for digit in range(8):out+=helper(f'wr_x87_{opcode}_m{digit}',[0x41,opcode,digit*8+3])
            for modrm in range(0xc0,0x100):out+=helper(f'wr_x87_{opcode}_r{modrm}',[opcode,modrm])
        for prefix,opcode in sse_recipes:
            lead=[prefix] if prefix else []
            for dest in range(8):
                for source in range(8):
                    out+=helper(f'wr_sse_{prefix}_{opcode}_r{dest*8+source}',lead+[0x0f,opcode,0xc0+dest*8+source])
                out+=helper(f'wr_sse_{prefix}_{opcode}_m{dest}',lead+[0x41,0x0f,opcode,dest*8+3])
        for predicate in range(8):
            # CMPPS xmm0, [r11], imm8 uses a checked 16-byte bounce buffer.
            out+=helper(f'wr_cmpps_{predicate}',[0x41,0x0f,0xc2,0x03,predicate])
        # MMX uses the same saved FP image as x87. The dword moves use
        # canonical memory forms for both guest registers and guest memory.
        out+=helper('wr_mmx_emms',[0x0f,0x77])
        for opcode, (register_forms, _) in mmx_recipes.items():
            for reg in range(8):
                if register_forms:
                    for operand in range(8):
                        modrm=reg*8+operand
                        out+=helper(f'wr_mmx_{opcode}_r{modrm}',[0x0f,opcode,0xc0+modrm])
                out+=helper(f'wr_mmx_{opcode}_m{reg}',[0x41,0x0f,opcode,reg*8+3])
        # Scalar conversions with GPR operands use one canonical memory form.
        # The helper writes a guest integer result into the caller's scratch buffer.
        out+=helper('wr_cvtsi2ss',[0xf3,0x41,0x0f,0x2a,0x03])
        for prefix,name in [(0xf3,'wr_cvttss2si'),(0xf2,'wr_cvttsd2si')]:
            out+=helper(name,[prefix,0x41,0x0f,0x2c,0x03,0x41,0x89,0x03])
        out+='END\n' if masm else '' if win64 else '.section .note.GNU-stack,"",@progbits\n'
        (a.out/f'x87_helpers.{ext}').write_text(out)
    hdr=['#pragma once','#include "win2win/x87.hpp"','extern "C" {']
    for opcode in range(0xd8,0xe0):
        for digit in range(8):hdr.append(f'void wr_x87_{opcode}_m{digit}(void*,void*,wr::U32*);')
        for modrm in range(0xc0,0x100):hdr.append(f'void wr_x87_{opcode}_r{modrm}(void*,void*,wr::U32*);')
    mmx_dispatch = {opcode: register_forms for opcode, (register_forms, dispatch) in mmx_recipes.items() if dispatch}
    hdr.append('void wr_mmx_emms(void*,void*,wr::U32*);')
    for opcode, register_forms in mmx_dispatch.items():
        for reg in range(8):
            if register_forms:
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
    for opcode in mmx_dispatch:
        hdr.append(f'case 0x{opcode:02x}:{{static constexpr X87Native t[8]={{'+','.join(f'wr_mmx_{opcode}_m{r}' for r in range(8))+'};return t[reg];}')
    hdr+=['default:return nullptr;}}',
          'inline X87Native mmx_lookup_reg(unsigned opcode,unsigned modrm) noexcept {',
          'if(modrm<0xc0||modrm>0xff)return nullptr; const unsigned k=modrm-0xc0; switch(opcode){']
    for opcode, register_forms in mmx_dispatch.items():
        if not register_forms:continue
        hdr.append(f'case 0x{opcode:02x}:{{static constexpr X87Native t[64]={{'+','.join(f'wr_mmx_{opcode}_r{k}' for k in range(64))+'};return t[k];}')
    hdr+=['default:return nullptr;}}','}']
    (a.out/'x87_dispatch.hpp').write_text('\n'.join(hdr)+'\n',encoding='ascii')
if __name__=='__main__':main()
