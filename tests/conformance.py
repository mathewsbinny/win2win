"""Actual decoded bytes -> generated C++ -> compiled x64, versus independent x86 execution.

Unicorn is an optional external GPL test process/library, NOT linked to Win2Win
or to generated programs. Defined status flags are compared; undefined flags
are explicitly excluded. Fixtures are our own, and real game bytes stay local.
"""
from __future__ import annotations
import argparse
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import struct
import subprocess
import sys
import time
import unicorn as uc
from unicorn import x86_const as x86
from fixtures import make_pe

ROOT=Path(__file__).resolve().parents[1]
STACK=0x07000000
STACK_SIZE=0x10000
ESP=STACK+0x8000
STOP=0x0badf00d
STATUS=0x8d5
REGS=[x86.UC_X86_REG_EAX,x86.UC_X86_REG_ECX,x86.UC_X86_REG_EDX,x86.UC_X86_REG_EBX,x86.UC_X86_REG_ESP,x86.UC_X86_REG_EBP,x86.UC_X86_REG_ESI,x86.UC_X86_REG_EDI]
# Byte fixtures deliberately exercise operand widths, subregisters, aliases and flags.
CASES={
 'add32':'01d8c3', 'adc32':'11d8c3', 'sub32':'29d8c3', 'sbb32':'19d8c3',
 'add16':'6601d8c3','adc16':'6611d8c3','sub16':'6629d8c3','sbb16':'6619d8c3',
 'add8':'00d8c3','adc8':'10d8c3','sub8':'28d8c3','sbb8':'18d8c3',
 'high8':'10dcc3','subregisters':'b47f6689d8b0aac3',
 'logic':'21d809d031c8c3','logic16':'6621d86609d0c3','logic8':'20d808ccc3',
 'cmp32':'39d8c3','cmp16':'6639d8c3','cmp8':'38d8c3','test':'85d8c3',
 'neg32':'f7d8c3','neg16':'66f7d8c3','neg8':'f6d8c3','not':'f7d0c3',
 'inc_dec':'40484b43c3','inc16':'66ffc0c3','dec8':'feccc3',
 'stack':'505b515ac3','push_imm8':'6aff58c3','push16':'6650665bc3',
 'prologue':'5589e583ec108945fc8b4dfc89c8c9c3',
 'stack_memory':'8b4424040144240803442408c3',
 'nop':'90c3',
 'movzx':'0fb6c40fb7d8c3','movsx':'0fbec4660fbed8c3',
 'lea':'8d447304c3','lea16':'678d407fc3',
 'flags':'f8f5f9f5c3','direct_call':'e801000000c301d8c3',
 'bounded_loop':'b905000000014424044975f9c3',
 'ret_imm':'c20800',
}
# Each branch has two observably different paths; MOV preserves the tested flags.
for opcode in range(0x70,0x80):
    CASES[f'jcc_{opcode:02x}']=f'{opcode:02x}06b811111111c3b822222222c3'
CASES['jecxz']='e306b811111111c3b822222222c3'
CASES['jcxz']='67e306b811111111c3b822222222c3'
from integer_cases import cases as integer_cases
CASES.update(integer_cases())


def run(args: list[str], **kw) -> subprocess.CompletedProcess:
    p=subprocess.run(args,capture_output=True,text=True,timeout=120,**kw)
    if p.returncode:
        raise RuntimeError(f"command failed ({p.returncode}): {args}\n{p.stdout}\n{p.stderr}")
    return p


def add_runtime_link_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--core-lib', type=Path, help='runtime core library built with the tool')
    parser.add_argument('--native-lib', type=Path, help='native x87 and SIMD helper library')
    parser.add_argument('--config', default='Release', help='build configuration for the MSVC runtime')


def compile_library(directory: Path, names: list[str], options: argparse.Namespace) -> ct.CDLL:
    cxx = options.cxx
    msvc = Path(cxx).name.lower() in ('cl', 'cl.exe')
    prefix, suffix = ('', '.lib') if msvc else ('lib', '.a')
    build_directory = options.tool.resolve().parent
    core_lib = options.core_lib or build_directory / f'{prefix}win2win_core{suffix}'
    native_lib = options.native_lib or build_directory / f'{prefix}win2win_native{suffix}'
    libraries = [str(core_lib.resolve())]
    if options.native_lib or native_lib.is_file():
        libraries.append(str(native_lib.resolve()))
    includes='\n'.join(f'#include "{name}.cpp"' for name in names)
    dispatch='\n'.join(f'case {i}: {name}(s,m,stop,10000);break;' for i,name in enumerate(names))
    wrapper=includes+r'''
#include <string>
#if defined(_WIN32)
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C" __attribute__((visibility("default")))
#endif
static thread_local std::string last_error;
EXPORT const char* wr_last_error(){return last_error.c_str();}
EXPORT int wr_execute(unsigned id,wr::U32* state,unsigned char* stack,std::size_t stack_size,
 const unsigned char* image,std::size_t image_size,wr::U32 image_base,wr::U32 stop,unsigned char* image_after) {
 try {
  wr::Cpu s;for(unsigned i=0;i<8;++i)s.r[i]=state[i];
  s.eip=state[8];s.flags=state[9];s.defined_flags=state[10];
  wr::Memory m;m.map(image_base,image_size,wr::Memory::Read|(image_after?wr::Memory::Write:0));
  m.initialize(image_base,std::span(image,image_size));
  m.map(0x07000000u,stack_size,wr::Memory::Read|wr::Memory::Write);
  m.initialize(0x07000000u,std::span(stack,stack_size));
  switch(id){
'''+dispatch+r'''
  default:throw std::runtime_error("unknown fixture");
  }
  for(unsigned i=0;i<8;++i)state[i]=s.r[i];state[8]=s.eip;state[9]=s.flags;state[10]=s.defined_flags;
  m.copy_out(0x07000000u,std::span(stack,stack_size));
  if(image_after)m.copy_out(image_base,std::span(image_after,image_size));
  return 0;
 }catch(const std::exception& e){last_error=e.what();return 1;}
}
'''
    (directory/'wrapper.cpp').write_text(wrapper,encoding='utf-8')
    if msvc:
        library = directory / 'cases.dll'
        crt = '/MDd' if options.config == 'Debug' else '/MD'
        run([cxx, '/nologo', '/std:c++20', '/EHsc', '/O2', '/LD', crt,
             f'/I{ROOT / "include"}', str(directory / 'wrapper.cpp'), *libraries,
             f'/Fe:{library}'], cwd=directory)
    else:
        library=directory/('cases.dll' if os.name=='nt' else 'cases.so')
        run([cxx,'-std=c++20','-O2','-shared','-fPIC','-I',str(ROOT/'include'),str(directory/'wrapper.cpp'),*libraries,'-o',str(library)],cwd=directory)
    dll=ct.CDLL(str(library))
    dll.wr_execute.argtypes=[ct.c_uint,ct.POINTER(ct.c_uint32),ct.POINTER(ct.c_ubyte),ct.c_size_t,ct.POINTER(ct.c_ubyte),ct.c_size_t,ct.c_uint32,ct.c_uint32,ct.POINTER(ct.c_ubyte)]
    dll.wr_execute.restype=ct.c_int
    dll.wr_last_error.restype=ct.c_char_p
    return dll


def vectors(count: int, seed: int):
    rng=random.Random(seed)
    edges=[0,1,0xffffffff,0x7fffffff,0x80000000,0xff,0x80,0x7f,0xffff,0x8000,0x7fff,0xffffff80]
    for k in range(count):
        regs=[rng.getrandbits(32) for _ in range(8)]
        if k<len(edges)*len(edges):regs[0]=edges[k%len(edges)];regs[3]=edges[k//len(edges)]
        regs[4]=ESP;regs[5]=ESP+0x100;regs[6]=STACK+0x400;regs[7]=STACK+0x600
        if k%5==0:regs[1]=0
        flags=0x202 | (rng.getrandbits(12)&STATUS)
        memory=bytearray(STACK_SIZE)
        for pos in list(range(0x300,0x800,4))+list(range(0x7f00,0x8200,4)):struct.pack_into('<I',memory,pos,rng.getrandbits(32))
        struct.pack_into('<I',memory,ESP-STACK,STOP)
        yield regs,flags,memory


def check_case(dll,case_id:int,name:str,mapped:bytes,base:int,entry:int,count:int):
    machine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32)
    machine.mem_map(base,(len(mapped)+4095)&~4095)
    machine.mem_write(base,mapped)
    machine.mem_map(STACK,STACK_SIZE)
    original=machine.context_save()
    image_array=(ct.c_ubyte*len(mapped)).from_buffer_copy(mapped)
    case_seed=int.from_bytes(hashlib.sha256(name.encode()).digest()[:4],'little')
    for k,(regs,flags,memory) in enumerate(vectors(count,case_seed)):
        machine.context_restore(original)
        machine.mem_write(STACK,bytes(memory))
        for r,value in zip(REGS,regs):machine.reg_write(r,value)
        machine.reg_write(x86.UC_X86_REG_EFLAGS,flags)
        try:machine.emu_start(entry,STOP,count=100000)
        except uc.UcError as e:raise RuntimeError(f'{name} vector {k}: oracle {e}, eip={machine.reg_read(x86.UC_X86_REG_EIP):#x}') from e
        if machine.reg_read(x86.UC_X86_REG_EIP)!=STOP:raise RuntimeError(f'{name}: oracle budget exhausted')
        expected=[machine.reg_read(r) for r in REGS]+[STOP,machine.reg_read(x86.UC_X86_REG_EFLAGS)]
        state=(ct.c_uint32*11)(*regs,entry,flags,STATUS)
        native_memory=(ct.c_ubyte*len(memory)).from_buffer_copy(memory)
        status=dll.wr_execute(case_id,state,native_memory,len(memory),image_array,len(mapped),base,STOP,None)
        if status:raise RuntimeError(f'{name} vector {k}: native {dll.wr_last_error().decode()}')
        actual=list(state)
        if actual[:9]!=expected[:9] or ((actual[9]^expected[9])&(actual[10]|0x400)&(STATUS|0x400)):
            raise RuntimeError(f'{name} vector {k}: mismatch\ninput={regs} flags={flags:#x}\nactual={actual}\nexpected={expected}')
        oracle_memory=bytes(machine.mem_read(STACK,STACK_SIZE))
        if bytes(native_memory)!=oracle_memory:
            first=next(i for i,(a,b) in enumerate(zip(native_memory,oracle_memory)) if a!=b)
            raise RuntimeError(f'{name} vector {k}: memory mismatch at {STACK+first:#x}')
    return {'name':name,'entry':hex(entry),'vectors':count,'result':'pass'}


REGISTER_NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
FUNCTION_FLAGS = STATUS | 0x400


def u32(value):
    if isinstance(value, str):
        value = int(value, 0)
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise ValueError(f"expected a 32-bit unsigned value, got {value!r}")
    return value


def function_fixture(out):
    # Two branches update a global. A second function calls it with explicit
    # stack arguments, so the harness also checks nested calls and ret 8.
    code = bytearray.fromhex("5589e58b45088b550c01d083f8007d02f7d8a3001140005dc20800")
    code.extend(b"\x90" * (0x40 - len(code)))
    code.extend(bytes.fromhex("6a046afee8b7ffffffc3"))
    # The caller skips a null callback or calls an explicitly seeded target.
    code.extend(b"\x90" * (0x80 - len(code)))
    code.extend(bytes.fromhex("8b44240485c07402ffd0c3"))
    code.extend(b"\x90" * (0x90 - len(code)))
    code.extend(bytes.fromhex("b878563412c3"))
    code.extend(b"\x90" * (0xa0 - len(code)))
    code.extend(bytes.fromhex("0fae1d04114000c3"))  # STMXCSR [0x401104]; RET
    code.extend(b"\0" * (0x108 - len(code)))
    image = out / "function-fixture.exe"
    image.write_bytes(make_pe(bytes(code)))
    return image, {"functions": [
        {"name": "absolute_sum", "entry": "0x401000", "cases": [
            {"name": "positive", "args": [4, 7],
             "memory": [{"address": "0x401100", "hex": "AABBCCDD"}]},
            {"name": "negative", "args": ["0xfffffff8", 3],
             "registers": {"ebx": "0x11223344"}, "flag_mask": "0x8d5"},
            {"name": "zero", "args": [3, "0xfffffffd"], "flags": "0x603"},
        ]},
        {"name": "call_and_return", "entry": "0x401040", "cases": [{"name": "nested"}]},
        {"name": "call_optional_callback", "entry": "0x401080", "cases": [
            {"name": "null", "args": [0]},
            {"name": "indirect", "args": ["0x401090"], "lift_seeds": ["0x401090"]},
        ]},
        {"name": "store_initial_mxcsr", "entry": "0x4010a0", "cases": [
            {"name": "reset_state", "memory": [{"address": "0x401104", "hex": "AABBCCDD"}]},
        ]},
    ]}


def plan_function_lifts(functions):
    lifts = {}
    function_case_lifts = []
    for function in functions:
        entry = u32(function["entry"])
        name = function.get("name", f"target_{entry:08x}")
        cases = function.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError(f"{name}: expected at least one function case")
        case_lifts = []
        for case_id, case in enumerate(cases):
            seeds = case.get("lift_seeds", [])
            if not isinstance(seeds, list):
                label = f'{name}/{case.get("name", case_id)}'
                raise ValueError(f"{label}: lift_seeds must be an array of guest addresses")
            lift = (entry, tuple(sorted({u32(seed) for seed in seeds})))
            case_lifts.append(lifts.setdefault(lift, len(lifts)))
        function_case_lifts.append(case_lifts)
    return lifts, function_case_lifts


def check_function_cases(dll, functions, function_case_lifts, mapped, base):
    if not mapped or base < STOP < base+len(mapped) or not (base+len(mapped) <= STACK or base >= STACK+STACK_SIZE):
        raise ValueError("image overlaps the function test stack or return sentinel")
    results = []
    for function, case_lifts in zip(functions, function_case_lifts):
        entry = u32(function["entry"])
        name = function.get("name", f"target_{entry:08x}")
        for case_id, (case, lift_id) in enumerate(zip(function["cases"], case_lifts)):
            label = f'{name}/{case.get("name", case_id)}'
            regs = [0] * 8
            for register, value in case.get("registers", {}).items():
                if register not in REGISTER_NAMES or register == "esp":
                    raise ValueError(f"{label}: invalid input register {register!r}")
                regs[REGISTER_NAMES.index(register)] = u32(value)
            regs[4] = ESP
            flags = u32(case.get("flags", 0x202))
            if flags & ~(FUNCTION_FLAGS | 0x202) or not (flags & 2):
                raise ValueError(f"{label}: input flags contain unsupported bits or omit bit 1")
            flag_mask = u32(case.get("flag_mask", FUNCTION_FLAGS))
            if flag_mask & ~FUNCTION_FLAGS:
                raise ValueError(f"{label}: unsupported flag comparison mask")
            image = bytearray(mapped)
            stack = bytearray(STACK_SIZE)
            words = [STOP, *(u32(value) for value in case.get("args", []))]
            frame_size = 4 * len(words)
            if ESP-STACK+frame_size > len(stack):
                raise ValueError(f"{label}: arguments do not fit the test stack")
            for patch in case.get("memory", []):
                address = u32(patch["address"])
                value = bytes.fromhex(patch["hex"])
                end = address + len(value)
                if base <= address < end <= base+len(image):
                    image[address-base:end-base] = value
                elif STACK <= address < end <= STACK+STACK_SIZE and (end <= ESP or address >= ESP+frame_size):
                    stack[address-STACK:end-STACK] = value
                else:
                    raise ValueError(f"{label}: memory patch is outside mapped data or overlaps the call frame")
            struct.pack_into(f"<{len(words)}I", stack, ESP-STACK, *words)

            machine = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
            # Match the default FpState of the Win2Win Cpu used by wr_execute.
            machine.reg_write(x86.UC_X86_REG_FPCW, 0x037f)
            machine.reg_write(x86.UC_X86_REG_FPSW, 0)
            machine.reg_write(x86.UC_X86_REG_FPTAG, 0xffff)  # All x87 registers empty.
            machine.reg_write(x86.UC_X86_REG_MXCSR, 0x1f80)
            machine.mem_map(base, (len(image)+4095)&~4095)
            machine.mem_write(base, bytes(image))
            machine.mem_map(STACK, STACK_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            machine.mem_write(STACK, bytes(stack))
            for register, value in zip(REGS, regs):
                machine.reg_write(register, value)
            machine.reg_write(x86.UC_X86_REG_EFLAGS, flags)
            try:
                machine.emu_start(entry, STOP, count=10000)
            except uc.UcError as error:
                raise RuntimeError(f"{label}: x86 oracle failed at {machine.reg_read(x86.UC_X86_REG_EIP):#x}: {error}") from error
            stop = machine.reg_read(x86.UC_X86_REG_EIP)
            if stop != STOP:
                raise RuntimeError(f"{label}: x86 function did not return (stopped at {stop:#x})")

            state = (ct.c_uint32*11)(*regs, entry, flags, FUNCTION_FLAGS)
            image_in = (ct.c_ubyte*len(image)).from_buffer(image)
            image_out = (ct.c_ubyte*len(image))()
            stack_out = (ct.c_ubyte*len(stack)).from_buffer(stack)
            if dll.wr_execute(lift_id,state,stack_out,len(stack),image_in,len(image),base,STOP,image_out):
                raise RuntimeError(f"{label}: Win2Win function failed: {dll.wr_last_error().decode()}")
            expected = [machine.reg_read(r) for r in REGS]+[STOP]
            for field, actual, oracle in zip((*REGISTER_NAMES, "eip"), state, expected):
                if actual != oracle:
                    raise RuntimeError(f"{label}: {field} Win2Win={actual:#x}, x86={oracle:#x}")
            compared_flags = flag_mask if "flag_mask" in case else flag_mask & state[10]
            oracle_flags = machine.reg_read(x86.UC_X86_REG_EFLAGS)
            if (state[9]^oracle_flags) & compared_flags:
                raise RuntimeError(f"{label}: flags Win2Win={state[9]:#x}, x86={oracle_flags:#x}, mask={compared_flags:#x}")
            for address, data in ((STACK, stack_out), (base, image_out)):
                expected_bytes = bytes(machine.mem_read(address, len(data)))
                actual_bytes = bytes(data)
                if actual_bytes != expected_bytes:
                    offset = next(i for i,(a,b) in enumerate(zip(actual_bytes,expected_bytes)) if a!=b)
                    raise RuntimeError(f"{label}: memory {address+offset:#x}: Win2Win={actual_bytes[offset]:#04x}, x86={expected_bytes[offset]:#04x}")
            results.append({"name": label, "entry": hex(entry), "vectors": 1,
                            "flags_mask": hex(compared_flags), "result": "pass"})
            print(f"PASS {label} at {entry:#x}",flush=True)
    return results


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--tool',required=True,type=Path)
    ap.add_argument('--cxx',default=os.environ.get('CXX','c++'))
    ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--vectors',type=int,default=256)
    ap.add_argument('--target',type=Path)
    ap.add_argument('--entry',type=lambda x:int(x,0),action='append')
    ap.add_argument('--function-cases',type=Path,
                    help='JSON cases with register, stack and guest memory inputs and optional per-case lift_seeds')
    ap.add_argument('--self-test-functions',action='store_true',help='test the function harness on a built-in PE32 fixture')
    add_runtime_link_arguments(ap)
    args=ap.parse_args()
    if args.function_cases and (not args.target or args.entry or args.self_test_functions):
        ap.error('--function-cases requires --target and supplies its own entry addresses')
    if args.self_test_functions and (args.target or args.entry):
        ap.error('--self-test-functions uses its own target and entries')
    if args.vectors<1:ap.error('vectors must be positive')
    args.tool=args.tool.resolve();args.out=args.out.resolve();args.out.mkdir(parents=True,exist_ok=True)
    names=[];images=[];started=time.perf_counter()
    functions = None
    if args.self_test_functions:
        args.target, description = function_fixture(args.out)
        functions = description["functions"]
    elif args.function_cases:
        case_bytes = args.function_cases.read_bytes()
        functions = json.loads(case_bytes)["functions"]
    if functions is not None:
        if not isinstance(functions, list) or not functions:
            ap.error('expected at least one function in the case file')
        lifts, function_case_lifts = plan_function_lifts(functions)
    else:
        lifts = [(entry, ()) for entry in (args.entry or [])]
    if args.target:
        if not lifts:ap.error('--target requires --entry or --function-cases')
        pe=json.loads(run([str(args.tool),'analyze',str(args.target)]).stdout)
        path=args.out/'target-mapped.bin';run([str(args.tool),'dump-image',str(args.target),str(path)])
        mapped=path.read_bytes()
        for i,(address,seeds) in enumerate(lifts):
            name=f'fixture_{i}'
            seed_options = [option for seed in seeds for option in ('--seed', hex(seed))]
            run([str(args.tool),'lift',str(args.target),str(args.out/(name+'.cpp')),
                 '--entry',hex(address),'--name',name,*seed_options])
            names.append(name);images.append((f'target_{address:08x}',mapped,pe['image_base'],address))
    else:
        for i,(label,code) in enumerate(CASES.items()):
            name=f'fixture_{i}';p=args.out/(name+'.exe');p.write_bytes(make_pe(bytes.fromhex(code)))
            run([str(args.tool),'lift',str(p),str(args.out/(name+'.cpp')),'--name',name])
            image_path=args.out/(name+'.bin');run([str(args.tool),'dump-image',str(p),str(image_path)])
            names.append(name);images.append((label,image_path.read_bytes(),0x400000,0x401000))
    library=compile_library(args.out,names,args)
    results=[]
    if functions is not None:
        results=check_function_cases(library,functions,function_case_lifts,images[0][1],images[0][2])
    else:
        for i,(label,image,base,entry) in enumerate(images):
            results.append(check_case(library,i,label,image,base,entry,args.vectors))
            print(f'PASS {label}: {args.vectors} vectors',flush=True)
    report={'schema':'win2win.conformance.v1','oracle':'Unicorn '+uc.__version__,'native_pointer_bits':ct.sizeof(ct.c_void_p)*8,
            'platform':platform.platform(),'compiler':args.cxx,'cases':results,'total_vectors':sum(x['vectors'] for x in results),
            'compared':'8 GPRs, EIP, defined status flags, complete 64 KiB stack','elapsed_seconds':round(time.perf_counter()-started,3)}
    if functions is not None:
        report['compared']='8 GPRs, EIP, selected EFLAGS, complete 64 KiB stack and mapped PE image'
    if args.function_cases:
        report['function_cases_sha256'] = hashlib.sha256(case_bytes).hexdigest()
    if args.target:report['target_sha256']=hashlib.sha256(args.target.read_bytes()).hexdigest()
    (args.out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='cases'},indent=2))

if __name__=='__main__':main()
