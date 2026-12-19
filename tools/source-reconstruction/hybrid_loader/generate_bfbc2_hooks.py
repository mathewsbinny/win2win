"""Generate and promote BFBC2 hybrid loader hooks (Wave 56 + #7 Float-Return + #8 LTCG Naked Trampolines).

Responsibilities:
1. Wire Wave 56's 13 new verified profiles:
   - frostbite_called_blockers_20..22
   - engine_ghidra_medium_61..63
   - engine_ghidra_small_33..39
   into bfbc2_*.inc and bfbc2_hooks.json (156,913 -> 157,195 hooks).
2. Promote #7 x87 ST(0) and SSE XMM0 float-returning hooks using ABI-exact
   __declspec(naked) float-return trampolines (fp_st0_f64_dispatch_retN,
   fp_xmm0_f32_dispatch_retN, fp_xmm0_f64_dispatch_retN).
3. Promote #8 MSVC 2008 LTCG (/GL) register-arg hooks (in_eax/in_edx/in_ebx/
   in_esi/in_edi/in_xmm0..7) and exact-ret-cleanup CFG/SIMD/Ghidra hooks using
   __declspec(naked) LtcgRegContext trampolines (ltcg_dispatch_retN).
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

HERE = Path(__file__).resolve().parent
RECON_ROOT = HERE.parent
PROFILES_DIR = RECON_ROOT / "profiles"
DEFAULT_IMAGE = Path(r"c:\Games\Battlefield Bad Company 2\BFBC2Game.exe")

# Any VA proven unsafe during live 20s probe bisection is excluded here.
EXCLUDED_LIVE_VAS: set[int] = {
    0x0051e580,  # ghidra_small_23 early exit under live probe
    0x009db900,  # early exit under live probe
}

X87_PUSH = {
    "fld", "fild", "fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2",
}
X87_POP1 = {
    "fstp", "fistp", "fisttp", "faddp", "fsubp", "fsubrp", "fmulp",
    "fdivp", "fdivrp", "fcomp", "fucomp", "fcomip", "fucomip",
}
X87_POP2 = {"fcompp", "fucompp"}
MAX_SUPPORTED_RET_IMM = 64

WAVE56_GHIDRA_PROFILES = [
    ("frostbite_called_blockers_20", "bfbc2_frostbite_called_blockers_20_hooks.inc", "W2W_CALLED_BLK20", "cblk20_"),
    ("frostbite_called_blockers_21", "bfbc2_frostbite_called_blockers_21_hooks.inc", "W2W_CALLED_BLK21", "cblk21_"),
    ("engine_ghidra_medium_61", "bfbc2_engine_ghidra_medium_61_hooks.inc", "W2W_GHIDRA_MEDIUM61", ""),
    ("engine_ghidra_medium_62", "bfbc2_engine_ghidra_medium_62_hooks.inc", "W2W_GHIDRA_MEDIUM62", ""),
    ("engine_ghidra_medium_63", "bfbc2_engine_ghidra_medium_63_hooks.inc", "W2W_GHIDRA_MEDIUM63", ""),
    ("engine_ghidra_small_33", "bfbc2_engine_ghidra_small_33_hooks.inc", "W2W_GHIDRA_SMALL33", ""),
    ("engine_ghidra_small_34", "bfbc2_engine_ghidra_small_34_hooks.inc", "W2W_GHIDRA_SMALL34", ""),
    ("engine_ghidra_small_35", "bfbc2_engine_ghidra_small_35_hooks.inc", "W2W_GHIDRA_SMALL35", ""),
    ("engine_ghidra_small_36", "bfbc2_engine_ghidra_small_36_hooks.inc", "W2W_GHIDRA_SMALL36", ""),
    ("engine_ghidra_small_37", "bfbc2_engine_ghidra_small_37_hooks.inc", "W2W_GHIDRA_SMALL37", ""),
    ("engine_ghidra_small_38", "bfbc2_engine_ghidra_small_38_hooks.inc", "W2W_GHIDRA_SMALL38", ""),
    ("engine_ghidra_small_39", "bfbc2_engine_ghidra_small_39_hooks.inc", "W2W_GHIDRA_SMALL39", ""),
]

WAVE56_CFG_PROFILES = [
    ("frostbite_called_blockers_22", "bfbc2_frostbite_called_blockers_22_hooks.inc", "W2W_CALLED_BLK22", "cblk22_", "g_called_blk22_ops"),
]

WAVE57_TINY_IDS = (0, 2, 3, 5, 6, 7, 8, 10, 11)

WAVE57_GHIDRA_PROFILES = [
    ("engine_ghidra_giant_88", "bfbc2_engine_ghidra_giant_88_hooks.inc", "W2W_GHIDRA_GIANT88", ""),
    ("engine_ghidra_giant_89", "bfbc2_engine_ghidra_giant_89_hooks.inc", "W2W_GHIDRA_GIANT89", ""),
    *[
        (f"engine_ghidra_tiny_{i}", f"bfbc2_engine_ghidra_tiny_{i}_hooks.inc", f"W2W_GHIDRA_TINY{i}", "")
        for i in WAVE57_TINY_IDS
    ],
]

WAVE57_CFG_PROFILES = [
    (
        f"engine_bulk_cfg_giant_{i}",
        f"bfbc2_bulk_cfg_giant_{i}_hooks.inc",
        f"W2W_BULK_CFGG{i}",
        f"cfgg{i}_",
        f"g_cfgg{i}_ops",
    )
    for i in range(12, 17)
]


class NativeAnalyzer:
    """Fast cached x86 disassembler/analyzer for BFBC2Game.exe."""

    def __init__(self, image_path: Path) -> None:
        self.pe = pefile.PE(str(image_path), fast_load=True)
        self.base = int(self.pe.OPTIONAL_HEADER.ImageBase)
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self._callee_cache: dict[int, tuple[int | None, bool, bool, bool]] = {}
        self._purge_map = self._load_purge_tables()

    def close(self) -> None:
        self.pe.close()

    def _load_purge_tables(self) -> dict[int, int]:
        purge_path = HERE / "bfbc2_cfg_callee_purge_tables.inc"
        txt = purge_path.read_text(encoding="utf-8")
        out: dict[int, int] = {}
        for imm in (4, 8, 12, 16):
            m = re.search(rf"kCfgCalleeRet{imm}Vas\[\]\s*=\s*\{{(.*?)\}};", txt, re.S)
            if m:
                for x in re.findall(r"0x[0-9a-fA-F]+u", m.group(1)):
                    v = int(x[:-1], 16)
                    if v != 0:
                        out[v] = imm
        return out

    def get_prefix_5(self, va: int) -> bytes:
        return self.pe.get_data(va - self.base, 5)

    def analyze_function(self, start_va: int, end_va: int | None = None) -> dict[str, Any]:
        size = 512 if end_va is None else max(1, min(32768, end_va - start_va))
        try:
            data = self.pe.get_data(start_va - self.base, size)
        except Exception:
            return {"valid": False}
        insns = list(self.md.disasm(data, start_va))
        if not insns:
            return {"valid": False}

        # Truncate at int3/nop padding if end_va was unknown
        if end_va is None:
            trimmed = []
            for ins in insns:
                if ins.mnemonic == "int3":
                    break
                trimmed.append(ins)
                if ins.mnemonic in ("ret", "retn") and len(trimmed) >= 1:
                    # keep going if there's a forward jump past this ret
                    pass
            insns = trimmed
            if not insns:
                return {"valid": False}

        # Check 5-byte prologue safety: no internal branch target in (start_va, start_va+5)
        for ins in insns:
            if ins.mnemonic.startswith("j"):
                op = ins.op_str.strip()
                if op.startswith("0x"):
                    try:
                        tgt = int(op, 16)
                        if start_va < tgt < start_va + 5:
                            return {"valid": False, "reason": "branch_in_prologue"}
                    except ValueError:
                        pass

        rets = [i for i in insns if i.mnemonic in ("ret", "retn")]
        if not rets:
            return {"valid": False, "reason": "no_ret"}
        ret_imms = set()
        for r in rets:
            s = r.op_str.strip()
            imm = int(s, 16) if s else 0
            ret_imms.add(imm)
        if len(ret_imms) != 1:
            return {"valid": False, "reason": "multi_ret_imm"}
        ret_imm = next(iter(ret_imms))
        if ret_imm > MAX_SUPPORTED_RET_IMM or (ret_imm % 4) != 0:
            return {"valid": False, "reason": "bad_ret_imm"}

        # Check x87 return vs internal x87
        has_x87 = any(i.mnemonic.startswith(("fld", "fadd", "fsub", "fmul", "fdiv", "fst", "fcom", "fucom", "fxch", "fild", "fist", "fabs", "fchs", "fsqrt")) for i in insns)
        x87_returns_st0 = False
        if has_x87:
            has_branch = any(i.mnemonic.startswith("j") for i in insns)
            if not has_branch:
                depth = 0
                for i in insns:
                    if i.mnemonic in X87_PUSH:
                        depth += 1
                    elif i.mnemonic in X87_POP1:
                        depth -= 1
                    elif i.mnemonic in X87_POP2:
                        depth -= 2
                x87_returns_st0 = (depth > 0)
                if depth < 0:
                    return {"valid": False, "reason": "x87_underflow"}
            else:
                # Check near every ret
                for idx, ins in enumerate(insns):
                    if ins.mnemonic in ("ret", "retn"):
                        win = insns[max(0, idx - 6):idx]
                        last_fp = [w.mnemonic for w in win if w.mnemonic.startswith("f")]
                        if last_fp and last_fp[-1] not in X87_POP1 and last_fp[-1] not in X87_POP2:
                            x87_returns_st0 = True

        # Check XMM0 return
        xmm0_returns = False
        xmm0_ret_kind = None  # "f32" or "f64"
        for idx, ins in enumerate(insns):
            if ins.mnemonic in ("ret", "retn"):
                win = insns[max(0, idx - 6):idx]
                for w in reversed(win):
                    if w.op_str.startswith("xmm0,"):
                        xmm0_returns = True
                        if w.mnemonic.endswith("sd") or w.mnemonic in ("movsd", "addsd", "subsd", "mulsd", "divsd", "cvtss2sd", "cvtsi2sd"):
                            xmm0_ret_kind = "f64"
                        else:
                            xmm0_ret_kind = "f32"
                        break

        # Check 64-bit edx:eax return (conservative: cdq or mov edx + mov eax right before ret)
        edx_eax_ret = False
        for idx, ins in enumerate(insns):
            if ins.mnemonic in ("ret", "retn"):
                win = insns[max(0, idx - 3):idx]
                if any(w.mnemonic == "cdq" for w in win):
                    edx_eax_ret = True
                elif any(w.mnemonic == "mov" and w.op_str.startswith("edx,") for w in win) and any(
                    w.mnemonic == "mov" and w.op_str.startswith("eax,") for w in win
                ):
                    edx_eax_ret = True

        # Check if function reads custom live-in registers before writing them
        return {
            "valid": True,
            "ret_imm": ret_imm,
            "x87_returns_st0": x87_returns_st0,
            "xmm0_returns": xmm0_returns,
            "xmm0_ret_kind": xmm0_ret_kind,
            "edx_eax_ret": edx_eax_ret,
            "has_x87": has_x87,
        }

    def is_safe_cfg_callee(self, callee_va: int) -> bool:
        """Check whether host_cfg_call_fn(callee_va, ...) matches callee's native ABI."""
        if callee_va in self._callee_cache:
            ret_imm, has_ltcg_in, x87_ret, xmm0_ret = self._callee_cache[callee_va]
        else:
            # Check if callee is in IAT (0x01405000..0x01406000)
            if 0x01405000 <= callee_va < 0x01406000:
                self._callee_cache[callee_va] = (0, False, False, False)
                return True
            try:
                data = self.pe.get_data(callee_va - self.base, 1024)
                insns = list(self.md.disasm(data, callee_va))
            except Exception:
                self._callee_cache[callee_va] = (None, True, True, True)
                return False
            if not insns:
                self._callee_cache[callee_va] = (None, True, True, True)
                return False

            # Quick check for ret imm (only inspect up to first int3 or 256 insns)
            trimmed = []
            for ins in insns[:256]:
                if ins.mnemonic == "int3":
                    break
                trimmed.append(ins)
            if callee_va in self._purge_map:
                ret_imm = self._purge_map[callee_va]
            else:
                rets = [i for i in trimmed if i.mnemonic in ("ret", "retn")]
                if not rets:
                    self._callee_cache[callee_va] = (None, True, True, True)
                    return False
                ret_imms = {int(r.op_str.strip(), 16) if r.op_str.strip() else 0 for r in rets}
                if len(ret_imms) != 1:
                    self._callee_cache[callee_va] = (None, True, True, True)
                    return False
                ret_imm = next(iter(ret_imms))

            # Check if callee reads eax/edx/ebx/esi/edi/xmm0 before writing them in first 8 insns
            written: set[str] = set()
            has_ltcg_in = False
            for ins in trimmed[:8]:
                m = ins.mnemonic
                ops = [x.strip() for x in ins.op_str.split(",")] if ins.op_str else []
                if m == "push":
                    # push ebx/esi/edi/ebp is standard callee-save prologue
                    continue
                if m == "xor" and len(ops) == 2 and ops[0] == ops[1]:
                    written.add(ops[0])
                    continue
                # Check source operands
                src_str = " ".join(ops[1:]) if len(ops) >= 2 else (ops[0] if m in ("test", "cmp") else "")
                for reg in ("eax", "edx", "ebx", "esi", "edi", "xmm0", "xmm1", "xmm2"):
                    if reg not in written and re.search(rf"\b{reg}\b", src_str):
                        has_ltcg_in = True
                        break
                if has_ltcg_in:
                    break
                if ops:
                    dst = ops[0]
                    if dst in ("eax", "edx", "ebx", "esi", "edi", "ecx", "xmm0", "xmm1", "xmm2"):
                        written.add(dst)
                    if dst in ("al", "ax"):
                        written.add("eax")
                    if dst in ("dl", "dx"):
                        written.add("edx")
                if m in ("call", "jmp", "ret", "retn"):
                    break

            x87_ret = any(i.mnemonic.startswith(("fld", "fadd", "fsub", "fmul", "fdiv")) for i in trimmed[-5:])
            xmm0_ret = any(i.op_str.startswith("xmm0,") for i in trimmed[-5:])
            self._callee_cache[callee_va] = (ret_imm, has_ltcg_in, x87_ret, xmm0_ret)

        if ret_imm is None or has_ltcg_in or x87_ret or xmm0_ret:
            return False
        if ret_imm == 0:
            return callee_va not in self._purge_map
        if ret_imm in (4, 8, 12, 16):
            return self._purge_map.get(callee_va) == ret_imm
        return False


def format_prefix_bytes(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}u" for x in b)


def parse_cpp_bodies(cpp_text: str) -> dict[str, str]:
    """Extract {func_name: body} from a profile .cpp file (including static *_impl helpers)."""
    bodies: dict[str, str] = {}
    for m in re.finditer(
        r"^(?:static\s+)?(?:[\w:*&<> ]+?)\s+(?:__cdecl\s+)?(\w+)\([^)]*\)\s*\{(.*?)\n\}",
        cpp_text,
        re.M | re.S,
    ):
        bodies[m.group(1)] = m.group(2)
    return bodies


def extract_cfg_call_vas(body: str) -> tuple[bool, list[int]]:
    """Return (all_constant, [callee_vas]) for ops->call_fn(...) calls in body."""
    vas: list[int] = []
    for m in re.finditer(r"ops->call_fn\(\s*([^,\)]+)", body):
        tok = m.group(1).strip()
        hm = re.match(r"^0x([0-9a-fA-F]+)u?$", tok)
        if not hm:
            return False, []
        vas.append(int(hm.group(1), 16))
    return True, vas


def build_cfg_naked_trampoline(
    hook_sym: str,
    idx_sym: str,
    rec_sym: str,
    params: list[tuple[str, str]],
    ops_sym: str,
    ret_imm: int,
) -> str:
    """Emit an ABI-exact __declspec(naked) LtcgRegContext trampoline for a CFG function."""
    impl_sym = f"impl_{hook_sym}"
    args_expr: list[str] = []
    needs_sp = False
    for _ptype, pname in params:
        if pname == "this_va":
            args_expr.append("ctx->ecx")
        elif pname == "ops":
            args_expr.append(f"&{ops_sym}")
        elif pname.startswith("arg") and pname[3:].isdigit():
            k = int(pname[3:])
            needs_sp = True
            args_expr.append(f"sp[{k}u]")
        elif pname == "in_eax":
            args_expr.append("ctx->eax")
        elif pname == "in_ecx":
            args_expr.append("ctx->ecx")
        elif pname == "in_edx":
            args_expr.append("ctx->edx")
        elif pname == "in_ebx":
            args_expr.append("ctx->ebx")
        elif pname == "in_esi":
            args_expr.append("ctx->esi")
        elif pname == "in_edi":
            args_expr.append("ctx->edi")
        elif re.match(r"^in_xmm([0-7])$", pname):
            xi = int(pname[6:])
            args_expr.append(f"ctx->xmm{xi}[0]")
        else:
            raise ValueError(f"Unsupported CFG param {pname!r} in {rec_sym}")

    sp_line = (
        "    const std::uint32_t* const sp = reinterpret_cast<const std::uint32_t*>(ctx->orig_esp + 4u);\n"
        if needs_sp
        else ""
    )
    return (
        f"int {idx_sym} = -1;\n"
        f"void __cdecl {impl_sym}(LtcgRegContext* ctx) {{\n"
        f"    record_hook_hit({idx_sym});\n"
        f"{sp_line}"
        f"    ctx->ret_eax = win2win::recovered::{rec_sym}({', '.join(args_expr)});\n"
        f"}}\n"
        f"__declspec(naked) void {hook_sym}() {{\n"
        f"    __asm {{\n"
        f"        push offset {impl_sym}\n"
        f"        jmp ltcg_dispatch_ret{ret_imm}\n"
        f"    }}\n"
        f"}}\n"
    )


def build_ghidra_trampoline(
    hook_sym: str,
    idx_sym: str,
    rec_sym: str,
    ret_type: str,
    params: list[tuple[str, str]],
    mode: str,  # "standard", "naked_int", "naked_st0_f64", "naked_xmm0_f32", "naked_xmm0_f64"
    ret_imm: int,
) -> str:
    """Emit either standard or __declspec(naked) trampoline for a Ghidra function."""
    if mode == "standard":
        # Preserve existing convention for non-promoted or standard fastcall/cdecl hooks
        has_ecx = any(p[1] == "in_ECX" for p in params)
        stack_params = [(t, n) for t, n in params if not n.startswith("in_")]
        if has_ecx:
            ecx_type = next(t for t, n in params if n == "in_ECX")
            sig_parts = [f"{ecx_type} in_ECX", "void* /*edx*/"] + [f"{t} {n}" for t, n in stack_params]
            call_parts = []
            for t, n in params:
                if n == "in_ECX":
                    call_parts.append("in_ECX")
                elif n.startswith("in_"):
                    call_parts.append(f"static_cast<{t}>(0)")
                else:
                    call_parts.append(n)
            cc = "__fastcall"
        else:
            sig_parts = [f"{t} {n}" for t, n in stack_params]
            call_parts = [
                f"static_cast<{t}>(0)" if n.startswith("in_") else n
                for t, n in params
            ]
            cc = "__cdecl"
        call_expr = f"win2win::recovered::{rec_sym}({', '.join(call_parts)})"
        body_ret = f"    {call_expr};\n" if ret_type == "void" else f"    return {call_expr};\n"
        return (
            f"int {idx_sym} = -1;\n"
            f"{ret_type} {cc} {hook_sym}({', '.join(sig_parts)}) {{\n"
            f"    record_hook_hit({idx_sym});\n"
            f"{body_ret}"
            f"}}\n"
        )

    # Naked trampoline (handles LTCG in_EAX/in_EDX/in_ECX/in_EBX/in_ESI/in_EDI + ST(0)/XMM0 float return + exact ret N!)
    impl_sym = f"impl_{hook_sym}"
    needs_sp = False
    stack_slot = 0
    call_parts = []
    for ptype, pname in params:
        if pname == "in_ECX":
            call_parts.append(f"w2w_from_u32<{ptype}>(ctx->ecx)")
        elif pname == "in_EAX":
            call_parts.append(f"w2w_from_u32<{ptype}>(ctx->eax)")
        elif pname == "in_EDX":
            call_parts.append(f"w2w_from_u32<{ptype}>(ctx->edx)")
        elif pname == "in_EBX":
            call_parts.append(f"w2w_from_u32<{ptype}>(ctx->ebx)")
        elif pname == "in_ESI":
            call_parts.append(f"w2w_from_u32<{ptype}>(ctx->esi)")
        elif pname == "in_EDI":
            call_parts.append(f"w2w_from_u32<{ptype}>(ctx->edi)")
        elif pname.startswith("param_"):
            needs_sp = True
            if ptype == "double":
                call_parts.append(f"w2w_from_u64_pair<double>(sp[{stack_slot}u], sp[{stack_slot + 1}u])")
                stack_slot += 2
            elif ptype in ("std::uint64_t", "std::int64_t"):
                call_parts.append(f"w2w_from_u64_pair<{ptype}>(sp[{stack_slot}u], sp[{stack_slot + 1}u])")
                stack_slot += 2
            else:
                call_parts.append(f"w2w_from_u32<{ptype}>(sp[{stack_slot}u])")
                stack_slot += 1
        else:
            raise ValueError(f"Unsupported Ghidra param {pname!r} ({ptype}) in {rec_sym}")

    sp_line = (
        "    const std::uint32_t* const sp = reinterpret_cast<const std::uint32_t*>(ctx->orig_esp + 4u);\n"
        if needs_sp
        else ""
    )
    call_expr = f"win2win::recovered::{rec_sym}({', '.join(call_parts)})"

    if mode == "naked_st0_f64":
        ret_stmt = f"    ctx->ret_f64 = static_cast<double>({call_expr});\n"
        dispatcher = f"fp_st0_f64_dispatch_ret{ret_imm}"
    elif mode == "naked_xmm0_f32":
        ret_stmt = f"    ctx->ret_f32 = static_cast<float>({call_expr});\n"
        dispatcher = f"fp_xmm0_f32_dispatch_ret{ret_imm}"
    elif mode == "naked_xmm0_f64":
        ret_stmt = f"    ctx->ret_f64 = static_cast<double>({call_expr});\n"
        dispatcher = f"fp_xmm0_f64_dispatch_ret{ret_imm}"
    else:
        if ret_type == "void":
            ret_stmt = f"    {call_expr};\n    ctx->ret_eax = 0u;\n"
        else:
            ret_stmt = f"    ctx->ret_eax = w2w_to_u32({call_expr});\n"
        dispatcher = f"ltcg_dispatch_ret{ret_imm}"

    return (
        f"int {idx_sym} = -1;\n"
        f"void __cdecl {impl_sym}(LtcgRegContext* ctx) {{\n"
        f"    record_hook_hit({idx_sym});\n"
        f"{sp_line}"
        f"{ret_stmt}"
        f"}}\n"
        f"__declspec(naked) void {hook_sym}() {{\n"
        f"    __asm {{\n"
        f"        push offset {impl_sym}\n"
        f"        jmp {dispatcher}\n"
        f"    }}\n"
        f"}}\n"
    )


def parse_param_list(param_str: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not param_str.strip():
        return out
    for part in param_str.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^(.+?)\s+(\w+)$", part)
        if not m:
            raise ValueError(f"Cannot parse param {part!r}")
        out.append((m.group(1).strip(), m.group(2).strip()))
    return out


def generate_ghidra_inc(
    analyzer: NativeAnalyzer,
    profile_name: str,
    inc_path: Path,
    macro_prefix: str,
    hook_prefix: str,
    existing_safe: set[int] | None,
    manifest_entries_out: list[dict[str, Any]] | None,
    stats: dict[str, int],
) -> None:
    pdir = PROFILES_DIR / profile_name
    hpp = (pdir / f"{profile_name}.hpp").read_text(encoding="utf-8")
    cpp = (pdir / f"{profile_name}.cpp").read_text(encoding="utf-8")
    prof = json.loads((pdir / "profile.json").read_text(encoding="utf-8"))
    regions = prof.get("regions", {})
    reg_by_va: dict[int, tuple[int, int]] = {}
    items = list(regions.values()) if isinstance(regions, dict) else regions
    for r in items:
        sva = int(r["start"], 16)
        eva = int(r["end"], 16)
        reg_by_va[sva] = (sva, eva)

    existing_descs: dict[int, str] = {}
    existing_tramps: dict[int, str] = {}
    allowed_vas: set[int] | None = None
    if existing_safe is not None and inc_path.exists():
        old_txt = inc_path.read_text(encoding="utf-8")
        mt = re.search(rf"#ifdef {macro_prefix}_TRAMPOLINES\n(.*?)#endif", old_txt, re.S)
        if mt:
            for chunk in re.split(r"(?=^int g_idx_)", mt.group(1), flags=re.M):
                cm = re.match(r"^int g_idx_\w+_([0-9a-fA-F]{8}) = -1;", chunk)
                if cm:
                    # Reject truncated naked trampolines (impl_hook_ without __declspec(naked))
                    if "impl_hook_" in chunk and "__declspec(naked)" not in chunk:
                        continue
                    existing_tramps[int(cm.group(1), 16)] = chunk
        md = re.search(rf"#ifdef {macro_prefix}_DESCRIPTORS\n(.*?)#endif", old_txt, re.S)
        if md:
            for line in md.group(1).splitlines():
                lm = re.search(r"0x([0-9a-fA-F]{8})u,", line)
                if lm:
                    existing_descs[int(lm.group(1), 16)] = line
        if existing_descs:
            allowed_vas = set(existing_descs.keys())

    bodies = parse_cpp_bodies(cpp)
    decls = list(re.finditer(r"^(.+?)\s+__cdecl\s+(ghidra_\w+_([0-9a-fA-F]{8}))\(([^)]*)\);", hpp, re.M))

    safe_vas: list[int] = []
    tramp_blocks: list[str] = []
    desc_lines: list[str] = []
    newly_promoted = 0

    for m in decls:
        ret_type = m.group(1).strip()
        rec_sym = m.group(2).strip()
        vah = m.group(3).lower()
        va = int(vah, 16)
        if allowed_vas is not None and va not in allowed_vas:
            continue
        params = parse_param_list(m.group(4))
        if va in existing_descs:
            nm = re.search(r'\{"([^"]+)"', existing_descs[va])
            hook_name = nm.group(1) if nm else f"{hook_prefix}{rec_sym}"
        else:
            hook_name = f"{hook_prefix}{rec_sym}"
        hook_sym = f"hook_{hook_name}"
        idx_sym = f"g_idx_{hook_name}"
        pfx = analyzer.get_prefix_5(va)

        body = bodies.get(rec_sym, "")
        has_unresolved = any(
            tok in body
            for tok in (
                "func_0x",
                "stub_ret_buf",
                "vtable_ptr_stub",
                "code_fn_t",
                "unaff_",
                "in_stack_",
                "extraout_",
                "DAT_",
                "win2win_iat_",
            )
        )
        has_ltcg_reg = any(n in ("in_EAX", "in_EDX", "in_EBX", "in_ESI", "in_EDI") for _, n in params)
        has_unknown_in = any(n.startswith("in_") and n not in ("in_ECX", "in_EAX", "in_EDX", "in_EBX", "in_ESI", "in_EDI") for _, n in params)
        is_fp_ret = ret_type in ("float", "double")
        is_64_int = ret_type in ("std::uint64_t", "std::int64_t")

        # Keep pre-Wave-57D standard safe hooks untouched; re-evaluate any Wave 57D naked hook!
        was_standard_safe = (
            existing_safe is not None
            and (va in existing_safe)
            and (va in existing_tramps)
            and ("impl_hook_" not in existing_tramps[va])
        )
        mode = "standard"
        ret_imm = 0
        promote = False

        if was_standard_safe and va not in EXCLUDED_LIVE_VAS:
            promote = True
            mode = "standard"
            stats["ghidra_existing_safe"] += 1
        elif not has_unresolved and not has_unknown_in and not is_64_int and va not in EXCLUDED_LIVE_VAS:
            ev = reg_by_va[va][1] if va in reg_by_va else None
            ni = analyzer.analyze_function(va, ev)
            if ni.get("valid"):
                ret_imm = ni["ret_imm"]
                if is_fp_ret:
                    if ni["xmm0_returns"]:
                        mode = "naked_xmm0_f64" if ni["xmm0_ret_kind"] == "f64" else "naked_xmm0_f32"
                        promote = True
                        newly_promoted += 1
                        stats["promoted_fp_xmm0"] += 1
                    elif ni["x87_returns_st0"]:
                        mode = "naked_st0_f64"
                        promote = True
                        newly_promoted += 1
                        stats["promoted_fp_st0"] += 1
                elif not ni["x87_returns_st0"] and not ni["xmm0_returns"] and not ni["edx_eax_ret"]:
                    if has_ltcg_reg:
                        mode = "naked_int"
                        promote = True
                        newly_promoted += 1
                        stats["promoted_ltcg_ghidra"] += 1
                    else:
                        mode = "naked_int"
                        promote = True
                        newly_promoted += 1
                        stats["promoted_clean_ghidra"] += 1

        if promote:
            safe_vas.append(va)
        if mode == "standard" and va in existing_tramps:
            tramp_blocks.append(existing_tramps[va])
        else:
            if va not in existing_tramps and existing_safe is not None:
                newly_promoted += 1
            tramp_blocks.append(build_ghidra_trampoline(hook_sym, idx_sym, rec_sym, ret_type, params, mode, ret_imm))
        if va in existing_descs:
            desc_lines.append(existing_descs[va])
        else:
            desc_lines.append(
                f'    {{"{hook_name}", 0x{va:08x}u, reinterpret_cast<void*>(&{hook_sym}), {{{format_prefix_bytes(pfx)}}}, &{idx_sym}}},'
            )
        if manifest_entries_out is not None:
            manifest_entries_out.append({
                "name": hook_name,
                "target_va": f"0x{va:08x}",
                "expected_prefix_hex": pfx.hex(),
                "module": f"profiles/{profile_name}",
                "symbol": rec_sym,
            })

    if existing_safe is not None and set(safe_vas) == existing_safe and newly_promoted == 0:
        return  # Keep existing .inc untouched when nothing changed

    safe_vas_sorted = sorted(set(safe_vas))
    safe_body = "\n".join(f"    0x{v:08x}u," for v in safe_vas_sorted)
    if not safe_body:
        safe_body = "    0x00000000u,"

    out_text = (
        f"// Auto-generated from profiles/{profile_name}/profile.json ({len(desc_lines)} 5-byte-safe Ghidra functions; {len(safe_vas_sorted)} ABI-verified live hooks).\n"
        f"#ifdef {macro_prefix}_SAFE_LIVE_VAS\n"
        f"{safe_body}\n"
        f"#endif // {macro_prefix}_SAFE_LIVE_VAS\n\n"
        f"#ifdef {macro_prefix}_TRAMPOLINES\n"
        + "".join(tramp_blocks)
        + f"#endif // {macro_prefix}_TRAMPOLINES\n\n"
        f"#ifdef {macro_prefix}_DESCRIPTORS\n"
        + "\n".join(desc_lines)
        + f"\n#endif // {macro_prefix}_DESCRIPTORS\n"
    )
    inc_path.write_text(out_text, encoding="utf-8")


def promote_cfg_inc(
    analyzer: NativeAnalyzer,
    profile_name: str,
    inc_path: Path,
    macro_prefix: str,
    hook_prefix: str,
    ops_sym: str,
    is_new_wave56: bool,
    manifest_entries_out: list[dict[str, Any]] | None,
    stats: dict[str, int],
    category_tag: str,
) -> None:
    pdir = PROFILES_DIR / profile_name
    hpp = (pdir / f"{profile_name}.hpp").read_text(encoding="utf-8")
    cpp = (pdir / f"{profile_name}.cpp").read_text(encoding="utf-8")
    prof = json.loads((pdir / "profile.json").read_text(encoding="utf-8"))
    regions = prof.get("regions", {})
    reg_by_va: dict[int, tuple[int, int]] = {}
    items = list(regions.values()) if isinstance(regions, dict) else regions
    for r in items:
        sva = int(r["start"], 16)
        eva = int(r["end"], 16)
        reg_by_va[sva] = (sva, eva)

    existing_safe: set[int] = set()
    existing_tramps: dict[int, str] = {}
    existing_descs: dict[int, str] = {}
    if not is_new_wave56 and inc_path.exists():
        old_txt = inc_path.read_text(encoding="utf-8")
        ms = re.search(rf"#ifdef {macro_prefix}_SAFE_LIVE_VAS(.*?)#endif", old_txt, re.S)
        if ms:
            for x in re.findall(r"0x[0-9a-fA-F]+u", ms.group(1)):
                v = int(x[:-1], 16)
                if v != 0:
                    existing_safe.add(v)
        # Preserve existing trampolines & descriptors by VA
        mt = re.search(rf"#ifdef {macro_prefix}_TRAMPOLINES\n(.*?)#endif", old_txt, re.S)
        if mt:
            for chunk in re.split(r"(?=^int g_idx_)", mt.group(1), flags=re.M):
                cm = re.match(r"^int g_idx_\w+_([0-9a-fA-F]{8}) = -1;", chunk)
                if cm:
                    # Reject truncated naked trampolines (impl_hook_ without __declspec(naked))
                    if "impl_hook_" in chunk and "__declspec(naked)" not in chunk:
                        continue
                    existing_tramps[int(cm.group(1), 16)] = chunk
        md = re.search(rf"#ifdef {macro_prefix}_DESCRIPTORS\n(.*?)#endif", old_txt, re.S)
        if md:
            for line in md.group(1).splitlines():
                lm = re.search(r"0x([0-9a-fA-F]{8})u,", line)
                if lm:
                    existing_descs[int(lm.group(1), 16)] = line

    bodies = parse_cpp_bodies(cpp)
    decls = list(re.finditer(r"^std::uint32_t\s+__cdecl\s+(\w+_([0-9a-fA-F]{8}))\(([^)]*)\);", hpp, re.M))

    # For existing .inc files, only include VAs that were already in the .inc (so hook count stays exact!)
    allowed_vas = set(existing_descs.keys()) if (not is_new_wave56 and existing_descs) else None

    safe_vas: list[int] = []
    tramp_blocks: list[str] = []
    desc_lines: list[str] = []
    newly_promoted = 0

    for m in decls:
        rec_sym = m.group(1).strip()
        vah = m.group(2).lower()
        va = int(vah, 16)
        if allowed_vas is not None and va not in allowed_vas:
            continue
        params = parse_param_list(m.group(3))

        # Derive hook_name from existing desc or construct new one
        if va in existing_descs:
            nm = re.search(r'\{"([^"]+)"', existing_descs[va])
            hook_name = nm.group(1) if nm else f"{hook_prefix}{rec_sym}"
        else:
            # Strip recovered_<profile_name>_ prefix
            short = rec_sym
            pref = f"recovered_{profile_name}_"
            if short.startswith(pref):
                short = short[len(pref):]
            hook_name = f"{hook_prefix}{short}"
        hook_sym = f"hook_{hook_name}"
        idx_sym = f"g_idx_{hook_name}"

        # Keep pre-Wave-57D standard safe hooks untouched; re-evaluate Wave 57D naked hooks!
        was_standard_safe = (
            va in existing_safe
            and va in existing_tramps
            and ("impl_hook_" not in existing_tramps[va])
        )
        if was_standard_safe and va not in EXCLUDED_LIVE_VAS:
            safe_vas.append(va)
            tramp_blocks.append(existing_tramps[va])
            desc_lines.append(existing_descs[va])
            continue

        # Evaluate whether we can safely promote this hook via __declspec(naked) LtcgRegContext!
        can_promote = False
        ret_imm = 0
        has_in_reg = any(n.startswith("in_") for _, n in params)
        allowed_cfg_names = {
            "this_va", "ops", "in_eax", "in_ecx", "in_edx", "in_ebx", "in_esi", "in_edi",
            "in_xmm0", "in_xmm1", "in_xmm2", "in_xmm3", "in_xmm4", "in_xmm5", "in_xmm6", "in_xmm7",
        }
        has_unsupported_param = any(
            not (n in allowed_cfg_names or (n.startswith("arg") and n[3:].isdigit()))
            for _, n in params
        )
        if not has_unsupported_param and va not in EXCLUDED_LIVE_VAS:
            ev = reg_by_va[va][1] if va in reg_by_va else None
            ni = analyzer.analyze_function(va, ev)
            if ni.get("valid") and not ni["x87_returns_st0"] and not ni["xmm0_returns"] and not ni["edx_eax_ret"]:
                ret_imm = ni["ret_imm"]
                body = bodies.get(rec_sym, "")
                impl_body = bodies.get(f"{rec_sym}_impl", "")
                full_body = body + "\n" + impl_body
                if "depth >= 8u" not in full_body:
                    all_const, call_vas = extract_cfg_call_vas(full_body)
                    if all_const and (
                        len(call_vas) == 0
                        or (category_tag == "ltcg" and all(analyzer.is_safe_cfg_callee(c) for c in call_vas))
                    ):
                        can_promote = True

        if can_promote:
            safe_vas.append(va)
            newly_promoted += 1
            if has_in_reg:
                stats[f"promoted_ltcg_{category_tag}"] = stats.get(f"promoted_ltcg_{category_tag}", 0) + 1
            else:
                stats[f"promoted_naked_{category_tag}"] = stats.get(f"promoted_naked_{category_tag}", 0) + 1
            tramp_blocks.append(build_cfg_naked_trampoline(hook_sym, idx_sym, rec_sym, params, ops_sym, ret_imm))
        elif va in existing_tramps:
            tramp_blocks.append(existing_tramps[va])
        else:
            # Non-live Wave 56 CFG fallback trampoline
            tramp_blocks.append(build_cfg_naked_trampoline(hook_sym, idx_sym, rec_sym, params, ops_sym, 0))

        if va in existing_descs:
            desc_lines.append(existing_descs[va])
        else:
            pfx = analyzer.get_prefix_5(va)
            desc_lines.append(
                f'    {{"{hook_name}", 0x{va:08x}u, reinterpret_cast<void*>(&{hook_sym}), {{{format_prefix_bytes(pfx)}}}, &{idx_sym}}},'
            )
            if manifest_entries_out is not None:
                manifest_entries_out.append({
                    "name": hook_name,
                    "target_va": f"0x{va:08x}",
                    "expected_prefix_hex": pfx.hex(),
                    "module": f"profiles/{profile_name}",
                    "symbol": rec_sym,
                })

    if not is_new_wave56 and set(safe_vas) == existing_safe and newly_promoted == 0:
        return  # No changes needed for this .inc file

    safe_vas_sorted = sorted(set(safe_vas))
    safe_body = "\n".join(f"    0x{v:08x}u," for v in safe_vas_sorted)
    if not safe_body:
        safe_body = "    0x00000000u,"

    out_text = (
        f"// Auto-generated from profiles/{profile_name}/profile.json ({len(desc_lines)} 5-byte-safe CFG functions; {len(safe_vas_sorted)} ABI-verified live hooks).\n"
        f"#ifdef {macro_prefix}_SAFE_LIVE_VAS\n"
        f"{safe_body}\n"
        f"#endif // {macro_prefix}_SAFE_LIVE_VAS\n\n"
        f"#ifdef {macro_prefix}_TRAMPOLINES\n"
        + "".join(tramp_blocks)
        + f"#endif // {macro_prefix}_TRAMPOLINES\n\n"
        f"#ifdef {macro_prefix}_DESCRIPTORS\n"
        + "\n".join(desc_lines)
        + f"\n#endif // {macro_prefix}_DESCRIPTORS\n"
    )
    inc_path.write_text(out_text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, default=DEFAULT_IMAGE)
    args = parser.parse_args()

    analyzer = NativeAnalyzer(args.image)
    stats: dict[str, int] = {
        "ghidra_existing_safe": 0,
        "promoted_fp_st0": 0,
        "promoted_fp_xmm0": 0,
        "promoted_ltcg_ghidra": 0,
        "promoted_clean_ghidra": 0,
    }
    new_manifest_entries: list[dict[str, Any]] = []

    try:
        # 1. Wave 56: 12 Ghidra profiles + 1 CFG profile (called_blockers_22)
        for pname, inc_name, macro_pfx, hook_pfx in WAVE56_GHIDRA_PROFILES:
            generate_ghidra_inc(
                analyzer, pname, HERE / inc_name, macro_pfx, hook_pfx,
                existing_safe=None, manifest_entries_out=new_manifest_entries, stats=stats,
            )
        for pname, inc_name, macro_pfx, hook_pfx, ops_sym in WAVE56_CFG_PROFILES:
            promote_cfg_inc(
                analyzer, pname, HERE / inc_name, macro_pfx, hook_pfx, ops_sym,
                is_new_wave56=True, manifest_entries_out=new_manifest_entries, stats=stats,
                category_tag="wave56_cfg",
            )

        # 1b. Wave 57: 11 Ghidra profiles (giant 88..89, tiny 0,2,3,5..8,10..11) + 5 CFG giant profiles (12..16)
        for pname, inc_name, macro_pfx, hook_pfx in WAVE57_GHIDRA_PROFILES:
            generate_ghidra_inc(
                analyzer, pname, HERE / inc_name, macro_pfx, hook_pfx,
                existing_safe=None, manifest_entries_out=new_manifest_entries, stats=stats,
            )
        for pname, inc_name, macro_pfx, hook_pfx, ops_sym in WAVE57_CFG_PROFILES:
            promote_cfg_inc(
                analyzer, pname, HERE / inc_name, macro_pfx, hook_pfx, ops_sym,
                is_new_wave56=True, manifest_entries_out=new_manifest_entries, stats=stats,
                category_tag="wave57_cfg_giant",
            )

        # 2. Existing Ghidra profiles: promote #7 ST(0)/XMM0 float-return + #8 LTCG in_EAX/in_EDX + clean no-unresolved-call
        existing_ghidra: list[tuple[str, str, str, str]] = []
        for i in range(1, 88):
            existing_ghidra.append((f"engine_ghidra_giant_{i}", f"bfbc2_engine_ghidra_giant_{i}_hooks.inc", f"W2W_GHIDRA_GIANT{i}", ""))
        for i in range(61):
            existing_ghidra.append((f"engine_ghidra_medium_{i}", f"bfbc2_engine_ghidra_medium_{i}_hooks.inc", f"W2W_GHIDRA_MEDIUM{i}", ""))
        for i in range(33):
            existing_ghidra.append((f"engine_ghidra_small_{i}", f"bfbc2_engine_ghidra_small_{i}_hooks.inc", f"W2W_GHIDRA_SMALL{i}", ""))
        existing_ghidra.append(("frostbite_called_blockers_19", "bfbc2_frostbite_called_blockers_19_hooks.inc", "W2W_CALLED_BLK19", "cblk19_"))

        for pname, inc_name, macro_pfx, hook_pfx in existing_ghidra:
            inc_p = HERE / inc_name
            if not inc_p.exists():
                continue
            old_txt = inc_p.read_text(encoding="utf-8")
            ms = re.search(rf"#ifdef {macro_pfx}_SAFE_LIVE_VAS(.*?)#endif", old_txt, re.S)
            ex_safe = set()
            if ms:
                for x in re.findall(r"0x[0-9a-fA-F]+u", ms.group(1)):
                    v = int(x[:-1], 16)
                    if v != 0:
                        ex_safe.add(v)
            # Only regenerate if this profile has any skipped clean/fp/ltcg candidates
            generate_ghidra_inc(
                analyzer, pname, inc_p, macro_pfx, hook_pfx,
                existing_safe=ex_safe, manifest_entries_out=None, stats=stats,
            )

        # 3. #8 LTCG CFG profiles (engine_bulk_cfg_ltcg_0..7, engine_bulk_cfg_ltcg_giant_0..3)
        for i in range(8):
            promote_cfg_inc(
                analyzer, f"engine_bulk_cfg_ltcg_{i}", HERE / f"bfbc2_bulk_cfg_ltcg_{i}_hooks.inc",
                f"W2W_BULK_CFG_LTCG{i}", f"cfgltcg{i}_", f"g_cfgltcg{i}_ops",
                is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="ltcg",
            )
        for i in range(4):
            promote_cfg_inc(
                analyzer, f"engine_bulk_cfg_ltcg_giant_{i}", HERE / f"bfbc2_bulk_cfg_ltcg_giant_{i}_hooks.inc",
                f"W2W_BULK_CFG_LTCGG{i}", f"cfgltcgg{i}_", f"g_cfgltcgg{i}_ops",
                is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="ltcg_giant",
            )

        # 4. SIMD CFG profiles (engine_bulk_cfg_simd_0..1)
        for i in range(2):
            promote_cfg_inc(
                analyzer, f"engine_bulk_cfg_simd_{i}", HERE / f"bfbc2_bulk_cfg_simd_{i}_hooks.inc",
                f"W2W_BULK_CFG_SIMD{i}", f"cfgsimd{i}_", f"g_cfgsimd{i}_ops",
                is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="simd",
            )

        # 5. Standard CFG profiles + giant + top_blockers + called_blockers_0..18
        for i in range(126):
            promote_cfg_inc(
                analyzer, f"engine_bulk_cfg_{i}", HERE / f"bfbc2_bulk_cfg_{i}_hooks.inc",
                f"W2W_BULK_CFG{i}", f"cfg{i}_", f"g_cfg{i}_ops",
                is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="cfg",
            )
        for i in range(12):
            promote_cfg_inc(
                analyzer, f"engine_bulk_cfg_giant_{i}", HERE / f"bfbc2_bulk_cfg_giant_{i}_hooks.inc",
                f"W2W_BULK_CFGG{i}", f"cfgg{i}_", f"g_cfgg{i}_ops",
                is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="cfg_giant",
            )
        promote_cfg_inc(
            analyzer, "frostbite_top_blockers", HERE / "bfbc2_frostbite_top_blockers_hooks.inc",
            "W2W_TOP_BLOCKERS", "topblk_", "g_top_blockers_ops",
            is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="top_blockers",
        )
        for i in range(19):
            pname = f"frostbite_called_blockers_{i}"
            inc_p = HERE / f"bfbc2_frostbite_called_blockers_{i}_hooks.inc"
            hpp_txt = (PROFILES_DIR / pname / f"{pname}.hpp").read_text(encoding="utf-8")
            if "ghidra_" in hpp_txt:
                old_txt = inc_p.read_text(encoding="utf-8")
                ms = re.search(rf"#ifdef W2W_CALLED_BLK{i}_SAFE_LIVE_VAS(.*?)#endif", old_txt, re.S)
                ex_safe = set()
                if ms:
                    for x in re.findall(r"0x[0-9a-fA-F]+u", ms.group(1)):
                        v = int(x[:-1], 16)
                        if v != 0:
                            ex_safe.add(v)
                generate_ghidra_inc(
                    analyzer, pname, inc_p, f"W2W_CALLED_BLK{i}", f"cblk{i}_",
                    existing_safe=ex_safe, manifest_entries_out=None, stats=stats,
                )
            else:
                promote_cfg_inc(
                    analyzer, pname, inc_p,
                    f"W2W_CALLED_BLK{i}", f"cblk{i}_", f"g_called_blk{i}_ops",
                    is_new_wave56=False, manifest_entries_out=None, stats=stats, category_tag="cblk",
                )

        # 6. Update bfbc2_hooks.json idempotently with Wave 56's 282 new entries
        manifest_path = HERE / "bfbc2_hooks.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        existing_vas = {int(h["target_va"], 16) for h in manifest["hooks"]}
        added = 0
        for entry in new_manifest_entries:
            va = int(entry["target_va"], 16)
            if va not in existing_vas:
                manifest["hooks"].append(entry)
                existing_vas.add(va)
                added += 1
        if added > 0:
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        print(f"Wave 56 manifest hooks added: {added} (total={len(manifest['hooks'])})")
        print("Promotion breakdown:")
        for k, v in sorted(stats.items()):
            print(f"  {k:30s}: {v}")
        total_new_live = sum(v for k, v in stats.items() if k.startswith("promoted_"))
        print(f"Total newly promoted live detours: +{total_new_live}")
    finally:
        analyzer.close()


if __name__ == "__main__":
    main()
