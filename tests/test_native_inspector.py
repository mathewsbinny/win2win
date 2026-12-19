#!/usr/bin/env python3
"""Clean-room synthetic unit tests for tools/source-reconstruction/native_inspector.py.

Does NOT require BFBC2Game.exe or any proprietary game binaries.
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
CLI_PATH = REPO_ROOT / "win2win.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import native_inspector  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic PE32 / PE32+ image builders (pure Python, zero external deps)
# ---------------------------------------------------------------------------

def _build_pe(
    *,
    pe32_plus: bool = False,
    is_dll: bool = False,
    sections: list[tuple[bytes, int, int, bytes, int]],
    export_dir: tuple[int, int] = (0, 0),
    import_dir: tuple[int, int] = (0, 0),
    image_base: int | None = None,
    entry_rva: int = 0x1000,
) -> bytes:
    e_lfanew = 0x80
    opt_size = 240 if pe32_plus else 224
    headers_end = e_lfanew + 4 + 20 + opt_size + len(sections) * 40
    size_of_headers = ((headers_end + 0x1FF) // 0x200) * 0x200

    cursor = size_of_headers
    sec_entries: list[tuple[bytes, int, int, int, int, int]] = []
    payloads: list[tuple[int, bytes]] = []
    max_v_end = 0x1000

    for name8, vaddr, vsize, raw_bytes, chars in sections:
        padded_len = ((len(raw_bytes) + 0x1FF) // 0x200) * 0x200 if raw_bytes else 0
        raw_padded = raw_bytes.ljust(padded_len, b"\x00")
        raw_ptr = cursor if padded_len > 0 else 0
        cursor += padded_len
        sec_entries.append((name8[:8].ljust(8, b"\x00"), vsize, vaddr, padded_len, raw_ptr, chars))
        if padded_len > 0:
            payloads.append((raw_ptr, raw_padded))
        max_v_end = max(max_v_end, vaddr + max(vsize, padded_len))

    size_of_image = ((max_v_end + 0xFFF) // 0x1000) * 0x1000
    buf = bytearray(cursor)

    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    machine = 0x8664 if pe32_plus else 0x014C
    chars = 0x2102 if is_dll else 0x0102
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        len(sec_entries),
        0x60000000,
        0,
        0,
        opt_size,
        chars,
    )

    opt_off = e_lfanew + 24
    if not pe32_plus:
        base = 0x10000000 if (image_base is None and is_dll) else (0x00400000 if image_base is None else image_base)
        struct.pack_into("<H", buf, opt_off, 0x10B)
        struct.pack_into("<IIIIII", buf, opt_off + 16, entry_rva, 0x1000, 0x2000, base, 0x1000, 0x200)
        struct.pack_into("<IIIHH", buf, opt_off + 56, size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<I", buf, opt_off + 92, 16)
        dd_off = opt_off + 96
    else:
        base = 0x180000000 if (image_base is None and is_dll) else (0x140000000 if image_base is None else image_base)
        struct.pack_into("<H", buf, opt_off, 0x20B)
        struct.pack_into("<IIQII", buf, opt_off + 16, entry_rva, 0x1000, base, 0x1000, 0x200)
        struct.pack_into("<IIIHH", buf, opt_off + 56, size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<I", buf, opt_off + 108, 16)
        dd_off = opt_off + 112

    struct.pack_into("<II", buf, dd_off + 0 * 8, export_dir[0], export_dir[1])
    struct.pack_into("<II", buf, dd_off + 1 * 8, import_dir[0], import_dir[1])

    sec_off = opt_off + opt_size
    for idx, (name8, vsize, vaddr, raw_size, raw_ptr, s_chars) in enumerate(sec_entries):
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            sec_off + idx * 40,
            name8,
            vsize,
            vaddr,
            raw_size,
            raw_ptr,
            0,
            0,
            0,
            0,
            s_chars,
        )

    for raw_ptr, payload in payloads:
        buf[raw_ptr : raw_ptr + len(payload)] = payload

    return bytes(buf)


def _build_synthetic_dll(*, pe32_plus: bool) -> bytes:
    """Build a synthetic PE32 or PE32+ DLL with exports, forwarder, thunk, and imports."""
    text = bytearray(0x200)
    if not pe32_plus:
        # 0x1000: stdcall_fn -> mov eax, 1; ret 8
        text[0x00:0x08] = b"\xB8\x01\x00\x00\x00\xC2\x08\x00"
        # 0x1010: cdecl_fn -> xor eax, eax; ret
        text[0x10:0x13] = b"\x31\xC0\xC3"
        # 0x1020: thiscall_fn -> mov eax, [ecx]; ret 4
        text[0x20:0x25] = b"\x8B\x01\xC2\x04\x00"
        # 0x1030: thunk_fn -> jmp 0x1040 (rel32 = +0x0B)
        text[0x30:0x35] = b"\xE9\x0B\x00\x00\x00"
        # 0x1040: target of thunk -> mov eax, 2; ret 12
        text[0x40:0x48] = b"\xB8\x02\x00\x00\x00\xC2\x0C\x00"
        # 0x1050: ordinal_only_fn -> mov eax, 3; ret
        text[0x50:0x56] = b"\xB8\x03\x00\x00\x00\xC3"
    else:
        # x64: mov eax, 1; ret
        text[0x00:0x06] = b"\xB8\x01\x00\x00\x00\xC3"
        text[0x10:0x13] = b"\x31\xC0\xC3"
        text[0x20:0x23] = b"\x8B\x01\xC3"
        text[0x30:0x35] = b"\xE9\x0B\x00\x00\x00"
        text[0x40:0x46] = b"\xB8\x02\x00\x00\x00\xC3"
        text[0x50:0x56] = b"\xB8\x03\x00\x00\x00\xC3"

    rdata_vaddr = 0x2000
    rdata = bytearray(0x600)

    def _put(off: int, data: bytes) -> int:
        rdata[off : off + len(data)] = data
        return rdata_vaddr + off

    # Export table at rdata+0x000..0x180
    dll_name_rva = _put(0x040, b"synth_mod.dll\x00")
    fwd_rva = _put(0x060, b"KERNEL32.Sleep\x00")
    n_std = _put(0x080, b"_StdcallFn@8\x00")
    n_cde = _put(0x098, b"CdeclFn\x00")
    n_thi = _put(0x0A8, b"ThiscallFn\x00")
    n_thu = _put(0x0BC, b"ThunkedStdcall\x00")
    n_fwd = _put(0x0D0, b"ForwardedSleep\x00")
    n_dat = _put(0x0E8, b"ExportedData\x00")

    # Exported data symbol at rdata+0x170
    data_export_rva = _put(0x170, struct.pack("<I", 0x12345678))

    # 7 export slots (ordinal base = 1):
    # 0: StdcallFn (0x1000)
    # 1: CdeclFn (0x1010)
    # 2: ThiscallFn (0x1020)
    # 3: ThunkedStdcall (0x1030)
    # 4: ordinal-only #5 (0x1050)
    # 5: ForwardedSleep (fwd_rva inside export dir)
    # 6: ExportedData (data_export_rva)
    funcs_rva = _put(
        0x100,
        struct.pack("<7I", 0x1000, 0x1010, 0x1020, 0x1030, 0x1050, fwd_rva, data_export_rva),
    )
    names_rva = _put(0x120, struct.pack("<6I", n_std, n_cde, n_thi, n_thu, n_fwd, n_dat))
    ords_rva = _put(0x140, struct.pack("<6H", 0, 1, 2, 3, 5, 6))

    struct.pack_into(
        "<IIHHIIIIIII",
        rdata,
        0x000,
        0, 0, 0, 0,
        dll_name_rva,
        1,  # ordinal base
        7,  # num_functions
        6,  # num_names
        funcs_rva,
        names_rva,
        ords_rva,
    )

    # Import table at rdata+0x200
    imp_dll_rva = _put(0x260, b"KERNEL32.dll\x00")
    ibn_rva = _put(0x280, struct.pack("<H", 1) + b"ExitProcess\x00")
    oft_rva = rdata_vaddr + 0x2A0
    ft_rva = rdata_vaddr + 0x2C0
    if pe32_plus:
        struct.pack_into("<QQQ", rdata, 0x2A0, ibn_rva, (1 << 63) | 42, 0)
        struct.pack_into("<QQQ", rdata, 0x2C0, ibn_rva, (1 << 63) | 42, 0)
    else:
        struct.pack_into("<III", rdata, 0x2A0, ibn_rva, (1 << 31) | 42, 0)
        struct.pack_into("<III", rdata, 0x2C0, ibn_rva, (1 << 31) | 42, 0)

    struct.pack_into("<IIIII", rdata, 0x200, oft_rva, 0, 0, imp_dll_rva, ft_rva)
    struct.pack_into("<IIIII", rdata, 0x214, 0, 0, 0, 0, 0)

    return _build_pe(
        pe32_plus=pe32_plus,
        is_dll=True,
        sections=[
            (b".text\x00\x00\x00", 0x1000, 0x200, bytes(text), 0x60000020),
            (b".rdata\x00\x00", 0x2000, 0x600, bytes(rdata), 0x40000040),
        ],
        export_dir=(rdata_vaddr + 0x000, 0x168),
        import_dir=(rdata_vaddr + 0x200, 0x28),
    )


def _build_synthetic_exe_x86() -> tuple[bytes, dict[str, int]]:
    """Build a synthetic PE32 EXE with multi-block function, strings, globals, and call chain."""
    image_base = 0x00400000
    text_vaddr = 0x1000
    rdata_vaddr = 0x2000
    data_vaddr = 0x3000

    rdata = bytearray(0x400)
    data = bytearray(0x200)

    def _put_rdata(off: int, raw: bytes) -> int:
        rdata[off : off + len(raw)] = raw
        return image_base + rdata_vaddr + off

    ascii_str_va = _put_rdata(0x000, b"Hello Win2Win\x00")
    utf16_str_va = _put_rdata(0x020, "WideStr".encode("utf-16le") + b"\x00\x00")

    # Import table at rdata+0x100; IAT (FirstThunk) at rdata+0x1A0 -> VA 0x004021A0
    imp_dll_rva = rdata_vaddr + 0x160
    rdata[0x160 : 0x160 + 13] = b"KERNEL32.dll\x00"
    ibn_rva = rdata_vaddr + 0x170
    rdata[0x170 : 0x170 + 14] = struct.pack("<H", 5) + b"ExitProcess\x00"
    oft_rva = rdata_vaddr + 0x180
    ft_rva = rdata_vaddr + 0x1A0
    struct.pack_into("<II", rdata, 0x180, ibn_rva, 0)
    struct.pack_into("<II", rdata, 0x1A0, ibn_rva, 0)
    struct.pack_into("<IIIII", rdata, 0x100, oft_rva, 0, 0, imp_dll_rva, ft_rva)
    struct.pack_into("<IIIII", rdata, 0x114, 0, 0, 0, 0, 0)
    iat_exit_va = image_base + ft_rva

    # Global u32 in .data at 0x00403000
    struct.pack_into("<I", data, 0x00, 0xDEADBEEF)
    global_va = image_base + data_vaddr

    # Layout in .text:
    #   fn_start    = 0x00401000
    #   fn_rec      = 0x00401060  (calls fn_leaf_blk)
    #   fn_blk      = 0x00401080  (calls fn_start -> cycle!)
    #   fn_leaf_blk = 0x004010A0  (leaf ret)
    #   iat_thunk   = 0x004010C0  (jmp dword ptr [iat_exit_va])
    fn_start = image_base + text_vaddr + 0x00
    fn_rec = image_base + text_vaddr + 0x60
    fn_blk = image_base + text_vaddr + 0x80
    fn_leaf_blk = image_base + text_vaddr + 0xA0
    iat_thunk = image_base + text_vaddr + 0xC0

    text = bytearray(b"\xCC" * 0x200)

    def _rel32(from_va: int, to_va: int) -> bytes:
        return struct.pack("<i", to_va - (from_va + 5))

    # Build fn_start at offset 0x00:
    #   push ascii_str_va (5B)
    #   push utf16_str_va (5B)
    #   mov eax, dword ptr [global_va] (5B: A1 <imm32>)
    #   test eax, eax (2B: 85 C0)
    #   jz +7 (2B: 74 07 -> skip call fn_rec + call fn_blk? let's skip just call fn_rec = 5B)
    #   call fn_rec (5B)
    #   call fn_blk (5B)
    #   call iat_thunk (5B)
    #   ret (1B)
    cur = 0x00
    code = bytearray()
    code += b"\x68" + struct.pack("<I", ascii_str_va)
    code += b"\x68" + struct.pack("<I", utf16_str_va)
    code += b"\xA1" + struct.pack("<I", global_va)
    code += b"\x85\xC0"
    code += b"\x74\x05"  # jz over 5-byte call fn_rec
    call1_va = fn_start + len(code)
    code += b"\xE8" + _rel32(call1_va, fn_rec)
    call2_va = fn_start + len(code)
    code += b"\xE8" + _rel32(call2_va, fn_blk)
    call3_va = fn_start + len(code)
    code += b"\xE8" + _rel32(call3_va, iat_thunk)
    code += b"\xC3"
    text[cur : cur + len(code)] = code

    # fn_rec at 0x60: call fn_leaf_blk; ret
    rec_code = b"\xE8" + _rel32(fn_rec, fn_leaf_blk) + b"\xC3"
    text[0x60 : 0x60 + len(rec_code)] = rec_code

    # fn_blk at 0x80: call fn_start; ret (creates a cycle back to root!)
    blk_code = b"\xE8" + _rel32(fn_blk, fn_start) + b"\xC3"
    text[0x80 : 0x80 + len(blk_code)] = blk_code

    # fn_leaf_blk at 0xA0: xor eax, eax; ret
    text[0xA0:0xA3] = b"\x31\xC0\xC3"

    # iat_thunk at 0xC0: jmp dword ptr [iat_exit_va] (FF 25 <imm32>)
    text[0xC0:0xC6] = b"\xFF\x25" + struct.pack("<I", iat_exit_va)

    pe_bytes = _build_pe(
        pe32_plus=False,
        is_dll=False,
        sections=[
            (b".text\x00\x00\x00", text_vaddr, 0x200, bytes(text), 0x60000020),
            (b".rdata\x00\x00", rdata_vaddr, 0x400, bytes(rdata), 0x40000040),
            (b".data\x00\x00\x00", data_vaddr, 0x200, bytes(data), 0xC0000040),
        ],
        import_dir=(rdata_vaddr + 0x100, 0x28),
        image_base=image_base,
    )
    vas = {
        "fn_start": fn_start,
        "fn_rec": fn_rec,
        "fn_blk": fn_blk,
        "fn_leaf_blk": fn_leaf_blk,
        "iat_thunk": iat_thunk,
        "iat_exit_va": iat_exit_va,
        "ascii_str_va": ascii_str_va,
        "utf16_str_va": utf16_str_va,
        "global_va": global_va,
    }
    return pe_bytes, vas


def _build_synthetic_exe_x64() -> tuple[bytes, dict[str, int]]:
    """Build a synthetic PE32+ EXE exercising RIP-relative string & IAT call decoding."""
    image_base = 0x140000000
    text_vaddr = 0x1000
    rdata_vaddr = 0x2000

    rdata = bytearray(0x300)
    rdata[0x00:0x0C] = b"X64RipHello\x00"
    str_va = image_base + rdata_vaddr + 0x00

    imp_dll_rva = rdata_vaddr + 0x160
    rdata[0x160 : 0x160 + 13] = b"KERNEL32.dll\x00"
    ibn_rva = rdata_vaddr + 0x170
    rdata[0x170 : 0x170 + 14] = struct.pack("<H", 1) + b"ExitProcess\x00"
    oft_rva = rdata_vaddr + 0x180
    ft_rva = rdata_vaddr + 0x1A0
    struct.pack_into("<QQ", rdata, 0x180, ibn_rva, 0)
    struct.pack_into("<QQ", rdata, 0x1A0, ibn_rva, 0)
    struct.pack_into("<IIIII", rdata, 0x100, oft_rva, 0, 0, imp_dll_rva, ft_rva)
    struct.pack_into("<IIIII", rdata, 0x114, 0, 0, 0, 0, 0)
    iat_va = image_base + ft_rva

    fn_va = image_base + text_vaddr
    text = bytearray(b"\xCC" * 0x200)
    # lea rax, [rip + disp] (7 bytes: 48 8D 05 <disp32>)
    lea_disp = str_va - (fn_va + 7)
    code = bytearray(b"\x48\x8D\x05" + struct.pack("<i", lea_disp))
    # call qword ptr [rip + disp] (6 bytes: FF 15 <disp32>)
    call_disp = iat_va - (fn_va + len(code) + 6)
    code += b"\xFF\x15" + struct.pack("<i", call_disp)
    code += b"\xC3"
    text[0 : len(code)] = code

    pe_bytes = _build_pe(
        pe32_plus=True,
        is_dll=False,
        sections=[
            (b".text\x00\x00\x00", text_vaddr, 0x200, bytes(text), 0x60000020),
            (b".rdata\x00\x00", rdata_vaddr, 0x300, bytes(rdata), 0x40000040),
        ],
        import_dir=(rdata_vaddr + 0x100, 0x28),
        image_base=image_base,
    )
    return pe_bytes, {"fn_va": fn_va, "str_va": str_va, "iat_va": iat_va}


def _run_win2win(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CLI_PATH), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestNativeInspector(unittest.TestCase):
    """Clean-room unit tests for inspect-exports, inspect-func, and trace-chain."""

    def test_inspect_exports_pe32_dll_conventions_and_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dll_path = Path(td) / "synth32.dll"
            dll_path.write_bytes(_build_synthetic_dll(pe32_plus=False))

            report = native_inspector.inspect_exports(dll_path)
            self.assertEqual(report["schema"], native_inspector.INSPECT_EXPORTS_SCHEMA)
            self.assertEqual(report["arch"], "x86-32")
            self.assertFalse(report["is_pe32_plus"])
            self.assertTrue(report["is_dll"])
            self.assertEqual(report["summary"]["export_count"], 7)
            self.assertEqual(report["summary"]["named_exports"], 6)
            self.assertEqual(report["summary"]["ordinal_only_exports"], 1)
            self.assertEqual(report["summary"]["forwarded_exports"], 1)
            self.assertEqual(report["summary"]["executable_exports"], 5)
            self.assertEqual(report["summary"]["import_dll_count"], 1)
            self.assertEqual(report["summary"]["import_symbol_count"], 2)

            by_ord = {e["ordinal"]: e for e in report["exports"]}
            self.assertEqual(by_ord[1]["calling_convention"], "__stdcall")
            self.assertEqual(by_ord[1]["ret_bytes"], 8)
            self.assertEqual(by_ord[2]["calling_convention"], "__cdecl")
            self.assertEqual(by_ord[2]["ret_bytes"], 0)
            self.assertEqual(by_ord[3]["calling_convention"], "__thiscall")
            self.assertEqual(by_ord[3]["ret_bytes"], 4)
            # Thunked export followed 1 hop to ret 12
            self.assertEqual(by_ord[4]["calling_convention"], "__stdcall")
            self.assertEqual(by_ord[4]["ret_bytes"], 12)
            # Ordinal-only export
            self.assertIsNone(by_ord[5]["name"])
            self.assertEqual(by_ord[5]["calling_convention"], "__cdecl")
            self.assertEqual(by_ord[5]["ret_bytes"], 0)
            # Forwarder
            self.assertEqual(by_ord[6]["forwarder"], "KERNEL32.Sleep")
            self.assertEqual(by_ord[6]["calling_convention"], "forwarded")
            # Non-executable data export
            self.assertEqual(by_ord[7]["calling_convention"], "data")
            self.assertFalse(by_ord[7]["is_executable"])

            # CLI delegation via win2win.py (--json and human)
            proc_json = _run_win2win("inspect-exports", str(dll_path), "--json")
            self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)
            cli_payload = json.loads(proc_json.stdout)
            self.assertEqual(cli_payload["summary"]["export_count"], 7)

            proc_human = _run_win2win("inspect-exports", str(dll_path))
            self.assertEqual(proc_human.returncode, 0, msg=proc_human.stderr)
            self.assertIn("KERNEL32.Sleep", proc_human.stdout)
            self.assertIn("ret 12", proc_human.stdout)

    def test_inspect_exports_pe32_plus_x64_dll(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dll_path = Path(td) / "synth64.dll"
            dll_path.write_bytes(_build_synthetic_dll(pe32_plus=True))

            report = native_inspector.inspect_exports(dll_path)
            self.assertEqual(report["arch"], "x64-AMD64")
            self.assertTrue(report["is_pe32_plus"])
            self.assertEqual(report["summary"]["export_count"], 7)
            by_ord = {e["ordinal"]: e for e in report["exports"]}
            self.assertEqual(by_ord[1]["calling_convention"], "x64-fastcall")
            self.assertEqual(by_ord[1]["ret_bytes"], 0)
            self.assertEqual(by_ord[6]["forwarder"], "KERNEL32.Sleep")

    def test_inspect_func_pe32_strings_globals_recovery_and_ghidra_cache(self) -> None:
        pe_bytes, vas = _build_synthetic_exe_x86()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe_path = root / "synth.exe"
            exe_path.write_bytes(pe_bytes)

            # Synthetic profile recovering fn_rec
            profiles_dir = root / "profiles"
            prof = profiles_dir / "demo_subsys"
            prof.mkdir(parents=True)
            (prof / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "demo_subsys",
                        "regions": {
                            "recovered_helper": {
                                "start": f"0x{vas['fn_rec']:08x}",
                                "end": f"0x{vas['fn_rec'] + 0x10:08x}",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Synthetic program_db.sqlite recovering fn_start
            db_path = root / "program_db.sqlite"
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE functions (va TEXT, profile TEXT, name TEXT, end_va TEXT)"
            )
            conn.execute(
                "INSERT INTO functions VALUES (?, ?, ?, ?)",
                (
                    f"0x{vas['fn_start']:08x}",
                    "db_profile",
                    "entry_fn",
                    f"0x{vas['fn_start'] + 0x40:08x}",
                ),
            )
            conn.commit()
            conn.close()

            # Synthetic Ghidra cache JSON
            ghidra_cache = root / "ghidra_cache.json"
            ghidra_cache.write_text(
                json.dumps(
                    {
                        "schema": "win2win.ghidra-decomp-cache.v1",
                        "functions": {
                            f"0x{vas['fn_start']:08x}": {
                                "va": f"0x{vas['fn_start']:08x}",
                                "status": "ok",
                                "name": "FUN_00401000",
                                "decompiled_c": "void FUN_00401000(void) { return; }",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            report = native_inspector.inspect_func(
                exe_path,
                vas["fn_start"],
                profiles_dir=profiles_dir,
                program_db=db_path,
                ghidra_cache=ghidra_cache,
            )
            self.assertEqual(report["schema"], native_inspector.INSPECT_FUNC_SCHEMA)
            self.assertEqual(report["section"]["name"], ".text")
            self.assertGreater(report["estimated_size"], 20)
            self.assertGreaterEqual(report["basic_block_count"], 2)

            # Strings & globals
            str_vals = {s["value"]: s["encoding"] for s in report["referenced_strings"]}
            self.assertEqual(str_vals.get("Hello Win2Win"), "ascii")
            self.assertEqual(str_vals.get("WideStr"), "utf-16le")
            glob_vals = {g["va"]: g["u32_value"] for g in report["referenced_globals"]}
            self.assertEqual(glob_vals.get(f"0x{vas['global_va']:08x}"), "0xdeadbeef")

            # Direct calls & IAT calls
            call_status = {c["va"]: (c["status"], c["detail"]) for c in report["direct_calls"]}
            self.assertEqual(call_status[f"0x{vas['fn_rec']:08x}"], ("RECOVERED", "demo_subsys"))
            self.assertEqual(call_status[f"0x{vas['fn_blk']:08x}"], ("UNRECOVERED", None))
            iat_syms = [c["symbol"] for c in report["iat_calls"]]
            self.assertIn("KERNEL32.dll!ExitProcess", iat_syms)

            # Recovery via program_db.sqlite + Ghidra cache hit
            self.assertTrue(report["recovery"]["recovered"])
            self.assertEqual(report["recovery"]["primary_profile"], "db_profile")
            self.assertTrue(report["ghidra_cache"]["found"])
            self.assertIn("FUN_00401000", report["ghidra_cache"]["decompiled_c"])

            # CLI delegation via win2win.py
            proc = _run_win2win(
                "inspect-func",
                str(exe_path),
                f"0x{vas['fn_start']:08x}",
                "--profiles-dir",
                str(profiles_dir),
                "--ghidra-cache",
                str(ghidra_cache),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("Hello Win2Win", proc.stdout)
            self.assertIn("FUN_00401000", proc.stdout)

    def test_inspect_func_pe32_plus_rip_relative_refs(self) -> None:
        pe_bytes, vas = _build_synthetic_exe_x64()
        with tempfile.TemporaryDirectory() as td:
            exe_path = Path(td) / "synth64.exe"
            exe_path.write_bytes(pe_bytes)

            report = native_inspector.inspect_func(
                exe_path, vas["fn_va"], profiles_dir=Path(td) / "no_profiles"
            )
            self.assertEqual(report["arch"], "x64-AMD64")
            str_vals = [s["value"] for s in report["referenced_strings"]]
            self.assertIn("X64RipHello", str_vals)
            iat_syms = [c["symbol"] for c in report["iat_calls"]]
            self.assertIn("KERNEL32.dll!ExitProcess", iat_syms)

    def test_trace_chain_depth_cycle_and_counts(self) -> None:
        pe_bytes, vas = _build_synthetic_exe_x86()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe_path = root / "synth.exe"
            exe_path.write_bytes(pe_bytes)

            profiles_dir = root / "profiles"
            prof = profiles_dir / "demo_subsys"
            prof.mkdir(parents=True)
            (prof / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "win2win.reconstruction-profile.v1",
                        "name": "demo_subsys",
                        "regions": {
                            "recovered_helper": {
                                "start": f"0x{vas['fn_rec']:08x}",
                                "end": f"0x{vas['fn_rec'] + 0x10:08x}",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Depth 1: start (blocker) -> fn_rec (recovered), fn_blk (blocker), iat_thunk (IAT)
            rep1 = native_inspector.trace_chain(
                exe_path, vas["fn_start"], depth=1, profiles_dir=profiles_dir
            )
            self.assertEqual(rep1["schema"], native_inspector.TRACE_CHAIN_SCHEMA)
            self.assertEqual(rep1["summary"]["total_reachable"], 4)
            self.assertEqual(rep1["summary"]["recovered"], 1)
            self.assertEqual(rep1["summary"]["iat"], 1)
            self.assertEqual(rep1["summary"]["blockers"], 2)

            # Depth 3: also reaches fn_leaf_blk (blocker) and detects cycle fn_blk -> fn_start
            rep3 = native_inspector.trace_chain(
                exe_path, vas["fn_start"], depth=3, profiles_dir=profiles_dir
            )
            self.assertEqual(rep3["summary"]["total_reachable"], 5)
            self.assertEqual(rep3["summary"]["recovered"], 1)
            self.assertEqual(rep3["summary"]["iat"], 1)
            self.assertEqual(rep3["summary"]["blockers"], 3)
            self.assertIn(f"0x{vas['fn_leaf_blk']:08x}", rep3["summary"]["blocker_vas"])

            # Verify CLI human & JSON output via win2win.py
            proc_human = _run_win2win(
                "trace-chain",
                str(exe_path),
                f"0x{vas['fn_start']:08x}",
                "--depth",
                "3",
                "--profiles-dir",
                str(profiles_dir),
            )
            self.assertEqual(proc_human.returncode, 0, msg=proc_human.stderr)
            self.assertIn("RECOVERED (demo_subsys)", proc_human.stdout)
            self.assertIn("IAT (KERNEL32.dll!ExitProcess)", proc_human.stdout)
            self.assertIn("UNRECOVERED_BLOCKER", proc_human.stdout)
            self.assertIn("[cycle]", proc_human.stdout)

            proc_json = _run_win2win(
                "trace-chain",
                str(exe_path),
                f"0x{vas['fn_start']:08x}",
                "--depth",
                "3",
                "--profiles-dir",
                str(profiles_dir),
                "--json",
            )
            self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)
            payload = json.loads(proc_json.stdout)
            self.assertEqual(payload["summary"]["blockers"], 3)

    def test_error_handling_bad_va_and_unmapped_va(self) -> None:
        pe_bytes, _vas = _build_synthetic_exe_x86()
        with tempfile.TemporaryDirectory() as td:
            exe_path = Path(td) / "synth.exe"
            exe_path.write_bytes(pe_bytes)

            bad_va = _run_win2win("inspect-func", str(exe_path), "not_a_va")
            self.assertEqual(bad_va.returncode, 2)

            unmapped = _run_win2win("inspect-func", str(exe_path), "0x99990000")
            self.assertEqual(unmapped.returncode, 2)

            missing = _run_win2win("inspect-exports", str(Path(td) / "missing.dll"))
            self.assertEqual(missing.returncode, 2)


if __name__ == "__main__":
    unittest.main()
