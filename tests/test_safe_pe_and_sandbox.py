"""CI-portable unit, adversarial fuzz, and live-sandbox tests for
tools/source-reconstruction/safe_pe_parser.py and sandbox_runner.py.

Does NOT require BFBC2Game.exe or any external game files.
"""

from __future__ import annotations

import ctypes
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import safe_pe_parser  # noqa: E402
from safe_pe_parser import SafePE, SafePEError, SafePELimits  # noqa: E402
import sandbox_runner  # noqa: E402


# ---------------------------------------------------------------------------
# Synthetic PE32 / PE32+ builder helpers (pure Python, zero external deps)
# ---------------------------------------------------------------------------

def _build_minimal_pe(
    *,
    pe32_plus: bool = False,
    sections: list[tuple[bytes, int, int, bytes, int]] | None = None,
    export_dir: tuple[int, int] = (0, 0),
    import_dir: tuple[int, int] = (0, 0),
    image_base: int | None = None,
    e_lfanew: int = 0x80,
) -> bytearray:
    """Build a valid minimal PE32 or PE32+ image in memory.

    Each entry in ``sections`` is ``(name8, vaddr, vsize, raw_bytes, chars)``.
    """
    if sections is None:
        sections = [
            (b".text\x00\x00\x00", 0x1000, 0x200, b"\xC3" + b"\x00" * 0x1FF, 0x60000020),
        ]

    opt_size = 240 if pe32_plus else 224
    headers_raw_end = e_lfanew + 4 + 20 + opt_size + len(sections) * 40
    size_of_headers = ((headers_raw_end + 0x1FF) // 0x200) * 0x200

    # Place section raw payloads sequentially after headers
    file_cursor = size_of_headers
    sec_entries: list[tuple[bytes, int, int, int, int, int]] = []
    sec_payloads: list[tuple[int, bytes]] = []
    max_v_end = 0x1000
    for name8, vaddr, vsize, raw_bytes, chars in sections:
        padded_len = ((len(raw_bytes) + 0x1FF) // 0x200) * 0x200 if raw_bytes else 0
        raw_padded = raw_bytes.ljust(padded_len, b"\x00")
        raw_ptr = file_cursor if padded_len > 0 else 0
        file_cursor += padded_len
        sec_entries.append((name8[:8].ljust(8, b"\x00"), vsize, vaddr, padded_len, raw_ptr, chars))
        if padded_len > 0:
            sec_payloads.append((raw_ptr, raw_padded))
        span = max(vsize, padded_len)
        max_v_end = max(max_v_end, vaddr + span)

    size_of_image = ((max_v_end + 0xFFF) // 0x1000) * 0x1000
    buf = bytearray(file_cursor)

    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature + COFF header
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    machine = 0x8664 if pe32_plus else 0x014C
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        len(sec_entries),
        0x60000000,  # TimeDateStamp
        0,
        0,
        opt_size,
        0x0102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE
    )

    # Optional Header
    opt_off = e_lfanew + 24
    if not pe32_plus:
        base = 0x00400000 if image_base is None else image_base
        struct.pack_into("<H", buf, opt_off, 0x10B)
        struct.pack_into("<IIIIII", buf, opt_off + 16, 0x1000, 0x1000, 0x2000, base, 0x1000, 0x200)
        struct.pack_into("<IIIHH", buf, opt_off + 56, size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<I", buf, opt_off + 92, 16)
        dd_off = opt_off + 96
    else:
        base = 0x140000000 if image_base is None else image_base
        struct.pack_into("<H", buf, opt_off, 0x20B)
        struct.pack_into("<IIQII", buf, opt_off + 16, 0x1000, 0x1000, base, 0x1000, 0x200)
        struct.pack_into("<IIIHH", buf, opt_off + 56, size_of_image, size_of_headers, 0, 3, 0)
        struct.pack_into("<I", buf, opt_off + 108, 16)
        dd_off = opt_off + 112

    struct.pack_into("<II", buf, dd_off + 0 * 8, export_dir[0], export_dir[1])
    struct.pack_into("<II", buf, dd_off + 1 * 8, import_dir[0], import_dir[1])

    # Section table
    sec_off = opt_off + opt_size
    for idx, (name8, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate(sec_entries):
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
            chars,
        )

    for raw_ptr, payload in sec_payloads:
        buf[raw_ptr : raw_ptr + len(payload)] = payload

    return buf


def _build_rich_pe(*, pe32_plus: bool) -> tuple[bytes, int]:
    """Build a valid PE32 or PE32+ containing Imports, Exports, and MSVC RTTI.

    Returns ``(pe_bytes, rtti_locator_rva)``.
    """
    rdata_vaddr = 0x2000
    image_base = 0x140000000 if pe32_plus else 0x00400000
    rdata = bytearray(0x800)

    def _put_bytes(off: int, data: bytes) -> int:
        rdata[off : off + len(data)] = data
        return rdata_vaddr + off

    # --- Import Table at rdata + 0x000 ---
    dll_name_rva = _put_bytes(0x060, b"KERNEL32.dll\x00")
    ibn_rva = _put_bytes(0x080, struct.pack("<H", 7) + b"ExitProcess\x00")
    thunk_off = 0x0A0
    thunk_rva = rdata_vaddr + thunk_off
    if pe32_plus:
        struct.pack_into("<QQQ", rdata, thunk_off, ibn_rva, (1 << 63) | 42, 0)
    else:
        struct.pack_into("<III", rdata, thunk_off, ibn_rva, (1 << 31) | 42, 0)

    # IMAGE_IMPORT_DESCRIPTOR (20 bytes) + 20-byte zero terminator
    struct.pack_into("<IIIII", rdata, 0x000, thunk_rva, 0, 0, dll_name_rva, thunk_rva)
    import_dir = (rdata_vaddr + 0x000, 40)

    # --- Export Table at rdata + 0x100 ---
    exp_dir_off = 0x100
    exp_dir_rva = rdata_vaddr + exp_dir_off
    exp_dll_rva = _put_bytes(0x130, b"synth_test.dll\x00")
    exp_fn1_name_rva = _put_bytes(0x148, b"AddNumbers\x00")
    exp_fn2_name_rva = _put_bytes(0x158, b"FwdSleep\x00")
    exp_fwd_str_rva = _put_bytes(0x168, b"KERNEL32.Sleep\x00")

    funcs_rva = _put_bytes(0x180, struct.pack("<II", 0x1000, exp_fwd_str_rva))
    names_rva = _put_bytes(0x190, struct.pack("<II", exp_fn1_name_rva, exp_fn2_name_rva))
    ords_rva = _put_bytes(0x1A0, struct.pack("<HH", 0, 1))

    struct.pack_into(
        "<IIHHIIIIIII",
        rdata,
        exp_dir_off,
        0,
        0,
        0,
        0,
        exp_dll_rva,
        1,  # ordinal base
        2,  # num functions
        2,  # num names
        funcs_rva,
        names_rva,
        ords_rva,
    )
    export_dir = (exp_dir_rva, 0xC0)

    # --- MSVC RTTI at rdata + 0x300 ---
    def _ptr(rva: int) -> int:
        return rva if pe32_plus else (image_base + rva)

    td_hdr = 16 if pe32_plus else 8
    td_child_rva = rdata_vaddr + 0x300
    rdata[0x300 + td_hdr : 0x300 + td_hdr + 11] = b".?AVChild@@"
    rdata[0x300 + td_hdr + 11] = 0

    td_base_rva = rdata_vaddr + 0x340
    rdata[0x340 + td_hdr : 0x340 + td_hdr + 10] = b".?AVBase@@"
    rdata[0x340 + td_hdr + 10] = 0

    # BaseClassDescriptor for Base at +0x380 (24 bytes, no BCD_HASPCHD)
    bcd_base_rva = rdata_vaddr + 0x380
    struct.pack_into("<IIiiiI", rdata, 0x380, _ptr(td_base_rva), 0, 0, -1, 0, 0)

    # BaseClassArray at +0x3B0
    bca_rva = rdata_vaddr + 0x3B0
    struct.pack_into("<I", rdata, 0x3B0, _ptr(bcd_base_rva))

    # ClassHierarchyDescriptor at +0x3C0
    chd_rva = rdata_vaddr + 0x3C0
    struct.pack_into("<IIII", rdata, 0x3C0, 0, 0, 1, _ptr(bca_rva))

    # CompleteObjectLocator at +0x3E0
    loc_rva = rdata_vaddr + 0x3E0
    if pe32_plus:
        struct.pack_into("<IIIIII", rdata, 0x3E0, 1, 0, 0, _ptr(td_child_rva), _ptr(chd_rva), loc_rva)
    else:
        struct.pack_into("<IIIII", rdata, 0x3E0, 0, 0, 0, _ptr(td_child_rva), _ptr(chd_rva))

    pe_buf = _build_minimal_pe(
        pe32_plus=pe32_plus,
        sections=[
            (b".text\x00\x00\x00", 0x1000, 0x200, b"\xC3" + b"\x00" * 0x1FF, 0x60000020),
            (b".rdata\x00\x00", rdata_vaddr, len(rdata), bytes(rdata), 0x40000040),
        ],
        export_dir=export_dir,
        import_dir=import_dir,
        image_base=image_base,
    )
    return bytes(pe_buf), loc_rva


# ---------------------------------------------------------------------------
# Test Suite 1: Hardened SafePE Adversarial Fuzz & Round-Trip Tests
# ---------------------------------------------------------------------------

class TestSafePEFuzzAndRoundTrip(unittest.TestCase):
    def _assert_safe_error_fast(self, fn, *args, **kwargs) -> SafePEError:
        t0 = time.perf_counter()
        with self.assertRaises(SafePEError) as ctx:
            fn(*args, **kwargs)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 10.0, f"Malformed PE took {elapsed_ms:.2f}ms (expected <10ms)")
        return ctx.exception

    def test_fuzz_01_empty_file(self) -> None:
        self._assert_safe_error_fast(SafePE, b"")

    def test_fuzz_02_truncated_dos_header(self) -> None:
        self._assert_safe_error_fast(SafePE, b"MZ" + b"\x00" * 16)

    def test_fuzz_03_invalid_dos_signature(self) -> None:
        self._assert_safe_error_fast(SafePE, b"NO" + b"\x00" * 256)

    def test_fuzz_04_oob_and_negative_e_lfanew(self) -> None:
        buf = bytearray(256)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x7FFFFFF0)
        self._assert_safe_error_fast(SafePE, bytes(buf))

        struct.pack_into("<i", buf, 0x3C, -64)
        self._assert_safe_error_fast(SafePE, bytes(buf))

    def test_fuzz_05_corrupt_pe_signature(self) -> None:
        buf = _build_minimal_pe()
        buf[0x80:0x84] = b"PE\x00\x01"
        self._assert_safe_error_fast(SafePE, bytes(buf))

    def test_fuzz_06_excessive_number_of_sections_65535(self) -> None:
        buf = _build_minimal_pe()
        struct.pack_into("<H", buf, 0x80 + 4 + 2, 65535)
        self._assert_safe_error_fast(SafePE, bytes(buf))

    def test_fuzz_07_virtual_address_plus_size_integer_overflow(self) -> None:
        buf = _build_minimal_pe()
        sec_off = 0x80 + 24 + 224
        # VirtualSize = 0x2000, VirtualAddress = 0xFFFFF000 -> sum > 0xFFFFFFFF
        struct.pack_into("<II", buf, sec_off + 8, 0x2000, 0xFFFFF000)
        self._assert_safe_error_fast(SafePE, bytes(buf))

    def test_fuzz_08_oob_raw_pointer_plus_size(self) -> None:
        buf = _build_minimal_pe()
        sec_off = 0x80 + 24 + 224
        # SizeOfRawData = 0x1000, PointerToRawData = len(buf) - 0x100
        struct.pack_into("<II", buf, sec_off + 16, 0x1000, len(buf) - 0x100)
        self._assert_safe_error_fast(SafePE, bytes(buf))

    def test_fuzz_09_overlapping_section_virtual_ranges(self) -> None:
        buf = _build_minimal_pe(
            sections=[
                (b".secA\x00\x00\x00", 0x1000, 0x2000, b"\x00" * 0x200, 0x60000020),
                (b".secB\x00\x00\x00", 0x2000, 0x1000, b"\x00" * 0x200, 0x40000040),
            ]
        )
        self._assert_safe_error_fast(SafePE, bytes(buf))

    def test_fuzz_10_bad_optional_header_magic_and_size(self) -> None:
        buf = _build_minimal_pe()
        struct.pack_into("<H", buf, 0x80 + 24, 0x9999)
        self._assert_safe_error_fast(SafePE, bytes(buf))

        buf2 = _build_minimal_pe()
        struct.pack_into("<H", buf2, 0x80 + 4 + 16, 4)  # SizeOfOptionalHeader too small
        self._assert_safe_error_fast(SafePE, bytes(buf2))

    def test_fuzz_11_unterminated_import_string(self) -> None:
        rdata = bytearray(b"A" * 0x400)  # No NUL bytes anywhere in section!
        rdata_vaddr = 0x2000
        # Descriptor points DLL name to rdata + 0x100 (all 'A', never NUL-terminated)
        struct.pack_into("<IIIII", rdata, 0x000, 0, 0, 0, rdata_vaddr + 0x100, 0)
        buf = _build_minimal_pe(
            sections=[
                (b".text\x00\x00\x00", 0x1000, 0x200, b"\xC3" + b"\x00" * 0x1FF, 0x60000020),
                (b".rdata\x00\x00", rdata_vaddr, len(rdata), bytes(rdata), 0x40000040),
            ],
            import_dir=(rdata_vaddr, 40),
        )
        pe = SafePE(bytes(buf), limits=SafePELimits(max_string_len=128))
        self._assert_safe_error_fast(pe.parse_imports)

    def test_fuzz_12_cyclic_rtti_and_depth_overflow(self) -> None:
        rdata_vaddr = 0x2000
        base = 0x00400000
        rdata = bytearray(0x600)

        # TypeDescriptor at +0x000
        td_va = base + rdata_vaddr + 0x000
        rdata[0x008 : 0x008 + 11] = b".?AVCycle@@"

        # Two CHDs that reference each other via BCD_HASPCHD (0x40): CHD_A -> BCD_A -> CHD_B -> BCD_B -> CHD_A
        chd_a_va = base + rdata_vaddr + 0x100
        chd_b_va = base + rdata_vaddr + 0x120
        bca_a_va = base + rdata_vaddr + 0x140
        bca_b_va = base + rdata_vaddr + 0x150
        bcd_a_va = base + rdata_vaddr + 0x160
        bcd_b_va = base + rdata_vaddr + 0x190

        struct.pack_into("<IIII", rdata, 0x100, 0, 0, 1, bca_a_va)
        struct.pack_into("<IIII", rdata, 0x120, 0, 0, 1, bca_b_va)
        struct.pack_into("<I", rdata, 0x140, bcd_a_va)
        struct.pack_into("<I", rdata, 0x150, bcd_b_va)
        struct.pack_into("<IIiiiII", rdata, 0x160, td_va, 1, 0, -1, 0, 0x40, chd_b_va)
        struct.pack_into("<IIiiiII", rdata, 0x190, td_va, 1, 0, -1, 0, 0x40, chd_a_va)

        loc_rva = rdata_vaddr + 0x200
        struct.pack_into("<IIIII", rdata, 0x200, 0, 0, 0, td_va, chd_a_va)

        buf = _build_minimal_pe(
            sections=[
                (b".text\x00\x00\x00", 0x1000, 0x200, b"\xC3" + b"\x00" * 0x1FF, 0x60000020),
                (b".rdata\x00\x00", rdata_vaddr, len(rdata), bytes(rdata), 0x40000040),
            ]
        )
        pe = SafePE(bytes(buf))
        err = self._assert_safe_error_fast(pe.parse_rtti_locator, loc_rva)
        self.assertIn("Cyclic", str(err))

    def test_valid_pe32_round_trip(self) -> None:
        pe_bytes, loc_rva = _build_rich_pe(pe32_plus=False)
        pe = SafePE(pe_bytes)
        self.assertFalse(pe.is_pe32_plus)
        self.assertEqual(pe.magic, safe_pe_parser.PE32_MAGIC)
        self.assertEqual(len(pe.sections), 2)
        self.assertIsNotNone(pe.rva_to_offset(0x1000))
        self.assertIsNone(pe.rva_to_offset(0x999999))

        imports = pe.parse_imports()
        self.assertEqual(len(imports), 1)
        self.assertEqual(imports[0].dll_name, "KERNEL32.dll")
        self.assertEqual(imports[0].symbols[0].name, "ExitProcess")
        self.assertEqual(imports[0].symbols[1].ordinal, 42)

        exports = pe.parse_exports()
        self.assertIsNotNone(exports)
        assert exports is not None
        self.assertEqual(exports.dll_name, "synth_test.dll")
        self.assertEqual(exports.symbols[0].name, "AddNumbers")
        self.assertEqual(exports.symbols[1].forwarder, "KERNEL32.Sleep")

        loc = pe.parse_rtti_locator(loc_rva)
        self.assertEqual(loc.type_name, ".?AVChild@@")
        self.assertEqual(len(loc.base_classes), 1)
        self.assertEqual(loc.base_classes[0].type_name, ".?AVBase@@")

        scanned = pe.scan_rtti()
        self.assertEqual(len(scanned), 1)
        self.assertEqual(scanned[0].rva, loc_rva)

    def test_valid_pe32_plus_round_trip(self) -> None:
        pe_bytes, loc_rva = _build_rich_pe(pe32_plus=True)
        pe = SafePE(pe_bytes)
        self.assertTrue(pe.is_pe32_plus)
        self.assertEqual(pe.magic, safe_pe_parser.PE32PLUS_MAGIC)
        self.assertEqual(pe.image_base, 0x140000000)

        imports = pe.parse_imports()
        self.assertEqual(len(imports), 1)
        self.assertEqual(imports[0].symbols[0].name, "ExitProcess")
        self.assertEqual(imports[0].symbols[1].ordinal, 42)

        exports = pe.parse_exports()
        self.assertIsNotNone(exports)
        assert exports is not None
        self.assertEqual(len(exports.symbols), 2)

        loc = pe.parse_rtti_locator(loc_rva)
        self.assertEqual(loc.signature, 1)
        self.assertEqual(loc.type_name, ".?AVChild@@")
        self.assertEqual(loc.base_classes[0].type_name, ".?AVBase@@")

        scanned = pe.scan_rtti()
        self.assertEqual(len(scanned), 1)
        self.assertEqual(scanned[0].rva, loc_rva)


# ---------------------------------------------------------------------------
# Test Suite 2: Live Windows Low-Integrity + Job Object Sandbox Tests
# ---------------------------------------------------------------------------

def _is_pid_alive_win32(pid: int) -> bool:
    SYNCHRONIZE = 0x00100000
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int

    h = k32.OpenProcess(SYNCHRONIZE, False, pid)
    if not h:
        return False
    try:
        # WAIT_TIMEOUT (0x102) means process is still running
        return k32.WaitForSingleObject(h, 0) == 0x00000102
    finally:
        k32.CloseHandle(h)


@unittest.skipUnless(sys.platform == "win32", "Windows-only sandbox tests")
class TestLiveWindowsSandbox(unittest.TestCase):
    def test_sandbox_executes_command_and_captures_stdout(self) -> None:
        receipt = sandbox_runner.run_sandboxed(
            [sys.executable, "-B", "-c", "print('SANDBOX_OK')"],
            timeout_sec=10.0,
        )
        self.assertEqual(receipt["schema"], sandbox_runner.RECEIPT_SCHEMA)
        self.assertTrue(receipt["job_enforced"])
        self.assertFalse(receipt["timed_out"])
        self.assertEqual(receipt["exit_code"], 0)
        self.assertIn("SANDBOX_OK", receipt["stdout_preview"])
        self.assertIn(receipt["integrity_level"], ("low", "medium_fallback"))

    def test_sandbox_enforces_timeout_and_kills_descendants(self) -> None:
        # Child spawns a sleeping grandchild, prints its PID, then sleeps 30s.
        script = (
            "import subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)']); "
            "print(f'GRANDCHILD_PID={p.pid}', flush=True); "
            "time.sleep(30)"
        )
        receipt = sandbox_runner.run_sandboxed(
            [sys.executable, "-B", "-c", script],
            timeout_sec=1.0,
        )
        self.assertTrue(receipt["job_enforced"])
        self.assertTrue(receipt["timed_out"])
        self.assertLess(receipt["elapsed_ms"], 5000.0)

        # Verify zero leaked grandchild processes!
        for line in receipt["stdout_preview"].splitlines():
            if line.startswith("GRANDCHILD_PID="):
                gc_pid = int(line.split("=", 1)[1].strip())
                self.assertFalse(
                    _is_pid_alive_win32(gc_pid),
                    f"Grandchild PID {gc_pid} leaked after Job Object termination!",
                )

    def test_sandbox_caps_output_without_deadlock(self) -> None:
        receipt = sandbox_runner.run_sandboxed(
            [sys.executable, "-B", "-c", "print('X' * 20000)"],
            timeout_sec=10.0,
            max_output_bytes=1024,
        )
        self.assertTrue(receipt["job_enforced"])
        self.assertFalse(receipt["timed_out"])
        self.assertEqual(receipt["exit_code"], 0)
        self.assertTrue(receipt["stdout_truncated"])
        self.assertGreaterEqual(receipt["stdout_bytes"], 20000)

    def test_sandbox_cli_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "receipt.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOLS_DIR / "sandbox_runner.py"),
                    "--timeout-sec",
                    "10",
                    "--json-out",
                    str(out_json),
                    "--",
                    sys.executable,
                    "-B",
                    "-c",
                    "print('CLI_SANDBOX_OK')",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], sandbox_runner.RECEIPT_SCHEMA)
            self.assertTrue(data["job_enforced"])
            self.assertIn("CLI_SANDBOX_OK", data["stdout_preview"])


if __name__ == "__main__":
    unittest.main()
