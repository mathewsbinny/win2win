"""Clean-room unit tests for `win2win_common` and `bfbc2_hybrid_common`."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
RECON_ROOT = REPO_ROOT / "tools" / "source-reconstruction"
HYBRID_ROOT = RECON_ROOT / "hybrid_loader"

for _p in (str(RECON_ROOT), str(HYBRID_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import win2win_common as w2w  # noqa: E402
import bfbc2_hybrid_common as hybrid_common  # noqa: E402
import verify_bfbc2_hybrid_dll  # noqa: E402
import verify_hybrid_end_to_end  # noqa: E402


def _build_synthetic_pe(
    *,
    is_pe32_plus: bool,
    is_dll: bool = False,
    image_base: int = 0x00400000,
    dll_characteristics: int = 0,
    num_sections: int = 1,
    magic_override: int | None = None,
) -> bytes:
    """Build a minimal, bounds-valid synthetic PE32 or PE32+ image for unit tests."""
    e_lfanew = 0x80
    dos_header = bytearray(e_lfanew)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, e_lfanew)

    machine = w2w.PE_MACHINE_AMD64 if is_pe32_plus else w2w.PE_MACHINE_I386
    opt_size = 0xF0 if is_pe32_plus else 0xE0
    characteristics = 0x0002 | (w2w.IMAGE_FILE_DLL if is_dll else 0)

    coff = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        machine,
        num_sections,
        0,
        0,
        0,
        opt_size,
        characteristics,
    )

    opt = bytearray(opt_size)
    magic = magic_override if magic_override is not None else (
        w2w.PE32_PLUS_MAGIC if is_pe32_plus else w2w.PE32_MAGIC
    )
    struct.pack_into("<H", opt, 0, magic)
    if is_pe32_plus:
        struct.pack_into("<Q", opt, 24, image_base)
    else:
        struct.pack_into("<I", opt, 28, image_base)
    struct.pack_into("<H", opt, 70, dll_characteristics)

    sections = bytes(num_sections * 40)
    return bytes(dos_header) + coff + bytes(opt) + sections


class TestSha256Helpers(unittest.TestCase):
    def test_sha256_bytes_known_vectors(self) -> None:
        self.assertEqual(
            w2w.sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            w2w.sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            w2w.sha256_bytes(bytearray(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_sha256_bytes_rejects_non_bytes(self) -> None:
        with self.assertRaises(TypeError):
            w2w.sha256_bytes("not-bytes")  # type: ignore[arg-type]

    def test_sha256_file_chunked_streaming(self) -> None:
        # > 2 MiB to exercise multiple streaming chunks
        payload = (b"win2win-stream-check!" * 120_000)
        expected = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory(prefix="w2w_sha_") as tmpdir:
            p = Path(tmpdir) / "blob.bin"
            p.write_bytes(payload)
            self.assertEqual(w2w.sha256_file(p), expected)

    def test_sha256_file_missing_raises(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_sha_miss_") as tmpdir:
            with self.assertRaises(FileNotFoundError):
                w2w.sha256_file(Path(tmpdir) / "does_not_exist.bin")


class TestToolchainDiscovery(unittest.TestCase):
    def test_find_vcvars_x86_and_x64(self) -> None:
        w2w.find_vcvars.cache_clear()
        v86 = w2w.find_vcvars("x86")
        v64 = w2w.find_vcvars("x64")
        if v86 is not None:
            self.assertIsInstance(v86, Path)
            self.assertTrue(v86.is_file())
            self.assertEqual(v86.name.lower(), "vcvars32.bat")
        if v64 is not None:
            self.assertIsInstance(v64, Path)
            self.assertTrue(v64.is_file())
            self.assertEqual(v64.name.lower(), "vcvars64.bat")

        # Repeat calls must hit the LRU cache.
        before_hits = w2w.find_vcvars.cache_info().hits
        self.assertEqual(w2w.find_vcvars("x86"), v86)
        self.assertEqual(w2w.find_vcvars("x64"), v64)
        self.assertEqual(w2w.find_vcvars.cache_info().hits, before_hits + 2)

    def test_find_vcvars_invalid_arch_raises(self) -> None:
        with self.assertRaises(ValueError):
            w2w.find_vcvars("arm64")  # type: ignore[arg-type]

    def test_find_clang_and_lld_link_cached(self) -> None:
        w2w.find_clang.cache_clear()
        w2w.find_lld_link.cache_clear()
        clang = w2w.find_clang()
        lld = w2w.find_lld_link()
        if clang is not None:
            self.assertIsInstance(clang, Path)
            self.assertTrue(clang.is_file())
            self.assertIn("clang", clang.name.lower())
        if lld is not None:
            self.assertIsInstance(lld, Path)
            self.assertTrue(lld.is_file())
            self.assertIn("lld-link", lld.name.lower())

        self.assertEqual(w2w.find_clang(), clang)
        self.assertGreaterEqual(w2w.find_clang.cache_info().hits, 1)
        self.assertEqual(w2w.find_lld_link(), lld)
        self.assertGreaterEqual(w2w.find_lld_link.cache_info().hits, 1)


class TestRunSubprocessSafe(unittest.TestCase):
    def test_basic_execution_and_capture(self) -> None:
        res = w2w.run_subprocess_safe(
            [sys.executable, "-c", "print('hello-safe')"],
            timeout=30.0,
            check=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "hello-safe")

    def test_check_true_raises_on_nonzero(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError):
            w2w.run_subprocess_safe(
                [sys.executable, "-c", "import sys; sys.exit(7)"],
                timeout=30.0,
                check=True,
            )

    def test_timeout_enforced(self) -> None:
        with self.assertRaises(subprocess.TimeoutExpired):
            w2w.run_subprocess_safe(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                timeout=0.15,
            )

    def test_rejects_shell_string_and_bytes_and_empty(self) -> None:
        with self.assertRaises(TypeError):
            w2w.run_subprocess_safe("echo hi")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            w2w.run_subprocess_safe(b"echo hi")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            w2w.run_subprocess_safe([])

    def test_rejects_shell_kwarg(self) -> None:
        with self.assertRaises(TypeError):
            w2w.run_subprocess_safe(
                [sys.executable, "-c", "print(1)"],
                shell=True,  # type: ignore[call-arg]
            )

    def test_rejects_invalid_timeouts(self) -> None:
        for bad_timeout in (0, -5.0, float("inf"), float("nan"), None, True):
            with self.subTest(timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    w2w.run_subprocess_safe(
                        [sys.executable, "-c", "print(1)"],
                        timeout=bad_timeout,  # type: ignore[arg-type]
                    )


class TestParsePeBasicHeaders(unittest.TestCase):
    def test_valid_pe32_exe(self) -> None:
        dll_chars = (
            w2w.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
            | w2w.IMAGE_DLLCHARACTERISTICS_NX_COMPAT
        )
        raw = _build_synthetic_pe(
            is_pe32_plus=False,
            is_dll=False,
            image_base=0x00400000,
            dll_characteristics=dll_chars,
            num_sections=2,
        )
        with tempfile.TemporaryDirectory(prefix="w2w_pe32_") as tmpdir:
            p = Path(tmpdir) / "sample32.exe"
            p.write_bytes(raw)
            info = w2w.parse_pe_basic_headers(p)

        self.assertEqual(info["machine"], w2w.PE_MACHINE_I386)
        self.assertEqual(info["magic"], w2w.PE32_MAGIC)
        self.assertFalse(info["is_pe32_plus"])
        self.assertFalse(info["is_dll"])
        self.assertEqual(info["dll_characteristics"], dll_chars)
        self.assertFalse(info["high_entropy_va"])
        self.assertTrue(info["dynamic_base"])
        self.assertTrue(info["nx_compat"])
        self.assertFalse(info["guard_cf"])
        self.assertEqual(info["image_base"], 0x00400000)
        self.assertEqual(info["num_sections"], 2)
        self.assertEqual(info["sha256"], w2w.sha256_bytes(raw))

    def test_valid_pe32_plus_dll(self) -> None:
        dll_chars = (
            w2w.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
            | w2w.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
            | w2w.IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            | w2w.IMAGE_DLLCHARACTERISTICS_GUARD_CF
        )
        raw = _build_synthetic_pe(
            is_pe32_plus=True,
            is_dll=True,
            image_base=0x0000000180000000,
            dll_characteristics=dll_chars,
            num_sections=3,
        )
        with tempfile.TemporaryDirectory(prefix="w2w_pe64_") as tmpdir:
            p = Path(tmpdir) / "sample64.dll"
            p.write_bytes(raw)
            info = w2w.parse_pe_basic_headers(p)

        self.assertEqual(info["machine"], w2w.PE_MACHINE_AMD64)
        self.assertEqual(info["magic"], w2w.PE32_PLUS_MAGIC)
        self.assertTrue(info["is_pe32_plus"])
        self.assertTrue(info["is_dll"])
        self.assertEqual(info["dll_characteristics"], dll_chars)
        self.assertTrue(info["high_entropy_va"])
        self.assertTrue(info["dynamic_base"])
        self.assertTrue(info["nx_compat"])
        self.assertTrue(info["guard_cf"])
        self.assertEqual(info["image_base"], 0x0000000180000000)
        self.assertEqual(info["num_sections"], 3)
        self.assertEqual(info["sha256"], w2w.sha256_bytes(raw))

    def test_fail_closed_malformed_inputs(self) -> None:
        bad_dos = bytearray(0x80)
        bad_dos[0:2] = b"MZ"
        struct.pack_into("<I", bad_dos, 0x3C, 0xFFFF0000)

        bad_sig = bytearray(_build_synthetic_pe(is_pe32_plus=False))
        bad_sig[0x80:0x84] = b"NOPE"

        bad_magic = _build_synthetic_pe(is_pe32_plus=False, magic_override=0x0107)

        trunc_sections = _build_synthetic_pe(is_pe32_plus=False, num_sections=4)[:-10]

        cases = {
            "empty": b"",
            "too_short": b"MZ" + b"\x00" * 16,
            "bad_mz": b"XX" + b"\x00" * 0x100,
            "oob_e_lfanew": bytes(bad_dos),
            "bad_pe_sig": bytes(bad_sig),
            "bad_opt_magic": bad_magic,
            "truncated_section_table": trunc_sections,
        }
        with tempfile.TemporaryDirectory(prefix="w2w_pe_bad_") as tmpdir:
            for name, content in cases.items():
                with self.subTest(case=name):
                    p = Path(tmpdir) / f"{name}.bin"
                    p.write_bytes(content)
                    with self.assertRaises(ValueError):
                        w2w.parse_pe_basic_headers(p)


class TestBfbc2HybridCommonDeduplication(unittest.TestCase):
    def test_shared_symbols_identity(self) -> None:
        # Both verifiers must delegate directly to bfbc2_hybrid_common.
        self.assertIs(verify_bfbc2_hybrid_dll.run, hybrid_common.run)
        self.assertIs(verify_hybrid_end_to_end.run, hybrid_common.run)
        self.assertIs(verify_bfbc2_hybrid_dll.verify_dll_pe, hybrid_common.verify_dll_pe)
        self.assertIs(
            verify_hybrid_end_to_end.verify_dll_pe_isolated,
            hybrid_common.verify_dll_pe,
        )
        self.assertIs(
            verify_bfbc2_hybrid_dll.verify_manifest_against_image,
            hybrid_common.verify_manifest_against_image,
        )
        self.assertEqual(verify_bfbc2_hybrid_dll.COMPILER, hybrid_common.COMPILER)
        self.assertEqual(verify_hybrid_end_to_end.COMPILER, hybrid_common.COMPILER)
        self.assertEqual(verify_bfbc2_hybrid_dll.EXPECTED_EXPORTS, hybrid_common.EXPECTED_EXPORTS)
        self.assertEqual(verify_hybrid_end_to_end.EXPECTED_EXPORTS, hybrid_common.EXPECTED_EXPORTS)

    def test_build_cl_args_generates_expected_flags_and_wrappers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_hybrid_cl_") as tmpdir:
            out = Path(tmpdir)
            cl_args = hybrid_common.build_bfbc2_hybrid_cl_args(out)
            self.assertIn("/MT", cl_args)
            self.assertIn("/LD", cl_args)
            self.assertIn("/MACHINE:X86", cl_args)
            self.assertIn("/Brepro", cl_args)
            self.assertIn(f"/Fe{out / 'bfbc2_hybrid.dll'}", cl_args)
            wrappers = list(out.glob("w2w_wrap_*.cpp"))
            self.assertEqual(len(wrappers), 169)


if __name__ == "__main__":
    unittest.main()
