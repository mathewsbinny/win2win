"""Clean-room MSVC x64 (/W4 /WX /O2 /std:c++20) unit tests for src/runtime/win2win_modern_shims.hpp."""

from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_x64 as bsw64  # noqa: E402

HEADER_PATH = ROOT / "src" / "runtime" / "win2win_modern_shims.hpp"

HARNESS_CPP = r"""
#include "win2win_modern_shims.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>

namespace m = win2win::modern;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            std::cerr << "FAIL [" << __LINE__ << "]: " << (msg) << "\n";      \
            return 1;                                                         \
        }                                                                     \
    } while (false)

static int test_safe_crt() {
    // 1. safe_strcpy exact fit & overflow clipping + guaranteed NUL termination.
    char buf[8];
    std::memset(buf, 'X', sizeof(buf));
    auto r1 = m::safe_strcpy(buf, sizeof(buf), "hello");
    CHECK(!r1.truncated && r1.written == 5, "safe_strcpy short copy");
    CHECK(std::strcmp(buf, "hello") == 0, "safe_strcpy short content");

    std::memset(buf, 'X', sizeof(buf));
    auto r2 = m::safe_strcpy(buf, sizeof(buf), "0123456789ABCDEF");
    CHECK(r2.truncated && r2.written == 7, "safe_strcpy overflow clip");
    CHECK(buf[7] == '\0', "safe_strcpy null terminated");
    CHECK(std::strcmp(buf, "0123456") == 0, "safe_strcpy clipped content");

    auto r3 = m::safe_strcpy(nullptr, 8, "abc");
    CHECK(r3.truncated && r3.written == 0, "safe_strcpy nullptr dst");
    auto r4 = m::safe_strcpy(buf, 0, "abc");
    CHECK(r4.truncated && r4.written == 0, "safe_strcpy zero cap");
    auto r5 = m::safe_strcpy(buf, sizeof(buf), nullptr);
    CHECK(!r5.truncated && r5.written == 0 && buf[0] == '\0', "safe_strcpy nullptr src");

    // 2. safe_strcat normal append, overflow clipping, and unterminated dst safety.
    char cat[10];
    auto c0 = m::safe_strcpy(cat, sizeof(cat), "win");
    CHECK(!c0.truncated && c0.written == 3, "safe_strcat init");
    auto c1 = m::safe_strcat(cat, sizeof(cat), "2win");
    CHECK(!c1.truncated && c1.written == 7, "safe_strcat normal append");
    CHECK(std::strcmp(cat, "win2win") == 0, "safe_strcat normal content");

    auto c2 = m::safe_strcat(cat, sizeof(cat), "_overflow_suffix");
    CHECK(c2.truncated && c2.written == 9, "safe_strcat overflow clip");
    CHECK(cat[9] == '\0', "safe_strcat null terminated");
    CHECK(std::strcmp(cat, "win2win_o") == 0, "safe_strcat clipped content");

    char unterminated[4] = {'A', 'B', 'C', 'D'};
    auto c3 = m::safe_strcat(unterminated, sizeof(unterminated), "E");
    CHECK(c3.truncated && c3.written == 3 && unterminated[3] == '\0', "safe_strcat unterminated dst");

    // 3. safe_snprintf normal formatting and overflow clipping.
    char fmt_buf[12];
    auto f1 = m::safe_snprintf(fmt_buf, sizeof(fmt_buf), "id=%d", 42);
    CHECK(!f1.truncated && f1.written == 5, "safe_snprintf normal");
    CHECK(std::strcmp(fmt_buf, "id=42") == 0, "safe_snprintf normal content");

    auto f2 = m::safe_snprintf(fmt_buf, sizeof(fmt_buf), "long_value_%d_%s", 12345, "tail");
    CHECK(f2.truncated && f2.written == 11, "safe_snprintf overflow clip");
    CHECK(fmt_buf[11] == '\0', "safe_snprintf null terminated");
    CHECK(std::strcmp(fmt_buf, "long_value_") == 0, "safe_snprintf clipped content");

    auto f3 = m::safe_snprintf(nullptr, 12, "x=%d", 1);
    CHECK(f3.truncated && f3.written == 0, "safe_snprintf nullptr dst");

    std::cout << "SAFE_CRT_OK\n";
    return 0;
}

static int test_bounded_alloc() {
    // Stack fast-path: 32B <= 64B.
    m::BoundedStackAlloc<64> stack_alloc(32, true);
    CHECK(!stack_alloc.used_heap(), "BoundedStackAlloc<64>(32) must use stack");
    CHECK(stack_alloc.size() == 32, "stack alloc size");
    CHECK(stack_alloc.stack_capacity() == 64, "stack capacity");
    auto* s_u8 = stack_alloc.as<std::uint8_t>();
    CHECK(s_u8 != nullptr, "stack pointer non-null");
    for (std::size_t i = 0; i < 32; ++i) {
        CHECK(s_u8[i] == 0, "stack zero_init");
        s_u8[i] = static_cast<std::uint8_t>(i + 1);
    }
    CHECK(s_u8[31] == 32, "stack write/read");

    // Exact boundary: 64B <= 64B stays on stack.
    m::BoundedStackAlloc<64> exact_alloc(64);
    CHECK(!exact_alloc.used_heap(), "BoundedStackAlloc<64>(64) must stay on stack");
    CHECK(exact_alloc.size() == 64, "exact alloc size");

    // Heap fallback: 256B > 64B.
    m::BoundedStackAlloc<64> heap_alloc(256, true);
    CHECK(heap_alloc.used_heap(), "BoundedStackAlloc<64>(256) must use heap");
    CHECK(heap_alloc.size() == 256, "heap alloc size");
    auto* h_u8 = heap_alloc.as<std::uint8_t>();
    CHECK(h_u8 != nullptr, "heap pointer non-null");
    for (std::size_t i = 0; i < 256; ++i) {
        CHECK(h_u8[i] == 0, "heap zero_init");
        h_u8[i] = static_cast<std::uint8_t>(i ^ 0xA5u);
    }
    CHECK(h_u8[255] == static_cast<std::uint8_t>(255u ^ 0xA5u), "heap write/read");

    std::cout << "BOUNDED_ALLOC_OK\n";
    return 0;
}

static int test_time64() {
    // Compile-time constexpr checks.
    static_assert(m::make_utc_time64(1970, 1, 1, 0, 0, 0) == 0LL, "Unix epoch");
    static_assert(m::make_utc_time64(2038, 1, 19, 3, 14, 7) == 0x7FFFFFFFLL, "Y2038 boundary");
    static_assert(m::make_utc_time64(2038, 1, 19, 3, 14, 8) == 0x80000000LL, "Y2038 + 1s");
    static_assert(m::make_utc_time64(2099, 12, 31, 23, 59, 59) == 4102444799LL, "2099-12-31");
    static_assert(m::make_utc_time64(2099, 12, 31, 23, 59, 59) > 0x7FFFFFFFLL, "post-Y2038");
    static_assert(m::make_utc_time64(2500, 1, 1, 0, 0, 0) == 16725225600LL, "2500-01-01");

    // Leap year calendar math checks (2000 leap, 2100 non-leap, 2400 leap).
    static_assert(
        m::make_utc_time64(2000, 3, 1) - m::make_utc_time64(2000, 2, 28) == 2 * 86400LL,
        "2000 is leap year"
    );
    static_assert(
        m::make_utc_time64(2100, 3, 1) - m::make_utc_time64(2100, 2, 28) == 1 * 86400LL,
        "2100 is not leap year"
    );
    static_assert(
        m::make_utc_time64(2400, 3, 1) - m::make_utc_time64(2400, 2, 28) == 2 * 86400LL,
        "2400 is leap year"
    );

    const std::int64_t t2099 = m::make_utc_time64(2099, 12, 31, 23, 59, 59);
    CHECK(t2099 > 0x7FFFFFFFLL, "runtime 2099 > INT32_MAX");
    CHECK(t2099 == 4102444799LL, "runtime 2099 exact epoch");

    const std::int64_t now = m::time64_now();
    CHECK(now > m::make_utc_time64(2020, 1, 1, 0, 0, 0), "time64_now sanity > 2020");

    std::cout << "TIME64_OK t2099=" << t2099 << " now=" << now << "\n";
    return 0;
}

static int test_file64(const char* temp_path) {
    CHECK(!m::seek64(nullptr, 0, SEEK_SET), "seek64 nullptr");
    CHECK(m::tell64(nullptr) == -1, "tell64 nullptr");

    std::FILE* f = nullptr;
    const errno_t open_rc = ::fopen_s(&f, temp_path, "wb+");
    CHECK(open_rc == 0 && f != nullptr, "open temp file");

    const char header[] = "WIN2WIN_SEEK64_HEADER";
    const char marker[] = "MARKER_AT_4096";

    CHECK(std::fwrite(header, 1, sizeof(header) - 1, f) == sizeof(header) - 1, "write header");
    CHECK(m::tell64(f) == static_cast<std::int64_t>(sizeof(header) - 1), "tell64 after header");

    CHECK(m::seek64(f, 4096, SEEK_SET), "seek64 to 4096");
    CHECK(m::tell64(f) == 4096, "tell64 at 4096");
    CHECK(std::fwrite(marker, 1, sizeof(marker) - 1, f) == sizeof(marker) - 1, "write marker");

    const std::int64_t expected_end = 4096 + static_cast<std::int64_t>(sizeof(marker) - 1);
    CHECK(m::seek64(f, 0, SEEK_END), "seek64 SEEK_END");
    CHECK(m::tell64(f) == expected_end, "tell64 at SEEK_END");

    CHECK(m::seek64(f, -static_cast<std::int64_t>(sizeof(marker) - 1), SEEK_CUR), "seek64 SEEK_CUR back");
    CHECK(m::tell64(f) == 4096, "tell64 back at 4096");

    char read_buf[32] = {};
    CHECK(std::fread(read_buf, 1, sizeof(marker) - 1, f) == sizeof(marker) - 1, "read marker");
    CHECK(std::strcmp(read_buf, marker) == 0, "marker content match");

    std::fclose(f);
    std::cout << "FILE64_OK end=" << expected_end << "\n";
    return 0;
}

static int test_unicode_longpath() {
    // 1. Multi-byte UTF-8: accented (U+00E9) + CJK (U+65E5 U+672C U+8A9E) + emoji (U+1F600 -> D83D DE00).
    const std::string utf8_sample =
        "caf\xC3\xA9"              // café
        "_"
        "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"  // 日本語
        "_"
        "\xF0\x9F\x98\x80";        // 😀

    const std::wstring wide = m::utf8_to_wide(utf8_sample);
    // Expected UTF-16 code units: c a f U+00E9 _ U+65E5 U+672C U+8A9E _ U+D83D U+DE00 (11 code units)
    CHECK(wide.size() == 11, "UTF-16 code unit count");
    CHECK(wide[0] == L'c' && wide[1] == L'a' && wide[2] == L'f', "ASCII prefix");
    CHECK(static_cast<std::uint16_t>(wide[3]) == 0x00E9u, "accented e-acute");
    CHECK(wide[4] == L'_', "underscore 1");
    CHECK(static_cast<std::uint16_t>(wide[5]) == 0x65E5u, "CJK char 1");
    CHECK(static_cast<std::uint16_t>(wide[6]) == 0x672Cu, "CJK char 2");
    CHECK(static_cast<std::uint16_t>(wide[7]) == 0x8A9Eu, "CJK char 3");
    CHECK(wide[8] == L'_', "underscore 2");
    CHECK(static_cast<std::uint16_t>(wide[9]) == 0xD83Du, "emoji high surrogate");
    CHECK(static_cast<std::uint16_t>(wide[10]) == 0xDE00u, "emoji low surrogate");

    // 2. Invalid UTF-8 produces U+FFFD replacement without crashing.
    const std::string bad_utf8 = "A\xFF\x80" "B";
    const std::wstring bad_wide = m::utf8_to_wide(bad_utf8);
    CHECK(bad_wide.size() == 4, "invalid UTF-8 length");
    CHECK(bad_wide[0] == L'A', "invalid UTF-8 prefix");
    CHECK(static_cast<std::uint16_t>(bad_wide[1]) == 0xFFFDu, "replacement 1");
    CHECK(static_cast<std::uint16_t>(bad_wide[2]) == 0xFFFDu, "replacement 2");
    CHECK(bad_wide[3] == L'B', "invalid UTF-8 suffix");

    // 3. Short absolute Windows path: normalizes '/' -> '\', does NOT prepend \\?\.
    const std::wstring short_path = m::utf8_to_wide_longpath("C:/Games/BFBC2/test.bin");
    CHECK(short_path == L"C:\\Games\\BFBC2\\test.bin", "short path slash normalization");

    // 4. 320-char absolute Windows path with UTF-8 + forward slashes: gets \\?\ prefix.
    std::string long_path = "C:/Games/Win2Win/";
    long_path += utf8_sample;
    long_path += "/";
    while (long_path.size() < 320) {
        long_path += "segment_0123456789/";
    }
    long_path.resize(320, 'a');
    const std::wstring long_wide = m::utf8_to_wide_longpath(long_path);
    CHECK(long_wide.rfind(L"\\\\?\\C:\\Games\\Win2Win\\", 0) == 0, "320-char path gets \\\\?\\ prefix");
    CHECK(long_wide.find(L'/') == std::wstring::npos, "320-char path has no forward slashes");
    CHECK(long_wide.find(static_cast<wchar_t>(0xD83Du)) != std::wstring::npos, "320-char path preserves emoji high surrogate");
    CHECK(long_wide.find(static_cast<wchar_t>(0xDE00u)) != std::wstring::npos, "320-char path preserves emoji low surrogate");

    // 5. Long UNC path (//server/share/...) -> \\?\UNC\server\share\...
    std::string long_unc = "//fileserver/share/";
    long_unc.append(270, 'x');
    const std::wstring long_unc_wide = m::utf8_to_wide_longpath(long_unc);
    CHECK(long_unc_wide.rfind(L"\\\\?\\UNC\\fileserver\\share\\", 0) == 0, "long UNC gets \\\\?\\UNC\\ prefix");

    // 6. Already-prefixed \\?\UNC\... is preserved without double prefixing.
    const std::wstring existing_unc = m::utf8_to_wide_longpath("//?/UNC/srv/share/dir/file.dat");
    CHECK(existing_unc == L"\\\\?\\UNC\\srv\\share\\dir\\file.dat", "preserve existing \\\\?\\UNC\\ prefix");

    // 7. Long relative path is NOT prefixed with \\?\.
    std::string long_rel = "relative/dir/";
    long_rel.append(280, 'r');
    const std::wstring long_rel_wide = m::utf8_to_wide_longpath(long_rel);
    CHECK(long_rel_wide.rfind(L"\\\\?\\", 0) != 0, "relative path not prefixed");
    CHECK(long_rel_wide.rfind(L"relative\\dir\\", 0) == 0, "relative path slash normalized");

    std::cout << "UNICODE_LONGPATH_OK wide_len=" << long_wide.size() << "\n";
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: harness <test_name> [arg]\n";
        return 2;
    }
    const std::string_view cmd = argv[1];
    if (cmd == "safe_crt") {
        return test_safe_crt();
    }
    if (cmd == "bounded_alloc") {
        return test_bounded_alloc();
    }
    if (cmd == "time64") {
        return test_time64();
    }
    if (cmd == "file64") {
        if (argc < 3) {
            std::cerr << "Missing temp file path\n";
            return 2;
        }
        return test_file64(argv[2]);
    }
    if (cmd == "unicode_longpath") {
        return test_unicode_longpath();
    }
    std::cerr << "Unknown test: " << cmd << "\n";
    return 2;
}
"""


def _inspect_pe_header(exe_path: Path) -> tuple[int, int]:
    """Return (machine, optional_magic) from a PE executable."""
    data = exe_path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE file: {exe_path}")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {exe_path}")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
    return machine, opt_magic


def _compile_x64_msvc(vcvars64: Path, harness_cpp: Path, out_exe: Path, obj_dir: Path) -> None:
    """Compile harness_cpp against win2win_modern_shims.hpp with MSVC x64 /W4 /WX /O2 /std:c++20."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    build_bat = obj_dir / "build_modern_shims.bat"
    build_bat.write_text(
        "@echo off\r\n"
        f'call "{vcvars64}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f'cl.exe /nologo /std:c++20 /O2 /W4 /WX /EHsc '
        f'/I"{HEADER_PATH.parent}" '
        f'/Fo"{obj_dir}\\\\" '
        f'"{harness_cpp}" '
        f'/Fe"{out_exe}"\r\n'
        "exit /b %errorlevel%\r\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_bat)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"MSVC x64 /W4 /WX /O2 /std:c++20 build failed:\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


class ModernShimsTests(unittest.TestCase):
    _tmp_dir: Path | None = None
    _exe_x64: Path | None = None

    @classmethod
    def setUpClass(cls) -> None:
        vcvars64 = bsw64.find_vcvars64()
        if vcvars64 is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat) required")

        tmp_dir = Path(tempfile.mkdtemp(prefix="w2w_modern_shims_"))
        cls._tmp_dir = tmp_dir
        try:
            harness_cpp = tmp_dir / "modern_shims_harness.cpp"
            harness_cpp.write_text(HARNESS_CPP, encoding="utf-8")
            exe_x64 = tmp_dir / "modern_shims_x64.exe"
            _compile_x64_msvc(vcvars64, harness_cpp, exe_x64, tmp_dir / "obj_x64")
            cls._exe_x64 = exe_x64
        except Exception:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            cls._tmp_dir = None
            cls._exe_x64 = None
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._tmp_dir is not None:
            shutil.rmtree(cls._tmp_dir, ignore_errors=True)
            cls._tmp_dir = None
            cls._exe_x64 = None

    def _run_case(self, *args: str) -> str:
        assert self._exe_x64 is not None
        proc = subprocess.run(
            [str(self._exe_x64), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"Harness case {args!r} failed (rc={proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return proc.stdout

    def test_header_hygiene_and_x64_pe(self) -> None:
        """Header has zero external deps and compiles cleanly to native PE32+ AMD64."""
        self.assertTrue(HEADER_PATH.is_file())
        text = HEADER_PATH.read_text(encoding="utf-8")
        self.assertIn("namespace win2win::modern", text)
        self.assertNotIn("<windows.h>", text.lower())
        for sym in (
            "safe_strcpy",
            "safe_strcat",
            "safe_snprintf",
            "BoundedStackAlloc",
            "time64_now",
            "make_utc_time64",
            "seek64",
            "tell64",
            "utf8_to_wide",
            "utf8_to_wide_longpath",
        ):
            self.assertIn(sym, text, msg=f"Missing required symbol: {sym}")

        assert self._exe_x64 is not None
        self.assertEqual(_inspect_pe_header(self._exe_x64), (0x8664, 0x020B))

    def test_safe_crt_strings(self) -> None:
        """safe_strcpy / safe_strcat / safe_snprintf guarantee NUL-termination and overflow clipping."""
        out = self._run_case("safe_crt")
        self.assertIn("SAFE_CRT_OK", out)

    def test_bounded_stack_alloc(self) -> None:
        """BoundedStackAlloc<64> uses stack for <=64B and falls back to heap for 256B."""
        out = self._run_case("bounded_alloc")
        self.assertIn("BOUNDED_ALLOC_OK", out)

    def test_y2038_time64(self) -> None:
        """make_utc_time64 handles dates well past Y2038 (2099, 2500) and time64_now works."""
        out = self._run_case("time64")
        self.assertIn("TIME64_OK", out)
        self.assertIn("t2099=4102444799", out)

    def test_seek64_tell64_roundtrip(self) -> None:
        """seek64 / tell64 round-trip cleanly on a temporary file."""
        assert self._tmp_dir is not None
        temp_file = self._tmp_dir / "seek64_roundtrip.bin"
        out = self._run_case("file64", str(temp_file))
        self.assertIn("FILE64_OK", out)

    def test_utf8_to_wide_and_longpath(self) -> None:
        """utf8_to_wide_longpath handles accented+CJK+emoji UTF-8 and 320-char \\\\?\\ prefixing."""
        out = self._run_case("unicode_longpath")
        self.assertIn("UNICODE_LONGPATH_OK", out)


if __name__ == "__main__":
    unittest.main()
