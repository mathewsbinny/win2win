#!/usr/bin/env python3
"""Clean-room unit tests for tools/source-reconstruction/security_modernizer.py.

Covers:
  1. Strict opt-in default invariant: with NO flags set, 0 source mutations
     (`strict_1to1_default=True`, byte-identical output, 0 compiler/linker flags).
  2. Individual pass isolation (`--harden`, `--modernize-y2038`,
     `--modernize-large-files`, `--modernize-unicode`, `--modernize-all`,
     `--audit-only`) plus comment, string-literal, raw-string, and member-call
     preservation.
  3. CLI end-to-end tests (`--help`, `--input`, `--out-dir`, `--report-out`,
     schema `win2win.security-modernize.v1`).
  4. Real MSVC x64 compilation with `get_hardening_compiler_flags` +
     `get_hardening_linker_flags` (`/guard:cf /CETCOMPAT /HIGHENTROPYVA
     /DYNAMICBASE /NXCOMPAT /GS`), PE header verification via
     `verify_pe_hardening_bits` (`GUARD_CF 0x4000`, `HIGH_ENTROPY_VA 0x0020`,
     `DYNAMIC_BASE 0x0040`, `NX_COMPAT 0x0100`, `CET_COMPAT`), and real
     year-2099 `__time64_t` runtime execution!
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
MODERNIZER_SCRIPT = SRC_RECON_DIR / "security_modernizer.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import security_modernizer as sm  # noqa: E402


MIXED_LEGACY_CPP = r"""#include <cstdio>
#include <cstring>
#include <ctime>
#include <sys/stat.h>
#include <sys/timeb.h>

// Comment must stay untouched: strcpy(a, b); __time32_t t = _time32(nullptr); fseek(f, 0, 0); CreateFileA("x", 0, 0, 0, 0, 0, 0);
/* Block comment untouched:
   strcat(buf, src); sprintf(buf, "%s", src); vsprintf(buf, "%s", ap); gets(buf); alloca(16); _alloca(32);
   _localtime32(&t); _gmtime32(&t); _mktime32(&tmv); _ctime32(&t); _difftime32(a, b); struct __timeb32 tb;
   ftell(f); struct _stat32 st; _stat32("p", &st); SetFilePointer(h, 0, 0, 0); GetFileSize(h, 0);
   GetFileAttributesA("p"); DeleteFileA("p"); MoveFileA("a", "b"); FindFirstFileA("*", &fd);
   LoadLibraryA("x.dll"); CreateDirectoryA("d", 0); GetModuleFileNameA(0, buf, 260);
*/

static const char* kLiteral = "strcpy(a,b) __time32_t _time32(0) fseek(f,0,0) CreateFileA(p)";
static const char* kRawLiteral = R"raw(strcat(x,y) _gmtime32(0) SetFilePointer(h,0,0,0) LoadLibraryA("a"))raw";

struct CustomObj {
    void strcpy(const char*) {}
    void fseek(long) {}
};

void legacy_demo(void* h, FILE* f, va_list ap, CustomObj& obj) {
    char dst[64];
    strcpy(dst, "hi");
    strcat(dst, "!");
    sprintf(dst, "%s", "fmt");
    vsprintf(dst, "%s", ap);
    gets(dst);
    void* p1 = alloca(32);
    void* p2 = _alloca(64);
    (void)p1;
    (void)p2;
    obj.strcpy("member_must_not_change");
    obj.fseek(0);

    __time32_t now = _time32(nullptr);
    struct tm* ltm = _localtime32(&now);
    struct tm* gtm = _gmtime32(&now);
    __time32_t mk = _mktime32(gtm);
    const char* ct = _ctime32(&now);
    double dt = _difftime32(mk, now);
    struct __timeb32 tb;
    (void)ltm;
    (void)ct;
    (void)dt;
    (void)tb;

    fseek(f, 0, SEEK_SET);
    long pos = ftell(f);
    struct _stat32 st;
    int rc = _stat32("big.bin", &st);
    SetFilePointer(h, 0, nullptr, 0);
    GetFileSize(h, nullptr);
    (void)pos;
    (void)rc;

    CreateFileA("a.txt", 0, 0, nullptr, 0, 0, nullptr);
    GetFileAttributesA("a.txt");
    DeleteFileA("a.txt");
    MoveFileA("a.txt", "b.txt");
    FindFirstFileA("*", nullptr);
    LoadLibraryA("mod.dll");
    CreateDirectoryA("dir", nullptr);
    GetModuleFileNameA(nullptr, dst, 64);
}
"""


Y2099_AND_HARDEN_CPP = r"""#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>

int main() {
    char buf[16];
    strcpy(buf, "win2win_hardened_overflow_guard_test");
    char formatted[32];
    sprintf(formatted, "ok:%s", "bounded");

    // Year 2099-07-04 12:34:56 UTC -> 4086851696 (> INT32_MAX 2147483647)
    struct tm target_tm{};
    target_tm.tm_year = 2099 - 1900;
    target_tm.tm_mon = 6;   // July (0-based)
    target_tm.tm_mday = 4;
    target_tm.tm_hour = 12;
    target_tm.tm_min = 34;
    target_tm.tm_sec = 56;

    __time32_t ts = _mktime32(&target_tm);
    if (ts <= 2147483647LL) {
        std::printf("FAIL_Y2038_OVERFLOW=%lld\n", static_cast<long long>(ts));
        return 2;
    }

    struct tm* roundtrip = _localtime32(&ts);
    if (!roundtrip) {
        std::printf("FAIL_LOCALTIME_NULL\n");
        return 3;
    }

    int year = roundtrip->tm_year + 1900;
    if (year != 2099) {
        std::printf("FAIL_YEAR=%d\n", year);
        return 4;
    }

    std::printf("YEAR=%d TS=%lld BUF_LEN=%zu FMT=%s\n",
                year,
                static_cast<long long>(ts),
                std::strlen(buf),
                formatted);
    return 0;
}
"""


def _find_vcvars64() -> Path | None:
    """Locate MSVC `vcvars64.bat` via `vswhere.exe` or standard Visual Studio paths."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.is_file():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        inst = proc.stdout.strip()
        if inst:
            cand = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if cand.is_file():
                return cand

    for root in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio",
    ):
        if root.is_dir():
            for cand in root.rglob("vcvars64.bat"):
                return cand
    return None


class TestSecurityModernizerOptIn(unittest.TestCase):
    """Verify strict 1:1 opt-in defaults and domain-isolated rewrites."""

    def test_default_zero_mutations_and_zero_flags(self) -> None:
        cfg = sm.ModernizationConfig()
        self.assertTrue(cfg.strict_1to1_default)
        self.assertFalse(cfg.any_source_pass_enabled)
        self.assertEqual(cfg.active_passes(), [])
        self.assertEqual(sm.get_hardening_compiler_flags(cfg), [])
        self.assertEqual(sm.get_hardening_linker_flags(cfg), [])
        self.assertEqual(sm.get_hardening_compiler_flags(None), [])
        self.assertEqual(sm.get_hardening_linker_flags(None), [])

        res = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg, filename="legacy.cpp")
        self.assertEqual(res["schema"], "win2win.security-modernize.v1")
        self.assertTrue(res["strict_1to1_default"])
        self.assertFalse(res["modified"])
        self.assertEqual(res["mutation_count"], 0)
        self.assertEqual(res["finding_count"], 0)
        self.assertFalse(res["runtime_header_required"])
        self.assertEqual(res["modernized_source"], MIXED_LEGACY_CPP)
        self.assertEqual(res["source_sha256_before"], res["source_sha256_after"])

    def test_default_directory_byte_identical_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            in_dir = Path(td) / "in"
            out_dir = Path(td) / "out"
            in_dir.mkdir()
            # Use CRLF bytes to prove byte-identical copy when no flags are set.
            raw_crlf = MIXED_LEGACY_CPP.replace("\n", "\r\n").encode("utf-8")
            (in_dir / "sample.cpp").write_bytes(raw_crlf)

            report = sm.modernize_directory(in_dir, out_dir, sm.ModernizationConfig())
            self.assertEqual(report["schema"], "win2win.security-modernize.v1")
            self.assertTrue(report["strict_1to1_default"])
            self.assertEqual(report["files_scanned"], 1)
            self.assertEqual(report["files_modified"], 0)
            self.assertEqual(report["total_mutations"], 0)
            self.assertEqual(report["compiler_flags_msvc"], [])
            self.assertEqual(report["linker_flags_msvc"], [])
            self.assertFalse(report["runtime_header_emitted"])
            self.assertEqual((out_dir / "sample.cpp").read_bytes(), raw_crlf)
            self.assertFalse((out_dir / sm.RUNTIME_HEADER_NAME).exists())

    def test_harden_pass_only_rewrites_unsafe_crt_and_preserves_comments_strings(self) -> None:
        cfg = sm.ModernizationConfig(harden=True)
        self.assertFalse(cfg.strict_1to1_default)

        cflags = sm.get_hardening_compiler_flags(cfg, toolchain="msvc")
        lflags = sm.get_hardening_linker_flags(cfg, toolchain="msvc")
        self.assertIn("/guard:cf", cflags)
        self.assertIn("/GS", cflags)
        self.assertNotIn("/fsanitize=address", cflags)
        for flag in ("/guard:cf", "/CETCOMPAT", "/HIGHENTROPYVA", "/DYNAMICBASE", "/NXCOMPAT"):
            self.assertIn(flag, lflags)

        cfg_asan = sm.ModernizationConfig(harden=True, asan=True)
        self.assertIn("/fsanitize=address", sm.get_hardening_compiler_flags(cfg_asan))

        res = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg)
        out = res["modernized_source"]
        self.assertTrue(res["modified"])
        self.assertTrue(res["runtime_header_required"])
        self.assertEqual(res["counts_by_pass"]["harden"], 7)
        self.assertEqual(res["counts_by_pass"]["modernize_y2038"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_large_files"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_unicode"], 0)

        # Unsafe CRT calls rewritten
        self.assertIn('win2win::modern::safe_strcpy(dst, "hi")', out)
        self.assertIn('win2win::modern::safe_strcat(dst, "!")', out)
        self.assertIn('win2win::modern::safe_snprintf(dst, "%s", "fmt")', out)
        self.assertIn('win2win::modern::safe_vsnprintf(dst, "%s", ap)', out)
        self.assertIn("win2win::modern::safe_gets(dst)", out)
        self.assertIn("win2win::modern::BoundedStackAlloc(32)", out)
        self.assertIn("win2win::modern::BoundedStackAlloc(64)", out)

        # Member call preserved
        self.assertIn('obj.strcpy("member_must_not_change")', out)

        # Comments and string literals untouched
        self.assertIn("// Comment must stay untouched: strcpy(a, b);", out)
        self.assertIn('strcat(buf, src); sprintf(buf, "%s", src);', out)
        self.assertIn('static const char* kLiteral = "strcpy(a,b) __time32_t _time32(0) fseek(f,0,0) CreateFileA(p)";', out)
        self.assertIn('static const char* kRawLiteral = R"raw(strcat(x,y) _gmtime32(0) SetFilePointer(h,0,0,0) LoadLibraryA("a"))raw";', out)

        # Other domains NOT touched
        self.assertIn("__time32_t now = _time32(nullptr);", out)
        self.assertIn("fseek(f, 0, SEEK_SET);", out)
        self.assertIn('CreateFileA("a.txt",', out)

    def test_y2038_pass_only(self) -> None:
        cfg = sm.ModernizationConfig(modernize_y2038=True)
        self.assertEqual(sm.get_hardening_compiler_flags(cfg), [])
        self.assertEqual(sm.get_hardening_linker_flags(cfg), [])

        res = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg)
        out = res["modernized_source"]
        self.assertTrue(res["modified"])
        self.assertFalse(res["runtime_header_required"])
        self.assertEqual(res["counts_by_pass"]["harden"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_y2038"], 9)
        self.assertEqual(res["counts_by_pass"]["modernize_large_files"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_unicode"], 0)

        self.assertIn("__time64_t now = _time64(nullptr);", out)
        self.assertIn("_localtime64(&now)", out)
        self.assertIn("_gmtime64(&now)", out)
        self.assertIn("__time64_t mk = _mktime64(gtm);", out)
        self.assertIn("_ctime64(&now)", out)
        self.assertIn("_difftime64(mk, now)", out)
        self.assertIn("struct __timeb64 tb;", out)

        # Comments/strings and other domains preserved
        self.assertIn("// Comment must stay untouched: strcpy(a, b); __time32_t t = _time32(nullptr);", out)
        self.assertIn('strcpy(dst, "hi");', out)
        self.assertIn("fseek(f, 0, SEEK_SET);", out)
        self.assertIn('CreateFileA("a.txt",', out)

    def test_large_files_pass_only(self) -> None:
        cfg = sm.ModernizationConfig(modernize_large_files=True)
        res = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg)
        out = res["modernized_source"]
        self.assertTrue(res["modified"])
        self.assertTrue(res["runtime_header_required"])
        self.assertEqual(res["counts_by_pass"]["harden"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_y2038"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_large_files"], 6)
        self.assertEqual(res["counts_by_pass"]["modernize_unicode"], 0)

        self.assertIn("_fseeki64(f, 0, SEEK_SET);", out)
        self.assertIn("long pos = _ftelli64(f);", out)
        self.assertIn("struct __stat64 st;", out)
        self.assertIn('int rc = _stat64("big.bin", &st);', out)
        self.assertIn("win2win::modern::set_file_pointer_ex(h, 0, nullptr, 0);", out)
        self.assertIn("win2win::modern::get_file_size_ex(h, nullptr);", out)

        # Member call, comments/strings, and other domains preserved
        self.assertIn("obj.fseek(0);", out)
        self.assertIn('strcpy(dst, "hi");', out)
        self.assertIn("__time32_t now = _time32(nullptr);", out)
        self.assertIn('CreateFileA("a.txt",', out)

    def test_unicode_pass_only(self) -> None:
        cfg = sm.ModernizationConfig(modernize_unicode=True)
        res = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg)
        out = res["modernized_source"]
        self.assertTrue(res["modified"])
        self.assertTrue(res["runtime_header_required"])
        self.assertEqual(res["counts_by_pass"]["harden"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_y2038"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_large_files"], 0)
        self.assertEqual(res["counts_by_pass"]["modernize_unicode"], 8)

        self.assertIn('win2win::modern::create_file_utf8("a.txt",', out)
        self.assertIn('win2win::modern::get_file_attributes_utf8("a.txt");', out)
        self.assertIn('win2win::modern::delete_file_utf8("a.txt");', out)
        self.assertIn('win2win::modern::move_file_utf8("a.txt", "b.txt");', out)
        self.assertIn('win2win::modern::find_first_file_utf8("*", nullptr);', out)
        self.assertIn('win2win::modern::load_library_utf8("mod.dll");', out)
        self.assertIn('win2win::modern::create_directory_utf8("dir", nullptr);', out)
        self.assertIn("win2win::modern::get_module_file_name_utf8(nullptr, dst, 64);", out)

        # Comments/strings and other domains preserved
        self.assertIn('CreateFileA("x", 0, 0, 0, 0, 0, 0);', out)
        self.assertIn('strcpy(dst, "hi");', out)
        self.assertIn("__time32_t now = _time32(nullptr);", out)
        self.assertIn("fseek(f, 0, SEEK_SET);", out)

    def test_modernize_all_and_audit_only(self) -> None:
        cfg_all = sm.ModernizationConfig.all_enabled()
        res_all = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg_all)
        self.assertEqual(res_all["counts_by_pass"]["harden"], 7)
        self.assertEqual(res_all["counts_by_pass"]["modernize_y2038"], 9)
        self.assertEqual(res_all["counts_by_pass"]["modernize_large_files"], 6)
        self.assertEqual(res_all["counts_by_pass"]["modernize_unicode"], 8)
        self.assertEqual(res_all["mutation_count"], 30)

        # Audit-only reports all 30 findings without modifying source
        audit = sm.audit_cpp_source(MIXED_LEGACY_CPP)
        self.assertEqual(audit["finding_count"], 30)
        cfg_audit = sm.ModernizationConfig.all_enabled(audit_only=True)
        res_audit = sm.modernize_cpp_source(MIXED_LEGACY_CPP, cfg_audit)
        self.assertFalse(res_audit["modified"])
        self.assertEqual(res_audit["mutation_count"], 0)
        self.assertEqual(res_audit["finding_count"], 30)
        self.assertEqual(res_audit["modernized_source"], MIXED_LEGACY_CPP)


class TestSecurityModernizerCLI(unittest.TestCase):
    """Verify CLI flags, --help, --audit-only, --modernize-all, and report schema."""

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(MODERNIZER_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        for flag in (
            "--input",
            "--out-dir",
            "--harden",
            "--asan",
            "--modernize-y2038",
            "--modernize-large-files",
            "--modernize-unicode",
            "--modernize-all",
            "--audit-only",
            "--report-out",
        ):
            self.assertIn(flag, proc.stdout)

    def test_cli_default_vs_modernize_all_and_audit_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            in_dir = Path(td) / "src"
            out_default = Path(td) / "out_default"
            out_all = Path(td) / "out_all"
            out_audit = Path(td) / "out_audit"
            report_default = Path(td) / "report_default.json"
            report_all = Path(td) / "report_all.json"
            report_audit = Path(td) / "report_audit.json"
            in_dir.mkdir()
            (in_dir / "legacy.cpp").write_text(MIXED_LEGACY_CPP, encoding="utf-8")

            # 1) Default (no opt-in flags) -> 0 mutations, byte-identical
            proc_def = subprocess.run(
                [
                    sys.executable,
                    str(MODERNIZER_SCRIPT),
                    "--input",
                    str(in_dir),
                    "--out-dir",
                    str(out_default),
                    "--report-out",
                    str(report_default),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_def.returncode, 0, msg=proc_def.stderr)
            rep_def = json.loads(report_default.read_text(encoding="utf-8"))
            self.assertEqual(rep_def["schema"], "win2win.security-modernize.v1")
            self.assertTrue(rep_def["strict_1to1_default"])
            self.assertEqual(rep_def["total_mutations"], 0)
            self.assertEqual(
                (out_default / "legacy.cpp").read_bytes(),
                (in_dir / "legacy.cpp").read_bytes(),
            )

            # 2) --modernize-all -> all 30 rewrites + runtime header emitted
            proc_all = subprocess.run(
                [
                    sys.executable,
                    str(MODERNIZER_SCRIPT),
                    "--input",
                    str(in_dir),
                    "--out-dir",
                    str(out_all),
                    "--modernize-all",
                    "--report-out",
                    str(report_all),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_all.returncode, 0, msg=proc_all.stderr)
            rep_all = json.loads(report_all.read_text(encoding="utf-8"))
            self.assertEqual(rep_all["schema"], "win2win.security-modernize.v1")
            self.assertFalse(rep_all["strict_1to1_default"])
            self.assertEqual(rep_all["total_mutations"], 30)
            self.assertTrue(rep_all["runtime_header_emitted"])
            self.assertTrue((out_all / sm.RUNTIME_HEADER_NAME).is_file())

            # 3) --audit-only -> 30 findings, 0 mutations, out_audit not created
            proc_aud = subprocess.run(
                [
                    sys.executable,
                    str(MODERNIZER_SCRIPT),
                    "--input",
                    str(in_dir),
                    "--out-dir",
                    str(out_audit),
                    "--audit-only",
                    "--report-out",
                    str(report_audit),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_aud.returncode, 0, msg=proc_aud.stderr)
            rep_aud = json.loads(report_audit.read_text(encoding="utf-8"))
            self.assertTrue(rep_aud["audit_only"])
            self.assertEqual(rep_aud["total_findings"], 30)
            self.assertEqual(rep_aud["total_mutations"], 0)
            self.assertFalse(out_audit.exists())


class TestRealMSVCHardeningAndY2099(unittest.TestCase):
    """Compile a real MSVC x64 hardened binary, verify PE bits, and run year-2099 __time64_t."""

    def test_msvc_x64_hardened_pe_bits_and_year_2099_execution(self) -> None:
        vcvars64 = _find_vcvars64()
        if vcvars64 is None:
            self.skipTest("MSVC vcvars64.bat not installed on this host")

        cfg = sm.ModernizationConfig(harden=True, modernize_y2038=True)
        cflags = sm.get_hardening_compiler_flags(cfg, toolchain="msvc")
        lflags = sm.get_hardening_linker_flags(cfg, toolchain="msvc")

        with tempfile.TemporaryDirectory() as td:
            in_dir = Path(td) / "in"
            out_dir = Path(td) / "out"
            in_dir.mkdir()
            (in_dir / "y2099_hardened.cpp").write_text(Y2099_AND_HARDEN_CPP, encoding="utf-8")

            report = sm.modernize_directory(in_dir, out_dir, cfg)
            self.assertEqual(report["files_modified"], 1)
            self.assertTrue(report["runtime_header_emitted"])
            self.assertEqual(report["counts_by_pass"]["harden"], 2)
            self.assertEqual(report["counts_by_pass"]["modernize_y2038"], 3)

            src_file = out_dir / "y2099_hardened.cpp"
            exe_file = out_dir / "y2099_hardened.exe"
            build_bat = out_dir / "build.bat"

            cflag_str = " ".join(cflags)
            lflag_str = " ".join(lflags)
            build_bat.write_text(
                f'@echo off\r\n'
                f'call "{vcvars64}" >nul\r\n'
                f'cl.exe /nologo /std:c++17 /EHsc /W4 /O2 {cflag_str} '
                f'/I"{out_dir}" "{src_file}" /Fe:"{exe_file}" '
                f'/link {lflag_str}\r\n',
                encoding="utf-8",
            )

            build_proc = subprocess.run(
                ["cmd.exe", "/c", str(build_bat)],
                cwd=str(out_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build_proc.returncode,
                0,
                msg=f"MSVC hardened build failed:\nSTDOUT:\n{build_proc.stdout}\nSTDERR:\n{build_proc.stderr}",
            )
            self.assertTrue(exe_file.is_file(), "Expected compiled hardened PE executable")

            # Verify PE DllCharacteristics hardening bits + CET_COMPAT
            pe_info = sm.verify_pe_hardening_bits(exe_file)
            self.assertTrue(pe_info["is_pe"])
            self.assertTrue(pe_info["is_pe64"])
            self.assertTrue(pe_info["bits"]["GUARD_CF"], f"GUARD_CF (0x4000) not set: {pe_info}")
            self.assertTrue(
                pe_info["bits"]["HIGH_ENTROPY_VA"],
                f"HIGH_ENTROPY_VA (0x0020) not set: {pe_info}",
            )
            self.assertTrue(
                pe_info["bits"]["DYNAMIC_BASE"],
                f"DYNAMIC_BASE (0x0040) not set: {pe_info}",
            )
            self.assertTrue(
                pe_info["bits"]["NX_COMPAT"],
                f"NX_COMPAT (0x0100) not set: {pe_info}",
            )
            self.assertTrue(pe_info["cet_compat"], f"CET_COMPAT not set: {pe_info}")
            self.assertTrue(pe_info["all_required_hardening_bits_set"])
            self.assertEqual(pe_info["missing_bits"], [])

            # Execute hardened binary and confirm year-2099 __time64_t execution & bounded strcpy
            run_proc = subprocess.run(
                [str(exe_file)],
                cwd=str(out_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run_proc.returncode,
                0,
                msg=f"Hardened binary failed:\nSTDOUT:\n{run_proc.stdout}\nSTDERR:\n{run_proc.stderr}",
            )
            self.assertIn("YEAR=2099", run_proc.stdout)
            self.assertIn("BUF_LEN=15", run_proc.stdout)
            self.assertIn("FMT=ok:bounded", run_proc.stdout)


if __name__ == "__main__":
    unittest.main()
