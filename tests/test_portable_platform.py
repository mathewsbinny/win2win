"""Clean-room unit tests for src/runtime/portable_platform.{hpp,cpp}."""

from __future__ import annotations

from pathlib import Path
import re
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
import widen_x64  # noqa: E402

PORTABLE_HPP = ROOT / "src" / "runtime" / "portable_platform.hpp"
PORTABLE_CPP = ROOT / "src" / "runtime" / "portable_platform.cpp"

TELEMETRY_RE = re.compile(
    r"PORTABLE_PLATFORM_OK\s+"
    r"os=(?P<os>\S+)\s+"
    r"arch=(?P<arch>\S+)\s+"
    r"ptr_size=(?P<ptr_size>\d+)\s+"
    r"page_size=(?P<page_size>\d+)\s+"
    r"backend=(?P<backend>\S+)\s+"
    r"high_va=0x(?P<high_va>[0-9a-fA-F]+)\s+"
    r"elapsed_ns=(?P<elapsed_ns>\d+)\s+"
    r"mutex_sum=(?P<mutex_sum>\d+)"
)

HARNESS_CPP = r"""
#include "portable_platform.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

namespace {

int fail(const char* reason) {
    std::fprintf(stderr, "PORTABLE_PLATFORM_FAIL: %s\n", reason);
    return 1;
}

} // namespace

int main() {
    using namespace win2win::platform;

    // 1. Platform info & compile-time macros
#if !WIN2WIN_OS_WINDOWS || !WIN2WIN_ARCH_X64
    return fail("Expected WIN2WIN_OS_WINDOWS && WIN2WIN_ARCH_X64 on MSVC x64 host");
#endif
    static_assert(sizeof(void*) == 8, "Expected 64-bit pointers on x64");

    const PlatformInfo info = query_platform_info();
    if (info.os != OsKind::Windows) return fail("info.os != Windows");
    if (info.arch != ArchKind::X64) return fail("info.arch != X64");
    if (info.default_graphics_backend != GraphicsBackendKind::D3D11) {
        return fail("info.default_graphics_backend != D3D11");
    }
    if (std::strcmp(info.os_name, "Windows") != 0) return fail("info.os_name != Windows");
    if (std::strcmp(info.arch_name, "x64") != 0) return fail("info.arch_name != x64");
    if (info.pointer_size_bytes != 8u) return fail("info.pointer_size_bytes != 8");
    if (info.page_size_bytes < 4096u) return fail("info.page_size_bytes < 4096");
    if (!info.supports_above_4gb_va) return fail("info.supports_above_4gb_va != true");

    // 2. Graphics backend names & surface descriptor
    if (std::strcmp(graphics_backend_name(GraphicsBackendKind::D3D11), "D3D11") != 0) {
        return fail("graphics_backend_name(D3D11)");
    }
    if (std::strcmp(graphics_backend_name(GraphicsBackendKind::VulkanSDL3), "VulkanSDL3") != 0) {
        return fail("graphics_backend_name(VulkanSDL3)");
    }
    if (std::strcmp(graphics_backend_name(GraphicsBackendKind::MetalSDL3), "MetalSDL3") != 0) {
        return fail("graphics_backend_name(MetalSDL3)");
    }
    if (std::strcmp(graphics_backend_name(GraphicsBackendKind::Unknown), "Unknown") != 0) {
        return fail("graphics_backend_name(Unknown)");
    }

    GraphicsSurfaceDesc surface{};
    surface.backend = info.default_graphics_backend;
    surface.width = 1920u;
    surface.height = 1080u;
    surface.refresh_hz = 60u;
    surface.vsync = true;
    surface.fullscreen = false;
    if (surface.backend != GraphicsBackendKind::D3D11 || surface.width != 1920u) {
        return fail("GraphicsSurfaceDesc field assignment failed");
    }

    // 3. Page allocation: top_down_above_4gb=true must return >= 0x100000000ULL
    if (alloc_pages(0u, false) != nullptr) return fail("alloc_pages(0) should return nullptr");
    if (free_pages(nullptr, 0u)) return fail("free_pages(nullptr) should return false");

    constexpr std::size_t kAllocSize = 65536u;
    void* high_mem = alloc_pages(kAllocSize, true);
    if (high_mem == nullptr) return fail("alloc_pages(..., true) returned nullptr");
    const std::uintptr_t high_addr = reinterpret_cast<std::uintptr_t>(high_mem);
    if (high_addr < 0x100000000ULL) {
        free_pages(high_mem, kAllocSize);
        return fail("alloc_pages(..., true) returned address below 4 GiB");
    }

    auto* bytes = static_cast<std::uint8_t*>(high_mem);
    for (std::size_t i = 0; i < kAllocSize; ++i) {
        bytes[i] = static_cast<std::uint8_t>((i * 37u + 11u) & 0xFFu);
    }
    for (std::size_t i = 0; i < kAllocSize; ++i) {
        if (bytes[i] != static_cast<std::uint8_t>((i * 37u + 11u) & 0xFFu)) {
            free_pages(high_mem, kAllocSize);
            return fail("high_mem readback mismatch");
        }
    }
    if (!free_pages(high_mem, kAllocSize)) return fail("free_pages(high_mem) failed");

    void* normal_mem = alloc_pages(4096u, false);
    if (normal_mem == nullptr) return fail("alloc_pages(4096, false) returned nullptr");
    std::memset(normal_mem, 0x5A, 4096u);
    if (static_cast<std::uint8_t*>(normal_mem)[4095] != 0x5Au) {
        free_pages(normal_mem, 4096u);
        return fail("normal_mem readback mismatch");
    }
    if (!free_pages(normal_mem, 4096u)) return fail("free_pages(normal_mem) failed");

    // 4. Mutex & ScopedLock (single-thread + multi-thread contention)
    Mutex mtx;
    if (!mtx.try_lock()) return fail("Mutex::try_lock failed on unlocked mutex");
    mtx.unlock();

    std::uint64_t shared_counter = 0u;
    constexpr int kThreads = 4;
    constexpr int kIters = 25000;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&mtx, &shared_counter]() {
            for (int i = 0; i < kIters; ++i) {
                ScopedLock guard(mtx);
                ++shared_counter;
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }
    if (shared_counter != static_cast<std::uint64_t>(kThreads) * static_cast<std::uint64_t>(kIters)) {
        return fail("Mutex/ScopedLock counter mismatch");
    }

    // 5. Monotonic clock progression
    const std::uint64_t t0 = monotonic_time_ns();
    const std::uint64_t t1 = monotonic_time_ns();
    if (t1 < t0) return fail("monotonic_time_ns went backwards (t1 < t0)");
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    const std::uint64_t t2 = monotonic_time_ns();
    if (t2 <= t0) return fail("monotonic_time_ns did not advance after sleep");

    // 6. TLS alloc/set/get/free + per-thread isolation + invalid slot safety
    TlsSlot invalid{};
    if (invalid.is_valid() || static_cast<bool>(invalid)) return fail("default TlsSlot should be invalid");
    if (tls_get(invalid) != nullptr) return fail("tls_get(invalid) should return nullptr");
    if (tls_set(invalid, reinterpret_cast<void*>(0x1234u))) return fail("tls_set(invalid) should return false");
    tls_free(invalid);

    TlsSlot slot = tls_alloc();
    if (!slot.is_valid()) return fail("tls_alloc failed");

    int main_val = 42;
    int worker_val = 99;
    if (!tls_set(slot, &main_val)) {
        tls_free(slot);
        return fail("tls_set failed on main thread");
    }
    if (tls_get(slot) != &main_val) {
        tls_free(slot);
        return fail("tls_get mismatch on main thread");
    }

    std::atomic<bool> worker_ok{false};
    std::thread tls_worker([slot, &worker_val, &worker_ok]() {
        if (tls_get(slot) != nullptr) return;
        if (!tls_set(slot, &worker_val)) return;
        if (tls_get(slot) != &worker_val) return;
        worker_ok.store(true);
    });
    tls_worker.join();
    if (!worker_ok.load()) {
        tls_free(slot);
        return fail("TLS isolation failed on worker thread");
    }
    if (tls_get(slot) != &main_val) {
        tls_free(slot);
        return fail("Main thread TLS clobbered by worker thread");
    }
    tls_free(slot);

    std::printf(
        "PORTABLE_PLATFORM_OK os=%s arch=%s ptr_size=%zu page_size=%zu backend=%s high_va=0x%llx elapsed_ns=%llu mutex_sum=%llu\n",
        info.os_name,
        info.arch_name,
        info.pointer_size_bytes,
        info.page_size_bytes,
        graphics_backend_name(info.default_graphics_backend),
        static_cast<unsigned long long>(high_addr),
        static_cast<unsigned long long>(t2 - t0),
        static_cast<unsigned long long>(shared_counter)
    );
    return 0;
}
"""


def _read_pe_header_info(exe_path: Path) -> tuple[int, int, int]:
    """Return (Machine, OptionalHeader.Magic, DllCharacteristics) from a PE file."""
    data = exe_path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE file: {exe_path}")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {exe_path}")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    opt_offset = pe_offset + 24
    opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
    # DllCharacteristics is at offset 70 from start of OptionalHeader for both PE32 and PE32+.
    dll_characteristics = struct.unpack_from("<H", data, opt_offset + 70)[0]
    return machine, opt_magic, dll_characteristics


def _compile_with_msvc_x64(
    vcvars64: Path, harness_cpp: Path, out_exe: Path, obj_dir: Path
) -> None:
    """Compile and link portable_platform.cpp + harness_cpp with MSVC x64 /W4 /WX /HIGHENTROPYVA."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    build_bat = obj_dir / "build_portable_platform.bat"
    build_bat.write_text(
        "@echo off\r\n"
        f'call "{vcvars64}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f'cl.exe /nologo /W4 /WX /O2 /std:c++20 /EHsc '
        f'/I"{PORTABLE_HPP.parent}" '
        f'/Fo"{obj_dir}\\\\" '
        f'"{PORTABLE_CPP}" "{harness_cpp}" '
        f'/Fe"{out_exe}" '
        f'/link /MACHINE:X64 /HIGHENTROPYVA\r\n'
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
            f"MSVC x64 /W4 /WX build failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


def _clang_syntax_check(
    clang_exe: Path,
    vcvars64: Path | None,
    target_triple: str,
    source_path: Path,
    work_dir: Path,
    extra_args: list[str] | None = None,
) -> None:
    """Run clang++ -fsyntax-only -std=c++20 -Wall -Wextra -Werror for target_triple."""
    work_dir.mkdir(parents=True, exist_ok=True)
    args = [
        f'"{clang_exe}"',
        "-fsyntax-only",
        "-std=c++20",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"--target={target_triple}",
        f'-I"{PORTABLE_HPP.parent}"',
    ]
    if extra_args:
        args.extend(extra_args)
    args.append(f'"{source_path}"')

    bat = work_dir / f"clang_check_{target_triple.replace('-', '_')}.bat"
    lines = ["@echo off\r\n"]
    if vcvars64 is not None:
        lines.append(f'call "{vcvars64}" >nul\r\n')
        lines.append("if errorlevel 1 exit /b %errorlevel%\r\n")
    lines.append(" ".join(args) + "\r\n")
    lines.append("exit /b %errorlevel%\r\n")
    bat.write_text("".join(lines), encoding="utf-8")

    proc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(bat)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Clang syntax check failed for {target_triple} on {source_path.name}:\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


class PortablePlatformTests(unittest.TestCase):
    def test_msvc_x64_build_and_runtime_verification(self) -> None:
        """Compile with MSVC x64 (/W4 /WX /O2 /std:c++20 /MACHINE:X64 /HIGHENTROPYVA) and verify runtime behavior."""
        vcvars64 = bsw64.find_vcvars64()
        if vcvars64 is None:
            raise unittest.SkipTest("MSVC x64 toolchain (vcvars64.bat) required")

        with tempfile.TemporaryDirectory(prefix="w2w_portable_platform_") as tmp:
            tmp_dir = Path(tmp)
            harness_cpp = tmp_dir / "portable_harness.cpp"
            harness_cpp.write_text(HARNESS_CPP, encoding="utf-8")
            out_exe = tmp_dir / "portable_harness_x64.exe"

            _compile_with_msvc_x64(vcvars64, harness_cpp, out_exe, tmp_dir / "obj")
            self.assertTrue(out_exe.is_file(), "Compiled x64 harness executable missing")

            machine, opt_magic, dll_chars = _read_pe_header_info(out_exe)
            self.assertEqual(machine, 0x8664, "Expected IMAGE_FILE_MACHINE_AMD64 (0x8664)")
            self.assertEqual(opt_magic, 0x020B, "Expected PE32+ OptionalHeader magic (0x020B)")
            self.assertTrue(
                bool(dll_chars & 0x0020),
                "Expected IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA (0x0020)",
            )

            proc = subprocess.run(
                [str(out_exe)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Harness failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            match = TELEMETRY_RE.search(proc.stdout)
            self.assertIsNotNone(match, msg=f"Missing PORTABLE_PLATFORM_OK telemetry:\n{proc.stdout}")
            assert match is not None
            self.assertEqual(match.group("os"), "Windows")
            self.assertEqual(match.group("arch"), "x64")
            self.assertEqual(int(match.group("ptr_size")), 8)
            self.assertGreaterEqual(int(match.group("page_size")), 4096)
            self.assertEqual(match.group("backend"), "D3D11")
            self.assertGreaterEqual(int(match.group("high_va"), 16), 0x100000000)
            self.assertGreater(int(match.group("elapsed_ns")), 0)
            self.assertEqual(int(match.group("mutex_sum")), 100000)

    def test_clang_syntax_check_x64_and_arm64(self) -> None:
        """Verify Clang -fsyntax-only -std=c++20 -Wall -Wextra -Werror on x86_64 & aarch64 Windows MSVC targets."""
        clang_exe = widen_x64.find_clang()
        if clang_exe is None:
            raise unittest.SkipTest("clang++ installation required")
        vcvars64 = bsw64.find_vcvars64()

        with tempfile.TemporaryDirectory(prefix="w2w_portable_clang_") as tmp:
            tmp_dir = Path(tmp)
            # Check header for both x86_64-pc-windows-msvc and aarch64-pc-windows-msvc
            for triple, expected_macro in (
                ("x86_64-pc-windows-msvc", "WIN2WIN_ARCH_X64"),
                ("aarch64-pc-windows-msvc", "WIN2WIN_ARCH_ARM64"),
            ):
                with self.subTest(target=triple):
                    probe = tmp_dir / f"probe_{triple.replace('-', '_')}.cpp"
                    probe.write_text(
                        '#include "portable_platform.hpp"\n'
                        f"static_assert(WIN2WIN_OS_WINDOWS == 1, \"Expected WIN2WIN_OS_WINDOWS\");\n"
                        f"static_assert({expected_macro} == 1, \"Expected {expected_macro}\");\n"
                        "static_assert(sizeof(void*) == 8, \"Expected 64-bit pointer\");\n",
                        encoding="utf-8",
                    )
                    _clang_syntax_check(clang_exe, vcvars64, triple, probe, tmp_dir)

            # Also syntax-check the full .cpp implementation under Clang x86_64-pc-windows-msvc
            with self.subTest(target="x86_64-pc-windows-msvc-impl"):
                _clang_syntax_check(
                    clang_exe,
                    vcvars64,
                    "x86_64-pc-windows-msvc",
                    PORTABLE_CPP,
                    tmp_dir / "impl",
                )

    def test_posix_linux_macos_guards_and_backend_enums(self) -> None:
        """Verify clean POSIX/Linux/macOS preprocessor guards, primitives, and backend enums."""
        hpp_text = PORTABLE_HPP.read_text(encoding="utf-8")
        cpp_text = PORTABLE_CPP.read_text(encoding="utf-8")

        for token in (
            "WIN2WIN_OS_WINDOWS",
            "WIN2WIN_OS_LINUX",
            "WIN2WIN_OS_MACOS",
            "WIN2WIN_ARCH_X64",
            "WIN2WIN_ARCH_ARM64",
            "WIN2WIN_ARCH_X86",
            "defined(_WIN32)",
            "defined(__linux__)",
            "defined(__APPLE__)",
            "GraphicsBackendKind",
            "D3D11",
            "VulkanSDL3",
            "MetalSDL3",
            "PlatformInfo query_platform_info() noexcept;",
            "void* alloc_pages(std::size_t bytes, bool top_down_above_4gb = false) noexcept;",
            "bool free_pages(void* ptr, std::size_t bytes) noexcept;",
            "class Mutex",
            "class ScopedLock",
            "std::uint64_t monotonic_time_ns() noexcept;",
            "TlsSlot tls_alloc() noexcept;",
            "void* tls_get(TlsSlot slot) noexcept;",
            "bool tls_set(TlsSlot slot, void* value) noexcept;",
            "void tls_free(TlsSlot slot) noexcept;",
            "struct GraphicsSurfaceDesc",
            "const char* graphics_backend_name(GraphicsBackendKind kind) noexcept;",
        ):
            self.assertIn(token, hpp_text, msg=f"Missing required token in portable_platform.hpp: {token}")

        for token in (
            "VirtualAlloc",
            "VirtualFree",
            "CRITICAL_SECTION",
            "QueryPerformanceCounter",
            "TlsAlloc",
            "TlsGetValue",
            "TlsSetValue",
            "TlsFree",
            "mmap(",
            "munmap(",
            "pthread_mutex_t",
            "clock_gettime(CLOCK_MONOTONIC",
            "mach_absolute_time()",
            "pthread_key_t",
            "pthread_key_create",
            "pthread_getspecific",
            "pthread_setspecific",
            "pthread_key_delete",
            "GraphicsBackendKind::D3D11",
            "GraphicsBackendKind::VulkanSDL3",
            "GraphicsBackendKind::MetalSDL3",
        ):
            self.assertIn(token, cpp_text, msg=f"Missing required OS primitive in portable_platform.cpp: {token}")


if __name__ == "__main__":
    unittest.main()
