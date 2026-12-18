"""CI-portable end-to-end tests for the Win2Win AV/EDR-friendly proxy DLL loader."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PROXY_DIR = REPO_ROOT / "tools" / "source-reconstruction" / "proxy_loader"
BUILD_SCRIPT = PROXY_DIR / "build_and_verify_proxy.py"
SECURITY_DOC = REPO_ROOT / "docs" / "security-and-av.md"


def _load_build_module():
    spec = importlib.util.spec_from_file_location("build_and_verify_proxy", BUILD_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {BUILD_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BUILD_MOD = _load_build_module()

TEST_PAYLOAD_CPP = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

BOOL WINAPI DllMain(HMODULE hmodule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        ::DisableThreadLibraryCalls(hmodule);
        ::SetEnvironmentVariableW(L"WIN2WIN_PAYLOAD_LOADED", L"1");

        wchar_t marker_path[MAX_PATH * 2] = {};
        const DWORD len = ::GetEnvironmentVariableW(
            L"WIN2WIN_TEST_MARKER_FILE", marker_path, MAX_PATH * 2
        );
        if (len > 0 && len < MAX_PATH * 2) {
            HANDLE h = ::CreateFileW(
                marker_path,
                GENERIC_WRITE,
                FILE_SHARE_READ,
                nullptr,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr
            );
            if (h != INVALID_HANDLE_VALUE) {
                const char msg[] = "PAYLOAD_LOADED_IN_PROCESS";
                DWORD written = 0;
                ::WriteFile(h, msg, static_cast<DWORD>(sizeof(msg) - 1), &written, nullptr);
                ::CloseHandle(h);
            }
        }
    }
    return TRUE;
}
"""

VERSION_HOST_CPP = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <vector>

int main() {
    DWORD handle = 0xDEADBEEFu;
    const wchar_t* target = L"C:\\Windows\\System32\\kernel32.dll";
    const DWORD size = ::GetFileVersionInfoSizeW(target, &handle);
    if (size == 0) {
        std::fprintf(stderr, "GetFileVersionInfoSizeW failed (err=%lu)\n", ::GetLastError());
        return 10;
    }

    std::vector<BYTE> buf(size);
    if (!::GetFileVersionInfoW(target, handle, size, buf.data())) {
        std::fprintf(stderr, "GetFileVersionInfoW failed (err=%lu)\n", ::GetLastError());
        return 11;
    }

    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT ffi_len = 0;
    if (!::VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffi_len) ||
        ffi == nullptr || ffi_len < sizeof(VS_FIXEDFILEINFO) ||
        ffi->dwSignature != 0xFEEF04BDu) {
        std::fprintf(stderr, "VerQueryValueW failed\n");
        return 12;
    }

    wchar_t loaded_env[32] = {};
    const DWORD env_len = ::GetEnvironmentVariableW(L"WIN2WIN_PAYLOAD_LOADED", loaded_env, 32);
    if (env_len == 0 || loaded_env[0] != L'1') {
        std::fprintf(stderr, "WIN2WIN_PAYLOAD_LOADED was not set by payload DLL\n");
        return 13;
    }

    std::printf(
        "OK version_size=%lu payload=%ls sig=0x%08lX\n",
        static_cast<unsigned long>(size),
        loaded_env,
        static_cast<unsigned long>(ffi->dwSignature)
    );
    return 0;
}
"""

DINPUT8_HOST_CPP = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>

using FnDllCanUnloadNow = HRESULT(WINAPI*)();
using FnWin2WinProxyInit = BOOL(WINAPI*)();

int main() {
    HMODULE mod = ::LoadLibraryW(L"dinput8.dll");
    if (mod == nullptr) {
        std::fprintf(stderr, "LoadLibraryW(dinput8.dll) failed (err=%lu)\n", ::GetLastError());
        return 20;
    }

    auto init_fn = reinterpret_cast<FnWin2WinProxyInit>(::GetProcAddress(mod, "Win2WinProxyInit"));
    auto unload_fn = reinterpret_cast<FnDllCanUnloadNow>(::GetProcAddress(mod, "DllCanUnloadNow"));
    if (init_fn == nullptr || unload_fn == nullptr) {
        std::fprintf(stderr, "Missing expected exports on dinput8.dll proxy\n");
        return 21;
    }

    const BOOL init_ok = init_fn();
    const HRESULT hr = unload_fn();

    wchar_t loaded_env[32] = {};
    const DWORD env_len = ::GetEnvironmentVariableW(L"WIN2WIN_PAYLOAD_LOADED", loaded_env, 32);
    if (!init_ok || env_len == 0 || loaded_env[0] != L'1') {
        std::fprintf(stderr, "dinput8 proxy failed to load payload (init_ok=%d)\n", init_ok);
        return 22;
    }

    std::printf("OK dinput8_init=%d hr=0x%08lX payload=%ls\n", init_ok, static_cast<unsigned long>(hr), loaded_env);
    ::FreeLibrary(mod);
    return 0;
}
"""


class ProxyLoaderEndToEndTest(unittest.TestCase):
    """End-to-end Win32 x86 compilation, IAT audit, forwarding, and payload-load tests."""

    @classmethod
    def setUpClass(cls) -> None:
        if sys.platform != "win32":
            raise unittest.SkipTest("Win32 MSVC proxy loader tests require Windows.")
        cls._tmpdir_obj = tempfile.TemporaryDirectory(prefix="win2win_proxy_test_")
        cls.tmpdir = Path(cls._tmpdir_obj.name)
        cls.msvc_env = BUILD_MOD.get_msvc_x86_env()
        cls.cl_exe = BUILD_MOD.resolve_cl_exe(cls.msvc_env)
        cls.audit_report = BUILD_MOD.build_and_audit_all(cls.tmpdir)

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_tmpdir_obj"):
            cls._tmpdir_obj.cleanup()

    def _compile_x86(
        self,
        src_name: str,
        source_code: str,
        out_name: str,
        extra_args: list[str],
        work_dir: Path | None = None,
    ) -> Path:
        build_dir = work_dir if work_dir is not None else self.tmpdir
        build_dir.mkdir(parents=True, exist_ok=True)
        src_path = build_dir / src_name
        src_path.write_text(source_code, encoding="utf-8")
        out_path = self.tmpdir / out_name
        cmd = [
            self.cl_exe,
            "/nologo",
            "/W4",
            "/WX",
            "/O2",
            "/MT",
            "/std:c++20",
            str(src_path),
            f"/Fe:{out_path}",
            f"/Fo:{build_dir / Path(out_name).with_suffix('.obj').name}",
            *extra_args,
        ]
        res = subprocess.run(
            cmd,
            cwd=build_dir,
            env=self.msvc_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"Compilation failed for {src_name}:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        return out_path

    def test_dinput8_and_version_iat_only_kernel32_and_zero_injection_apis(self) -> None:
        forbidden = {
            "VirtualAllocEx",
            "CreateRemoteThread",
            "WriteProcessMemory",
            "NtUnmapViewOfSection",
        }
        for dll_name in ("dinput8.dll", "version.dll"):
            dll_path = self.tmpdir / dll_name
            self.assertTrue(dll_path.is_file(), f"Missing compiled {dll_name}")
            info = BUILD_MOD.parse_pe32_imports_and_exports(dll_path)

            self.assertEqual(info["machine"], 0x014C)
            self.assertEqual(info["magic"], 0x010B)
            self.assertEqual(
                sorted(info["imports"].keys()),
                ["kernel32.dll"],
                f"{dll_name} must statically import ONLY kernel32.dll",
            )
            imported_apis = {api for funcs in info["imports"].values() for api in funcs}
            self.assertEqual(
                imported_apis & forbidden,
                set(),
                f"{dll_name} must not import any remote-injection APIs",
            )

    def test_expected_exports_present_undecorated(self) -> None:
        self.assertTrue(self.audit_report["dinput8"]["verified"])
        self.assertTrue(self.audit_report["version"]["verified"])
        self.assertEqual(
            set(BUILD_MOD.DINPUT8_EXPECTED_EXPORTS) - set(self.audit_report["dinput8"]["exports"]),
            set(),
        )
        self.assertEqual(
            set(BUILD_MOD.VERSION_EXPECTED_EXPORTS) - set(self.audit_report["version"]["exports"]),
            set(),
        )

    def test_version_proxy_forwards_system32_and_loads_payload_in_process(self) -> None:
        payload_dll = self._compile_x86(
            "test_payload.cpp",
            TEST_PAYLOAD_CPP,
            "test_payload.dll",
            ["/LD", "/link", "/MACHINE:X86", "/Brepro", "kernel32.lib"],
        )
        host_exe = self._compile_x86(
            "version_host.cpp",
            VERSION_HOST_CPP,
            "version_host.exe",
            ["/EHsc", "/link", "/MACHINE:X86", "/Brepro", "version.lib", "kernel32.lib"],
            work_dir=self.tmpdir / "host_build",
        )

        marker_file = self.tmpdir / "version_payload_marker.txt"
        run_env = os.environ.copy()
        run_env["WIN2WIN_PROXY_TARGET_DLL"] = str(payload_dll)
        run_env["WIN2WIN_TEST_MARKER_FILE"] = str(marker_file)
        run_env.pop("WIN2WIN_PAYLOAD_LOADED", None)

        res = subprocess.run(
            [str(host_exe)],
            cwd=self.tmpdir,
            env=run_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"version_host.exe failed (exit={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        self.assertIn("OK version_size=", res.stdout)
        self.assertIn("payload=1", res.stdout)
        self.assertIn("sig=0xFEEF04BD", res.stdout)
        self.assertTrue(marker_file.is_file(), "Payload DLL did not write marker file on load")
        self.assertEqual(marker_file.read_text(encoding="utf-8"), "PAYLOAD_LOADED_IN_PROCESS")

    def test_dinput8_proxy_forwards_and_loads_payload_in_process(self) -> None:
        payload_dll = self.tmpdir / "test_payload.dll"
        if not payload_dll.is_file():
            payload_dll = self._compile_x86(
                "test_payload.cpp",
                TEST_PAYLOAD_CPP,
                "test_payload.dll",
                ["/LD", "/link", "/MACHINE:X86", "/Brepro", "kernel32.lib"],
            )
        host_exe = self._compile_x86(
            "dinput8_host.cpp",
            DINPUT8_HOST_CPP,
            "dinput8_host.exe",
            ["/link", "/MACHINE:X86", "/Brepro", "kernel32.lib"],
        )

        marker_file = self.tmpdir / "dinput8_payload_marker.txt"
        run_env = os.environ.copy()
        run_env["WIN2WIN_PROXY_TARGET_DLL"] = str(payload_dll)
        run_env["WIN2WIN_TEST_MARKER_FILE"] = str(marker_file)
        run_env.pop("WIN2WIN_PAYLOAD_LOADED", None)

        res = subprocess.run(
            [str(host_exe)],
            cwd=self.tmpdir,
            env=run_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"dinput8_host.exe failed (exit={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        self.assertIn("OK dinput8_init=1", res.stdout)
        self.assertIn("payload=1", res.stdout)
        self.assertTrue(marker_file.is_file(), "Payload DLL did not write marker file via dinput8 proxy")
        self.assertEqual(marker_file.read_text(encoding="utf-8"), "PAYLOAD_LOADED_IN_PROCESS")

    def test_security_and_av_documentation_present(self) -> None:
        self.assertTrue(SECURITY_DOC.is_file(), f"Missing {SECURITY_DOC}")
        text = SECURITY_DOC.read_text(encoding="utf-8")
        for needle in (
            "CREATE_SUSPENDED",
            "CreateRemoteThread",
            "dinput8.dll",
            "version.dll",
            "signtool",
            "RFC 3161",
            "sandbox_runner.py",
            "safe_pe_parser.py",
        ):
            self.assertIn(needle, text, f"docs/security-and-av.md missing expected topic: {needle}")


if __name__ == "__main__":
    unittest.main()
