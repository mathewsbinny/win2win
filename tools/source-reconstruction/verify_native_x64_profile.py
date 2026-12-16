"""Stage S5 end-to-end native x64 compilation and 1:1 behavioral parity verifier.

Widens the recovered Phase 1 BFBC2 C++ sources (`thread_handle_table` and
`startup_slots_01405b80`) with `widen_x64.py`, lowers x86-only inline x87 asm
fallbacks in the widened output copy to `<cmath>`, compiles the widened sources
together with a native Win64 parity driver into a real AMD64 PE32+ executable
(`native_x64_parity.exe`), verifies the PE header with `pefile`
(`Machine == 0x8664`, `Magic == 0x20B`), and executes N fresh native x64 runs
verifying behavioral parity across all recovered functions and real Win64
`InitializeCriticalSection`/`DeleteCriticalSection` and `TlsAlloc`/`TlsFree`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.native-x64-parity.v1"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B

TARGET_MODULES: tuple[dict[str, Any], ...] = (
    {
        "module": "thread_handle_table",
        "sources": [
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.hpp",
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.cpp",
        ],
        "fixed_wire_structs": ["CriticalSection32", "ThreadHandleTable32"],
    },
    {
        "module": "startup_slots_01405b80",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.hpp",
            PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.cpp",
        ],
        "fixed_wire_structs": ["SinCosEntry32", "SinCosTable91", "TlsCleanupState32"],
    },
)

PARITY_DRIVER_SOURCE = r"""#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "thread_handle_table.hpp"
#include "startup_slots_01405b80.hpp"

using namespace win2win::recovered;

namespace {

constexpr std::uint32_t kStillActiveCode = 0x103u;
constexpr std::uint32_t kTlsOutOfIndexesVal = 0xFFFFFFFFu;

struct Win64RuntimeState {
    CRITICAL_SECTION real_cs;
    bool cs_initialized = false;
    bool cs_deleted = false;
    int cs_init_calls = 0;
    int cs_delete_calls = 0;
    int cs_enter_calls = 0;
    int cs_leave_calls = 0;
    int cs_lock_depth = 0;
    bool cs_lock_balanced = true;

    int atexit_calls = 0;
    void (*last_atexit_fn)() = nullptr;

    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    int tls_free_successes = 0;
    std::uint32_t last_tls_freed = kTlsOutOfIndexesVal;

    int close_calls = 0;
    std::uint32_t closed_handles[128] = {};
};

Win64RuntimeState g_rt;

void bridge_initialize_cs(CriticalSection32* guest_cs) {
    ::InitializeCriticalSection(&g_rt.real_cs);
    g_rt.cs_initialized = true;
    g_rt.cs_deleted = false;
    ++g_rt.cs_init_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = -1;
        guest_cs->recursion_count = 0;
    }
}

void bridge_delete_cs(CriticalSection32* guest_cs) {
    ::DeleteCriticalSection(&g_rt.real_cs);
    g_rt.cs_deleted = true;
    ++g_rt.cs_delete_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = 0;
    }
}

void bridge_enter_cs(CriticalSection32* guest_cs) {
    ::EnterCriticalSection(&g_rt.real_cs);
    ++g_rt.cs_enter_calls;
    ++g_rt.cs_lock_depth;
    if (guest_cs != nullptr) {
        ++guest_cs->recursion_count;
    }
}

void bridge_leave_cs(CriticalSection32* guest_cs) {
    if (g_rt.cs_lock_depth <= 0) {
        g_rt.cs_lock_balanced = false;
    }
    --g_rt.cs_lock_depth;
    ++g_rt.cs_leave_calls;
    if (guest_cs != nullptr) {
        --guest_cs->recursion_count;
    }
    ::LeaveCriticalSection(&g_rt.real_cs);
}

int bridge_get_exit_code_thread(std::uint32_t handle, std::uint32_t* out_code) {
    if (out_code == nullptr) {
        return 0;
    }
    switch (handle) {
        case 0x1001u:
        case 0x1004u:
            *out_code = kStillActiveCode;
            return 1;
        case 0x1002u:
            *out_code = 0u; // exited cleanly
            return 1;
        case 0x1003u:
            *out_code = 7u; // exited with non-zero code
            return 1;
        case 0x1005u:
            *out_code = kStillActiveCode;
            return 0; // GetExitCodeThread failed -> must still be closed
        default:
            *out_code = 0u;
            return 0;
    }
}

int bridge_close_handle(std::uint32_t handle) {
    if (g_rt.close_calls < 128) {
        g_rt.closed_handles[g_rt.close_calls] = handle;
    }
    ++g_rt.close_calls;
    return 1;
}

std::uint32_t bridge_tls_alloc() {
    ++g_rt.tls_alloc_calls;
    return static_cast<std::uint32_t>(::TlsAlloc());
}

int bridge_tls_free(std::uint32_t index) {
    ++g_rt.tls_free_calls;
    g_rt.last_tls_freed = index;
    const BOOL ok = ::TlsFree(static_cast<DWORD>(index));
    if (ok != 0) {
        ++g_rt.tls_free_successes;
    }
    return ok != 0 ? 1 : 0;
}

int bridge_register_atexit(void (*fn)()) {
    ++g_rt.atexit_calls;
    g_rt.last_atexit_fn = fn;
    return 0;
}

void dummy_cleanup_a() {}
void dummy_cleanup_b() {}
void dummy_cleanup_c() {}

bool approx_eq(float a, float b, float tol = 1e-5f) {
    return std::fabs(a - b) <= tol;
}

bool check_thread_handle_table() {
    StartupRuntimeOps ops{};
    ops.initialize_cs = &bridge_initialize_cs;
    ops.delete_cs = &bridge_delete_cs;
    ops.enter_cs = &bridge_enter_cs;
    ops.leave_cs = &bridge_leave_cs;
    ops.get_exit_code_thread = &bridge_get_exit_code_thread;
    ops.close_handle = &bridge_close_handle;
    ops.tls_alloc = &bridge_tls_alloc;
    ops.register_atexit = &bridge_register_atexit;

    ThreadHandleTable32 table{};
    std::memset(&table, 0, sizeof(table));

    recovered_init_thread_table(&table, &ops, &dummy_cleanup_a);
    if (!g_rt.cs_initialized || g_rt.cs_init_calls != 1 ||
        g_rt.atexit_calls != 1 || g_rt.last_atexit_fn != &dummy_cleanup_a) {
        return false;
    }

    // Populate handles across slots:
    //   slot 0: 0x1001 -> STILL_ACTIVE (must stay open on force=0)
    //   slot 1: 0x1002 -> exited (code 0) (must close on force=0)
    //   slot 5: 0x1003 -> exited (code 7) (must close on force=0)
    //   slot 12: 0x1004 -> STILL_ACTIVE (must stay open on force=0)
    //   slot 127: 0x1005 -> GetExitCodeThread fails (must close on force=0)
    table.handles[0] = 0x1001u;
    table.handles[1] = 0x1002u;
    table.handles[5] = 0x1003u;
    table.handles[12] = 0x1004u;
    table.handles[127] = 0x1005u;

    // Pass 1: force = 0
    recovered_thread_table_close_all(&table, 0u, &ops);
    if (g_rt.close_calls != 3) {
        return false;
    }
    if (g_rt.closed_handles[0] != 0x1002u ||
        g_rt.closed_handles[1] != 0x1003u ||
        g_rt.closed_handles[2] != 0x1005u) {
        return false;
    }
    if (table.handles[0] != 0x1001u ||
        table.handles[1] != 0u ||
        table.handles[5] != 0u ||
        table.handles[12] != 0x1004u ||
        table.handles[127] != 0u) {
        return false;
    }
    if (g_rt.cs_enter_calls != 1 || g_rt.cs_leave_calls != 1 || g_rt.cs_lock_depth != 0) {
        return false;
    }

    // Pass 2: force = 1 (must close remaining STILL_ACTIVE handles)
    recovered_thread_table_close_all(&table, 1u, &ops);
    if (g_rt.close_calls != 5) {
        return false;
    }
    if (g_rt.closed_handles[3] != 0x1001u ||
        g_rt.closed_handles[4] != 0x1004u) {
        return false;
    }
    for (std::size_t i = 0; i < ThreadHandleTable32::kSlotCount; ++i) {
        if (table.handles[i] != 0u) {
            return false;
        }
    }

    // Repopulate one STILL_ACTIVE handle and verify cleanup force-closes + deletes CS
    table.handles[42] = 0x1001u;
    recovered_cleanup_thread_table(&table, &ops);
    if (g_rt.close_calls != 6 || g_rt.closed_handles[5] != 0x1001u || table.handles[42] != 0u) {
        return false;
    }
    if (!g_rt.cs_deleted || g_rt.cs_delete_calls != 1 ||
        !g_rt.cs_lock_balanced || g_rt.cs_lock_depth != 0 ||
        g_rt.cs_enter_calls != 3 || g_rt.cs_leave_calls != 3) {
        return false;
    }

    return true;
}

bool check_tls_and_atomic() {
    StartupRuntimeOps ops{};
    ops.tls_alloc = &bridge_tls_alloc;

    StartupSlots01405b80Ops slot_ops{};
    slot_ops.tls_free = &bridge_tls_free;
    slot_ops.register_atexit = &bridge_register_atexit;

    // 1. recovered_init_tls_slot allocates real Win64 TLS index when unset
    std::uint32_t tls_slot = kTlsOutOfIndexesVal;
    recovered_init_tls_slot(&tls_slot, &ops);
    if (tls_slot == kTlsOutOfIndexesVal || g_rt.tls_alloc_calls != 1) {
        return false;
    }

    // Calling again when already allocated must be a no-op
    const std::uint32_t first_slot = tls_slot;
    recovered_init_tls_slot(&tls_slot, &ops);
    if (tls_slot != first_slot || g_rt.tls_alloc_calls != 1) {
        return false;
    }

    // Verify real Win64 TLS storage round-trip on the allocated index
    void* sentinel = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x00007FF123456780ull));
    if (::TlsSetValue(static_cast<DWORD>(tls_slot), sentinel) == 0) {
        ::TlsFree(static_cast<DWORD>(tls_slot));
        return false;
    }
    if (::TlsGetValue(static_cast<DWORD>(tls_slot)) != sentinel) {
        ::TlsFree(static_cast<DWORD>(tls_slot));
        return false;
    }

    // 2. recovered_init_tls_free_atexit + recovered_cleanup_tls_free
    const int atexit_before = g_rt.atexit_calls;
    recovered_init_tls_free_atexit(&slot_ops, &dummy_cleanup_c);
    if (g_rt.atexit_calls != atexit_before + 1 || g_rt.last_atexit_fn != &dummy_cleanup_c) {
        ::TlsFree(static_cast<DWORD>(tls_slot));
        return false;
    }

    // skip_free = 1 must NOT free the TLS slot
    TlsCleanupState32 skip_state{};
    skip_state.tls_index = tls_slot;
    skip_state.skip_free = 1u;
    recovered_cleanup_tls_free(&skip_state, &slot_ops);
    if (g_rt.tls_free_calls != 0) {
        return false;
    }

    // skip_free = 0 must call real Win64 TlsFree and succeed
    TlsCleanupState32 free_state{};
    free_state.tls_index = tls_slot;
    free_state.skip_free = 0u;
    recovered_cleanup_tls_free(&free_state, &slot_ops);
    if (g_rt.tls_free_calls != 1 || g_rt.tls_free_successes != 1 || g_rt.last_tls_freed != tls_slot) {
        return false;
    }

    // 3. recovered_init_atomic_reset
    volatile long atomic_flag = 0x12345678L;
    const std::uint32_t prev1 = recovered_init_atomic_reset(&atomic_flag);
    if (prev1 != 0x12345678u || atomic_flag != 0L) {
        return false;
    }
    const std::uint32_t prev2 = recovered_init_atomic_reset(&atomic_flag);
    if (prev2 != 0u || atomic_flag != 0L) {
        return false;
    }

    return true;
}

bool check_sincos_table() {
    SinCosTable91 table{};
    std::memset(&table, 0xCC, sizeof(table));

    SinCosTable91* ret = recovered_sincos_table_ctor(&table);
    if (ret != &table) {
        return false;
    }

    for (std::size_t deg = 0; deg < SinCosTable91::kEntryCount; ++deg) {
        const float s = table.entries[deg].sin_val;
        const float c = table.entries[deg].cos_val;
        if (!std::isfinite(s) || !std::isfinite(c)) {
            return false;
        }
        if (s < 0.0f || s > 1.0f || c < 0.0f || c > 1.0f) {
            return false;
        }
        const float norm2 = s * s + c * c;
        if (std::fabs(norm2 - 1.0f) > 1e-4f) {
            return false;
        }
        if (deg > 0) {
            if (s < table.entries[deg - 1].sin_val) {
                return false;
            }
            if (c > table.entries[deg - 1].cos_val) {
                return false;
            }
        }
    }

    // Exact expected trig checks at 0, 30, 45, 60, 90 degrees
    const float half = 0.5f;
    const float sqrt2_over_2 = 0.70710678f;
    const float sqrt3_over_2 = 0.86602540f;

    if (!approx_eq(table.entries[0].sin_val, 0.0f) ||
        !approx_eq(table.entries[0].cos_val, 1.0f)) {
        return false;
    }
    if (!approx_eq(table.entries[30].sin_val, half) ||
        !approx_eq(table.entries[30].cos_val, sqrt3_over_2)) {
        return false;
    }
    if (!approx_eq(table.entries[45].sin_val, sqrt2_over_2) ||
        !approx_eq(table.entries[45].cos_val, sqrt2_over_2)) {
        return false;
    }
    if (!approx_eq(table.entries[60].sin_val, sqrt3_over_2) ||
        !approx_eq(table.entries[60].cos_val, half)) {
        return false;
    }
    if (!approx_eq(table.entries[90].sin_val, 1.0f) ||
        !approx_eq(table.entries[90].cos_val, 0.0f)) {
        return false;
    }

    // Also verify wrapper recovered_init_sincos_table
    SinCosTable91 table2{};
    if (recovered_init_sincos_table(&table2) != &table2) {
        return false;
    }
    if (std::memcmp(&table, &table2, sizeof(table)) != 0) {
        return false;
    }

    return true;
}

bool check_vtable_reset() {
    StartupSlots01405b80Ops ops{};
    ops.register_atexit = &bridge_register_atexit;

    const int before = g_rt.atexit_calls;
    recovered_init_vtable_reset_atexit(&ops, &dummy_cleanup_b);
    if (g_rt.atexit_calls != before + 1 || g_rt.last_atexit_fn != &dummy_cleanup_b) {
        return false;
    }

    std::uint32_t vtable_slot = 0xDEADBEEFu;
    recovered_cleanup_vtable_reset(&vtable_slot);
    if (vtable_slot != kResetVtablePointer || vtable_slot != 0x01409E74u) {
        return false;
    }

    return true;
}

} // namespace

int main() {
    const bool is_64bit = (sizeof(void*) == 8);
    const bool ok_tht = check_thread_handle_table();
    const bool ok_tls_atomic = check_tls_and_atomic();
    const bool ok_sincos = check_sincos_table();
    const bool ok_vtable = check_vtable_reset();
    const bool all_ok = is_64bit && ok_tht && ok_tls_atomic && ok_sincos && ok_vtable;

    std::printf(
        "{\"is_64bit\":%s,\"thread_handle_table\":%s,\"tls_and_atomic\":%s,"
        "\"sincos_table\":%s,\"vtable_reset\":%s,\"all_passed\":%s,"
        "\"win64_cs_init\":%d,\"win64_cs_delete\":%d,"
        "\"win64_tls_alloc\":%d,\"win64_tls_free\":%d}\n",
        is_64bit ? "true" : "false",
        ok_tht ? "true" : "false",
        ok_tls_atomic ? "true" : "false",
        ok_sincos ? "true" : "false",
        ok_vtable ? "true" : "false",
        all_ok ? "true" : "false",
        g_rt.cs_init_calls,
        g_rt.cs_delete_calls,
        g_rt.tls_alloc_calls,
        g_rt.tls_free_successes);

    return all_ok ? 0 : 1;
}
"""


def lower_x86_inline_asm_for_x64(cpp_path: Path) -> list[dict[str, str]]:
    """Lower x86-only MSVC __asm x87 trig fallbacks in widened x64 copies to <cmath>."""
    text = cpp_path.read_text(encoding="utf-8")
    changes: list[dict[str, str]] = []

    sin_pat = re.compile(
        r"(inline\s+float\s+x87_sinf\s*\(\s*float\s+angle\s*\)\s*\{.*?#else\s*\r?\n)"
        r"([ \t]*\(void\)angle;[ \t]*\r?\n)"
        r"(#endif)",
        re.DOTALL,
    )
    cos_pat = re.compile(
        r"(inline\s+float\s+x87_cosf\s*\(\s*float\s+angle\s*\)\s*\{.*?#else\s*\r?\n)"
        r"([ \t]*\(void\)angle;[ \t]*\r?\n)"
        r"(#endif)",
        re.DOTALL,
    )

    updated = text
    if sin_pat.search(updated):
        updated = sin_pat.sub(r"\1    result = std::sinf(angle);\n\3", updated, count=1)
        changes.append(
            {
                "file": cpp_path.as_posix(),
                "symbol": "x87_sinf",
                "lowering": "x86 __asm fsin fallback -> std::sinf(angle)",
            }
        )
    if cos_pat.search(updated):
        updated = cos_pat.sub(r"\1    result = std::cosf(angle);\n\3", updated, count=1)
        changes.append(
            {
                "file": cpp_path.as_posix(),
                "symbol": "x87_cosf",
                "lowering": "x86 __asm fcos fallback -> std::cosf(angle)",
            }
        )

    if changes:
        if not re.search(r"#\s*include\s*<cmath>", updated):
            updated = "#include <cmath>\n" + updated
        cpp_path.write_text(updated, encoding="utf-8")

    return changes


def _is_x64_cl(cl_path: Path) -> bool:
    norm = str(cl_path).replace("/", "\\").lower()
    if "\\x64\\cl.exe" in norm:
        return True
    try:
        proc = subprocess.run(
            [str(cl_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        banner = (proc.stdout + "\n" + proc.stderr).lower()
        return "for x64" in banner or "for amd64" in banner
    except Exception:
        return False


def _find_vcvars64() -> Path | None:
    for base in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not base.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            year_dir = base / year
            if not year_dir.is_dir():
                continue
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                cand = year_dir / edition / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if cand.is_file():
                    return cand
    return None


def _capture_vcvars64_env(vcvars64: Path) -> dict[str, str]:
    cmd = f'call "{vcvars64}" >nul && set'
    proc = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    env: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env


def detect_x64_compiler(
    preferred: str = "auto",
) -> tuple[str, Path, dict[str, str]]:
    """Auto-detect an available native x64 C++ compiler and build environment.

    Returns (kind, executable_path, env_dict) where kind is one of:
    'cl', 'clang++', 'clang-cl'.
    """
    env = os.environ.copy()

    def _ensure_msvc_lib_env(cur_env: dict[str, str]) -> dict[str, str]:
        if cur_env.get("LIB") and cur_env.get("INCLUDE"):
            return cur_env
        vcvars = _find_vcvars64()
        if vcvars is not None:
            return _capture_vcvars64_env(vcvars)
        return cur_env

    if preferred in ("auto", "cl"):
        cl_which = shutil.which("cl", path=env.get("PATH"))
        if cl_which and _is_x64_cl(Path(cl_which)):
            return "cl", Path(cl_which).resolve(), env
        if preferred == "cl":
            vcvars = _find_vcvars64()
            if vcvars is not None:
                vc_env = _capture_vcvars64_env(vcvars)
                cl_vc = shutil.which("cl", path=vc_env.get("PATH"))
                if cl_vc and _is_x64_cl(Path(cl_vc)):
                    return "cl", Path(cl_vc).resolve(), vc_env
            raise RuntimeError("MSVC x64 cl.exe not found on PATH or via vcvars64.bat")

    if preferred in ("auto", "clang++"):
        clangxx = shutil.which("clang++", path=env.get("PATH"))
        cand = Path(clangxx).resolve() if clangxx else widen_x64.find_clang()
        if cand is not None and cand.stem.lower() == "clang++":
            return "clang++", cand, _ensure_msvc_lib_env(env)
        if preferred == "clang++":
            raise RuntimeError("clang++ not found")

    if preferred in ("auto", "clang-cl"):
        clangcl = shutil.which("clang-cl", path=env.get("PATH"))
        if clangcl:
            return "clang-cl", Path(clangcl).resolve(), _ensure_msvc_lib_env(env)
        cand = widen_x64.find_clang()
        if cand is not None and cand.stem.lower() == "clang-cl":
            return "clang-cl", cand, _ensure_msvc_lib_env(env)
        if preferred == "clang-cl":
            raise RuntimeError("clang-cl not found")

    # Last-resort auto fallback: load vcvars64.bat and use cl.exe
    vcvars = _find_vcvars64()
    if vcvars is not None:
        vc_env = _capture_vcvars64_env(vcvars)
        cl_vc = shutil.which("cl", path=vc_env.get("PATH"))
        if cl_vc and _is_x64_cl(Path(cl_vc)):
            return "cl", Path(cl_vc).resolve(), vc_env

    raise RuntimeError(
        "No x64 C++ compiler found (checked cl.exe x64, clang++, clang-cl, and vcvars64.bat)"
    )


def compile_native_x64_exe(
    *,
    compiler_kind: str,
    compiler_path: Path,
    build_env: dict[str, str],
    sources: list[Path],
    include_dirs: list[Path],
    out_exe: Path,
    obj_dir: Path,
) -> list[str]:
    """Compile widened sources and parity driver into a native AMD64 PE32+ exe."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    out_exe.parent.mkdir(parents=True, exist_ok=True)

    if compiler_kind == "cl":
        cmd = [
            str(compiler_path),
            "/nologo",
            "/std:c++17",
            "/EHsc",
            "/O2",
            "/W3",
        ]
        for inc in include_dirs:
            cmd.extend(["/I", str(inc)])
        cmd.extend(str(s) for s in sources)
        cmd.append(f"/Fo{obj_dir}\\")
        cmd.append(f"/Fe{out_exe}")
        cmd.extend(["/link", "kernel32.lib"])
    elif compiler_kind == "clang-cl":
        cmd = [
            str(compiler_path),
            "/m64",
            "/nologo",
            "/std:c++17",
            "/EHsc",
            "/O2",
            "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
        ]
        for inc in include_dirs:
            cmd.extend(["/I", str(inc)])
        cmd.extend(str(s) for s in sources)
        cmd.append(f"/Fo{obj_dir}\\")
        cmd.append(f"/Fe{out_exe}")
        cmd.extend(["/link", "kernel32.lib"])
    elif compiler_kind == "clang++":
        cmd = [
            str(compiler_path),
            "--target=x86_64-pc-windows-msvc",
            "-std=c++17",
            "-O2",
            "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
        ]
        for inc in include_dirs:
            cmd.extend(["-I", str(inc)])
        cmd.extend(str(s) for s in sources)
        cmd.extend(["-o", str(out_exe), "-lkernel32"])
    else:
        raise ValueError(f"Unsupported compiler kind: {compiler_kind}")

    proc = subprocess.run(
        cmd,
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if proc.returncode != 0 or not out_exe.is_file():
        raise RuntimeError(
            f"Native x64 compilation failed (rc={proc.returncode}) with {compiler_kind}:\n"
            f"CMD: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return cmd


def inspect_pe_x64(exe_path: Path) -> dict[str, Any]:
    """Verify via pefile that the compiled binary is AMD64 PE32+."""
    pe = pefile.PE(str(exe_path), fast_load=True)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
    finally:
        pe.close()

    is_amd64 = machine == IMAGE_FILE_MACHINE_AMD64
    is_pe32_plus = magic == PE32_PLUS_MAGIC
    return {
        "path": exe_path.as_posix(),
        "machine_raw": machine,
        "machine_hex": f"0x{machine:04X}",
        "machine": "AMD64" if is_amd64 else f"UNKNOWN(0x{machine:04X})",
        "magic_raw": magic,
        "magic_hex": f"0x{magic:03X}",
        "is_amd64": is_amd64,
        "is_pe32_plus": is_pe32_plus,
        "verified": is_amd64 and is_pe32_plus,
    }


def run_verification(
    out_dir: Path,
    *,
    launches: int = 10,
    compiler: str = "auto",
) -> dict[str, Any]:
    if launches < 1:
        raise ValueError("--launches must be >= 1")

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    widened_root = out_dir / "widened"
    manifests_dir = out_dir / "manifests"
    widened_root.mkdir(parents=True, exist_ok=True)
    manifests_dir.mkdir(parents=True, exist_ok=True)

    widening_reports: dict[str, Any] = {}
    widened_cpp_files: list[Path] = []
    widened_inc_dirs: list[Path] = []
    lowering_records: list[dict[str, str]] = []
    widening_all_passed = True

    for mod in TARGET_MODULES:
        mod_name = mod["module"]
        manifest_path = manifests_dir / f"{mod_name}.manifest.json"
        manifest_payload = {
            "schema": widen_x64.MANIFEST_SCHEMA,
            "module": mod_name,
            "sources": [str(p.resolve()) for p in mod["sources"]],
            "fixed_wire_structs": mod["fixed_wire_structs"],
            "rewrite_win32_apis": True,
            "strip_x86_calling_conventions": True,
        }
        manifest_path.write_text(
            json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8"
        )

        mod_out = widened_root / mod_name
        w_report = widen_x64.run_widening(manifest_path, mod_out)
        widening_reports[mod_name] = w_report

        if w_report.get("status") != "passed":
            widening_all_passed = False
            continue

        for file_rep in w_report.get("files", []):
            out_file_str = file_rep.get("output")
            if not out_file_str:
                continue
            out_file = Path(out_file_str)
            if out_file.suffix.lower() in (".h", ".hpp"):
                if out_file.parent not in widened_inc_dirs:
                    widened_inc_dirs.append(out_file.parent)
            elif out_file.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                lowering_records.extend(lower_x86_inline_asm_for_x64(out_file))
                widened_cpp_files.append(out_file)

    if not widening_all_passed:
        raise RuntimeError(
            "One or more modules failed widen_x64 verification; aborting x64 build."
        )

    driver_cpp = out_dir / "native_x64_parity_driver.cpp"
    driver_cpp.write_text(PARITY_DRIVER_SOURCE, encoding="utf-8")

    compiler_kind, compiler_path, build_env = detect_x64_compiler(compiler)
    exe_path = out_dir / "native_x64_parity.exe"
    obj_dir = out_dir / "obj"

    compile_cmd = compile_native_x64_exe(
        compiler_kind=compiler_kind,
        compiler_path=compiler_path,
        build_env=build_env,
        sources=[*widened_cpp_files, driver_cpp],
        include_dirs=widened_inc_dirs,
        out_exe=exe_path,
        obj_dir=obj_dir,
    )

    pe_info = inspect_pe_x64(exe_path)
    if not pe_info["verified"]:
        raise RuntimeError(
            f"Compiled executable is not AMD64 PE32+: "
            f"Machine={pe_info['machine_hex']}, Magic={pe_info['magic_hex']}"
        )

    launch_results: list[dict[str, Any]] = []
    durations_ms: list[float] = []

    for idx in range(launches):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(exe_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        durations_ms.append(elapsed_ms)

        parsed_checks: dict[str, Any] | None = None
        parse_error: str | None = None
        stdout_clean = proc.stdout.strip()
        if stdout_clean:
            try:
                parsed_checks = json.loads(stdout_clean.splitlines()[-1])
            except json.JSONDecodeError as exc:
                parse_error = str(exc)

        launch_passed = (
            proc.returncode == 0
            and parsed_checks is not None
            and parsed_checks.get("all_passed") is True
            and parsed_checks.get("is_64bit") is True
            and parsed_checks.get("win64_cs_init") == 1
            and parsed_checks.get("win64_cs_delete") == 1
            and parsed_checks.get("win64_tls_alloc") == 1
            and parsed_checks.get("win64_tls_free") == 1
        )
        launch_results.append(
            {
                "launch_index": idx + 1,
                "returncode": proc.returncode,
                "duration_ms": round(elapsed_ms, 3),
                "passed": launch_passed,
                "checks": parsed_checks,
                "parse_error": parse_error,
                "stderr": proc.stderr.strip(),
            }
        )

    all_passed = (
        widening_all_passed
        and pe_info["verified"]
        and len(launch_results) == launches
        and all(lr["passed"] for lr in launch_results)
    )

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "machine": pe_info["machine"],
        "pe": pe_info,
        "compiler": {
            "kind": compiler_kind,
            "path": compiler_path.as_posix(),
            "command": compile_cmd,
        },
        "widening_reports": widening_reports,
        "x64_inline_asm_lowering": lowering_records,
        "launches": len(launch_results),
        "median_ms": round(statistics.median(durations_ms), 3) if durations_ms else 0.0,
        "launch_results": launch_results,
        "all_passed": all_passed,
    }

    report_path = out_dir / "native-x64-parity-report.json"
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Stage S5 native x64 widening, compilation, PE32+ verification, "
            "and multi-launch behavioral parity verifier."
        )
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory for widened sources, native_x64_parity.exe, and report.",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native x64 executions to run (default: 10).",
    )
    parser.add_argument(
        "--compiler",
        choices=("auto", "cl", "clang++", "clang-cl"),
        default="auto",
        help="Native x64 compiler to use (default: auto).",
    )
    args = parser.parse_args(argv)

    try:
        report = run_verification(
            args.out,
            launches=args.launches,
            compiler=args.compiler,
        )
    except Exception as exc:
        print(f"verify_native_x64_profile error: {exc}", file=sys.stderr)
        return 2

    print(
        f"verify_native_x64_profile: machine={report['machine']} "
        f"compiler={report['compiler']['kind']} "
        f"launches={report['launches']} "
        f"median_ms={report['median_ms']} "
        f"all_passed={report['all_passed']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
