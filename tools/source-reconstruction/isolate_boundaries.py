#!/usr/bin/env python3
"""Win2Win Clean-Room External Boundary Subsystem Classifier & Isolator.

Automatically detects external boundary dependencies (online networking,
third-party middleware, and external platform services) from a PE32/PE32+
binary or import manifest and emits clean, editable C++17 interface folders:

  <out>/src/boundaries/online/
  <out>/src/boundaries/middleware/
  <out>/src/boundaries/platform_services/
  <out>/src/boundaries/CMakeLists.txt
  <out>/src/boundaries/README.md
  <out>/boundary_manifest.json

Strictly clean-room: makes external boundaries transparent and maintainable
behind explicit C++ interfaces so legal owners, studios, or preservation
maintainers can inspect endpoints, retarget retired master servers, or swap
modern libraries cleanly without modifying core reconstructed game logic.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

import pefile

SCHEMA = "win2win.boundary-isolation.v1"

# Ordered glob rules matching lowercase DLL names to boundary buckets.
ONLINE_DLL_PATTERNS: tuple[str, ...] = (
    "ws2_32.dll",
    "wsock32.dll",
    "mswsock.dll",
    "winhttp.dll",
    "wininet.dll",
    "urlmon.dll",
    "iphlpapi.dll",
    "dnsapi.dll",
    "secur32.dll",
    "schannel.dll",
    "wlanapi.dll",
    "netapi32.dll",
    "rasapi32.dll",
    "httpapi.dll",
)

MIDDLEWARE_DLL_PATTERNS: tuple[str, ...] = (
    "binkw32.dll",
    "binkw64.dll",
    "bink2w32.dll",
    "bink2w64.dll",
    "fmod*.dll",
    "mss32.dll",
    "mss64.dll",
    "miles*.dll",
    "openal*.dll",
    "eax*.dll",
    "physx*.dll",
    "nxcharacter*.dll",
    "cudart*.dll",
    "granny2*.dll",
    "scaleform*.dll",
    "speedtree*.dll",
    "wwise*.dll",
    "vorbis*.dll",
    "ogg*.dll",
    "zlib*.dll",
    "d3dx9*.dll",
    "d3dx10*.dll",
    "d3dx11*.dll",
    "xinput*.dll",
    "xaudio*.dll",
    "x3daudio*.dll",
    "dinput8.dll",
    "dsound.dll",
    "nvapi*.dll",
    "atiadl*.dll",
    "amd_ags*.dll",
)

PLATFORM_SERVICE_DLL_PATTERNS: tuple[str, ...] = (
    "steam_api*.dll",
    "xlive.dll",
    "gfwl*.dll",
    "galaxy*.dll",
    "uplay*.dll",
    "eos*.dll",
    "eossdk*.dll",
    "origin*.dll",
    "eadm*.dll",
    "activation*.dll",
    "pbcl.dll",
    "pbsv.dll",
    "pbag.dll",
    "punkbuster*.dll",
    "easyanticheat*.dll",
    "battleye*.dll",
    "beclient*.dll",
    "wintrust.dll",
    "crypt32.dll",
    "msi.dll",
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _matches_any(dll_lower: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(dll_lower, pat) for pat in patterns)


def classify_dll(dll_name: str) -> str:
    """Classify a DLL name into online, middleware, platform_services, or core_os."""
    low = dll_name.strip().lower()
    if _matches_any(low, ONLINE_DLL_PATTERNS):
        return "online"
    if _matches_any(low, PLATFORM_SERVICE_DLL_PATTERNS):
        return "platform_services"
    if _matches_any(low, MIDDLEWARE_DLL_PATTERNS):
        return "middleware"
    return "core_os"


def extract_pe_imports(pe_path: Path) -> dict[str, list[str]]:
    """Extract imported DLL -> sorted symbol names from a PE32/PE32+ file."""
    pe = pefile.PE(str(pe_path), fast_load=False)
    try:
        imports: dict[str, list[str]] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="replace")
                syms: list[str] = []
                for imp in entry.imports:
                    if imp.name:
                        syms.append(imp.name.decode("utf-8", errors="replace"))
                    elif imp.ordinal is not None:
                        syms.append(f"ordinal_{imp.ordinal}")
                imports[dll_name] = sorted(set(syms))
        return imports
    finally:
        pe.close()


def classify_imports(imports_by_dll: dict[str, list[str]]) -> dict[str, dict[str, list[str]]]:
    """Partition imported DLLs and symbols into clean-room boundary buckets."""
    buckets: dict[str, dict[str, list[str]]] = {
        "online": {},
        "middleware": {},
        "platform_services": {},
        "core_os": {},
    }
    for dll_name in sorted(imports_by_dll.keys(), key=lambda s: s.lower()):
        cat = classify_dll(dll_name)
        buckets[cat][dll_name] = sorted(set(imports_by_dll[dll_name]))
    return buckets


def _cpp_string_array(items: list[str]) -> str:
    if not items:
        return ""
    escaped = [s.replace("\\", "\\\\").replace('"', '\\"') for s in items]
    return ", ".join(f'"{e}"' for e in escaped)


def _render_online_hpp(target_name: str, dlls: dict[str, list[str]]) -> str:
    dll_list = ", ".join(sorted(dlls.keys())) if dlls else "none detected"
    return f"""#pragma once
// Win2Win Clean-Room External Boundary: Online / Networking
// Target: {target_name}
// Detected external networking modules: {dll_list}
//
// Maintainers and rights-holders may edit endpoint defaults or provide a
// custom IOnlineBoundary implementation (for example, to retarget retired
// legacy master servers to a modern community/LAN backend) without modifying
// core reconstructed game code.

#include <cstddef>
#include <cstdint>
#include <string>

namespace win2win::boundaries::online {{

struct OnlineEndpointConfig {{
    std::string master_host = "localhost";
    std::uint16_t master_port = 18390;
    bool allow_external_network = false;
}};

struct OnlineStatus {{
    bool connected = false;
    std::int32_t last_error = 0;
}};

class IOnlineBoundary {{
public:
    virtual ~IOnlineBoundary() = default;
    virtual bool configure(const OnlineEndpointConfig& config) = 0;
    virtual OnlineStatus query_status() const = 0;
    virtual std::size_t detected_module_count() const = 0;
}};

class DefaultOnlineBoundary final : public IOnlineBoundary {{
public:
    DefaultOnlineBoundary() = default;
    bool configure(const OnlineEndpointConfig& config) override;
    OnlineStatus query_status() const override;
    std::size_t detected_module_count() const override;
    const OnlineEndpointConfig& config() const noexcept {{ return config_; }}

private:
    OnlineEndpointConfig config_{{}};
    OnlineStatus status_{{}};
}};

}}  // namespace win2win::boundaries::online
"""


def _render_online_cpp(dlls: dict[str, list[str]]) -> str:
    dll_names = sorted(dlls.keys())
    arr = _cpp_string_array(dll_names)
    count = len(dll_names)
    arr_decl = (
        f"static constexpr const char* kDetectedOnlineModules[{count}] = {{{arr}}};\n"
        if count > 0
        else ""
    )
    return f"""#include "online_boundary.hpp"

namespace win2win::boundaries::online {{

{arr_decl}bool DefaultOnlineBoundary::configure(const OnlineEndpointConfig& config) {{
    config_ = config;
    status_.connected = false;
    status_.last_error = 0;
    return !config_.master_host.empty() && config_.master_port != 0;
}}

OnlineStatus DefaultOnlineBoundary::query_status() const {{
    return status_;
}}

std::size_t DefaultOnlineBoundary::detected_module_count() const {{
    return {count}u;
}}

}}  // namespace win2win::boundaries::online
"""


def _render_middleware_hpp(target_name: str, dlls: dict[str, list[str]]) -> str:
    dll_list = ", ".join(sorted(dlls.keys())) if dlls else "none detected"
    return f"""#pragma once
// Win2Win Clean-Room External Boundary: Third-Party Middleware
// Target: {target_name}
// Detected middleware modules: {dll_list}
//
// Isolates external media/audio/physics/input middleware (such as Bink,
// DirectInput, XAudio, OpenAL, PhysX) behind a clean C++ boundary so targets
// can link either a Win2Win-converted native x64 DLL or an open-source 64-bit
// shim (e.g., FFmpeg-backed video, modern OpenAL/XAudio2).

#include <cstddef>
#include <string>

namespace win2win::boundaries::middleware {{

enum class MiddlewareBackend {{
    ConvertedNative,
    OpenSourceShim,
    NullStub,
}};

struct MiddlewareDescriptor {{
    const char* module_name;
    std::size_t imported_symbol_count;
    MiddlewareBackend backend;
}};

class IMiddlewareBoundary {{
public:
    virtual ~IMiddlewareBoundary() = default;
    virtual std::size_t module_count() const = 0;
    virtual bool select_backend(const std::string& module_name, MiddlewareBackend backend) = 0;
    virtual MiddlewareBackend active_backend(const std::string& module_name) const = 0;
}};

class DefaultMiddlewareBoundary final : public IMiddlewareBoundary {{
public:
    DefaultMiddlewareBoundary();
    std::size_t module_count() const override;
    bool select_backend(const std::string& module_name, MiddlewareBackend backend) override;
    MiddlewareBackend active_backend(const std::string& module_name) const override;

private:
    static constexpr std::size_t kMaxModules = 64u;
    MiddlewareDescriptor descriptors_[kMaxModules]{{}};
    std::size_t count_ = 0u;
}};

}}  // namespace win2win::boundaries::middleware
"""


def _render_middleware_cpp(dlls: dict[str, list[str]]) -> str:
    init_lines: list[str] = []
    for idx, dll_name in enumerate(sorted(dlls.keys())[:64]):
        esc = dll_name.replace("\\", "\\\\").replace('"', '\\"')
        sym_count = len(dlls[dll_name])
        init_lines.append(
            f'    descriptors_[{idx}] = MiddlewareDescriptor{{"{esc}", {sym_count}u, MiddlewareBackend::ConvertedNative}};'
        )
    init_block = "\n".join(init_lines)
    count = min(len(dlls), 64)
    return f"""#include "middleware_boundary.hpp"

#include <cstring>

namespace win2win::boundaries::middleware {{

DefaultMiddlewareBoundary::DefaultMiddlewareBoundary() {{
{init_block}
    count_ = {count}u;
}}

std::size_t DefaultMiddlewareBoundary::module_count() const {{
    return count_;
}}

bool DefaultMiddlewareBoundary::select_backend(
    const std::string& module_name,
    MiddlewareBackend backend) {{
    for (std::size_t i = 0; i < count_; ++i) {{
        if (descriptors_[i].module_name &&
            std::strcmp(descriptors_[i].module_name, module_name.c_str()) == 0) {{
            descriptors_[i].backend = backend;
            return true;
        }}
    }}
    return false;
}}

MiddlewareBackend DefaultMiddlewareBoundary::active_backend(
    const std::string& module_name) const {{
    for (std::size_t i = 0; i < count_; ++i) {{
        if (descriptors_[i].module_name &&
            std::strcmp(descriptors_[i].module_name, module_name.c_str()) == 0) {{
            return descriptors_[i].backend;
        }}
    }}
    return MiddlewareBackend::NullStub;
}}

}}  // namespace win2win::boundaries::middleware
"""


def _render_platform_hpp(target_name: str, dlls: dict[str, list[str]]) -> str:
    dll_list = ", ".join(sorted(dlls.keys())) if dlls else "none detected"
    return f"""#pragma once
// Win2Win Clean-Room External Boundary: Platform Services
// Target: {target_name}
// Detected platform-service modules: {dll_list}
//
// Isolates external storefront, launcher, trust/verification, and platform
// service dependencies behind an explicit editable C++ interface. Win2Win does
// not implement bypass or circumvention logic; this boundary exists solely to
// keep reconstructed source trees modular and maintainable for legal owners
// and studios.

#include <cstddef>
#include <cstdint>

namespace win2win::boundaries::platform_services {{

struct PlatformSessionInfo {{
    bool initialized = false;
    std::uint32_t capability_flags = 0u;
}};

class IPlatformServicesBoundary {{
public:
    virtual ~IPlatformServicesBoundary() = default;
    virtual bool initialize() = 0;
    virtual void shutdown() = 0;
    virtual PlatformSessionInfo session_info() const = 0;
    virtual std::size_t detected_module_count() const = 0;
}};

class DefaultPlatformServicesBoundary final : public IPlatformServicesBoundary {{
public:
    DefaultPlatformServicesBoundary() = default;
    bool initialize() override;
    void shutdown() override;
    PlatformSessionInfo session_info() const override;
    std::size_t detected_module_count() const override;

private:
    PlatformSessionInfo info_{{}};
}};

}}  // namespace win2win::boundaries::platform_services
"""


def _render_platform_cpp(dlls: dict[str, list[str]]) -> str:
    count = len(dlls)
    return f"""#include "platform_services_boundary.hpp"

namespace win2win::boundaries::platform_services {{

bool DefaultPlatformServicesBoundary::initialize() {{
    info_.initialized = true;
    return true;
}}

void DefaultPlatformServicesBoundary::shutdown() {{
    info_.initialized = false;
    info_.capability_flags = 0u;
}}

PlatformSessionInfo DefaultPlatformServicesBoundary::session_info() const {{
    return info_;
}}

std::size_t DefaultPlatformServicesBoundary::detected_module_count() const {{
    return {count}u;
}}

}}  // namespace win2win::boundaries::platform_services
"""


def _render_cmake() -> str:
    return """cmake_minimum_required(VERSION 3.20)
project(win2win_boundaries LANGUAGES CXX)

add_library(win2win_boundaries STATIC
    online/online_boundary.cpp
    middleware/middleware_boundary.cpp
    platform_services/platform_services_boundary.cpp
)

target_include_directories(win2win_boundaries PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_features(win2win_boundaries PUBLIC cxx_std_17)
if(MSVC)
    target_compile_options(win2win_boundaries PRIVATE /W4)
endif()
"""


def _render_readme(target_name: str, buckets: dict[str, dict[str, list[str]]]) -> str:
    lines = [
        f"# External Boundary Subsystems — `{target_name}`",
        "",
        "Generated by Win2Win (`isolate_boundaries.py`). External dependencies are",
        "separated from core reconstructed game logic into explicit C++17 interfaces:",
        "",
        "- `online/` — Networking, sockets, HTTP, and legacy master-server endpoints.",
        "- `middleware/` — Third-party audio, video, physics, and input middleware.",
        "- `platform_services/` — External storefront, launcher, and platform services.",
        "",
        "## Detected External Modules",
        "",
    ]
    for cat in ("online", "middleware", "platform_services"):
        lines.append(f"### `{cat}`")
        if buckets[cat]:
            for dll_name, syms in buckets[cat].items():
                lines.append(f"- `{dll_name}` ({len(syms)} imported symbols)")
        else:
            lines.append("- *(none detected)*")
        lines.append("")
    return "\n".join(lines)


def emit_boundary_tree(
    imports_by_dll: dict[str, list[str]],
    out_dir: Path,
    target_name: str,
    pe_sha256: str | None = None,
) -> dict[str, Any]:
    """Classify imports and emit src/boundaries/{online,middleware,platform_services}/."""
    buckets = classify_imports(imports_by_dll)
    boundaries_root = out_dir / "src" / "boundaries"
    online_dir = boundaries_root / "online"
    middleware_dir = boundaries_root / "middleware"
    platform_dir = boundaries_root / "platform_services"
    for d in (online_dir, middleware_dir, platform_dir):
        d.mkdir(parents=True, exist_ok=True)

    files: dict[Path, str] = {
        online_dir / "online_boundary.hpp": _render_online_hpp(target_name, buckets["online"]),
        online_dir / "online_boundary.cpp": _render_online_cpp(buckets["online"]),
        middleware_dir / "middleware_boundary.hpp": _render_middleware_hpp(target_name, buckets["middleware"]),
        middleware_dir / "middleware_boundary.cpp": _render_middleware_cpp(buckets["middleware"]),
        platform_dir / "platform_services_boundary.hpp": _render_platform_hpp(target_name, buckets["platform_services"]),
        platform_dir / "platform_services_boundary.cpp": _render_platform_cpp(buckets["platform_services"]),
        boundaries_root / "CMakeLists.txt": _render_cmake(),
        boundaries_root / "README.md": _render_readme(target_name, buckets),
    }

    emitted_rel: list[str] = []
    for path, content in files.items():
        path.write_text(content, encoding="utf-8")
        emitted_rel.append(path.relative_to(out_dir).as_posix())

    manifest: dict[str, Any] = {
        "schema": SCHEMA,
        "target_name": target_name,
        "pe_sha256": pe_sha256,
        "summary": {
            "online_dlls": len(buckets["online"]),
            "middleware_dlls": len(buckets["middleware"]),
            "platform_services_dlls": len(buckets["platform_services"]),
            "core_os_dlls": len(buckets["core_os"]),
        },
        "boundaries": {
            "online": buckets["online"],
            "middleware": buckets["middleware"],
            "platform_services": buckets["platform_services"],
        },
        "core_os": buckets["core_os"],
        "emitted_files": sorted(emitted_rel),
    }
    manifest_path = out_dir / "boundary_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def _find_vcvars(arch: str) -> Path | None:
    bat = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    for pf in (Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)")):
        vs_root = pf / "Microsoft Visual Studio"
        if not vs_root.is_dir():
            continue
        for hit in sorted(vs_root.rglob(bat), reverse=True):
            return hit
    return None


def _run_msvc_cmd(arch: str, cmd: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    vcvars = _find_vcvars(arch)
    if vcvars is None:
        raise RuntimeError(f"Could not locate vcvars for {arch}")
    full = f'call "{vcvars}" >nul && {cmd}'
    return subprocess.run(
        full,
        shell=True,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def run_self_test() -> dict[str, Any]:
    """Generate a synthetic boundary tree and compile/run it under MSVC x86 & x64 /W4 /WX."""
    synthetic_imports = {
        "ws2_32.dll": ["WSAStartup", "connect", "send", "recv", "closesocket"],
        "winhttp.dll": ["WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest"],
        "binkw32.dll": ["_BinkOpen@8", "_BinkDoFrame@4", "_BinkClose@4"],
        "dinput8.dll": ["DirectInput8Create"],
        "xlive.dll": ["XLiveInitialize", "XLiveUninitialize"],
        "wintrust.dll": ["WinVerifyTrust"],
        "kernel32.dll": ["CreateFileW", "ReadFile", "VirtualAlloc"],
        "d3d11.dll": ["D3D11CreateDevice"],
    }

    with tempfile.TemporaryDirectory(prefix="w2w_boundaries_test_") as td:
        root = Path(td)
        manifest = emit_boundary_tree(synthetic_imports, root, target_name="SyntheticGame")
        assert manifest["summary"]["online_dlls"] == 2
        assert manifest["summary"]["middleware_dlls"] == 2
        assert manifest["summary"]["platform_services_dlls"] == 2
        assert manifest["summary"]["core_os_dlls"] == 2

        harness = root / "verify_boundaries.cpp"
        harness.write_text(
            """#include <cassert>
#include "online/online_boundary.hpp"
#include "middleware/middleware_boundary.hpp"
#include "platform_services/platform_services_boundary.hpp"

int main() {
    win2win::boundaries::online::DefaultOnlineBoundary online;
    win2win::boundaries::online::OnlineEndpointConfig cfg;
    cfg.master_host = "community.example.invalid";
    cfg.master_port = 18390;
    assert(online.configure(cfg));
    assert(online.detected_module_count() == 2u);

    win2win::boundaries::middleware::DefaultMiddlewareBoundary mw;
    assert(mw.module_count() == 2u);
    assert(mw.select_backend("binkw32.dll", win2win::boundaries::middleware::MiddlewareBackend::OpenSourceShim));
    assert(mw.active_backend("binkw32.dll") == win2win::boundaries::middleware::MiddlewareBackend::OpenSourceShim);

    win2win::boundaries::platform_services::DefaultPlatformServicesBoundary ps;
    assert(ps.initialize());
    assert(ps.session_info().initialized);
    assert(ps.detected_module_count() == 2u);
    ps.shutdown();
    assert(!ps.session_info().initialized);
    return 0;
}
""",
            encoding="utf-8",
        )

        arch_results: dict[str, Any] = {}
        for arch in ("x86", "x64"):
            exe = root / f"verify_boundaries_{arch}.exe"
            cmd = (
                f'cl /nologo /std:c++17 /W4 /WX /EHsc /MT '
                f'/I"{root / "src" / "boundaries"}" '
                f'"{harness}" '
                f'"{root / "src" / "boundaries" / "online" / "online_boundary.cpp"}" '
                f'"{root / "src" / "boundaries" / "middleware" / "middleware_boundary.cpp"}" '
                f'"{root / "src" / "boundaries" / "platform_services" / "platform_services_boundary.cpp"}" '
                f'/Fe:"{exe}"'
            )
            res = _run_msvc_cmd(arch, cmd, root)
            if res.returncode != 0:
                raise RuntimeError(f"MSVC {arch} compile failed:\n{res.stdout}\n{res.stderr}")
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
            if run.returncode != 0:
                raise RuntimeError(f"Boundary harness {arch} failed: rc={run.returncode}")
            arch_results[arch] = {"compile_ok": True, "run_ok": True}

        return {
            "schema": SCHEMA,
            "self_test": "passed",
            "summary": manifest["summary"],
            "architectures": arch_results,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Win2Win Clean-Room External Boundary Subsystem Classifier & Isolator",
    )
    parser.add_argument("--pe", type=Path, help="Input PE32/PE32+ binary to inspect imports from")
    parser.add_argument("--imports-json", type=Path, help="Optional JSON mapping DLL -> [symbols]")
    parser.add_argument("--out", type=Path, help="Output directory for src/boundaries/ and manifest")
    parser.add_argument("--target-name", type=str, help="Target project name (defaults to PE stem)")
    parser.add_argument("--self-test", action="store_true", help="Run end-to-end x86 & x64 MSVC compile/run self-test")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        print(json.dumps(report, indent=2))
        return 0

    if not args.out:
        parser.error("--out is required unless --self-test is specified")
    if not args.pe and not args.imports_json:
        parser.error("Provide either --pe or --imports-json")

    pe_sha256: str | None = None
    if args.pe:
        imports = extract_pe_imports(args.pe)
        pe_sha256 = _sha256_file(args.pe)
        target_name = args.target_name or args.pe.stem
    else:
        imports = json.loads(args.imports_json.read_text(encoding="utf-8"))
        target_name = args.target_name or args.imports_json.stem

    manifest = emit_boundary_tree(imports, args.out, target_name=target_name, pe_sha256=pe_sha256)
    if args.json:
        print(json.dumps(manifest, indent=2))
    else:
        s = manifest["summary"]
        print(
            f"[boundaries] {target_name}: "
            f"online={s['online_dlls']}, middleware={s['middleware_dlls']}, "
            f"platform_services={s['platform_services_dlls']}, core_os={s['core_os_dlls']} "
            f"-> {args.out / 'src' / 'boundaries'}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
