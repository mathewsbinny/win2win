"""Hermetic Toolchain Bootstrapper & Doctor for Win2Win.

Inspects and verifies all Win2Win build, reverse-engineering, and Phase 1/2
verification dependencies:
  - Python interpreter version + required packages (`pefile`, `capstone`, `unicorn`)
  - MSVC x86 (`vcvars32.bat` + `cl.exe` version)
  - MSVC x64 (`vcvars64.bat` + `cl.exe` version)
  - Clang/LLVM (`clang++` version + `libclang` availability)
  - CMake and Ninja versions
  - Git version
  - Optional Ghidra headless (`analyzeHeadless.bat` / `analyzeHeadless`)

Emits a structured `win2win.toolchain-doctor.v1` JSON report and prints a crisp
terminal checklist (`[OK]` / `[WARN]` / `[FAIL]`).
"""

from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.toolchain-doctor.v1"
MIN_PYTHON_VERSION = (3, 10)
REQUIRED_PYTHON_PACKAGES: tuple[str, ...] = ("pefile", "capstone", "unicorn")

VS_YEARS: tuple[str, ...] = ("18", "2022", "2019")
VS_EDITIONS: tuple[str, ...] = ("Enterprise", "Professional", "Community", "BuildTools")


# ---------------------------------------------------------------------------
# Subprocess & path discovery helpers
# ---------------------------------------------------------------------------


def _run_capture(
    cmd: list[str] | str,
    *,
    shell: bool = False,
    timeout: float = 15.0,
) -> tuple[int, str, str]:
    """Run a subprocess and return (returncode, stdout, stderr) safely."""
    try:
        proc = subprocess.run(
            cmd,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout:.0f}s"
    except OSError as exc:
        return 1, "", str(exc)


def _program_dirs() -> list[Path]:
    dirs: list[Path] = []
    for env_var in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(env_var)
        if val:
            p = Path(val)
            if p not in dirs:
                dirs.append(p)
    for fallback in (Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)")):
        if fallback not in dirs and fallback.exists():
            dirs.append(fallback)
    return dirs


def _first_line(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s
    return ""


def _parse_version_token(text: str, pattern: str = r"(\d+\.\d+(?:\.\d+)*)") -> str | None:
    m = re.search(pattern, text)
    return m.group(1) if m else None


def find_vs_installations() -> list[Path]:
    """Locate Visual Studio installation directories (newest year first)."""
    found: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path) -> None:
        if p.is_dir():
            r = p.resolve()
            if r not in seen:
                seen.add(r)
                found.append(r)

    # 1. Explicit environment hints
    for env_var in ("VSINSTALLDIR", "VCINSTALLDIR"):
        raw = os.environ.get(env_var)
        if raw:
            p = Path(raw)
            if p.name.lower() == "vc":
                p = p.parent
            add(p)

    # 2. Standard Program Files layout (VS 18 / 2022 / 2019)
    for pf in _program_dirs():
        vs_root = pf / "Microsoft Visual Studio"
        if not vs_root.is_dir():
            continue
        for year in VS_YEARS:
            year_dir = vs_root / year
            if not year_dir.is_dir():
                continue
            for edition in VS_EDITIONS:
                add(year_dir / edition)
            try:
                for child in sorted(year_dir.iterdir()):
                    add(child)
            except OSError:
                pass

    # 3. vswhere.exe fallback if present
    for pf in _program_dirs():
        vswhere = pf / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
        if vswhere.is_file():
            rc, out, _ = _run_capture(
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
                timeout=10.0,
            )
            if rc == 0:
                for line in out.splitlines():
                    if line.strip():
                        add(Path(line.strip()))
            break

    return found


def find_vcvars(arch: str) -> Path | None:
    """Locate `vcvars32.bat` (arch='x86') or `vcvars64.bat` (arch='x64')."""
    bat_name = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    for vs_dir in find_vs_installations():
        candidate = vs_dir / "VC" / "Auxiliary" / "Build" / bat_name
        if candidate.is_file():
            return candidate
    return None


def _version_tuple(name: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", name)
    return tuple(int(n) for n in nums) if nums else (0,)


def find_msvc_cl_for_vcvars(vcvars_path: Path, arch: str) -> Path | None:
    """Locate the matching `cl.exe` inside the Visual Studio tree for `vcvars_path`."""
    # vcvars is at <VS>/VC/Auxiliary/Build/vcvars*.bat -> VC is parents[2]
    try:
        vc_dir = vcvars_path.parents[2]
    except IndexError:
        return None
    msvc_root = vc_dir / "Tools" / "MSVC"
    if not msvc_root.is_dir():
        return None
    versions = sorted(
        (p for p in msvc_root.iterdir() if p.is_dir()),
        key=lambda p: _version_tuple(p.name),
        reverse=True,
    )
    target_subdir = "x86" if arch == "x86" else "x64"
    for ver_dir in versions:
        for host in ("Hostx64", "Hostx86"):
            cl = ver_dir / "bin" / host / target_subdir / "cl.exe"
            if cl.is_file():
                return cl
    return None


def _probe_msvc_cl_version(vcvars_path: Path, arch: str) -> tuple[str | None, Path | None, str]:
    """Return (cl_version, cl_path, banner_line) for MSVC x86 or x64."""
    cl_path = find_msvc_cl_for_vcvars(vcvars_path, arch)
    if cl_path is not None:
        _, out, err = _run_capture([str(cl_path)], timeout=10.0)
        banner = _first_line(err) or _first_line(out)
        ver = _parse_version_token(banner, r"Version\s+(\d+\.\d+(?:\.\d+)*)")
        if ver:
            return ver, cl_path, banner

    # Fallback: invoke via cmd + vcvars*.bat
    cmd = f'cmd /d /c "call "{vcvars_path}" >nul 2>&1 && cl.exe"'
    _, out, err = _run_capture(cmd, shell=True, timeout=20.0)
    banner = _first_line(err) or _first_line(out)
    ver = _parse_version_token(banner, r"Version\s+(\d+\.\d+(?:\.\d+)*)")
    return ver, cl_path, banner


def find_libclang(clang_path: Path | None) -> tuple[Path | None, bool]:
    """Return (native_libclang_path, python_clang_cindex_available)."""
    native_lib: Path | None = None
    lib_names = ("libclang.dll", "libclang.so", "libclang.dylib")

    search_dirs: list[Path] = []
    if clang_path is not None:
        search_dirs.append(clang_path.parent)
        search_dirs.append(clang_path.parent.parent / "lib")
    for pf in _program_dirs():
        search_dirs.append(pf / "LLVM" / "bin")
        search_dirs.append(pf / "LLVM" / "lib")

    for d in search_dirs:
        if not d.is_dir():
            continue
        for name in lib_names:
            candidate = d / name
            if candidate.is_file():
                native_lib = candidate.resolve()
                break
        if native_lib is not None:
            break

    py_available = False
    try:
        importlib.import_module("clang.cindex")
        py_available = True
    except Exception:
        py_available = False

    return native_lib, py_available


def find_ghidra_headless() -> Path | None:
    """Locate optional Ghidra `analyzeHeadless.bat` (or `analyzeHeadless` on POSIX)."""
    script_name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"

    located = shutil.which(script_name) or shutil.which("analyzeHeadless")
    if located:
        return Path(located).resolve()

    candidates: list[Path] = []
    for env_var in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME"):
        val = os.environ.get(env_var)
        if val:
            candidates.append(Path(val) / "support" / script_name)

    roots = [Path(r"C:\Tools"), Path(r"C:\Program Files"), Path.home()]
    if os.name == "nt":
        roots.insert(0, Path("C:\\"))
    for root in roots:
        if not root.is_dir():
            continue
        try:
            for child in sorted(root.iterdir(), reverse=True):
                if child.is_dir() and child.name.lower().startswith("ghidra"):
                    candidates.append(child / "support" / script_name)
        except OSError:
            continue

    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return None


def _find_tool_in_path_or_vs(name: str, extra_paths: list[Path] | None = None) -> Path | None:
    located = shutil.which(name)
    if located:
        return Path(located).resolve()
    for p in extra_paths or []:
        if p.is_file():
            return p.resolve()
    return None


# ---------------------------------------------------------------------------
# Individual dependency checks
# ---------------------------------------------------------------------------


def _make_check(
    *,
    check_id: str,
    name: str,
    required: bool,
    status: str,
    version: str | None = None,
    path: str | None = None,
    details: str = "",
    hint: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": check_id,
        "name": name,
        "required": required,
        "status": status,
        "version": version,
        "path": path,
        "details": details,
        "hint": hint,
    }
    if extra:
        entry.update(extra)
    return entry


def check_python() -> dict[str, Any]:
    ver_info = sys.version_info
    ver_str = f"{ver_info.major}.{ver_info.minor}.{ver_info.micro}"
    ok = (ver_info.major, ver_info.minor) >= MIN_PYTHON_VERSION
    return _make_check(
        check_id="python",
        name="Python",
        required=True,
        status="ok" if ok else "fail",
        version=ver_str,
        path=Path(sys.executable).as_posix(),
        details=f"Python {ver_str}" + ("" if ok else f" (requires >= {MIN_PYTHON_VERSION[0]}.{MIN_PYTHON_VERSION[1]})"),
        hint=None if ok else "Install Python 3.10+ from https://www.python.org/",
    )


def check_python_package(pkg_name: str) -> dict[str, Any]:
    try:
        importlib.import_module(pkg_name)
    except Exception as exc:
        return _make_check(
            check_id=f"python_{pkg_name}",
            name=f"Python pkg: {pkg_name}",
            required=True,
            status="fail",
            version=None,
            path=None,
            details=f"not installed ({exc})",
            hint=f"Run: {sys.executable} -m pip install {pkg_name}",
        )

    try:
        ver = importlib.metadata.version(pkg_name)
    except importlib.metadata.PackageNotFoundError:
        ver = "installed"

    return _make_check(
        check_id=f"python_{pkg_name}",
        name=f"Python pkg: {pkg_name}",
        required=True,
        status="ok",
        version=ver,
        path=None,
        details=f"{pkg_name} {ver}",
    )


def check_msvc(arch: str) -> dict[str, Any]:
    assert arch in ("x86", "x64")
    bat_name = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    label = f"MSVC {arch}"
    check_id = f"msvc_{arch}"

    vcvars = find_vcvars(arch)
    if vcvars is None:
        return _make_check(
            check_id=check_id,
            name=label,
            required=True,
            status="fail",
            version=None,
            path=None,
            details=f"{bat_name} not found",
            hint="Install Visual Studio with 'Desktop development with C++' (x86 & x64 build tools).",
            extra={"vcvars_path": None, "cl_path": None},
        )

    cl_ver, cl_path, banner = _probe_msvc_cl_version(vcvars, arch)
    if cl_ver is None:
        return _make_check(
            check_id=check_id,
            name=label,
            required=True,
            status="warn",
            version=None,
            path=vcvars.as_posix(),
            details=f"Found {bat_name}, but failed to query cl.exe version",
            hint=f"Verify MSVC {arch} C++ build tools are installed in Visual Studio Installer.",
            extra={
                "vcvars_path": vcvars.as_posix(),
                "cl_path": cl_path.as_posix() if cl_path else None,
            },
        )

    return _make_check(
        check_id=check_id,
        name=label,
        required=True,
        status="ok",
        version=cl_ver,
        path=vcvars.as_posix(),
        details=f"cl.exe {cl_ver} via {bat_name}",
        extra={
            "vcvars_path": vcvars.as_posix(),
            "cl_path": cl_path.as_posix() if cl_path else None,
            "banner": banner,
        },
    )


def check_clang_llvm() -> dict[str, Any]:
    clang_path = widen_x64.find_clang()
    if clang_path is None:
        return _make_check(
            check_id="clang_llvm",
            name="Clang/LLVM",
            required=True,
            status="fail",
            version=None,
            path=None,
            details="clang++ / clang not found",
            hint="Install LLVM (e.g. `winget install LLVM.LLVM`) or VS Clang components.",
            extra={
                "libclang_available": False,
                "libclang_path": None,
                "python_libclang_available": False,
            },
        )

    ver_line = widen_x64.get_clang_version(clang_path)
    ver = _parse_version_token(ver_line, r"clang version (\d+\.\d+(?:\.\d+)*)") or ver_line
    libclang_path, py_libclang = find_libclang(clang_path)
    libclang_available = (libclang_path is not None) or py_libclang

    lib_desc_parts: list[str] = []
    if libclang_path is not None:
        lib_desc_parts.append(libclang_path.name)
    if py_libclang:
        lib_desc_parts.append("python clang.cindex")
    lib_desc = ", ".join(lib_desc_parts) if lib_desc_parts else "libclang missing"

    status = "ok" if libclang_available else "warn"
    hint = None if libclang_available else "Install full LLVM distribution for libclang support."

    return _make_check(
        check_id="clang_llvm",
        name="Clang/LLVM",
        required=True,
        status=status,
        version=ver,
        path=clang_path.as_posix(),
        details=f"clang++ {ver} ({lib_desc})",
        hint=hint,
        extra={
            "libclang_available": libclang_available,
            "libclang_path": libclang_path.as_posix() if libclang_path else None,
            "python_libclang_available": py_libclang,
        },
    )


def check_cmake() -> dict[str, Any]:
    extras: list[Path] = []
    for vs in find_vs_installations():
        extras.append(
            vs / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "CMake" / "bin" / "cmake.exe"
        )
    cmake = _find_tool_in_path_or_vs("cmake", extras)
    if cmake is None:
        return _make_check(
            check_id="cmake",
            name="CMake",
            required=True,
            status="fail",
            details="cmake not found",
            hint="Install CMake 3.20+ (e.g. `winget install Kitware.CMake`).",
        )
    rc, out, err = _run_capture([str(cmake), "--version"])
    line = _first_line(out) or _first_line(err)
    ver = _parse_version_token(line)
    if rc != 0 or not ver:
        return _make_check(
            check_id="cmake",
            name="CMake",
            required=True,
            status="fail",
            path=cmake.as_posix(),
            details=f"cmake --version failed: {line or err.strip()}",
        )
    return _make_check(
        check_id="cmake",
        name="CMake",
        required=True,
        status="ok",
        version=ver,
        path=cmake.as_posix(),
        details=f"cmake {ver}",
    )


def check_ninja() -> dict[str, Any]:
    extras: list[Path] = []
    for vs in find_vs_installations():
        extras.append(
            vs / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "Ninja" / "ninja.exe"
        )
    ninja = _find_tool_in_path_or_vs("ninja", extras)
    if ninja is None:
        return _make_check(
            check_id="ninja",
            name="Ninja",
            required=True,
            status="fail",
            details="ninja not found",
            hint="Install Ninja (e.g. `winget install Ninja-build.Ninja`).",
        )
    rc, out, err = _run_capture([str(ninja), "--version"])
    ver = _first_line(out) or _first_line(err)
    if rc != 0 or not ver:
        return _make_check(
            check_id="ninja",
            name="Ninja",
            required=True,
            status="fail",
            path=ninja.as_posix(),
            details=f"ninja --version failed: {err.strip()}",
        )
    return _make_check(
        check_id="ninja",
        name="Ninja",
        required=True,
        status="ok",
        version=ver,
        path=ninja.as_posix(),
        details=f"ninja {ver}",
    )


def check_git() -> dict[str, Any]:
    git = _find_tool_in_path_or_vs("git")
    if git is None:
        return _make_check(
            check_id="git",
            name="Git",
            required=True,
            status="fail",
            details="git not found",
            hint="Install Git (e.g. `winget install Git.Git`).",
        )
    rc, out, err = _run_capture([str(git), "--version"])
    line = _first_line(out) or _first_line(err)
    ver = _parse_version_token(line)
    if rc != 0 or not ver:
        return _make_check(
            check_id="git",
            name="Git",
            required=True,
            status="fail",
            path=git.as_posix(),
            details=f"git --version failed: {line or err.strip()}",
        )
    return _make_check(
        check_id="git",
        name="Git",
        required=True,
        status="ok",
        version=ver,
        path=git.as_posix(),
        details=f"git {ver}",
    )


def check_ghidra_headless() -> dict[str, Any]:
    ghidra = find_ghidra_headless()
    if ghidra is None:
        return _make_check(
            check_id="ghidra_headless",
            name="Ghidra Headless (optional)",
            required=False,
            status="warn",
            version=None,
            path=None,
            details="optional: analyzeHeadless.bat not found (only needed for Ghidra decompilation pilots)",
            hint="Set GHIDRA_INSTALL_DIR or add Ghidra's support/ directory to PATH if using Ghidra pilots.",
        )

    # Extract version from parent directory name if present (e.g., ghidra_11.2_PUBLIC)
    ver = _parse_version_token(str(ghidra.parent.parent.name))
    return _make_check(
        check_id="ghidra_headless",
        name="Ghidra Headless (optional)",
        required=False,
        status="ok",
        version=ver or "found",
        path=ghidra.as_posix(),
        details=f"optional: found {ghidra.name}" + (f" ({ver})" if ver else ""),
    )


# ---------------------------------------------------------------------------
# Report assembly & terminal rendering
# ---------------------------------------------------------------------------


def run_doctor(*, strict: bool = False) -> dict[str, Any]:
    """Run all toolchain checks and assemble a `win2win.toolchain-doctor.v1` report."""
    checks: list[dict[str, Any]] = [
        check_python(),
        *(check_python_package(pkg) for pkg in REQUIRED_PYTHON_PACKAGES),
        check_msvc("x86"),
        check_msvc("x64"),
        check_clang_llvm(),
        check_cmake(),
        check_ninja(),
        check_git(),
        check_ghidra_headless(),
    ]
    return build_report(checks, strict=strict)


def build_report(checks: list[dict[str, Any]], *, strict: bool = False) -> dict[str, Any]:
    """Assemble a doctor report from a list of check results (pure, unit-testable)."""
    passed = sum(1 for c in checks if c["status"] == "ok")
    warned = sum(1 for c in checks if c["status"] == "warn")
    failed = sum(1 for c in checks if c["status"] == "fail")

    required_checks = [c for c in checks if c.get("required", True)]
    optional_checks = [c for c in checks if not c.get("required", True)]

    required_passed = sum(1 for c in required_checks if c["status"] == "ok")
    required_warned = sum(1 for c in required_checks if c["status"] == "warn")
    required_failed = sum(1 for c in required_checks if c["status"] == "fail")

    if strict:
        all_required_passed = (required_failed == 0) and (required_warned == 0)
    else:
        all_required_passed = required_failed == 0

    if required_failed > 0 or (strict and required_warned > 0):
        overall_status = "fail"
    elif warned > 0:
        overall_status = "warn"
    else:
        overall_status = "ok"

    return {
        "schema": REPORT_SCHEMA,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
        },
        "overall_status": overall_status,
        "all_required_passed": all_required_passed,
        "strict": strict,
        "summary": {
            "total": len(checks),
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "required_total": len(required_checks),
            "required_passed": required_passed,
            "required_warned": required_warned,
            "required_failed": required_failed,
            "optional_total": len(optional_checks),
        },
        "checks": checks,
    }


def format_terminal_report(report: dict[str, Any], *, use_color: bool = False) -> str:
    """Render a crisp green/yellow/red terminal checklist."""
    green = "\033[32m" if use_color else ""
    yellow = "\033[33m" if use_color else ""
    red = "\033[31m" if use_color else ""
    bold = "\033[1m" if use_color else ""
    reset = "\033[0m" if use_color else ""

    badges = {
        "ok": f"{green}[OK]{reset}",
        "warn": f"{yellow}[WARN]{reset}",
        "fail": f"{red}[FAIL]{reset}",
    }

    lines: list[str] = [
        f"{bold}Win2Win Toolchain Doctor ({report['schema']}){reset}",
        f"Host: {report['platform']['system']} {report['platform']['release']} ({report['platform']['machine']})",
        "-" * 72,
    ]
    for chk in report["checks"]:
        badge = badges.get(chk["status"], "[????]")
        name = chk["name"]
        details = chk.get("details") or ""
        lines.append(f"  {badge:<15}" if use_color else f"  {badge:<6} {name:<28} {details}")
        if use_color:
            # Replace the line with proper visible alignment ignoring ANSI codes
            lines[-1] = f"  {badge} {name:<28} {details}"
        if chk.get("path"):
            lines.append(f"         path: {chk['path']}")
        if chk.get("hint") and chk["status"] != "ok":
            lines.append(f"         hint: {chk['hint']}")

    s = report["summary"]
    lines.append("-" * 72)
    verdict = (
        f"{green}READY{reset}"
        if report["all_required_passed"]
        else f"{red}MISSING REQUIRED TOOLS{reset}"
    )
    lines.append(
        f"Result: {verdict} — "
        f"required {s['required_passed']}/{s['required_total']} ok "
        f"(warn={s['warned']}, fail={s['failed']}, optional={s['optional_total']})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Win2Win Hermetic Toolchain Doctor — verifies all build & verification dependencies."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full win2win.toolchain-doctor.v1 JSON report to stdout.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write the win2win.toolchain-doctor.v1 JSON report to a file.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any required tool fails or warns (optional tools still do not fail).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    args = parser.parse_args(argv)

    report = run_doctor(strict=args.strict)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(format_terminal_report(report, use_color=use_color))

    return 0 if report["all_required_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
