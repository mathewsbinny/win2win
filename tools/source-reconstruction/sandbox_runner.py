"""Low-Integrity + Restricted Windows Job Object sandbox launcher.

Launches untrusted child processes inside:
1. A Restricted Windows Job Object:
   - JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (zero orphan processes)
   - JOB_OBJECT_LIMIT_ACTIVE_PROCESS (default: 4)
   - JOB_OBJECT_LIMIT_PROCESS_MEMORY (default: 512 MiB)
   - JOB_OBJECT_BASIC_UI_RESTRICTIONS (clipboard, system params, display,
     global atoms, desktop, exitwindows)
2. A Low-Integrity primary token (S-1-16-4096) via CreateProcessAsUserW,
   with a clean diagnostic fallback to CreateProcessW if the host token lacks
   privilege for CreateProcessAsUserW — while ALWAYS assigning the suspended
   process to the Restricted Job Object before calling ResumeThread.

Emits a structured ``win2win.sandbox-run.v1`` JSON receipt.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any, Sequence

RECEIPT_SCHEMA = "win2win.sandbox-run.v1"
LOW_INTEGRITY_SID = "S-1-16-4096"

# Job Object information classes & flags
JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9

JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020
JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080

SANDBOX_UI_RESTRICTIONS = (
    JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
)

# Token access & integrity constants
TOKEN_ASSIGN_PRIMARY = 0x0001
TOKEN_DUPLICATE = 0x0002
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_DEFAULT = 0x0080
MAXIMUM_ALLOWED = 0x02000000

SecurityImpersonation = 2
TokenPrimary = 1
TokenIntegrityLevel = 25
SE_GROUP_INTEGRITY = 0x00000020

# Process & handle constants
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
STILL_ACTIVE = 259
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class SandboxError(RuntimeError):
    """Raised when sandbox creation or process enforcement fails."""


if sys.platform == "win32":
    ULONG_PTR = ctypes.c_size_t
    SIZE_T = ctypes.c_size_t

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", SIZE_T),
            ("MaximumWorkingSetSize", SIZE_T),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ULONG_PTR),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", SIZE_T),
            ("JobMemoryLimit", SIZE_T),
            ("PeakProcessMemoryUsed", SIZE_T),
            ("PeakJobMemoryUsed", SIZE_T),
        ]

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", wintypes.LPVOID),
            ("Attributes", wintypes.DWORD),
        ]

    class TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    # kernel32 bindings
    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    _kernel32.CreateJobObjectW.argtypes = [ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL

    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL

    _kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    _kernel32.CreatePipe.restype = wintypes.BOOL

    _kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    _kernel32.SetHandleInformation.restype = wintypes.BOOL

    _kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    _kernel32.ReadFile.restype = wintypes.BOOL

    _kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    _kernel32.CreateProcessW.restype = wintypes.BOOL

    _kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    _kernel32.ResumeThread.restype = wintypes.DWORD

    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD

    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateProcess.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL

    # advapi32 bindings
    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.DuplicateTokenEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.DuplicateTokenEx.restype = wintypes.BOOL

    _advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPVOID)]
    _advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

    _advapi32.GetLengthSid.argtypes = [wintypes.LPVOID]
    _advapi32.GetLengthSid.restype = wintypes.DWORD

    _advapi32.SetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _advapi32.SetTokenInformation.restype = wintypes.BOOL

    _advapi32.CreateProcessAsUserW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    _advapi32.CreateProcessAsUserW.restype = wintypes.BOOL


def _win32_error_str(code: int) -> str:
    try:
        return f"WinError {code}: {ctypes.FormatError(code).strip()}"
    except Exception:
        return f"WinError {code}"


def _close_handle_safe(handle: Any) -> None:
    if handle and handle != INVALID_HANDLE_VALUE:
        _kernel32.CloseHandle(handle)


def _create_restricted_job(
    *,
    max_active_processes: int,
    max_memory_mb: int,
) -> Any:
    h_job = _kernel32.CreateJobObjectW(None, None)
    if not h_job:
        raise SandboxError(f"CreateJobObjectW failed: {_win32_error_str(ctypes.get_last_error())}")

    try:
        ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ext.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        )
        ext.BasicLimitInformation.ActiveProcessLimit = max_active_processes
        ext.ProcessMemoryLimit = max_memory_mb * 1024 * 1024

        if not _kernel32.SetInformationJobObject(
            h_job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(ext),
            ctypes.sizeof(ext),
        ):
            raise SandboxError(
                f"SetInformationJobObject(ExtendedLimit) failed: "
                f"{_win32_error_str(ctypes.get_last_error())}"
            )

        ui = JOBOBJECT_BASIC_UI_RESTRICTIONS()
        ui.UIRestrictionsClass = SANDBOX_UI_RESTRICTIONS
        if not _kernel32.SetInformationJobObject(
            h_job,
            JobObjectBasicUIRestrictions,
            ctypes.byref(ui),
            ctypes.sizeof(ui),
        ):
            raise SandboxError(
                f"SetInformationJobObject(BasicUIRestrictions) failed: "
                f"{_win32_error_str(ctypes.get_last_error())}"
            )
    except Exception:
        _close_handle_safe(h_job)
        raise

    return h_job


def _create_low_integrity_token() -> tuple[Any | None, str | None]:
    """Create a duplicated primary token lowered to S-1-16-4096 (Low Integrity).

    Returns ``(h_low_token, None)`` on success, or ``(None, reason)`` if the
    host token does not allow lowering integrity.
    """
    h_proc_token = wintypes.HANDLE()
    h_low_token = wintypes.HANDLE()
    p_sid = wintypes.LPVOID()

    try:
        desired_access = (
            TOKEN_DUPLICATE
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_QUERY
            | TOKEN_ASSIGN_PRIMARY
        )
        if not _advapi32.OpenProcessToken(
            _kernel32.GetCurrentProcess(),
            desired_access,
            ctypes.byref(h_proc_token),
        ):
            return None, f"OpenProcessToken failed: {_win32_error_str(ctypes.get_last_error())}"

        if not _advapi32.DuplicateTokenEx(
            h_proc_token,
            MAXIMUM_ALLOWED,
            None,
            SecurityImpersonation,
            TokenPrimary,
            ctypes.byref(h_low_token),
        ):
            return None, f"DuplicateTokenEx failed: {_win32_error_str(ctypes.get_last_error())}"

        if not _advapi32.ConvertStringSidToSidW(LOW_INTEGRITY_SID, ctypes.byref(p_sid)):
            err = _win32_error_str(ctypes.get_last_error())
            _close_handle_safe(h_low_token)
            return None, f"ConvertStringSidToSidW({LOW_INTEGRITY_SID}) failed: {err}"

        tml = TOKEN_MANDATORY_LABEL()
        tml.Label.Sid = p_sid
        tml.Label.Attributes = SE_GROUP_INTEGRITY
        sid_len = _advapi32.GetLengthSid(p_sid)
        info_len = ctypes.sizeof(TOKEN_MANDATORY_LABEL) + sid_len

        if not _advapi32.SetTokenInformation(
            h_low_token,
            TokenIntegrityLevel,
            ctypes.byref(tml),
            info_len,
        ):
            err = _win32_error_str(ctypes.get_last_error())
            _close_handle_safe(h_low_token)
            return None, f"SetTokenInformation(TokenIntegrityLevel) failed: {err}"

        return h_low_token.value, None
    finally:
        if p_sid.value:
            _kernel32.LocalFree(p_sid)
        _close_handle_safe(h_proc_token.value)


def _create_inheritable_pipe() -> tuple[Any, Any]:
    """Return ``(read_handle, write_handle)`` where only write_handle is inheritable."""
    sa = SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
    sa.lpSecurityDescriptor = None
    sa.bInheritHandle = True

    h_read = wintypes.HANDLE()
    h_write = wintypes.HANDLE()
    if not _kernel32.CreatePipe(ctypes.byref(h_read), ctypes.byref(h_write), ctypes.byref(sa), 0):
        raise SandboxError(f"CreatePipe failed: {_win32_error_str(ctypes.get_last_error())}")

    if not _kernel32.SetHandleInformation(h_read, HANDLE_FLAG_INHERIT, 0):
        err = _win32_error_str(ctypes.get_last_error())
        _close_handle_safe(h_read.value)
        _close_handle_safe(h_write.value)
        raise SandboxError(f"SetHandleInformation failed: {err}")

    return h_read.value, h_write.value


def _drain_pipe(
    h_read: Any,
    max_capture_bytes: int,
    result_slot: dict[str, Any],
) -> None:
    chunks: list[bytes] = []
    captured = 0
    total = 0
    truncated = False
    buf = ctypes.create_string_buffer(4096)
    bytes_read = wintypes.DWORD(0)

    while True:
        ok = _kernel32.ReadFile(h_read, buf, len(buf), ctypes.byref(bytes_read), None)
        if not ok or bytes_read.value == 0:
            break
        n = bytes_read.value
        total += n
        if captured < max_capture_bytes:
            take = min(n, max_capture_bytes - captured)
            chunks.append(buf.raw[:take])
            captured += take
            if take < n:
                truncated = True
        else:
            truncated = True

    result_slot["data"] = b"".join(chunks)
    result_slot["total_bytes"] = total
    result_slot["truncated"] = truncated


def run_sandboxed(
    command: Sequence[str],
    *,
    timeout_sec: float = 10.0,
    max_active_processes: int = 4,
    max_memory_mb: int = 512,
    max_output_bytes: int = 65536,
    preview_chars: int = 4096,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    """Execute ``command`` inside a Low-Integrity + Restricted Job Object sandbox."""
    if sys.platform != "win32":
        raise SandboxError("Windows sandbox_runner requires win32")
    if not command:
        raise SandboxError("Command must not be empty")
    if timeout_sec <= 0:
        raise SandboxError(f"timeout_sec must be > 0 (got {timeout_sec})")
    if max_active_processes < 1:
        raise SandboxError(f"max_active_processes must be >= 1 (got {max_active_processes})")
    if max_memory_mb < 16:
        raise SandboxError(f"max_memory_mb must be >= 16 (got {max_memory_mb})")

    cmd_list = [str(arg) for arg in command]
    cmdline_str = subprocess.list2cmdline(cmd_list)
    cwd_str = str(Path(cwd)) if cwd is not None else None

    h_job = _create_restricted_job(
        max_active_processes=max_active_processes,
        max_memory_mb=max_memory_mb,
    )
    h_low_token: Any | None = None
    h_stdout_r = h_stdout_w = None
    h_stderr_r = h_stderr_w = None
    pi = PROCESS_INFORMATION()

    integrity_level = "low"
    integrity_sid: str | None = LOW_INTEGRITY_SID
    fallback_reason: str | None = None
    job_enforced = False
    timed_out = False
    exit_code: int | None = None

    stdout_slot: dict[str, Any] = {"data": b"", "total_bytes": 0, "truncated": False}
    stderr_slot: dict[str, Any] = {"data": b"", "total_bytes": 0, "truncated": False}

    t0 = time.perf_counter()
    try:
        h_stdout_r, h_stdout_w = _create_inheritable_pipe()
        h_stderr_r, h_stderr_w = _create_inheritable_pipe()

        si = STARTUPINFOW()
        si.cb = ctypes.sizeof(STARTUPINFOW)
        si.dwFlags = STARTF_USESTDHANDLES
        si.hStdInput = None
        si.hStdOutput = h_stdout_w
        si.hStdError = h_stderr_w

        creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW
        h_low_token, token_err = _create_low_integrity_token()

        launched = False
        if h_low_token is not None:
            cmd_buf = ctypes.create_unicode_buffer(cmdline_str)
            launched = bool(
                _advapi32.CreateProcessAsUserW(
                    h_low_token,
                    None,
                    cmd_buf,
                    None,
                    None,
                    True,
                    creation_flags,
                    None,
                    cwd_str,
                    ctypes.byref(si),
                    ctypes.byref(pi),
                )
            )
            if not launched:
                fallback_reason = (
                    f"CreateProcessAsUserW denied: {_win32_error_str(ctypes.get_last_error())}"
                )
        else:
            fallback_reason = token_err

        if not launched:
            integrity_level = "medium_fallback"
            integrity_sid = None
            cmd_buf = ctypes.create_unicode_buffer(cmdline_str)
            ok = _kernel32.CreateProcessW(
                None,
                cmd_buf,
                None,
                None,
                True,
                creation_flags,
                None,
                cwd_str,
                ctypes.byref(si),
                ctypes.byref(pi),
            )
            if not ok:
                raise SandboxError(
                    f"CreateProcessW failed: {_win32_error_str(ctypes.get_last_error())}"
                )

        # Parent no longer needs write ends of the pipes
        _close_handle_safe(h_stdout_w)
        h_stdout_w = None
        _close_handle_safe(h_stderr_w)
        h_stderr_w = None

        # ALWAYS assign suspended process to Restricted Job Object BEFORE resuming!
        if not _kernel32.AssignProcessToJobObject(h_job, pi.hProcess):
            err = _win32_error_str(ctypes.get_last_error())
            _kernel32.TerminateProcess(pi.hProcess, 1)
            raise SandboxError(f"AssignProcessToJobObject failed: {err}")
        job_enforced = True

        # Start pipe drain threads before resuming
        t_out = threading.Thread(
            target=_drain_pipe,
            args=(h_stdout_r, max_output_bytes, stdout_slot),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_drain_pipe,
            args=(h_stderr_r, max_output_bytes, stderr_slot),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        # Resume child inside the sandbox
        if _kernel32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
            err = _win32_error_str(ctypes.get_last_error())
            _kernel32.TerminateJobObject(h_job, 1)
            raise SandboxError(f"ResumeThread failed: {err}")

        timeout_ms = max(1, int(timeout_sec * 1000))
        wait_rc = _kernel32.WaitForSingleObject(pi.hProcess, timeout_ms)
        if wait_rc == WAIT_TIMEOUT:
            timed_out = True
            _kernel32.TerminateJobObject(h_job, 1)
            _kernel32.WaitForSingleObject(pi.hProcess, 2000)
            exit_code = 1
        elif wait_rc == WAIT_OBJECT_0:
            code = wintypes.DWORD(0)
            if _kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code)):
                exit_code = int(code.value)
            # Ensure any descendant processes inside the job are terminated
            _kernel32.TerminateJobObject(h_job, exit_code or 0)
        else:
            _kernel32.TerminateJobObject(h_job, 1)
            raise SandboxError(
                f"WaitForSingleObject failed (rc=0x{wait_rc:x}): "
                f"{_win32_error_str(ctypes.get_last_error())}"
            )

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
    finally:
        # Closing h_job with KILL_ON_JOB_CLOSE guarantees zero orphan processes
        _close_handle_safe(h_job)
        _close_handle_safe(h_low_token)
        _close_handle_safe(pi.hThread)
        _close_handle_safe(pi.hProcess)
        _close_handle_safe(h_stdout_w)
        _close_handle_safe(h_stderr_w)
        _close_handle_safe(h_stdout_r)
        _close_handle_safe(h_stderr_r)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    stdout_text = stdout_slot["data"].decode("utf-8", errors="replace")
    stderr_text = stderr_slot["data"].decode("utf-8", errors="replace")

    return {
        "schema": RECEIPT_SCHEMA,
        "command": cmd_list,
        "integrity_level": integrity_level,
        "integrity_sid": integrity_sid,
        "integrity_fallback_reason": fallback_reason,
        "job_enforced": job_enforced,
        "job_limits": {
            "kill_on_job_close": True,
            "max_active_processes": max_active_processes,
            "max_memory_mb": max_memory_mb,
            "ui_restrictions": True,
        },
        "exit_code": exit_code,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "stdout_preview": stdout_text[:preview_chars],
        "stderr_preview": stderr_text[:preview_chars],
        "stdout_bytes": int(stdout_slot["total_bytes"]),
        "stderr_bytes": int(stderr_slot["total_bytes"]),
        "stdout_truncated": bool(stdout_slot["truncated"]),
        "stderr_truncated": bool(stderr_slot["truncated"]),
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Run an untrusted command inside a Low-Integrity + Restricted Job Object sandbox."
    )
    p.add_argument("--timeout-sec", type=float, default=10.0, help="Hard wall-clock timeout (seconds)")
    p.add_argument("--max-memory-mb", type=int, default=512, help="Per-process memory cap (MiB)")
    p.add_argument("--max-processes", type=int, default=4, help="Max active processes in job")
    p.add_argument("--max-output-bytes", type=int, default=65536, help="Stdout/stderr capture cap")
    p.add_argument("--cwd", type=Path, default=None, help="Working directory for child process")
    p.add_argument("--json-out", type=Path, default=None, help="Write JSON receipt to file")
    p.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command and arguments to execute (optionally preceded by --)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("Error: no command specified", file=sys.stderr)
        return 2

    receipt = run_sandboxed(
        cmd,
        timeout_sec=args.timeout_sec,
        max_active_processes=args.max_processes,
        max_memory_mb=args.max_memory_mb,
        max_output_bytes=args.max_output_bytes,
        cwd=args.cwd,
    )

    text = json.dumps(receipt, indent=2)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if receipt["timed_out"]:
        return 124
    return int(receipt["exit_code"] or 0)


if __name__ == "__main__":
    raise SystemExit(main())
