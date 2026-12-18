# Security, AV/EDR Compatibility, and Code-Signing Guide

Win2Win's hybrid execution mode runs recovered C++ code alongside an original Win32 executable. Because process instrumentation overlaps superficially with techniques abused by malware, how you load the hybrid DLL, sign release artifacts, and isolate untrusted binaries directly determines whether Windows Defender and enterprise EDR products treat your build as legitimate software or quarantine it.

---

## 1. Why Remote-Thread Injection Triggers Defender / EDR False Positives

Classic out-of-process launchers typically follow this sequence:

```text
CreateProcessW(..., CREATE_SUSPENDED)
  -> VirtualAllocEx(hProcess, ...)
  -> WriteProcessMemory(hProcess, remoteBuf, dllPath, ...)
  -> CreateRemoteThread(hProcess, ..., LoadLibraryA, remoteBuf, ...)
  -> ResumeThread(hThread)
```

Even when used for benign compatibility layers or mod loaders, this pattern triggers both **static** and **behavioral** detections:

- **Static IAT heuristics:** Binaries importing the combination `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` (or `NtUnmapViewOfSection` / `QueueUserAPC` / `SetThreadContext`) receive high heuristic risk scores from AV engines, frequently resulting in generic detections (e.g., `Behavior:Win32/GenericInject` or `Trojan:Win32/Wacatac`).
- **Kernel & ETW-TI behavioral telemetry:** Windows Defender, Sysmon (Event ID 8 `CreateRemoteThread`, Event ID 10 `ProcessAccess`), and commercial EDRs monitor cross-process memory allocation and remote thread creation into unsigned or newly spawned processes.
- **Unnecessary attack surface:** Cross-process injection requires `PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD` handle rights, which fail outright under hardened enterprise policies or Protected Process Light (PPL) boundaries.

---

## 2. AV/EDR-Friendly Drop-In Proxy Loader (`dinput8.dll` & `version.dll`)

Win2Win ships an **in-process drop-in proxy loader** under [`tools/source-reconstruction/proxy_loader/`](../tools/source-reconstruction/proxy_loader/) that eliminates cross-process injection completely.

### How It Works

1. Place either `dinput8.dll` (for DirectInput games) or `version.dll` (for virtually any Win32 executable that queries version metadata) in the **same directory** as the target `.exe`, alongside the Win2Win hybrid payload DLL (default: `bfbc2_hybrid.dll`).
2. The Windows loader resolves the local proxy DLL through standard application-directory DLL loading—**zero** `VirtualAllocEx`, **zero** `WriteProcessMemory`, and **zero** `CreateRemoteThread`.
3. **Immune to DLL search-order hijacking / recursive self-loading:** Each proxy locates the authentic system DLL using `GetSystemDirectoryW()` + `\\dinput8.dll` or `\\version.dll`. Under 64-bit Windows (WOW64), `GetSystemDirectoryW()` automatically resolves to the 32-bit `SysWOW64` directory for x86 processes, guaranteeing the real OS DLL is loaded.
4. **Loader-lock safety:** `DllMain` does **not** call `LoadLibraryW` (calling `LoadLibraryW` while holding the OS loader lock can deadlock). Instead, `DllMain` only stores the module handle and calls `DisableThreadLibraryCalls()`. Both the real system DLL and the Win2Win payload DLL are lazily loaded **outside the loader lock** on the first forwarded API call—or via the explicit `Win2WinProxyInit()` export—guarded by `InitOnceExecuteOnce`.
5. **Minimal static IAT:** Both proxy DLLs compile with `/W4 /WX /O2 /MT /std:c++20` and import **only `kernel32.dll`** in their static Import Address Table.

### Building and Auditing the Proxy DLLs

Run the build-and-audit script from any shell (it automatically locates MSVC `vcvars32.bat` via `vswhere.exe`):

```powershell
python -B tools/source-reconstruction/proxy_loader/build_and_verify_proxy.py --out build/proxy_loader
```

Pass `--json` to emit a machine-readable IAT and export audit report. The audit fails the build if:
- Any DLL other than `kernel32.dll` appears in the static IAT.
- Any remote-injection API (`VirtualAllocEx`, `CreateRemoteThread`, `WriteProcessMemory`, `NtUnmapViewOfSection`, `QueueUserAPC`, `SetThreadContext`, etc.) is imported.
- Any expected undecorated Win32 export is missing.

### Deployment & Configuration

1. Copy the compiled `dinput8.dll` **or** `version.dll` into the target game directory beside the `.exe`.
2. Copy your Win2Win hybrid DLL (default filename: `bfbc2_hybrid.dll`) into the same directory.
3. Optional environment variable overrides:
   - `WIN2WIN_PROXY_TARGET_DLL=<filename_or_full_path>`: load a custom payload DLL instead of `bfbc2_hybrid.dll`. A bare filename is resolved relative to the proxy DLL's directory; a path containing `\`, `/`, or `:` is loaded directly.
   - `WIN2WIN_PROXY_TARGET_DLL=none` (or `0` / `disabled`): disable payload loading while keeping transparent Win32 API forwarding active (useful for A/B troubleshooting).

---

## 3. Authenticode Code-Signing Checklist for Public Releases

Unsigned native Win32 binaries downloaded from the internet trigger Windows Defender SmartScreen warnings and receive stricter heuristic scrutiny. Before publishing any Win2Win proxy DLL, hybrid DLL, or CLI tool:

1. **Use a trusted code-signing identity:**
   - Sign with an **EV Code Signing certificate** (HSM/token-backed), an **OV certificate** from a public CA, or **Microsoft Azure Trusted Signing** (recommended for automated CI pipelines).
2. **Sign with SHA-256 and an RFC 3161 timestamp server:**
   - Always include an RFC 3161 timestamp (`/tr` + `/td SHA256`) so signatures remain valid after the signing certificate expires.

   ```powershell
   signtool sign `
     /fd SHA256 `
     /tr http://timestamp.digicert.com `
     /td SHA256 `
     /sha1 <CERT_THUMBPRINT> `
     /d "Win2Win Compatibility Proxy Loader" `
     /du "https://github.com/<org>/win2win" `
     build\proxy_loader\dinput8.dll `
     build\proxy_loader\version.dll
   ```

3. **Verify every signed binary before shipping:**

   ```powershell
   signtool verify /pa /v build\proxy_loader\dinput8.dll build\proxy_loader\version.dll
   ```

4. **Include deterministic builds & version resources:**
   - Link with `/Brepro` for reproducible PE hashes so users and CI can verify published SHA-256 checksums.
   - Ship a `SHA256SUMS.txt` manifest with every release.
5. **Submit false positives proactively:**
   - If Windows Defender flags a freshly signed release before SmartScreen reputation stabilizes, submit the signed binary through the [Microsoft Security Intelligence software developer portal](https://www.microsoft.com/en-us/wdsi/filesubmission) rather than asking users to disable real-time protection or add broad folder exclusions.

---

## 4. Analyzing Untrusted Abandonware Binaries Safely

When onboarding or auditing third-party Win32 executables whose provenance is uncertain, apply defense-in-depth before executing or parsing them:

### Hardened PE Parsing (`safe_pe_parser.py`)
- Never parse untrusted PE headers with unchecked pointer arithmetic or assume `e_lfanew`, `NumberOfSections`, `NumberOfRvaAndSizes`, or directory RVAs are in-bounds.
- Use `safe_pe_parser.py` (bounds-checked, non-executing static PE inspection) to validate:
  - File size caps and section alignment before mapping RVAs to file offsets.
  - Overlapping or truncated section headers, malformed import/export tables, and abnormally deep resource trees.
  - Suspicious characteristics (e.g., high-entropy packed sections, RWX sections, or unexpected TLS callbacks) prior to any dynamic run.

### Low-Integrity Sandboxing (`sandbox_runner.py`)
- Never run unverified third-party binaries with elevated (Administrator) privileges or unrestricted access to user profile directories (`%USERPROFILE%`, browser profiles, SSH keys, or credentials).
- Launch dynamic traces and compatibility probes via `sandbox_runner.py` with:
  - **Low Integrity Level (`S-1-16-4096`)** / restricted token so the target cannot write to Medium-integrity user files, registry hives, or send window messages (UIPI) to higher-integrity desktop processes.
  - **Win32 Job Object** limits (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, active process count cap, memory/CPU caps, and wall-clock timeout) so runaway or crashing targets terminate cleanly.
  - **Isolated staging working directory** containing only the target binary and its required read-only assets, with network access disabled unless explicitly required by the test scenario.
