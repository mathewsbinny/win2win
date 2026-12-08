# General-Purpose Recompilation & Modernization Strategy

Win2Win's long-term goal is to serve as a **general-purpose static recompilation platform** for legacy PE32/i386 Windows software—spanning **older 2D/3D games**, **productivity applications**, and **utility/CLI tools**—for both long-term preservation and measurable performance/modernization gains on modern x64 (and future non-x86) hosts.

This document complements [architecture.md](architecture.md), [roadmap.md](roadmap.md), [runtime-scope.md](runtime-scope.md), and [ADDITIONAL OBJECTIVES.md](../ADDITIONAL%20OBJECTIVES.md).

---

## 1. Strategic Framing: Platform + Thin Per-App Profiles

A completely zero-touch static recompiler ("drop any arbitrary 32-bit `.exe` in, get a faster 64-bit `.exe` out with zero configuration") hits fundamental limits on Windows:
- **Indirect control flow:** Virtual tables, function pointers, callbacks, and compiler-specific jump tables cannot always be proven 100% complete statically.
- **Win32 API surface area:** Windows exposes tens of thousands of Win32, CRT, COM, GDI, Shell, and DirectX APIs alongside decades of version-specific quirks.
- **Per-application quirks:** Legacy software frequently depends on timing assumptions, heap layouts, or undocumented Windows 98/XP behavior.

Instead of treating every target as a bespoke 1-off conversion, Win2Win targets the practical sweet spot:

> **One reusable core (loader + decoder + CFG + lifter + modular Win32 runtime) paired with thin, SHA-256-bound per-application profiles** (trace-discovered indirect seeds, bundled helper DLLs, and optional compatibility flags).

---

## 2. Target Categories & Runtime Coverage Matrix

Games and productivity/utility apps exercise different slices of Windows. Utility and productivity apps are often smaller and less timing-sensitive than AAA 3D games, making them strong early validation targets for generality.

| Category | Primary Dependencies | Current Win2Win Foundation | Key Gaps to Close |
|---|---|---|---|
| **Older Games (1995–2012)** | DirectDraw, Direct3D (7–11), OpenGL/WGL, DirectInput/XInput, DirectSound/WaveAudio, multimedia timers, multithreading, high CPU throughput | Bounded USER32/WGL, DirectDraw, D3D9, DXGI, DInput8, XInput, DirectSound, WaveAudio, VC80 CRT, static TLS, SEH/C++ EH | Full D3D9/10/11 or Vulkan backend, multithreaded guest execution, function/block-level lifting + fast guest memory |
| **Productivity & Utility Apps** | USER32/GDI/GDI+, `COMCTL32` (list/tree views, toolbars, tabs, status bars), `COMDLG32` (Open/Save/Font/Print), `SHELL32`/`SHLWAPI`, OLE/COM (`IDispatch`, Variants, Clipboard, Drag & Drop), Registry/INI, varied CRTs | Kernel, files/overlapped I/O, named pipes, registry, dialogs, clipboard, GDI/GDI+, OLE/COM streams, Shell basics, `dbghelp`, `popen`/`spawn` | Broader `COMCTL32` and `SHELL32` coverage, `OLEAUT32` (`Variant`/`BSTR`), `msvcrt.dll` + MSVC 6/7/9/10/Borland/Watcom/MinGW idioms |

---

## 3. Four Architectural Pillars for Generality

### 3.1 Modularize the Compatibility Runtime
`src/runtime/win32.cpp` has grown into a large monolithic file. Splitting `src/runtime/` into composable, opt-in subsystems keeps build times fast and lets generated projects link only what they need:
- **Core / Kernel:** Process, threads, memory, handles, files, pipes, synchronization, registry, NLS.
- **CRT Layer:** VC80 (`MSVCR80`/`MSVCP80`), `msvcrt.dll`, and versioned MSVC/MinGW shims.
- **GUI / Controls / Shell:** USER32, GDI, GDI+, `COMCTL32`, `COMDLG32`, `SHELL32`, `SHLWAPI`.
- **COM / OLE:** Apartments, streams, activation, `OLEAUT32`.
- **Graphics:** WGL, DirectDraw, Direct3D9/10/11, DXGI, optional Vulkan/DXVK backend.
- **Audio & Input:** DirectSound, WaveAudio, WASAPI host output, DirectInput8, XInput, Raw Input.
- **Networking:** WinSock2, WinHTTP, IPHelper, NetBIOS.

### 3.2 Lift Bundled Helper DLLs Instead of Rewriting Every Library
Win2Win already supports lifting helper DLLs alongside the main executable via `--module`.
- **Rule of thumb:** Hand-write C++ marshalling bridges only for **OS boundary DLLs** (`kernel32`, `user32`, `gdi32`, `d3d9`, `dsound`, etc.).
- Whenever an application ships its own middleware or runtime DLLs (e.g., `mfc42.dll`, `msvcr71.dll`, `zlib1.dll`, `binkw32.dll`, custom engine DLLs), lift them directly with `--module` to avoid reimplementing third-party libraries by hand.

### 3.3 First-Class Trace-Guided Onboarding
Static CFG recovery should continue to generalize recurring compiler patterns (switch tables, vtables, SEH/EH tables, CRT initializers across MSVC 6–10, Watcom, Borland, MinGW). For remaining indirect targets:
- Standardize a repeatable **trace → SHA-bound seed profile → lift → differential verify** workflow.
- Keep target-specific addresses strictly inside local, hash-verified profile files so Win2Win's core remains clean and general.
- Evaluate whether an explicit, opt-in diagnostic fallback for unseen indirect targets is ever warranted for onboarding large apps without compromising Win2Win's default strict static execution contract.

### 3.4 Two Execution Modes: Verification vs. Performance
On Windows x64, WOW64 already executes 32-bit x86 instructions natively on CPU silicon. A purely safety-oriented lifter (per-instruction dispatch, software page tables, byte guards, software flags) will be slower than WOW64.

Win2Win should maintain **two distinct codegen/runtime modes**:

| Aspect | Verification Mode (Current) | Performance Mode (Target) |
|---|---|---|
| **Primary purpose** | Bring-up, conformance testing, debugging, deterministic fault attribution | Daily use, gameplay, beating WOW64 / original x32 performance |
| **Memory model** | Sparse, software-checked `wr::Memory` page table | Contiguous **4 GiB virtual address reservation** (`VirtualAlloc`) with hardware guard pages (`base + (uint32_t)addr`) |
| **Granularity** | Per-instruction dispatch (or bounded 16-instruction `--hot-block`) | Full **basic-block & function-level lifting** with direct C++ calls/returns |
| **CPU state & flags** | Full explicit flag computation + per-instruction byte guards & budgets | Register promotion to locals, **dead-flag elimination**, no per-instruction byte guards |
| **Compiler optimization** | Standard Release build | Modern Clang/LLVM or MSVC x64 with **LTO + PGO** |

---

## 4. Modernization & Performance Levers (Beyond Graphics & Memory)

Using **Battlefield: Bad Company 2** (Frostbite 1.5, MSVC 2005 / VC80) as a concrete reference, static recompilation enables improvements that neither WOW64 nor binary patches can easily achieve:

### 4.1 Effective Memory Headroom (Even With 32-Bit Guest Pointers)
- Keeping guest pointers strictly 32-bit preserves ABI compatibility with legacy structs and pointer arithmetic.
- Because Win2Win allocates **graphics drivers, textures, vertex/index buffers, shaders, audio buffers, and OS/runtime structures in 64-bit host memory**, almost the entire 4 GiB guest address space is freed exclusively for application logic—eliminating classic 32-bit VRAM-mirroring and virtual address fragmentation crashes.

### 4.2 Re-Optimizing Legacy Compiler Output
- Legacy binaries (MSVC 6–8, Watcom, etc.) were compiled for 8 GPRs, 8 XMM registers, x87 FPU math, and 2000s scheduling heuristics.
- Function-level lifting lets modern x64 compilers use all **16 GPRs and 16 XMM registers** (cutting stack spills in physics, animation, and tight loops), apply **AVX2/FMA** auto-vectorization, inline hot paths, and optimize with **Profile-Guided Optimization (PGO)**.

### 4.3 Native x64 Drop-In Replacements for Hot Libraries
At the import or verified function boundary, heavy utility routines can run directly as modern native x64 code over guest memory:
- **Memory allocator & CRT:** Modern low-contention host allocators (`mimalloc`/`rpmalloc`) backing guest arenas, plus AVX2-accelerated `memcpy`/`memset`/`memmove`.
- **Asset decompression & streaming I/O:** Replace legacy zlib/LZMA/archive decompression with SIMD-accelerated native x64 decoders (`zlib-ng`, `libdeflate`) and asynchronous host-side file prefetching.
- **Math / audio mixing kernels:** Optionally replace hot pure-compute routines with native SIMD implementations.

### 4.4 Threading, Timers & Frame Pacing
- Normalize coarse legacy timers (`timeGetTime`, `Sleep(0)`/`Sleep(1)` spin-waits) into clean, low-jitter host waits and deterministic frame pacing.
- Control `GetSystemInfo` and thread affinity so legacy engines designed for 2–4 cores scale cleanly on modern high-core-count and hybrid (P-core/E-core) CPUs.
- Pre-compile and asynchronously cache graphics shaders/PSOs to eliminate shader-compilation stutter.

### 4.5 Input, Display & Audio Modernization
- **Input:** Feed native **Raw Input** into the DirectInput8 bridge to eliminate high-polling-rate (1000–8000 Hz) mouse stutter and legacy polling latency.
- **Display:** Modern borderless fullscreen, instant Alt-Tab, DPI awareness, VRR/G-Sync/FreeSync-friendly swapchains, and low-latency present pacing.
- **Audio:** Back DirectSound/WaveAudio with lock-free native WASAPI mixing.

### 4.6 Clean Application-Level Hooks & Preservation Tooling
Because recompiled code is ordinary native C++ source, per-app enhancements can be applied cleanly without fragile DLL injection:
- Fix high-FPS physics/animation/timing bugs by clamping or decoupling specific delta-time consumers.
- Raise hardcoded engine limits (FOV, LOD/draw distance, shadow resolutions, UI scaling for 4K/ultrawide).
- Provide deterministic benchmarking, frame-time telemetry, and reproducible crash diagnostics.

---

## 5. Recommended Progression

1. **Complete the active reference target (BFBC2 on Windows x64)** per [ADDITIONAL OBJECTIVES.md](../ADDITIONAL%20OBJECTIVES.md) to finish Gates 8–10 (threading, SEH/TLS, full graphics/audio/input).
2. **Validate generality early with 1–2 small utility/productivity apps** (e.g., a CLI tool and a classic Win32 GDI/`COMCTL32` GUI app) to drive runtime modularization and `msvcrt.dll`/GUI bridge coverage without waiting for AAA graphics.
3. **Introduce Performance Mode** (direct-mapped 4 GiB arena + basic-block/function lifting + dead-flag elimination) once correctness is locked down by Verification Mode and differential tests.
4. **Expand cross-platform & non-x86 hosts** (Linux x64, Vulkan/DXVK, ARM64) where ahead-of-time static recompilation delivers the largest preservation and speed advantages.
