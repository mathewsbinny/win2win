# Modernization Modes & Cross-Platform Reference Guide

Win2Win reconstructs legacy 32-bit Win32 (PE32 x86) executables and DLLs into clean-room, readable C++20 projects. By design, **strict 1:1 original behavioral parity is always the default**: out of the box, Win2Win preserves original 32-bit pointer semantics, struct layouts, file/time APIs, and codepage behavior so differential verification against the original binary remains bit-exact.

When you are ready to move beyond strict 32-bit fidelity—widening to a true >4 GiB 64-bit address space, targeting ARM64/Linux/macOS, converting 32-bit plugins into native x64 DLLs, or applying security and longevity upgrades—Win2Win exposes each capability as an **explicit, auditable, opt-in mode**.

---

## 1. 64-Bit Widening Modes (`--widen-mode`)

`win2win export-project` supports three x64 widening modes via `--widen-mode {guest32,hybrid,native64}`. The selected mode is emitted into the exported `CMakeLists.txt`, `CMakePresets.json`, and project `README.md`.

| Mode | Default? | Pointer Model | Struct Layouts | >4 GiB VA Safety | Best Used For |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `guest32` | **Yes** | 32-bit guest virtual addresses (`uint32_t`) inside a 4 GiB arena | 1:1 original x86 offsets | Arena-bounded | Initial bring-up, hybrid hooking, bit-exact x86 vs. x64 parity |
| `hybrid` | No | Mix of 32-bit guest VAs and promoted 64-bit `std::uintptr_t` / native pointers | Original offsets on unpromoted structs; re-offset on promoted structs | Partial (promoted paths) | Incremental subsystem-by-subsystem migration |
| `native64` | No | Full 64-bit native pointers (`std::uintptr_t` / typed `T*`) | Re-computed x64 alignment & padding (`--fixed-wire` respected) | **Full (`>0x1'0000'0000`)** | Standalone native 64-bit builds, >4 GiB memory budgets, cross-platform ports |

```powershell
# Default strict parity export (guest32)
python win2win.py export-project --out-dir build/export_guest32 --widen-mode guest32

# Incremental hybrid widening
python win2win.py export-project --out-dir build/export_hybrid --widen-mode hybrid

# Full native 64-bit widening
python win2win.py export-project --out-dir build/export_native64 --widen-mode native64
```

### 1.1 Pointer Promotion (`win2win promote-pointers`)

`win2win promote-pointers` delegates to [`tools/source-reconstruction/pointer_promoter.py`](../tools/source-reconstruction/pointer_promoter.py) (report schema: `win2win.pointer-promotion.v1`). It performs static dataflow analysis over recovered/raised C++20 sources to distinguish true pointer-carrying variables and parameters from pure 32-bit integers, promoting safe pointer expressions to a 64-bit type (`std::uintptr_t` by default).

```powershell
python win2win.py promote-pointers `
  --input build/raised_cpp `
  --out-dir build/promoted_cpp `
  --pointer-type std::uintptr_t `
  --report-out build/reports/pointer_promotion.json
```

### 1.2 Struct Re-Offsetting (`win2win reoffset-structs`)

`win2win reoffset-structs` delegates to [`tools/source-reconstruction/struct_reoffset.py`](../tools/source-reconstruction/struct_reoffset.py) (report schema: `win2win.struct-reoffset.v1`). When 32-bit pointer fields inside structs widen from 4 bytes to 8 bytes, downstream field offsets and alignment padding shift. This pass:

- Re-computes x64 field offsets, alignment, and tail padding for promoted structs.
- Synthesizes `w2w_structs.hpp` and compile-time `static_assert` layout verification in `w2w_layout_asserts.hpp`.
- Rewrites raw byte-offset memory accesses into symbolic member accesses.
- Respects `--fixed-wire <StructName>` (repeatable or comma-separated) to pin network packets, on-disk asset headers, and external ABI structs so they are **never** widened.

```powershell
python win2win.py reoffset-structs `
  --input specs/structs.json `
  --out-dir build/reoffset_cpp `
  --fixed-wire NetPacketHeader,SaveFileHeader `
  --report-out build/reports/struct_reoffset.json
```

### 1.3 Above-4 GiB Torture Gate (`win2win torture-4gb`)

`win2win torture-4gb` delegates to [`tools/source-reconstruction/above4gb_torture_gate.py`](../tools/source-reconstruction/above4gb_torture_gate.py) (report schema: `win2win.above4gb-torture.v1`). It compiles and executes a Win64 C++ harness that forces all guest-heap allocations above `0x1'0000'0000` using `MEM_TOP_DOWN`, proving:

1. Zero latent 32-bit pointer truncations (e.g., accidental `static_cast<uint32_t>(ptr)` or `DWORD` round-trips).
2. **10/10 fresh-launch determinism** (configurable via `--launches`).
3. Bit-exact semantic parity against original 32-bit x86 Unicorn execution.

```powershell
python win2win.py torture-4gb `
  --spec specs/torture_spec.json `
  --out-dir build/torture_4gb `
  --launches 10 `
  --report-out build/reports/above4gb_torture.json
```

---

## 2. Multi-Architecture Cross-Platform Targets

Win2Win can emit portable CMake toolchains, presets, and runtime shims targeting four 64-bit desktop/handheld platforms in addition to Win32 x86:

| Target Profile | Target Triple | Compiler Family | Graphics Backend | Window / Audio | 128-Bit SIMD |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `windows-x64` | `x86_64-pc-windows-msvc` | MSVC / Clang-cl | Direct3D 11 | Win32 / WASAPI | SSE2 |
| `windows-arm64` | `aarch64-pc-windows-msvc` | MSVC / Clang-cl (`/MACHINE:ARM64`) | Direct3D 11 | Win32 / WASAPI | ARM64 NEON |
| `linux-x64` | `x86_64-unknown-linux-gnu` | Clang / GCC | Vulkan + SDL3 (SteamOS / Deck) | SDL3 / POSIX | SSE2 |
| `macos-arm64` | `arm64-apple-darwin` | Apple Clang | Metal / MoltenVK + SDL3 | SDL3 / POSIX | ARM64 NEON |

### 2.1 Exporting Cross-Platform Bundles

Pass `--targets` to `win2win export-project` or invoke `win2win export-cross-platform` directly ([`tools/source-reconstruction/cross_platform_emitter.py`](../tools/source-reconstruction/cross_platform_emitter.py), schema `win2win.cross-platform-export.v1`):

```powershell
# Integrated export via project exporter
python win2win.py export-project `
  --out-dir build/portable_project `
  --widen-mode native64 `
  --targets windows-x64,windows-arm64,linux-x64,macos-arm64

# Standalone cross-platform toolchain, preset, SIMD, and SDL3 bridge bundle
python win2win.py export-cross-platform `
  --project-name my_reconstructed_app `
  --out-dir build/cross_platform `
  --targets windows-x64,windows-arm64,linux-x64,macos-arm64 `
  --report-out build/reports/cross_platform_export.json
```

### 2.2 Portable Platform Abstraction (`portable_platform.{hpp,cpp}`)

[`src/runtime/portable_platform.hpp`](../src/runtime/portable_platform.hpp) and [`src/runtime/portable_platform.cpp`](../src/runtime/portable_platform.cpp) isolate OS-specific primitives behind the `win2win::platform` namespace without leaking `<windows.h>` or POSIX headers into reconstructed game/application code:

- **Compile-time & runtime environment detection:** `WIN2WIN_OS_{WINDOWS,LINUX,MACOS}`, `WIN2WIN_ARCH_{X86,X64,ARM64}`, and `query_platform_info()` (OS, architecture, pointer width, page size, `supports_above_4gb_va`, and default `GraphicsBackendKind`).
- **Page-granular virtual memory:** `alloc_pages(bytes, top_down_above_4gb)` and `free_pages(ptr, bytes)`, supporting `MEM_TOP_DOWN` on Win64 and high-VA hints on POSIX.
- **Synchronization:** `Mutex` (opaque aligned storage) and RAII `ScopedLock`.
- **Timing & TLS:** `monotonic_time_ns()` high-resolution monotonic clock and opaque `TlsSlot` (`tls_alloc`, `tls_get`, `tls_set`, `tls_free`).
- **Graphics bring-up:** `GraphicsSurfaceDesc` describing native window/display handles, swapchain dimensions, refresh rate, VSync, and backend (`D3D11`, `VulkanSDL3`, `MetalSDL3`).

### 2.3 Portable 128-Bit SIMD & SDL3 Bridge (`win2win_simd_portable.hpp`)

`win2win export-cross-platform` emits two header-only portability layers alongside `CMakePresets.json` and a SHA-256 manifest:

- **`win2win_simd_portable.hpp`:** Maps reconstructed 128-bit SSE/SSE2 vector operations cleanly onto native x86-64 SSE2 intrinsics, ARM64 NEON intrinsics (`windows-arm64` / `macos-arm64`), or a deterministic portable fallback—preserving IEEE-754 lane semantics across architectures.
- **`sdl3_backend_stub.hpp`:** Provides an optional SDL3/Vulkan/Metal window, swapchain, and audio ring-buffer bridge for non-Win32 targets (`linux-x64`, `macos-arm64`).

---

## 3. Native 64-Bit DLL & Plugin Conversion (`win2win convert-dll`)

Many legacy 32-bit applications depend on third-party or in-house 32-bit DLLs and plugins that cannot be loaded into a native 64-bit process. `win2win convert-dll` delegates to [`tools/source-reconstruction/convert_dll_x64.py`](../tools/source-reconstruction/convert_dll_x64.py) (report schema: `win2win.dll-x64-convert.v1`) to convert a 32-bit PE32 `.dll` into a standalone native 64-bit PE32+ C++20 DLL with **100% export table parity** (matching exported names, ordinals, and `.def` module definitions).

```powershell
# Generate and build a native x64 DLL with custom widened implementation
python win2win.py convert-dll `
  --input-dll path/to/legacy_plugin.dll `
  --impl-cpp path/to/widened_impl.cpp `
  --out-dir build/legacy_plugin_x64 `
  --report-out build/reports/legacy_plugin_x64.json

# Generate the C++20 / .def / CMake project without invoking MSVC
python win2win.py convert-dll `
  --input-dll path/to/legacy_plugin.dll `
  --out-dir build/legacy_plugin_x64_src `
  --no-build
```

Key behaviors:
- Emits a clean CMake project, `.def` export table, `DllMain`, and export stubs or bindings to `--impl-cpp`.
- Calls `DisableThreadLibraryCalls(hinstDLL)` in `DLL_PROCESS_ATTACH` by default to minimize loader-lock overhead (opt out with `--keep-thread-library-calls` if the plugin requires per-thread attach/detach notifications).
- For dual-arch static libraries or middleware shim generation, see also `win2win dll-convert` (`dll_target_converter.py`).

---

## 4. Opt-In Security & Longevity Modernization (`win2win modernize`)

> [!IMPORTANT]
> **Strict 1:1 original behavioral parity is ALWAYS the default.**
> None of the passes below run automatically during `convert`, `raise-cfg`, `build-win32`, `build-x64`, or `export-project`. Every security and longevity transformation is strictly opt-in via `win2win modernize` so you can validate bit-exact equivalence first and audit each modernization change independently.

`win2win modernize` delegates to [`tools/source-reconstruction/security_modernizer.py`](../tools/source-reconstruction/security_modernizer.py) and provides four independent opt-in passes plus a combined meta-flag:

| Flag | Category | What It Modernizes | Default |
| :--- | :--- | :--- | :---: |
| `--harden` | Security Hardening | Replaces unbounded legacy C string/buffer calls (`strcpy`, `strcat`, `sprintf`, `gets`, etc.) with length-bounded equivalents, inserts bounds/overflow guards, and emits hardened compiler/linker options (`/GS`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/guard:cf` on MSVC; `-fstack-protector-strong`, PIE/RELRO on Clang/GCC). | Off |
| `--modernize-y2038` | Year-2038 Longevity | Migrates 32-bit `time_t` / `__time32_t` / 32-bit epoch timestamp math to 64-bit `time64_t` / `std::int64_t` so timestamps remain valid past 2038-01-19 (while respecting fixed-wire binary formats). | Off |
| `--modernize-large-files` | >4 GiB File I/O | Upgrades 32-bit file-offset APIs (`fseek`/`ftell`, 32-bit `long`/`DWORD` file sizes and `SetFilePointer`) to 64-bit equivalents (`_fseeki64`/`_ftelli64`, `SetFilePointerEx`, `std::int64_t`) so archives, logs, and assets >4 GiB work cleanly. | Off |
| `--modernize-unicode` | UTF-8 & Unicode | Upgrades legacy ANSI codepage Win32 `*A` / narrow `char` filesystem and UI boundaries to UTF-8 / wide `*W` Win32 APIs and UTF-8 application manifest support, eliminating locale-dependent mojibake. | Off |
| `--modernize-all` | Full Suite | Enables `--harden`, `--modernize-y2038`, `--modernize-large-files`, and `--modernize-unicode` together in a single auditable pass. | Off |

### Usage Examples

```powershell
# Inspect all supported flags and report options
python win2win.py modernize --help

# Apply only security hardening and >4 GB file I/O modernization
python win2win.py modernize `
  --input build/export_native64/src `
  --out-dir build/export_modernized/src `
  --harden `
  --modernize-large-files

# Apply all four opt-in modernization passes together
python win2win.py modernize `
  --input build/export_native64/src `
  --out-dir build/export_modernized/src `
  --modernize-all
```

---

## 5. Recommended Verification Pipeline

When opting into widening, cross-platform emission, DLL conversion, or security/longevity modernization, run Win2Win's verification gates in order:

1. **Baseline 1:1 parity (default `guest32`):** Confirm bit-exact behavior with `win2win x86-vs-x64` before enabling any opt-in modernization flags.
2. **Widening safety (`native64`):** Run `win2win promote-pointers` -> `win2win reoffset-structs` -> `win2win torture-4gb` to prove zero >4 GiB truncation bugs.
3. **Runtime sanitizers:** Run `win2win sanitize` (ASan/UBSan) on widened and modernized C++20 modules.
4. **Clean-room provenance:** Run `win2win provenance --repo-root .` to confirm all emitted headers, toolchains, and reports remain 100% clean-room compliant.
