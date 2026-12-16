# Win2Win Goal-Alignment & Architecture Audit (2026-12-16)

## 1. North Star vs. Current Reality

Win2Win's primary long-term goal is a **two-phase binary-to-native-source pipeline** (with *Battlefield: Bad Company 2* as the first full-scale proving target):

1. **Phase 1 — 99–100% x86 Source Reconstruction:** Recover readable, buildable C++ source from a shipped PE32/i386 executable, proven **1:1** by building and playing a **standalone Win32 x86 executable**.
2. **Phase 2 — Automated Native x64 Widening & Port:** Once the x86 source is confirmed 1:1 and fully mapped, run an **automated remapping/widening pipeline** over that source (pointers, registers, calling conventions, Win32 APIs, and layouts) to emit **compilable native x64 C++ source** and a **playable native x64 executable at 1:1 or better performance**.

### Executive Verdict

Win2Win has built an **extraordinarily strong analysis, differential-verification, and small-scope pilot foundation**—and its verification rigor (SHA-256-bound manifests, 6-file graph pins, Unicorn/native differential gates, fail-closed checks) is well above typical reverse-engineering projects.

However, **the repository's engineering mass is currently inverted relative to the North Star**:

| Subsystem | Files | Lines | Size | Current Role vs. North Star |
|---|---:|---:|---:|---|
| `src/` (PE/CFG/C++ & LLVM lifters) | 42 | 14,595 | 732 KB | **Core analyzer & 3-way compatibility oracle** (mature; stop micro-optimizing compatibility codegen) |
| `src/runtime/` (32-on-64 Win32/D3D11 shim) | 58 | 29,231 | 1,335 KB | **Compatibility x64 oracle runtime** (freeze except when needed for 3-way reference cases) |
| `include/win2win/` | 29 | 4,283 | 183 KB | Public analyzer & compatibility runtime contracts |
| `tools/source-reconstruction/` | 66 top-level `.py` | 23,237 | 1,220 KB | **Primary product path** (contains both the scalable seeds *and* heavy per-stage script debt) |

**Honest completion estimate against the two-phase North Star:**
* **Shared RE & verification foundation:** ~85% complete (4,981,133 pinned instructions, 99.42% function admission, RTTI/vtable discovery, Unicorn + native Win32 + compatibility x64 3-way oracle).
* **Phase 1 (99–100% x86 source → playable 1:1 x86 EXE):** **~12–15% complete** (14,243 byte-verified trivial leaves + ~20 verified non-leaf startup/formatter/object routines out of 98,358 indexed functions; all 5 First-Implementation-Batch gates passed, but bulk non-leaf recovery and live in-process hybrid BFBC2 execution are not yet operational).
* **Phase 2 (Automated x86→x64 widening → native x64 source + ≥1:1 playable EXE):** **~3–5% complete** (proven at single-module scope via `native_formatter_profile`, `resource64_bridge`, and the authored Clang width/narrowing pilot; full multi-TU AST widening, serialized-layout separation, and middleware replacement remain ahead).

---

## 2. Keep / Freeze / Retire Matrix

To avoid burning weeks on work that does not advance the two-phase goal, every major component should follow a clear ownership policy:

| Component | Decision | Rationale |
|---|---|---|
| `win2win` CLI (`analyze`, `cfg`, `graph-export`, `imports`, `coverage`, `lift`) | **KEEP (Active)** | Essential ground-truth producer for Phase 1 boundaries, RTTI, switch tables, and 3-way verification. |
| Compatibility x64 runtime + C++/LLVM lifter (`src/lift*.cpp`, `src/runtime/*`) | **FREEZE (Oracle Only)** | Already proven through live 3D Operation Aurora and ~70.7% LLVM coverage on BFBC2+Bink. Do **not** spend further sprints on 1% LLVM link-size tweaks or `api_mutex_` tuning; keep it green as the 3-way reference oracle. |
| `reconstruction_runner.py` + `run_profile.py` (`win2win.reconstruction-profile.v1`) | **KEEP & EXPAND** | Eliminates per-stage script proliferation; single declarative runner for PE pins, Unicorn emulation, deterministic Win32 builds, and 10-launch parity checks. |
| `win2win.source-recovery-object.v1` + `verify_source_object.py` + `verify_three_way_object.py` | **KEEP & GENERALIZE** | Right schema and 3-way behavioral gate; generalize beyond single-argument `thiscall` constructors. |
| `pilot_ghidra.py` + `ghidra/RecoverConstructors.java` | **REWRITE / GENERALIZE** | Currently hardcoded to 2 classes (`Packet32`, `ResourceObject32`) and a 4-statement regex parser. Must become a real multi-function, multi-block C++ decompiler adapter. |
| `verify_native_address_rewrite.py` + `recovered_type_audit/audit_recovered_types.py` | **REWRITE / PROMOTE TO LIBTOOLING** | Right design (`clang::annotate("w2w.*")` + `-Werror=pointer-to-int-cast`), but currently restricted to `static` single-return leaf casts and 2 hardcoded fixtures. Must grow into a multi-TU Clang LibTooling rewriter. |
| `verify_hybrid_win32.py` + `verify_legacy_crt.py` | **PROMOTE TO LIVE BFBC2** | Proved C-ABI CRT isolation and BFBC2's `MSVCR80.dll` SxS activation context. Next step is an in-process hybrid BFBC2 x86 loader/hook harness. |
| Bespoke per-stage `export_*.py` (9 files) and `verify_*.py` (22 files) | **FREEZE & CONSOLIDATE** | Stop adding new per-routine scripts. Migrate remaining startup verifiers onto `reconstruction_runner.py` / `run_profile.py`. |
| `leaf_decode.py` (88 KB) + `leaf_emit.py` (98 KB) | **FREEZE** | Hand-coded pattern matchers already harvested the easy ~14k trivial leaves. Further idioms have sharply diminishing returns vs. general decompilation. |
| `assemble_recovered_project.py` (355 KB) | **REPLACE INCREMENTALLY** | Monolithic stage list (240 optional composition inputs). Replace with a declarative manifest/CMake project generator consuming verified module profiles. |

---

## 3. Deep Audit of Phase 1 (x86 Source Reconstruction → Playable 1:1 x86 EXE)

### Bottleneck 1: The 98,358-Function Throughput Wall
Right now, `tools/source-reconstruction/` has two speeds, neither of which scales to the middle 80% of BFBC2:
* **Fast but narrow:** `leaf_decode.py` recovered ~14,243 trivial 1–10 instruction leaves (~3–5% of the 4.98M instruction volume), but cannot handle loops, branches, virtual calls, or multi-block C++.
* **General but manual:** `pilot_ghidra.py` (`210` lines) currently hardcodes `PROFILES = {"Packet32", "ResourceObject32"}`, enforces one signature (`__thiscall (self, uint argument)`), and regex-parses only 4 statement shapes (`local`, `nested call`, `field = expr`, `return`).

**Required fix:**
1. **Build a real type & symbol database first** from Win2Win's pinned CFG + RTTI/vtable tables + PDB/string/API signatures, exported as a single Ghidra-importable JSON/header bundle.
2. **Generalize `RecoverConstructors.java` → `RecoverModule.java`:** Import *all* verified structs, globals, vtables, and function prototypes for a subsystem (50–500 functions at a time) into one persistent Ghidra project, decompile entire modules (loops, switches, calls, branches), and emit clean C++ ASTs rather than regex-filtering 4 statement forms.
3. **Gate on behavioral/ABI parity, not byte-exactness:** Keep exact PE byte reproduction strictly in its own separate optional lane. Requiring byte-exactness forces brittle, offset-hardcoded C++ that actively sabotages Phase 2.

### Bottleneck 2: No Live Playable Hybrid x86 ("Ship of Theseus") Harness Yet
Offline emulation of isolated startup routines (`startup_guard` → `platform_initializer` → `thread_handle_table`) proves individual links, but **you cannot verify a 98,000-function game one offline fixture at a time**.

**Required fix:**
* Stand up an **in-process hybrid BFBC2 x86 build** immediately:
  * Start with the real playable x86 `BFBC2Game.exe` running under its original `MSVCR80.dll` activation context (already proven in `verify_legacy_crt.py`).
  * Load a recovered Win32 DLL (`recovered_subsystem.dll`) and detour/patch verified function entries from original `.text` into the recovered C++ implementations (using either matching MSVC 8.0 for seamless `MSVCR80.dll` STL/heap/EH sharing, or explicit C-ABI POD boundaries as proven in `verify_hybrid_win32.py`).
  * Track three independent metrics on every run: **% of functions compiling**, **% of executed instructions running in recovered C++**, and **% falling back to original x86**.
  * Replace subsystems in dependency order (allocators/resource loader → core engine → renderer/D3D11 → audio/input/net → gameplay) until original-code fallback hits **0%**, yielding a standalone playable 1:1 x86 executable.

### Bottleneck 3: Tooling Sprawl in `tools/source-reconstruction/`
66 top-level Python scripts (23,237 lines) and a 355 KB `assemble_recovered_project.py` create high maintenance drag.
* **Already started:** `reconstruction_runner.py` + `run_profile.py` (`win2win.reconstruction-profile.v1`) now handle declarative verification (`profiles/thread_handle_table/` verified 3 ordered slots and 5 functions with zero new Python scripts).
* **Next:** Route all new BFBC2 modules through `run_profile.py` (or a single unified CLI `reconstruct.py`) and replace `assemble_recovered_project.py`'s 240-input list with a manifest-driven CMake generator.

---

## 4. Deep Audit of Phase 2 (Automated x64 Widening → Native x64 Source & ≥1:1 Performance)

### What Already Works (Small-Scope Pilots)
* **Clang AST width & narrowing gate** (`verify_native_address_rewrite.py`, `audit_recovered_types.py`): Uses real `clang --target=i686/x86_64-pc-windows-msvc -Werror=pointer-to-int-cast -ast-dump=json` and explicit annotations (`w2w.host-address`, `w2w.guest-word`, `w2w.guest-layout`).
* **Autonomous unattended native x64 module build** (`native_formatter_profile/`): Proves end-to-end automated generation + verification of a native AMD64 module from a checked-in profile.
* **Explicit 32↔64 boundary adapter** (`native_resource_object/resource64_bridge.h`): Proves clean ownership and snapshot conversion across a 32-bit/64-bit boundary.

### The 4 Frostbite Widening Killers (Must Be Enforced in Phase 1 Source)
An automated Clang widener **will fail silently** unless Phase 1 recovered C++ enforces these four invariants from day one:

1. **Zero raw byte offsets in finished Phase 1 structs:**
   * All field accesses must go through named C++ struct members (`obj->field`), never `*(T*)((uint8_t*)obj + 0x38)`.
   * Guard 32-bit layout assertions with `#if defined(_M_IX86) || defined(__i386__)` so the same headers compile cleanly under x64.
2. **Strict value classification before widening:**
   * Never store a pointer in `uint32_t` / `int`. Distinguish:
     * **Live host pointers:** `T*` (widens to 64-bit automatically).
     * **Pointer-sized integers:** `uintptr_t` / `size_t` / `ptrdiff_t` (widens to 64-bit).
     * **Fixed-width serialized/wire/disk/Havok types:** `uint32_t`, `int32_t`, `Offset32<T>` (must **never** widen—Frostbite `.fbrb`/`.dbx` archives, Havok packfiles, save files, and network packets have fixed 32-bit layouts).
   * Compute allocator pool strides from `sizeof(T)` / `alignof(T)`, never hardcoded x86 byte constants.
3. **Symbolic vtables → real C++ `virtual` inheritance:**
   * Phase 1 fixtures like `ResourceObject32` currently store `std::uint32_t vtable_address = ResourceObject32::guest_vtable;`. That is fine for transitional compatibility, *not* for native x64 C++.
   * Because the recovery record already maps `vtable_symbols` to class names and slot targets, Phase 2's Clang rewriter can replace explicit `vtable_address` fields and constructor writes with standard C++ `virtual` base classes (where the x64 compiler emits native 64-bit vptrs automatically).
4. **32-bit-only middleware isolation:**
   * A native x64 process cannot load 32-bit DLLs (`binkw32.dll`, 32-bit Havok, PunkBuster, `MSVCR80.dll`).
   * Keep middleware behind clean C++ interfaces in Phase 1 so Phase 2 links native 64-bit libraries directly (native 64-bit D3D11, DXGI, DirectSound, DirectInput8, Winsock2, UCRT, and a native 64-bit Bink/FFmpeg video shim).

### Achieving ≥1:1 Native x64 Performance
To match or beat the original 32-bit game's frame pacing and throughput on native x64:
1. **Retire transitional boundary shims as callers migrate:** Indirection layers like `StartupRuntimeOps` function-pointer tables and heap-copying bridges (`w2w_resource64_create` / `export`) are **scaffolding for isolated testing**, not hot-path runtime code. Once a subsystem's callers are native x64, replace them with direct inline C++ and direct Win64 API calls.
2. **Eliminate the entire 32→64 compatibility marshalling layer:** Native x64 C++ calls native 64-bit `ID3D11Device` / `ID3D11DeviceContext` / `ReadFile` / `EnterCriticalSection` directly—zero guest-memory translation, zero `api_mutex_` serialization, zero 4 GiB arena overhead, and full access to 64-bit RAM (>3.5 GiB).
3. **Replace x87 / 32-bit asm with portable C++ & SSE2/AVX2:** On x64, MSVC/Clang naturally emit SSE2 scalar/vector math with 16 XMM registers (vs. 8 on x86) and 16 GPRs (vs. 8 on x86), which typically delivers **10–30% faster** CPU execution than the original 32-bit binary once hot loops are recovered cleanly.

---

## 5. Prioritized Execution Blueprint

| Stage | Goal | Concrete Deliverable | Exit Gate |
|---|---|---|---|
| **S1. Freeze & Consolidate** | Stop compatibility-backend churn & script sprawl | Freeze `src/lift*.cpp` / `src/runtime/*` to oracle maintenance; route all new recovery stages through `run_profile.py`; split/retire `assemble_recovered_project.py`. | Zero new bespoke `export_*.py` / `verify_*.py` scripts; all contracts & 22 Verification Mode tests green. |
| **S2. Live Hybrid BFBC2 x86 Harness** | Prove "Ship of Theseus" execution on real BFBC2 | In-process Win32 loader/detour harness running real `BFBC2Game.exe` + recovered C++ DLL (`resource_object`, `thread_handle_table`, `native_formatter`), reporting recovered vs. fallback execution %. | Real BFBC2 boots to menu/Aurora with recovered C++ modules executing live in-process. |
| **S3. Generalize Ghidra Bulk Adapter** | Unlock 50–500 functions/batch throughput | Persistent Ghidra project fed by Win2Win's full pinned CFG + RTTI/vtable/struct DB; `RecoverModule.java` emitting multi-block C++ (loops, branches, calls) into named structs; automated behavioral verification via `run_profile.py`. | Bulk-recover and verify a complete multi-dozen-function BFBC2 subsystem (e.g., resource manager or allocator). |
| **S4. Subsystem-by-Subsystem Win32 Parity** | Reach 99–100% x86 source & 0% fallback | Replace startup/allocators → engine core → D3D11 renderer → audio/input/net → gameplay inside the hybrid x86 build until fallback reaches 0%. | Standalone rebuilt Win32 x86 executable plays BFBC2 1:1 with zero original-code fallback. |
| **S5. Multi-TU Clang LibTooling Widener** | Automate x86→x64 C++ source transformation | Promote `verify_native_address_rewrite.py` into a real Clang LibTooling tool rewriting pointers, `uintptr_t`, Win32 APIs (`GWLP_*`, `SIZE_T`), calling conventions, and `guest_vtable` → `virtual`, while hard-failing on ambiguous narrowing or wire-struct widening. | Unattended profile-driven widening converts verified Phase 1 modules into clean, warning-free x64 C++ source. |
| **S6. Native x64 Integration & Perf Parity** | Playable native x64 EXE at ≥1:1 performance | Link native 64-bit Win32/D3D11/DXGI/audio/input/Bink-shim; retire transitional bridges; run matched two-launch Aurora + full campaign/MP/DLC frame-pacing benchmarks against original x86. | Native x64 BFBC2 executable passes 1:1 gameplay parity at ≥1:1 original frame rate and clean p95/p99 frame pacing. |
