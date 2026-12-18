# Win2Win Goal-Alignment & Architecture Audit (Updated 2026-12-18)

## 1. North Star vs. Current State

Win2Win's primary mission is a **two-phase binary-to-native-source pipeline** (with *Battlefield: Bad Company 2* as the first full-scale proving target):

1. **Phase 1 — 99–100% x86 Source Reconstruction:** Recover readable, buildable C++ source from a shipped PE32/i386 executable, proven **1:1** by building and playing a **standalone Win32 x86 executable**.
2. **Phase 2 — Automated Native x64 Widening & Port:** Run an **automated, type-driven Clang AST widening pipeline** over verified Phase 1 source to emit **compilable native x64 C++ source** and a **playable native x64 executable at ≥1:1 performance**.

### Executive Summary (2026-12-18)

Since the initial December 16 audit, Win2Win executed its pivot from per-stage scripts and compatibility-backend micro-tuning into scalable bulk reconstruction, live hybrid execution, standalone Win32 linking, and automated x64 widening—while maintaining a **100% DMCA-clean public repository (`d214416`)**:

- **Shared RE & Verification Foundation:** Complete and stable (4,981,133 pinned instructions, 99.42% function admission, 22 Verification Mode tests passing, 6-file graph pins).
- **Phase 1 (Bulk Reconstruction, Hybrid Detours & Standalone Win32):** Bulk lifters (`bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py`, `bulk_cfg_recovery.py` with Lengauer-Tarjan dominator structuring, and headless Ghidra `ghidra_batch_giant.py`) reached **98,851 unique verified x86 functions (`100.5%` of the 98,358 pinned index)** across **247** local BFBC2 profiles; **80,744** fail-closed hybrid hooks / **56,754** simultaneous live detours ran with **0 crashes / 0 fallbacks**; `raise_cfg_to_typed_cpp.py` (91.8%+ raised on `engine_bulk_cfg_0`) and `direct_call_linker.py` (72.69% of 318k indirect harness calls resolved) feed `build_standalone_win32.py`, which links **27 real BFBC2 subsystems (5,498 functions)** into a **549 KB standalone Win32 PE32 `.exe`** (10/10 deterministic launches). Remaining Phase 1 work is scaling standalone linking from 27 subsystems to the complete playable game with 0% fallback.
- **Phase 2 (Automated Native x64 Widening):** `classify_widths.py`, `widen_x64.py`, `verify_native_x64_profile.py` (58-module AMD64 PE32+ shield), `verify_high_addr_x64.py` (`MEM_TOP_DOWN` >4 GiB torture), `run_autonomous_pipeline.py`, and `perf_regression_gate.py` are operational and CI-tested (including the zero-game `demo/quickstart_demo.py`). Remaining Phase 2 work is widening the complete standalone Win32 source tree and linking native 64-bit OS/middleware libraries for full-game ≥1:1 performance parity.

---

## 2. Keep / Freeze / Retire Matrix

Every major subsystem follows a clear ownership policy to keep engineering effort focused on the two-phase mission:

| Component | Decision | Rationale |
|---|---|---|
| `win2win` CLI (`analyze`, `cfg`, `graph-export`, `imports`, `coverage`, `lift`) | **KEEP (Active)** | Ground-truth producer for Phase 1 boundaries, RTTI, switch tables, and 3-way verification. |
| Compatibility x64 runtime + C++/LLVM lifter (`src/lift*.cpp`, `src/runtime/*`) | **FREEZE (Oracle Only)** | Proven through live 3D Operation Aurora; keep green as the 3-way reference oracle rather than the final native x64 product. |
| Unified CLI (`win2win.py`) + Clean-Room Recipes (`cleanroom_recipes.py`) | **KEEP (Active)** | Single entry point (16 subcommands) and strict DMCA-clean public repository enforcement. |
| Bulk Lifters, CFG Raiser, Program DB & Standalone Builder | **KEEP & EXPAND** | `bulk_*_recovery.py`, `ghidra_batch_giant.py`, `raise_cfg_to_typed_cpp.py`, `direct_call_linker.py`, `program_db.py`, `propagate_structs.py`, `cluster_templates.py`, `build_standalone_win32.py`. |
| Declarative Runner & Parallel Verifier (`run_profile.py`, `verify_profiles_parallel.py`) | **KEEP & EXPAND** | Unicorn dirty-page snapshot pooling (up to 2.90x speedup) and `O(k log N)` `--auto-bisect` quarantine. |
| Hybrid Detour Harness & Drop-In Proxy Loader (`hybrid_loader/`, `proxy_loader/`) | **KEEP (Active)** | Live "Ship of Theseus" verification and AV/EDR-friendly `dinput8.dll`/`version.dll` loading (zero remote-thread injection). |
| Phase 2 Widening Pipeline (`classify_widths.py`, `widen_x64.py`, `verify_native_x64_profile.py`, `verify_high_addr_x64.py`) | **KEEP & EXPAND** | Type-driven Clang AST x86→x64 widening, dual-arch `static_assert`s, >4 GiB safety, and perf regression gating. |
| Legacy bespoke per-stage `export_*.py` / `verify_*.py` scripts | **FROZEN (Legacy Fixtures)** | Retained for historical CI fixture gates only; all new modules route through `run_profile.py` and the bulk/standalone pipeline. |

---

## 3. The 4 Frostbite Widening Invariants (Enforced in Phase 1 Source)

An automated Clang x64 widener fails silently unless Phase 1 recovered C++ enforces four invariants:

1. **Zero raw byte offsets in finalized Phase 1 structs:**
   - Access fields through named C++ struct members (`obj->field`), never `*(T*)((uint8_t*)obj + 0x38)`.
   - Guard 32-bit layout assertions with `#if defined(_M_IX86) || defined(__i386__)` alongside `#if defined(_M_X64)` assertions emitted by `classify_widths.py`.
2. **Strict value classification before widening:**
   - Never store a live pointer in `uint32_t` / `int`. Distinguish live host pointers (`T*`), pointer-sized integers (`uintptr_t` / `size_t` / `ptrdiff_t`), and fixed-width serialized/wire/disk/GPU/Havok types (`uint32_t`, `Offset32<T>`, 16-byte HLSL `fixed_wire_struct`).
   - Compute allocator pool strides from `sizeof(T)` / `alignof(T)`, never hardcoded x86 byte constants.
3. **Symbolic vtables → native C++ `virtual` inheritance:**
   - Keep `vtable_symbols` mapped to class names and slot targets so Phase 2 converts transitional 32-bit `vtable_address` slots into native C++ `virtual` dispatch with 64-bit vptrs.
4. **32-bit-only middleware isolation:**
   - Isolate 32-bit-only DLLs (`binkw32.dll`, 32-bit Havok, `MSVCR80.dll`) behind clean C++ module boundaries (`win2win.py boundaries` / `win2win.py dll-convert`) so Phase 2 links native 64-bit Windows libraries (`D3D11`, `DXGI`, `DirectSound`, `DirectInput8`, `Winsock2`, `WinHTTP`, `UCRT`, and native 64-bit shims) directly.

### Achieving ≥1:1 Native x64 Performance
1. **Retire transitional boundary shims as callers migrate:** Replace test-harness function-pointer tables and 32↔64 heap-copying bridges with direct inline C++ and direct Win64 API calls.
2. **Eliminate the 32→64 compatibility marshalling layer:** Native x64 C++ calls native 64-bit Win32/D3D11 directly with zero guest-memory translation, zero `api_mutex_` serialization, and full >4 GiB address space.
3. **Leverage x64 register and SIMD headroom:** Compiling raised C++20 for AMD64 unlocks 16 GPRs and 16 XMM registers (SSE2/AVX2) without x87 stack overhead.

---

## 4. Execution Stages & Status

| Stage | Goal | Current Status (2026-12-18) |
|---|---|---|
| **S1. Freeze & Consolidate** | Freeze compatibility-backend churn; consolidate on declarative profiles & unified CLI | **Complete** (`win2win.py`, `run_profile.py`, `cleanroom_recipes.py`) |
| **S2. Live Hybrid BFBC2 x86 Harness** | Prove in-process "Ship of Theseus" detours on real `BFBC2Game.exe` | **Complete** (80,744 fail-closed hooks / 56,754 simultaneous live detours, 0 crashes, 0 fallbacks; AV-friendly `proxy_loader/`) |
| **S3. Bulk Multi-Core Lifters & Ghidra Bridge** | Unlock whole-binary throughput across 98,358 functions | **Complete** (98,851 unique verified x86 functions / 100.5% across 247 local profiles; 97.2% CFG `goto` reduction) |
| **S4. Standalone Win32 Parity (0% Fallback)** | Raise CFG, link direct calls, build playable standalone Win32 `.exe` | **In Progress** (91.8%+ CFG raised, 72.69% direct calls linked, 27 subsystems / 5,498 functions linked into 549 KB standalone Win32 `.exe`, 10/10 launches) |
| **S5. Automated Clang AST x64 Widening** | Automate x86→x64 source transformation with fail-closed safety gates | **Complete at Shield Scope** (`classify_widths.py`, `widen_x64.py`, 58 native AMD64 modules, `MEM_TOP_DOWN` >4 GiB torture, `perf_regression_gate.py`) |
| **S6. Full Native x64 Integration & ≥1:1 Perf** | Link full native x64 executable and prove 1:1 gameplay & ≥1:1 frame pacing | **Next** (depends on S4 full-game standalone completion) |
