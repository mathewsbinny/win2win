# Win2Win Project Goals

## Mission Statement

Win2Win's objective is to reconstruct maintainable, buildable C++ source code from shipped Windows **PE32/i386** executables and then automatically port that verified source to **native Windows x64 (AMD64)** with full behavioral equivalence and native-or-better runtime performance. *Battlefield: Bad Company 2* (BFBC2) is the primary full-scale validation target.

This mission is structured into **two sequential, evidence-gated phases**.

---

## Phase 1 — Complete x86 Source Reconstruction (1:1 Playable Win32 Executable)

**Objective:** Recover **99–100%** of the target binary's executable logic, data layouts, and startup/runtime structure as clean, readable, compilable C++ source code, proven **1:1** by building and playing a standalone **Win32 (i386)** executable against the original game assets.

### Technical Requirements
1. **Named, typed source recovery:** Recover functions into named C++ structs, classes, and modules with explicit Win32 layout assertions (`sizeof`, `alignof`, `offsetof` guarded for `_M_IX86`) and zero raw hardcoded byte offsets in finalized modules.
2. **Behavioral & ABI 1:1 equivalence:** Gate acceptance on observable behavioral and ABI parity—return values, calling conventions, stack cleanup, preserved registers, ordered memory writes, exception/callback order, graphics/audio/input outputs, and save/network state—verified against the original binary via differential emulation, native Win32 fixtures, and live gameplay. (Exact byte-for-byte PE reproduction is tracked separately and is not a blocker for source acceptance.)
3. **Incremental hybrid ("Ship of Theseus") replacement:** Replace original x86 subsystems inside a live playable Win32 build (startup/allocators → engine core → rendering → audio/input/networking → gameplay), tracking buildable source coverage, executed recovered coverage, and original-code fallback independently until fallback reaches **0%**.
4. **Phase-2-ready source invariants:** Enforce strict value classification during Phase 1 so the recovered source can be widened automatically in Phase 2:
   * Distinguish live host pointers (`T*`), pointer-sized integers (`uintptr_t` / `size_t`), handles, and fixed-width serialized/on-disk/on-wire/middleware fields (`uint32_t`, `Offset32<T>`).
   * Map virtual tables symbolically so explicit 32-bit vtable pointer writes can transition cleanly to native C++ `virtual` dispatch.
   * Isolate 32-bit-only middleware (e.g., `binkw32.dll`, legacy CRT `MSVCR80.dll`) behind clean module boundaries.

### Phase 1 Exit Gate
* A **standalone, rebuilt Win32 x86 executable** built from the recovered C++ source with **zero original-code fallback**, proven playable **1:1** against the original executable across campaign, multiplayer, and DLC content.
* **Verified Local BFBC2 Progress (Wave 54, `5973e09`):** **554 verified local profiles / `157,947` verified function regions (`157,835` unique VAs)** (up from `368` profiles / `143,849` regions at Wave 43); **`9.09 MiB` (`9,531,005 B`)** merged code bytes (`.text` + `ctr`), **`8.79 MiB` = `56.66%` raw `.text` / `65.15%` real non-padding executable `.text`**, with **100% of all `>=50B` functions verified or decompiled & cached on disk**; **`2,235` verified `>=500B` giants** (`1,232` Ghidra shards + `610` Bulk-CFG/LTCG up to **45.8 KB** + `406` other), **`2,120` verified `200B–499B` Ghidra medium functions**, **`1,201` verified `50B–199B` Ghidra small functions**; **`92.99%`** direct + IAT + `.data` fnptr linkability (`327,856 / 352,570` sites across 503 profiles at Wave 53D, up from `85.88%` at Wave 40); **`154,979`** unique verified hooks registered (`kMaxHooks = 262,144`) and **`131,321`** simultaneous live detours in `BFBC2Game.exe` (`0` crashes, `0` fallbacks, strict `/MT` `imports=['kernel32.dll']`); dual-arch `standalone_boot_bridge.py` (9 real WinMain/CRT/PE/TLS/SEH/D3D11-WARP/DInput/Audio/Worker-thread subsystems, **10/10** Win32 & Win64) + `src/runtime/bink_shim.{hpp,cpp}` (12 Bink symbols, **10/10** Win32 & Win64) + `project_exporter.py` (`zero_overlap_verified=true`).

---

## Phase 2 — Automated Native x64 Widening & Port (≥1:1 Performance)

**Objective:** Once Phase 1 confirms 1:1 behavior and the source tree is fully mapped, run an **automated, type-driven transformation pipeline** over the recovered x86 C++ source to remap and widen pointers, registers, calling conventions, layouts, and OS APIs to **64-bit**, producing **compilable native x64 C++ source code** and a **playable native Windows x64 executable** running at **1:1 or better performance** compared to the original 32-bit executable.

### Technical Requirements
1. **Automated AST-level widening:** Use Clang/LibTooling passes driven by Phase 1 type classifications and annotations to automatically:
   * Widen live pointers, pointer-sized integers, and address arithmetic from 32-bit to 64-bit while preserving fixed-width disk/archive/Havok/network layouts.
   * Rewrite x86 calling conventions (`__thiscall`, `__stdcall`, `__fastcall`) and Win32 APIs (`SetWindowLong` → `SetWindowLongPtr`, `GWL_*` → `GWLP_*`, `DWORD_PTR`, `SIZE_T`, `Interlocked*Pointer`) to the native Windows x64 ABI.
   * Replace x86-specific constructs (explicit 32-bit `vtable_address` slots, inline x86 assembly, scalar x87 idioms) with portable C++ (`virtual` inheritance, SSE2/AVX2 intrinsics).
   * Fail closed on any ambiguous pointer-to-integer narrowing, unverified layout assumption, or unsafe wire-struct widening.
2. **Native 64-bit runtime integration:** Link directly against native 64-bit Windows libraries (`D3D11`, `DXGI`, `DirectSound`, `DirectInput8`, `Winsock2`, `WinHTTP`, `UCRT`, and native 64-bit middleware shims), retiring transitional 32↔64 adapters and the 32-on-64 compatibility marshalling layer on all hot paths.
3. **Performance parity or better:** Verify under matched settings and repeatable gameplay benchmarks that the native x64 executable meets or exceeds the original 32-bit executable's frame rate and frame-time stability (p50/p95/p99), while lifting 32-bit virtual-address-space constraints.

### Phase 2 Exit Gate
* **Clean, compilable native x64 C++ source code** generated by an automated, repeatable widening workflow, producing a **native Windows x64 executable** verified at **1:1 gameplay parity** and **≥1:1 performance** against the original Win32 reference.
* **Verified Local BFBC2 Progress (Wave 54, `5973e09`):** **`100.0%`** width classification (`0` unknown) and **`100.0%`** Clang AST x64 widening (`0` violations) across every wave; **454/454-module (`153,068` functions)** native AMD64 standalone `.exe` (**`75.20 MiB`**, `--use-pch`, **`1.35s` `lld-link`**, `--boot-bridge`, `HIGHENTROPYVA`, `above_4gb_verified=true`) staged cleanly via `x64_launch_staging.py` against `BFBC2` (`zero_x86_dlls_in_staging_root=true`, **10/10** headless launches PASS, `0` `0xC1` errors); Program DB (`109,326` call-graph nodes, `109,316` Tarjan SCCs across `14` strata, `108,829` callee signatures, **`141,195`** inferred struct fields across **`45,805`** clusters); `--image-bridge-pe` standalone integration with bit-identical `state_checksum=0x97DF181056107B6E` across Win32 & Win64 loading all 5 `BFBC2Game.exe` sections with fail-closed SHA-256 verification and zero embedded PE bytes; **29/29** >4 GB `MEM_TOP_DOWN` subsystems (**`0`** truncations); **13/13** real subsystems at **`2.204x` geomean / `2.812x` weighted** native x64 speedup (**`100%`** bit-exact parity); **0 CRITICAL** FP drift across **652** functions; **4/4** ASan/UBSan lanes (**`0`** findings). Next milestone: post-coverage-exhaustion **Industrial-Grade Software Quality & Architecture Audit**.

---

## Role of the Compatibility x64 Recompiler (`src/`, `src/runtime/`)

Win2Win's existing static PE32-to-x64 compatibility recompiler (32-bit guest state inside a 64-bit host process) serves as:
1. The **ground-truth PE, CFG, RTTI, and switch-table analyzer** feeding Phase 1.
2. The **3-way differential reference oracle** (Original Win32 vs. Rebuilt Win32 vs. Compatibility x64) verifying recovered modules while source reconstruction is in progress.

## Clean-Room Repository Boundary

Public `origin/main` distributes **zero** copyrighted game binaries, **zero** extracted machine-code bytes (`code_hex`), **zero** 5-byte binary prefixes, and **zero** game-derived reconstructed C++ sources (enforced by `win2win.py cleanroom audit` in CI). Target-specific profiles are materialized locally from user-owned executables.

See [docs/status.md](docs/status.md) for verified progress, [docs/reconstruction-roadmap.md](docs/reconstruction-roadmap.md) for active implementation milestones, and [docs/goal-alignment-audit.md](docs/goal-alignment-audit.md) for subsystem boundaries and execution stages.
