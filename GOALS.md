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
* **Verified Local BFBC2 Progress (Waves 57–64 / v1.0):** **`616`** verified local profiles / **`161,000+`** verified function regions (**`61.1%+`** raw `.text` / **`66.8%+`** non-padding `.text`, **`10.27+ MiB`** verified code); **`95.12%`** Direct + IAT + `.data` + `.bss` linkability (**`339,155 / 356,553`** call sites); **`158,074`** registered hybrid hooks and **`137,231`** simultaneous live detours in `BFBC2Game.exe` (**`0`** crashes, **`0`** fallbacks, strict `/MT` `imports=['kernel32.dll']` only); Wave 57–58 `PeImageBridge` native mirror, VEH guarded-heap pool, 25+ CFG x86/x87/LOCK/string/`rdtsc` instructions, `HighFunction` metadata, `x87`/`XMM0` & LTCG live detours, `win2win verify-scc` real-callee SCC verifier, `.bss` runtime fnptr linker, dual-arch `standalone_boot_bridge.py` (**10/10** Win32 & Win64), `src/runtime/bink_shim.{hpp,cpp}` (**10/10** Win32 & Win64), and `project_exporter.py` (`zero_overlap_verified=true`).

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
* **Verified Local BFBC2 & v1.0 Platform Progress (Waves 57–64):** **`100%`** Phase 2 width classification & Clang AST x64 widening clean (**`0`** unknown / **`0`** violations); **39 unified CLI commands** spanning Wave 59 True 64-Bit Widening (`--widen-mode guest32 | hybrid | native64`, `promote-pointers`, `reoffset-structs`, `torture-4gb` >4 GiB `MEM_TOP_DOWN` gate), Wave 60 Multi-Architecture Cross-Platform Targets (`windows-x64`, `windows-arm64`, `linux-x64`/SteamOS, `macos-arm64`, portable SIMD/OS runtime) & Native 64-Bit DLL Converter (`convert-dll`), Wave 61 Opt-In Security & Longevity Modernization (`modernize`, `--harden`, `--modernize-y2038`, `--modernize-large-files`, `--modernize-unicode`, `--modernize-all`; strict 1:1 default), Wave 62 Verification-Gated Semantic Refactoring (`refactor-semantic`), Auto-Generated Modding/Extension SDK (`export-sdk`), and Clean-Room `win2win-packs` (`packs/`, **21 ecosystems**), Wave 63 Automatic Golden Regression Suite Generator (`golden-suite`) & Closed-Loop "Profile → Optimize → Prove Parity" Engine (`profile`, `optimize`), and Wave 64 Industrial-Grade Software Quality, Architecture, Algorithms, Multithreading & Accuracy Audit (`docs/architecture-quality-audit.md`, `pyproject.toml`, `win2win_common.py`, `tests/test_toolchain_hygiene.py`, full CI test coverage). Benchmark & safety gates: **13/13** real subsystems at **`2.204x` geomean / `2.812x` weighted** native x64 speedup (**`100%`** bit-exact parity), **29/29** >4 GB `MEM_TOP_DOWN` subsystems (**`0`** truncations), **0 CRITICAL** FP drift across **652** functions, and **4/4** ASan/UBSan lanes (**`0`** findings).

---

## Role of the Compatibility x64 Recompiler (`src/`, `src/runtime/`)

Win2Win's existing static PE32-to-x64 compatibility recompiler (32-bit guest state inside a 64-bit host process) serves as:
1. The **ground-truth PE, CFG, RTTI, and switch-table analyzer** feeding Phase 1.
2. The **3-way differential reference oracle** (Original Win32 vs. Rebuilt Win32 vs. Compatibility x64) verifying recovered modules while source reconstruction is in progress.

## Clean-Room Repository Boundary

Public `origin/main` distributes **zero** copyrighted game binaries, **zero** extracted machine-code bytes (`code_hex`), **zero** 5-byte binary prefixes, and **zero** game-derived reconstructed C++ sources (enforced by `win2win.py cleanroom audit` in CI). Target-specific profiles are materialized locally from user-owned executables.

See [docs/status.md](docs/status.md) for verified progress, [docs/reconstruction-roadmap.md](docs/reconstruction-roadmap.md) for active implementation milestones, and [docs/goal-alignment-audit.md](docs/goal-alignment-audit.md) for subsystem boundaries and execution stages.
