# Current Status (2026-12-19)

Win2Win is a clean-room, two-phase reverse-engineering, source-reconstruction, and native-porting platform for **PE32/i386 Windows executables**, with *Battlefield: Bad Company 2* (BFBC2) as the primary full-scale validation target.

See [`GOALS.md`](../GOALS.md) for the formal two-phase mission, [`reconstruction-roadmap.md`](reconstruction-roadmap.md) for milestone tracking, and [`goal-alignment-audit.md`](goal-alignment-audit.md) for subsystem ownership boundaries.

---

## 1. Clean-Room Public Repository (`5973e09`)

- Public `origin/main` contains **zero** copyrighted game binaries, **zero** extracted machine-code bytes (`code_hex`), **zero** 5-byte binary prefixes, and **zero** game-derived reconstructed C++ sources.
- Enforced automatically on every push via `python -B tools/source-reconstruction/cleanroom_recipes.py --audit --strict` in [`.github/workflows/win32-reconstruction.yml`](../.github/workflows/win32-reconstruction.yml) and `.gitignore`.
- Users materialize game-specific profiles locally from their own legally owned `.exe` via `python win2win.py cleanroom materialize` (see [`tools/source-reconstruction/profiles/README.md`](../tools/source-reconstruction/profiles/README.md)), or run the zero-game-required quickstart demo (`python demo/quickstart_demo.py`).

---

## 2. Phase 1 — Readable x86 C++ Source Reconstruction & Standalone Win32 `.exe`

### Shipped Toolchain (`tools/source-reconstruction/`)

| Subsystem | Tools | Verified Capabilities |
|---|---|---|
| **Multi-core Bulk Lifters** | `bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py` | Parallel `--workers` lifting across CRT initializers, MSVC RTTI vtables, pure leaves, and non-leaf call graphs. |
| **General CFG Lifter** | `bulk_cfg_recovery.py` | `O(N)` basic-block lifter with Lengauer-Tarjan dominator structuring (**97.2% `goto` reduction**), `1 MiB` function cap, LTCG live-in registers (`eax..edi`/`xmm0..7`), acyclic 2-level pointer seeding + 256 KB tail pad, lazy PE page discovery, 68 new SSE/SSE2 opcodes + portable `<xmmintrin.h>`/`<emmintrin.h>` intrinsics + `x87` precision guard, `--callee-sigs`, `indirect_call`, `fs:[0]` SEH4, and bounded `direct_self_recursion`. |
| **Parallel Ghidra Bridge** | `ghidra_batch_giant.py`, `ghidra_scripts/ExportGiantDecomp.java` | 8-thread `ThreadLocal<DecompInterface>` pool (**`14.12 funcs/sec` peak** on stock Ghidra 12.1.4 — zero Ghidra fork), full-image PE discovery, `UC_HOOK_MEM_FETCH_UNMAPPED` auto-stubber, per-function shard reset, `--callee-sigs` oracle, `Vec16` sub-pieces, CRT-free SSE2 math, mutable `DAT_` globals, and `--decomp-cache` / `--from-cache` offline mode. |
| **Post-Lift Raising, Linking & Boot** | `raise_cfg_to_typed_cpp.py`, `direct_call_linker.py`, `build_standalone_win32.py`, `standalone_boot_bridge.py`, `src/runtime/bink_shim.{hpp,cpp}` | SSA-raising out of `CfgCpuState` (**15,615 / 15,975 (`97.75%`)** of `engine_bulk_cfg_0..31` raised, **`-52.04%` LOC**); `direct_call_linker.py` (`--rewrite-direct-calls`, `--lto`, multi-hop/reg-indirect IAT thunks, `.data`/`.rdata` fnptr resolution — **`92.99%`** linkability across `327,856 / 352,570` sites in 503 profiles at Wave 53D, up from `85.88%` at Wave 40); standalone builders with `--use-pch`, `--use-lld-link`, and `--boot-bridge` (9 real `WinMain`/CRT/PE/TLS/SEH/D3D11-WARP/DInput/Audio/Worker-thread subsystems, **10/10** Win32 & Win64) + dual-arch 64-bit Bink shim (12 Bink symbols, **10/10** Win32 & Win64). |
| **Inspection, Export & Program DB** | `native_inspector.py`, `project_exporter.py`, `program_db.py`, `propagate_structs.py`, `cluster_templates.py`, `dedupe_profiles.py` | REA-free PE inspection (`inspect-exports`, `inspect-func`, `trace-chain`); `tes4decomp-public`-style dual-arch CMake export (`export-project`, live-verified on BFBC2 corpus with `zero_overlap_verified=true`); SQLite whole-program DB (**`109,326`** nodes, **`109,316`** Tarjan SCCs across **`14`** strata, **`108,829`** callee signatures), **`141,195`** inferred struct fields across **`45,805`** clusters, and zero-overlap corpus deduplication (`dedupe_profiles.py`). |
| **Declarative Verification** | `run_profile.py`, `reconstruction_runner.py`, `verify_profiles_parallel.py` | Unicorn dirty-page snapshot pooling, `--in-process` persistent Unicorn worker pool (**`2.57×`** speedup), deterministic MSVC Win32 builds, 10-launch parity checks, and `--auto-bisect` `O(k log N)` quarantine. |

### Verified Local Private-Pack BFBC2 Milestone (Waves 44–54, `5973e09`)

*(Materialized locally from a user-owned `BFBC2Game.exe`, backed up in private pack; `0` BFBC2 files in public git.)*

- **Verified Function Coverage:** **554 verified local profiles / `157,947` verified function regions (`157,835` unique VAs)** — up from `368` profiles / `143,849` regions at Wave 43.
- **`.text` Coverage & Size-Band Breakdown:** **`9.09 MiB` (`9,531,005 B`)** merged code bytes (`.text` + `ctr`); **`8.79 MiB` = `56.66%` raw `.text` / `65.15%` real non-padding executable `.text`**, with **100% of all `>=50B` functions verified or decompiled & cached on disk**. Verified breakdown includes **`2,235` `>=500B` giants** (`1,232` Ghidra shards + `610` Bulk-CFG/LTCG up to **45.8 KB** + `406` other), **`2,120` `200B–499B` Ghidra medium functions**, and **`1,201` `50B–199B` Ghidra small functions**.
- **Live Hybrid Detours (`bfbc2_hybrid.dll`):** **`154,979`** unique verified fail-closed hybrid hooks registered (`kMaxHooks = 262,144`, strict `/MT` `imports=['kernel32.dll']` only) and **`131,321`** simultaneous live detours installed in `BFBC2Game.exe` (**`0` crashes**, **`0` fallbacks**).
- **Direct + IAT + `.data` FnPtr Linkability:** **`92.99%`** (`327,856 / 352,570` sites across 503 profiles at Wave 53D, up from `85.88%` at Wave 40).

---

## 3. Phase 2 — Automated Native x64 Widening & Parity

| Component | Tool | Verified State |
|---|---|---|
| **Width Classification & Dual-Arch Asserts** | `classify_widths.py` | Clang AST + dual-arch MSVC `static_assert`s (`_M_IX86` / `_M_X64`) + GPU/HLSL 16-byte `fixed_wire_struct` pinning: **`100.0%`** width classification (**`0`** unknown struct fields/params/returns, **`0`** GPU-pinning violations) across every wave. |
| **Clang AST x64 Widener** | `widen_x64.py` | Automated pointer, calling-convention, and Win32 API widening (**`100.0%`** widening pass rate, **`0`** violations across every wave); fail-closed on ambiguous narrowing or wire-struct widening. |
| **Standalone Native AMD64 `.exe` & Staging** | `build_standalone_x64.py`, `x64_launch_staging.py`, `standalone_boot_bridge.py` | **454 / 454-module (`153,068` functions)** native AMD64 standalone PE32+ `.exe` (**`75.20 MiB`**, `--use-pch`, **`1.35s` `lld-link`**, `--boot-bridge`, `HIGHENTROPYVA`, `above_4gb_verified=true`), staged cleanly against BFBC2 via `x64_launch_staging.py` (`zero_x86_dlls_in_staging_root=true`, **10/10** headless launches PASS, `0` `0xC1` errors). |
| **x86-vs-x64 Parity Oracle** | `verify_x86_vs_x64_standalone.py` | **36-subsystem bit-exact** standalone Win32 vs. native AMD64 parity oracle (`state_checksum=0x8D929CB317FCA05F`, `win2win.py x86-vs-x64`). |
| **Dual-Arch PE Image Bridge** | `pe_image_bridge.py` | Clean-room Win32/Win64 `.rdata`/`.data`/`.bss` & CRT static-initializer (`__xi`/`__xc`) boot bridge (`win2win.py image-bridge`); **`--image-bridge-pe`** standalone integration achieves bit-identical `state_checksum=0x97DF181056107B6E` across Win32 & Win64 loading all 5 `BFBC2Game.exe` sections (`.rdata` `PAGE_READONLY`, `.data`, `typeinfo`, `fieldinf`, `.tls`) with fail-closed SHA-256 verification and zero embedded PE bytes. |
| **>4 GB High-Address Torture** | `verify_high_addr_x64.py` | **29/29** >4 GB `MEM_TOP_DOWN` subsystems verified with **0 truncations** (`win2win.py high-addr`). |
| **Autonomous Pipeline & Perf Gate** | `run_autonomous_pipeline.py`, `perf_regression_gate.py` | Unattended Win32→x64 pipeline (`win2win.py convert`) and **13/13** real subsystems benchmarked at **`2.204x` geomean / `2.812x` weighted** native x64 speedup (**100% bit-exact parity**, `win2win.py perf`). |
| **FP Drift & Sanitizer Gates** | `fp_drift_detector.py`, `verify_sanitizer_lane.py` | **0 CRITICAL** FP drift across **652** functions (`win2win.py fp-drift`); **4/4** ASan/UBSan lanes with **0 findings** (`win2win.py sanitize`). |
| **Next Milestone** | Toolchain-wide | Post-coverage-exhaustion **Industrial-Grade Software Quality & Architecture Audit** (modularity, dependency efficiency, test/CI rigor, packaging/DX, and technical-debt cleanup). |

---

## 4. Security, AV/EDR, Diagnostics & Game-Feel Safeguards

- **Hardened Parsing & Sandboxing:** `safe_pe_parser.py` (bounds-checked PE32/PE32+/RTTI parser) and `sandbox_runner.py` (Windows Low-Integrity `S-1-16-4096` + Restricted Job Object).
- **AV/EDR-Friendly Proxy Loader:** `tools/source-reconstruction/proxy_loader/` (`dinput8.dll` and `version.dll` drop-in proxies, `imports=['kernel32.dll']` only, zero `CreateRemoteThread`/`VirtualAllocEx`/`WriteProcessMemory`; documented in [`security-and-av.md`](security-and-av.md)).
- **Numerical, Memory & Crash Diagnostics:** `fp_drift_detector.py` (`win2win.py fp-drift`, **0 CRITICAL** FP drift across **652** functions), `verify_sanitizer_lane.py` (`win2win.py sanitize`, **4/4** ASan/UBSan lanes, **`0`** findings), `pdb_and_minidump.py`, `generate_dashboard.py` (`win2win.py dashboard`), and `win2win_doctor.py` (`win2win.py doctor`).
- **Game-Feel & Runtime Guards:** `frame_pacing_monitor.py`, `verify_timestep_stability.py`, and `audio_shader_guard.py`.
- **Unified CLI (`win2win.py`):** **26 subcommands** (`status`, `convert`, `bisect`, `doctor`, `dashboard`, `provenance`, `perf`, `fp-drift`, `sanitize`, `high-addr`, `enrich`, `replay`, `dll-convert`, `crt-package`, `boundaries`, `cleanroom`, `raise-cfg`, `link-direct`, `build-win32`, `build-x64`, `x86-vs-x64`, `image-bridge`, `inspect-exports`, `inspect-func`, `trace-chain`, `export-project`).

---

## 5. Shared Analyzer & Compatibility x64 Oracle (`src/`, `src/runtime/`)

The C++ analyzer (`win2win`) and compatibility x64 runtime serve as the ground-truth PE/CFG/RTTI analyzer and 3-way differential reference oracle:

- **Pinned BFBC2 + Bink Graph:** **4,981,133 instruction boundaries** using typed lowering (`0` text fallbacks, `0` lowering rejections), **5,058 explicit seeds**, **635,704 direct source sites**, and **97,530 / 98,100 (99.42%)** admitted function entries across all six pinned graph streams.
- **Verification Mode:** All **22 Verification Mode tests** pass (`ctest -L '^verification$'`).
- **Historical Gameplay Oracle Baseline:** Earlier private compatibility-x64 runs played both Bink intros, navigated the main menu, persisted settings, and rendered live 3D Operation Aurora (**35/100** accepted checks in the [BFBC2 full-parity audit](roadmap.md)). Under [`goal-alignment-audit.md`](goal-alignment-audit.md), the compatibility x64 runtime is maintained as the analyzer and 3-way reference oracle while primary product delivery advances through Phase 1 (standalone Win32) and Phase 2 (native x64).
