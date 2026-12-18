# Current Status (2026-12-18)

Win2Win is a clean-room, two-phase reverse-engineering, source-reconstruction, and native-porting platform for **PE32/i386 Windows executables**, with *Battlefield: Bad Company 2* (BFBC2) as the primary full-scale validation target.

See [`GOALS.md`](../GOALS.md) for the formal two-phase mission, [`reconstruction-roadmap.md`](reconstruction-roadmap.md) for milestone tracking, and [`goal-alignment-audit.md`](goal-alignment-audit.md) for subsystem ownership boundaries.

---

## 1. Clean-Room Public Repository (`9bcc554`)

- Public `origin/main` contains **zero** copyrighted game binaries, **zero** extracted machine-code bytes (`code_hex`), **zero** 5-byte binary prefixes, and **zero** game-derived reconstructed C++ sources.
- Enforced automatically on every push via `python -B tools/source-reconstruction/cleanroom_recipes.py --audit --strict` in [`.github/workflows/win32-reconstruction.yml`](../.github/workflows/win32-reconstruction.yml) and `.gitignore`.
- Users materialize game-specific profiles locally from their own legally owned `.exe` via `python win2win.py cleanroom materialize` (see [`tools/source-reconstruction/profiles/README.md`](../tools/source-reconstruction/profiles/README.md)), or run the zero-game-required quickstart demo (`python demo/quickstart_demo.py`).

---

## 2. Phase 1 — Readable x86 C++ Source Reconstruction & Standalone Win32 `.exe`

### Shipped Toolchain (`tools/source-reconstruction/`)

| Subsystem | Tools | Verified Capabilities |
|---|---|---|
| **Multi-core Bulk Lifters** | `bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py` | Parallel `--workers` lifting across CRT initializers, MSVC RTTI vtables, pure leaves, and non-leaf call graphs. |
| **General CFG Lifter** | `bulk_cfg_recovery.py` | `O(N)` basic-block lifter with Lengauer-Tarjan dominator structuring (**97.2% `goto` reduction**), `1 MiB` function cap, `262,144` insns, `65,536` blocks, `64 KiB` local stack frame, `65,536` step budget, `32` args, `4,096` switch cases, `--callee-sigs`, `indirect_call`, `fs:[0]` SEH4, bounded `direct_self_recursion`, and `callee_ret_buf`/`iat_ret_buf` pointer-deref headroom. |
| **Parallel Ghidra Giant Bridge** | `ghidra_batch_giant.py`, `ghidra_scripts/ExportGiantDecomp.java` | 8-thread `ThreadLocal<DecompInterface>` pool (**`14.12 funcs/sec` peak**, ~14× speedup on stock Ghidra 12.1.4 — zero Ghidra fork), `--decomp-cache` / `--from-cache` offline mode, PE `.rdata`/`.data` 4KB-page `data_regions` & `DAT_`/`UNK_` global resolution, and Wave 43C's 3.04× compile-yield normalizer (**`48.1%`** clean x86+x64 `/W4 /WX` compile yield). |
| **Post-Lift Raising & Linking** | `raise_cfg_to_typed_cpp.py`, `direct_call_linker.py`, `build_standalone_win32.py` | SSA-raising out of `CfgCpuState` into typed C++20 (**15,615 / 15,975 (`97.75%`)** of `engine_bulk_cfg_0..31` raised, **`-52.04%` LOC**); **`85.88%+`** combined direct + IAT/CRT linkability (Wave 40A baseline, up from `82.99%` at Wave 33); standalone Win32 PE32 `.exe` linking with optional `--use-lld-link` fast linker + graceful MSVC `link.exe` fallback (**11/11** tests PASS). |
| **Program DB & Analysis** | `program_db.py`, `propagate_structs.py`, `cluster_templates.py` | SQLite whole-program DB (**`109,326`** call-graph nodes, **`109,316`** Tarjan SCCs across **`14`** strata, **`108,829`** callee signatures), cross-function struct field inference (**`141,195`** inferred struct fields across **`45,805`** clusters), and opcode-skeleton template clustering (`--min-size`/`--max-size` band filtering + `cs.disasm_lite()` **`2.15×–3×+`** fast-path). |
| **Declarative Verification** | `run_profile.py`, `reconstruction_runner.py`, `verify_profiles_parallel.py` | Unicorn dirty-page snapshot pooling (**up to 2.90x speedup**), deterministic MSVC Win32 builds, 10-launch parity checks, and `--auto-bisect` `O(k log N)` quarantine. |

### Verified Local Private-Pack BFBC2 Milestone (Waves 39–43)

*(Materialized locally from a user-owned `BFBC2Game.exe`, backed up in private pack; `0` BFBC2 files in public git.)*

- **Verified Function Coverage:** **368 verified local profiles / `143,849` verified function regions (`0` VA/range overlaps)** — up from `249` profiles / `99,744` functions at Wave 38 (**`+44,105`** newly verified functions across Waves 39–43).
- **Backlog Exhaustion & Giant Functions:** Both the **`<500B` emittable CFG backlog** and all **cleanly Unicorn-validatable bulk-CFG giants (`500B..1MB`)** are **100% exhausted to ZERO**. Total verified `>=500B` giants reached **`896`** (`485` bulk-CFG giants up to `12.2 KB` + `411` Ghidra giants — a **4.1× jump** from `217` at Wave 40), backed by a one-shot 8-thread Ghidra 12.1.4 disk cache covering **`3,764 / 3,823` (`98.5%`)** of remaining `>=500B` giants (`bfbc2_ghidra_giant_cache.json`).
- **Live Hybrid Detours (`bfbc2_hybrid.dll`):** **`138,660`** unique verified fail-closed hybrid hooks registered (`kMaxHooks = 262,144`, strict `/MT` `imports=['kernel32.dll']` only) and **`91,523`** simultaneous live detours installed in `BFBC2Game.exe` (**`18,720`** live recovered hits across **`3,346`** functions, **`0` crashes**, **`0` fallbacks**).
- **Direct + IAT Linkability & Standalone Win32 `.exe`:** **`85.88%+`** direct + IAT linkability (Wave 40A baseline, up from `82.99%` at Wave 33). `build_standalone_win32.py` (now with optional `--use-lld-link` fast linking) compiled & direct-linked the 249-module (`99,744`-function) Wave 38 snapshot into a single **34.2 MB standalone Win32 PE32 `.exe`** (`bfbc2_standalone_full.exe`, `0` MSVC `/W4 /WX` warnings, **10/10** deterministic native Win32 launches).

---

## 3. Phase 2 — Automated Native x64 Widening & Parity

| Component | Tool | Verified State |
|---|---|---|
| **Width Classification & Dual-Arch Asserts** | `classify_widths.py` | Clang AST + dual-arch MSVC `static_assert`s (`_M_IX86` / `_M_X64`) + GPU/HLSL 16-byte `fixed_wire_struct` pinning: **0 / 5,579** unknown struct fields, **0 / 471,997** unknown params/returns, **0** GPU-pinning violations across the 249-header Wave 38 snapshot (`1,286` structs, `99,856` functions). |
| **Clang AST x64 Widener** | `widen_x64.py` | Automated pointer, calling-convention, and Win32 API widening; fail-closed on ambiguous narrowing or wire-struct widening. |
| **Native AMD64 PE32+ Shield** | `verify_native_x64_profile.py` | **249 / 249 (`100.0%`)** of the Wave 38 snapshot verified as native AMD64 PE32+ modules (**`99,863`** widened functions, `0` MSVC `/W4 /WX` warnings, **10/10** fresh native Win64 launches, `median=9.03ms`, including SHA-1 & MD5 bit-exact checks in `engine_ghidra_giant_1`). |
| **Standalone Native AMD64 `.exe`** | `build_standalone_x64.py` | Widens & direct-links reconstructed modules into a standalone native AMD64 PE32+ `.exe` with optional `--use-lld-link` fast linker + graceful MSVC `link.exe` fallback (**11/11** tests PASS), `HIGHENTROPYVA`, `above_4gb_verified=true`, **10/10** native Win64 launches. |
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
- **Unified CLI (`win2win.py`):** 22 subcommands (`status`, `convert`, `bisect`, `doctor`, `dashboard`, `provenance`, `perf`, `fp-drift`, `sanitize`, `high-addr`, `enrich`, `replay`, `dll-convert`, `crt-package`, `boundaries`, `cleanroom`, `raise-cfg`, `link-direct`, `build-win32`, `build-x64`, `x86-vs-x64`, `image-bridge`).

---

## 5. Shared Analyzer & Compatibility x64 Oracle (`src/`, `src/runtime/`)

The C++ analyzer (`win2win`) and compatibility x64 runtime serve as the ground-truth PE/CFG/RTTI analyzer and 3-way differential reference oracle:

- **Pinned BFBC2 + Bink Graph:** **4,981,133 instruction boundaries** using typed lowering (`0` text fallbacks, `0` lowering rejections), **5,058 explicit seeds**, **635,704 direct source sites**, and **97,530 / 98,100 (99.42%)** admitted function entries across all six pinned graph streams.
- **Verification Mode:** All **22 Verification Mode tests** pass (`ctest -L '^verification$'`).
- **Historical Gameplay Oracle Baseline:** Earlier private compatibility-x64 runs played both Bink intros, navigated the main menu, persisted settings, and rendered live 3D Operation Aurora (**35/100** accepted checks in the [BFBC2 full-parity audit](roadmap.md)). Under [`goal-alignment-audit.md`](goal-alignment-audit.md), the compatibility x64 runtime is maintained as the analyzer and 3-way reference oracle while primary product delivery advances through Phase 1 (standalone Win32) and Phase 2 (native x64).
