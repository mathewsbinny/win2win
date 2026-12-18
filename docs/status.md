# Current Status (2026-12-18)

Win2Win is a clean-room, two-phase reverse-engineering, source-reconstruction, and native-porting platform for **PE32/i386 Windows executables**, with *Battlefield: Bad Company 2* (BFBC2) as the primary full-scale validation target.

See [`GOALS.md`](../GOALS.md) for the formal two-phase mission, [`reconstruction-roadmap.md`](reconstruction-roadmap.md) for milestone tracking, and [`goal-alignment-audit.md`](goal-alignment-audit.md) for subsystem ownership boundaries.

---

## 1. Clean-Room Public Repository (`d214416`)

- Public `origin/main` contains **zero** copyrighted game binaries, **zero** extracted machine-code bytes (`code_hex`), **zero** 5-byte binary prefixes, and **zero** game-derived reconstructed C++ sources.
- Enforced automatically on every push via `python -B tools/source-reconstruction/cleanroom_recipes.py --audit --strict` in [`.github/workflows/win32-reconstruction.yml`](../.github/workflows/win32-reconstruction.yml) and `.gitignore`.
- Users materialize game-specific profiles locally from their own legally owned `.exe` via `python win2win.py cleanroom materialize` (see [`tools/source-reconstruction/profiles/README.md`](../tools/source-reconstruction/profiles/README.md)), or run the zero-game-required quickstart demo (`python demo/quickstart_demo.py`).

---

## 2. Phase 1 — Readable x86 C++ Source Reconstruction & Standalone Win32 `.exe`

### Shipped Toolchain (`tools/source-reconstruction/`)

| Subsystem | Tools | Verified Capabilities |
|---|---|---|
| **Multi-core Bulk Lifters** | `bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py` | Parallel `--workers` lifting across CRT initializers, MSVC RTTI vtables, pure leaves, and non-leaf call graphs. |
| **General CFG Lifter** | `bulk_cfg_recovery.py` | `O(N)` basic-block general CFG lifter with Lengauer-Tarjan dominator-tree structuring (**97.2% `goto` reduction**). |
| **Giant-Function Ghidra Bridge** | `ghidra_batch_giant.py`, `ghidra_scripts/ExportGiantDecomp.java` | Headless Ghidra 12.1.4 batch decompilation bridge for oversized/complex functions. |
| **Post-Lift Raising & Linking** | `raise_cfg_to_typed_cpp.py`, `direct_call_linker.py`, `build_standalone_win32.py` | SSA-raising out of `CfgCpuState` into typed C++20 (**15,615 / 15,975 (`97.75%`)** of `engine_bulk_cfg_0..31` raised, **`-52.04%` LOC**); **`82.99%`** combined direct + IAT/CRT linkability (**`265,778 / 320,251`** call sites); standalone Win32 PE32 `.exe` linking. |
| **Program DB & Analysis** | `program_db.py`, `propagate_structs.py`, `cluster_templates.py` | SQLite whole-program DB (**`109,326`** call-graph nodes, **`109,316`** Tarjan SCCs across **`14`** strata, **`108,829`** callee signatures), cross-function struct field inference (**`141,195`** inferred struct fields across **`45,805`** clusters), and opcode-skeleton template clustering. |
| **Declarative Verification** | `run_profile.py`, `reconstruction_runner.py`, `verify_profiles_parallel.py` | Unicorn dirty-page snapshot pooling (**up to 2.90x speedup**), deterministic MSVC Win32 builds, 10-launch parity checks, and `--auto-bisect` `O(k log N)` quarantine. |

### Verified Local Private-Pack BFBC2 Milestone

*(Materialized locally from a user-owned `BFBC2Game.exe`; not checked into public git.)*

- **Verified Function Coverage:** **99,657 unique verified x86 functions (`101.3%` of the 98,358 pinned function index)** across **249** declarative local profiles (**0 overlaps**, **0 warnings**, **0 unknown width fields**).
- **Live Hybrid Detours:** **97,613** unique verified fail-closed hybrid hooks (**`99.24%`**, `imports=['kernel32.dll']` only) and **69,593** simultaneous live detours inside `BFBC2Game.exe` (**0 crashes**, **0 fallbacks**).
- **Standalone Win32 PE32 `.exe`:** `build_standalone_win32.py` compiles & direct-links **ALL 249 / 249 local BFBC2 modules (`99,744` functions)** into a single **34.2 MB standalone Win32 PE32 `.exe`** (`bfbc2_standalone_full.exe`, **`195,186`** direct C++ calls + **`12,654`** IAT/CRT bridged calls, `0` MSVC `/W4 /WX` warnings) passing **10/10** deterministic native Win32 launches.

---

## 3. Phase 2 — Automated Native x64 Widening & Parity

| Component | Tool | Verified State |
|---|---|---|
| **Width Classification & Dual-Arch Asserts** | `classify_widths.py` | Clang AST + dual-arch MSVC `static_assert`s (`_M_IX86` / `_M_X64`) + GPU/HLSL 16-byte `fixed_wire_struct` pinning: **0 / 5,579** unknown struct fields, **0 / 471,997** unknown params/returns, **0** GPU-pinning violations across all **249** headers (`1,286` structs, `99,856` functions). |
| **Clang AST x64 Widener** | `widen_x64.py` | Automated pointer, calling-convention, and Win32 API widening; fail-closed on ambiguous narrowing or wire-struct widening. |
| **Native AMD64 PE32+ Shield** | `verify_native_x64_profile.py` | **LITERAL 249 / 249 (`100.0%`)** of all local BFBC2 profiles (**`99,863`** widened functions = **`101.53%`** of 98,358, `0` MSVC `/W4 /WX` warnings, **10/10** fresh native Win64 launches, `median=9.03ms`, including SHA-1 & MD5 bit-exact checks in `engine_ghidra_giant_1`). |
| **Standalone Native AMD64 `.exe`** | `build_standalone_x64.py` | Widens & direct-links reconstructed modules into a standalone native AMD64 PE32+ `.exe` (`HIGHENTROPYVA`, `above_4gb_verified=true`, **10/10** native Win64 launches). |
| **x86-vs-x64 Parity Oracle** | `verify_x86_vs_x64_standalone.py` | **36-subsystem bit-exact** standalone Win32 vs. native AMD64 parity oracle (`state_checksum=0x8D929CB317FCA05F`, `win2win.py x86-vs-x64`). |
| **Dual-Arch PE Image Bridge** | `pe_image_bridge.py` | Clean-room Win32/Win64 `.rdata`/`.data`/`.bss` & CRT static-initializer (`__xi`/`__xc`) boot bridge (`win2win.py image-bridge`); **`--image-bridge-pe`** standalone integration achieves bit-identical `state_checksum=0x97DF181056107B6E` across Win32 & Win64 loading all 5 `BFBC2Game.exe` sections (`.rdata` `PAGE_READONLY`, `.data`, `typeinfo`, `fieldinf`, `.tls`) with fail-closed SHA-256 verification and zero embedded PE bytes. |
| **>4 GB High-Address Torture** | `verify_high_addr_x64.py` | **29/29** >4 GB `MEM_TOP_DOWN` subsystems verified with **0 truncations** (`win2win.py high-addr`). |
| **Autonomous Pipeline & Perf Gate** | `run_autonomous_pipeline.py`, `perf_regression_gate.py` | Unattended Win32→x64 pipeline (`win2win.py convert`) and **13/13** real subsystems benchmarked at **`2.204x` geomean / `2.812x` weighted** native x64 speedup (**100% bit-exact parity**, `win2win.py perf`). |
| **FP Drift & Sanitizer Gates** | `fp_drift_detector.py`, `verify_sanitizer_lane.py` | **0 CRITICAL** FP drift across **652** functions (`win2win.py fp-drift`); **4/4** ASan/UBSan lanes with **0 findings** (`win2win.py sanitize`). |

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
