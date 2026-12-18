# Win2Win Reconstruction and Native Port Roadmap

Win2Win recovers a readable, buildable C++ source tree from a Windows PE32/i386 executable and widens it into a native Windows x64 executable. *Battlefield: Bad Company 2* (BFBC2) is the primary full-scale validation target. Windows AMD64 is the first native 64-bit target; Linux AMD64 and ARM64 (Windows, Linux, and Android) follow once native Windows x64 is proven.

The original Win32 program is the reference for behavioral comparisons. The compatibility x64 backend (`src/`, `src/runtime/`) preserves guest x86 state as the analyzer and 3-way reference oracle, while the native x64 backend (`tools/source-reconstruction/`) uses the native Windows x64 ABI and host-width pointers.

---

## Current Baseline (2026-12-18)

- **Clean-room public repository (`d214416`):** Zero copyrighted game bytes, `code_hex`, 5-byte prefixes, or game-derived C++ sources in `origin/main` (enforced by `win2win.py cleanroom audit` in CI).
- **Phase 1 local BFBC2 milestone:** **98,851 unique verified x86 functions (`100.5%` of the 98,358 pinned index)** across **247** local profiles; **80,744** fail-closed hybrid hooks / **56,754** simultaneous live detours (`0` crashes, `0` fallbacks, `imports=['kernel32.dll']`); **27 real BFBC2 subsystems (5,498 functions)** linked directly into a **549 KB standalone Win32 PE32 `.exe`** (10/10 deterministic launches).
- **Phase 2 native x64 milestone:** **58-module** native AMD64 PE32+ verification shield (`verify_native_x64_profile.py`), Clang AST width classification + widening (`classify_widths.py`, `widen_x64.py`), `MEM_TOP_DOWN` >4 GiB torture (`verify_high_addr_x64.py`), and automated performance regression gating (`perf_regression_gate.py`).

See [current status](status.md), [goal-alignment audit](goal-alignment-audit.md), and [tools/source-reconstruction/README.md](../tools/source-reconstruction/README.md) for details.

---

## Phase 1 — Readable Source and Standalone Win32 Reconstruction

- [x] **Define the shared recovery record & declarative profile schema.** `win2win.source-recovery-object.v1` and `win2win.reconstruction-profile.v1` (`run_profile.py` + `reconstruction_runner.py`) bind functions, layouts, imports, and code regions to input PE hashes and graph pins, proven across authored fixtures and 247 local BFBC2 profiles.
- [x] **Build named layouts & source-level 3-way differential gates.** Verified on `fixtures/resource_object`, independent hybrid Win32 fixtures, and three-way original/Win32/compatibility-x64 verification (`verify_source_object.py`, `verify_three_way_object.py`).
- [x] **Scale bulk x86 recovery & CFG lifting to whole-binary throughput.** Multi-core `--workers` bulk lifters (`bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py`), `O(N)` basic-block general CFG lifter with Lengauer-Tarjan dominator structuring (`bulk_cfg_recovery.py`, 97.2% `goto` reduction), and headless Ghidra 12.1.4 giant-function bridge (`ghidra_batch_giant.py` + `ghidra_scripts/ExportGiantDecomp.java`).
- [x] **Post-lift raising, Program DB, and direct call linking.** SSA-raising out of `CfgCpuState` into typed C++20 (`raise_cfg_to_typed_cpp.py`, 91.8%+ raised on `engine_bulk_cfg_0`), SQLite Program DB with Tarjan SCC & callee-signature propagation (`program_db.py`, `propagate_structs.py`, `cluster_templates.py`), and direct-call resolution (`direct_call_linker.py`, 72.69% of 318k indirect harness calls resolved directly).
- [x] **Prove live in-process hybrid Win32 execution & AV-friendly proxy loading.** Fail-closed `/MT`-isolated hybrid DLL (`imports=['kernel32.dll']`) with **80,744** verified hooks and **56,754** simultaneous live detours in `BFBC2Game.exe` (0 crashes, 0 fallbacks), plus drop-in `dinput8.dll`/`version.dll` proxy loader (`proxy_loader/`, zero remote-thread injection) and `O(k log N)` `--auto-bisect` quarantine.
- [x] **Build a real multi-subsystem standalone Win32 PE32 `.exe`.** `build_standalone_win32.py` links 27 real BFBC2 subsystems (5,498 functions) into a 549 KB standalone Win32 PE32 `.exe` passing 10/10 deterministic launches.
- [ ] **Complete full-game standalone Win32 startup and playability (0% fallback).** Extend `build_standalone_win32.py` from 27 subsystems to the full playable game entry, rendering, audio, input, networking, and save/load path with zero original-code fallback.
- [ ] **Expand the Win32 parity matrix.** Verify full singleplayer campaign, multiplayer, and DLC against the [BFBC2 parity audit](roadmap.md) using the standalone Win32 build.
- [ ] **Qualify exact PE reproduction (optional separate lane).** Track exact linked bytes, relocations, and whole-PE identity independently of behavioral source acceptance.

---

## Phase 2 — Automated Native x64 Widening and Later ARM64

- [x] **Classify values & enforce dual-arch layouts before widening.** `classify_widths.py` uses Clang AST + dual-arch MSVC `static_assert`s + GPU/HLSL 16-byte `fixed_wire_struct` pinning to separate live host pointers, `uintptr_t`, handles, and fixed-width wire/disk fields.
- [x] **Automate type-driven Clang AST x64 widening.** `widen_x64.py` rewrites pointers, calling conventions, and Win32 APIs while failing closed on ambiguous narrowing or wire-struct widening; verified in CI and `demo/quickstart_demo.py`.
- [x] **Verify native AMD64 PE32+ parity, >4 GiB safety, and performance.** 58-module native AMD64 shield (`verify_native_x64_profile.py`), `MEM_TOP_DOWN` >4 GiB pointer torture (`verify_high_addr_x64.py`), autonomous pipeline (`run_autonomous_pipeline.py`), and hot-path performance regression gating (`perf_regression_gate.py`).
- [ ] **Scale native x64 widening across all reconstructed subsystems.** Widen the full standalone Win32 source tree, link native 64-bit Windows libraries (`D3D11`, `DXGI`, `DirectSound`, `DirectInput8`, `Winsock2`, `WinHTTP`, `UCRT`, and native 64-bit middleware shims), and retire transitional 32↔64 adapters on hot paths.
- [ ] **Prove full-application unattended native x64 build & ≥1:1 gameplay parity.** Single unattended `win2win.py convert` run producing a playable native x64 executable verified at 1:1 gameplay parity and ≥1:1 frame rate / frame-pacing stability (`frame_pacing_monitor.py`, `verify_timestep_stability.py`).
- [ ] **Qualify Linux AMD64 and ARM64 (Windows, Linux, Android).** Reuse proven Phase 2 width classifications and verification inputs with System V AMD64 / ARM64 ABI and platform abstraction layers.

---

## Evidence Required for Each Batch

Record executable and toolchain identities, enforce `win2win.py cleanroom audit`, preserve the six pinned graph fingerprints and 22 Verification Mode tests, and retain failure replay inputs. Track readable source coverage, live fallback ratio, exact function bytes, relocation diffs, whole-PE identity, and gameplay parity as independent measures.
