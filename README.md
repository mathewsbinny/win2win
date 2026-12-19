# Win2Win

Win2Win is a clean-room, two-phase reverse-engineering, source-reconstruction, and native-porting platform for **PE32/i386 Windows executables** (with *Battlefield: Bad Company 2* as the primary full-scale validation target):

1. **Phase 1 — Readable x86 C++ Source Reconstruction + Standalone Win32 `.exe`:** Recover readable, buildable, named-layout C++ source with 1:1 behavioral and ABI parity, proven via Unicorn differential emulation, in-process hybrid detours, and standalone Win32 PE32 execution.
2. **Phase 2 — Automated Native x64 Widening & Port:** Run an automated, type-driven Clang AST widening pipeline over verified Phase 1 source to remap pointers, registers, calling conventions, layouts, and Win32 APIs into **compilable native AMD64 C++ source** and a **native Windows x64 executable at ≥1:1 performance** (with Linux AMD64 and ARM64 as later targets).

Win2Win's C++ core (`win2win` CLI + compatibility x64 runtime in `src/`, `src/runtime/`) serves as the **ground-truth PE/CFG/RTTI analyzer and 3-way differential reference oracle** (original Win32 vs. rebuilt Win32 vs. compatibility x64).

Start with [`GOALS.md`](GOALS.md) for the formal two-phase mission, [`docs/status.md`](docs/status.md) for verified milestones, and [`docs/quick-start.md`](docs/quick-start.md) for full build and workflow instructions.

---

## Clean-Room & DMCA-Safe Public Repository

Public `origin/main` contains **zero** copyrighted game binaries, **zero** extracted machine-code bytes (`code_hex`), **zero** 5-byte binary prefixes, and **zero** game-derived reconstructed C++ sources. This policy is enforced on every push by `cleanroom_recipes.py --audit --strict` in [`.github/workflows/win32-reconstruction.yml`](.github/workflows/win32-reconstruction.yml) and `.gitignore`.

Users materialize target-specific profiles locally from their own legally owned `.exe` via `python win2win.py cleanroom materialize` (see [`tools/source-reconstruction/profiles/README.md`](tools/source-reconstruction/profiles/README.md)), or try the entire pipeline immediately using the zero-game-required quickstart demo below.

---

## 2-Minute Quickstart (No Game Required)

```powershell
# 1. Verify your local toolchain (Python, MSVC x86/x64, Clang/LLVM, CMake, Ninja, Git)
python win2win.py doctor

# 2. Run the self-contained PE32 -> verified x64 C++ -> native AMD64 PE32+ demo (<30s)
python demo/quickstart_demo.py

# 3. Audit clean-room compliance and inspect live Phase 1 & Phase 2 status
python win2win.py cleanroom audit
python win2win.py status
```

`demo/quickstart_demo.py` compiles a tiny open-source 32-bit Win32 PE32 physics + CRC32 workload (`Machine == 0x014C`), runs the Phase 2 width classifier (`classify_widths.py`, `0` unknown fields) and Clang AST x64 widener (`widen_x64.py`), compiles the widened native AMD64 PE32+ executable (`Machine == 0x8664`), proves **1:1 bit-exact output parity**, and reports the live x86 vs. x64 speedup.

---

## Unified CLI (`win2win.py`)

`win2win.py` is the zero-dependency entry point for Win2Win's reconstruction, widening, cross-platform porting, modernization, verification, and optimization toolchain (**39 subcommands**):

| Command | Purpose |
|---|---|
| `status` | Show reconstruction coverage, profile/hook counts, and top blockers |
| `convert` | Run the autonomous Win32→x64 pipeline (`run_autonomous_pipeline.py`; pass `--demo` for quickstart) |
| `bisect` | Binary-search hybrid DLL hook regressions to isolate culprit VAs |
| `doctor` | Check local toolchain, environment, and repository health (`win2win_doctor.py`) |
| `dashboard` | Generate interactive HTML coverage and bottleneck dashboard (`generate_dashboard.py`) |
| `provenance` | Audit clean-room provenance across repo, profiles, and hook manifests |
| `perf` | Run performance regression benchmarks and gate checks (`perf_regression_gate.py`) |
| `fp-drift` | Detect x87/SSE floating-point drift across reconstructed functions (`fp_drift_detector.py`) |
| `sanitize` | Verify reconstructed C++ profiles under ASan/UBSan lanes (`verify_sanitizer_lane.py`) |
| `high-addr` | Verify 64-bit high-address (>4 GiB `MEM_TOP_DOWN`) pointer safety (`verify_high_addr_x64.py`) |
| `enrich` | Enrich reconstructed C++ with readable symbols, types, and hints (`symbol_enrichment.py`) |
| `replay` | Record or compare deterministic frame-by-frame replay oracle traces |
| `dll-convert` | Convert PE32 DLL exports to x86/x64 DLLs, static libs, or middleware shims |
| `crt-package` | Package rebuilt x86/x64 binaries with static (`/MT`) or dynamic (`/MD`) MSVC CRT |
| `boundaries` | Isolate online, middleware, and platform boundaries into clean C++ folders |
| `cleanroom` | Audit clean-room compliance, export/materialize SHA-bound recipes, or back up private packs |
| `raise-cfg` | SSA-raise CFG-recovered C++ profiles out of `CfgCpuState` into typed C++20 (`raise_cfg_to_typed_cpp.py`) |
| `link-direct` | Audit and direct-link inter-module C++ calls, IAT/CRT thunks, and `.data`/`.bss` fnptrs (`direct_call_linker.py`) |
| `build-win32` | Build and verify a standalone Win32 PE32 x86 `.exe` from linked modules (`build_standalone_win32.py`) |
| `build-x64` | Build and verify a standalone native AMD64 PE32+ `.exe` from widened modules (`build_standalone_x64.py`) |
| `x86-vs-x64` | Verify bit-exact parity and launch latency between standalone Win32 and native x64 `.exe`s (`verify_x86_vs_x64_standalone.py`) |
| `image-bridge` | Generate clean-room dual-arch PE32 `.rdata`/`.data`/`.bss` and CRT static-initializer boot bridge (`pe_image_bridge.py`) |
| `inspect-exports` | Inspect PE32/PE32+ exports without external REA dependencies (`native_inspector.py`) |
| `inspect-func` | Disassemble and inspect individual PE functions cleanly (`native_inspector.py`) |
| `trace-chain` | Trace static call chains and cross-references across PE functions (`native_inspector.py`) |
| `export-project` | Export a `tes4decomp-public`-style dual-arch CMake C++ project (`project_exporter.py`, `zero_overlap_verified=true`) |
| `verify-scc` | Multi-function / Tarjan-SCC differential verifier with real verified callee linking (`multi_func_verifier.py`) |
| `promote-pointers` | Promote 32-bit guest-VA pointer expressions to native 64-bit pointers where safe (`pointer_promoter.py`) |
| `reoffset-structs` | Re-compute x64 struct field offsets and padding for promoted 64-bit pointer layouts (`struct_reoffset.py`) |
| `torture-4gb` | Run >4 GiB `MEM_TOP_DOWN` allocation torture gate to catch 32-bit pointer truncation (`above4gb_torture_gate.py`) |
| `convert-dll` | Convert a 32-bit Win32 DLL/plugin into a native 64-bit PE32+ DLL (`convert_dll_x64.py`) |
| `export-cross-platform` | Emit `windows-x64`, `windows-arm64`, `linux-x64`/SteamOS, and `macos-arm64` CMake/SIMD bundles (`cross_platform_emitter.py`) |
| `modernize` | Opt-in security hardening, Y2038, >4 GB file, and UTF-8/Unicode modernization passes (`security_modernizer.py`) |
| `refactor-semantic` | Verification-gated semantic refactoring (renames, enums, docstrings) with auto-rollback (`semantic_refactor.py`) |
| `export-sdk` | Export a versioned C++20 Modding / Extension SDK (headers, RTTI/vtables, hook registry; `sdk_exporter.py`) |
| `packs` | List, validate, and scan binaries with clean-room middleware & compiler signature packs (`win2win_packs.py`, 21 ecosystems) |
| `golden-suite` | Generate standalone CI golden regression suites from frozen I/O, framebuffer, audio & API traces (`golden_regression_gen.py`) |
| `profile` | Detect hardware/algorithmic/threading/bridge hotspots and generate interactive Flame Graphs (`hotspot_profiler.py`) |
| `optimize` | Closed-loop "Profile → Optimize → Prove Parity" gate (correctness/ULP + p50/p95/p99 latency; `closed_loop_optimizer.py`) |

---

## Current Capabilities & Verified Milestones (Waves 57–64 / v1.0)

- **Verified BFBC2 Corpus (Local Clean-Room Reproducible)** *(materialized locally from user-owned `BFBC2Game.exe`; `0` BFBC2 files in public git)*:
  - **`616`** verified local profiles / **`161,000+`** verified function regions (**`61.1%+`** raw `.text` / **`66.8%+`** non-padding `.text`, **`10.27+ MiB`** verified code).
  - **`95.12%`** Direct + IAT + `.data` + `.bss` call-site linkability (**`339,155 / 356,553`** call sites).
  - **`158,074`** registered hybrid hooks / **`137,231`** simultaneous live detours in `BFBC2Game.exe` (**`0`** crashes, **`0`** fallbacks, strict `/MT` `imports=['kernel32.dll']` only).
  - **`100%`** Phase 2 width classification & Clang AST x64 widening clean (**`0`** unknown fields / **`0`** violations).
- **Phase 1 — Source Reconstruction, Lifting & Standalone Win32 (`tools/source-reconstruction/`):**
  - **Multi-core Bulk Lifters, General CFG Lifter & Ghidra Bridge:** `bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py`, `bulk_cfg_recovery.py` (`O(N)` Lengauer-Tarjan dominator structuring, 25+ Wave 57–58 x86/x87/LOCK/string/`rdtsc` instructions, `HighFunction` metadata, 68 SSE/SSE2 opcodes, LTCG live-in registers, SEH4), and `ghidra_batch_giant.py` (8-thread `ThreadLocal<DecompInterface>` pool, `14.12 funcs/sec` peak on stock Ghidra 12.1.4).
  - **Wave 57–58 Verification, Bridging & Linking:** `PeImageBridge` native mirror, VEH guarded-heap pool, `x87`/`XMM0` & LTCG live detours, `win2win verify-scc` real-callee Tarjan-SCC differential verifier, `.bss` runtime fnptr linker (`direct_call_linker.py`), `raise_cfg_to_typed_cpp.py`, `build_standalone_win32.py`, `standalone_boot_bridge.py`, dual-arch `src/runtime/bink_shim.{hpp,cpp}`, `native_inspector.py`, and `project_exporter.py` (`zero_overlap_verified=true`).
  - **Program DB, Deduplication & Parallel Verification:** `program_db.py` (`109,326` nodes, `109,316` Tarjan SCCs across `14` strata, `108,829` callee signatures), `propagate_structs.py` (`141,195` inferred struct fields across `45,805` clusters), `dedupe_profiles.py`, and `verify_profiles_parallel.py` (`--in-process` Unicorn pool, `2.57×` speedup + `--auto-bisect`).
- **Phase 2 — True 64-Bit Widening, Cross-Platform Targets & v1.0 Feature Suite:**
  - **Wave 59 — True 64-Bit Widening:** `--widen-mode guest32 | hybrid | native64`, `promote-pointers`, `reoffset-structs`, `torture-4gb` (>4 GiB `MEM_TOP_DOWN` allocation gate), alongside `classify_widths.py` (`100%`, `0` unknown), `widen_x64.py` (`100%`, `0` violations), `build_standalone_x64.py` (`HIGHENTROPYVA`, `above_4gb_verified=true`), `x64_launch_staging.py`, `verify_x86_vs_x64_standalone.py`, and `perf_regression_gate.py` (**`2.204x` geomean / `2.812x` weighted** native x64 speedup, `100%` bit-exact parity).
  - **Wave 60 — Multi-Architecture Cross-Platform Targets & Native 64-Bit DLL Converter:** `export-cross-platform` (`windows-x64`, `windows-arm64`, `linux-x64`/SteamOS, `macos-arm64`, portable SIMD/OS runtime) and `win2win convert-dll` (32-bit DLL/plugin → native 64-bit PE32+ DLL).
  - **Wave 61 — Opt-In Security & Longevity Modernization:** `win2win modernize` (`--harden`, `--modernize-y2038`, `--modernize-large-files`, `--modernize-unicode`, `--modernize-all`; strict 1:1 parity remains the default).
  - **Wave 62 — Semantic Refactoring, Modding SDK & Signature Packs:** Verification-gated `refactor-semantic` (auto-rollback), auto-generated C++20 Modding/Extension SDK (`export-sdk`), and clean-room `win2win-packs` (`packs/`, **21 ecosystems**).
  - **Wave 63 — Golden Regression & Closed-Loop Optimization:** Automatic Golden Regression Suite Generator (`golden-suite`) and Closed-Loop "Profile → Optimize → Prove Parity" Engine (`profile`, `optimize`).
  - **Wave 64 — Industrial-Grade Software Quality, Architecture & Accuracy Audit:** [`docs/architecture-quality-audit.md`](docs/architecture-quality-audit.md), `pyproject.toml`, shared `win2win_common.py`, automated hygiene/security CI gate (`tests/test_toolchain_hygiene.py`), and full CI test coverage.
- **Security, AV/EDR, Diagnostics & Game-Feel Safeguards:**
  - `safe_pe_parser.py`, `sandbox_runner.py` (Low-Integrity + Restricted Job Object), `proxy_loader/` (`dinput8.dll`/`version.dll` drop-in, zero remote-thread injection; see [`docs/security-and-av.md`](docs/security-and-av.md)), `fp_drift_detector.py` (**0 CRITICAL** FP drift across **652** functions), `verify_sanitizer_lane.py` (**4/4** ASan/UBSan lanes, **`0`** findings), `pdb_and_minidump.py`, `frame_pacing_monitor.py`, `verify_timestep_stability.py`, and `audio_shader_guard.py`.
- **Shared Analyzer & Compatibility x64 Oracle (`src/`, `src/runtime/`):**
  - Pinned BFBC2 + Bink graph: **4,981,133 instruction boundaries** with typed lowering (`0` text fallbacks, `0` lowering rejections) and **97,530 / 98,100 (99.42%)** admitted function entries. All **22 Verification Mode tests** pass.

---

## Build & Test the C++ Analyzer (`win2win`)

Requirements: CMake 3.20+, a C++20 compiler, Git, and the pinned Zydis submodule. On Windows, use an x64 Visual Studio developer shell.

```sh
git submodule update --init --recursive third_party/zydis
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The built executable is `build/win2win` (Unix), `build/Release/win2win.exe` (Visual Studio), or `build/win2win.exe` (Ninja on Windows). Use `-DBUILD_TESTING=OFF` for a native build without Python.

```sh
win2win analyze input.exe pe.json
win2win imports input.exe imports.json
win2win cfg input.exe cfg.json
win2win coverage input.exe coverage.json
win2win lift input.exe slice.cpp --entry 0x00401000
win2win project input.exe generated/project
```

For optional differential conformance testing against Unicorn (`unicorn==2.1.2`):

```sh
python -m pip install unicorn==2.1.2
cmake -S . -B build -DWIN2WIN_CONFORMANCE=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

See [`docs/quick-start.md`](docs/quick-start.md) for full `win2win` CLI flags, incremental layouts, Clang/LLVM presets, and conformance workflows, and [`tools/source-reconstruction/README.md`](tools/source-reconstruction/README.md) for the Phase 1 & Phase 2 reconstruction toolchain.

---

## Documentation Map

| Document | Topic |
|---|---|
| [`GOALS.md`](GOALS.md) | Formal two-phase mission and exit gates |
| [`docs/status.md`](docs/status.md) | Current verified milestones across Phase 1, Phase 2, and analyzer oracle |
| [`docs/reconstruction-roadmap.md`](docs/reconstruction-roadmap.md) | Active Phase 1 & Phase 2 implementation milestones |
| [`docs/goal-alignment-audit.md`](docs/goal-alignment-audit.md) | Subsystem Keep/Freeze/Retire boundaries and Frostbite widening invariants |
| [`docs/architecture.md`](docs/architecture.md) | Analyzer, compatibility runtime, and reconstruction architecture |
| [`docs/architecture-quality-audit.md`](docs/architecture-quality-audit.md) | Wave 64 industrial-grade software quality, algorithms, threading & accuracy audit |
| [`docs/quick-start.md`](docs/quick-start.md) | Build, CLI workflows, differential testing, and continuation guide |
| [`docs/security-and-av.md`](docs/security-and-av.md) | Drop-in proxy loader (`dinput8.dll`/`version.dll`), code signing, and sandboxing |
| [`tools/source-reconstruction/README.md`](tools/source-reconstruction/README.md) | Phase 1 & Phase 2 bulk lifters, widener, standalone builder, and verification fixtures |
| [`tools/source-reconstruction/profiles/README.md`](tools/source-reconstruction/profiles/README.md) | Clean-room local profile materialization guide |
| [`docs/roadmap.md`](docs/roadmap.md) | BFBC2 100-point gameplay acceptance matrix and Aurora protocol |
| [`docs/runtime-scope.md`](docs/runtime-scope.md) | Compatibility x64 runtime profile and explicit limits |
| [`docs/target-applications.md`](docs/target-applications.md) | Candidate 32-bit Windows games, VSTs, and utility targets |
| [`docs/general-purpose-strategy.md`](docs/general-purpose-strategy.md) | Platform + thin per-app profile strategy |
| [`docs/function-index.md`](docs/function-index.md) / [`docs/seed-batches.md`](docs/seed-batches.md) | Function indexing, pinned graphs, and batch seed validation |
| [`docs/local-trace-schema.md`](docs/local-trace-schema.md) / [`docs/scenario-ledger.md`](docs/scenario-ledger.md) | Trace interchange schema and scenario blocker tracking |
| [`docs/boundary-audits.md`](docs/boundary-audits.md) / [`docs/manifest.md`](docs/manifest.md) / [`docs/reagent-integration.md`](docs/reagent-integration.md) | Boundary audits, block manifest v1, and optional ReAgent adapter |

---

## License

Win2Win is **dual-licensed**:

- **Open Source:** [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) — free for public, personal, academic, and open-source preservation use.
- **Commercial / Enterprise:** [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md) — commercial licensing for proprietary pipelines, closed-source products/ports, or hosted SaaS offerings without AGPL-3.0 obligations.

See [`NOTICE.md`](NOTICE.md) for third-party attribution (Zydis and optional local research references).
