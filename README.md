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

`win2win.py` is the zero-dependency entry point for Win2Win's reconstruction, widening, verification, and diagnostics toolchain:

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
| `link-direct` | Audit and direct-link inter-module C++ calls and IAT/CRT thunks (`direct_call_linker.py`) |
| `build-win32` | Build and verify a standalone Win32 PE32 x86 `.exe` from linked modules (`build_standalone_win32.py`) |
| `build-x64` | Build and verify a standalone native AMD64 PE32+ `.exe` from widened modules (`build_standalone_x64.py`) |
| `x86-vs-x64` | Verify bit-exact parity and launch latency between standalone Win32 and native x64 `.exe`s (`verify_x86_vs_x64_standalone.py`) |
| `image-bridge` | Generate clean-room dual-arch PE32 `.rdata`/`.data`/`.bss` and CRT static-initializer boot bridge (`pe_image_bridge.py`) |

---

## Current Capabilities & Verified Milestones

- **Phase 1 — Source Reconstruction & Standalone Win32 (`tools/source-reconstruction/`):**
  - **Multi-core Bulk Lifters:** `bulk_init_recovery.py`, `bulk_rtti_recovery.py`, `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py` (all with `--workers`), `O(N)` Basic-Block General CFG Lifter with Lengauer-Tarjan dominator-tree structuring (`bulk_cfg_recovery.py`, 97.2% goto reduction), and Headless Ghidra 12.1.4 Giant-Function Bridge (`ghidra_batch_giant.py` + `ghidra_scripts/ExportGiantDecomp.java`).
  - **Post-Lift Raising & Direct Linking:** `raise_cfg_to_typed_cpp.py` (SSA-raising out of `CfgCpuState` into typed C++20: **15,615 / 15,975 (`97.75%`)** of `engine_bulk_cfg_0..31` raised, **`-52.04%` LOC**), `direct_call_linker.py` (**`82.99%`** combined direct + IAT/CRT linkability across **`265,778 / 320,251`** call sites), and `build_standalone_win32.py` (**ALL 249 / 249 local BFBC2 modules / `99,744` functions** compiled & direct-linked into a single **34.2 MB standalone Win32 PE32 `.exe`**, `bfbc2_standalone_full.exe`, **`195,186`** direct C++ calls + **`12,654`** IAT/CRT bridged calls, `0` MSVC `/W4 /WX` warnings, **10/10** deterministic native Win32 launches).
  - **Program DB & Parallel Verification:** `program_db.py` (SQLite + iterative Tarjan SCC + callee-signature propagation: **`109,326`** call-graph nodes, **`109,316`** Tarjan SCCs across **`14`** strata, **`108,829`** callee signatures), `propagate_structs.py` (**`141,195`** inferred struct fields across **`45,805`** clusters), `cluster_templates.py` (opcode-skeleton hashing), `run_profile.py` (Unicorn dirty-page snapshot pooling, up to 2.90x speedup), and `verify_profiles_parallel.py` (`--auto-bisect` `O(k log N)` quarantine).
  - **Local Private-Pack BFBC2 Milestone** *(materialized locally from user-owned `BFBC2Game.exe`, not checked into public git)*: **99,657 unique verified x86 functions (`101.3%` of the 98,358 pinned index)** across **249** local profiles (`0` overlaps, `0` warnings, `0` unknown width fields); **97,613** unique verified fail-closed hybrid hooks (**`99.24%`**) / **69,593** simultaneous live detours (`0` crashes, `0` fallbacks, `imports=['kernel32.dll']`); **ALL 249 / 249 modules (`99,744` functions)** linked into `bfbc2_standalone_full.exe` (**34.2 MB**, 10/10 native Win32 launches).
- **Phase 2 — Automated Native x64 Widening & Parity:**
  - `classify_widths.py` (Clang AST + dual-arch MSVC `static_assert`s + GPU/HLSL 16-byte `fixed_wire_struct` pinning: **0 / 5,579** unknown struct fields, **0 / 471,997** unknown params/returns, **0** GPU-pinning violations across all **249** headers / `1,286` structs / `99,856` functions), `widen_x64.py`, `verify_native_x64_profile.py` (**LITERAL 249 / 249 (`100.0%`)** of all local BFBC2 profiles, **`99,863`** widened functions = **`101.53%`** of 98,358, `0` MSVC `/W4 /WX` warnings, **10/10** fresh native Win64 launches, `median=9.03ms`, including SHA-1 & MD5 bit-exact checks in `engine_ghidra_giant_1`), `build_standalone_x64.py` (standalone native AMD64 PE32+ `.exe`, `HIGHENTROPYVA`, `above_4gb_verified=true`, **10/10** native Win64 launches), `verify_x86_vs_x64_standalone.py` (**36-subsystem bit-exact** x86-vs-x64 standalone parity oracle, `state_checksum=0x8D929CB317FCA05F`, plus **`--image-bridge-pe`** standalone integration with bit-identical `state_checksum=0x97DF181056107B6E` across Win32 & Win64 loading all 5 `BFBC2Game.exe` sections — `.rdata` `PAGE_READONLY`, `.data`, `typeinfo`, `fieldinf`, `.tls` — with fail-closed SHA-256 verification and zero embedded PE bytes), `pe_image_bridge.py`, `verify_high_addr_x64.py` (**29/29** >4 GB `MEM_TOP_DOWN` subsystems, `0` truncations), `run_autonomous_pipeline.py`, and `perf_regression_gate.py` (**13/13** real subsystems benchmarked at **`2.204x` geomean / `2.812x` weighted** native x64 speedup, `100%` bit-exact parity).
- **Security, AV/EDR, Diagnostics & Game-Feel Safeguards:**
  - `safe_pe_parser.py` (hardened PE32/PE32+/RTTI parser), `sandbox_runner.py` (Windows Low-Integrity `S-1-16-4096` + Restricted Job Object), `proxy_loader/` (AV-friendly `dinput8.dll`/`version.dll` drop-in with zero remote-thread injection; see [`docs/security-and-av.md`](docs/security-and-av.md)), `fp_drift_detector.py` (**0 CRITICAL** FP drift across **652** functions), `verify_sanitizer_lane.py` (**4/4** ASan/UBSan lanes, **`0`** findings), `pdb_and_minidump.py`, `frame_pacing_monitor.py`, `verify_timestep_stability.py`, and `audio_shader_guard.py`.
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
