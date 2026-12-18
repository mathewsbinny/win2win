# Win32 Source Reconstruction & Native x64 Porting Toolchain

This directory (`tools/source-reconstruction/`) implements Win2Win's **Phase 1** (readable x86 C++ source reconstruction, live hybrid detours, and standalone Win32 PE32 building) and **Phase 2** (automated Clang AST native x64 widening, >4 GiB verification, and performance regression gating).

See [`docs/reconstruction-roadmap.md`](../../docs/reconstruction-roadmap.md) for active milestones, [`docs/status.md`](../../docs/status.md) for verified coverage metrics, and [`profiles/README.md`](profiles/README.md) for the clean-room local materialization workflow.

---

## Clean-Room Policy & Quickstart

Public `origin/main` contains **zero** copyrighted game binaries, **zero** `code_hex` bytes, **zero** 5-byte binary prefixes, and **zero** game-derived C++ sources. Every push is audited by:

```powershell
python -B win2win.py cleanroom audit
```

To materialize a SHA-256-bound recipe locally from your own legally owned PE32 executable:

```powershell
python -B win2win.py cleanroom materialize --recipe <recipe.json> --pe <your_app.exe> --out-dir tools/source-reconstruction/profiles/<module>
```

To try the entire Phase 2 widening & native AMD64 verification pipeline with **zero game files**:

```powershell
python -B demo/quickstart_demo.py
```

---

## Core Toolchain Reference

Most tools are also exposed directly via the top-level [`win2win.py`](../../win2win.py) CLI (`python win2win.py --help`).

### 1. Phase 1 — Bulk Lifting, CFG Structuring & Ghidra Bridge

| Script | Role |
|---|---|
| `bulk_init_recovery.py` | Multi-core (`--workers`) CRT C++ initializer table classifier and declarative profile generator. |
| `bulk_rtti_recovery.py` | Multi-core (`--workers`) MSVC RTTI vtable and virtual-method recovery. |
| `bulk_leaf_recovery.py` | Multi-core (`--workers`) pure-leaf x86/x87/SSE2 lifter. |
| `bulk_callgraph_recovery.py` | Multi-core (`--workers`) non-leaf call-graph lifter across executable PE sections. |
| `bulk_cfg_recovery.py` | `O(N)` basic-block general CFG lifter with Lengauer-Tarjan dominator-tree structuring (97.2% `goto` reduction). |
| `ghidra_batch_giant.py` + `ghidra_scripts/ExportGiantDecomp.java` | Headless Ghidra 12.1.4 batch decompilation bridge for giant/complex functions. |

### 2. Phase 1 — Post-Lift Raising, Program DB & Standalone Win32 Linking

| Script | Role |
|---|---|
| `raise_cfg_to_typed_cpp.py` | SSA-raises `CfgCpuState` lifted blocks into readable, typed C++20 (91.8%+ raised on `engine_bulk_cfg_0`). |
| `direct_call_linker.py` | Resolves indirect harness calls into direct C++ calls across modules (72.69% of 318k calls resolved). |
| `build_standalone_win32.py` | Compiles and links reconstructed subsystems directly into a standalone Win32 PE32 `.exe` (27 BFBC2 subsystems / 5,498 functions → 549 KB `.exe`, 10/10 launches). |
| `program_db.py` | SQLite whole-program database with iterative Tarjan SCC and callee-signature propagation. |
| `propagate_structs.py` | Whole-program struct field layout propagator across call sites. |
| `cluster_templates.py` | Opcode-skeleton hashing for C++ template/instantiation clustering. |
| `symbol_enrichment.py` | Enriches reconstructed C++ with readable symbols, types, and annotations (`win2win.py enrich`). |
| `isolate_boundaries.py` / `dll_target_converter.py` / `crt_packaging.py` | Isolates online/middleware/platform boundaries, converts PE32 DLL exports, and packages static (`/MT`) or dynamic (`/MD`) CRT builds. |

### 3. Declarative Verification, Parallel Bisect & Hybrid Loading

| Script / Directory | Role |
|---|---|
| `run_profile.py` + `reconstruction_runner.py` | Declarative `win2win.reconstruction-profile.v1` verifier with Unicorn dirty-page snapshot pooling (up to 2.90x speedup), deterministic MSVC Win32 builds, and 10-launch parity checks. |
| `verify_profiles_parallel.py` | Parallel multi-profile verifier with `--auto-bisect` `O(k log N)` automatic quarantine of regressed functions. |
| `hybrid_loader/` | In-process `/MT`-isolated Win32 hybrid detour DLL (`imports=['kernel32.dll']` only), telemetry, and `bisect_hooks.py` (`win2win.py bisect`). |
| `proxy_loader/` | AV/EDR-friendly drop-in `dinput8.dll` and `version.dll` proxy DLLs with zero remote-thread injection (see [`docs/security-and-av.md`](../../docs/security-and-av.md)). |

### 4. Phase 2 — Automated Native x64 Widening & Parity

| Script | Role |
|---|---|
| `classify_widths.py` | Clang AST value-width classifier emitting dual-arch MSVC `static_assert`s and GPU/HLSL 16-byte `fixed_wire_struct` pins. |
| `widen_x64.py` | Automated Clang AST x86→x64 source widener (fail-closed on ambiguous narrowing or wire-struct widening). |
| `verify_native_x64_profile.py` | End-to-end native AMD64 PE32+ build and 10-launch parity verifier (58-module shield). |
| `verify_high_addr_x64.py` | `MEM_TOP_DOWN` >4 GiB high-address pointer safety torture test (`win2win.py high-addr`). |
| `run_autonomous_pipeline.py` | Unattended Win32→x64 autonomous pipeline (`win2win.py convert`). |
| `perf_regression_gate.py` | Automated x86 vs. native x64 hot-path performance regression gate (`win2win.py perf`). |

### 5. Security, Diagnostics & Game-Feel Safeguards

| Script | Role |
|---|---|
| `safe_pe_parser.py` | Hardened, bounds-checked static PE32/PE32+/RTTI parser for untrusted inputs. |
| `sandbox_runner.py` | Windows Low-Integrity (`S-1-16-4096`) + Restricted Job Object launcher for untrusted targets. |
| `cleanroom_recipes.py` / `verify_provenance.py` | Strict clean-room auditing, SHA-bound recipe export/materialization, and provenance verification (`win2win.py cleanroom`, `win2win.py provenance`). |
| `fp_drift_detector.py` / `verify_sanitizer_lane.py` | x87/SSE floating-point drift detector (`win2win.py fp-drift`) and ASan/UBSan sanitizer verification (`win2win.py sanitize`). |
| `pdb_and_minidump.py` / `record_replay_oracle.py` | PDB/minidump crash diagnostics and deterministic frame-by-frame replay oracle (`win2win.py replay`). |
| `frame_pacing_monitor.py` / `verify_timestep_stability.py` / `audio_shader_guard.py` | Frame-pacing telemetry, high-FPS timestep stability, and audio/shader regression guards. |
| `generate_dashboard.py` / `win2win_doctor.py` | Interactive HTML coverage/bottleneck dashboard (`win2win.py dashboard`) and environment health check (`win2win.py doctor`). |

---

## Running a Declarative Profile

From an MSVC x86 developer shell with `requirements-verification.txt` installed:

```powershell
python -B tools/source-reconstruction/run_profile.py `
  --profile tools/source-reconstruction/profiles/<module>/profile.json `
  --image <your_app.exe> `
  --out build/profile-check
```

Pass `--emulate-only` to run PE binding checks and Unicorn x86 emulation without invoking MSVC. For parallel multi-profile sweeps with automatic `O(k log N)` bisection on failure:

```powershell
python -B tools/source-reconstruction/verify_profiles_parallel.py `
  --profiles-dir tools/source-reconstruction/profiles `
  --image <your_app.exe> `
  --auto-bisect
```

---

## Authored CI Verification Fixtures (Zero Game Assets Required)

The [Win32 compatibility workflow](../../.github/workflows/win32-reconstruction.yml) qualifies the toolchain using self-contained authored fixtures without requiring any game files:

- **Portable handoff & graph pin verification:** `tests/native_handoff.py` and `verify_graph_export.py` verify the six pinned graph streams (`graph-manifest.json`, `pcs.u32le`, `edges.u32le`, `switches.u32le`, `ingress.u32le`, `ingress-provenance.u32le`).
- **Named resource object & 3-way gate:** `fixtures/resource_object/` + `verify_source_object.py` + `verify_three_way_object.py` verify named Win32/x64 layouts and 3-way parity (original vs. rebuilt Win32 vs. compatibility x64).
- **Independent Win32 hybrid C-ABI / CRT isolation:** `verify_hybrid_win32.py` proves `/MD` host ↔ `/MT` recovered DLL isolation, stack/register preservation, callback lifetime, and negative-control rejection.
- **Standalone PE entry, TLS & exact-byte matching:** `verify_pe_startup.py` and `verify_matching_pe.py` verify real PE32 entry recovery, static TLS, TLS callbacks, imports, SEH, and exact relocation/byte accounting.
- **Native AMD64 boundary & Clang type audit:** [`native_formatter/README.md`](native_formatter/README.md), [`native_formatter_profile/README.md`](native_formatter_profile/README.md), [`native_resource_object/README.md`](native_resource_object/README.md), [`recovered_type_audit/README.md`](recovered_type_audit/README.md), and `verify_native_address_rewrite.py`.
- **Proxy loader IAT/export audit:** `python -B tools/source-reconstruction/proxy_loader/build_and_verify_proxy.py --out build/proxy_loader` (see [`docs/security-and-av.md`](../../docs/security-and-av.md)).
