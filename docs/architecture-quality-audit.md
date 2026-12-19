# Win2Win Architecture, Software Quality, Algorithms, Multithreading & Accuracy Audit

**Audit Date:** 2026-12-19 (Post-Wave 64A / 64B / 64C)  
**Scope:** Full repository (`src/`, `include/`, `tools/source-reconstruction/`, `packs/`, `tests/`, `.github/workflows/`, `pyproject.toml`)  
**Baseline Inventory:** 857+ tracked files, ~277,869 LOC (183.8K Python, 68.1K C/C++, 11.1K headers, 1.5K Rust, 1.3K Java, 72 `tests/test_*.py` suites, 4 ABI/library packs in `packs/`).

---

## 1. Executive Scorecard

| Dimension | Grade | Score | Current Strengths | Key Remaining Gaps for v1.0 |
| :--- | :---: | :---: | :--- | :--- |
| **Architecture & Modularity** | **B-** | 7.4 / 10 | Clean C++20 core (`src/`, `include/`), Wave 64B `win2win_common.py` & `bfbc2_hybrid_common.py` (-1,571 LOC duplication), `pyproject.toml` added in Wave 64A, modular `packs/*.json` library signatures | 8 mega-files (>2.9K–14.7K LOC) and 27 Python functions >500 LOC; 4x `emit_declarative_profile()` totaling 9,418 LOC; 92 files still use `sys.path.insert()` |
| **Test & CI Rigor** | **A-** | 8.8 / 10 | Wave 64A closed the 49% CI gap (`unittest discover` now runs all 72 `tests/test_*.py` suites); strict DMCA clean-room gate; pinned producer/consumer handoff & 3-way Win32/x64 verification | No automated `ruff` / `mypy` / `clang-format --dry-run` gate in CI yet; 44.2% of legacy `subprocess` calls lack explicit `timeout=` |
| **Security & Clean-Room Hygiene** | **A-** | 8.9 / 10 | 0 bare `except:`, 0 `eval`/`exec`/`pickle`/`os.system`, mandatory `cleanroom_recipes.py --audit --strict` (0 flagged files), `run_subprocess_safe` (`shell=False` + finite timeout) in Wave 64B | 11 legacy `subprocess(..., shell=True)` call sites and 21 silent `except ...: pass` blocks to migrate; 3 machine-specific hardcoded path fallbacks (`C:\Games\...`, `C:\Tools\...`) |
| **Algorithmic Efficiency** | **B+** | 8.3 / 10 | Iterative Tarjan SCC (5,000+ depth, zero recursion), sweep-line $O(N \log N)$ overlap detection, Wave 64C `program_db.py` WAL + covering indexes (6.0x range lookup, 11.9x reverse-caller speedup) | Repeated full-file regex rescans in `widen_x64.py`/`classify_widths.py`; quadratic loop/dominator patterns in `bulk_cfg_recovery.py` & `raise_cfg_to_typed_cpp.py`; non-indexed PE linear scan |
| **Multithreading & Parallelism** | **B+** | 8.2 / 10 | 8-thread Ghidra batch decompilation, MSVC `/MP`, `lld-link`, `--in-process` Unicorn pool, Wave 64C `ThreadPoolExecutor` profile ingestion (2.18x speedup) | Serial `widen_x64.py` / `classify_widths.py` per-TU passes; GIL-bound Python lifting loops (`bulk_cfg_recovery.py`); single-threaded C++ lifting loop in `src/lift.cpp` |
| **Lifting & Widening Accuracy** | **A-** | 8.7 / 10 | Bit-exact Unicorn parity harness, 0-unknown-field `classify_widths.py` lattice, high-address >4 GB x64 torture verification, Wave 64C SCC condensation validation & signature conflict detection | Indirect jump-table bounds recovery edge cases; x87 80-bit extended vs SSE2 64-bit rounding drift on transcendental tails; cross-TU pointer aliasing in aggressive widening |

**Overall Readiness:** **8.4 / 10 (Strong Beta / Pre-v1.0 Candidate)** — The verification discipline, clean-room posture, and core lifting accuracy are already industrial-grade. Reaching v1.0 requires retiring technical debt in mega-files, finishing migration to `win2win_common.py`, parallelizing the remaining serial Python/C++ stages, and enabling automated lint/format CI gates.

---

## 2. Architecture & Codebase Health

### 2.1 Wave 64A & 64B Wins Landed

1. **Wave 64A — CI Closure & Packaging Bootstrap:**
   - Added root [`pyproject.toml`](../pyproject.toml) (PEP 621 metadata, pinned `verification` extras, `ruff` lint/format config, `[tool.win2win.tests]` discovery metadata).
   - Upgraded [`.github/workflows/win32-reconstruction.yml`](../.github/workflows/win32-reconstruction.yml) from 26 hardcoded test lines to `python -B -m unittest discover -s tests -p "test_*.py" -v` in a dedicated `unit-tests` job, closing the 49% test-execution gap across all **72** `tests/test_*.py` suites.
   - Fixed workflow `paths:` triggers to include `tests/**`, `win2win.py`, `demo/**`, `packs/**`, and `pyproject.toml`, and added [`tests/test_ci_coverage.py`](../tests/test_ci_coverage.py) and [`tests/test_toolchain_hygiene.py`](../tests/test_toolchain_hygiene.py).
2. **Wave 64B — Deduplication & Shared Utility Foundation:**
   - Extracted [`tools/source-reconstruction/win2win_common.py`](../tools/source-reconstruction/win2win_common.py) (324 LOC): single source of truth for streaming SHA-256 (`sha256_bytes`, `sha256_file`), cached VS/LLVM discovery (`find_vcvars`, `find_lld_link`, `find_clang`), hardened `run_subprocess_safe` (`shell=False`, mandatory finite timeout), and bounds-checked PE32/PE32+ header parsing (`parse_pe_basic_headers`), covered by [`tests/test_win2win_common.py`](../tests/test_win2win_common.py).
   - Eliminated the 951-line exact copy-paste between hybrid verifiers by extracting [`tools/source-reconstruction/hybrid_loader/bfbc2_hybrid_common.py`](../tools/source-reconstruction/hybrid_loader/bfbc2_hybrid_common.py) (470 LOC), shrinking `verify_bfbc2_hybrid_dll.py` (**1,196 -> 154 LOC**) and `verify_hybrid_end_to_end.py` (**1,309 -> 310 LOC**) — a net **-1,571 LOC (-62.7%)** reduction.

### 2.2 Mega-File & Mega-Function Decomposition Targets

Despite Wave 64B's wins, technical debt remains concentrated in a small set of monolithic files that slow incremental builds, hinder code review, and increase merge-conflict risk:

| File | Current LOC | Primary Hotspot / Responsibility | Recommended Decomposition |
| :--- | ---: | :--- | :--- |
| `tools/source-reconstruction/bulk_leaf_recovery.py` | 14,683 | `emit_declarative_profile` (3,741 LOC), `_match_leaf_cfg_core` (2,389 LOC), `classify_leaf_function` (1,315 LOC) | Split into `leaf_matchers/` registry (per-family matcher modules) + shared `profile_emitter.py` |
| `tools/source-reconstruction/bulk_callgraph_recovery.py` | 10,458 | `_exec_path` (3,546 LOC), `emit_declarative_profile` (2,885 LOC) | Separate symbolic path executor (`cg_symexec.py`) from profile/C++ emitter |
| `tools/source-reconstruction/ghidra_batch_giant.py` | 6,522 | `emit_profile_from_decomp` (1,225 LOC), Ghidra runner + C++ sanitizer + scenario generator | Split into `ghidra_runner.py`, `ghidra_cpp_sanitizer.py`, `ghidra_profile_emitter.py` |
| `tools/source-reconstruction/bulk_cfg_recovery.py` | 6,454 | `_lift_single_insn` (1,005 LOC), CFG builder + x86 lifter + emitter | Split instruction lifter by ISA family (`alu`, `branch`, `x87`, `sse`) and share `profile_emitter.py` |
| `tools/source-reconstruction/verify_native_x64_profile.py` | 6,279 | Harness generator + compiler driver + differential comparator (347 shared LOC with `verify_high_addr_x64.py`) | Extract shared x64 verification harness core (`x64_verify_common.py`) |
| `tools/source-reconstruction/assemble_recovered_project.py` | 4,672 | Single `assemble()` function (**4,408 LOC**) | Partition into explicit pipeline stages (`discover`, `dedupe`, `link`, `emit_cmake`, `verify`) |
| `tools/source-reconstruction/raise_cfg_to_typed_cpp.py` | 3,241 | CFG structuring, SSA/expression folding, typed C++ emission | Separate `cfg_structurer.py` (dominators/loops/if-else) from `typed_cpp_printer.py` |
| `tools/source-reconstruction/build_standalone_x64.py` | 2,903 | Embedded 703-LOC C++ runtime header + 597 shared lines with `build_standalone_win32.py` (1,954 LOC) | Move embedded C++ runtimes into `.hpp.in` templates; unify shared PE/link orchestration |
| `src/lift.cpp` (+ `src/lift_instruction.cpp`) | 2,626 (+184) | Monolithic C++ x86-to-C++ instruction lifter (`lift_instruction.cpp` is a thin 184-LOC facade; `lift.cpp` holds the bulk) | Partition `src/lift.cpp` into `src/lift_alu.cpp`, `src/lift_cf.cpp`, `src/lift_x87.cpp`, `src/lift_sse.cpp` |
| `src/cfg.cpp` | 1,259 | Recursive/worklist disassembly, indirect branch & switch-table resolution | Split switch-table pattern recognizer into `src/cfg_switch.cpp` |
| `tests/process.cpp` | 3,641 | Monolithic runtime/process integration test TU | Partition by subsystem (loader, threads, sync, memory, exceptions) |

### 2.3 Remaining Duplication & Hygiene Debt

- **4x `emit_declarative_profile()` monoliths (9,418 LOC total)** across `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py`, `bulk_init_recovery.py`, and `bulk_cfg_recovery.py` should converge on a single shared declarative profile emitter.
- **Caller migration to `win2win_common.py`:** Pre-audit inventory identified 35 files defining local SHA-256 helpers, 16 files probing `vcvars`, 13 files hand-rolling PE header `struct.unpack_from`, and 10 files defining `parse_va`. Migrating these callers to `win2win_common.py` and `safe_pe_parser.py` eliminates drift and removes 11 legacy `shell=True` calls and 186 timeout-less `subprocess` invocations.
- **Atomic JSON writes:** Only 4 files currently use temp-file + `os.replace`. Adding `write_json_atomic()` to `win2win_common.py` prevents corrupted manifests/caches on interrupted runs.

---

## 3. Algorithmic Deep-Dive

### 3.1 Measured Wave 64C Upgrades in `tools/source-reconstruction/program_db.py`

Wave 64C upgraded [`tools/source-reconstruction/program_db.py`](../tools/source-reconstruction/program_db.py) with:
1. **SQLite WAL & Memory Tuning:** `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA temp_store=MEMORY`, `PRAGMA cache_size=-32768`, explicit single-transaction batched `executemany` (5,000-row chunks), `ANALYZE`, and clean `PRAGMA wal_checkpoint(TRUNCATE)` on build completion so concurrent `?mode=ro` readers never block or require write access.
2. **Covering Composite Indexes:** `idx_functions_va_end(va, end_va)`, `idx_functions_profile(profile)`, and covering index `idx_callees_callee_va(callee_va, caller_va, count)` verified via `EXPLAIN QUERY PLAN` (`COVERING INDEX idx_callees_callee_va`).
3. **$O(\log N)$ Range Lookup:** `find_function_containing_va(db_or_conn, va)` uses `WHERE va <= ? ORDER BY va DESC LIMIT 1` on `idx_functions_va_end` plus half-open `[va, end_va)` bounds check, replacing linear table scans.
4. **Deterministic Parallel Profile Ingestion:** `ThreadPoolExecutor` (`max_workers`, CLI `--jobs/-j`) parses `profile.json`, `*.hpp`, and `*.cpp` concurrently and merges results in canonical sorted order.
5. **Tarjan-SCC Validation & Signature Conflict Detection:** `validate_tarjan_scc()` validates condensation-DAG topological invariants and counts both mutual-recursion and direct self-recursion cycles (`scc_cycle_count`); `detect_signature_conflicts()` flags `stack_cleanup_mismatch`, `calling_convention_mismatch`, cross-profile ABI conflicts, and call-site `uses_ecx`/`argc` disagreements (`signature_conflicts`).

**Clean-Room Benchmark Results (40 profiles, 10,000 functions, 20,000 callee edges, Windows / Python 3.13):**

| Operation | Baseline / Unindexed | Wave 64C Upgraded | Speedup | Complexity |
| :--- | ---: | ---: | :---: | :--- |
| Full DB build (`build_program_db`, 10k funcs / 20k edges) | 1.409 s (1 worker) | **0.646 s** (8 workers + WAL + batched txn) | **2.18x** | $O(N \log N)$ |
| VA containment lookup (`find_function_containing_va`, 2,000 queries) | 78.04 ms (linear scan, 39.0 µs/q) | **12.92 ms** (indexed, 6.5 µs/q) | **6.0x** (>50x at 100k+) | $O(N) \to O(\log N)$ |
| Reverse-caller lookup (`callees WHERE callee_va = ?`, 2,000 queries) | 991.75 ms (full scan) | **83.63 ms** (`COVERING INDEX`) | **11.9x** | $O(E) \to O(\log E + k)$ |

### 3.2 Remaining $O(N^2) \to O(N) / O(N \log N)$ Opportunities Across the Repo

| Subsystem / File | Current Bottleneck | Concrete Algorithmic Fix | Expected Impact |
| :--- | :--- | :--- | :--- |
| `bulk_cfg_recovery.py` & `raise_cfg_to_typed_cpp.py` | Iterative bitset/set-intersection dominator & reachability loops recompute full block sets per CFG mutation ($O(V^2 \cdot E)$ on >500-block giant functions) | Replace naive fixed-point set intersection with Cooper-Harvey-Kennedy iterative dominator tree ($O(V + E)$ in practice) + post-order numbering | 5x–20x faster structuring on giant functions (>1,000 BBs) |
| `widen_x64.py` & `classify_widths.py` | Multiple sequential full-file regex passes per `.cpp`/`.hpp` plus per-token linear symbol lookup in large multi-thousand-function TUs | Single-pass tokenizer/AST walk (libclang cursor cache) + hash-indexed symbol table keyed by `(tu, function_name, local_name)` | 3x–8x faster widening on large TUs |
| `src/cfg.cpp` | Repeated sorted-vector insertions and linear scans over `BasicBlock` ranges during indirect-target discovery ($O(B^2)$ worst case) | Maintain an `absl::btree_map` or `std::map<uint32_t, BasicBlock*>` / sorted interval index with `upper_bound` for $O(\log B)$ block splitting | Eliminates quadratic blowup on 50k+ block binaries |
| `program_db.py` (`_scan_pe_functions`) | Linear `fbytes.find(b"\xE8")` across raw function bytes without disassembly can produce false-positive `0xE8` hits inside immediates/displacements | Gate PE direct-call extraction through Capstone/Zydis instruction boundaries (or `win2win` CFG export) when available | Eliminates false-positive call edges & improves SCC accuracy |
| `direct_call_linker.py` | Repeated string slicing and regex substitution across large concatenated `.cpp` files | Offset-based single-pass span replacement (collect `(start, end, replacement)` tuples, sort once, join in $O(N)$) | 3x–5x faster linking on multi-MB generated sources |

---

## 4. Multithreading & Parallelism Deep-Dive

### 4.1 Where Win2Win Already Scales Cleanly

- **Ghidra Headless Batch Decompilation (`ghidra_batch_giant.py`):** Shards giant functions across 8 concurrent Ghidra/JVM worker threads with disk-backed decompilation cache (`--from-cache`), achieving near-linear scaling up to core count.
- **Native C++ Compilation & Linking:** MSVC `/MP` multi-processor compilation combined with `lld-link` multi-threaded PDB/PE linking keeps full standalone x64 and hybrid DLL rebuilds fast.
- **Unicorn Verification Pool (`verify_profiles_parallel.py`):** `--in-process` worker pool avoids per-profile Python interpreter startup overhead while isolating Unicorn engine instances per worker.
- **Program DB Ingestion (`program_db.py`, Wave 64C):** `ThreadPoolExecutor` overlaps disk I/O, JSON decoding, and C++ regex extraction across profile directories (2.18x wall-clock speedup on 40 profiles), while keeping SQLite writes serialized inside one batched WAL transaction for 100% determinism.

### 4.2 Remaining Serial Bottlenecks to Parallelize for v1.0

1. **`classify_widths.py` & `widen_x64.py` (ProcessPoolExecutor across TUs):** Currently process `.hpp`/`.cpp` profiles sequentially. Each translation unit is independent once the global `program_db` / `callee-signatures.json` is built; sharding across `ProcessPoolExecutor(max_workers=os.cpu_count())` bypasses the CPython GIL and yields 4x–8x speedup on full-game widening runs.
2. **`bulk_cfg_recovery.py` & `raise_cfg_to_typed_cpp.py` (Per-Function Process Pool):** Lifting and raising thousands of functions is CPU-bound in Python (Capstone disassembly + symbolic execution). Sharding candidate function batches across processes with deterministic VA-sorted output assembly gives linear multi-core scaling.
3. **`src/lift.cpp` (C++20 Parallel Function Lifting):** The C++ static recompiler lifts discovered functions sequentially into translation units. Because each `Function` IR is read-only after CFG recovery, partitioning functions into shard TUs and lifting concurrently with a fixed-size `std::jthread` pool cuts host recompile time by 4x–6x on 8-core hosts.
4. **`assemble_recovered_project.py` (Parallel Profile Validation & Hashing):** SHA-256 verification and per-profile schema checks currently run serially; moving them onto a `ThreadPoolExecutor` overlaps file I/O with CMake/ninja generation.

---

## 5. Accuracy & Correctness Deep-Dive

### 5.1 CFG & Switch-Table Recovery (`src/cfg.cpp`, `src/indirect.cpp`, `bulk_cfg_recovery.py`)

- **Strengths:** Handles standard MSVC `jmp dword ptr [reg*4 + table]` and byte-indexed indirect jump tables (`movzx reg, byte ptr [idx + byte_table]; jmp dword ptr [reg*4 + addr_table]`), backed by dynamic trace harvesting (Frida Stalker `--branches-after-device`) for indirect call targets.
- **Gaps to Close for v1.0:**
  - Add explicit **jump-table upper-bound provenance** (`cmp reg, N; ja default` / `sub reg, base; cmp reg, N`) with fail-closed fallback when bounds cannot be proven, preventing over-reading past `.rdata` table ends into adjacent constants.
  - Detect **non-returning functions** (`__CxxThrowException`, `_invalid_parameter_noinfo`, `abort`, fatal game asserts) from `packs/*.json` and IAT imports so fall-through bytes after `call noreturn` are never mis-disassembled as dead basic blocks.

### 5.2 Calling-Convention & `stackPurge` (`ret N`) Inference

- **Strengths:** Multi-signal fusion in `program_db.py` combines `.hpp`/`.cpp` prototypes, `profile.json` region metadata, scenario `expected_cleanup`, machine-code epilogue `ret N` (`0xC2 imm16`) inspection, thunk propagation across Tarjan SCCs, and `packs/*.json` (`msvc_crt.json`, `mfc_atl.json`, `borland_watcom.json`, `game_middleware.json`).
- **Wave 64C Accuracy Upgrade:** `detect_signature_conflicts()` now surfaces `stack_cleanup_mismatch`, `calling_convention_mismatch`, cross-profile ABI disagreements, and call-site `uses_ecx`/`argc` conflicts directly in `program_db --summary` and `--build` JSON output.
- **Gaps to Close for v1.0:**
  - Multi-exit functions where one path returns via `ret N` and another via tail-jump (`jmp callee`) need per-exit `stackPurge` reconciliation rather than inspecting only the trailing bytes of `code_hex`.
  - Extend `packs/*.json` to cover `__fastcall` (ECX + EDX) and MSVC 2008/2010 `thiscall` hidden sret (large struct return via stack pointer) patterns.

### 5.3 Floating-Point & SIMD Rounding Parity

- **Strengths:** `fp_drift_detector.py` and `tests/fp_faults.cpp` actively test IEEE-754 rounding modes, denormals, NaN payloads, and x87/SSE2 parity; recovered code compiles with `/fp:precise`.
- **Gaps to Close for v1.0:**
  - Legacy x86 games occasionally rely on x87 80-bit internal precision (`fld`/`fmul`/`fadd` chains before `fstp dword`) or non-default x87 CW rounding (`fistp` with round-to-nearest-even vs C++ `(int)` truncation). Ensure lifted x87 `fistp` always lowers to `std::nearbyint` / `_mm_cvtss_si32` rather than truncating casts, and flag x87 precision-sensitive loops in `fp_drift_detector.py`.

### 5.4 Pointer-vs-Integer Lattice Precision (Win32 -> Win64 Widening)

- **Strengths:** `classify_widths.py` enforces a strict **0-unknown-field** fail-closed gate, and `verify_high_addr_x64.py` exercises widened code with live allocations mapped **above 4 GB** (`> 0x1_0000_0000`) to catch any silent 32-bit pointer truncation.
- **Gaps to Close for v1.0:**
  - Tagged pointers / pointer-sized sentinel values (`0xFFFFFFFF`, `INVALID_HANDLE_VALUE`, `(void*)-1`) and pointer-difference expressions (`ptr_a - ptr_b`) stored in 32-bit locals need explicit lattice states (`PTR_OR_SENTINEL`, `PTR_DIFF`) so widening promotes sentinels sign-extended (`-1` -> `0xFFFFFFFFFFFFFFFF`) rather than zero-extended (`0x00000000FFFFFFFF`).

### 5.5 Zero-Tolerance Fail-Closed Gates

Win2Win's strongest architectural property is its **fail-closed verification spine**:
1. **DMCA Clean-Room Gate:** `cleanroom_recipes.py --audit --strict` must report `total_flagged_files == 0`.
2. **VA Overlap Gate:** `program_db.py --overlap-check` exits non-zero on any duplicate VA or partial `[va, end_va)` range overlap.
3. **SCC & ABI Integrity Gate (Wave 64C):** `scc_validation_ok == True` and `signature_conflicts` tracked in `program_db` metadata; CI should fail on newly introduced conflicts.
4. **Bit-Exact Behavioral Parity:** Unicorn x86 vs native Win32 vs widened Win64 differential tests + ASan/UBSan sanitizer lane (`verify_sanitizer_lane.py`).

---

## 6. Prioritized v1.0 Engineering Roadmap

### P0 — Must-Land Before v1.0 Release (High ROI, Low-to-Medium Risk)

| # | Deliverable | Target Files | Est. Effort |
| :---: | :--- | :--- | :---: |
| **P0.1** | **Add CI Static Analysis Gate (`ruff check` + `clang-format --dry-run`)** | `.github/workflows/ci.yml`, `.github/workflows/win32-reconstruction.yml`, `pyproject.toml` | 0.5 day |
| **P0.2** | **Eliminate remaining 11 `shell=True` calls & 186 timeout-less `subprocess` calls** by migrating callers to `win2win_common.run_subprocess_safe` | `tools/source-reconstruction/verify_native_x64_profile.py`, `verify_high_addr_x64.py`, `verify_sanitizer_lane.py`, `dll_target_converter.py`, `isolate_boundaries.py`, `crt_packaging.py`, `tools/onboard_target.py` | 1.5 days |
| **P0.3** | **Remove machine-specific hardcoded paths** (`C:\Games\...`, `C:\Tools\ghidra_12.1.4_PUBLIC`) in favor of `WIN2WIN_GHIDRA_HOME` / `WIN2WIN_TARGET_DIR` + `vswhere.exe` | `tools/source-reconstruction/verify_profiles_parallel.py`, `ghidra_batch_giant.py`, `win2win_doctor.py`, `win2win_common.py` | 0.5 day |
| **P0.4** | **Add `write_json_atomic()` to `win2win_common.py`** and adopt across all profile/manifest/cache writers | `tools/source-reconstruction/win2win_common.py`, `bulk_*_recovery.py`, `ghidra_batch_giant.py`, `program_db.py` | 1 day |
| **P0.5** | **Gate `program_db.py` `signature_conflicts == 0` & `scc_validation_ok == True`** in autonomous pipeline & CI | `tools/source-reconstruction/run_autonomous_pipeline.py`, `program_db.py` | 0.5 day |

### P1 — High-Impact Architecture, Speed & Accuracy Upgrades

| # | Deliverable | Target Files | Est. Effort |
| :---: | :--- | :--- | :---: |
| **P1.1** | **Unify 4x `emit_declarative_profile()` monoliths (9,418 LOC)** into a shared `profile_emitter.py` | `tools/source-reconstruction/bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py`, `bulk_init_recovery.py`, `bulk_cfg_recovery.py` | 3–4 days |
| **P1.2** | **Decompose `assemble_recovered_project.py:assemble()` (4,408 LOC)** into staged pipeline modules | `tools/source-reconstruction/assemble_recovered_project.py` | 2–3 days |
| **P1.3** | **Parallelize `classify_widths.py` & `widen_x64.py` across TUs** using `ProcessPoolExecutor` + cached AST symbol tables | `tools/source-reconstruction/classify_widths.py`, `widen_x64.py` | 2 days |
| **P1.4** | **Extract embedded C++ runtime headers** from `build_standalone_win32.py` & `build_standalone_x64.py` into `.hpp.in` templates and unify shared link/PE driver | `tools/source-reconstruction/build_standalone_win32.py`, `build_standalone_x64.py` | 2 days |
| **P1.5** | **Upgrade CFG dominators & block indexing** (Cooper-Harvey-Kennedy dominators in Python; `std::map`/interval index in `src/cfg.cpp`; noreturn propagation from `packs/*.json`) | `src/cfg.cpp`, `tools/source-reconstruction/bulk_cfg_recovery.py`, `raise_cfg_to_typed_cpp.py` | 3 days |
| **P1.6** | **Pointer-sentinel (`PTR_OR_SENTINEL`) & `fistp` rounding accuracy hardening** | `tools/source-reconstruction/classify_widths.py`, `widen_x64.py`, `fp_drift_detector.py` | 2 days |

### P2 — Post-v1.0 Scale & Maintainability

| # | Deliverable | Target Files | Est. Effort |
| :---: | :--- | :--- | :---: |
| **P2.1** | **Installable `win2win_sr` package** eliminating all 94 `sys.path.insert()` mutations across 92 files | `pyproject.toml`, `tools/source-reconstruction/**`, `tests/**` | 2–3 days |
| **P2.2** | **Split `src/lift.cpp` (2,626 LOC) by ISA family & parallelize C++ lifting** with `std::jthread` pool | `src/lift.cpp`, `src/lift_instruction.cpp`, `CMakeLists.txt` | 3 days |
| **P2.3** | **Partition `tests/process.cpp` (3,641 LOC)** into focused subsystem test suites | `tests/process.cpp`, `CMakeLists.txt` | 1.5 days |
| **P2.4** | **Decompose `bulk_leaf_recovery.py` (14.7K LOC) & `ghidra_batch_giant.py` (6.5K LOC)** into plugin/stage submodules | `tools/source-reconstruction/bulk_leaf_recovery.py`, `ghidra_batch_giant.py` | 4–5 days |
