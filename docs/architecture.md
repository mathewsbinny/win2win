# Architecture

Win2Win combines two tightly coupled layers serving a two-phase mission
(see [goal-alignment-audit.md](goal-alignment-audit.md) and
[reconstruction-roadmap.md](reconstruction-roadmap.md)):

1. **Analyzer & Compatibility x64 Oracle (`src/`, `include/`, `src/runtime/`):**
   A static PE32/i386-to-x64 analyzer, CFG/RTTI/switch-table extractor, and
   32-bit-guest compatibility recompiler (C++ and opt-in LLVM IR). Its path is:

   `PE32 bytes -> validated image -> decoded instructions -> conservative CFG ->
   generated C++/LLVM -> compatibility x64 executable -> guest state and marshalled host APIs`

2. **Source Reconstruction & Native x64 Port Pipeline (`tools/source-reconstruction/`):**
   Consumes the analyzer's pinned graphs, RTTI, and recovery records to recover
   readable, named-layout C++ source for a **standalone 1:1 Win32 x86 executable**
   (Phase 1), and then runs type-driven Clang AST widening to produce **compilable
   native x64 C++ source and a native x64 executable at ≥1:1 performance** (Phase 2).

In the compatibility oracle, the original executable is input data, not a
process that Win2Win launches. A generated program verifies its input hash, maps
the original image into the guest address space, and executes statically compiled
host code for admitted x86 instructions. The image remains necessary for data,
resources, loader metadata, and per-instruction byte guards.

## Analysis and generation

The `win2win` command-line tool in `src/main.cpp` exposes image inspection, CFG,
coverage, import-inventory, single-file lifting, and complete-project generation.
Native builds link the CLI against the compiler core and an import catalog.
A build tool linked to the guest runtime generates the catalog from the runtime's
default registrations, including data exports and stack signatures. Native
compiler invocations can report imports and COM support without starting a guest
process. Cross-builds without an emulator query the target runtime registrations
when an import or preflight report needs them. Generated projects build the
guest runtime as a dependency of the translated executable and exclude unrelated
compiler tools from their default build.

1. `src/pe.cpp`, `src/pe_modules.cpp`, and `src/resources.cpp` validate PE32
   headers, sections, directories, imports, delay imports, exports, TLS metadata,
   resources, and optional helper DLLs. Guest addresses remain 32-bit values.
2. `src/x86.cpp` uses Zydis and records decoded operands, original bytes,
   control-flow class, direct targets, and import slots.
3. `src/cfg.cpp` discovers blocks from the selected entry point and explicit or
   image-derived roots. It performs bounded indirect-flow recovery, recognizes
   guarded jump tables, multi-CRT initializer/callback imports, direct and
   member-forwarded stack callbacks, and known compiler exception patterns, and
   retains unresolved edges, exhausted budgets, and diagnostics in the graph.
4. `src/lift.cpp` emits checked C++ and a CMake project. Large programs are split
   by guest code page to bound native compiler memory. Generated manifests record
   input hashes, modules, roots, partial-mode status, and byte-guard policy.

The normal project route rejects unsupported translations before creating the
output directory. Partial mode is explicit and emits traps for unsupported or
untranslated paths; it is not an interpreter fallback.

Generated CMake projects record a runtime ABI revision in manifest.json
and check the selected Win2Win checkout during configure. A checkout may
differ by commit if it declares the required revision. When a runtime
change breaks generated source compatibility, increment the revision in
include/win2win/generated_runtime_abi.hpp and regenerate the project.
Generated projects track which guest status flags are defined by default.
Set `-DWIN2WIN_TRACK_DEFINED_FLAGS=OFF` at configure time for a release
build without the differential diagnostics. The CPU layout, serialized
snapshot format, and guest EFLAGS updates are identical in both modes.
Win2Win's test suite and the generated runner's differential mode require
tracking. The emitter's flag-state helpers require generated runtime ABI
2. Regenerate ABI 1 projects to build with this runtime.

Fast function lifting can elide a comparison flag update when both branch
paths overwrite those flags within the same verified slice. The emitter
tracks individual status flags across the local paths and stops the proof
at a potentially faulting instruction or a read of a flag still awaiting
an overwrite. Logical operations preserve raw AF, while INC and DEC
preserve CF. A sequence can replace all flags even if each instruction
replaces only some of them. If the
remaining budget or slice limit is too short, it executes the ordinary
instruction cases and publishes flags at each observable stop.

The two MSVC PGO options are mutually exclusive. A selected PGO mode
applies to the generated executable and every generated DLL shard.

## Generated execution model

Generated code dispatches with a `wr::Cpu`, `wr::Memory`, and instruction budget.
The CPU model stores 32-bit integer registers, flags, segments, x87/MMX state, and
XMM state. Integer helpers implement guest-width arithmetic and flags; GAS and
MASM helpers execute bounded x87, MMX, and SIMD operations while preserving the
modeled floating-point environment.

Before each translated instruction, generated code can compare the mapped bytes
with those admitted during analysis. Direct calls and branches stay in compiled
dispatch. Indirect transfers are validated against generated targets; unknown
destinations stop with a typed guest fault.

Whole-region byte proofs can be shared across host threads in the same
executable-memory epoch domain. A bounded per-thread cache covers individual
checks when a whole region cannot be verified. Executable memory changes
advance the owning memory object's epoch, including writes from generated DLLs.

`wr::Memory` is a sparse, page-based 4 GiB guest address space backed by a
flat 4 GiB page-pointer table (`1,048,576` entries) synchronized on reservation,
commit, protection, decommit, and release. Single-page accesses use O(1) table
lookup and permission checks under the memory lock, while cross-page and
non-page-aligned accesses fall back to full region validation. Reservations,
commit state, permissions, wraparound, and cross-page access are checked. Guest
addresses reach host memory through checked accesses. Generated slices and
runtime bridges scope any direct arena view to the host thread using it. Release
and decommit revoke guest access, and the runtime returns the host pages when
older arena views finish. Sparse page accesses use the mapping lock and release
their backing immediately.

## Process and compatibility runtime

`wr::Process` owns the guest image, stack, TEB/TLS state, modules, threads,
callbacks, handles, API registry, diagnostics, and execution policy. It installs
the compatibility layers in `src/runtime/` and mediates generated-code-to-host
transitions. Options bound instruction counts, waits, processor visibility,
filesystem roots, diagnostics, child runners, and registry or filesystem writes.

Implemented layers cover portions of process and module loading, files,
synchronization, TLS, callbacks, SEH and C++ exceptions, registry and profiles,
sockets and HTTP, COM/OLE streams, multimedia, input, windowing, and graphics.
Windows builds use native services for GUI, DirectDraw, Direct3D, DXGI, audio, and
input where implemented. Other hosts retain analysis and portable runtime support
but explicitly report unavailable host-only backends.

Guest COM and graphics interfaces use guest-visible tokens and vtables backed by
host ownership records. Callbacks reverse the boundary: the runtime validates the
guest address, constructs guest ABI state, enters compiled dispatch, and marshals
the result back to the host API.

Filesystem and registry writes are disabled by default. This is a compatibility
boundary, not an OS security sandbox; run generated programs only with trusted
inputs and data.

## Win32 reconstruction & native x64 toolchain

The Phase 1 & Phase 2 toolchain lives under
[`tools/source-reconstruction/`](../tools/source-reconstruction/README.md) and is
invoked through the unified [`win2win.py`](../win2win.py) CLI. Public
`origin/main` is 100% DMCA-clean (enforced by `cleanroom_recipes.py --audit --strict`):
target-specific profiles are materialized locally from user-owned PE32 images.

Core reconstruction and widening stages:
- **Bulk lifters & Ghidra bridge:** `bulk_init_recovery.py`, `bulk_rtti_recovery.py`,
  `bulk_leaf_recovery.py`, `bulk_callgraph_recovery.py`, `bulk_cfg_recovery.py`
  (`O(N)` Lengauer-Tarjan dominator structuring), and `ghidra_batch_giant.py` +
  `ghidra_scripts/ExportGiantDecomp.java`.
- **Post-lift raising & standalone Win32 linking:** `raise_cfg_to_typed_cpp.py`,
  `direct_call_linker.py`, `build_standalone_win32.py`, `program_db.py`,
  `propagate_structs.py`, and `cluster_templates.py`.
- **Declarative verification & hybrid loading:** `run_profile.py` (with Unicorn
  dirty-page snapshot pooling), `verify_profiles_parallel.py` (`--auto-bisect`),
  in-process hybrid detours, and AV-friendly `proxy_loader/` (`dinput8.dll` / `version.dll`).
- **Phase 2 automated x64 widening:** `classify_widths.py`, `widen_x64.py`,
  `verify_native_x64_profile.py`, `verify_high_addr_x64.py`, `run_autonomous_pipeline.py`,
  and `perf_regression_gate.py`.

The [Win32 reconstruction compatibility workflow](../.github/workflows/win32-reconstruction.yml)
enforces clean-room compliance and qualifies the authored Win32/x64 fixtures and
portable handoff independently of any game assets.

## Failure and evidence model

Malformed images, invalid memory, unsupported instructions, untranslated targets,
exhausted budgets, floating-point faults, and fast-fail conditions become explicit
`GuestFault` categories. Missing imports and unavailable host APIs are reported
separately, with transfer and callback context retained for diagnostics.

In default Verification Mode, there is no runtime interpreter fallback or execution of the original native game process; untranslated targets raise explicit `GuestFault::untranslated` errors. An opt-in `--fallback-interpreter` mode (default OFF, paired with `--log-missed-seeds`) provides a bounded Zydis single-instruction stepper for rare missed indirect targets so they can be captured and promoted into a 100% statically lifted rebuild. A successful build proves only that admitted code compiled; startup, rendering, input, audio, and gameplay need their own execution evidence.

Zydis is the in-process decoder dependency. Unicorn is an optional external
differential oracle, not a product runtime dependency. Additional open-source
projects may be checked out under the ignored `research/` directory for local
analysis and cross-comparison; they are not part of the product or repository.

Tests combine malformed-input cases, author-written PE32 fixtures, native
original-versus-generated comparisons, CPU and memory unit tests, and
platform-specific boundary tests. CI and local evidence remain distinct in
`verification/`; fixture results are not presented as whole-game proof.

The detailed limits are in [runtime-scope.md](runtime-scope.md), planning gates in
[roadmap.md](roadmap.md), current claims in [status.md](status.md), and the evidence
inventory in [manifest.md](manifest.md).

## Source map

- `include/win2win/`: public analysis, CPU, memory, process, and backend contracts.
- `src/pe*.cpp`, `src/resources.cpp`: PE image and module validation.
- `src/x86.cpp`, `src/cfg.cpp`: decoding and control-flow recovery.
- `src/lift.cpp`: C++ and generated-project emission.
- `src/lift_instruction.cpp`: decoded instruction lowering, fault effects, and
  lift admission checks used by discovery and emission.
- `src/lift_fp.cpp`: x87, MMX, and SSE lowering and native helper declarations.
- `src/runtime/`: modular compatibility runtime and host API backends
  (`process.cpp`, `win32_common.hpp`, `win32.cpp`, `win32_nls.cpp`,
  `win32_files.cpp`,
  `win32_sync.cpp`, `win32_threads.cpp`, `win32_crt.cpp`, `direct3d11.cpp`,
  `d3dx_textures.cpp`, `dxgi.cpp`, `direct3d9.cpp`, `directdraw.cpp`,
  `directsound.cpp`, `directinput8.cpp`, `gui.cpp`, and networking/COM layers).
- `tests/`: unit, conformance, fixture, and platform-boundary tests.
- `tools/`: project creation, validation, and Windows build drivers.
- `tools/source-reconstruction/`: Phase 1/2 bulk lifters, CFG raiser, direct-call linker, standalone Win32 builder, Clang AST x64 widener, clean-room recipes, proxy loader, and sandboxing/diagnostics tools.
- `verification/`: scoped machine-readable evidence and source hashes.

See [security-and-av.md](security-and-av.md) for proxy-loader, code-signing, and sandboxing boundaries.
