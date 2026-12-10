# Architecture

Win2Win is a static PE32/i386-to-native-x64 recompiler plus a bounded Windows
compatibility runtime. Its product path is:

`PE32 bytes -> validated image -> decoded instructions -> conservative CFG ->
generated C++ -> native x64 executable -> guest state and marshalled host APIs`

The original executable is input data, not a process that Win2Win launches. A
generated program verifies its input hash, maps the original image into the guest
address space, and executes statically compiled host code for admitted x86
instructions. The image remains necessary for data, resources, loader metadata,
and per-instruction byte guards.

## Analysis and generation

The `win2win` command-line tool in `src/main.cpp` exposes image inspection, CFG,
coverage, import-inventory, single-file lifting, and complete-project generation.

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

`wr::Memory` is a sparse, page-based 4 GiB guest address space backed by a
flat 4 GiB page-pointer table (`1,048,576` entries) synchronized on reservation,
commit, protection, decommit, and release. Single-page accesses use O(1) table
lookup and permission checks under the memory lock, while cross-page and
non-page-aligned accesses fall back to full region validation. Reservations,
commit state, permissions, wraparound, and cross-page access are checked. Guest
addresses are never exposed as host pointers; API bridges validate and copy
guest data at the boundary.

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
- `src/runtime/`: modular compatibility runtime and host API backends
  (`process.cpp`, `win32_common.hpp`, `win32.cpp`, `win32_files.cpp`,
  `win32_sync.cpp`, `win32_threads.cpp`, `win32_crt.cpp`, `direct3d11.cpp`,
  `d3dx_textures.cpp`, `dxgi.cpp`, `direct3d9.cpp`, `directdraw.cpp`,
  `directsound.cpp`, `directinput8.cpp`, `gui.cpp`, and networking/COM layers).
- `tests/`: unit, conformance, fixture, and platform-boundary tests.
- `tools/`: project creation, validation, and Windows build drivers.
- `verification/`: scoped machine-readable evidence and source hashes.
