# Win2Win repository maintenance audit

## Scope

Reviewed the public source at `e40afa3`, the active x86 worktree, CMake target
ownership, CI and test entry points, and the reconstruction tooling. Win2Win's
production analysis and x64 emission are C++, the compatibility layer is a
separate guest runtime, and the Win32 reconstruction tools consume explicit
PE, index, graph and receipt artifacts. Keep private campaign inputs and
generated checkpoints in the evidence workspace.

## Verified findings and changes

| Finding | Change |
| --- | --- |
| The batch runner omitted 133 optional checkpoint path fields accepted by the promotion CLI. A recipe could quietly skip a requested startup input. | Both commands use the same field catalogue. Recipes validate required paths, unknown keys, and launch counts before running a batch. |
| The batch runner searched for a fixed CTest summary and retried failures up to three times. Adding conformance tests could break its gate, and a failing first attempt could later look green. | CMake labels the default suite. The runner discovers the labelled tests by name and runs them once with the requested build configuration. |
| The CI job had no Win32 source reconstruction or checkpoint smoke test. | Windows CI runs both authored Win32 fixtures after the x64 suite. The smoke tests have their own Python dependency list and keep the existing CTest membership. |
| The source-transfer marker could skip the primary CI job outside its checkpoint branch. | The exception is limited to pushes on `work/runtime-checkpoint`. |
| The repository policy checker parsed line-based Git output, which quotes some tracked paths. | The checker reads Git's NUL-delimited index output and decodes paths independently. |

The source policy checker passed against the current pinned decoder. Local
checks covered the default labelled suite, checkpoint recipe forwarding and
first-attempt failures, and both Win32 fixtures. Hosted CI remains a separate
verification gate.

## Follow-up findings

- Guest thread setup, cooperative scheduling, host worker lifetime and
  COM apartment scheduling now live in `src/runtime/process_threads.cpp`.
  The worker layout stays private to the runtime. Both execution modes
  retain the same dispatch, TLS callbacks, stack guards and exit handling.

- Git stores text with LF and checks it out with LF, with CRLF checkouts
  for Windows command scripts. The source policy checks the index so it
  also catches non-normalized text added outside the usual Git filters.
- The repository now defines C++ formatting and targeted clang-tidy checks.
  Apply `clang-format` to code you change. Configure with
  `-DWIN2WIN_CLANG_TIDY=ON` and build with Ninja to run the analysis on
  Win2Win's compiler core and runtime, including selected runtime modules.
  Set `WIN2WIN_CLANG_TIDY_EXECUTABLE` if clang-tidy is outside your PATH.
  Existing formatting is preserved.

- The runtime and compiler core now share private warning flags. MSVC
  treats narrowing, sign conversion diagnostics, and shadowing as errors.
  Guest HRESULT conversions explicitly preserve their 32-bit values, and
  fixes for size types and local names removed the corresponding warnings.
  Layout padding and legacy CRT/Winsock deprecation warnings remain visible.

- The memory snapshot loader validated too late. It released existing
  reservations before reading the new layout, and malformed page indices
  could wrap into another guest address. It now stages and checks region
  ranges, order, page counts, indices, and truncation before installing the
  snapshot. Partial external pages are written with zero padding. The
  `W2WSNAP1` layout and embedded-stream behavior are preserved. Process
  snapshots now live in `src/runtime/process_snapshot.cpp`. The reader stages
  CPU, TLS, heap, CRT, and file metadata, rejects truncated records, and
  reopens files only after the memory record is accepted. The process test
  checks the current and legacy formats and compares the destination snapshot
  before and after rejected restores. The `W2WPROC5` format binds snapshots
  to the loaded PE, ordered helper DLLs, and their load layout, including the
  main stack and TEB. It also retains the little-endian CRC-32 trailer that
  `W2WPROC4` introduced. Restore checks both before replacing mappings.
  The reader still accepts `W2WPROC1` through `W2WPROC4`. Standalone files now write a
  `W2WSNAP2` header, the existing memory record, and a little-endian CRC-32
  covering both. Legacy files and embedded `W2WSNAP1` streams still work.
  Process restore also verifies that virtual reservations and heap
  ownership match the saved memory layout. Slab slots must be distinct and
  cover the saved slab at the owning bucket's stride. CRT aligned records
  must fit their backing heap blocks. Aligned reallocations use the heap's
  per-block capacity, and aligned recalloc zeroes the newly visible bytes
  when it moves to a reused slot. CPU, TLS, and other CRT pointers remain
  outside these allocation checks.
- The native C++ and cross-build Python FP generators produced identical
  output for MASM, GAS, and the dispatch header under both GAS ABIs. Windows CI
  now checks both configurations. Both generators read the same SSE/MMX
  opcode and operand-form recipes from `tools/fp_recipes.def` and the
  calling-convention, flags, unwind, and FP-state wrapper from
  `tools/fp_helper_wrapper.def`. The x64 requirement remains in effect.

WinHTTP, IP Helper, NetBIOS, WaveAudio, and DirectSound have independent
runtime targets. Disabling a module omits its source and registration.
WinMM waveform imports live with WaveAudio. Core multimedia timing stays
available through the existing dynamic WinMM binding.
New snapshots check the selected modules because registrations determine
guest API addresses. The compiler import catalog follows the same selection.
The rest of the runtime still needs a dependency inventory.
Size and performance work should use a common generated input and record
executable sections, object rebuild counts, and native compile time.
The emitted verification and indirect dispatch caches need tests for runtime
and thread isolation before changing their storage. The memory quarantine
needs reader lifetime measurements before introducing reclamation.

## Priorities for the next passes

1. **Separate checkpoint composition from promotion.** The assembler mixes
   manifest validation, ordered stage selection, source emission and runtime
   composition. Extract target-independent validation and ordered receipt
   handling first. Require identical manifest and generated source for the
   authored fixture before moving target-specific stages.
2. **Split the Win32 exporter along decoding and emission boundaries.**
   Keep decoder priority explicit as new instruction families are added.
   Use the authored matching fixture and pinned body ledger to catch changes
   in encoding, relocation handling, and source admission.
3. **Reduce runtime concentration at existing API boundaries.** Focus first
   on process loader, thread lifecycle and exception dispatch ownership in
   `src/runtime/process.cpp`, then on analysis-versus-emission helpers in
   `src/cfg.cpp` and `src/lift.cpp`. Verify each extraction with its current
   tests and evidence before moving another responsibility.
4. **Publish only reusable slices of the x86 campaign.** At the time of
   review, the active worktree held more than 700 untracked reconstruction
   files. Review and promote explicit dependency-complete sets of reusable
   tools and authored fixtures. Preserve narrow evidence receipts separately.
