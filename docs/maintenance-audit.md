# Win2Win repository maintenance audit

## Scope

Reviewed the public source at `e40afa3`, the active x86 worktree, CMake target
ownership, CI and test entry points, and the reconstruction tooling. Win2Win's
production analysis and x64 emission are C++, the compatibility layer is a
separate guest runtime, and the Win32 reconstruction tools consume explicit
PE, index, graph and receipt artifacts. Keep private campaign inputs and
generated checkpoints in the evidence workspace.
BFBC2 is the sole end-to-end target for this audit. The audit excludes a
second target for DirectX, COM, and CRT coverage and reconciliation of the
local main checkout with origin/main. Audit changes live in the isolated worktree.

The current maintenance pass covers oversized implementation files, typed
instruction lowering where it affects BFBC2, and heavy implementation headers.
Fast x87 precision and cost, differential oracle blind spots, and the other
open rows remain in the tracker. A fresh architecture and technical debt
audit follows this pass.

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

- Full pinned graph verification uses the shipped `graph-export` command
  and `verify_graph_export.py`. The export retains the archived stream
  format and records image identity, discovery options, and excluded kinds in
  its manifest. The gate reports removed and added records separately.

- Fast x87 sign operations now preserve the full 80-bit operand and record
  the guest instruction position. Pending exceptions, empty registers, and
  nonstandard operands use the native x87 helper.
  Register-to-register loads, stores and exchanges also preserve the original
  value bits. Stack and tag cases that can raise a fault use native x87.
  Register arithmetic uses inline integer operations for proven exact results
  at the guest precision and the native helper for the other operands.
  Register comparisons preserve the 80-bit ordering and the instruction's
  flag and pop behavior. NaNs, infinities, denormals, empty tags, and pending
  exceptions use the native helper. Memory comparisons use the same ordering
  for single- and double-precision floats and 16- and 32-bit signed integers.
  They check the full operand span before updating x87 state and record the
  guest data address.
  FLD and FILD now share that checked operand handling. They preserve normal
  values and signed zero across single, double, and extended formats, and
  convert all signed 16-, 32-, and 64-bit integers exactly. FLD1 and FLDZ
  preserve the stack tags and instruction position. Faulting stack and
  operand cases use native x87. FLD and FILD use the checked read directly.
  A matched MSVC microbenchmark ran 13 samples per build with one million
  single-precision load/pop pairs per sample. The normal operand median
  fell from 20.3 ns to 18.7 ns in single-threaded flat memory and from
  32.4 ns to 26.8 ns in multithreaded flat memory. A page-crossing read
  fell from 107.1 ns to 79.7 ns. The quiet NaN control, which uses native
  x87, measured 174.9 ns and 174.7 ns. These figures cover the helper and
  stack pop on authored inputs. Game-level cost remains unmeasured.
  FST and FIST write inline when the value is exactly representable in the
  destination. Native stores handle rounding, subnormal destinations, and
  exceptional values. The exact path uses the checked copy before updating
  x87 state. The native path checks permissions before execution because an
  unmasked invalid store can change exception state while suppressing the
  write. An i386 fixture confirmed that a pending exception takes priority
  over a write fault, while a protected destination takes priority over
  a new invalid store exception. Over 13 paired samples, the median for
  one million normal single-precision store and stack-reset pairs fell
  from 20.5 ns to 17.3 ns per pair in single-threaded flat memory, and from
  119.9 ns to 97.8 ns across a page boundary. The rounded and invalid
  fallback controls had mixed results.
  The Windows MSVC conformance fixture runs the same PE32 natively and
  in both exact and fast x87 builds. It checks 60 additions and
  cancellations across 24-, 53-, and 64-bit precision and all four
  rounding directions. It compares the raw 80-bit result, TOP, C1,
  sticky precision, and control-word readback. It also checks that
  FLDCW retains the precision flag when changing to a mode that can
  represent the same addition exactly.
  Memory arithmetic now uses the same exact integer result check as register
  arithmetic, including signed integer memory operands. Comparisons and
  arithmetic validate their operands through the memory copy. In 13 paired
  samples of one million single-precision operations, the median page-crossing
  comparison fell from 121.9 ns to 79.0 ns and the median addition fell from
  130.8 ns to 98.7 ns. The single-threaded flat-memory addition measured
  49.0 ns and 50.3 ns. Native fallback controls had mixed results.
  FSQRT inlines
  positive normal powers of four and delegates other values to native x87.
  FNOP uses the native waiting path so pending exceptions reach the correct
  instruction boundary. Eleven matched runs of an authored x87 microbenchmark
  compared 300,000 operations per sample. Median FCHS cost was 245.0 ns
  through the native wrapper and 10.0 ns on the inline path. Exact-integer
  FADD measured 245.4 ns and 25.5 ns. The compared guest x87 state matched at
  the end of each run. Stack representation and mixed-workload performance
  still need separate measurement.

- Optional API lock timing reports contention at serialized multithreaded
  dispatch by thunk. The timing starts before waiting and excludes time
  spent inside API handlers. Guest callback dispatch lives in
  `src/runtime/process_callbacks.cpp`. A multithreaded fixture proves that
  a worker can service a thunk while guest callback code runs. The callback
  then returns with the original thread, TEB, stack, and last-error state.

- Reconstruction cache keys follow local C/C++ includes and hash directory
  arguments outside the batch output. A verifier now reruns when those
  inputs change.

- The pure i386 leaf decoder lives in `tools/source-reconstruction/leaf_decode.py`.
  It selects instruction shapes in the existing match order. The export command
  owns PE admission and relocation policy. `leaf_emit.py` consumes qualified
  routines and writes their C++, replay driver, and manifest.
  The before-and-after emission check covered 14,078 entries in the pinned
  BFBC2 body ledger. It produced identical files for 13,778 routines and
  preserved the default exporter's fixed-address opt-in requirement for 300.
  The batch planner now links opt-in fixtures at their declared base. All 300
  fixed-address bodies matched exactly, with no relocation differences.
  Another 30 source-ready routines outside the prior ledger matched linked
  bytes and behavior. The multiword swap decoder then qualified 35 more
  routines, preserving the original access order on partially overlapping
  buffers and the observed callee stack cleanup. Aligned SSE shuffles added
  another 34 bodies, including XMM0 returns and alias-safe memory stores.
  Receiver-byte bit reads added 17 exact bodies. Stack-to-pointer MOVSS
  copies added nine more, preserving the raw scalar bits, EAX return,
  XMM0 lane clearing, and flags. Both families linked with zero base
  relocation differences and matched offline behavior.
  The pinned 98,358-row index now has 14,203 verified bodies. The full
  graph manifest and all five graph streams matched the prior export byte
  for byte. The authored matching fixture also checked the MOVSS state
  effects across 20 native launches and retained whole-PE identity.
  A rebuilt 28-function cohort matched function bytes, relocation records,
  and offline behavior. The authored matching PE also remained byte-identical.

- Windows CI packages the Rust seed validator beside Win2Win, where the
  onboarding sweep can select it directly. Explicit overrides and PATH still
  work. Python-only checkouts retain the legacy command. The packaged and
  legacy commands produced the same proposed profile, seed decisions, and
  rejection reasons on a saved-evidence batch. Both validators require
  consistent CFG and coverage counts. Fresh coverage reports identify their
  input image and entry.

- Guest memory reservation, page mapping, and protection changes live in
  `src/memory_regions.cpp`. Flat-arena setup releases the host reservation
  if allocating its guest permission table fails.

- The function dispatcher keeps a dense index only where there are enough
  aligned entries to justify it. Sparse addresses, interior instruction
  addresses, and allocation failure use the same sorted range lookup.

- Page and function emission share local label selection, instruction case
  and guard output, and conditional, fused, and fixed successors. Each mode
  supplies the addresses it can dispatch locally. Function call returns keep
  their own continuation labels.

- Instruction lowering records when an operation or transfer observer needs
  the full guest CPU state. Page and function emitters use that decision
  directly when synchronizing state around an instruction.
  Straight-line batches also use explicit memory and fault effects. Register
  forms of SHLD/SHRD, CMPSS, and HADDPS retain their own fault boundary
  when their runtime helpers can raise a guest fault.

- x87, MMX, and SSE lowering and native helper declarations live in
  `src/lift_fp.cpp`. The two emission modes retain their existing helper
  selection. Before-and-after output matched for 43 frontend projects,
  11 standalone lifts, and eight floating-point configurations covering
  page, function, fast-codegen, and incremental builds with exact and
  fast x87 lowering.

- The page and function emitters now record guest symbol positions when they
  write each instruction case. The symbol report uses those positions for
  source line numbers without parsing C++ declarations and labels.

- Checkpoint receipt loading and initializer order validation now live in
  `tools/source-reconstruction/checkpoint_receipts.py`. Composition supplies
  module-specific behavior rules, and the shared validator checks the image
  binding and contiguous order against the original table.
  The standalone assembler and native promotion share one named mapping for
  all 240 optional composition inputs. The shared catalogue also registers
  the secure runtime resource manager option in the standalone command.
  An explicit entry source path lets a clean checkout use a supplied
  checkpoint shim. Missing entry sources fail before project output begins.
  The authored fixture's manifest, generated source, and rebuilt PE match
  the previous assembly API byte for byte.
  Verified source selection now computes which predecessor files a later
  stage replaces before writing the project. The source emitter handles
  copying, requested transforms, and digests for the selected files. It
  preserves module evidence and include directories for replaced modules.

- PE mapping, import and export registration, and lifted DLL lifecycle now
  live in `src/runtime/process_loader.cpp`. Module selection definitions
  reach the loader and snapshot code that consume them.
  Lifted startup dependencies stay loaded for the process lifetime. Explicit
  loads retain the requested DLL and its import and export-forwarder
  dependencies. The last release detaches unreachable DLLs in reverse
  attach order. Reload restores the mapped image, bound imports, and static
  TLS. The generated code keeps its assigned guest addresses, so inactive
  mappings retain their reserved addresses with access disabled.
  Verification Mode covers last-reference unload, fresh image and TLS state
  on reload, and loader serialization across guest worker threads.

- Guest thread setup, cooperative scheduling, host worker lifetime and
  COM apartment scheduling now live in `src/runtime/process_threads.cpp`.
  The worker layout stays private to the runtime. Both execution modes
  retain the same dispatch, TLS callbacks, stack guards and exit handling.

- Startup TLS follows the transitive static DLL import graph. Previously,
  a helper reachable only through another startup DLL was rejected as
  delay-loaded. The loader now allocates its TLS before attach callbacks.
  The runtime fixture checks initialized values, thread isolation, and
  callback order through process detach. An independent native x86
  startup probe reproduced the attach and worker lifecycle in ten launches.
  Late-loaded TLS now allocates initialized blocks for existing guest
  threads before process attach. The regression checks cooperative and host
  multithreaded workers, normal thread detach, and cleanup and retry when
  DllMain rejects activation. The independently measured native lifecycle
  has no retroactive thread attach for a pre-existing worker. Snapshots
  reject an active late-loaded TLS module until the format records that
  loader state. Real PE32 helper startup also exposed a CRT query for
  processor feature 64 (Arm SHA-3). Win32 feature queries now report the
  modeled x86 CPUID capabilities and return zero for unavailable features.
  The PE32 capability probe produced identical bytes in ten launches in
  each of native, translated cooperative, and translated multithreaded
  modes. The larger PE32 delay-load fixture advanced through
  `InitializeCriticalSectionEx` in both translated modes after that import
  was added. A separate PE32 probe matched the public flags, spin-count
  updates, recursive lock behavior, and invalid-parameter results in ten
  launches per mode. The new registration preserves existing built-in thunk
  addresses. The fixture passes `FlsAlloc`, `FlsSetValue`,
  `LoadLibraryExW`, `GetStartupInfoW`, and `IsValidCodePage` in both
  translated modes. Native locale mapping moved the next CRT failure
  from dynamic lookup of `LCMapStringEx` to `InitializeSListHead`.

- The wide loader and startup-information APIs share the existing guest
  loader and 68-byte startup record with their ANSI counterparts. A PE32
  probe matched module handles, reference counts, error results, layout,
  and standard handles in ten native and ten translated launches per
  execution mode. Code-page validity follows the platform's NLS support.

- `LCMapStringEx` uses the guest locale and Windows NLS to map UTF-16 text
  and produce byte-sized sort keys and hashes. The PE32 sort-key probe
  produced identical bytes in ten launches each on native Windows and in
  both translated modes. Locale sort handles remain unsupported.

- The Win32 SLIST initialization imports clear only the eight-byte guest
  header and preserve last error. The native PE32 startup probe also checks
  the guard words around the header. In the larger CRT and TLS fixture,
  both translated execution modes now complete this call and reach the
  next unsupported import, `GetModuleFileNameW`.

- `GetModuleFileNameW` returns the existing guest module path under
  `C:\Win2Win` as UTF-16. A native PE32 probe covers exact-fit and short
  buffers, termination, guard bytes, and error results in both translated
  modes. The larger CRT and TLS fixture completes the wide module path
  query and reaches its dynamic lookup of `AreFileApisANSI`.

- The guest file API mode is process-wide. The file opens, enumeration,
  search, and profile paths use the selected ANSI or OEM encoding for
  narrow filename input. Native Windows still returns ANSI names from
  `FindFirstFileA` and `SearchPathA` in OEM mode. The PE32 probe verifies that
  the same filename bytes select different files after a mode switch and
  that workers see the process mode. Checkpoint restore preserves OEM mode.
  Both translated modes of the CRT and TLS fixture now complete
  `AreFileApisANSI` and reach `InterlockedFlushSList`.

- The Win32 SLIST push, pop, flush, front, and depth APIs use the guest
  eight-byte header. Header updates are interlocked and preserve the upper
  word observed in native WoW64 exports. The PE32 fixture checks empty and
  nonempty removal, returned entries and links, and a flush after four
  publishers contribute 64 distinct entries.
  The archived CRT and TLS bundle reached an FLS cleanup callback missing
  from its dispatch table. Regeneration with the current compiler emits
  `0x08002560` without a manual seed. The refreshed fixture matches native
  output and exit status in ten launches per mode, from the real PE entry
  through late DLL attach, worker TLS cleanup, FLS cleanup, and unload.

- Process checkpoints with lifted DLLs store the attach order, external
  references, forwarder dependencies, and main-thread static TLS. Restore
  verifies the TLS slot and block against staged guest memory before
  changing the destination process. A Win32 fixture resumes before the
  first release of a shared DLL and again with an active forwarded export.
  Both checkpoints match native output and exit status in cooperative and
  multithreaded execution. Loader callbacks and live workers still prevent
  capture.

- Guest threads have FLS slots with cleanup on explicit free, worker exit,
  and process exit. Native Windows observations place FLS cleanup before
  PE TLS callbacks and DllMain detach. The compiler discovers literal FLS
  callbacks supplied to `FlsAlloc`, and the PE32 fixture matched cleanup
  order, slot reuse, and output in native and both translated modes.
  Quiescent checkpoints preserve main-thread FLS values, cleanup callback
  addresses, and the slot allocator. They also preserve the guest critical
  sections used during CRT teardown and reconnect Win32 standard streams.
  The Win32 CRT fixture captures after the worker joins and before unloading
  its late-loaded helper DLLs. Ten resumed launches in each mode complete
  four FLS frees and match the native output bytes and exit status.
  Fiber switching and snapshot capture during FLS cleanup remain open.

- Guest exception registration and stack-guard delivery live in
  `src/runtime/process_exceptions.cpp`. The primary thread and both worker
  modes share the same stack overflow eligibility and emergency stack setup.
  The CRT still registers exception imports in their original order.
  The VC80 conformance fixture matches native overflow and repair observations
  on primary and worker threads in both execution modes.

- Win32 software exception delivery supports vectored exception and
  continue handlers, nested raises from a vectored handler, and changes
  to integer registers, arithmetic flags, and the continuation PC and
  stack. The native fixture checks registration order, handler removal,
  append during dispatch, and edited continuation state. The compiler
  admits literal handlers and marks cached-import targets as candidates
  when the evidence relies on the nonvolatile calling convention.
  Quiescent checkpoints preserve both handler lists, registration order,
  and the original guest handles. Forty resumed fixture runs matched native
  observations across two checkpoint points and both worker modes.
  Software exception contexts also expose the legacy x87 save area and
  the x87 and SSE state in the extended register block. A native Win32
  fixture verifies that continuation uses the extended block when its
  flag is set, including x87 stack, control word, MXCSR, and XMM edits.
  Guest read and write access violations reach the exception handlers on
  the primary thread and both worker modes. A native Win32 fixture confirms
  fault address, access type, handler order, instruction retry after a page
  protection change, and continuation at an edited instruction pointer.
  A separate native fixture checks execute access violations on primary
  and worker threads. It covers retry after restoring execute permission
  and redirection from both a known function and an address with no emitted
  translation. The interpreter reads instruction bytes with execute permission.
  Integer DIV and IDIV faults preserve the faulting operands and distinguish
  zero divisors from quotient overflow. Native fixtures cover 8-, 16-, and
  32-bit operands, memory operands, retry, and control-flow redirection on
  both primary and worker threads. The interpreter exercises the same path.
  MSVC Win64 builds deliver SSE arithmetic faults with exact MXCSR flags,
  including across mixed packed lanes. Native Win32 fixtures confirm that
  retry and EIP redirection preserve destination registers until an operation
  completes. Unmasked x87 operations retain pending hardware state until
  the next waiting instruction. Native Win32 fixtures cover explicit and
  implicit waits, repaired continuation, and rounded or suppressed stores
  according to the exception. Frame-handler nesting, SIMD fault delivery
  on other hosts, faults during API callbacks, checkpoints during active
  dispatch, and debug and XSTATE groups remain open.

- Hardware-fault attribution uses the active guest arenas on the faulting
  host thread. Tests cover nested and concurrent host use, out-of-order
  retirement, and restoration of the caller's SEH translator. The same
  generated stack-guard fixture matches the native observations with
  hardware faults disabled or enabled, on primary and worker threads.
  The data-access fixture also passes with either backend. The hardware
  backend applies the guest protection when it first commits a page, and
  the unwind test checks newly committed no-access and read-only pages.
  One clean MSVC Release build per mode took 80.79 seconds with
  `/EHsc` and 79.14 seconds with `/EHa`. The linked executable grew from
  5,236,224 to 5,567,488 bytes (6.33%), and the PE exception directory
  grew from 213,696 to 229,356 bytes (7.33%).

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

WinHTTP, IP Helper, NetBIOS, WaveAudio, DirectInput 8, and DirectSound have independent
runtime targets. Disabling a module omits its source and registration.
WinMM waveform imports live with WaveAudio. Core multimedia timing stays
available through the existing dynamic WinMM binding.
New snapshots check the selected modules because registrations determine
guest API addresses. The compiler import catalog follows the same selection.
Windows CI also builds the CLI and process fixture with all six modules
disabled. The frontend checks each omitted API and the retained
`winmm!timeGetTime` import. The process fixture checks that the catalog
and runtime registrations agree.
A CLI build can reuse catalog metadata from a matching runtime build
without compiling or linking the guest runtime. CI checks the CLI target's
dependency graph and compares every cached catalog entry against the
configured runtime. Standard builds still generate their catalog from the
runtime. Cross-builds without an emulator can use the prebuilt catalog or
query the linked runtime. The compiler now has a separate library that
shares its object files with the existing core library. The CLI can
omit all six execution-support units, covering dispatch, guest memory,
snapshots, and SIMD fault handling. The matched MSVC Ninja plan with a
prebuilt catalog went from 50 to 44 object compilations. The standard
plan includes 89 object compilations through runtime catalog generation.
Disabling DirectInput 8 removes its source, host DLL dependency,
and guest registrations. The enabled catalog stays byte-identical.
Snapshot image identity distinguishes Windows builds with the module disabled.
An authored PE32 and its x64 translation matched all 96 DirectInput
observations. The separate snapshot probe restored snapshots within
each configuration and rejected transfers between configurations.
Size and performance work should use a common generated input and record
executable sections, object rebuild counts, and native compile time.
The verification and indirect dispatch caches have bounded storage. Future
changes need runtime and thread isolation checks. The arena reclaims retired
pages after its readers exit. Longer workload measurements remain useful for
characterizing peak memory.

## Disposition of the original findings

The original review contains 23 top-level findings. The four priorities below
group related work for the next passes. Partial findings retain a concrete
outstanding requirement.

| Finding | Status | Current evidence and remaining work |
| --- | --- | --- |
| Monolithic runtime and compiler coupling | Addressed | The default Windows CLI uses a bundled catalog and builds without the guest runtime, native helpers, or execution core. CI compares all 1,514 catalog rows against the runtime registry and checks the default target dependency graph. Optional-module builds can generate matching catalogs. On this host one matched clean MSVC/Ninja CLI build took 14.4 seconds with the bundle and 58.4 seconds with generation. The two executables were both 1,431,552 bytes. Generated runners default to a runtime-only core. The combined core archive remains available for existing consumers. |
| x64 host requirement | Deferred | The current maintenance audit targets x64. A future ARM64 port will need portable x87/SSE state handling, host fault-context support, and native validation. |
| Oversized implementation files | Addressed for the maintenance pass | Process loading, threads, snapshots, and memory regions have separate owners. Heuristic seed scanning and protected trial decoding also have a dedicated compiler unit. Project publication and refresh now own their index validation and transaction separately from instruction emission. Scalar rendering and x87, MMX, and SSE lowering have dedicated compiler units. The floating-point unit owns native helper declarations for standalone and generated-project emission. Opcode lowering and lift admission share a separate compiler interface used by the emitter and discovery trials. Translation and fallback interpretation share register and effective-address decoding. Code-page conversion, collation, case mapping, and date/time formatting now compile in `win32_nls.cpp`. The 1,514-row import catalog matched byte for byte. Native date/time comparisons checked exact output, returned size, and unchanged buffers on short-capacity calls. The ten ANSI and Unicode INI profile APIs now compile in win32_profiles.cpp. The extraction removed 7,921 bytes from win32.cpp. All 1,514 resolved registrations and signatures matched and the process fixture passed. Window lifecycle, User32, OpenGL, GDI, GDI+, and clipboard code now compile independently. The largest GUI source file contains about 40 KB of owned code, down from 141 KB in the original GUI translation unit. All 1,514 registered import addresses and ABI signatures matched. Switch-table guard analysis, byte remapping, and exclusion of speculative table bytes now compile in cfg_switch.cpp. CFG JSON serialization also lives in a separate compiler source file. These extractions reduced cfg.cpp from 109 KB to 81 KB. All 222 compared frontend CFG and indirect-explanation outputs matched before and after. The pinned BFBC2 graph and the protected trial rejection report also matched byte for byte. The generated runner command path and the differential harness now compile separately from Process. The extraction reduced process.cpp from 98 KB to 61 KB. Native runner exits and diagnostics matched before and after, and all 24 differential cases produced byte-identical reports across page and function builds with and without fallback enabled. The shared heap implementation now compiles in win32_heap.cpp, reducing win32.cpp from 69,669 to 56,242 bytes. The process fixture passed and all 1,514 import registrations matched. Win32 CRT formatting and decimal conversion now compile in win32_crt_format.cpp, reducing win32_crt.cpp from 96,417 to 71,167 bytes with line endings normalized. The matched MSVC probe reduced the preprocessed main CRT translation unit by 24,514 bytes. All 1,514 guest import registrations matched. Five native VC80 print, decimal, and scanf fixtures matched their translated records and dispatch completion checks. Callback discovery, import argument recovery, initializer-table reads, and forwarded callback analysis now compile in cfg_callbacks.cpp. This reduced cfg.cpp from 81,408 to 67,008 bytes. Both compiler variants passed all 130 frontend tests and returned byte-identical results for 181 paired CFG and coverage invocations. D3D11 mapping, uploads, and pooled transfer-window handling now compile in d3d11_transfer.cpp. The main bridge shrank from 76,726 to 63,246 bytes. All 227 stable observations in the DXGI fixture, all 121 boundary call-count rows in each mode, and the transfer telemetry matched before and after. The next architecture audit can review shared dispatch and central discovery ownership with the new file boundaries in place. |
| Text-based instruction lifting | Addressed for pinned BFBC2 and Bink | Conditional lowering carries typed predicates and counter widths. Scalar operand lowering represents register slices, immediates, memory access widths, and effective addresses before rendering C++. All 43 compared frontend projects emitted identical files. The full pinned graph contains 3,246 x86 string instruction sites. Their typed lowering preserves the operation, operand width, address width, repeat prefix, and segment. Both generated projects for the full string cohort matched byte for byte. Scalar arithmetic, compare, and test carry typed operands and flag-commit behavior. All 786,996 pinned BFBC2 and Bink sites matched their prior C++ statements and effect metadata with and without flag elision, including six locked sites. Typed scalar moves, effective addresses, pushes, and pops preserved the exact emitted statements and effect metadata at all 2,614,788 matching pinned sites. Typed calls, jumps, and returns matched exact statements and effects at all 584,769 pinned sites. That includes 79,156 indirect transfers and 96,168 returns with a stack adjustment. Typed shifts, rotates, bit scans, bit tests, and byte swaps preserve statements and effect metadata at all 51,859 pinned sites, including 84 memory destinations and four memory sources. The graph had no locked sites in this cohort. A separate native PE32 fixture matched translated execution for locked bit updates with signed register offsets, immediate bit tests, a zero-count memory shift, a carry rotate, 16-bit double shifts, scans, and byte swap. Typed x87 lowering matched emitted statements and effect metadata at all 364,584 x87 and FWAIT sites in exact and fast modes. Typed scalar multiply, divide, exchange, compare-exchange, and NOT matched at all 17,841 pinned sites, including 3,933 locked sites, and in 25 additional instruction encodings. Typed packed and scalar SSE moves matched emitted statements, effect metadata, and native-helper declarations at all 148,880 pinned sites. The MSVC hardware conformance suite matched all 39,552 vectors, including scalar upper lanes and unaligned packed transfers. The typed packed and scalar SIMD arithmetic, bitwise, unpack, and shuffle operations matched statements, effects, and native-helper declarations at 49,759 pinned sites and 90 additional instruction forms. Typed SETcc and CMOV matched all 8,662 pinned sites. All 64 authored generated cases matched byte for byte and passed 4,096 native hardware comparisons. Typed native SSE and MMX, direct SSE helpers, and scalar and fault operations covered the final 14,845 sites. The audit counted typed lowering at all 4,981,133 pinned BFBC2 and Bink instruction boundaries, with zero textual fallbacks and zero rejected sites. The 163 INT3 sites and two user-mode port I/O sites retain their architectural guest faults. The final SIMD batch matched 699 additional decoded forms and the scalar batch passed 2,688 native hardware comparisons. The compiler now carries typed operations through successful lowering and carries diagnostic reasons for partial emission. Twelve paired comparisons verified exact standalone, page, and function output or rejection text for authored inputs. All six pinned graph files matched. |
| Duplicate emission paths | Addressed | Page and function lifts share case lowering, guard and slice setup, dispatch and completion. Dense and sparse lookup, function call chaining, and straight-line hot-block execution retain their distinct contracts. Exact project and native fixture parity covers each mode. |
| Per-site and per-function generated TLS | Addressed | Indirect dispatch uses one bounded thread-local cache at the dispatcher. The frontend checks the emitted storage count. Guard bookkeeping uses shared runtime support. |
| Fast x87 precision and cost | Partial | Verified inline paths preserve extended values and use native helpers for the remaining cases. Fixed-size slot copies preserve all saved bytes and reduced the measured MSVC push/pop pair median from 16.35 ns to 12.18 ns. An authored 24-million-instruction translated loop had a 330 ms startup-inclusive median before and 311 ms after over ten runs per build, with overlapping ranges. An authored mixed x87 and SSE PE32 checked exact and fractional results, x87 status, and stack balance against native execution. Exact and fast builds each retired 9,900,009 guest instructions with the same dispatch map and no interpreter fallback. Over 12 interleaved runs per mode, medians were 1,034 ms exact and 676 ms fast, including process startup. Fixed-width FXSAVE access now takes one bounds check per field and preserves the 512-byte representation. A matched MSVC dynamic slot benchmark dropped from 7.90 ns to 3.21 ns per read/write round. In 14 interleaved mixed translated runs per configuration, startup-inclusive medians were 565 ms before and 545 ms with the new accessors, with overlapping ranges. Fast arithmetic now handles exactly representable binary fractions as well as integers. It delegates rounded results, signed-zero cancellation, exponent-boundary exceptions, and special values to native x87. Win32 native comparisons matched the extended register bytes and status across supported precision and rounding modes. In 15 paired runs, the mixed fixture's startup-inclusive median fell from 406 ms to 328 ms, with the same 9,900,009 retired guest instructions. The integer-only control rose from 216 ms to 220 ms, with overlapping ranges. The pinned BFBC2 and Bink graph has 364,584 x87 sites, 363,123 of which select a fast-x87 helper when that mode is enabled. That count describes emitted paths. Actual helper fallback rates and performance on larger workloads remain open. |
| Hardware-fault unwind cost | Partial | Matched MSVC fixture builds quantify code and exception-directory growth. The arena translator now attributes nested and concurrent faults correctly and restores the prior thread handler. On the authored stack-guard fixture, 12 launch-inclusive samples per mode had overlapping ranges and identical output. Generated BFBC2 runtime cost remains unmeasured. |
| Unbounded retired pages | Addressed | Flat arena retirement waits for existing views to leave and then reclaims pages. Runtime tests exercise held views, concurrent access, release, and recommit. |
| API mutex contention | Partial | The timing fixture observes a contended thunk. The callback handoff fixture proves workers can enter a thunk and preserves callback state across that handoff. Opt-in boundary profiling records service, lock wait, callback time, and serialized stack argument bytes. The authored DirectInput fixture matched all 96 native records with profiling enabled and disabled. The profiled run attributed guest callback time to device and object enumeration and recorded their 20- and 16-byte argument widths. Payload counters recorded 276 bytes of DirectInput state and zero buffered-event bytes. DirectSound matched 78 native observations and recorded 64 bytes in each direction across two wrapped locks and unlocks. The same audio counts held in multithreaded play mode. The D3D11 fixture matched 227 native observations in checked and play modes. The profile recorded 285 bytes of buffer and texture uploads, including padded rows and slices. The checked mappings used no payload copies. Pooled mappings copied 5,428 bytes into guest memory and 4,096 bytes back. BFBC2 workload profiling remains open. |
| Cross-boundary TLS and exceptions | Partial | Focused fixtures cover startup TLS, late activation and existing-worker detach, explicit lifted DLL unload and reload, and bounded guest unwind. Quiescent checkpoints preserve active lifted DLL references, dependencies, and main-thread static TLS. Quiescent checkpoints also preserve active main-thread FLS. Vectored software exception delivery, nested vectored raises, and integer and control context edits have native fixture coverage. Quiescent checkpoints preserve vectored handler order and handles. Software exception continuations apply verified x87 and SSE context edits. Guest read, write, and execute access violations and integer division faults support retry and redirected continuation on primary and worker threads. MSVC Win64 builds deliver and resume verified SSE arithmetic faults. Deferred x87 faults resume at the waiting instruction or an edited continuation. Worker checkpoints, in-flight FLS cleanup, frame-handler nesting, SIMD fault delivery on other hosts, faults in API callbacks, checkpoints during active exception dispatch, and debug and XSTATE groups remain open. |
| Snapshot integrity | Addressed | Versioned checksums, image and module binding, and staged validation reject malformed restores. Tests cover legacy formats and state preservation after rejection. |
| Formatting and static analysis | Addressed | The repository tracks C++ formatting and clang-tidy settings. CMake can enable analysis for the compiler and runtime. |
| Inconsistent warning controls | Addressed | Compiler and runtime use the same private warning policy, with selected MSVC diagnostics treated as errors. |
| Heavy implementation headers | Addressed for the maintenance pass | Memory region and snapshot work moved into source files. DbgHelp module enumeration, stack walking, and minidumps compile in a dedicated unit. All 1,514 API registration addresses and signatures matched, and the three authored DbgHelp fixtures passed. Bulk fill, move, compare, and C-string operations now compile in memory_bytes.cpp. This reduced memory.hpp by 5,538 bytes and the measured MSVC preprocessed translation unit including compiled.hpp by 5,580 bytes. New generated bodies use a dispatch header and include fast-x87 helpers only where emitted. Ordinary and selective builds omit those helpers from the shared PCH. The focused MSVC probe reduced preprocessed input by 24,971 bytes and the PCH by 512 KiB. The 567 measured NLS rows now compile once in nls_reference.cpp. The public declarations occupy 461 bytes, down from 22,976. The regeneration check compares both files against the same Windows measurements. CRT calendar, local time, and timezone compatibility now compile independently in win32_crt_time.cpp. The main CRT source sees 23,647 fewer preprocessed bytes in the matched MSVC probe. Four native VC80 fixtures passed, and all 1,514 runtime addresses and ABI signatures matched. Ten GUI implementation headers were replaced by compiled source files and a private 5.9 KB shared declaration header. The GUI boundary test passed. The native PE32 comparisons matched all 29 SystemParametersInfoA records, the synthetic OpenGL framebuffer, its packed readback, and the window callback record. The VC80 sscanf, swscanf, and fscanf implementation now compiles in win32_crt_scanf.cpp. The main CRT source sees 11,777 fewer preprocessed bytes in the matched MSVC probe. Native VC80 and both translated builds matched all 72 scan and FILE position records, and the 1,514-row import catalog matched exactly. OLE activation, apartment streams, proxy security, and HGLOBAL streams now compile separately. The matched MSVC probe reduced preprocessed input for ole.cpp by 37,122 bytes. The HGLOBAL stream, apartment, and proxy blanket fixtures matched native observations and all 71 dispatch totals before and after the split. The full 1,514-row import catalog matched. Ten guest-memory slow-path and reclamation methods moved into memory_bytes.cpp and memory_regions.cpp. The header shrank from 42,121 to 37,451 bytes. Before-and-after MSVC probes matched type layouts and all 175 unwind assertions across standard and hardware-fault runs. Guest exception dispatch and the SEH, SEH4, and VC80 C++ exception implementations now compile in guest_seh.cpp. This removed 37,486 bytes of nested implementation headers from the vectored-handler registration translation unit and reduced its MSVC preprocessed input by 60,182 bytes. The 1,514 import registration rows matched. Three native-vs-translated exception fixtures matched Handler3, Handler4, VC80 object and calling-convention observations, and termination outcomes. All 66 reported dispatch totals matched. The intentionally inline instruction and memory fast paths continue to support generated code. |
| Mixed line endings | Addressed | Git attributes define normalized text and Windows script checkout behavior. The source policy checks the Git index. |
| FP generator drift | Addressed | Both generators use shared recipes and ABI wrappers. CI compares MASM, GAS, and dispatch output for both GAS ABIs. |
| Mixed-language tooling overlap | Addressed | Windows onboarding packages and prefers the Rust validator. CI tests command selection and batch parity. The Python command remains supported for Python-only checkouts. |
| Generated build weight | Partial | Compact guards and unity-size comparisons are recorded in the boundary audit. A production CMake seed probe preserved the bounded BFBC2 graph and compiled seven new range objects plus dispatch, reusing the existing ranges, main, the PCH, and the guest runtime. Toggling selective x87 in an authored incremental project rebuilt one function object and relinked. The unrelated object and shared PCH stayed current. The shortened inline guard reduced object bytes by 3.2% across two sample BFBC2 ranges. Compile timings improved for the larger range and increased for the smaller one. An authored translated loop had overlapping launch times. The matched checkpoint baseline and Aurora comparison remain open. |
| MSVC sanitizer configuration | Addressed | CMake enables MSVC AddressSanitizer through the shared sanitizer option. Release ASan runs the verification suite. |
| API coverage outside BFBC2 | Out of scope | The second full target was removed from this audit. |
| Unicorn differential blind spots | Partial | Native x86 replay and boundary fixtures cover selected CPU, ABI, and lifecycle paths. The opt-in Unicorn check matches supported first read, write, and execute faults by access, fault address, and guest EIP. An authored PE32 verified jumps to both unmapped and non-executable pages with sliced and single-step dispatch, and verified the untranslated outcome for an executable address without a translation. An authored PE32 matched native, translated, and fallback execution for 16-bit address wrapping, FS memory access, and segment-independent LEA. Single-threaded and multithreaded process fixtures also check valid GS memory access. For an instruction split across a page boundary, native Win32, Unicorn, and the fallback interpreter agreed on the instruction address and inaccessible byte for both unmapped and non-executable second pages. A complete instruction at the boundary kept its behavior. The differential runner can opt into fallback and counts attempted vectors and retired instructions separately. A native PE32 wait fixture checks repeated handles, auto-reset consumption, COM output indices, and worker waits in both translated modes. The expanded comparison reproduced 11 mismatches before the fix and matched all 44 observations across ten launches per mode afterward. Cases cover input-available flags, native window-dispatch rejection, STA timeouts and invalid handles, APC completion HRESULTs, and abandoned-mutex ownership in both COM apartment models. A follow-up fixture reproduced six differing observations involving aliased worker or process handles and an auto-reset event. Wait-all now rejects repeated underlying objects before consuming the event, and wait-any still selects the first ready handle. All 50 observations matched in ten fresh native, cooperative, and multithreaded launches per mode. An opt-in arithmetic-status report records MXCSR and x87 exception, stack-fault, and TOP differences separately from returning data. An authored PE32 ADDSS with a subnormal operand set MXCSR to 0x1fa2 on native Windows and in Win2Win. Unicorn returned matching data with MXCSR 0x1f80. The new report detected all three status disagreements without changing the three passing data comparisons. Opt-in stub traces compare callee order, return address, ESP, ECX, EDX, and selected stack arguments separately from final state. An authored native Win32 cdecl and stdcall fixture matched all ten traced calls across five returning vectors. Deliberately changing a stack argument in the emitted runner was detected in all five vectors even though final state still matched. Modeled calls retain deterministic return and stack effects. Real API marshalling, COM resource lifetimes, and concurrent interleavings require native boundary evidence. |
| Dirty local main and branch drift | Out of scope | Local checkout reconciliation was removed from this audit. |

## Priorities for the next passes

1. **Separate checkpoint composition from promotion.** Receipt validation,
   ordered initializer handling, source materialization, and CMake
   rendering have separate owners. All 32 build-option combinations
   produced identical CMake, and the authored checkpoint produced identical
   manifests, sources, and linked PE before and after the extraction.
   The assembler still owns target-specific startup selection, dependency
   checks, and the generated runtime header.
2. **Extend Win32 exporter coverage through the separated decoder and emitter.**
   Keep decoder priority explicit as new instruction families are added.
   Use the authored matching fixture and pinned body ledger to catch changes
   in encoding, relocation handling, and source admission. Survey the
   remaining indexed entries for independently supported instruction and
   control-flow patterns.
3. **Reduce runtime concentration at existing API boundaries.** Focus first
   on process loader, thread lifecycle and exception dispatch ownership in
   `src/runtime/process.cpp`, then on analysis-versus-emission helpers in
   `src/cfg.cpp` and `src/lift.cpp`. Verify each extraction with its current
   tests and evidence before moving another responsibility.
4. **Publish only reusable slices of the x86 campaign.** At the time of
   review, the active worktree held more than 700 untracked reconstruction
   files. Review and promote explicit dependency-complete sets of reusable
   tools and authored fixtures. Preserve narrow evidence receipts separately.
