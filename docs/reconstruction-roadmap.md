# Win2Win reconstruction and native port roadmap

Win2Win should recover a readable, buildable C++ source tree from a Windows
PE32/i386 executable. The project should also be able to emit a standalone
Win32 executable, a compatibility x64 executable, and a native x64 executable as
the recovered program becomes portable. BFBC2 is the first target. Windows
AMD64 is the first native 64-bit target; Linux AMD64 and ARM64 (Windows, Linux,
and Android) are later native backend targets once native Windows x64 is proven.

The original Win32 program is the reference for behavioral comparisons.
The existing compatibility x64 backend preserves guest x86 state and layouts
and can run while source recovery is incomplete. The native x64 backend uses
the Windows x64 ABI and host-width pointers where the evidence supports them.
Both backends should consume the same recovery evidence as the source exporter.

## Starting point

The [goal-alignment audit](goal-alignment-audit.md) defines the keep/freeze/retire
boundaries across the repository: the compatibility x64 backend serves as the
analyzer and 3-way reference oracle, while new reconstruction work routes through
the shared runner (`reconstruction_runner.py`) and declarative profile engine
(`run_profile.py`, schema `win2win.reconstruction-profile.v1`) rather than
per-stage `export_*.py` / `verify_*.py` scripts.

The [current status](status.md#win32-source-reconstruction) records 14,249
byte-verified bodies out of 98,358 indexed Win32 entries, a bounded startup
checkpoint with 2,989 non-null C++ initializer slots verified in order, and
declarative profile verification completing the **entire first contiguous BFBC2
C++ initializer block** unbroken from `0x01405b58` through `0x01405bd0` (31
consecutive slots across 8 declarative profiles, compiled into
`win2win_recovered_modules.lib` via `generate_checkpoint_cmake.py`).
These numbers describe function-byte and startup evidence. Readable source
coverage and standalone gameplay parity still need their own measurements.

The [reconstruction tools](../tools/source-reconstruction/README.md) already
provide pinned graph checks, native Win32 fixtures, paired replay, and
reproducible checkpoint receipts. Reuse these gates as broader C++ recovery
and the executable backends come online. Live BFBC2 gameplay is deferred.
Start with offline evidence and authored native fixtures.

## First implementation batch

Do the shared record, named layout, and source-level differential gate
together on one object and non-leaf caller. Carry that same case into the
three-way build before expanding to more BFBC2 functions. The decompiler
adapter and hybrid harness can then develop against the same record and fixture.

## Phase 1 — Readable source and Win32 reconstruction

- [x] **Define the shared recovery record.** Bind each function and type to
  the input image hash, graph revision, original addresses, and supporting
  evidence. Record entries, alternate entries, direct and indirect targets,
  ABI details, relocations, data references, and unresolved assumptions. Prove
  that a second authored PE can use the same format. The
  [independent hybrid fixture](../tools/source-reconstruction/README.md#verify-the-independent-win32-hybrid-boundary)
  reuses the record and verifier.
- [x] **Build a named layout for one allocator or resource-loader object.**
  Give verified fields names and preserve size, alignment, and offset
  assertions for Win32. Use evidence-backed placeholder names or opaque fields
  for uncertain data. Include a non-leaf caller that exercises the object
  across a calling-convention boundary. The first example is the
  [resource object fixture](../tools/source-reconstruction/README.md#verify-the-named-resource-object).
- [x] **Add a source-level differential gate.** Compare return values,
  calling convention, stack cleanup, preserved registers, observable memory
  changes, and relevant callback and exception order. Exercise normal and
  failure paths. Keep instruction traces, scratch registers, and exact writes
  available as diagnostics and as separate gates for machine-level rebuilds.
- [x] **Emit a readable project and verify it three ways.** Produce buildable
  modules, headers, functions, and types, with a manifest mapping them to the
  original image. Compare the original, rebuilt Win32, and compatibility x64
  under the same inputs. Begin with the authored fixture and repeat on the
  bounded BFBC2 object and caller. The consolidated gate passed ten matching
  inputs for each fixture.
- [x] **Pilot one decompiler adapter on non-leaf code.** Feed it pinned
  function boundaries, known call targets, and verified RTTI and layout
  evidence. Import candidate bodies, types, and unresolved claims. Record
  acceptance, rejection, and manual corrections against the same verifier.
  The [Ghidra pilot](../tools/source-reconstruction/README.md#pilot-ghidra-on-pinned-non-leaf-constructors)
  recovered both non-leaf callers and their helpers, and the generated
  C++ passed the same three-way cases. Broader function shapes remain open.
- [ ] **Pin the hybrid Win32 compiler and CRT boundary.** Record the
  original compiler and CRT evidence from the PE imports, toolchain and
  runtime metadata, and the recovered call sites. For BFBC2, verify the
  MSVC 8.0 ABI wherever the boundary depends on it and record the
  `MSVCR80.dll` binding. Record the compiler, CRT, packing, calling convention,
  and relevant compiler switches for each rebuilt module. A matching legacy
  toolchain is an optional reference lane. If the versions differ or remain
  uncertain, isolate them behind an explicit C ABI with fixed-width POD
  arguments, opaque handles, and caller-provided buffers. Keep allocation
  and free, STL and CRT objects, TLS, RTTI, and C++ exception unwinding within
  their owning module. If both toolchains need a shared `w2w_compat.h`, keep
  it C++98-compatible and build it with both. Verify allocation ownership,
  preserved registers and stack cleanup in both directions, callback lifetime,
  and failure cleanup on an authored native Win32 fixture before hybrid BFBC2
  integration. The authored modern-CRT fixture passed. The
  [VC80 activation probe](../tools/source-reconstruction/README.md#verify-an-original-vc80-activation-context)
  resolved BFBC2's manifest and verified the selected CRT calls in isolation.
  The in-process BFBC2 hybrid boundary remains open.
- [x] **Demonstrate hybrid Win32 integration on an authored fixture.** Run
  recovered C++ alongside original code and exercise calls in both
  directions. Record ABI, layout, import, relocation, and TLS dependencies.
  Report whether the recovered body ran and where execution returned to
  original code. The authored fixture, `CREATE_SUSPENDED` hybrid launcher
  (`bfbc2_hybrid_launcher.cpp`), `/MT`-isolated `bfbc2_hybrid.dll`
  (`imports=['kernel32.dll']`), and unified end-to-end launcher+DLL detour
  verifier (`verify_hybrid_end_to_end.py`) all passed with
  `win2win.hybrid-telemetry.v1` and fail-closed prefix checks. Full live
  injection into `BFBC2Game.exe` remains open pending live gameplay testing.
- [ ] **Replace original code subsystem by subsystem.** Prioritize startup
  and allocator/resource dependencies on the verified path, then engine
  initialization, rendering, and gameplay. Measure source that builds,
  recovered code that actually executes, and fallback use independently.
  Mark every unresolved entry or target with the evidence still needed.
- [ ] **Prove standalone Win32 startup and playability.** Reconstruct the
  real PE entry path, imports, TLS, C and C++ initializers, and subsequent game
  entry. Once live testing resumes, compare startup, menu, a playable level,
  and save/load using the same installed assets and matched inputs. Standalone
  acceptance requires a build that executes no original-code fallback.
- [ ] **Expand the Win32 parity matrix.** Use the
  relevant scenarios in the [BFBC2 parity audit](roadmap.md) for full gameplay
  coverage. Report the result against the standalone build.
- [ ] **Qualify exact PE reproduction.** Use a separate reproducible build lane
  that tracks code, relocations, data, sections, and linker metadata. Record
  the file hash and any differences independently of source acceptance.

## Phase 2 — Native x64 and later ARM64

Verified Phase 1 modules can enter Phase 2 while Win32 reconstruction continues.
The first native x64 milestone is one evidence-backed module with working
boundaries and matched behavior.

- [x] **Classify values before widening.** Distinguish native pointers,
  guest addresses, relative offsets, handles, and fixed-width scalars. Track
  data ownership and all known layout consumers. Keep file formats, guest
  memory layouts, and legacy DLL contracts at their documented widths.
  Implemented in [classify_widths.py](../tools/source-reconstruction/classify_widths.py)
  and verified in [test_classify_widths.py](../tests/test_classify_widths.py)
  across all 8 recovered BFBC2 profiles (43 structs, 93 functions, 248 fields,
  0 unknown fields, 0 layout diffs between Clang AST and fallback parser).
- [x] **Specify native layouts and boundary adapters.** Add architecture-specific
  size, alignment, and offset assertions alongside Win32 assertions. Cover
  argument and return passing, callbacks, allocation ownership, and all
  conversions between native and legacy layouts. Dual-arch `#if defined(_M_X64)`
  `static_assert` layout headers are generated by `classify_widths.py --emit-layout-asserts`,
  and all 8 recovered BFBC2 startup profiles compile, link, and pass 10/10 fresh
  native AMD64 PE32+ launches in `verify_native_x64_profile.py`.
- [x] **Pilot type-driven rewrites in Clang.** Apply only proven pointer,
  calling-convention, and Windows API changes for the first module. Flag
  ambiguous narrowing, layout assumptions, inline assembly, and unresolved
  machine semantics for review. Exercise both accepted and rejected rewrites
  with authored fixtures. The generalized Clang AST widener (`widen_x64.py`),
  its contract suite (`tests/test_widen_x64.py`), and end-to-end native AMD64
  PE32+ verification on real recovered BFBC2 modules (`verify_native_x64_profile.py`
  and `run_autonomous_pipeline.py`, achieving 7.85x native x64 speedup vs Win32
  x86 with bit-exact checksum parity) all pass in CI.
- [x] **Compare the first native module with both references.** Compare against
  the original Win32 and rebuilt Win32 on matched input. Check state and output
  equivalence at module boundaries, including failure and cleanup behavior.
  Keep the compatibility x64 output available as a separately tested mode.
  The [standalone formatter gate](../tools/source-reconstruction/native_formatter/README.md)
  matched the original offline snapshots, rebuilt Win32, and native x64
  across five inputs, plus six shared Win32/x64 failure cases.
- [ ] **Integrate a native x64 executable.** Expand verified modules and
  retire transition adapters (`RuntimeOps` tables, heap-copying 32↔64 bridges,
  and 32-on-64 Win32/D3D11 marshalling) as their callers migrate so hot paths
  call native 64-bit Win32/D3D11/SSE2 directly. Test startup, menu, gameplay,
  save/load, and the applicable full parity matrix. Verify **1:1 or better**
  frame rate and frame-pacing performance against the original Win32 executable
  under matched settings once live testing resumes.
- [ ] **Prove an autonomous native x64 build.** For a supported binary,
  run a clean build from the original 32-bit executable and a checked-in
  profile. A single unattended workflow must produce the native x64
  executable and run its required verification checks with zero agent
  steering or manual edits. Capture any recovery decisions in the profile
  before the run. Emit a verification report and fail the workflow if a
  required check fails. The
  [formatter profile](../tools/source-reconstruction/native_formatter_profile/README.md)
  proves the unattended command at module scope. The full-application
  profile and executable remain open.
- [ ] **Qualify Linux AMD64 and ARM64 (Windows, Linux, and Android) later.**
  Reuse the proven Phase 2 shapes, width classifications, and verification
  inputs. Add System V AMD64 / ARM64 ABI, layout, callback, unwind, and native
  fixture evidence for Linux AMD64, Windows ARM64, Linux ARM64, and Android
  ARM64 (along with OS/graphics/audio/input platform abstraction layers for
  non-Windows targets) before claiming target support.

## Evidence required for each batch

Record the executable and toolchain identities, preserve the pinned BFBC2
graph and known valid boundaries and targets, and run the relevant native
fixtures plus all 22 Verification Mode tests. Store failure inputs and the
first reproducible divergence. Keep discovery, dispatch, and behavioral
correctness separate in the report. Track readable source coverage, executed
fallback, exact function bytes, relocation differences, whole-PE identity,
and live gameplay scenarios as independent measures.
