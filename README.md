# Win2Win

New users and continuation agents should start with
[`GOALS.md`](GOALS.md) (formal two-phase mission) and
[`docs/quick-start.md`](docs/quick-start.md) (build, evidence, iteration,
batching, differential-testing, and handoff order of operations).

Win2Win is a two-phase reverse-engineering, source-reconstruction, and native-porting
platform for **PE32/i386 Windows programs** (with *Battlefield: Bad Company 2* as
the first full-scale target):

1. **Phase 1 — 99–100% x86 Source Reconstruction:** Recover readable, buildable
   C++ source with named layouts and behavioral parity, proven **1:1** by a
   playable standalone Win32 x86 executable.
2. **Phase 2 — Automated Native x64 Widening & Port:** Run an automated,
   type-driven Clang/AST widening pipeline over confirmed Phase 1 source to remap
   pointers, registers, calling conventions, and Win32 APIs into **compilable
   native x64 C++ source** and a **playable native x64 executable at 1:1 or
   better performance** (with Windows ARM64 as a later backend).

Win2Win's C++ core (`win2win` CLI + compatibility x64 recompiler/runtime) serves
as the **ground-truth PE/CFG/RTTI analyzer and 3-way differential reference
oracle** (original Win32 vs. rebuilt Win32 vs. compatibility x64). See the
[goal-alignment audit](docs/goal-alignment-audit.md) for the keep/freeze/retire
boundaries and scaling plan, and the
[reconstruction roadmap](docs/reconstruction-roadmap.md) for active milestones.

## 2-Minute Quickstart (No Game Required)

Try Win2Win end-to-end on your machine with **zero copyrighted game files**:

```powershell
# 1. Verify your local toolchain (Python, MSVC x86/x64, Clang/LLVM, CMake, Ninja, Git)
python win2win.py doctor

# 2. Run the self-contained PE32 -> verified x64 C++ -> native AMD64 PE32+ demo (<30s)
python demo/quickstart_demo.py

# 3. Inspect live Phase 1 & Phase 2 campaign status
python win2win.py status
```

`demo/quickstart_demo.py` compiles a tiny open-source 32-bit Win32 PE32 physics +
CRC32 workload (`Machine == 0x014C`), runs the Phase 2 width classifier
(`classify_widths.py`, `0` unknown fields) and Clang AST x64 widener
(`widen_x64.py`), compiles the widened native AMD64 PE32+ executable
(`Machine == 0x8664`), proves **1:1 bit-exact output parity**, and reports the
live x86 vs. x64 speedup.

## What exists now

* **Shared RE & verification foundation:** The BFBC2 and Bink audit pins
  **4,981,133 instruction boundaries** and admits **97,530 of 98,100** reviewed
  function entries (**99.42%**). All 22 Verification Mode tests pass.
* **Phase 1 (Win32 source reconstruction):** All five First-Implementation-Batch
  gates are complete (shared recovery record, named BFBC2 resource object,
  source-level behavioral differential gate, 3-way verification, and Ghidra
  non-leaf pilot), alongside 14,243 byte-verified leaf bodies, verified VC80
  SxS activation (`MSVCR80.dll`), hybrid C-ABI CRT isolation, and the new
  declarative profile runner (`run_profile.py` + `reconstruction_runner.py`)
  advancing the ordered BFBC2 C++ initializer prefix through slot `0x01405b68`.
* **Phase 2 (Native x64 widening pilots):** First native AMD64 module verified
  against both original Win32 snapshots and rebuilt Win32 (`native_formatter`),
  unattended profile-driven native x64 module build (`native_formatter_profile`),
  and Clang AST width/narrowing gates (`verify_native_address_rewrite.py`,
  `audit_recovered_types.py`).
* **Compatibility x64 oracle (`src/`, `src/runtime/`):** Generates CMake/x64
  projects (C++ and opt-in LLVM IR) with checked guest memory, 80-bit x87 /
  SSE2 helpers, and Win32/D3D11/DXGI/USER32/WGL bridges. Earlier private runs
  played both Bink intros, navigated the main menu, and rendered live 3D
  Operation Aurora (`35/100` on the [full-parity audit](docs/roadmap.md)). Under
  the [goal-alignment audit](docs/goal-alignment-audit.md), the compatibility x64
  backend is kept green as the analyzer and 3-way reference oracle rather than
  the final native x64 target. See [current status](docs/status.md) for full
  metrics.

## Build

Use CMake 3.20+, a C++20 compiler, and Git. On Windows, use an x64 Visual Studio
developer shell. Only the decoder is needed for normal builds:

```sh
git submodule update --init --recursive third_party/zydis
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The executable is `build/win2win` on a single-configuration Unix generator,
or `build/Release/win2win.exe` with Visual Studio. Ninja on Windows places it
at `build/win2win.exe`.

Use C++ for Win2Win's compiler, runtime, and tooling that shares its build or
internal libraries. Prefer Rust for standalone tools. Replace Python dependencies
incrementally and preserve existing command and report behavior during migration.
Native builds generate the floating-point helpers with C++.
Use `-DBUILD_TESTING=OFF` for a native build without Python. Install Python 3
to run the full test suite and existing Python tools. Cross-builds without a
target emulator use the Python generator on the build host.

```sh
win2win analyze input.exe pe.json
win2win imports input.exe imports.json
win2win cfg input.exe cfg.json
win2win coverage input.exe coverage.json
win2win lift input.exe slice.cpp --entry 0x00401000
```

`lift` emits **C++ source**, not a replacement game EXE. Link emitted source with
`include/win2win/runtime.hpp` and provide an initialized guest CPU/memory.
The checked examples in `tests/conformance.py` demonstrate this end to end.

To compare an individual PE32 function with Unicorn, specify its guest entry
address and concrete cases. The harness supplies a return address and a stack,
then compares all eight general registers, the return PC, selected x86 flags,
the stack, and mapped PE bytes. Use leaf routines or functions whose callees
can run with the supplied memory and without OS imports.

```powershell
python tests/conformance.py --tool build/win2win.exe --cxx cl --out build/function-check --target input.exe --function-cases cases.json
```

```json
{
  "functions": [{
    "name": "example",
    "entry": "0x00401000",
    "cases": [{
      "name": "two arguments",
      "args": [4, 7],
      "registers": {"ecx": "0x00402000"},
      "memory": [{"address": "0x00402000", "hex": "11000000"}],
      "flag_mask": "0x8d5"
    }]
  }]
}
```

Arguments are 32-bit stack words. Other registers start at zero and the default
flags are `0x202`. A case can set `flags` or narrow the bits checked with
`flag_mask`. The default mask uses defined arithmetic flags and DF. Patches
can initialize PE data or test-stack data outside the call frame. The
`function_differential` CTest case exercises the harness with the optional
`WIN2WIN_CONFORMANCE` test configuration.

Unsupported instructions, imports or indirect transfers are errors, never no-ops.
An unsupported translation does not overwrite the selected output file.
The CLI also refuses to overwrite its input executable.

Run `imports` before generating a project to find missing static PE imports.
The report includes the input SHA-256, host profile, and one row per IAT slot.
Each symbol is marked `function`, `data`, or `missing` using the built runtime's
registry. Registration indicates availability. Dynamic resolutions and application
behavior require runtime evidence.

The `delay_imports` report array identifies delay-load slots and their original
guest thunk addresses. Generated projects admit those thunks and preserve the
on-disk IAT until the guest's linker helper binds a symbol on first use. This
uses the guest DLL and export registry. The MSVC unload helper can restore the
original delay IAT, release its DLL reference, and bind again on a later call.
The guest registry tracks load-time and explicit references, with pinning
available through `GetModuleHandleEx`.

`coverage` reports translation gaps by normalized instruction form with counts,
guest addresses, disassembly and original bytes. The legacy mnemonic totals remain
available for existing consumers. Check the budget and discovery diagnostics before
using the counts to scope implementation work.

Discovery follows image-backed CRT initializer tables passed via immediate
`push` arguments to `MSVCR80.dll!_initterm` or `_initterm_e`, including calls
through an import thunk. The CFG labels candidate edges `crt_initializer_static`.
Runtime dispatch still reads the live table and checks each callback target.

Discovery can follow a constant address in a read-only indirect call or jump
slot. It also recognizes an adjacent `MOV` that loads an executable address
into the register used by an indirect transfer. The CFG records these edges
while generated code reads the live operand at runtime.

The PE32 loader initializes static TLS for the initial guest thread before
dispatching the executable's TLS callback array. Callbacks receive process
attach and normal process detach notifications in table order. Forced process
termination skips detach. The runtime checks each live callback target against
guest execution permissions and the generated dispatcher.

## Generate a native project

```sh
win2win project input.exe generated/project
cmake -S generated/project -B generated/project/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DWIN2WIN_SOURCE=/absolute/path/to/Win2Win
cmake --build generated/project/build --parallel 2
```

Run `recompiled_program` (or `.exe` on Windows) with the original `input.exe`
and `--root /path/to/data`. The SHA-256 must match. Writes are disabled unless
`--allow-write` is explicitly supplied. `--report report.json` preserves the
actual stop/failure, and `--budget N` bounds execution. `--wait-budget-ms N`
sets the per-call wait budget for synchronization and sleep APIs, with a default
of 1000 ms. A longer guest wait stops with a budget fault if it reaches that
limit. No interpreter fallback
is used. Unsupported imports/instructions stop, rather than returning dummy success.

To lift a PE32 helper DLL with the executable, add `--module helper.dll`
to project generation and pass the same original DLL to the generated
runner as `--module helper.dll`. Repeat the flag for each dependency.
The manifest records each input's SHA-256 and guest image base.
The runner checks every input before starting guest execution.
When a traced destination is inside a DLL, pass its RVA plus that DLL's
manifest image base to `--seed`. Discovery adds it to the matching image.

Run reports also summarize named and ordinal export requests made through
`GetProcAddress` and `wglGetProcAddress`. A resolved symbol means the lookup
returned a bridge. Invocation and behavioral verification have separate evidence.
After 256 distinct lookup outcomes, the report counts omitted requests while
continuing to update previously recorded entries.

With `--progress-every N`, long runs emit a progress record to stderr after
every N guest instructions. Each record includes the guest thread, the last
executed address, and the remaining budget.

Repeat `--first-hit ADDRESS` to watch 32-bit guest addresses. Supply a function
entry or an instruction address from a symbol map or trace. The first
successful execution at each address emits a JSON record to stderr with its
guest thread, instruction ordinal, and destination. The process report
retains the first hits in execution order and lists any requested addresses
the run did not execute.


Use `--diagnostics-ms 2000` to emit live JSON snapshots while the runner
executes, including during host waits. Each event records the active APIs and
which calls have parked their guest worker. Snapshots also include the latest
indirect branch per guest thread and recent wait and traced API lifecycle
events. Diagnostics are bounded and the final process report retains a
snapshot.

Repeat `--first-hit ADDRESS` alongside diagnostics to divide wall time, host
process CPU time, guest instructions, and API calls at those addresses.
Use identical inputs and first-hit addresses when comparing builds.

```powershell
recompiled_program.exe input.exe --diagnostics-ms 2000 --first-hit 0x00401000 --report run.json 2> runtime.jsonl
```


For a hot guest address already verified against the original, repeat
`--hot-block ADDRESS` during project generation. Build the generated project as
usual and run it with `--run-hot-blocks`.

```powershell
win2win project input.exe generated --hot-block 0x00401000
generated/build/recompiled_program.exe input.exe --run-hot-blocks
```

The generator groups up to 16 admitted straight-line instructions at each
address. Each instruction retains its byte guard and budget charge. The
runner preserves exact progress, first-hit and fault boundaries and uses
single stepping while other guest threads can run or I/O is pending. The
`hot_blocks` report lists the executed groups and the instructions they
covered. Running the same executable with its ordinary arguments provides
the single-step baseline.



`api_dispatch_totals` counts API dispatch attempts and normal returns for the
entire run. The recent transfer window keeps arguments and results for the last
32 entries. A handler can return an API-level failure code and still count as
completed.

Supply a full guest command line with `--command-line` to exercise the narrow
MSVCR80 startup bridge. Its arguments and initial guest environment use
NUL-terminated strings and arrays of 32-bit guest pointers. The startup bridge
captures the guest environment on first use and supports literal wildcards
when wildcard expansion is disabled.

The event bridge supports manual- and auto-reset events, named aliases within a
guest process, and bounded waits. Multi-object waits accept up to 64
event, mutex and semaphore handles. The Ex variant supports non-alertable waits. Windows runs use
unnamed native events under the guest's handle table. Cross-process named events
and explicit event security attributes are outside this bridge's scope.

Named semaphores use the same guest-local namespace. The runtime validates the
wait and release access rights of each guest handle. Windows runs back the
guest object with an unnamed native semaphore.

Critical sections support recursive acquisition and nonblocking try-enter in
the current single-thread guest. Spin counts are zero in that profile.

`GetSystemInfo` returns a PE32 system record for the virtual x86 processor.
Affinity queries and setters use one guest processor and affect only guest
pseudo-handles.

For a private integration, first apply a SHA-bound observed seed profile:

```sh
python tools/create_project.py --tool build/win2win --exe local/target/program.exe --profile local/target/runtime.json --out generated/target
```

For repeated local development, `tools/dev_loop.py` regenerates into a staging
directory, copies only content changes into the live generated project, builds
with CMake, runs the native program, and prints a bounded stop summary. Unchanged
generated pages retain their timestamps, so Ninja does not rebuild them.

```sh
python tools/dev_loop.py --tool build/win2win --exe local/target/program.exe \
  --profile local/target/runtime.json --project local/generated/program \
  --build local/generated/program-build --root local/target/data \
  --report local/target/latest-run.json
```

Supply the original assets locally. Do not commit generated game source, images,
or data. A generated project is a development tool, not a redistributable game.

Tracer adapters can emit the tool-neutral `win2win.local-trace.v1` format
documented in `docs/local-trace-schema.md`. Convert it to a verified runtime
profile with `tools/compile_trace_profile.py`; the compiler checks the exact
executable and every module that contributed an observed target by SHA-256.

To build a single prioritized blocker checklist across one or more target
executables (missing static/delay imports grouped by DLL, unsupported x86
instruction forms, and dynamic `GetProcAddress` lookups from traces or run
reports), run `tools/index_gaps.py`:

```sh
python tools/index_gaps.py --tool build/win2win --exe local/target/program.exe \
  --module local/target/helper.dll --out-md local/target/blockers.md \
  --out-json local/target/blockers.json
```

To prioritize guest functions, `tools/build_function_index.py` merges CFG
candidates, coverage blockers, and observed trace targets into the deterministic
artifact documented in `docs/function-index.md`. Its status field distinguishes
candidate discovery from instruction admission instead of reporting a misleading
single “ported” percentage.

For project-scale evidence management, the optional read-only ReAgent adapter
can import that function index plus matching CFG reports, export SHA-bound
per-function packets, assign conflict-aware agent batches, and attach bounded
function differential cases. See `docs/reagent-integration.md`. ReAgent is the
control plane; Win2Win remains the lifter and runtime.

The standalone Rust seed-batch tool validates candidate entries against isolated
CFG and coverage evidence, then writes a separate proposed runtime profile.
See [batch seed validation](docs/seed-batches.md).

## Test translated code

Unicorn is a separate optional test dependency, not part of the product runtime:

```sh
python -m pip install unicorn==2.1.2
cmake -S . -B build -DWIN2WIN_CONFORMANCE=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

On Windows, the MSVCR80 fixture tests reuse their Ninja build directories.
Each run rebuilds and executes the original PE32, regenerates its translation
with the current lifter, and compares fresh native and translated output.
Ninja recompiles changed generated code and runtime dependencies as needed.

The optional integer conformance suite compiles 230 author-created x86 fixtures into a
native x64 library and checks 256 states per fixture against Unicorn, including
registers, EIP, defined status flags, and the complete 64 KiB test stack. The main
Windows CI gate runs the default CLI and runtime suite with MSVC. Linux hardware-oracle
coverage remains available as an explicit conformance run rather than blocking the
native Windows product gate.
The hardware runner returns **77 (unsupported)**, not success, when the kernel
cannot execute ELF32. It does not accept game binaries.

## Private target integration

Keep the user-owned executable under ignored `local/`, never in Git. The contract
is tied to one exact SHA-256, so addresses cannot silently apply to another build:

```sh
python tools/validate_target.py --tool build/win2win --exe local/target/program.exe --contract local/target/contract.json --out build/target --conformance
```

Use the appropriate Windows executable path and `--cxx cl` in a developer shell.
The real-input floating-point corpus can also be reproduced locally on Linux from a build configured with WIN2WIN_CONFORMANCE=ON.

```sh
python tests/floating.py --tool build/win2win --native-lib build/libwin2win_native.a --core-lib build/libwin2win_core.a --target local/target/program.exe --contract local/target/contract.json --out local/target-fp --vectors 384
```

This selects bounded original x87 sequences, not entire game functions. Generated
game-derived source, manifests and test images remain under ignored `build/` or
`local/`. No game files are needed by CI. Private-target startup and real-input FP
results are local observations; Windows CI compares synthetic programs and fixtures.

## Reference repositories

The Zydis submodule pins the decoder used by the CLI. Native floating-point
helpers are generated from Win2Win-owned scripts at build time. Other open-source
projects may be checked out under ignored `research/` for local analysis and
cross-comparison; they are not product dependencies. The local helper can fetch
selected references on demand:

```sh
python tools/references.py xboxrecomp recomp-kit remill
python tools/references.py --all
```

`--all` includes large repositories. Exact commits and roles are documented;
no updater follows a moving branch silently. See `NOTICE.md` before copying or
linking upstream code. The main repository contains no proprietary game binary,
asset archive, PDB or game-derived generated source.

## License

Win2Win is **dual-licensed**:

- **Open Source:** [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) — free for public, personal, academic, and open-source preservation use.
- **Commercial / Enterprise:** [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md) — paid commercial licensing is available for organizations using Win2Win in proprietary pipelines, closed-source products/ports, or hosted SaaS offerings without AGPL-3.0 obligations.
