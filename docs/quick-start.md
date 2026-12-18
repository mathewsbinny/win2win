# Win2Win quick start and continuation workflow

This is the shortest safe path for a human or coding agent to start Win2Win,
verify clean-room compliance, run the zero-game quickstart demo, or continue a
target reconstruction campaign.

## 0. Fast Start (Unified CLI & Zero-Game Demo)

Before building the C++ analyzer or working on a local target, verify your
environment and run the built-in PE32 → native AMD64 quickstart demo:

```powershell
# 1. Check local toolchain (Python, MSVC x86/x64, Clang/LLVM, CMake, Ninja, Git)
python -B win2win.py doctor

# 2. Audit clean-room compliance (must report 0 flagged files)
python -B win2win.py cleanroom audit

# 3. Run the 2-minute zero-game-required PE32 -> native AMD64 PE32+ demo
python -B demo/quickstart_demo.py

# 4. Inspect live reconstruction coverage and status
python -B win2win.py status
```

To materialize target-specific profiles locally from your own legally owned PE32
executable, see [`tools/source-reconstruction/profiles/README.md`](../tools/source-reconstruction/profiles/README.md)
and [`tools/source-reconstruction/README.md`](../tools/source-reconstruction/README.md).

## Read this first

Win2Win combines a static PE32/i386 analyzer & compatibility x64 oracle (`src/`,
`src/runtime/`) with the Phase 1/Phase 2 source reconstruction and native x64
widening toolchain ([`tools/source-reconstruction/README.md`](../tools/source-reconstruction/README.md)).

Before changing code, read:

1. [Project goals](../GOALS.md) — formal two-phase mission and exit gates.
2. [Current status](status.md) — verified Phase 1, Phase 2, and analyzer milestones.
3. [Reconstruction roadmap](reconstruction-roadmap.md) — active Phase 1/2 tasks.
4. [Security & AV/EDR guide](security-and-av.md) — drop-in proxy loader, code signing, and sandboxing.
5. [Runtime scope](runtime-scope.md) — compatibility oracle limits.
6. [Function index](function-index.md), [seed batches](seed-batches.md), and [scenario coverage ledger](scenario-ledger.md) — analyzer evidence workflow.

The [BFBC2 parity roadmap](roadmap.md) tracks gameplay acceptance checks. Use
corresponding runtime evidence when reporting game frames, audio, input, or
playability.

## 1. Build and test the tool

Requirements: CMake 3.20+, Python 3, Git, a C++20 compiler, and the pinned Zydis
submodule. On Windows, use an x64 Visual Studio developer shell.

```sh
git submodule update --init --recursive third_party/zydis
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Executable locations:

- Visual Studio: `build/Release/win2win.exe`
- Ninja on Windows: `build/win2win.exe`
- single-configuration Unix: `build/win2win`

Run the smallest relevant tests after each change. Run the full build and CTest
suite before a checkpoint or handoff. A platform-dependent unrelated legacy test
failure must be reported precisely; it is not permission to call the suite green.

Use `ctest --test-dir build -C Release -L '^verification$' --output-on-failure`
to run the default acceptance suite explicitly. Win32 source reconstruction
has an additional CI check that builds the authored PE matching and replay
checkpoint fixtures from an MSVC x86 shell. Use
`tools/source-reconstruction/requirements-verification.txt` for its Python
dependencies.

### Run with sanitizers

Configure a separate build with the project sanitizer switch.

```sh
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DWIN2WIN_SANITIZERS=ON
cmake --build build-asan --config RelWithDebInfo
ctest --test-dir build-asan -C RelWithDebInfo -L '^verification$' --output-on-failure
```

Use an x64 Visual Studio developer shell for the Windows build so the
AddressSanitizer runtime is on the path. MSVC builds enable AddressSanitizer.
GCC and Clang outside MSVC mode enable AddressSanitizer and UBSan.

## 2. Inspect a target without mutating it

Keep user-owned executables and assets under ignored/private storage. Record the
exact SHA-256 before mixing any profile, trace, CFG, or generated output.

```sh
win2win analyze input.exe pe.json
win2win imports input.exe imports.json
win2win cfg input.exe cfg.json --max-instructions 1000000
win2win coverage input.exe coverage.json --max-instructions 1000000
```

For helper DLLs, repeat `--module helper.dll`. Never rebase an observed ASLR
address by hand; store module + RVA and let the trace/profile compiler use the
PE preferred base and SHA-bound module identity.

### Trace an indirect call or jump

The explainer walks backwards from a near indirect transfer in the primary
PE32 image. It reports each explored CFG path, including branches, the
instructions that supplied the method pointer, vtable and receiver, and the
first point where the tracked value could not be established. Reuse the seed
file and discovery flags from the candidate build. The site list selects report
rows and does not seed the CFG.

```sh
win2win explain-indirect input.exe --site 0x00401095
win2win explain-indirect input.exe indirect.json --site-file sites.txt --summary \
  --seed-file seeds.txt --discover-data-tables --discover-rtti --discover-prologues
```

Use one preferred image VA per line in the site file. Repeat `--site` to select
individual sites. With `--summary`, the report counts distinct sites per stopping
reason. One site can have several reasons across its paths. Omitting
`--summary` includes the path details. Counts include budget and path-limit stops.

Paths are bounded and can include infeasible CFG branches. The report shows
the selected instruction's byte range and a discovery path with typed edges.
If a bounded switch trial encounters an overlap, the report includes the two
byte ranges, the trial's case path, and the incumbent's discovery path.
The graph uses the same admission checks with or without the report.

The explainer follows register copies, stack stores and reloads, and constant
stack adjustments. A bounded summary of a straight-line direct callee records
literal returns, absolute pointer loads, modified registers, stack cleanup, and
receiver-relative stores. When all modeled normal paths through a bounded
forward-branching callee return the same EAX literal, the report shows that
literal and the normal return sites. The analysis gives nested calls an
unknown EAX value until a later definition establishes it. The returned
literal identifies the receiver's vtable field without proving the field's
current value or the object's lifetime. A local receiver publication and reload can connect
the dispatch to a constructor's vtable install. Alternate ingress, unknown
aliases, and calls outside the summary stop the analysis. Candidate vtables
carry `proven: false` and leave runtime dispatch checks enabled. A recognized
`TlsGetValue` wrapper reports the TLS index's storage address and the
import instruction. The value depends on the same thread's reaching writes.

Use `--deep` when an instruction, path, or callee-summary limit stops the
analysis. For explanations, this raises the bounds on the backward search
and the callee return analysis. A resolved import continuation can establish
that an x86 nonvolatile register survives a normal return. The report can
then continue to an earlier definition. Keep tracking memory writes
separately, since a buffer operation can overwrite a saved register slot
through an alias.

For a vtable that changes during teardown, replay both receiver states with
the original instructions and record the selected slot and target. Record
whether the replay supplied the order of teardown and reentry. A fixture
with that ordering establishes the dispatch result under those conditions.
An archived source-to-target match establishes what ran in that trace.
Promoting a target requires accounting for competing writes and unresolved
calls along the incoming paths. Keep checked dispatch where that proof is
open.


Use `--indirect-observations observations.tsv` to join pre-verified archive
evidence. The UTF-8 tab-delimited header has two fields,
`win2win.indirect-observations.v1` and the lowercase SHA-256 of the input PE.
Each subsequent row has five fields in order: source VA, target VA, lowercase
trace SHA-256, decimal sequence number, and trace name. The explainer verifies
the image binding and reports the supplied trace identity and record number.
It counts observed sites per stopping reason and checks recorded targets
against locally identified candidates. Verify trace identities and sequence
numbers against the archived traces when producing the TSV.

Observation accounting is deliberately separate from static recovery. Each
reported site includes an `observation_assessment` with its record count,
distinct target count, and disposition. A singleton target with no exhaustive
local proof is `observed_singleton_unproved`; it is evidence for prioritization,
not a graph edge. `local_candidate_confirmed` means the local candidates cover
the archived target set, while `local_candidate_conflict` exposes a recorded
target outside that set. Summary reports include counts and address lists for
unproved singletons and conflicts so large batches can be dispositioned without
silently promoting trace consensus to a closed-world target claim.

### Verify a full pinned graph

```sh
win2win graph-export input.exe fresh-graph --seed-file seeds.txt \
  --discover-data-tables --discover-rtti --discover-prologues \
  --max-instructions 6500000 --module helper.dll
python tools/verify_graph_export.py graph-pins.json fresh-graph
```

Use the original seed list, discovery flags, instruction budget, and module list.
Graph export analyzes PE files offline and writes to a new directory. It rejects
missing explicit seeds and budget exhaustion before writing the streams.
The manifest records each analyzed image hash and base, the discovery options,
diagnostics, and edge kinds outside the legacy pinned format.

The pin file contains a `directory` and a `sha256` object keyed by
`pcs.u32le`, `edges.u32le`, and `switches.u32le`. Relative directories
resolve from the pin file. The verifier emits JSON with exact added and removed
record counts and sample addresses on a mismatch. When the archived directory
contains a graph export manifest, it also checks image and discovery provenance.
Exit code 3 indicates a graph or manifest mismatch. The graph verifies static
discovery, including recovered targets. Dispatch and functional behavior use
separate checks.

### Diagnose a rejected trial

Export the accepted graph and an isolated trial with the same discovery
options. Add only the candidate entry to the trial seed list. Run the indirect
batch verifier with those same seeds, then analyze its report.

```sh
python tools/source-reconstruction/audit_trial_frontier.py \
  --image input.exe --pins graph-pins.json --accepted accepted-graph \
  --trial trial-graph --gate rejected-trial.json --entry 0x401000
```

The diagnostic walks new boundaries, stopping at the accepted graph. It
propagates known carry, zero, and overflow flags through supported
instructions and merges conflicting facts at joins. It starts with unknown
flags at graph roots and candidates from `ingress.u32le` and at other
recorded outside predecessors. Calls and assumed continuations clear flag
facts. The report lists contradictory branch records, residual unliftable
instructions with paths, and trial instructions that overlap lost pinned
boundaries. It also records incoming edges to the competing instructions
and accepted edges from retained predecessors. The diagnostic leaves the graph and gate result intact.
Use `--continuation CALL_VA:RESUME_VA` to check which remaining blockers
depend on a recorded call continuation. The report gives the original
return-slot writes in the callee's linear push/pop prefix and lists direct
`push immediate; ret` transfers with a unique recorded predecessor. The
hypothetical omission is reported separately from the accepted graph and
does not prove that a callee cannot return to that address.
The report attributes residual blockers to recorded ingress addresses and
groups ingresses that reach the same blocker set. Current graph exports
record each ingress's origin, including roots, function candidates, and
discovery references. Edges from outside the trial region are listed
separately, with the source's accepted boundary status. These paths remain
static evidence for review.
The report lists trial-only linear-prologue guesses with no recorded incoming
flow as candidates for a separate `--defer-prologue-file` trial. It does not
defer those guesses itself.

### Verify an indirect recovery batch

```sh
win2win verify-indirect-batch input.exe indirect-batch.json \
  --seed-file seeds.txt --defer-prologue-file overlapping-guesses.txt \
  --protected-pc-file archived-pcs.txt --discover-data-tables --discover-rtti
```

Each input list takes one preferred VA per line. The command builds its baseline
and trial sequentially with the same image and flags. Use
`--defer-prologue-file` to try bounded switches before selected linear-prologue
guesses in the primary image. Use `--trial-seed-file` to add entry evidence to
the trial. Optional `--indirect-observations` marks archived source and target
addresses as protected in addition to `--protected-pc-file`. Pass `--module`
to include supplied helper images in both graphs.

Add `--isolate-trial-seeds` to test each new address in `--trial-seed-file`
against one shared baseline. The JSON report includes each root and its
individual gate result. The command exits with status 3 if any trial fails.
Verify accepted roots together before using them in a generated project.

Use `--baseline-graph directory` with an existing graph export to check
the recreated baseline against all six archived files before any trial.
Add `--baseline-only` to stop after that comparison. The graph's export
settings and image inputs must match the baseline being verified.

Use `--audit-flag-branches` to report constant carry or overflow witnesses
in newly reached code. It also reports repeated or complementary conditions
when the sole recorded incoming edge comes directly from a flag branch.
The projection keeps targets reachable through other recorded ingress.
The report lists unsupported PCs that lose reachability in this projection.
For the first 64 unsupported sites that remain reachable, it records one
shortest path from a recorded entry, including up to 128 control transfers
nearest the site. Other paths can also reach the same site.
The gate still uses the full trial graph and its ordinary checks.

The verifier checks direct and indirect edges, existing switch pairs, explicit
roots, diagnostics, and translation of newly admitted instructions.
For a report-only isolation trial, `--exclude-new-prologue-file` skips
specified addresses only when the linear prologue scan tries them. It rejects
existing baseline boundaries, protected PCs, and explicit trial roots.
Ordinary discovery can still admit a listed address, and the report records
whether the guess was skipped and whether the address was admitted.
The option is available only in the verifier. By default, the verifier permits
retirement only when an overlapping new instruction displaces a boundary
reachable solely through a linear-prologue guess and the boundary has no
independent or protected evidence. It returns 3 when the trial fails the gate.
Use the verifier's `--preserve-baseline-layout` option to reserve every byte of
each decoded baseline instruction, including supplied modules. The trial
reports worklist decodes that hit reserved spans along with their incoming
trial edges and the protected instruction's incoming baseline edges. It also
records whether either address was a root. Any lost baseline instruction fails
the gate. A blocked target still needs evidence
for admission. This option requires a complete baseline scan and is available
only in the verifier.

The JSON distinguishes previously open sites that resolved, newly open sites,
retired artifacts, and each unliftable new instruction's address, bytes, and
decoded text. The `lost_edge_details` array identifies each missing edge
and shows up to 32 new trial edges at the same source. The
`superseded_prologue_sites` array records unchanged instruction boundaries
whose prologue guesses were replaced by direct control flow from an explicit
trial root. The command keeps both graph trials in memory only as needed and
writes the audit report. Run the relevant [function replay fixtures](../tools/function-replay/README.md)
before promoting a batch.

Pass the same batch options to `win2win project` to generate from the verified
trial. Win2Win compares both graphs before it creates or refreshes the
project and uses the accepted trial directly for code generation. A rejected
trial returns 3 and prints its JSON report on stderr. An existing project
stays intact.

#### BFBC2 offline seed additions

For the audited `BFBC2Game.exe` with SHA-256
`c603f686b2ea9cc7ec84e8548fddf3b2e8e0be5a62f3f4860148e543906b0162`,
the verified additions to the pinned game seed list are:

```text
0x012b1b20
0x012bf030
```

Pass these addresses with `--trial-seed-file` alongside the pinned baseline
`--seed-file`, `--discover-data-tables`, `--discover-rtti`,
`--discover-prologues`, and `--max-instructions 6500000`. The recorded
game-only comparison added 53 instruction boundaries and preserved all
existing edges, switch pairs, boundaries, and roots, with zero newly open
indirect sites. Revalidate against your own baseline before adding the seeds.
Reproducing the recorded comparison requires the original baseline seed list.

## 3. Choose the output mode

Use a single slice for instruction/codegen work:

```sh
win2win lift input.exe slice.cpp --entry 0x00401000
```

Use a generated project for a runnable target route:

```sh
win2win project input.exe generated/project \
  --max-instructions 1000000 \
  --seed 0x00401000
# For large seed lists (hundreds/thousands of seeds), pass --seed-file seeds.txt
cmake -S generated/project -B generated/build
cmake --build generated/build --config Release
```

`lift` emits C++ source, not a replacement executable. Generated code still
needs Win2Win's runtime, initialized guest memory/CPU state, imports, and target
data. Treat generated target-derived source and executables as private artifacts.

Windows builds include the following optional modules by default:

| Module | CMake option to disable it |
| --- | --- |
| WinHTTP | `-DWIN2WIN_RUNTIME_WINHTTP=OFF` |
| IP Helper | `-DWIN2WIN_RUNTIME_IPHELPER=OFF` |
| NetBIOS | `-DWIN2WIN_RUNTIME_NETBIOS=OFF` |
| WaveAudio | `-DWIN2WIN_RUNTIME_WAVEAUDIO=OFF` |
| DirectInput 8 | `-DWIN2WIN_RUNTIME_DIRECTINPUT8=OFF` |
| DirectSound | `-DWIN2WIN_RUNTIME_DIRECTSOUND=OFF` |

The options apply to both the Win2Win checkout and generated projects.
WaveAudio controls waveform input and output. WinMM timing functions
remain available. Use an `imports` report from a Win2Win build with the
same options to check the guest's imports against that configuration.

Build the `win2win` target for a CLI-only build. The default Windows
configuration uses the bundled import catalog, so this target builds without
the guest runtime. If you disable an optional module, a native build generates
a catalog from that runtime configuration. Set
`-DWIN2WIN_USE_BUNDLED_IMPORT_CATALOG=OFF` to generate the full Windows catalog
under `import-catalog/<configuration>/` in the build directory.

An explicit `-DWIN2WIN_PREBUILT_IMPORT_CATALOG=<path>/import_catalog_entries.inc`
takes precedence. Reuse only a catalog generated by the same source revision,
target platform, and runtime-module settings. The
`win2win_verify_import_catalog` target compares the selected catalog byte for
byte against the runtime registry when the generator can run. After changing
Windows registrations, build `win2win_import_catalog_generator` with all six
optional modules enabled and run it with `src/import_catalog/windows-x64.inc`
as the output path.

For projects generated with `--function-lift --fast-codegen`, repeat
`--fast-x87-entry <VA>` for function entries that passed differential checks.
The option accelerates reachable instructions within each selected function group.
Other sites use exact x87. The whole-project `--fast-x87` option is separate.

Add `--experimental-fast-x87-register-groups` to either fast-x87
configuration with `--function-lift --fast-codegen` to try grouping two
to four adjacent FCHS, FABS, or FXCH operations. The group shares code,
budget, and x87 state checks. Unsupported state and short slices use the
ordinary instruction cases, including entry at each interior address.
The manifest reports the number of emitted groups.

Generated runner projects default to a runtime-only core library. It
includes PE loading, instruction decoding, and execution support. Existing
generated projects can select the same build with
`-DWIN2WIN_RUNTIME_ONLY_CORE=ON`.

Generated projects include a `windows-clang` preset for a Release build
with Ninja, clang-cl and LLD. Run this from an x64 Visual Studio developer
shell with these tools on PATH and CMake 3.29 or newer. The preset uses
its own `build-clang` directory so an existing MSVC build can be reused
for a matched comparison.

```powershell
cmake --preset windows-clang -DWIN2WIN_SOURCE=C:/path/to/win2win
cmake --build --preset windows-clang --parallel
```

For a production build, `windows-clang-release` selects
`WIN2WIN_TRACK_DEFINED_FLAGS=OFF` in its own `build-clang-release` directory.
Guest EFLAGS still follow the instruction semantics. Use `windows-clang`
when collecting differential status-flag evidence.

```powershell
cmake --preset windows-clang-release -DWIN2WIN_SOURCE=C:/path/to/win2win
cmake --build --preset windows-clang-release --parallel
```

To compare MSVC and clang-cl on an existing unsharded generated C++ project,
run the warm measurement tool from an x64 Visual Studio developer shell with
both toolchains and Ninja available.

```powershell
python -B tools/measure_warm_compilers.py --project path/to/generated --win2win-source . --out path/to/new-scratch --jobs 4
```

The tool creates fresh builds and alternates the same generated-object
rebuild and relink across them. Its report records each timing and linked
size, along with the common source hashes, unity group membership, and
cached runtime and precompiled-header hashes. Use `--comparison clang-o2`
or `--comparison clang-os` to compare Clang's usual mode with exact LLVM
`-O2` or the generated size option. Each build warms its matching
precompiled header before the timed runs.

For a project emitted with `--experimental-llvm-register-runs`, use
`--comparison clang-llvm` to compare Clang/LLD with the generated LLVM lane
off and on. Both builds use the same project and C++ optimization flags.
The LLVM build checks and rebuilds one object per emitted IR module in
addition to the generated C++ objects. The receipt counts both sets and
records the executable size after each rebuild.

To qualify both linked runners on an authored fixture, pass the PE32 used to
generate the project. The image hash must match the project manifest. Pass
extra runner arguments individually.

```powershell
python -B tools/measure_warm_compilers.py --project path/to/generated --win2win-source . --out path/to/new-scratch --fixture path/to/fixture.exe --fixture-arg=--budget --fixture-arg=10000
```

The fixture runs after timing in separate temporary run roots. Both runners
must exit successfully with identical guest stdout and runtime work counters,
a matching instruction map, and zero interpreter fallback. For a fixture
that writes a guest file, pass `--fixture-output result.bin` to enable writes
and compare that file. The qualification receipt records commands and
fingerprints, with raw stdout, stderr, and runtime reports retained per run.

For an independent register-state experiment, configure a fast function-lift
build with `-DWIN2WIN_LOCAL_FAST_CPU=ON`. This isolates the generated
function's integer state from guest memory pointers and synchronizes it on
return or fault. The option defaults to off. The default C++ path can already
keep guest arithmetic values in host registers. Measure before enabling the
function-local copy on another workload.

From an x64 Visual Studio developer shell, run the native comparison with
Ninja, clang-cl, LLD, and llvm-objdump available.

```powershell
python tools/measure_fast_cpu_residency.py --tool path/to/win2win.exe --clang-cl path/to/clang-cl.exe --objdump path/to/llvm-objdump.exe --out path/to/new-probe-output
```

The probe builds the same generated C++ with the option off and on under both
software and hardware memory-fault handling. Pass `--no-track-defined-flags`
to measure the release flag configuration. The report includes the exact
input and snapshot hashes, generated and linked byte counts, entry-slice
disassembly, and repeated timings for the fixture.

Add `--experimental-llvm-register-runs` to a project generation command
with `--function-lift --fast-codegen` to test direct LLVM output on
guarded runs of supported register instructions and compare branches. The
LLVM path supports byte, word, and dword register operands, including carry
chains, register-only address calculations, immediate shifts, and SSE
register moves. It can take
either branch when both paths overwrite the comparison flags within the
same slice. Build the project with the `windows-clang` preset. Set
`-DWIN2WIN_LLVM_REGISTER_RUNS=OFF` at configure time to build the same
project using C++ throughout. Other instructions and interrupted runs use
the generated C++ path.

Add `--experimental-llvm-exact-aliases` alongside
`--experimental-llvm-register-runs` to share identical definitions within
each emitted LLVM shard. Win2Win preserves guest instruction addresses,
dispatch, and public LLVM names. The project manifest reports the number
of aliases in `llvm_register_runs.exact_body_aliases`. Aliases share a
native address, so a host profiler can attribute identical bodies to the
first symbol emitted in that shard.

Add `--experimental-shared-retirement-tails` with
`--function-lift --fast-codegen` to share the final retirement bookkeeping
between a successful sequential group and its last ordinary instruction.
An independent entry still checks and executes that instruction. Group
success reaches the common tail after the group has checked its budget and
run its effects.

Fast function lifting can omit flag updates across a local branch when every
path through the guarded region overwrites those flags before any read.
The proof follows a bounded number of intervening instructions and
conditional branches whose predicates read only flags the producer preserves.
A short slice or stale code proof uses the normal path and preserves the
flags observable at that stop. The project manifest counts the emitted
proofs in `cross_block_flag_groups`.

With `--incremental-layout`, LLVM runs from unnamed functions are grouped
in `.ll` files by 128 KiB guest address ranges. Recovered source groups
use their own modules. Ninja can compile the modules in parallel and
reuse unchanged LLVM objects after `--refresh-project`. C++ declarations
remain local to each generated source group.

LLVM-enabled exports write `llvm-backend-coverage.json`. It counts unique
admitted sites by mnemonic across emitted LLVM, C++-only and unsupported
instructions, and gives the first C++-only guest PC for each mnemonic. The
LLVM counts reflect the selected project and backend options. They measure
static emission, while runtime dispatch and behavior require separate checks.

Compare two LLVM-enabled exports of the same image and instruction map
with `tools/compare_llvm_coverage.py`. It checks dispatcher identity and
reports mnemonic counts, LLVM group totals, changed files and emitted
byte differences. Add `--llvm-coverage-pcs` to both project exports to
write `llvm-sites.u32le`, a sorted list of unique guest virtual addresses
as little-endian 32-bit words. The comparison validates both lists
against their coverage counts and digests and reports exact added and
removed LLVM addresses. It can also compare older exports that both
omit the list.

```powershell
python -B tools/compare_llvm_coverage.py --baseline path/to/base --candidate path/to/next --out path/to/llvm-comparison.json
```

Add `--experimental-llvm-memory-moves` to test flat-memory `MOV` with 8-,
16-, or 32-bit operands, flat-memory `MOVSX` and `MOVZX` loads, and
flat-memory `MOVSS` loads and stores in the same LLVM build. The bridge uses the
runtime's normal guest-memory checks and returns fault status to the C++
dispatcher before it advances the guest PC or retires the instruction. In
clang-cl hardware-fault builds, the scalar integer C++ fallback also uses
a checked bridge.

Flat aligned 128-bit `MOVAPS`, `MOVAPD`, and `MOVDQA` memory operations use
individual LLVM instruction cases. These check SSE alignment before access
permissions and publish all 128 XMM bits only after a successful load.
The manifest counts them under `packed_sse_memory_moves`.

With LLVM memory moves enabled, add
`--experimental-llvm-packed-memory-runs` to group eligible flat
`MOVAPS`, `MOVUPS`, `MOVDQA`, and `MOVDQU` within a basic block. The
existing checked bridges load into a local vector and commit the
destination only after success. A store ends the group so the next
instruction checks the code epoch. The manifest reports group count
under `packed_sse_memory_groups` and the included packed moves under
`packed_sse_memory_group_sites`.

Memory moves and supported register operations can share one guarded LLVM
run. A fault publishes the completed prefix, including its register and
flag updates, and refunds budget for instructions that did not run. The
slice returns that status through chained calls and the dispatcher rethrows
the original fault after the retired state has been published. Runs end at a store so the next instruction checks any changed
executable bytes. Flat memory reads used by integer arithmetic and
comparisons can run on their own or join these groups. A failed read
leaves the faulting instruction's destination and flags untouched. The manifest counts these sites under
`scalar_memory_alu`. A flat non-atomic scalar memory update can run
on its own or end a group after a verified prefix. Read and write faults
identify the same guest instruction. The instruction commits its flags
after the store succeeds. The manifest counts these updates under
`scalar_memory_alu_writes`.
Register and immediate pushes and register pops use
the checked stack-memory bridge. A fault leaves ESP at its pre-instruction
value. Add `--experimental-llvm-terminal-returns` with the LLVM memory moves
option to complete a checked 32-bit near return at the end of an existing
LLVM memory run. The manifest records these sites under `terminal_returns`.
Add `--experimental-llvm-terminal-calls` to emit a checked 32-bit
relative near call on its own or at the end of a group. Win2Win pushes the guest return address before
publishing ESP or chaining into the callee. Calls that need a transfer
observer use their original instruction case. The manifest counts the
LLVM calls under `terminal_calls`.
Add `--experimental-llvm-terminal-jcc` with the same memory moves option to
select the next guest PC for any EFLAGS-only conditional jump after a
checked load or at the end of a longer LLVM memory run. Signed comparisons
use SF XOR OF. The manifest counts these branches under `terminal_jcc`.
Add `--experimental-llvm-terminal-register-jcc` with LLVM register runs to
end an eligible group with register-only `CMP`, `TEST`, `SUB`, or `DEC`
followed by an EFLAGS-based jump. `DEC` preserves carry. LLVM commits
the guest flags and returns the branch
decision. The generated wrapper publishes the guest target and retains
the ordinary entry and short-budget paths. The manifest counts these
branches under `terminal_register_jcc`.
Add `--experimental-llvm-shared-terminal-flags` with register terminal Jcc
to factor repeated `CMP` and `TEST` flag calculations into helper IR
within each shard where it reduces emitted text. The linked native
fixtures inline the helpers and preserve flag writes and branch decisions.
Add `--experimental-llvm-terminal-jumps` to finish a checked memory run
with a 32-bit relative near or short jump. The generated C++ wrapper
publishes the decoded destination after the LLVM prefix succeeds.
An independent entry at the jump still uses its original byte check.
The manifest counts grouped jumps under `terminal_jumps`.
Standalone and observed returns continue through their own instruction
cases. A successful push ends the group so the next instruction rechecks
the executable epoch. The manifest counts these instructions under
`stack_ops`. Register and immediate integer multiplies use LLVM in
eligible register groups. To measure partial lowering, add
`--experimental-llvm-mixed-register-runs` with `--experimental-llvm-register-runs`.
Verified groups can then call LLVM for supported instruction sequences and
use C++ for the instructions between them. These extra calls can cost more
than the C++ group. The manifest counts them under `mixed_register_groups`.
With register terminal Jcc also enabled, an eligible nonfaulting C++
instruction at the start of the group can precede the LLVM branch
sequence under the same code and budget guard. The manifest counts
those groups under `mixed_terminal_register_jcc`.
Integer multiplies include implicit AX and DX:AX or
EDX:EAX results and the signed and unsigned overflow rules.
Immediate register rotates, including rotate-through-carry, can stay in
a single LLVM group with surrounding instructions.
Register-source `SHUFPS` can also join those groups. It selects lanes by
their exact 32-bit values and preserves flags and MXCSR. Memory-source
`SHUFPS` continues through the checked C++ helper.
Segment-relative accesses use the existing C++ path.

Generate with `--experimental-llvm-fold-defined-null` alongside the LLVM
register-runs option to make diagnostic flag guard folding available. To
enable it, configure with
`--preset windows-clang-release -DWIN2WIN_LLVM_FOLD_DEFINED_NULL=ON`.
The setting requires `WIN2WIN_TRACK_DEFINED_FLAGS=OFF` and preserves raw
guest EFLAGS. Each LLVM object rebuilds from its own IR shard.

Keep MSVC-specific PGO options off for the Clang comparison. Use identical
unity, guard, and verification settings in the two builds.

With `--fast-codegen`, function slices pack their code-check tables when
consecutive instruction lengths reconstruct more guest offsets than the gap
markers cost. Whole-region verification checks contiguous bytes in batches
within a page. The generated slice still checks the original bytes at each
instruction when its whole-region proof is unavailable or invalidated.
Fast function slices return budget and verification failure statuses to
the dispatcher, which reports the fault with the original guest PC and
retirement state. Fast C++ scalar moves can also return memory faults
through the dispatcher. With software memory checks, successful same-page
accesses still use the inline permission-checked path. DIV and IDIV also
report zero divisors and quotient overflow through the dispatcher, with
registers and flags still at the faulting instruction's state.
Add `--experimental-deferred-cpp-stack` to a fast function project to
measure deferred faults from pushes, pops, calls, and returns. The
experimental path publishes ESP only after the memory accesses succeed
and reads an indirect call's target before pushing the return address.
Flat read-only scalar arithmetic and comparisons return through the checked
memory path before committing flags or destination registers when a read fails.
Non-atomic scalar updates to flat memory check the read and store separately
and publish flags only after the store succeeds.
With this option, C++ slices proven to exit through statuses publish their
progress and local CPU state explicitly. The manifest reports their count
under `status_only_slices`.
Short straight-line functions ending in a return can enter directly without
an instruction switch. Resuming at an interior instruction still checks its
exact address. The manifest counts these functions under
`linear_resume_functions`.
The same path serves short straight-line functions ending in a direct
jump to another slice. These are counted separately under
`linear_tail_jump_resume_functions`.

To test an additional exact-head lookup in the generated runtime, configure
with `-DWIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS=ON`. It indexes aligned
function starts in selected dense 4 KiB windows. Other PCs use the existing
range lookup. The option defaults to OFF. Rebuild the runtime and generated
objects together when switching this option.

For repeated function-lift builds, add `--incremental-layout`. It groups
functions without recovered source filenames by 16 KiB guest address ranges.
Use `--incremental-range-kib N` to choose 4, 8, 16, 32, 64, or 128 KiB.
Smaller ranges can preserve more existing objects when a new seed shares a
range with translated code. They can also create more compile jobs. Use the
same range size when refreshing an existing project.
Each generated file declares the functions it calls directly. With Unity
builds enabled, fixed 128 KiB ranges determine batch membership.
Set `-DWIN2WIN_UNITY_BATCH_SIZE=N` to cap the number of sources per unity
object. Incremental builds split each 128 KiB range at fixed source slots
so that adding a seed leaves existing group names stable. A value of 0
keeps each 128 KiB group together.

To compile a specific address range separately, generate with
`--experimental-unity-standalone-ranges` and configure with
`-DWIN2WIN_UNITY_STANDALONE_RANGES=N` while Unity is enabled. Use the
decimal ID from the corresponding `range_N` group in `CMakeLists.txt`.
The setting accepts a semicolon-separated list. An empty list keeps the
standard unity groups.

Repeat the original project command with the updated seed list and
`--refresh-project` to update an existing project created with refresh support.
Keep the same Ninja build directory so it can reuse objects for unchanged
inputs. The instruction-map fingerprint lives in the dispatch unit, so
a seed change alone does not recompile the program entry point. Finish any
running build before refreshing. Win2Win checks that the
executable and module set match and preserves unrelated files. It refuses
to replace a generated file that was edited locally.

When the address layout would exceed 2,000 generated source groups, Win2Win
keeps the usual layout and records `"incremental_layout": false` in the
manifest. An explicitly selected non-default size reports the limit so you can
choose a larger range. Generate a fresh project when changing the range size.

Run the compatibility preflight before project generation:

```text
win2win preflight input.exe preflight.json --module helper.dll --com ID3D11Device::CreateBuffer
```

The report counts implemented, partial, and missing imports and keeps direct
and delay-loaded entries visible. An implemented classification indicates a
registered bridge or supplied export. The partial classification identifies
known factory, loader, or API limitations. COM interface and method
requirements are checked separately against registered guest handlers. A PE
import table cannot enumerate calls through runtime vtables. Supply known
method names with repeatable `--com` arguments.

Generate a project with `--guest-symbols` to emit `guest-symbols.tsv`.
Look up an original x86 address to find its generated host symbol and exact
C++ source line, plus the nearest discovered function entry in the same section.
Use a debug-capable build to set source breakpoints. Optimized
and fused code can move the machine instruction associated with a line.

Run the translated program with `--report process.json --guest-symbols path/to/guest-symbols.tsv`
to include a hash-matched symbol and a bounded EBP-chain stack for caught guest
faults. `--crash-context` enables the same diagnostics without a symbol map.

Use `--multithreaded --api-lock-stats --report process.json` to measure wait
and hold time for serialized API dispatch. The `api_dispatch_lock` object
reports acquisition counts, total and maximum entry wait, total hold time,
and the count and maximum duration of uninterrupted hold segments. All
times are in nanoseconds and are also grouped by the outer dispatch thunk.
Hold time excludes intervals when dispatch releases the mutex for a wait
or a guest callback. The normal `--play` fast paths stay enabled. The
`by_wait_pair` rows group entry waits by the waiting thunk and the initial
holder when the same profiled hold segment was visible on both sides of
the failed acquisition attempt. A row gives the waiting thunk's full entry
wait, which can span later acquisitions by other threads. Waits without a
stable profiled holder and waits beyond the 4,096-pair limit contribute to
`unattributed_contended` and `unattributed_wait_ns`. The process-wide
`contended_wait_ns_histogram` includes every contended entry wait,
including unattributed waits. The `hold_segment_ns_histogram` counts
each uninterrupted hold segment, including segments after a resumed
callback or wait. The report includes only nonempty buckets. Bounds
are inclusive integer nanoseconds, with a separate zero bucket and
power-of-two ranges starting at 1 ns. For a percentile, multiply the
sample count by the desired fraction and round up. The first bucket
whose cumulative count reaches that rank bounds the observed percentile.
An empty distribution has no percentile.

Run `python -B tools/summarize_api_lock.py process.json` to validate a
saved report and get p50, p95, and p99 bounds plus wait pairs ranked by
total wait. When a historical report has aggregate counts only, the
analyzer reports the counts and marks the missing distributions
unavailable.

Use `--profile-boundaries --report process.json` to rank import thunks by
total dispatch service time. The `boundary_profile` rows include dispatch
counts, fast-path counts, total and maximum service time, serialized mutex
wait and hold time, time spent in guest callbacks, and the declared stack argument bytes
for dispatches through the serialized or cooperative path.
The payload fields record bytes copied in each direction for DirectInput
state and buffered events, DirectSound lock and unlock sample data, and
D3D11 buffer and texture uploads and pooled map transfers. Direct mappings
alias host memory and incur no counted copy. D3D11 counts the copied span
including any gaps between rows or slices. Service time
includes guest callbacks. Mutex wait is reported separately, and time
spent parked after a cooperative wait yields is outside the service interval.
Use this opt-in report to find expensive boundaries before collecting
unprofiled frame times.

The report retains recent API calls. On MSVC Windows builds, single-threaded
runs also capture main-thread access violations, illegal instructions, and
integer divide-by-zero exceptions. Native faults report the host exception PC
and last synchronized guest PC and stack. Crash diagnostics can add overhead.
Frame-pointer omission can shorten a guest
stack.

For isolated function correctness checks, use the
[function replay harness](../tools/function-replay/README.md). It runs the same
initialized fixture through checked and optimized runners and reports the first
state or memory difference against a pinned reference.

## 4. Establish a baseline before fixing anything

Record:

- target/module SHA-256 values;
- seed/profile count;
- admitted/supported instruction count;
- unsupported forms, discovery diagnostics, and budget exhaustion;
- build generator/configuration;
- runtime stop reason, guest PC, previous guest PC, thread, instruction count,
  API count, active workers, and graphics/audio/input counters;
- exact report and generated-manifest paths.

Without this baseline, a larger seed list can look like progress even when it
regresses the route.

## 5. Use the one-command development loop

`tools/dev_loop.py` synchronizes runtime content, regenerates changed pages
(automatically spilling profiles larger than 256 seeds to `--seed-file` to
avoid Windows command-line length limits), builds, runs, retains a JSON report,
and prints a compact summary.

```sh
python tools/dev_loop.py \
  --tool build/win2win \
  --exe local/target/program.exe \
  --module local/target/helper.dll \
  --profile local/target/profile.json \
  --project local/generated/program \
  --build local/generated/program-build \
  --root local/target/data \
  --report local/target/checkpoint-report.json \
  --diagnostics-ms 60000 \
  --budget 3000000000
```

Useful runner flags (pass directly to `recompiled_program` or via `--runner-arg`):

- `--profile-root <dir>`: redirect guest user/profile paths (`C:\Win2Win\Users\...`
  and `C:\Win2Win\ProgramData\...`) into an isolated writable directory while
  keeping `--root` strictly read-only.
- `--worker-quantum <N>`: run up to `N` instructions per cooperative guest thread
  context switch (`1..4096`, default `1`; use e.g. `--worker-quantum 2048` on
  multi-threaded targets to amortize `Cpu` context swaps).
- `--capture-present-dir <dir>` and `--capture-present-every <N>`: stage D3D11
  backbuffer 0 inside `IDXGISwapChain::Present` and write 24-bit `.bmp` frames
  (plus a rolling `frame_latest.bmp`) without relying on DWM composition.
- `--profile-input` adds a `buffered_input` section to the process report. It
  records DirectInput buffered polls, count-only queries, delivered keyboard
  and mouse events, and recent button transitions without recording key identities.
  Each device retains the latest 512 read samples and 64 lifecycle events on
  the report clock so repeated polling cannot evict the acquisition history.
  The timeline records native cooperative-level results, acquisition result
  changes, and completed buffered reads. Empty reads with unchanged results
  are sampled at most every 100 ms. It includes the cooperative guest
  window token and whether the host foreground and focused windows match it.

Useful opt-in runtime environment variables (all disabled by default):

- `WIN2WIN_OFFLINE=1`: fail non-loopback Winsock2 (`connect`/`sendto`/
  `gethostbyname`) and WinHTTP (`WinHttpSendRequest`) calls immediately while
  keeping `localhost`/`127.0.0.1`/`::1` and the full network stack intact
  (useful for retired online game servers during menu navigation).
- `WIN2WIN_DINPUT_BACKGROUND=1`: downgrade `DISCL_FOREGROUND` to
  `DISCL_BACKGROUND` in `IDirectInputDevice8A::SetCooperativeLevel` so
  unattended/background test harnesses can deliver DirectInput8 input reliably.

For rapid onboarding of new 2000–2015 Win32 targets or when entering a new
execution phase (post-`D3D11CreateDevice`, post-first-`Present`, main menu, or
level load), use `tools/onboard_target.py` to run iterative native
indirect-branch sweeps and select straight-line `--hot-block` loop entries from
live diagnostics:

```sh
python tools/onboard_target.py sweep \
  --tool build/win2win \
  --exe local/target/program.exe \
  --profile local/target/profile.json \
  --work-dir local/target/onboard \
  --collector "python local/trace.py --sites {sites} --out {out}"

python tools/onboard_target.py hot-blocks \
  --generated local/generated/program \
  --limit 20 \
  local/target/diagnostics.jsonl
```

Use the appropriate executable/CMake path for the selected generator. Multi-
configuration generators place the runner under the requested configuration.
Do not edit generated pages manually; fix the lifter/runtime/profile source.

## 6. Triage a runtime stop in this order

### A. Untranslated guest target

1. Record the exact target, previous PC, thread, and callback depth.
2. Run isolated coverage at that target.
3. Reject it if coverage reports unsupported forms, diagnostics, or budget exhaustion.
4. Compile a proposed seed batch using the [seed-batch tool](seed-batches.md).
5. Merge only the validated, sorted, unique seed delta while preserving the
   active profile schema and SHA.
6. Regenerate/build/run; do not claim the seed works until the real route passes it.

### B. Unsupported instruction

1. Minimize the exact operand/prefix form.
2. Add a synthetic frontend fixture.
3. Add an independent Unicorn/native differential oracle.
4. Implement the lifter/helper semantics.
5. Run focused and full suites, then rerun the target route.

### C. Runtime/API/ABI failure

1. Inspect static imports, dynamic lookups, recent transfers, arguments, and HRESULT/last-error behavior.
2. Prefer a native PE32 differential fixture over assumptions.
3. Implement the smallest real semantic slice; do not add dummy-success stubs.
4. Test lifecycle, marshalling, failure behavior, and teardown.
5. Rerun the target route and confirm the original stop moved.

### D. Hang or slow route

Use `--diagnostics-ms`, active API records, worker states, and hot-block counters.
Distinguish real guest waiting from host deadlock and from a translated polling
loop. Do not treat a long but advancing run as a hang.

## 7. Batch before rerunning

Avoid one-fault-per-build iteration when evidence supports a family:

1. collect trace targets, constructor-referenced vtables, callbacks, and exact siblings;
2. validate every candidate in isolation;
3. validate the merged candidate set;
4. exclude weak adjacency-only or identity-ambiguous candidates;
5. merge the clean batch and measure the actual generation delta.

Do not add projected deltas from overlapping batches. The next generated
manifest is the authoritative admitted-instruction count.

## 8. Build and use the function index

```sh
python tools/build_function_index.py \
  --image local/target/program.exe \
  --cfg local/target/program.cfg.json \
  --coverage local/target/program.coverage.json \
  --trace local/target/program.trace.json \
  --out local/target/program.function-index.json
```

The index distinguishes discovery, trace execution, admission, unsupported
forms, and missing evidence. “Admitted” is not equivalent to executed or proven.

For thousands of functions, use the optional ReAgent workflow to export
evidence packets and conflict-aware worker manifests. ReAgent organizes the work;
Win2Win still performs lifting and runtime execution. See
[Using Win2Win with ReAgent](reagent-integration.md).

## 9. Function-level differential testing

Start with small trace-hot leaf functions. Compare the original x86 instructions
under Unicorn with the lifted x64 implementation using concrete register, flag,
stack, mapped-image, and declared-memory states.

```sh
python -m pip install unicorn==2.1.2
python tests/conformance.py \
  --tool <path-to-win2win-executable> \
  --target local/target/program.exe \
  --function-cases local/target/function-cases.json \
  --out local/target/function-conformance \
  --cxx <compiler>
```

Passing supplied vectors is bounded evidence, not universal equivalence. Avoid
autonomous C++ reconstruction until the function has stable identity, adequate
semantic evidence, isolated state, and a meaningful differential oracle.

### Semantic RTTI / `fieldinf` / `__FILE__` Attribution

Inspect MSVC RTTI and Frostbite `typeinfo`/`fieldinf` class hierarchies,
vtables, struct field offsets, and `__FILE__` translation-unit groupings without
decompiling or mutating the binary:

```sh
python tools/semantic_rtti.py --image local/target/program.exe \
  --lookup 0x00c702e0 \
  --dump-struct "^(Vec3|SoldierEntityData)$"

python tools/build_function_index.py \
  --image local/target/program.exe \
  --cfg local/target/cfg.json \
  --with-rtti --with-strings \
  --out local/target/function-index.json
```

### Whole-Function Unicorn Differential Testing

Run lifted functions from any built Win2Win runner side-by-side against Unicorn
(`pip install unicorn`) on randomized GPRs, EFLAGS, `xmm0..xmm7`, and
stack/scratch memory buffers:

```sh
python tools/diff_unicorn.py \
  --image local/target/program.exe \
  --runner local/generated/program-build/recompiled_program.exe \
  --profile local/target/profile.json \
  --max-functions 100 --vectors 5
```

To compare modeled calls, use `--stub ADDRESS=RETURN:POP_WORDS:CAPTURE_WORDS`.
Both counts are in 32-bit stack words. For example, `--stub 0x401040=0x11:0:2`
returns 0x11 from a cdecl callee and observes two stack arguments. A capture
count of zero still records the target, return address, ESP, ECX and EDX.
The `stub_calls` report compares call order and inputs separately from
returning state and memory faults. It records the first difference per
vector and counts the calls in matching traces. A differing or unavailable
trace produces a nonzero exit. Vectors skipped by the oracle remain skips.

Add `--compare-arithmetic-status` to compare MXCSR and the x87 exception,
stack-fault, and TOP bits for vectors that return on both sides. The
`arithmetic_status` report records raw values, comparison masks, and
matched, different, or unavailable counts per function and for the batch.
Ordinary return-state counters keep their existing meaning. The command
returns a nonzero status when this opt-in comparison finds a difference or
unavailable status. Resolve differences against native x86 evidence where
the emulator and translated runner disagree.

Add `--compare-memory-faults` to compare the first unmapped or protected
read, write, or instruction fetch by guest EIP, access type, and fault
address. For a jump to an unmapped or non-executable page, EIP is the
jump destination. For an instruction split across a page boundary, EIP
is the instruction's start and the fault address is the first inaccessible
instruction byte. Add `--fallback-interpreter` to compare untranslated
instructions through the runtime decoder. The report counts fallback
attempts by vector and retired fallback instructions, including per-function
counts. Fault outcomes and returning-vector outcomes have separate totals.
Runs that exhaust the instruction budget and unsupported oracle results
remain skips.

Use `--require-complete --report coverage.json` to require a disposition
for each requested function and a match for each vector. The report retains
duplicate requests and counts matched returns, matched faults, mismatches,
oracle skips, untranslated cases, missing runner results, and work deferred
by the function cap. Skip and untranslated details include the vector index,
reason, and stop PC when available. Provenance records hashes of the image,
runner, modules, ordered request, submitted vector spec, and any runner
receipt. Exit code 3 indicates incomplete verification. A mismatch, an
unavailable requested arithmetic or call comparison, or an invalid runner
receipt returns 1.

Add `--normalize-generated-arenas` to give generated vectors the same
zero-initialized stack and scratch ranges in Unicorn and in the translated
runner. Both reset the ranges before applying each vector's input bytes.
Use this mode when comparing accesses outside the initialized stack
window or checking that results are independent of case order. The
runner must acknowledge the arena policy in its report. Earlier specs
keep their original memory setup.

Generated runners accept `--log-missed-edges <file.jsonl>` with
`--fallback-interpreter`. Each record identifies the previous guest PC
when known and the target PC successfully executed by the interpreter.
Use a separate output path for the report and for each fallback log.
Join these pairs to decoded graph edges to classify indirect call sites.
Pass the JSONL output to `--candidates` in `win2win-seed-batch` or
`tools/compile_seed_batch.py` to validate each unique target once and keep
all distinct predecessor PCs in the batch report. The report also marks
observations with no predecessor. New logs record the primary input PE's
SHA-256, which the validators compare with the supplied profile and image.
Keep older logs without the fingerprint scoped to their original input and
profile. A logged observation still needs the normal isolated CFG
and instruction coverage checks, and any proposed seed needs a pinned graph
comparison before profile promotion. The address-only `--log-missed-seeds`
file also feeds seed batches.

## 10. Parallel-agent rules

Give each worker:

- an immutable parent manifest or evidence packet;
- a disjoint function/generated-page conflict group;
- a separate scratch/report directory;
- an explicit “do not modify active profile/generated output” boundary unless
  that worker owns the merge;
- a required validation command and expected artifact schema.

One coordinator owns the active profile, generated project, long runtime process,
and final merge. Agents should report exact evidence, not merely recommendations.

## 11. How to continue an existing campaign

At the beginning of a continuation:

1. Read the latest local handoff and runtime report.
2. Verify the target SHA and active profile count/schema.
3. Check whether a runner/build process is already active before launching another.
4. Inspect source/profile/generated worktree changes; preserve unrelated user work.
5. Verify the last proposed profile exactly matches the active seed set except
   for intentionally retained schema compatibility.
6. Resume from the last validated stop, not from an older address mentioned in chat.
7. Keep analysis agents occupied with non-overlapping evidence, runtime, and
   function-index tasks while one coordinator runs the long checkpoint.

Maintain a private continuation file with:

```text
target and module paths + SHA-256
tool-host build path
active profile path, schema and seed count
generated project/build paths
latest completed report and stop
currently running checkpoint/session
last admitted-instruction count
validated but unmerged candidate batches
source changes and focused/full test results
next three actions
```

Update it after every completed checkpoint. Historical manifests and ReAgent
exports must state which seed/profile snapshot produced them.

## 12. Definition of progress

Useful progress is one or more of:

- a later real-route stop with the previous stop passed;
- increased actual admitted instructions from a validated non-overlapping batch;
- an unsupported form removed with independent differential evidence;
- a runtime/API semantic gap replaced by a tested native-backed implementation;
- a gate acceptance criterion satisfied end to end;
- stale/ambiguous evidence eliminated from the work queue.

A successful build alone, a dummy-success import, a larger seed count, or a
ReAgent ranking report alone is not runtime completion.
