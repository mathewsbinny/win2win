# Win32 source reconstruction

See the [reconstruction roadmap](../../docs/reconstruction-roadmap.md) for
the planned source, executable, and native port milestones and their acceptance
gates.

The source exporter recovers selected i386 PE leaf routines as C++. It accepts original virtual addresses and writes a source manifest with the original image hash and verified instruction bytes. The generated replay executable calls the recovered functions using Win32.

The optional [Win32 compatibility workflow](../../.github/workflows/win32-reconstruction.yml)
qualifies the portable handoff and native rebuild in one Win2Win checkout.
It records the producer revision, the v2 fixture receipt digest, and the
analyzer digest, then publishes a paired receipt after both checks pass.
The workflow also verifies the full function-index handoff and persisted
checkpoint replay. It uses authored Win32 fixtures and requires no game assets.

To qualify a transported v2 artifact locally, use the x86 MSVC developer
environment and install `requirements-verification.txt`. Supply the producer
commit and both SHA-256 pins from the trusted producer record.

```text
python -B tests/native_handoff.py --artifact PORTABLE_FIXTURE --producer-revision COMMIT --receipt-sha256 RECEIPT_SHA256 --tool WIN2WIN_EXE --tool-sha256 ANALYZER_SHA256 --out NEW_OUTPUT_DIRECTORY
```

## Verify the named resource object

The first named-layout example is
[`fixtures/resource_object`](fixtures/resource_object). Its recovery record
binds a non-leaf i386 constructor, its base constructor, and the object layout
to the original executable and six graph pins. The vtable field stores a
32-bit guest address. The record binds the two constructor stores to
`ResourceBase32::guest_vtable` and `ResourceObject32::guest_vtable`, and
the verifier checks their original write values, read-only table bytes, and
the seven recorded executable slot targets per table against the pins.
The class labels describe recovered layouts. Original class names, full
table extents, and the native inheritance layout remain open. Win32 offset
assertions run in the x86 lane, and the same source compiles in the x64 lane.
Unknown fields retain evidence-based names. The native probe checks the caller contract and all object bytes. The
source-level result, exact linked bytes, and relocations are reported separately.

Build the native probe in an **x86** MSVC developer shell from a scratch
directory. Supply `$repo`, the local pinned `$game`, and the pinned
`$graph` directory. Install the reconstruction verification requirements.
The probe uses its own CRT for the test harness.

```powershell
$tools = Join-Path $repo 'tools/source-reconstruction'
$fixture = Join-Path $tools 'fixtures/resource_object'
cl /nologo /std:c++17 /O2 /Oy- /EHsc /MT "$fixture/resource_object.cpp" "$fixture/native_resource_probe.cpp" /Fenative_resource_probe.exe /link /MAP:native_resource_probe.map
python -B "$tools/verify_source_object.py" --record "$fixture/resource_object.json" --original $game --graph $graph --probe native_resource_probe.exe --probe-map native_resource_probe.map --report source-report.json --compatibility-cases compatibility-cases.json
```

Use the same cases in an **x64** MSVC developer shell. Set `$win2win` to the
built tool with its runtime libraries beside it.

```powershell
python -B "$tools/verify_three_way_object.py" --tool $win2win --original $game --source-report source-report.json --compatibility-cases compatibility-cases.json --out three-way
```

The consolidated report binds the original image, native probe, and x64
compatibility result to the same input hash. It preserves the separate
linked byte, relocation, and whole-PE results. The Win32 source gate checks
the preserved ABI and visible object state. The x64 machine-level run also
compares the guest registers, selected flags, and mapped memory.

## Verify the independent Win32 hybrid boundary

Run this gate in an **x86** MSVC developer shell with the reconstruction
verification dependencies installed. Set `$win2win` to the built analyzer.
Use a new output directory.

```powershell
python -B tools/source-reconstruction/verify_hybrid_win32.py --tool $win2win --out build/win32-hybrid
```

The driver builds an independently authored PE32 with a real entry point
and two assembly functions. It verifies the entry point natively, exports
and rechecks all six graph pins, and derives a recovery record from the
linked addresses. The same source verifier used by the BFBC2 resource
fixture checks ten inputs against the separately rebuilt C++ routines.
It reports behavior, linked function bytes, and relocations separately.

For the hybrid run, the original assembly is linked into an `/MD` Win32
host. The host calls a recovered `/MT` DLL through a C header with an opaque
handle, fixed-width arguments, and a caller-owned buffer. The DLL calls
back into the host. The test checks stack cleanup and nonvolatile registers
in both directions, isolated CRT `errno`, allocation ownership, callback
lifetime, failure cleanup, and a successful retry. A DLL rebuilt with
`/MD` is the negative control and must fail the CRT isolation check.

The output records the compiler toolset version, PE hashes, CRT imports,
graph pins, and observed results in `hybrid-report.json` and
`source-report.json`. The fixture uses modern MSVC CRTs. A BFBC2 hybrid
run with the original `MSVCR80.dll` binding remains a separate gate.

To run the authored three-way gate, use an **x64** MSVC developer shell
after the native fixture build. The optional hybrid report adds the verified
callback, buffer rejection, exception cleanup, and retry evidence.

```powershell
python -B tools/source-reconstruction/verify_three_way_object.py --tool $win2win --original build/win32-hybrid/original.exe --source-report build/win32-hybrid/source-report.json --compatibility-cases build/win32-hybrid/compatibility-cases.json --hybrid-report build/win32-hybrid/hybrid-report.json --out build/win32-three-way
```

## Pilot Ghidra on pinned non-leaf constructors

Pass the local Ghidra headless launcher as `$headless` and point `$original`,
`$record`, and `$graph` at either fixture's qualified inputs. Use a new
output directory and an **x86** MSVC shell for `--verify-win32`.

```powershell
python -B tools/source-reconstruction/pilot_ghidra.py --headless $headless --original $original --record $record --graph $graph --out build/constructor-pilot --verify-win32
```

The adapter verifies the PE and six graph pins before applying the original
body boundaries, the `thiscall` register and stack contract, known direct
calls, the field layout, and any guest vtable symbols to Ghidra. It keeps
the raw candidate C in `decompiler.json` and unresolved claims in
`pilot-report.json`.

The source emitter covers the currently verified constructor patterns in
`Packet32` and `ResourceObject32`. The emitter maps their known fields
and helper calls to the source-owned C++ types. Unsupported signatures,
expressions, and transfers get a review disposition. With
`--verify-win32`, the generated C++ builds with the same native probe and
goes through the source differential gate. Pass
`candidate-source-report.json` and `candidate-compatibility-cases.json`
to the three-way verifier to run compatibility x64 on those same inputs.

## Verify an original VC80 activation context

Run the native probe from an **x86** MSVC developer shell. Supply a local
i386 PE with a VC80 process manifest, the required `MSVCR80.dll` imports,
and an installed x86 VC80 CRT. The probe reads the original manifest as an
activation context and loads the selected CRT in its own process.

```powershell
python -B tools/source-reconstruction/verify_legacy_crt.py --original $game --out build/vc80-receipt
```

The receipt distinguishes the requested assembly versions from the DLL
Windows selected, and records the manifest and DLL hashes, import slots,
and native `srand`/`rand` observations. Two independent launches must agree.
Each checks cdecl stack balance, independent `errno` storage, and a buffer
allocated and released by VC80. Repeat `--seed` with specific values to
supply results for an offline replay. The original game is read as a PE
file and its entry point stays unexecuted.

## Verify the BFBC2 registration formatter

Run the bounded reconstruction from an **x86** MSVC developer shell. Use
the pinned BFBC2 image, the six-file graph, and the prior cold-registration
checkpoint directory. That directory includes
`reconstructed-registration-return.asm`, `summary.json`, and its joined
contracts and comparison reports.

```powershell
python -B tools/source-reconstruction/verify_bfbc2_registration_format.py --original $game --prior $checkpoint --graph $graph --out build/bfbc2-registration-format
```

The driver creates a local linked fixture and builds the readable formatter
probe. Five controlled clock cases compare exact executed bytes, writes,
the format result and clock state, the insertion arguments, and the last
witnessed TLS value. The stage ends before the first insertion lock
acquisition. The original game remains offline throughout the verification.

## Verify BFBC2 registration insertion

From an **x86** MSVC developer shell, build the authored native lock probe
and run the bounded insertion replay. Use the retained formatter output as
`$formatterReplay` and the qualified reserve-pool batch directory as
`$poolEvidence`.

```powershell
python -B tools/source-reconstruction/verify_registration_locks.py --out build/registration-locks
python -B tools/source-reconstruction/verify_bfbc2_registration_insert.py --formatter $formatterReplay --pool-evidence $poolEvidence --lock-report build/registration-locks/native-lock-report.json --original $game --graph $graph --out build/bfbc2-registration-insert
```

The first five replays follow acquisition and TLS publication to the
pool-allocation handoff. The five controlled return replays use the small
part of the pool consumed by the selected path, after reconstructing and
matching the archived initializer's whole backing hash. They also start
the registry count from its PE initializer. The native probe verifies the
logical nested-lock protocol on Windows-initialized critical sections.
The paired replay models those API calls and compares the executed image
bytes, the identifier write, the free-list pop, the counter update, and
cleanup through the caller return. The live game's pool address and
counter still require separate evidence.

## Verify native address rewriting with Clang

The authored fixture checks an explicitly annotated host-address return
using Clang's AST. Its generated x86 version preserves the original
behavior and symbol. The AMD64 version preserves high address bits. Two
controls cover a fixed guest-word narrowing diagnostic and a guest
layout whose pointer field moves between architectures.

```powershell
python -B tools/source-reconstruction/verify_native_address_rewrite.py --out build/native-address-rewrite
```

Use `--clang` to select an existing LLVM installation. The verifier
builds and runs only the authored probes. Real recovered modules need
their own evidence for pointer semantics and layout consumers.

## Verify the native AMD64 resource boundary

The [native AMD64 resource consumer](native_resource_object/README.md)
compares a native owned resource record with pinned original and freshly
rebuilt Win32 constructor outputs. The [Clang type audit](recovered_type_audit/README.md)
checks recovered resource and formatter layouts and the corresponding
method ABI on both targets.

## Recover and build simple leaves

Install `pefile` in the Python environment. Run the following commands from the repository root in an MSVC x86 developer shell. Set `$game` to your original PE and `$replay` to a new scratch directory.

```powershell
$tools = 'tools/source-reconstruction'
python -B "$tools/export_leaf.py" --input $game --entry 0x875550 --entry 0x40edb0 --out $replay --build
python -B "$tools/compare_bytes.py" --original $game --rebuilt "$replay/replay.exe" --manifest "$replay/source-manifest.json" --map "$replay/replay.map" --out "$replay/byte-comparison.json"
& "$replay/replay.exe" leaf_0040edb0 deadbeef
```

The automatic exporter supports `mov eax, imm32; ret` and `mov eax, [ecx + displacement]; ret`, including zero, signed 8-bit, and signed 32-bit displacements. It rejects a selection containing an unsupported or non-executable entry before writing the project. Omit `--build` to export source only. The optional build emits a PE32/i386 executable and an MSVC linker map. The field replay allocates storage for displacements up to 64 KiB in either direction. For larger offsets, call the exported function with your own valid storage.

## Reproduce the BFBC2 comparison

The BFBC2 profile works with the pinned original image and verifies the complete instruction signatures before exporting its three audited C++ routines.

| Original virtual address | Routine |
| --- | --- |
| `0x00875550` | Return a constant |
| `0x0040edb0` | Read a 32-bit field at offset `0x38` |
| `0x00c80130` | Expand a table and offset array into tagged records |

Use a fresh `$replay` directory. The optional lift input is private and differs from the original only in its PE entry-point field.

```powershell
python -B "$tools/export_bfbc2.py" --game $game --out $replay --emit-lift-input
python -B "$replay/build_win32.py" "$replay/leaves.cpp" "$replay/main.cpp" --out "$replay/leaf-replay.exe" --map
$liftInput = "$replay/BFBC2Game-leaf-input.exe"
win2win project $liftInput "$replay/lifted" --entry-only --seed 0x40edb0 --seed 0xc80130 --max-instructions 1024 --function-lift
```

Build the generated project with the x64 Win2Win runtime for your checkout. Set `$liftedExe` to that executable and install the existing differential harness dependencies.

```powershell
python -B "$tools/verify_bfbc2.py" --game $game --lift-image $liftInput --win32 "$replay/leaf-replay.exe" --lifted $liftedExe --out "$replay/three-way"
```

`verification.json` records separately whether the Win32 result matched the original for each vector and which x64 machine-state observations differed. The original routine bytes run in Unicorn. The Win32 replay compares returned values and output bytes, including the bytes beyond the last written record.

## Compare the state at a startup call

Run the bounded offline comparator with a `win2win.call-frontier-input.v1`
JSON contract.

```powershell
python tools/source-reconstruction/verify_call_frontier.py --original original.exe --rebuilt rebuilt.exe --contract frontier.json --out frontier-report.json
```

Give each image's SHA-256 and preferred virtual addresses for `entry`, `call`,
and the `target`. For a near call through flat absolute memory, add
the `slot` address and include its bytes in `memory_inputs`. The comparator
checks the slot's value at the stop. An external target may be a modeled
address from the original replay. Provide shared initial `registers` (eight general
registers plus EFLAGS), and list the required memory snapshots in
`memory_inputs` as objects with an integer `address` and hex `bytes`. Set
`instruction_budget` to bound the path when the 256-instruction default is
insufficient. The replay uses executable bytes from the pinned images and
rejects memory accesses outside the declared snapshots.

For a path that enters another function before the stop, declare per-image
`ranges` as half-open `start` and `end` addresses. The first range starts
at `entry`, and the range with the terminal call ends immediately after
that call. All earlier calls and returns execute with the actual PE
addresses and the supplied memory. The report lists executed instruction
addresses in order. Its prefix and relocation offsets use the concatenated
ranges in contract order.

For a return boundary, use `return` in place of `call`, and give the
expected resume address as `target`. The stack must supply that address.
The replay executes the near return and stops at the caller, so stack
cleanup participates in the comparison and the return bytes are reported
separately.

To cross a modeled stdcall import before the terminal instruction, give
the image a `stdcall_returns` list. Each row names the `call`, absolute
`slot`, resolved `target`, expected 32-bit `arguments`, and optionally
the witnessed `eax` result. The replay checks the slot and arguments,
executes the image's call, then uses a synthetic near return that pops
four bytes per argument. A missing `eax` preserves the register. The
report includes modeled calls in order and compares only image code in
its executed-byte report. Keep the host-side effect and its provenance
in the batch evidence. The return stub models the register and stack effects.

Use `modeled_returns` for new contracts. Existing `stdcall_returns`
contracts remain supported. The optional `cleanup` field accepts `cdecl`
when image code cleans up the arguments. For a direct call to a single
PE jump thunk, set `thunk` to that address and include the jump in
the executable ranges. Each `outputs` row binds its bytes to a zero-based
pointer `argument` and requires the declared `before` bytes before writing
`after`. Output memory must be active at the modeled return.

For a verified cdecl `memcpy`, `memmove`, or `memset` boundary, set `memory_operation`
to the import's name and declare all three expected arguments. Each lane
uses its own active guest memory to compute the write, records the before
and after bytes, and returns the destination in EAX. The model accepts
up to 64 KiB per call and rejects overlapping `memcpy` spans. A zero-length
operation returns the destination without accessing either span. The
`memmove` model snapshots the source before writing to support overlap. Keep
the import identity and calling convention in the batch evidence.

For a call through a register loaded from the import table, declare the
`register` along with the witnessed `slot`. The replay checks both
values. List repeated calls in execution order, including repeated visits
to a single instruction. A `memory_inputs` span can declare `after_model`
to activate at a specific one-based modeled return. Use this for witnessed
memory changes such as a newly committed block.

Both call-boundary runs stop before executing the call. Compare the ordered memory writes,
their before and after bytes, the final register values, and the final
snapshots. The JSON also reports the full prefix bytes, executed instruction bytes, call bytes, prefix
relocation entries, and whole-image identity separately. A reconstruction batch can use
this command with `--report-only` as its verifier and read the paired `original` and
`rebuilt` observations from the report. The batch can then capture its normal
failure replay even when those observations diverge. This replay compares
general registers, flags, and declared memory in a flat x86 model. Use a
separate native fixture or an
extended replay to verify the callee and return path.


## Compare function bytes

With an automatic export manifest, `compare_bytes.py` uses the linker map to find the candidate function and decodes its body independently of the reference body. For other routines, pass one or more `--pair ORIGINAL_VA:SIZE:REBUILT_VA:SIZE` values, using independently established boundaries for both functions. Include the return instruction and exclude unrelated padding after it.

The report records exact, different, and unresolved results and gives the first differing byte for each difference. Exit status 0 means every compared function matched. Status 1 means a differing or unresolved function was reported. Status 2 means the inputs or invocation were invalid.

With MSVC 14.52.37025, the constant return and field getter matched all 6 and 4 original bytes respectively. The table routine passed the behavior comparison. Its 87-byte rebuilt body differs from the 70-byte original.

## Plan a complete PE image

`plan_image.py` accepts the SHA-bound function index documented in `docs/function-index.md`. It records the PE entry point, sections and populated data directories. Each indexed row receives a source disposition. Pass a pinned, sorted little-endian u32 instruction address stream when available to check the entry and return against the exact graph snapshot.

```powershell
python -B "$tools/plan_image.py" --input $game --index $index --graph-pcs $pcs --graph-pcs-sha256 $pcsSha256 --out $plan --batch-size 128
```

Both graph arguments may be omitted when the index is the available evidence. With `--batch-size`, the planner emits a separate replay project for each batch of source-ready leaves. Each project contains C++, a replay driver and a manifest for `build_win32.py --map` and `compare_bytes.py`. The `source-plan.json` report accounts for the supplied index. Source-ready status means the exporter recognizes the routine and the supplied evidence supports its boundaries. Byte identity is established by building and checking each linked body.

For fixed-address leaves from a relocation-stripped image, pass
`--allow-fixed-addresses --fixed-data-fixture-base 0x400000` with
`--batch-size`. Choose a 64 KiB-aligned fixture base below the original data
targets. The planner records the base only for batches that use absolute
data addresses, and `--verify-linked` links those fixtures at that base.
For a manual build, pass the recorded base to `build_win32.py --fixed-base`.
Check each replay's output separately for behavioral evidence.

Unsupported instruction sequences, unadmitted entries and overlapping entries remain visible in the plan. The plan's entry point and PE directories identify integration work beyond routine recovery, including imports, relocations, initialized data and startup. The generated projects are batch replay executables.


## Rebuild a closed call chain as a Win32 program

`export_call_chain.py` recovers a selected zero-argument routine that consists of a direct relative call followed by `ret`. It follows the chain until a supported constant-return function and emits C++ for each routine and a Win32 entry driver. The driver passes the recovered value to `ExitProcess`. The exporter checks executable file bounds and rejects cycles and overlapping function bodies.

From an MSVC x86 developer shell, build the original fixture with a linker map.

```powershell
python -B "$tools/build_win32.py" "$tools/fixtures/call_chain.cpp" --out "$fixture/fixture.exe" --map
```

Set `$entry` to the preferred virtual address in the `Rva+Base` column for `_fixture_entry` in `fixture.map`. Choose a fresh output directory in `$replay`.

```powershell
python -B "$tools/export_call_chain.py" --input "$fixture/fixture.exe" --entry $entry --out $replay --build
& "$fixture/fixture.exe"
$LASTEXITCODE
& "$replay/program.exe"
$LASTEXITCODE
```

Both fixture programs exit with 37. The `_fixture_cycle` symbol supplies a negative test. Selecting it returns an error before output is written. This workflow supplies its own startup driver and is limited to the supported call-chain shape.


The exporter also supports a conditional branch that tests a recovered call's return value for zero and jumps to either of two recovered routines. To test it, build `fixtures/branch.cpp` with `--map`, then export `_branch_zero` and `_branch_nonzero` separately using their original virtual addresses. The fixture accepts `zero` or `nonzero` on its command line. The corresponding rebuilt programs exit with 17 and 43, respectively. Both branch destinations must be recoverable before the exporter writes a project.


## Verify recovery from a real PE entry point

Run the authored PE32 startup fixture from an MSVC x86 developer shell after
installing `requirements-verification.txt`. Supply an existing Win2Win CLI and
choose a fresh output directory.

```powershell
python -B "$tools/verify_pe_startup.py" --tool $win2win --out $replay
```

The gate recovers the startup path from the linked image's PE entry point and
checks the fixture's recovered control flow against Win2Win's CFG. The fixture
exercises a backward handoff, stack arguments and cleanup, Win32 imports,
globals, a relocated pointer, static TLS, and a process-attach TLS callback.
The original, rebuilt, and rebuilt-at-a-different-preferred-base executables
must each exit with code 36 over ten fresh launches. Three negative cases
require rejection before source emission.

The report in `verification.json` records launch results, exact function
bytes, relocation differences, and whole-PE equality. The verifier launches
only the authored fixture and its rebuilt variants.

## Verify the BFBC2 CRT startup guard and lock

Supply the local BFBC2 PE and a bounded CFG rooted at the CRT startup
routine. Run from an MSVC x86 developer shell with the reconstruction
verification requirements installed.

```powershell
& $win2win cfg $game $startupCfg --entry-only --entry 0xc51e80 --max-instructions 12000
python -B "$tools/verify_startup_guard.py" --image $game --cfg $startupCfg --caller 0xc51e80 --end 0xc52029 --epilogue 0xc52b1d --out $guardReplay
python -B "$tools/verify_startup_lock.py" --image $game --cfg $startupCfg --caller 0xc51e80 --end 0xc52029 --epilogue 0xc52b1d --out $lockReplay
```

The bounded CFG can exit with status 3 after writing its output at the
instruction limit. The exporters require complete evidence for their
specific ranges before emitting either fixture. Verify the CFG ranges
against the accepted full graph for the same image.

The guard compares normal execution and exceptions before and after a
partial output write. The original replay enters the scope filter and
action explicitly. The authored and recovered Win32 fixtures exercise
native exception dispatch through their PE entry points. The lock
compares atomic acquisition, retries, re-entry, initializer dispatch,
and release. Wait, fatal-error, and initializer calls use controlled
callbacks.

Each verifier writes behavior, function bytes, relocation sites, and
whole-PE comparisons to separate reports. Whole-PE comparisons are
between the authored reference and recovered fixture. BFBC2 supplies
offline evidence and only the fixture images are launched.

## Verify the three BFBC2 C initializers

Run the C initializer verifier from the same MSVC x86 developer shell.
Give it the same local PE and the freshly verified lock manifest. Keep
the generated guard and lock sources beside that manifest.

```powershell
python -B "$tools/verify_c_initializers.py" --image $game --startup "$lockReplay/source/startup-lock-manifest.json" --out $cInitReplay
```

The verifier confirms the original initializer table and recovers CRT
configuration, the CPU and SSE2 probe, and registration of the
unhandled C++ exception filter. The Win32 executable enters through
its PE entry point and calls the three bodies through the recovered
startup lock. It compares output bytes, callback order, and written
state against offline original replay. The fixtures control the
legacy CRT calls and C++ initializer handoff.

The reports separate behavior, exact function bytes, relocation sites,
and whole-PE identity. The wrong-import control checks that the
exporter rejects a changed CRT binding. Only the fixture is launched.

## Verify the first BFBC2 C++ initializer and later copies

Run from the MSVC x86 developer shell with the same local PE and
fresh startup-lock manifest.

```powershell
python -B "$tools/verify_cpp_initializers.py" --image $game --startup "$lockReplay/source/startup-lock-manifest.json" --out $cppInitReplay
```

The authored PE runs the first non-null C++ initializer through the
recovered startup lock with a controlled C runner and legacy CRT
bindings. Success and argument-preparation failure are compared
with offline x86 replay, including callback order, argument output,
and fatal error dispatch. The verifier also checks 31 later dword
copies in isolation. The first unsupported ordered slot and each
remaining slot disposition are recorded in `coverage.json`.

The reports distinguish behavior, first-initializer function bytes,
relocation sites, and whole-PE equality. The copy fixture uses a
shared recovered implementation. Only the authored Win32 fixture
is launched.

## Verify the BFBC2 platform initializer and cleanup

Use the same local PE, startup lock manifest, and C++ initializer
manifest from the preceding gates. Keep their generated sources beside
the manifests and run in an MSVC x86 developer shell.

```powershell
python -B "$tools/verify_platform_initializer.py" --image $game --startup "$lockReplay/source/startup-lock-manifest.json" --cpp-manifest "$cppInitReplay/source/cpp-initializer-manifest.json" --out $platformReplay
```

The verifier compares five original offline cases with a native
fixture. Cases cover initial and repeated setup, reservation retries,
allocation and registration failure, and reservation exhaustion.
The native PE also runs the first two ordered C++ initializers through
the recovered lock with real Win32 virtual reservation and TLS,
then verifies those resources remain valid after the registered cleanup.
The fixture controls the C initializer runner and CRT registration
backend. It does not invoke the published registry descriptor methods.

The cleanup return has a direct byte comparison. Function
composition, relocation sites, whole-PE identity, and observations are
reported separately. Only the authored Win32 fixture is launched.

## Resolve supported Win32 imports

The program exporter can resolve an absolute indirect call followed by `ret`, or an indirect tail jump, through the original PE's import address table. It verifies the named import and emits the corresponding Windows API call. The supported signatures are currently `kernel32.dll!GetACP` and `kernel32.dll!GetOEMCP`. Other IAT slots are rejected.

Build `fixtures/imports.cpp` with `--map` and export `_import_entry` and `_import_tail` using their original virtual addresses. Run the original fixture with no arguments for `GetACP` and with `tail` for `GetOEMCP`. Run each rebuilt program with no arguments. Each rebuilt program should return the same system code page as its corresponding original path. `_unsupported_import` exercises rejection before project emission.

## Recover a read-only initialized global

The program exporter recognizes a direct 32-bit absolute load followed by `ret`. The target must be four file-backed bytes in a readable, non-executable PE section. Scalar data loads reject relocation-bearing cells. It emits the recovered globals in `program_data.cpp` and links that translation unit with the recovered code.

Build `fixtures/initialized_data.cpp` with `--map`, then export `_read_fixed_data` using its preferred virtual address. Run the original and rebuilt programs to compare their Windows exit codes. Both should return `0x01234567`. Selecting `_read_writable_data` exports the writable scalar. Selecting `_read_pointer_data` rejects a relocation-bearing scalar load.

## Rebuild a writable global and a relocated pointer

The exporter can read and write a file-backed 32-bit scalar in writable PE data. It also supports one level of dereferencing through an initialized pointer with an exact PE `HIGHLOW` relocation. It writes the pointer initializer as the address of the reconstructed scalar. This lets the x86 linker assign a fresh address and emit a new relocation.

Build `fixtures/writable_pointer.cpp` with `--map` and export `_read_pointer_value` and `_store_then_read` using their original virtual addresses. Run the original fixture with no arguments for the initial value and with `write` for the second case. Run each rebuilt program with no arguments. The expected exit codes are `0x12345678` and `0x10203040`. To repeat the image-base check from the MSVC developer shell, set `LINK` to `/BASE:0x00600000` for the rebuilt programs. `_expose_address` is a rejection case for treating a relocatable pointer as a plain 32-bit return value.

## Rebuild TLS startup callbacks

With `--startup-tls`, the exporter reads the original PE TLS callback vector and recovers supported process-attach callbacks in table order. The supported callback writes a 32-bit immediate into a writable initialized global and returns with the Win32 callback stack convention. `program_tls.cpp` registers the rebuilt callbacks with the Windows loader. The exporter supports reason-gated stores and atomic increments of writable globals. It can combine those callbacks with recovered initialized TLS variables.

Build `fixtures/tls_startup.cpp` with `--map` and export `_observe_startup` by preferred virtual address with `--startup-tls --build`. Two callbacks write to the same global before the entry driver runs. The original fixture and the rebuilt program both return `0x2a4b6c8d`. A control rebuilt without `--startup-tls` returns the file initializer `0x00000011`.

## Rebuild initialized per-thread TLS

The exporter recognizes the MSVC i386 static TLS sequence that reads a 32-bit slot, updates it by a signed byte displacement, and returns its previous value. It matches the TLS index operand against the PE directory and takes the initializer from the file-backed TLS template. The rebuilt source uses `__declspec(thread)` to give each thread independent storage.

Build `fixtures/thread_local_original.cpp` and `fixtures/thread_local_driver.cpp` together with `build_win32.py --map`. Export `_recovered_entry` by preferred virtual address using `--driver "$tools/fixtures/thread_local_driver.cpp" --build`. The same driver runs both executables. The main thread reads the initializer before creating workers. All four worker threads read the initializer, wait at a barrier, and read their own incremented value. Each thread should print `12340020 12340021` alongside its index.

## Verify TLS from process startup through thread exit

Build `fixtures/combined_tls_original.cpp` and `fixtures/combined_tls_driver.cpp` together with `build_win32.py --map`. Look up the four `recovered_*` symbols in the original linker map and supply their preferred virtual addresses.

```powershell
python -B "$tools/export_call_chain.py" --input $fixtureExe --entry $entry `
  --export "recovered_process_state=$processState" --export "recovered_attach_count=$attachCount" `
  --export "recovered_detach_count=$detachCount" --driver "$tools/fixtures/combined_tls_driver.cpp" `
  --out $replay --startup-tls --build
```

The original and rebuilt programs should return zero and print four worker attach events before release and four detach events after joining. The process startup marker is `1f2e3d4c`. The main thread and each worker report `12340020 12340021`. The exporter preserves callback order and rejects a combined export if nonzero bytes remain in the initialized TLS template outside the recovered slots.


## Verify recovered x86 with an authored Win32 executable

Run from an MSVC x86 developer shell with `pefile` and `capstone` installed.
Set `$win2win` to the built Win2Win executable and `$check` to a new directory.

```powershell
python -B "$tools/verify_matching_pe.py" --tool $win2win --out $check
```

The fixture checks linked function bytes and relocation records, then compares
the complete PE and runs both executables. It exercises the Win32 loader,
TLS, imports, and SEH, as well as ordered receiver and x87 copies with
overlapping inputs, SSE scalar broadcasts, and masked predicates.

## Compose a startup checkpoint

Use `assemble_recovered_project.py` to generate a Win32 checkpoint project
from the verified startup, C initializer, C++ initializer, and game handoff
receipts. Pass your checkpoint entry shim with `--entry-source path/to/entry.cpp`.
A clean checkout requires that input. A local checkout with
`fixtures/recovered_project_entry.cpp` can still omit the option.

Use the same `--entry-source` option with `promote_recovered_checkpoint.py`
to build and verify the composed PE, or set the `entry-source` path in the
batch's checkpoint recipe. The generated manifest records the SHA-256 of
the emitted entry source.

## Plan and verify indexed routines

`plan_image.py` records one disposition per indexed entry. Supply
`--graph-pcs` and `--graph-pcs-sha256` to tie entries to a pinned graph.
Use `--batch-size` and `--verify-linked` to emit Win32 batches and compare
linked routine bodies. `--verified-ledger` reuses previous image-, index-,
and graph-bound evidence. `--allow-fixed-addresses` opts into candidates
that require their original data virtual addresses.

`plan_shared_blockers.py` ranks unresolved shared callees and merges verified
body receipts with `--verified-out`. `rank_unverified_leaf_shapes.py` groups
unpinned or unresolved work into explicit dispositions and ranks the admitted
leaf shapes. The index, observed dispatch, bytes, and behavior have separate
evidence requirements.

`run_reconstruction_batch.py` runs a set of local JSON evidence and replay
recipes. It tracks behavioral differences, function bytes, relocations and
whole-file identity separately. Use `--cache-dir` to reuse hash-verified
outputs and CFG scans. Verifier keys include local quoted C/C++ headers
and existing external files and directories passed as arguments.
List other verifier inputs under `cache.inputs`. Set `coverage_baseline` in a recipe to compare its
coverage against an older snapshot and reject lost pinned boundaries or edges.
Failed comparisons retain a replay bundle under the batch output directory.

For a reconstructed batch, set the observations path to a report the verifier
writes inside the fresh batch output. The runner compares nonempty original
and rebuilt observations, using the keys original and rebuilt by default.
Use original_key and rebuilt_key for a verifier with different field names.
A verifier with its own comparison can set attestation to true in the
observations recipe. Its report must use schema
win2win.reconstruction-behavior.v1, bind both original_sha256 and
rebuilt_sha256 to the declared PE images, set passed to true, and list its
named, passing checks. An empty report or a successful process exit alone
cannot establish a behavior match.

Checkpoint promotion requires the 22 named Windows Verification Mode tests
and their actual passing CTest JUnit results. Use CTest 3.21 or newer.
The batch runner records the inventory and the JUnit digest. Keep
verification-mode.xml beside report.json and retain each batch's hashed
observation report. Older receipts remain historical evidence. Regenerate
them before using them as promotion inputs. A generic run without
--checkpoint can select a different nonempty labelled suite and still
records individual outcomes.

## Verify a declarative reconstruction profile

Use `run_profile.py` (backed by shared helpers in `reconstruction_runner.py`) to
verify new recovered C++ modules from a `win2win.reconstruction-profile.v1` JSON
profile without adding per-stage `export_*.py` / `verify_*.py` scripts. From an
MSVC x86 developer shell:

```powershell
python -B "$tools/run_profile.py" `
  --profile "$tools/profiles/thread_handle_table/profile.json" `
  --image $game --out $check
```

The runner checks the target PE SHA-256, optional six-file graph pins, ordered
table slots, IAT imports, and code-region hashes; emulates all declared
scenarios on the original PE bytes; compiles and links the recovered Win32 C++
fixture deterministically; runs 10 fresh native launches; and writes
`profile-report.json`, `behavior.json`, `bytes.json`, `relocations.json`, and
`whole-pe.json`. Pass `--emulate-only` to run only the PE binding checks and
original x86 emulation without invoking MSVC.

## Summarize startup initializer coverage

`summarize_startup_coverage.py` counts original non-null initializer slots backed
by the ordered prefix of a promoted checkpoint and independent native replay
receipts. It counts overlapping receipts once and checks the reported
frontier against both matching native builds. For example:

```powershell
python -B "$tools/summarize_startup_coverage.py" --cpp-manifest $slotTable --checkpoint $promoted --independent-replay $batch 'receipt.json' --out $summary
```

Pass `--previous-checkpoint`, `--ordered-batch DIRECTORY MANIFEST`, and
`--diff OUTPUT` to compare promotions. The diff checks ordering, original
slot targets, graph pins, and the hashes of the receipts used in promotion.

For an explicit comparison against a pinned graph export, pass the pins
JSON and the newly exported directory.

```powershell
python -B tools/source-reconstruction/verify_graph_export.py full-graph-pins.json fresh-graph
```

Use a `directory` field pointing to the reference export and a `sha256`
object keyed by `graph-manifest.json`, `pcs.u32le`, `edges.u32le`,
`switches.u32le`, `ingress.u32le`, and `ingress-provenance.u32le`.
Take those digests from the accepted reference. Full verification checks
the manifest bytes, all five streams, and the ingress metadata. Older
three-stream pins still work and report `full_graph_pins: false`. New
portable handoffs write all six digests into `graph-pins.json`. Use a
consumer with full graph pin support for these handoffs. An existing
entry review can still accompany a full handoff when its historical
three digests match. Accounting reports retain the review's own pin set.
Ordered prefix coverage and independent behavior coverage are reported separately.
