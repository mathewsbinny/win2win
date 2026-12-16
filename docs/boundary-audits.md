# Guest boundary audits

## DirectInput startup

The optional Windows `directinput8_program` conformance test compares a
native PE32 fixture with Win2Win's translation. In addition to the input-data
and COM checks, it exercises the Aurora startup ordering for both system
devices. Each case creates the device, sets its data format and cooperative
level, then records repeated acquisition, release of acquisition, and
reacquisition. The buffered reads cover a count-only call with flags zero
and a poll after unacquiring. The fixture compares return codes, output
canaries, and the x86 stack pointer across the COM call. It runs a small
program with its own window.

Run the guest ABI and boundary fixtures in a Release build configured with
`BUILD_TESTING=ON` and `WIN2WIN_CONFORMANCE=ON`.

```powershell
ctest --test-dir build -C Release --output-on-failure -R '^(directinput8_program|directsound_program|waveaudio_callbacks|dxgi_program|user32_wsprintf_program|vc80_scanf_program)$'
```

DirectSound checks the ordinals used by the game, callback observations,
and stack cleanup for creation and device-ID lookup. The WinMM callback
fixture checks open, done, and close ordering. DXGI checks HRESULTs and
resource readback across copy, map, and unmap operations. The `wsprintfA`
and VC80 `sscanf` fixtures compare stack cleanup and output with native PE32.
Some fixtures require a compatible audio endpoint or the VC80 redistributable.

## Synchronization wait state

The optional Windows `wait_alias_program` conformance test compares
native PE32 with cooperative and multithreaded Win2Win. Wait-any
accepts repeated handles and aliases, returns the first ready slot,
and consumes an auto-reset event once. Wait-all rejects repeated
objects with error 87 before consuming any signal. The fixture also
checks the COM result index on success, timeout, failed waits, and
an empty handle array. An archived runtime first diverged on wait-any,
returning `WAIT_FAILED` and leaving the event signaled. The fixed runtime
matched all 23 observations in ten fresh launches per mode. The
abandoned-mutex cases verify the wait-any slot, wait-all status, ownership
transfer, and release after thread exit. COM reports the abandoned slot and
maps a nonzero saved last error to its HRESULT, while the new owner retains
the mutex.

## Windows SDK stack signatures

Generate an import report using the same Win2Win build being audited.
Use an x64 Visual Studio developer shell so `dumpbin.exe` is available.

```powershell
win2win imports target.exe imports.json
python tools/audit_stdcall.py imports.json --sdk-lib 'C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x86' --output sdk-audit.json
```

The audit compares registered bridge slot counts and stack cleanup with
unambiguous decorated SDK symbols. It reports mismatches, unavailable
libraries, and undecorated or ambiguous symbols separately. Ordinals, COM
methods, lifted exports, and declarations without a matching SDK symbol
need their own evidence. A mismatch produces a nonzero exit after writing
the report.

To audit all declared profiles in one run, supply an installation root and
the manifest of relative paths and SHA-256 pins. The BFBC2 profile includes
Bink. The runner records a result for every profile and fails if an input
is missing, its hash differs, or a comparable signature mismatches.

```powershell
python tools/audit_import_profiles.py --manifest tools/import-profiles.json `
  --root 'C:/Games/Battlefield Bad Company 2' --tool build/win2win.exe `
  --sdk-lib 'C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x86' `
  --output import-profile-audit.json
```

## PCRecomp entry recovery

Use the checkout's `tools/lift/recover.py` as a second decoder for a bounded
window of one PE32 image. The known-source file contains a start VA and an
exclusive end VA per line. Each source entry must be present in the pinned
Win2Win PC map.

```text
python tools/pcrecomp_entry_audit.py target.exe --image-sha256 IMAGE_SHA256
  --pcrecomp PCRECOMP_CHECKOUT --window START_VA END_VA --sources sources.txt
  --pcs pcs.u32le --pcs-sha256 PC_MAP_SHA256 --output entries.json
```

Enter that command on one line. The report records the input and PC-map
hashes, the exact recovery script hash, and whether each suggested entry is
already a pinned instruction boundary. For references found in the supplied
source ranges it records the source bytes, whether the source is pinned,
and whether the reference was a direct transfer, an immediate store, or
another address literal. An immediate store proves installation of an
address. Require evidence of a consumer before treating it as dispatch.

Use `tools/discovery_score.py` on a purpose-built PE32 image and its linker
MAP. Mark each fixture symbol as primary or alternate. The two analyzers
run without fixture seeds. The report lists missed primaries, alternate
entries, and unexpected entries independently. In the MASM probe, both tools
found the three referenced primaries and one alternate, and both omitted
the unreferenced primary. An unobserved entry therefore needs evidence of
use, such as a pinned transfer or a traced callback, before promotion.

Build the probe in an x86 Visual Studio developer shell.

```powershell
ml /nologo /c /coff tests/discovery_probe.asm
link /nologo /nodefaultlib /machine:x86 /safeseh:no /subsystem:console /entry:probe /map:discovery_probe.map /out:discovery_probe.exe discovery_probe.obj
python tools/discovery_score.py --tool build/win2win.exe --pcrecomp ../pcrecomp `
  --image discovery_probe.exe --map discovery_probe.map --output discovery-score.json `
  --primary _probe --primary _primary --primary _secondary --primary _uncalled `
  --alternate _alternate
```

## Incremental and unity measurements

`tools/measure_seed_refresh.py` records actual Ninja object compiles after
one seed update. It checks for lost PCs, edges, and switch targets between
the probe's before and after graphs. `--probe-entry` changes the entry RVA
in a private PE32 copy for bounded real-source measurements. That copy
is used for object compilation only. `--pcs` and `--pcs-sha256` check that
the probe's resulting PCs are members of the accepted full graph.

Add `--generated-build` to build the emitted `recompiled_program` target
and measure the real refresh. The report separates generated objects,
PCH work, runtime objects, and links. The refresh timing includes any
automatic CMake reconfiguration. The tool saves Ninja logs and checks
that an immediate follow-up build does no work. The object budget counts
generated C++ objects in this mode. Use repeated `--base-seed` arguments
for the existing seeds and `--unity` to measure address-grouped unity.
The report identifies unchanged sources rebuilt inside a unity object.
Use `--range-kib` to compare guest address range sizes on the same seed
change and image. With `--unity`, `--unity-batch-size` sets the cap for the
same generated target. The receipt records the range size and any
explicit unity cap. CMake's address-grouped build uses fixed source slots
to enforce the cap without renumbering existing groups on refresh.
Add `--standalone-unity-range N` to run a paired measurement that
compiles the selected address group as individual objects in the second
build. Use `--generated-build --unity` and repeat the option for more than
one group. The decimal group ID is the guest address divided by 131,072,
rounded down. Both builds start with the same seeds and run the same
refresh. The receipt checks emitted code, the refreshed instruction map,
and actual Ninja group changes. It reports how many bytes of unchanged
C++ each build recompiled alongside the warm refresh timings. Both builds
must link and then produce an idle follow-up build.
The tool compiles and links the target without starting it.

An authored PE32 seed update kept the dispatch object and one range compile
in both trials. At 16 KiB, the range compile repeated the existing entry
body. At 4 KiB, Ninja reused that object and compiled only the new range.
With unity disabled, one matched refresh took 23.7 seconds at 16 KiB and
1.4 seconds at 4 KiB. Both linked executables were 5,344,768 bytes, used
the same instruction-map digest, and returned 42, matching the original
routine in Unicorn. Both follow-up builds were idle. This measures a
seed that lands in a separate 4 KiB range inside the same 16 KiB range.

With 4 KiB sources and unity enabled, the same authored seed update took
24.3 seconds with a cap of 16 and 1.2 seconds with a cap of two. Both
refreshes included dispatch and a relink. The cap of two compiled a new
unity object and reused the existing object. The generated sources,
instruction-map digest, executable size, and fixture result matched.
Both follow-up builds were idle.

In an authored PE32 comparison, each mode rebuilt two objects and
linked once. The ordinary unity build recompiled two unchanged sources
in the same address group. The standalone build avoided all 2,226 bytes
of that source. The refreshed code and instruction map matched, and
both follow-up builds were idle. This pair took 1.29 seconds in unity
and 1.22 seconds with the selected range split, including CMake
reconfiguration and linking.

`tools/measure_unity.py` compiles one full eight-file generated unity group
at batch sizes eight and four. It selects the group nearest the median by
emitted bytes and checks that file hashes match between trials. The timings
cover only the generated C++ objects and their precompiled header.

## BFBC2 compact guard measurements

The full Release MSVC build linked in 4h 4m 15s at 1,273,615,872 bytes.
Generated C++ shrank 46.5%. The 83 comparable completed unity objects took
35.5% fewer bytes before linking. All pinned graph records and 22 Verification
Mode tests passed. The standard checkpoint 1783 build was retired before
linking, at step 161 of 258.

The compact build reached the opening Aurora boat sequence using the opt-in
Bink hooks and foreground menu input. Over 55 seconds it recorded 49 presents
with a 1.03s median interval and a 1.77s p99. A matched original-versus-translated
measurement is planned for the future checkpoint 1784 baseline.

On eight representative generated files, compiling with unity batches of
four took 82.9s compared with 98.6s for a batch of eight. A separate bounded
BFBC2 seed probe reused both existing function-range objects and compiled
seven new ranges plus dispatch and main.

The same bounded probe now exercises the generated CMake target with
seed `0x11f7181`. Discovery grew from 92 to 1,392 pinned instruction
addresses while preserving the earlier boundaries, edges, and switch
targets. Ninja compiled seven new range objects and dispatch in a
27.2-second refresh that included reconfiguration and one relink. It
reused the two existing ranges, main, the PCH, and the runtime objects.
The longest range compile was `fn_range_1149.cpp` at 25.4 seconds.
The next build had no work.

The guard now takes the inline path only while its whole-region proof
matches the current executable epoch. The shared slow path invalidates
that proof and performs the existing byte check. In alternating MSVC
`/O2` compiles of the same two generated files without a PCH,
`fn_range_1149.cpp` fell from a 17.71-second median to 16.01 seconds,
and `fn_range_1123.cpp` rose from 11.13 to 11.95 seconds. Combined object
bytes fell from 743,015 to 719,316. An authored loop executed 60,000,004
translated guest instructions in both builds with identical process
reports. Across 12 timed launches per build, the median was 250.0 ms
before and 249.7 ms after, with overlapping ranges.
