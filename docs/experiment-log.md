# Win2Win experiment log

See [current status](status.md) for the active verification results and next milestones.

## Offline compiler and runtime measurements

The experimental LLVM backend now reports emitted sites by mnemonic. In an
8,269-instruction BFBC2 sample, the aligned packed memory moves and optional
terminal returns increased LLVM emission from 5,518 to 5,742 sites. The sample
instruction and dispatcher hashes matched across the comparisons. The packed
move change reduced linked size by 19,968 bytes. Enabling terminal returns then
added 34,816 bytes. Native fixture comparisons cover exact resume behavior,
guest flags, byte guards, alignment and stack faults. A separate opt-in JZ/JNZ
pass brought the same sample to 5,951 LLVM sites. A follow-up for unsigned
conditions raised that count to 5,983. Re-adding one known seed to
the terminal-return sample rebuilt two C++ objects and one LLVM object in
each of three trials and restored all 660 generated source hashes.

On a call-heavy sample with 20,536 pinned sites, the terminal options
increased LLVM emission from 14,745 to 16,007 sites, including 703
returns. With Bink lifted, the paired 45,964-site sample went from
30,583 to 31,518 LLVM sites. Return observation keeps all 1,367 returns in
the C++ path in that variant. Both option comparisons preserved their
instruction-map and dispatch hashes.

Extending terminal branches to every EFLAGS-only condition raised the
call-heavy sample to 16,070 LLVM sites and the paired BFBC2 and Bink sample
to 31,629 sites. In the paired sample, JL, JLE, JGE, JG, JS, and JNS account
for the 111 additional sites. Both samples kept their instruction and
dispatch hashes. The authored software-memory comparison matched 1,340
C++ and LLVM snapshots, including 20 prefix faults. The 1,320 successful
snapshots also matched the x86 oracle. All six full graph pins matched.

Grouping one checked read with its conditional jump raised LLVM emission
from 31,629 to 32,527 sites in the 45,964-site BFBC2 and Bink sample. Both
sample dispatchers and instruction maps matched, and disabling terminal
branch fusion produced identical generated C++, headers, and LLVM IR.
All 4,192 authored C++ and LLVM snapshots matched, including 64 load faults.
All six full graph pins and 22 Verification Mode tests passed.

In the 8,269-instruction sample, the matched Clang and LLD warm build
medians were 11.38 and 11.23 seconds. The executable grew by 13,824 bytes.
The authored load-and-branch loop retired 12,000,002 instructions in both
variants. The baseline and fused median times were 54.23 and 51.75 ms
respectively, with overlapping ranges across ten alternating pairs. The
loop exercises a single comparison and branch pattern.

LLVM memory groups now end with eligible non-atomic scalar memory updates.
The read and write failures both publish the retired prefix and leave the
faulting instruction's flags untouched. A successful store commits the
flags and returns control to the next instruction guard. This raised the
BFBC2 and Bink sample from 32,527 to 32,731 LLVM sites, including 161
memory updates. Instruction maps and dispatch entries matched. All 120
authored fault-and-retry cases passed in each tested configuration, along
with all six graph pins and all 22 Verification Mode tests.

On the 8,269-instruction sample, matched Clang and LLD warm rebuild
medians were 11.37 and 11.44 seconds. The linked executable grew by
5,120 bytes. In two authored loops, register-prefix medians were 22.76
and 21.55 ms with overlapping ranges, and memory-prefix medians were
28.03 and 21.24 ms over ten matched pairs with identical guest state.

The experimental LLVM memory path also handles standalone flat,
non-atomic memory-destination arithmetic. The instruction guard charges it
once. A read or write fault keeps the faulting PC and the original flags.
A successful write commits the flags before the next instruction guard.
The pinned BFBC2 and Bink sample gained 186 LLVM sites and lost none,
reaching 35,928 of 45,964. All six full graph pins matched, the
instruction map and dispatch table were identical, and all 742 files
matched with LLVM disabled.

The authored arithmetic fixture matched 182 observations in each of six
runners, including narrow writes, same-PC fault retries, and a store
invalidating the next instruction's bytes. All 22 Verification Mode tests
passed. In ten paired runs of an authored ADD loop, elapsed time fell
11.29% by paired median. Both lanes retired 24,000,001 guest instructions
with identical state.

A matched warm Clang and LLD build reduced the linked sample from
24,006,144 to 23,945,728 bytes, including 59,968 fewer virtual bytes in
`.text`. One pair took 113.02 and 113.21 seconds with six jobs, rebuilding
32 C++ unity objects and 32 LLVM objects before each link.

Standalone flat read-only arithmetic now uses the same checked LLVM
memory path. This added 15 exact sites to the pinned BFBC2 and Bink
sample, including 12 ADD, two CMP, and one SUB, reaching 35,943 of
45,964. The 148 cross-block memory groups kept their existing grouping
rule. The instruction map and dispatcher matched, and all 742 files
matched with LLVM disabled.

The six full graph pins and 22 Verification Mode tests passed. Six
native runners matched 192 authored observations each, including 96
read faults with same-PC retries. In ten paired runs of the authored
ADD loop, elapsed time fell 1.71% by paired median with overlapping
samples and identical guest state.

Opt-in packed SSE memory runs reuse the existing aligned and
unaligned bridges within one basic block. The pinned sample emitted
30 groups containing 75 packed operations and gained 10 exact LLVM
sites, reaching 35,742 of 45,964. It lost no LLVM sites. Dispatch, the
instruction map and all six full graph pins matched. With the group
option off, all 865 files matched, including the exact PC stream.
Generated C++ and headers shrank by 4,322 bytes while LLVM IR grew
by 38,826 bytes. All 150 authored executions matched across three
runners and two slice modes. Cases include alignment and cross-page
faults, a cached XMM value before a fault, and a store overwriting the
immediately following guest instruction. All 22 Verification Mode
tests passed.

Across ten paired authored runs of 8 million iterations, grouping
reduced paired median elapsed time by 14.0% for a checked load,
PXOR and store, and by 17.0% for two consecutive checked loads, PXOR
and store. The linked fixture sizes were unchanged and 512 bytes
smaller, respectively. Guest state matched in every pair.

The matched Clang and LLD sample link grew from 23,977,472 to
24,006,144 bytes. Virtual `.text` grew by 24,976 bytes and unwind
records increased from 32,650 to 32,709. Language-handler records
remained at 2,409. One warm build pair took 105.46 and 104.37
seconds with six jobs, rebuilding the same six C++ unity objects,
six LLVM objects and one link. Both used the same runtime and PCH.

A direct packed-load trial wrote successful loads into saved XMM
state and removed 20 vector stack allocations. It matched all 186
authored executions and preserved the exact LLVM site set, instruction
map and dispatcher. Emitted IR fell by 17,423 bytes and the sample
linked PE shrank by 1,536 bytes. In ten paired runs per loop, elapsed
time rose 5.85% for load, XOR and store and 9.54% for consecutive
loads, XOR and store. The load-only loop showed no clear change. The
compiler retains staged packed loads.

Checked flat memory-source truncated IMUL now lowers through LLVM
for 16-bit and 32-bit operands. A failed read publishes the earlier
retired state and leaves the multiply destination and flags intact.
The BFBC2 and Bink sample gained 71 LLVM sites, including 53 IMUL
sites, reaching 36,695 of 45,964. It lost no sites. Both generated
option-off comparisons matched all 1,596 files across both
configurations. Six native runners matched 336 authored vectors each, including
cross-page read faults and same-PC retry. The full graph, dispatch,
and Verification Mode checks passed.

The separate terminal-call option can end an LLVM group with a checked
near call and reuse the normal C++ continuation. The BFBC2 and Bink
sample gained 853 LLVM sites, including 512 direct calls, reaching 33,584
of 45,964 sites. Both instruction maps and dispatch hashes matched, and
all six full graph pins matched. A disabled-option comparison matched
all 661 generated source files in the smaller sample.

The authored call fixture passed 12 cases in each memory and CPU storage
configuration, including stack-push faults, faults in the callee, and
budget stops around CALL. The authored nested-call loop retired 10,000,001
instructions in both variants. Its median moved from 75.77 to 77.28 ms
with overlapping ranges. In the 20,536-site call-heavy sample, warmed
Clang and LLD build medians were 27.04 and 27.27 seconds.
The linked size changed from 13,623,808 to 13,752,320 bytes (+128,512 bytes).
All 22 Verification Mode tests passed.

The same option now also lowers standalone 32-bit relative CALLs
through the checked stack push and shared C++ continuation. The pinned
BFBC2 and Bink sample gained 681 CALL sites and lost none, reaching
36,624 LLVM sites out of 45,964. The number of LLVM calls rose from
512 to 1,193. The instruction map and dispatcher matched, and with
terminal calls disabled all 865 generated files matched byte for byte.

The six full graph pins and all 22 Verification Mode tests passed.
Six native runners matched 18 authored observations each. These include
a cross-page stack fault and retry, a callee memory fault, short and
prepaid budgets, nested returns, and a return-address push that changes
the callee's executable bytes. Indirect calls and observed import
thunks kept their C++ paths.

In ten paired runs of the authored nested-call loop, standalone LLVM
calls took 3.43% longer by paired median with overlapping timings.
Both lanes retired 32,000,001 guest instructions with identical state.

The linked sample grew from 23,955,968 to 23,989,248 bytes. One
matched Clang and LLD warm build pair took 114.89 and 114.04 seconds
with six jobs. Both rebuilt 103 C++ unity objects and 103 LLVM
objects before linking, with identical runtime and PCH artifacts
and unchanged unwind counts.

Standalone calls now pass their return PC to one generated LLVM
helper. The pinned sample replaced 681 per-site definitions, reducing
emitted IR by 376,423 bytes and C++ and headers by 79,138 bytes.
The exact LLVM site stream, all six graph pins, instruction map, and
dispatcher matched. All 865 files matched with terminal calls disabled.
All 22 Verification Mode tests and the six-runner call fixture passed,
including the fault and retry observations. A checked-load-prefix
CALL fixture kept its LLVM body byte for byte.

The authored 48-call-site loop linked 3,584 bytes smaller and took
3.67% less time by paired median over ten pairs, with overlapping
samples and identical guest state. The authored nested-call timing
was inconclusive, and its linked size matched.

The matched Clang and LLD sample shrank from 23,989,248 to
23,936,512 bytes with unchanged unwind counts. One warm build pair
took 114.71 and 114.72 seconds. Both rebuilt 103 C++ unity objects
and 103 common LLVM objects before linking. The candidate built one
additional LLVM helper object. Runtime and PCH artifacts matched.

Sharing the ordinary and fused direct-call continuation removed 83,593
generated C++ bytes in the call-heavy BFBC2 sample and 137,793 in the
BFBC2 and Bink sample. All 33,584 LLVM sites, 121 LLVM modules, instruction
maps, and dispatch entries matched in the paired sample. The call-heavy
linked size went from 13,752,320 to 13,697,024 bytes.
Warm build medians were 27.90 and 27.25 seconds.
The authored nested-call loop medians were 77.14 and 74.89 ms, with
overlapping timing ranges. All 13 authored call cases passed with LLVM
enabled and disabled, including recursive entry after the last budget unit.
All six graph pins and 22 Verification Mode tests passed.

LLVM now lowers register-count SHL, SHR, and SAR, including narrow
registers, zero masked counts, and the runtime's defined-flag rules.
The paired BFBC2 and Bink sample advanced from 33,584 to 33,838 LLVM
sites out of 45,964. New shift coverage includes 71 SHL, 118 SHR, and
two SAR sites. The other newly emitted sites came from adjacent
instructions entering LLVM groups. Both sample instruction maps and
dispatch hashes matched. With LLVM disabled, all 721 generated C++
and header hashes matched in the call-heavy sample.

All 4,536 authored snapshots matched between C++, LLVM, and the x86
oracle for the architecturally defined state. C++ and LLVM also agreed
on raw flags and the diagnostic flag mask. Seven additional software
memory cases verified the register and flag state when the instruction
after the shift faults. The six full graph pins and all 22 Verification
Mode tests passed.

The call-heavy Clang and LLD builds linked at 13,697,024 bytes before
and 13,696,512 after. Two warm builds per variant had overlapping
times. A synthetic variable-shift loop retired 18,000,002 guest
instructions with matching final state. Median times were 42.54 ms
before and 25.39 ms after across 12 runs per build. This measures the
authored loop.

CBW, CWDE, CWD, and CDQ now lower in LLVM register and checked-memory
groups. The paired BFBC2 and Bink sample gained 45 LLVM sites, including
36 CDQ sites, reaching 33,926 of 45,964. The instruction map and dispatcher
matched. The smaller call-heavy sample linked at 13,702,144 bytes, up
1,536 bytes. Generated C++ and LLVM matched 36,608 authored snapshots
per flag-tracking setting, including side entries, budget stops, and
checked memory faults after sign extension.

LLVM now lowers register SETcc and register-to-register CMOVcc using
the same flag predicates as terminal conditional jumps. Memory forms
keep their checked C++ accesses, including a false CMOV whose source
read can still fault. The paired BFBC2 and Bink sample gained 59 LLVM
sites and reached 33,985 of 45,964. The gains include 42 SETcc and four
CMOVcc instructions. The instruction map and dispatcher matched. With
LLVM disabled, all 721 generated source and header hashes matched in
the call-heavy sample.

Generated C++ and LLVM matched the x86 oracle for 6,432 authored cases
per flag-tracking mode, including short budgets, side entries, faulting
memory forms, and a register SETcc followed by a faulting read. The
call-heavy sample grew by 2,560 linked bytes. A separate authored loop
retired 18,000,004 instructions with matched final state. Its medians
were 29.73 and 27.48 ms across 12 runs per variant, with overlapping
ranges. All six graph pins and 22 Verification Mode tests passed.

An existing checked LLVM memory group can now carry guest registers
across one contiguous basic-block fallthrough in the same slice. The
successor keeps its checked entry for branches and resumes. Store
boundaries still stop the group. A fault after the fallthrough commits
only the retired prefix.

The paired BFBC2 and Bink sample emitted 270 cross-block memory groups
and gained 48 LLVM sites, reaching 34,033 of 45,964. Both instruction maps
and dispatch hashes matched. The call-heavy sample grew by 41,472 linked
bytes. With LLVM memory lowering disabled, all 822 generated source and
header hashes matched.

The baseline and candidate matched 2,520 authored snapshots in each of
three runtime configurations, including direct entry, branch entry,
cross-page loads, limits and budgets, and both read faults. A separate
code mutation check rejected stale bytes on fallthrough and side entry.
An authored guest loop retired 21,000,002 instructions with matching
state. Its median fell from 73.10 to 64.01 ms across ten runs per variant.
The separate short-call probe had overlapping timing ranges in all three
configurations. All six graph pins and 22 Verification Mode tests passed.

Fallthrough grouping now checks whether the first successor instruction
uses a register written in the prefix as a memory address. Where that
check finds no use, the compiler splits only if it can still lower the
same instructions on both sides. This reduced the paired sample from
270 to 110 crossing groups and saved 334,062 generated bytes. The
call-heavy sample linked 29,184 bytes smaller. The exact sets of LLVM
sites, instruction maps, and dispatch hashes matched in both samples.
On three alternating warm rebuilds per variant, the call-heavy medians
were 29.09 and 28.01 seconds, with overlapping ranges.
The authored loop emitted identical C++ and LLVM IR. The three native
snapshot configurations, checked return and stale-code probes, all six
graph pins, and all 22 Verification Mode tests passed.

A subsequent check retains eligible crossings when a register POP uses
an ESP written by the prefix. The paired sample kept the same 34,033
LLVM sites and used 153 crossing groups. The call-heavy linked sample
grew by 6,144 bytes, leaving it 23,040 bytes below the initial broad
grouping. Eight Unicorn-backed snapshots matched, including faults on
the second word and dword stack reads and an exhausted budget. An
authored 21,000,002-instruction POP loop fell from 94.67 to 84.03 ms
median across 12 alternating pairs. All six graph pins matched and all
22 Verification Mode tests passed.

The LLVM backend now lowers register-only XMM bitwise operations,
wrapping packed adds and subtracts, and packed low-word multiply. The
paired BFBC2 and Bink sample gained 17 LLVM sites, reaching 34,050 of
45,964. Those additions include 14 XORPS sites, one PSUBW, and two
adjacent moves. Instruction maps, dispatcher hashes, and all six graph
pins matched. The call-heavy executable grew by 1,024 bytes. With LLVM
emission disabled, all 737 generated source and header hashes matched.

The previous LLVM and candidate C++ and LLVM runners matched all 44
Unicorn-backed snapshots in each flag mode, including a checked read
fault and budget-limited execution. On the authored 18,000,002-instruction
loop, the release median fell from 36.71 to 26.07 ms and the diagnostic
median fell from 35.87 to 27.27 ms over 12 alternating pairs per mode.
Final guest state matched. All 22 Verification Mode tests passed.

The LLVM backend also emits standalone checked MOVUPS, MOVUPD, and
MOVDQU memory cases. It uses the existing checked span for reads and
writes and keeps segment-relative forms in C++. This adds 16 MOVUPS
sites in the paired sample, reaching 34,066 of 45,964 LLVM sites.
Instruction maps and dispatcher hashes matched, as did the six full
graph pins. Native baseline, candidate C++, and candidate LLVM
matched all 56 authored snapshots in both software and hardware
memory configurations. Nine cases use the native Win2Win baseline
for page permissions or partial writes where Unicorn differs.
All 22 Verification Mode tests passed after rebuilding the runtime.

An isolated observed-return prototype moved 981 lifted-Bink returns to
LLVM with matching state and observation counts. A warmed authored loop
ran in 0.734 seconds before and 0.807 seconds with fusion. The prototype
remains isolated from the integrated backend.

The `windows-clang-release` preset uses a separate build directory and
disables differential flag metadata. The diagnostic preset keeps that
tracking. Both presets produced the same guest-observed EFLAGS and matched
the authored stop, resume and fault behavior. The release executable was
38,400 bytes smaller in that comparison.

The combined LLVM SSE, return and conditional-branch paths matched all 933
authored software-memory snapshots across flag tracking modes after omitting
the diagnostic defined-flag field. That includes guest EFLAGS and PUSHFD
stack bytes, faults, resumes and code invalidation.

The matched compiler comparison rebuilt 110 generated objects and relinked
with cached runtime objects. With identical Unity inputs, eight jobs and
flag tracking disabled, the warm medians were 43.22 seconds with MSVC and
10.49 seconds with clang-cl and LLD. The linked sizes were 7,268,864 and
9,409,536 bytes, respectively.

The `clang-llvm` comparison used Clang and LLD for both modes. It rebuilt
and relinked the pinned 45,964-site BFBC2 and Bink sample twice per mode
with six jobs and cached runtime objects. Both modes rebuilt 124 C++ objects.
The hybrid mode also rebuilt 121 LLVM objects covering 34,066 sites.
Linked size grew from 21,664,768 to 24,145,408 bytes. The warm median
rose from 90.19 to 126.88 seconds, and the clean build rose from 141.24
to 167.10 seconds.
The executable's `.text` section accounted for 2,369,536 of the added
bytes, while its x64 exception directory held 85 fewer records.
The instruction map and generated dispatcher shared the same source
hashes across the two modes. An authored PE32 matched in both modes,
retiring 11 guest instructions natively with zero interpreter fallback.
A second authored Win32 fixture wrote the same eight output bytes as the
original native PE. Both translated runners retired 53 native guest
instructions and made four API calls with zero interpreter fallback.

The sample already links with `/OPT:ICF`. Authored probes confirmed that
LLD folds identical IR functions from separate objects, including functions
that call the same native bridge. Explicit function sections and COMDAT
produced the same folded addresses. The opt-in
`--experimental-llvm-exact-aliases` option replaced 4,288 exact duplicate
definitions with aliases within their original shards.
That reduced LLVM IR from 25,592,283 to 21,274,080 bytes and preserved all
369 generated C++ files. The authored native probe preserved success and
fault behavior and every public entry name. The aliases share native
addresses, so a host profile can attribute duplicate bodies to the
canonical symbol.
For the five shards with the largest IR reductions, three alternating
compile-only trials per variant gave aggregate medians of 15.66 and
12.33 seconds. Combined COFF object size fell from 2,638,446 to
2,111,020 bytes, with all 10,167 LLVM entry names preserved.

With all 121 IR objects rebuilt and the same C++ and runtime objects
cached, two alternating trials per variant gave rebuild-and-relink
medians of 13.57 and 10.89 seconds. Combined IR object size fell from
4,243,274 to 3,515,387 bytes. The linked executable measured 24,145,408
bytes in every trial.

The integrated emitter reproduced the benchmark IR and kept the pinned
sample's generated C++, dispatcher, and LLVM coverage hash. With the
option omitted, all generated files matched the previous compiler byte
for byte. Both native versions matched Unicorn on 51 authored cases
covering checked read and write faults, branch and interior resumes,
and budget stops. Linker maps confirmed seven fixture aliases with
identical code folding disabled.

Checked LLVM groups with one possible fault position now emit constant
fault bookkeeping. This covers a single instruction as well as a
faulting instruction after a retired prefix. The wrapper reports the
exact faulting PC, publishes earlier retired instructions, and refunds
prepaid slots after the fault. Groups with several possible fault
positions keep their indexed PC tables.

The pinned 45,964-site sample contains 6,506 groups with one possible
fault position and 4,775 with several. The generated LLVM modules,
dispatcher, and backend coverage report stayed byte-identical. Generated
C++ shrank by 1,035,813 bytes, and the Clang/LLD executable shrank from
24,145,408 to 24,011,264 bytes.
In a separate linked experiment, adding `noexcept` to the generated LLVM
declarations produced the same executable size and exception-record
count as the baseline.

Both software and hardware memory variants matched Unicorn on 62
authored cases. Each native runner agreed across grouped and
one-instruction dispatch with prepaid and unprepaid entry. The cases
include a fault after a retired prefix, a refund for an unattempted
instruction, and distinct read and write faults at one guest PC.
All six BFBC2 and Bink graph pins matched, and all 22 Verification Mode
tests passed.

The opt-in `--experimental-shared-retirement-tails` option shares the
retirement and successor code when a successful sequential group reaches
the same tail as an ordinary instruction in its function. The pinned
45,964-site sample shared 11,631 exits through 11,423 tails and emitted
242,333 fewer C++ bytes. All 121 LLVM modules, the dispatcher, and coverage
matched. With the same Clang/LLD runtime and cached LLVM objects, the linked
executable shrank from 24,011,264 to 23,862,272 bytes. The reduction came
from `.text`. Generated files matched the previous compiler byte for byte
with the option omitted. The enabled and baseline runners matched Unicorn
on 66 authored cases in both the hybrid LLVM and C++ builds, across grouped
and one-instruction slices with prepaid and unprepaid entries.

The opt-in `--experimental-llvm-terminal-jumps` option lets a checked LLVM
memory group end at a relative direct jump. The C++ wrapper publishes the
decoded target after the prefix succeeds. The pinned 45,964-site BFBC2 and
Bink sample gained 153 LLVM-grouped instructions, from 34,066 to 34,219.
The instruction map and dispatcher matched. Generated C++ and headers grew
by 14,263 bytes and LLVM IR grew by 4,146 bytes. Omitting the option
reproduced the earlier generated project byte for byte.
With the same Clang/LLD runtime and optimization settings, the linked
sample shrank from 23,862,272 to 23,857,664 bytes. The measurement covers
this sample's executable size.

The baseline LLVM, candidate C++, and candidate LLVM runners matched 58
authored observations. They cover short and near jumps, independently
entered targets, stale executable bytes, budget cutoffs, and read faults
before a jump. These checks used software memory and tracked defined flags.
All six full BFBC2 and Bink graph pins matched, and all 22 Verification
Mode tests passed.

With diagnostic flag tracking disabled, folding constant-null flag
guards removed 9,074 checks from 117 of 121 LLVM shards. The matched
Clang/LLD sample shrank from 23,857,664 to 23,705,088 bytes, all from
`.text`. The runtime, dispatcher and instruction map matched. All 24
authored observations agreed across the original LLVM, folded LLVM,
C++ and Unicorn, including raw EFLAGS, read faults and budget cutoffs.

Register-source `SHUFPS` now uses the saved XMM state directly in C++ and
lowers to an LLVM vector shuffle. On the 45,964-site BFBC2 and Bink sample,
all seven `SHUFPS` sites and six adjacent `MOVAPS` sites moved into LLVM
groups. The dispatcher and instruction map matched. All 14 authored
observations agreed across baseline LLVM, candidate C++, candidate LLVM and
Unicorn, including NaN payloads, same-register shuffles and budget resumes.
With the same Clang/LLD runtime, the linked sample shrank from 23,858,176
to 23,857,664 bytes. The two builds rebuilt the same two C++ objects and
two LLVM objects before linking. The measured virtual `.text` size fell
by 80 bytes.

The LLVM backend now lowers register-source UNPCKLPS and UNPCKHPS as
integer lane shuffles. Memory operands still use the checked C++ path.
The pinned 45,964-site sample moved its one UNPCKLPS site into LLVM,
bringing the total to 35,622. The dispatcher and instruction map
matched. Three build variants each matched 30 authored x86 snapshots,
including same-register operands, NaN payloads, short budgets and
interior entry. The linked fixture stayed at 100,352 bytes.
In a matched Clang and LLD link, the pinned sample executable stayed
at 23,972,352 bytes and virtual `.text` grew by 208 bytes. Each warm
build rebuilt one C++ unity object and one LLVM object, then linked
with the same runtime. The single pair took 1.23 and 1.27 seconds.

The LLVM backend now emits 32-bit BSWAP without touching guest flags.
All eight BSWAP sites in the pinned sample moved to LLVM. Fifty-two
authored states matched Unicorn in each of three native variants,
including all eight registers, exact resume, short budgets, and a
fault after BSWAP retired.

Legacy register-only MOVD and MOVQ now use the saved XMM state directly.
The LLVM path zeroes unused XMM lanes and writes the full destination
GPR when copying out of XMM. Memory forms and MMX use their existing
paths. In the pinned sample, one MOVD and one adjacent MOV joined LLVM,
bringing the total to 35,632 of 45,964. All 25 sampled MOVQ sites stayed
on C++. Eighty-eight authored states matched Unicorn in each of three
native variants, covering lane zeroing, flags, short budgets and memory
bytes. Both batches preserved the dispatcher, instruction map and full
graph pins. All 22 Verification Mode tests passed.

The opt-in `--experimental-llvm-terminal-register-jcc` option added 1,389
unique LLVM sites to the 45,964-site BFBC2 and Bink sample, reaching
35,621. That includes 517 new `CMP` or `TEST` sites and 872 conditional
branches. LLVM computes the branch decision and commits guest flags
before the C++ wrapper publishes the successor PC. The instruction map,
dispatcher and all generated files with the option off matched.

The baseline LLVM, candidate C++, and candidate LLVM runners matched 65
authored cases with diagnostic flag tracking enabled and again with it
disabled. Those cases include overflow, parity, entry at the branch,
slice exits and partial budgets. The authored LLVM executable grew by
512 bytes in both tracking modes. On the pinned sample, generated C++,
headers and IR grew by 884,483 bytes. The option remains experimental.

The same opt-in now covers register SUB and DEC before a terminal
conditional jump. The pinned sample gained 69 terminal groups, from
890 to 959, and 96 LLVM sites, reaching 35,728 of 45,964. The instruction
map and dispatcher matched. Generated C++, headers and IR grew by
54,490 bytes. All 864 files matched when terminal register Jcc was off.
The 279 authored cases matched Unicorn in six variants and covered
incoming carry, signed overflow, partial-width arithmetic, short
budgets, independently entered branches, and memory faults. The linked
fixture grew by 1,024 bytes with diagnostic flag tracking enabled and
512 bytes with it disabled. The full graph pins and all 22 Verification
Mode tests passed.

A matched Clang and LLD build measured the cumulative BSWAP, register
transfer, and SUB/DEC branch changes against the earlier unpack build.
The pinned sample moved 106 sites from C++ into LLVM. The linked PE grew
from 23,972,352 to 23,977,472 bytes, with 4,496 more virtual `.text`
bytes and the same unwind record count. Both warm builds used the same
runtime and precompiled header, rebuilt 11 C++ unity and 11 LLVM
objects, and linked once at six jobs. One warm pair took 108.68 and
108.39 seconds. The 111.56-second cache rebase was timed separately.

With both mixed register runs and terminal register branches enabled,
one nonfaulting C++ instruction can precede the LLVM branch group under
the existing guard and retirement rules. Two pinned groups kept their
LAHF heads in C++ and moved four TEST and JP sites to LLVM, bringing the
sample to 35,732 of 45,964. Dispatch and the full graph pins matched.
All 864 files matched with mixed register runs off. The 397 authored
cases matched Unicorn in six configurations, including stale code,
interior entry and short budgets. The linked fixture was unchanged
with flag tracking enabled and grew by 512 bytes with it disabled.
All 22 Verification Mode tests passed. Both matched sample links were
23,977,472 bytes. Virtual `.text` grew by 192 bytes. One warm pair
rebuilt the same C++ and LLVM objects and linked in 1.36 and 1.16
seconds, with unchanged runtime and precompiled headers.

Enabling shared retirement tails together with register terminal Jcc
reuses the original branch's successor and retirement code at 890 sites.
Generated C++ shrank by 8,924 bytes on the pinned sample. All 121 LLVM
shards, the manifest, the dispatcher and the instruction map matched.
The native fixture matched 86 cases in each build and tracking mode,
including an equal-target branch, short budgets and slice exits. Its
virtual `.text` shrank by 176 bytes with tracking on and by 192 bytes
with tracking off.

Sharing terminal `CMP` and `TEST` flag calculations saved 191,154
LLVM IR bytes across 41 shards of the pinned sample. The opt-in kept
all 35,621 LLVM sites, exact aliases and dispatch output. All 107
authored cases matched baseline LLVM, candidate LLVM and candidate C++
with diagnostic flag tracking on and off. The linked test fixture's
virtual `.text` shrank by 32 bytes in each mode. Its PE size matched.
In a separate matched Clang/LLD build of the pinned sample, the opt-in
increased the linked PE from 23,979,008 to 23,980,032 bytes. Both variants
rebuilt 41 LLVM objects and used identical runtime artifacts. One warm
pair took 11.97 and 12.04 seconds, respectively.

With exact LLVM aliases enabled, inverse terminal branch conditions can
share the same mask test. Each generated caller applies its own sense
of that test. The pinned sample gained 39 aliases and emitted 33,635
fewer IR bytes. All 35,621 LLVM sites, 890 terminal branch groups, prior
alias names, dispatch and instruction-map pins matched.
All 296 authored cases matched on three backends with diagnostic flag
tracking on and off. The linked LLVM fixture's virtual `.text` shrank
by 368 bytes with tracking on and 320 bytes with tracking off.
With identical runtime artifacts, the linked Clang/LLD sample shrank
from 23,980,032 to 23,972,352 bytes. Virtual `.text` fell by 7,808 bytes.
The baseline preparation and candidate rebuilt different object sets.

Short straight-line slices ending in an external direct jump can reuse
the switch-free resume path. Each instruction retains its exact entry
address and guard. The pinned sample gained 22 such slices, emitted
944 fewer C++ bytes, and preserved all LLVM shards, the dispatcher and
the instruction map. The native fixture matched 18,720 observations
across baseline and candidate builds.
The matched sample links were both 23,972,352 bytes. The candidate
rebuilt four C++ unity objects and linked with the same runtime and
LLVM objects.

Incremental projects can opt in to compiling selected Unity ranges as
standalone C++ objects. In the pinned sample, selecting range 1024
replaced one Unity object with seven standalone objects. The other 124
C++ object targets and all 121 LLVM targets matched. The emitted code,
instruction map and dispatcher also matched.

In one warm Clang and LLD pair with six build jobs, rebuilding and
linking after touching all seven sources took 103.37 seconds in Unity
and 36.51 seconds as separate objects. Both executables were
23,972,352 bytes and had 32,650 unwind records. Virtual `.text` grew
by 176 bytes with separate objects. The runtime, PCHs, 121 LLVM
objects, and 124 unrelated C++ objects matched. The timing covers
one range and excludes cache preparation. On an authored Win32 PE,
the native original and both Unity configurations matched process
exit, stdout, and a 12-byte result file. Selecting one group rebuilt
two C++ objects and linked once with the same dispatch, instruction
map, and cached runtime.

In an authored nested CRT initializer, the throwing and deferred
software-memory paths matched the read fault, three retired instructions
in the inner callback, guest registers and flags, and the remaining
budget. Both attributed the failure to the inner API call at callback
depth two. Hardware parity for this nested fixture remains unverified
after the throwing baseline exited with Windows status `0xC0000005`.

The existing Clang compact-code option reduced the sample executable to
8,667,648 bytes. All 104 cached runtime objects and libraries matched.
Warm rebuild times overlapped. The authored register loop took 51.52 ms
with standard flags and 82.62 ms with the compact option. That option
remains a size-focused opt-in. Exact Clang -O2 saved 4,608 bytes in the
same sample and had overlapping rebuild and authored loop timing ranges
with the standard optimization level.

Guarded liveness tracks raw EFLAGS and the diagnostic flag mask separately.
A logical overwrite can kill a previous logical instruction's flag updates
while preserving raw AF. Arithmetic AF remains live when a later logical
instruction leaves its value intact. The liveness search keeps the existing
longer guarded group when the more precise rule would shorten it. The
alternating branch loop's medians were 35.29 and 35.82 ms with overlapping
ranges. A separate loop that repeatedly called a newly eligible logical
branch improved from 130.76 to 119.50 ms with matching final state.

Guarded liveness now tracks the five status bits read by LAHF and
overwritten by SAHF. Overflow remains live until a later instruction
overwrites it. Across both flag tracking modes, 696 authored native
observations matched the x86 oracle. The fixture added one guarded
group and checked short budgets, faults and stale code. The pinned
45,964-site sample reproduced all 864 emitted files byte for byte.

Guarded flag liveness recognizes immediate register shifts whose
masked count is one. These replace CF, PF, ZF, SF, and OF and clear
the diagnostic definition of AF while retaining raw AF. Authored
branch and short-budget tests cover the newly eligible proofs and
the zero-count, count-two, CL, and memory controls. The pinned sample
kept 227 cross-block flag groups and reproduced all 861 emitted
C++, header, and LLVM IR files byte for byte. The 1,440-case native matrix matched
across both analyzers, both flag-tracking modes, and grouped and
single-instruction execution.

The paired BFBC2 and Bink sample gained 38 guarded cross-block groups and
43 LLVM sites, reaching 33,881 of 45,964. Its instruction map and dispatcher
matched. The smaller call-heavy sample linked at 13,697,024 bytes before
and 13,700,608 after. This batch establishes linked size from matched build
settings. The build timing samples were collected under different load.

C++ and LLVM matched all 7,344 authored snapshots with flag tracking on
and again with tracking off, including short budgets, interior entries,
faults, and code invalidation. Guest state matched between tracking modes.
The x86 oracle agreed on defined state for the 4,563 unmodified, nonfaulting
snapshots. All six full graph pins and 22 Verification Mode tests passed.

The C++ register-residency probe matched local-copy and default snapshots in
both flag tracking configurations. The opt-in local copy increased
stack traffic and executable size in both memory modes of the release probe.
The default remains off. The x87 fast path uses one checked copy for the
verified load, comparison, arithmetic and exact-store cases. Native i386
fixtures check fault ordering and the resulting x87 state. Opt-in API lock
reports identify the initial holder when it can be attributed and record
bounded latency distributions for waits and hold segments. The offline
[report analyzer](../tools/summarize_api_lock.py) validates counts and
reports percentile bounds. Fast dispatch and nested callback reads share
the same cached logical cursor across duplicate file handles. An authored
fixture checked reads, relative seeks, and Win32 error handling across
both paths. Actual BFBC2 contention and gameplay
performance remain pending.

A fixture with an authored lock holder exercised real ReadFile dispatch
on a read-only file, its duplicate, and an independent file. In 12
matched fresh-process pairs, the independent fast read completed while
both locks were held. The two shared-cursor reads waited for their file
cache lock and later returned the expected bytes. The slow control
serialized all three reads on the process lock and attributed all
waits to the holder. This verifies the existing eligible fast read tier.
In a second authored fixture, all 72 synchronous writes used the process
lock, including independent handles. Pipe handle publication now takes
the file-table lock used by fast readers. The blocking named-pipe path
releases the process lock while a native worker can complete the operation.
The authored test reproduced the prior connection wait-budget fault,
and now matches native output in cooperative and multithreaded play.
Gameplay contention measurements remain deferred.

Fast x87 arithmetic now keeps eligible signed-zero cases in the exact
C++ helper. Addition and subtraction require the surviving normal
operand to fit the selected x87 precision. Multiplication and division
with a zero numerator preserve the signed zero, and other cases use the
existing native helper. The native i386 fixture and both x64 modes passed
68 control-word vectors and the sticky precision transition. All six
graph pins matched and all 22 Verification Mode tests passed.

In an emitted load, add, and store loop, the previous and revised fast
helpers took 165.15 and 39.92 ms for positive zero, and 166.78 and
40.08 ms for negative zero. The normal, subnormal, and quiet-NaN
scenarios kept similar medians, and each scenario matched guest state
across the native-helper and both fast builds. The revised fast loop
executable grew by 512 bytes. These medians cover 11 runs per variant
and input.

The opt-in x87 register grouping pass shares the state check and
retirement path across two to four adjacent FCHS, FABS, or FXCH
instructions. The pinned sample emitted 14 groups covering 42
instructions and added 3,929 bytes of C++. The instruction map,
dispatcher, LLVM coverage and all six graph pins matched. With the
option off, all 864 generated files matched.

In 400,000-iteration authored loops with normal inputs, the existing and
grouped paths took 10.49 and 8.90 ms for two operations, 12.08 and
7.09 ms for three, and 17.94 and 11.48 ms for four. These are medians of
nine samples per configuration. The NaN fallback cases had mixed
results. The three-operation all-NaN case rose from 279.50 to 284.73 ms.
All 72 untimed observations matched, including interior resumes and
pending exceptions. The two- and three-operation fixture executables
grew by 512 bytes each. The four-operation size matched. All 22
Verification Mode tests passed.

The register group helper now computes the final lane routing and sign
changes at compile time and reads each moved value before writing its
destination. Across the 14 pinned sample groups, the edit sequences
call for 45 final 80-bit value stores instead of 78 sequential value
stores plus three sign-byte updates. These counts precede host
optimization.

Five authored normal-input loops took 26.2% to 39.8% less time based on
eight paired runs per loop. The representative four-exchange loop
took 12.45 and 8.20 ms. NaN fallback timings varied within 1.6% by
paired median, with the three-operation all-NaN case slower. All 120
untimed observations matched. Two authored executables shrank by
512 bytes and three kept the same size.

Groups that move x87 values now validate all touched physical tags
with one mask check and reuse the exact values loaded for validation.
The isolated Clang probe for the five-lane exchange went from 20 to
10 reads of the x87 value fields. In ten paired normal-input runs of
8 million iterations, elapsed time fell 11.9% for the two-operation
loop and 18.6% for the five-lane exchange. The sign-only control's
loaded PE sections matched and its paired median stayed within 1%.
Both exchange fixture executables shrank by 512 bytes. All 48 short
comparisons matched, including NaN fallback and pending fault resumes.
MSVC also emitted fewer x87 state reads in the isolated probe and
used stack temporaries. The timing results cover Clang.

A register-only multiply trial increased C++ status-only eligibility from
161 to 162 slices on the same 8,269-instruction sample. The newly eligible
slice already linked without a language exception handler. Both builds had
1,658 handler-bearing unwind records and a 9,413,632-byte executable. The
trial ended without an eligibility change in the compiler.

Flat packed SSE memory moves now use the checked status bridge in C++
slices whose other operations also support a status-only exit. In the
8,269-site sample, four translated function bodies lost their language
unwind handlers, and linked size fell from 9,409,536 to 9,404,928 bytes.
The linked image gained six handler-bearing runtime entries in shared
memory fault bridges, for a net gain of two handler-bearing entries.
All 742 files from the larger BFBC2 and Bink control export matched
byte for byte. Native baseline and candidate matched 101 authored
snapshots in both memory modes with shared and local FastCpu state.
All six graph pins and all 22 Verification Mode tests passed.

In the software-memory runtime, aligned and unaligned packed SSE
bridges now share one exception scope per direction. The same linked
sample shrank by another 1,024 bytes, and handler-bearing runtime
entries fell from 1,587 to 1,585. Sharing was restricted to software
after an aligned-load regression in the hardware-memory microbenchmark.
The final hardware probe has byte-identical machine code with either
runtime library. The software probe ran 12 alternating pairs for each
access mode. Median paired cost fell 18.0% for aligned loads and 8.5%
for unaligned loads. Stores and cross-page operations stayed within
3%. All native packed-move cases, the six graph pins, and all 22
Verification Mode tests passed.

A broader status-only trial for nonfaulting register operations increased
eligible slices from 216 to 260 in the same sample. The linked executable
grew by 22,016 bytes, and handler-bearing unwind records increased from
1,581 to 1,582. The instruction map, dispatcher, and all six graph pins
matched, and all 22 Verification Mode tests passed. The trial patch was
left out of the compiler based on the linked result.

A selective register-residency trial held loop grouping and guest memory
checks fixed. Nine short loop-carried candidates appeared in the 8,269-site
sample. Four shared the tested pointer-chasing pattern. Both authored
variants matched 50,688 snapshots each, including side entries, stale
epochs, and software memory faults. Keeping two GPRs in locals moved their
writes out of the loop and produced the same linked size. Across 17
alternating runs, the state-backed and local variants took 118.74 ms and
123.71 ms median respectively, with overlapping ranges. The local variant
was left in the scratch experiment.

With deferred C++ stack faults enabled, flat read-only scalar ALU
instructions now send memory failures through the dispatcher before
updating guest flags or registers. The 8,269-site Clang and LLD sample
increased from 161 to 192 status-only slices. Handler-bearing unwind
records fell from 1,659 to 1,610, and the executable shrank by
6,144 bytes. The instruction map and dispatch hashes matched. With the
option disabled, all 555 generated C++ source and header hashes matched.

The 60 authored fault and retry vectors passed on each compiler variant
with software and hardware memory faults and with both CPU storage modes.
The fixture checked cross-page failures, prepaid instruction budgets,
flags and partial-register writes. All six full graph pins and 22
Verification Mode tests passed.

Non-atomic scalar updates to flat memory now defer both read and write
faults, and commit flags after the store succeeds. The 8,269-site
Clang and LLD sample rose from 192 to 216 status-only slices.
Handler-bearing unwind records fell from 1,610 to 1,581, and the linked
executable shrank by 3,072 bytes. Its instruction map and dispatch
entries matched. Hardware flat accesses send cross-page stores through
the checked memory path, including stores that touch executable pages.
The generated hardware configuration checks for that runtime capability.

The 120 authored read-fault, write-fault, and retry vectors matched
in each software and hardware fault configuration. They checked flags,
destination bytes, adjacent bytes, and guest instruction progress.
The hardware runtime suite verified executable invalidation and
cross-page permissions. All six graph pins and 22 Verification Mode
tests passed.

The status-only direct-call census covered 558 caller slices in a bounded
20,536-instruction BFBC2 sample. Of the 79 callers whose statically
chained callees already used status-only exits and whose own operations
passed the same checks, one linked with an unwind handler under
Clang and LLD. Lifting Bink eliminated this cohort in the paired sample.
The return observer blocked 77 callers, and the remaining two depended
on callees that needed the existing unwind path. This trial ended at
feasibility.

Experimental deferred C++ stack mode now checks flat memory-source
MUL and IMUL before writing the result or flags. Eight authored fault
and retry vectors passed with ordinary and deferred code, with software
and hardware memory faults, and with shared and local CPU state. The
8,269-instruction linked sample had one fewer handler-bearing unwind
record and grew by 1,024 bytes. The 45,964-instruction C++ sample moved
55 memory multiply sites to checked reads. Its handler count stayed
at 2,395 and its executable shrank by 5,120 bytes. The instruction map
and dispatcher matched in both samples. With both experimental changes
disabled, all 721 generated source and header hashes matched in the
call-heavy sample. All six full graph pins and 22 Verification Mode
tests passed.

The exact-resume prototype for short branched functions matched 1,344
authored x86 snapshots across both branch outcomes, interior entry, budget
stops, and returns to an interior PC. The linked fixture had the same size
with and without the prototype. A census of the 4,981,133 pinned instruction
boundaries against the checkpoint dispatcher found 13 structurally eligible
ranges, all in BFBC2. The 8,269-instruction compiler sample exercised none
of them, and its instruction map, dispatch, and emitted C++ matched. Normal
entry already uses a direct prologue path. Keep the existing exact resume
switch for branched functions until representative evidence shows a benefit.

The five-instruction straight-line resume trial selected 512 BFBC2
functions and reproduced all 2,560 of their pinned instruction boundaries.
The instruction map and dispatcher matched. The linked Clang and LLD
sample grew from 7,018,496 to 7,020,032 bytes. Two warm builds per variant
had medians of 5.66 and 5.88 seconds. The authored fixture matched 3,168
snapshots across both CPU storage modes, including all interior starts,
byte gaps, budget stops, faults, and code invalidation. Its head-entry
medians were 398.81 and 409.68 ms. Its interior-resume medians were 294.36
and 278.62 ms. The timing ranges overlapped, and all six graph pins and
22 Verification Mode tests passed. The compiler keeps the existing
four-instruction limit.

The runtime now bounds fallback dispatch lookup to a 16 KiB guest-address
window and its possible predecessor. Exact aligned heads still use the
existing dense index. The archived BFBC2 and Bink dispatcher needed 4,108
bytes for the new directory and kept the whole-table search for its sparse
suffix. Both runtime variants returned the same owner at all 4,981,133
pinned PCs and at four probes per archived range. All 858 emitted C++,
header, and LLVM IR files in the paired sample matched, including the
dispatcher. All six graph pins and 22 Verification Mode tests passed.

A scratch 4 KiB-window exact-head index preserved the resolved owner
at all 4,981,133 pinned PCs and four probes per 179,202 ranges. In
12 matched pairs, placing the optional lookup inside the existing range
finder cut fallback head lookup time by 45.12% and the authored dispatch
loop by 5.58% by paired median. Other lookup categories showed
roughly 2% to 3% slower times. The prototype added 246,792 heap bytes
and 1,024 linked bytes in the authored fixture. Index construction
medians were 0.53 and 0.77 ms.

The integrated index is available with
`-DWIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS=ON`. It is disabled by default.
Both settings passed the full pinned owner sweep and matched the authored
dispatch loop's 8,000,872 retired instructions and final state. Boundary
tests cover pages with 255 and 256 range starts and duplicate starts
whose last entry is empty. All 866 emitted files in the pinned sample
matched with the option off and on. All six graph pins and all 22
Verification Mode tests passed in the qualified builds.

In the archived-address lookup benchmark, main-image fallback heads
went from 148.44 to 87.87 ns median, interior PCs from 137.92 to 80.08 ns,
and gap misses from 155.18 to 86.96 ns. Dense-head timing ranges overlapped.
Index construction took 0.26 ms before and 0.39 ms after. The authored PE32
indirect-call loop retired 8,000,872 instructions in both variants with
matching final state. Its median fell from 195.61 to 183.35 ms across
eight runs per variant. The linked fixture grew by 512 bytes. Rebuild
generated objects and the runtime library together because the dispatch
index's in-memory layout changed.

Past the final directory window, fallback dispatch now searches the
sparse suffix and the final indexed predecessor. The 16 KiB directory
used 4,108 bytes on the pinned BFBC2 and Bink table. The baseline
and candidate matched owners at 4,981,133 pinned PCs and four probes per
each of 179,202 ranges. Across 12 paired runs, suffix heads, interior
addresses, and gap misses had 21%, 24%, and 20% lower median paired
lookup costs respectively. The probe linked at the same size. All six
full graph pins and all 22 Verification Mode tests passed.

The dispatch index now uses 4 KiB windows. On the archived paired
table this raises directory storage from 4,108 to 16,404 bytes.
Against the 16 KiB suffix implementation, median paired lookup costs
fell about 20% for main-image fallback heads and gaps and 25% for
main-image interior PCs. The same three runtime variants matched
the complete pinned-PC and ownership sweep. The authored indirect
call loop through 384 sparse targets retired 8,002,608 instructions
with identical final state. The combined change lowered median
paired loop time 5.9% against the original runtime. The timing
ranges for 16 KiB and 4 KiB overlapped on this suffix loop, and neither
probe grew on disk. All six graph pins and 22 verification tests passed.

The per-root seed trial cache reduced warm median time from 5.74 seconds to
1.80 seconds in an authored eight-candidate batch. The combined pinned layout
trial still runs against current inputs before publishing verified seeds.

The matched compiler measurement can now qualify both linked runners
before publishing its report. On an authored Win32 PE, the native original
and both generated runners exited with zero and wrote identical eight-byte
payloads. Both generated runners retired 53 native guest instructions,
handled four API calls, and recorded zero interpreter fallback. The
58-site fixture qualified the toolchains on a common output check.

## Historical private-target milestones (2026-12-10)

Windows x64 is the primary target. A private target-derived executable (`BFBC2Game Recompiled.exe`) has been generated, linked, and inspected as AMD64/PE32+ without partial mode; target binaries and identifying build details remain local.

Actual private-target execution on native Windows now reaches, interactively navigates, and plays through:
1. **Live Battlefield: Bad Company 2 Main Menu** across all top-level tabs, submenus, persistent settings (`COLOR BLIND` persisted to `GameSettings.ini` in `--profile-root`), `OPTIONS → ON FOOT`, `EXTRAS → CREDITS`, `MULTIPLAYER` (offline-safe under `--offline`), and `> VIETNAM` DLC modal.
2. **Live 3D real-time D3D11 rendering of Mission 1 ("Operation Aurora" / `sp_01`)** on `BFBC2Game Recompiled.exe` (Checkpoint 1781: **`4,732,708` admitted instructions**, **`481.2 MB` single standalone `.exe`**, **4.83× smaller** than Checkpoint 1780's `2,322 MB` across 3 DLL shards):
   - Opens live Win32 window in **`3.0 s`**, first D3D11 `IDXGISwapChain::Present` in **`9.0 s`**, Main Menu transition in **`51.1 s`**, clicks `SINGLEPLAYER → NEW CAMPAIGN → > START` at **`175.4 s`**, completes `sp_01` level load and renders the **live 3D Operation Aurora 1944 boat infiltration scene** (`bright=81.7%`, `nonzero=100.0%`, full skeletal animation, normal-mapped uniforms, lighting, ocean/clouds, `SAVING_` HUD, and opening dialogue subtitle *"Hey, you missed a spot, Wyatt."*) across **`281.3M` native instructions** and **`12.5M` API calls**, exiting cleanly via `WM_CLOSE` with **`exit_code = 0`** and **zero faults**.
   - Whole-function Unicorn differential verification passed **`5,123 / 5,136` vectors (99.75%) across 1,200 real BFBC2 functions** (0 Win2Win codegen bugs; remaining 13 diffs verified QEMU softfloat vs. x86 hardware) and **`366 / 366` (100%)** on Checkpoint 1781 (`--function-lift --fast-codegen` + `WIN2WIN_HW_FAULT_MEM=ON` + `WIN2WIN_FAST_AVX2=ON`).
   - Checkpoint 1782 (`4,781,198` admitted instructions, `+48,490` promoted statically from Operation Aurora's `missed_seeds_1779.txt`, plus O(1) inline-cached vtable dispatch and inline `--fast-x87`) linked as a private **509 MB** x64 runner with partial emission.

## Recent architecture, CFG, and runtime improvements

- **Checkpoint 1781/1782 performance & runtime milestones (`68c0786`):**
  - *`--fast-codegen` (`97337e0`, `2cc6efa`, `2779202`):* Opt-in mode for `--function-lift` emitting once-per-function `exec_epoch`-gated verification (including cross-page owned-page `verify_code_slow` caching), straight-line fallthrough with zero per-instruction `last_pc`/budget bookkeeping, and back-edge/call/ret-only slice checks — cutting BFBC2's compiled binary size **4.83×** (`2,322 MB` → `481.2 MB` single `.exe`) and fixing 8/16-bit `CMP`/`TEST`+`Jcc` flag-fusion operand masking (`904ea62`).
  - *O(1) direct-indexed dispatch + 1-slot indirect-call inline cache (`68c0786`):* `wr_lookup_fn()` resolves 16-byte-aligned function entries in O(1) via a lazily initialized 4-byte slot table, and indirect `CALL` sites in `--function-lift --fast-codegen` use a thread-local 1-slot inline cache (`_ic_va == s.eip`) to stay in host registers across C++ vtable calls.
  - *Opt-in inline `--fast-x87` (`68c0786`):* [fp_fast.hpp](file:///c:/Programming/Projects/win2win/include/win2win/fp_fast.hpp) lowers hot x87 ops (`fld`/`fstp`/`fadd*`/`fsub*`/`fmul*`/`fdiv*`/`fchs`/`fabs`/`fsqrt`/`fxch`/`fcom*`/`fnstsw ax`) directly to inline IEEE-754 `double` helpers without `FullCpuScope`, `m.lock()`, or MASM call-outs while maintaining exact FXSAVE binary compatibility.
  - *64-bit host-backed runtime & I/O (`79f5174`, `e22f79e`, `bc62889`):* Streaming RFC 1950/1951 `zlib` `inflate()` hotspot with 9-bit fast Huffman tables and 32 KiB sliding windows in 64-bit host RAM; zero-copy `ReadFile` and fast `SetFilePointer(Ex)` with per-file 256 KiB 64-bit host read-ahead caches and shared handle lookup outside the process-wide API lock; pooled 32-bit flat-arena transfer windows for D3D11 `Map`/`Unmap` (skipping initial GPU→guest readback on `D3D11_MAP_WRITE_DISCARD`) and DirectSound `Lock`/`Unlock`; O(1) `Direct3D11::wrap()` reverse index and O(1) 64 KiB Heap slab sub-allocator + `/LARGEADDRESSAWARE` 3.5 GiB guest VA support (`5ccb2c5`).
  - *Snapshot & packaging polish (`6a12224`, `57a23c1`):* `W2WPROC2` snapshots serialize full heap slab/bucket/freelist metadata; generated executables are named `<InputStem> Recompiled.exe` (e.g., `BFBC2Game Recompiled.exe`) with `/bigobj` enabled automatically on MSVC.
- **Architectural milestones (1-shot whole-binary lifting, native-speed runtime, semantic export):**
  - *Multi-signal CFG discovery & speculative overlap sandbox (`src/cfg.cpp`):*
    `--discover-rtti`, `--discover-data-tables`, `--discover-prologues`, and
    `--discover-all` with `validate_speculative_seed` automatic overlap
    rejection and in-code `.text` switch-table recovery. Recovers **`4,556,031`
    instructions (~99% of `BFBC2Game.exe` + `binkw32.dll`)** in **42 s** with
    **`0` diagnostics**.
  - *Automatic DLL sharding (`src/lift.cpp`):* Projects with `> 2,000` generated
    pages automatically split into `code_shard_0..N.dll` (`SHARED`,
    `WINDOWS_EXPORT_ALL_SYMBOLS ON`), bypassing the Windows PE32+ 2 GiB
    `LNK1248` limit and enabling ~25 s runtime-only relinks of
    `recompiled_program.exe`.
  - *Built-in Zydis fallback interpreter (`src/runtime/interpreter.cpp`):*
    Opt-in `--fallback-interpreter` + `--log-missed-seeds <path>` with full
    integer, SSE/SSE2/SSE3, MMX, and 80-bit x87 FPU dispatch.
  - *Tier 3C / Tier 4 codegen (`src/lift.cpp`, `include/win2win/compiled.hpp`):*
    Dead-flag elimination, `CMP`/`TEST`+`Jcc` flag-fusion, once-per-`exec_epoch`
    page-level code verification (`wr::verify_page_bytes`), cross-page
    `FastCpu&`+`FlatMem&` chaining, inline SSE2 intrinsics without
    `FullCpuScope` flushing, opt-in `-DWIN2WIN_HW_FAULT_MEM=ON` (hardware VEH /
    `VirtualProtect` faulted `FlatMem`), `WIN2WIN_FAST_AVX2`,
    `WIN2WIN_COMPACT_CODE`, and `WIN2WIN_PGO_GEN`/`WIN2WIN_PGO_USE`.
  - *Function-level lifting & semantic project export (`--function-lift`,
    `--semantic-index <json>`):* Groups lifted code by recovered functions
    (`fn_<name>_<va>`) with direct C++ `call`s across functions, binary-search
    `kFunctions[]` fallback dispatch, and automatic `.cpp` translation-unit
    organization (`tu_<source>.cpp`) + class/source comments from
    `build_function_index.py` / `semantic_rtti.py`.
  - *Lock-free MT Win32/CRT fast paths (`--play` / `--no-trace`, `--no-budget`):*
    Lock-free `memcpy`/`memmove`/`memset`, `Interlocked*`, real host
    `QueryPerformanceCounter`/`GetTickCount`/`GetCurrentThreadId`, lock-free
    `TlsGetValue`/`TlsSetValue`, and per-CS `std::atomic::wait`/`notify_one`
    `EnterCriticalSection`/`TryEnterCriticalSection`/`LeaveCriticalSection`
    bypassing `api_mutex_`, plus 64 KiB slab-pooled D3D11 COM object tokens
    saving 500+ MB of guest VA space.
  - *Pluggable native hot-spot registry (`include/win2win/hotspots.hpp`,
    `src/runtime/hotspots.cpp`):* Data-driven `HotspotRegistry` supporting
    opt-in `--fast-bink`, `--fast-zlib` (`adler32`/`crc32`), and explicit
    `--hotspot <name>=<va>` overrides.
  - *Full process snapshot & instant restore (`--save-snapshot`,
    `--load-snapshot`, `--snapshot-before-api`, `--snapshot-only`):* Self-contained
    `W2WPROC1` + `W2WSNAP1` binary snapshots capturing CPU, x87/SSE, TLS,
    heaps, CRT state, and all committed virtual memory pages.
- **Modular runtime translation units:** Deduplicated shared Win32 helpers into
  `src/runtime/win32_common.hpp`, split `src/runtime/win32.cpp` into focused
  modules (`win32_files.cpp`, `win32_sync.cpp`, `win32_threads.cpp`, and
  `win32_crt.cpp` with parameterized CRT module registration), and separated
  `ID3D11Device` / `ID3D11DeviceContext` (including draw/upload/state bridges)
  out of `d3dx_textures.cpp` into `src/runtime/direct3d11.cpp`.
- **Generalized CFG pattern recovery:** Extended `src/cfg.cpp` and
  `src/cfg_callbacks.cpp` to recognize `_initterm` and CRT callback
  imports across standard MSVC CRT DLL names (`msvcrt.dll`, `msvcr70–120.dll`,
  `ucrtbase.dll`) and to recover direct stack-forwarded callbacks (such as
  `__ehvec_ctor`/`__ehvec_dtor` immediate callbacks, preserving stack tracking
  across TEB `fs:[0]` writes).
- **Large-profile tooling:** Added `--seed-file <path>` in `src/main.cpp` and
  automatic spillover in `tools/dev_loop.py` to avoid Windows command-line
  length limits on profiles with thousands of seeds.
- **Hot-loop & codegen performance (preserving Verification Mode):**
  - *Tier 1 (runtime + `dispatch.cpp`):* Flat 4 GiB page-pointer table in
    `include/win2win/memory.hpp`, lock-free single-threaded `Memory` fast path,
    direct-indexed primary page function-pointer table in `dispatch.cpp`,
    async I/O poll throttling (`has_pending_io()` every 512 instructions + on
    API calls), and `--worker-quantum N` (default `1`; e.g., `--worker-quantum 256`
    on multi-threaded targets to amortize 608-byte `Cpu` context swaps) —
    cutting BFBC2 time-to-first-`Present` from **902 s down to 50–55 s (16.7×
    faster)** and lifting throughput to **~850M guest instructions/min**.
  - *Tier 2 (emitter + core headers):* Eliminated 608-byte `wr::Cpu` copies on
    ALU ops and `POP`/`POPFD` via 8-byte `FlagState` staging (zero-copy for
    register-dest and `CMP`/`TEST`), added lock-free `Memory::load`/`store`/
    `verify_code` fast paths (avoiding per-access RAII `Guard` EH frames in
    single-threaded mode) + branchless `wr::szp`, and added `Memory::exec_epoch_`
    + per-page instruction verification bitsets in `code_page_*.cpp` (still
    invalidating immediately on any executable-page write or protection change).
  - *Tier 3 (emitter + PCH):* Added CMake PCH
    (`target_precompile_headers(recompiled_program PRIVATE <win2win/compiled.hpp>
    <win2win/sse.hpp>)`), in-page `code_page_<N>_slice` loops with direct
    in-page `goto L_<va>;` / direct off-page `return;`, and `WR_NOINLINE` cold
    helpers (`tick_exhausted`, `verify_slow`) in `src/lift.cpp` — cutting
    first-`Present` to **22–26 s (~38× faster than baseline)**, boot-to-video to
    **3.5 min**, and incremental page rebuilds to **~45 s–3 min**.
  - *True Multi-Threaded Guest Execution (`--multithreaded`):* Implemented
    GIL-style 1:1 `std::thread` guest workers in `src/runtime/process.cpp`,
    `include/win2win/memory.hpp`, `src/lift.cpp`, `src/runtime/win32_sync.cpp`,
    `src/runtime/file_overlap.cpp`, `src/runtime/process_threads.cpp`,
    and `src/runtime/gui.cpp`. Guest CPU slices run in parallel across host CPU
    cores with lock-free `std::atomic_ref` guest RAM + retired 4 KiB page
    quarantine, hardware-atomic `LOCK` RMWs (`atomic_xchg` / `atomic_cmpxchg` /
    `atomic_cmpxchg64` / `atomic_rmw`), and `thread_local` per-page code
    verification caches; `api_mutex_` serializes Win32/COM/D3D11 handlers and is
    released during guest execution, nested callbacks, and all 5 blocking waits.
    Verified with a 4-thread concurrent `atomic_rmw` + `WaitForMultipleObjects`
    stress test (`20/20` CTest green) and across `59.79B` BFBC2 instructions.
  - *D3DReflect / Input / Offline toggles:* Raised `D3DReflect` object/child and
    `D3DX11` shader-blob caps to **65,536** (512 MiB bytecode budget), added
    opt-in `WIN2WIN_DINPUT_BACKGROUND=1` in `src/runtime/directinput8.cpp` for
    unattended DirectInput8 testing, and added opt-in `WIN2WIN_OFFLINE=1` in
    `src/runtime/winsock.cpp` and `src/runtime/winhttp.cpp` (instantly returning
    `WSAENETUNREACH` / `WSAHOST_NOT_FOUND` / `ERROR_WINHTTP_CANNOT_CONNECT` for
    non-loopback hosts while keeping 100% of the Winsock2/WinHTTP stack and
    `localhost`/`127.0.0.1`/`::1` connectivity intact).
- **D3D11/DXGI, DirectSound, Input, GUI, and Frame Capture:** Raised both D3D11
  and DXGI wrapped object caps to **65,536**; added `--capture-present-dir` and
  `--capture-present-every` in `src/runtime/dxgi.cpp` to stage backbuffer 0 via
  `ID3D11DeviceContext::CopyResource` and write 24-bit `.bmp` frames (plus a
  rolling `frame_latest.bmp`) even on headless/non-DWM desktops; added
  `ID3D11Device::CheckFeatureSupport` (features 0–4), `GetPrivateData`/
  `SetPrivateData`/`SetPrivateDataInterface`, `SetResourceMinLOD`, and 10
  `ID3D11DeviceContext::*Get*` pipeline state getters (`OMGet*`/`RSGet*`/
  `IAGet*`); fixed `ID3D11DeviceContext::GetData` (`>=` size) and
  `OMSetRenderTargets` null-array handling; added `CreateTexture3D`, buffer/3D
  SRVs, `CreateGeometryShader`/`CreateComputeShader`/`CheckFormatSupport`, and
  `IDXGISwapChain::GetDesc`/`GetContainingOutput`/`GetLastPresentCount` +
  `IDXGIOutput::WaitForVBlank`; added DirectSound8 COM interfaces, fixed
  wrap-around `Unlock` with `bytes2 == 0`, and returned `E_NOINTERFACE` for
  unwrapped native COM probes (e.g., `IKsPropertySet`); allowed/downgraded
  `DISCL_EXCLUSIVE` in `IDirectInputDevice8A::SetCooperativeLevel`; marshaled
  `WM_MOUSEACTIVATE`, `WM_APPCOMMAND`, `WM_*UISTATE`, `WM_INITMENU`/`WM_MENU*`,
  and `WM_SETTINGCHANGE`; and added `--profile-root` for isolated writable
  guest profile storage while keeping `--root` strictly read-only.
  - *Tier 3B Register Promotion (`wr::FastCpu`) & Flat 4 GB Virtual Memory
    Arena (`wr::FlatMem`):* Promoted `eax..edi`, `eip`, and `flags` into
    non-escaping local `wr::FastCpu` registers inside `code_page_<N>_slice`
    (with exception-safe `FastCpuSync` / `FullCpuScope`), added a contiguous
    4 GiB virtual arena (`src/memory_arena.cpp` using `VirtualAlloc` on Windows
    x64 / `mmap` on POSIX x64) with a 1 MiB L1-cached `flat_perms_` table,
    hoisted `wr::FlatMem fm(m)` into lifted slices, and added lock-free
    `flat_arena_` fast paths to `copy_in`, `copy_out`, and `fill` (SSE 16-byte
    loads/stores and `REP STOS`).
  - *Enhanced CFG Discovery & Guest-VA Hook Registry:* Extended `src/cfg.cpp`
    switch-table bound tracking to follow `MOV`/`MOVZX` register copies,
    8/16-bit and memory-slot `CMP` guards, and `jump_direct` merges; extended
    constructor vtable recovery to aligned subobject offsets, up to 128 slots,
    and 1-slot MSVC RTTI-backed vtables; added a PE `.reloc` read-only
    code-pointer sweep (`IMAGE_REL_BASED_HIGHLOW`); and added a zero-overhead
    opt-in guest-VA function hook registry (`register_guest_hook`,
    `unregister_guest_hook`, `return_from_guest_hook`) in `wr::Process`
    supporting both single-threaded and `--multithreaded` execution.
  - *Semantic Reconstruction & Whole-Function Unicorn Differential Testing:*
    Added `tools/semantic_rtti.py` and wired `--with-rtti` / `--with-strings`
    into `tools/build_function_index.py` (reconstructing MSVC RTTI + Frostbite
    `typeinfo`/`fieldinf` vtables, inheritance, and struct field layouts, plus
    source-string xrefs and section-guarded majority-voted `__FILE__` contiguity
    interpolation). Added `--diff-function <spec.txt> <out.json>` batch mode in
    `src/runtime/process.cpp` and `tools/diff_unicorn.py` to fuzz whole lifted
    functions side-by-side against Unicorn (QEMU x86) on GPRs, defined EFLAGS,
    `xmm0..xmm7`, and dirty stack/scratch memory bytes.
- **Historical verification:** The native Windows CTest suite passed **`21/21`** at this milestone.

The optional ReAgent control-plane integration now imports Win2Win function
indexes and CFG evidence without relabeling lifted code as decompiler output. It
exports binary-bound per-function evidence packets, assigns deterministic
generated-page-aware worker batches, and selects bounded trace-hot leaf cases
for the existing original-x86-versus-lifted-x64 harness. The first immutable
BFBC2 snapshot export contained 15,888 functions and 15,888 packets; see
`reagent-integration.md`. This is workflow evidence, not additional accepted
gate points or a gameplay claim.

## Historical published build evidence

Integrated source: `06e7e94343663af907a6a145a8504d0f49abf8c5`.
The new Windows/MSVC driver and profile are combined with the previously
published `7f6064e` runtime, unchanged at the implementation level.

- The actual private-target output was cross-compiled locally on Linux with Windows
  MinGW/GCC, using Win64 ABI helpers. A completed linker and two independent
  PE inspections establish a Windows x64 build, not Windows game execution.
- The combined native Windows/MSVC build route passed run `37167613799`:
  seven driver-test groups and original/recompiled synthetic window/frame
  comparison. Both fixture programs ran on Windows with identical pixels.
- The existing `7f6064e` implementation previously passed 20 native Windows
  MinGW suites in run `37165676428`. Those finite synthetic/runtime tests
  are not a fresh run of the real game.

The driver explicitly selects x64, checks the produced EXEs, retains logs,
protects the original input/existing output, and never launches a guest by
default. See `docs/windows-x64-first.md` and
`verification/windows-x64-build.json` for commands, identities and limitations.

Game-derived outputs remain private. No original executable, assets,
disassembly or generated game source/executable was uploaded to hosted CI
or committed. The original executable remains required as guest data.
