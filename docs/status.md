# Current status (2026-12-16)

Win2Win takes shipped PE32/i386 binaries as input and generates native Windows
x64 projects while preserving 32-bit guest state. The scoped maintenance pass
closed at `0008f56`, with all six BFBC2 and Bink graph files preserved and all
22 Verification Mode tests passing. The original game, generated projects,
runners, and raw traces are retained locally. See the
[fresh architecture audit](architecture-audit.md) for current priorities.

## BFBC2 and Bink offline audit

### Discovery

The accepted graph contains **4,981,133 instruction boundaries**. Checkpoint
1783 used the exact set of **5,058 explicit seeds** and emitted the complete
pinned instruction map. The accepted graph retains **4,230 protected archive
boundaries** and accounts for **635,704 direct source sites**. The retained
instruction, edge, and switch-target files match their accepted fingerprints.

The pinned graph index audit accounts for all **98,130 raw index rows**.
It records **97,530 admitted entries**, **30 historical exclusions**,
**24 packed-text values**, and **546 reviewed open entries**.
The admission rate among the 98,100 entries after historical exclusions is
**99.42%**. Each open entry has an evidence-backed disposition.

The report-only trial for callback `0x011cd0bc` reserved the pinned instruction
spans and preserved all 65 boundaries lost in the prior trial. It blocked four
competing decodes and retained every pinned switch pair. The gate still
rejected the batch with 585 unliftable new boundaries and 313 newly open
indirect sites. Its 257 recorded edge losses were prologue and RTTI candidate
edges, which the pinned edge stream excludes. The callback remains open.

The optional combined seed conflict probe holds competing roots and
rechecks their remainder against the full pins. In an authored PE with
three HIGHLOW-backed vtable candidates, two overlapped and the independent
candidate passed the remainder trial. A fresh scan of the pinned BFBC2
image found 282 RTTI tables and 468 distinct targets. Of the 464 targets
already on instruction boundaries, two lack function-entry evidence.
All four unindexed candidates (`0x011460f0`, `0x0114df80`, `0x01161450`,
and `0x011749b0`) failed isolated layout-preserving trials. Each reached
the same 585 unliftable boundaries and 313 newly open indirect sites.
The trials lost no pinned instructions, roots, or switch pairs. Their
edge losses and unresolved expansion prevent seed promotion. The
initialized table target `0x012b2ac0` still needs a trusted dispatch
route through its unpinned wrapper and direct dependency.

The batch report groups isolated trials by the exact sets of unliftable
boundaries and newly open indirect sites. The four archived RTTI candidates
share one such set. The per-root records preserve their different losses,
including one forwarded callback edge lost only by `0x011460f0`. All four
trials remain rejected. A fresh layout-preserving control with only the
5,058 baseline seeds added no boundaries, switch pairs, or open sites
and preserved every pinned boundary, root, and edge. It reproduced
none of the 585 unliftable boundaries or 313 open sites shared by the
four archived trials. The seed batch can repeat this comparison with
`--audit-layout-control` and record exact per-root address differences.

The native branch projection for `0x011460f0` excluded paths to 552 of
the 585 unliftable boundaries and 259 of the 313 newly open indirect
sites. Adjacent branch conditions accounted for 195 and 77 of those
sites, respectively. The report gives shortest recorded paths for all
33 surviving unliftable boundaries and all 54 surviving open sites.
Two newly inferred switch targets from the baseline indirect jump at
`0x01245364` start the shortest recorded paths to 26 of the 33 unliftable
boundaries. The archived table evidence maps selector values 0 and 9
to those cases. A bounded decode of both predecessors verifies that the
taken branch at `0x0124530c` tests the same 16-bit word the switch reloads.
That route selects case 0 if the word remains stable across the reload.
The branch at `0x01245343` tests a register value before the reload and
leaves the selector unconstrained. Archived traces contain neither
source-to-target pair.
The trial gate still rejects the seed with 123 recorded edge losses.

### Dispatch

The ledger accounts for **79,156 indirect sites**.

| Disposition | Sites |
|---|---:|
| Identified import boundary | 18,328 |
| Concrete static target evidence | 1,071 |
| Static target unresolved | 59,757 |

Runtime witnesses establish observed source/target pairs. An exhaustive target
set requires independent proof. Remaining work includes the initialization
paths for six legacy Winsock resolver slots, covering 21 callsites, and the
writer provenance of a cached factory object.

Offline fixtures have checked dispatch for 3,339 of 3,361 distinct archived
source/target pairs. An initial batch matched the transfer and the first
original target instruction for 2,909 new pairs. The latest batch checked
all 25 absolute-pointer pairs, including the first original instruction
for 24 of them. It also verified that instruction for 32 pairs that
previously had synthetic marker evidence. The two remaining marker
cases in these batches reach a second indirect transfer whose runtime
target needs more evidence. Of the 22 pairs without a checked fixture,
21 need a module fixture and one matches a pinned switch edge at
`0x0056a6f1` to `0x0056a798`. All six
graph pins matched and the batches admitted zero new roots or static
target sets.

### Differential correctness

All **4,981,133 pinned instruction sites** use typed lowering, with zero text
fallbacks and zero lowering rejections. All **22 Verification Mode tests**
passed on the audited source. The offline
audit rechecked and dispositioned all five archived differential failures,
including x87 and SIMD cases checked against native hardware. Four replay
cases for the latest admitted callback matched the x86 oracle. Each result
applies to its recorded inputs and execution path.

The latest source also improves guarded byte-remapped switch recovery, models
legacy Winsock resolver lookups, and raises a guest protection fault for scalar
user-mode port I/O. Generated code checks guest instruction bytes at runtime
and accounts for the execution budget precisely when a slice stops.

### Offline compiler and runtime measurements

The [experiment log](experiment-log.md#offline-compiler-and-runtime-measurements)
collects the LLVM backend, dispatch, and runtime measurements, including sample
sizes, tradeoffs, and verified checks for each trial.

The opt-in exact-head dispatch index passed the pinned owner sweep,
matched the authored dispatch loop's final state, and emitted identical
sample sources with the option on and off. Narrower fallback directory
windows improved archived-address lookup timings. See the experiment log
for storage, linked-size, and runtime measurements.

## Win32 source reconstruction

The [reconstruction roadmap](reconstruction-roadmap.md) lists the implementation
tasks and acceptance gates for readable C++, standalone Win32, and native ports.

The separate 98,358-row x86 source index has **14,249 byte-verified function
bodies**. A bounded BFBC2 startup checkpoint verified behavior for **2,989 of
2,989 non-null C++ initializer slots** in order. The standalone x86 menu,
playable level, and whole-game PE identity remain separate open milestones.

The first readable-source batch reconstructed the 16-byte resource
object and its non-leaf initializer at `0x01386000`, which calls the base
initializer at `0x004f0660`. All ten inputs matched the original in the
rebuilt native Win32 probe and the compatibility x64 function harness.
The Win32 checks covered returned object identity, stack cleanup,
nonvolatile registers, and the entire 16-byte object including its untouched
tail. The batch verified all six graph pins, 18 instruction boundaries,
and the direct call and observed return. The native C++ bodies linked at
31 and 36 bytes against two 29-byte original bodies, with zero relocation
differences. This batch establishes bounded source-level equivalence.
The exact-byte ledger and whole-game coverage are tracked separately.
See [the resource object fixture](../tools/source-reconstruction/README.md#verify-the-named-resource-object).

The independent authored Win32 PE reused the recovery record and verifier
with ten matching inputs in both Win32 and compatibility x64, 12 constructor
instruction boundaries, and two identical exports of all six graph pins. Its two original functions were
20 and 21 bytes and the recovered bodies linked at 29 and 23 bytes. Both
pairs had zero relocation differences. The native hybrid run linked the
original assembly into a dynamic-CRT host, called a static-CRT DLL, and
received callbacks across the C ABI. It passed the stack, register,
ownership, callback lifetime, and failure cleanup checks, including retry.
A shared-CRT control failed the CRT isolation check as intended. The
authored fixture uses modern MSVC toolchains and leaves BFBC2's
`MSVCR80.dll` integration open.
See [the hybrid fixture](../tools/source-reconstruction/README.md#verify-the-independent-win32-hybrid-boundary).

The resource-object record now binds each guest vtable write to a scoped
symbol. Verification checked seven original slots for each table and
ten distinct pinned executable addresses. All ten constructor inputs still
matched, and a native x64 smoke test compiled and ran the same source with
the Win32 layout assertions guarded. Native vtable lowering remains open.

The private BFBC2 PE records linker version 8.0, 225 imports from
`MSVCR80.dll`, and 30 from `MSVCP80.dll`. Its two x86 VC80 manifest requests
resolve on the audited host to `MSVCR80.dll` file version 8.0.50727.9680.
An authored native probe checked eight seed inputs twice, cdecl stack
cleanup, separate `errno` storage, and VC80-owned allocation and release.
Three of those native random results drove the next offline registration
batch with controlled FILETIME inputs. Original and rebuilt prefixes
matched through `srand` and `rand` and the store of the random word, adding
17 instructions, 68 exact executed bytes, and eight ordered guest writes
per input. All six pins matched. Replay stops just before the call at
`0x004f3f2d` to `0x004eec70`. The cold path after that handoff and the
full BFBC2 hybrid integration remain open.
See [the VC80 activation probe](../tools/source-reconstruction/README.md#verify-an-original-vc80-activation-context).

The next registration batch emitted the 186-byte helper at `0x004eec70`
exactly and matched 34 additional instructions, 161 executed bytes, and 24
ordered writes per input through six modeled Win32 API calls. The native
probe supplied the API observations. The computer-name payload was
redacted while preserving its length and terminator. The original and
rebuilt paths formed the same 112-byte hash input and reached
`0x004eed0c` to call the hash update. A separate bounded replay of the
original update, compression, and finalization routines matched 21
independent MD5 vectors, including split inputs and padding boundaries.
That replay stopped before the hash update call.

The cold registration replay now runs the exact linked MD5 update,
compression, and finalization code, returns through the seed helper, and
publishes the initialized flag. Two checked cdecl memory operations model
VC80 `memcpy` and `memset`, using each image's own guest memory. Across
three startup vectors, the rebuilt and original paths matched 1,277
additional instruction steps, 3,668 executed bytes, and 110 ordered guest
writes per vector. The paired batch preserved 1,159 required pinned
boundaries and 1,140 graph edges. All six graph hashes and all 22
Verification Mode tests passed. Three fully witnessed exact bodies
entered the ledger. Three other bodies linked exactly and retain
unexecuted paths. Replay stops at `0x004fe15d` before its call to
`0x004eec00`. That batch left formatting and insertion open.

The registration formatter now reaches the insertion lock handoff at
`0x004fc69d` to `0x00508f50`. Five offline cases cover the cold advance,
same-tick and backward-clock retries, and restored clock state with
equal or earlier readings. Each produced the same 16-byte record in the
original, exact Win32 replay, and readable C++ probe. The same source
compiled as native x64 and matched those records. The original and rebuilt
replays matched 100–128 additional instruction steps, 314–429 exact
executed bytes, and 35–45 ordered writes per vector. They preserved 1,283
required pinned boundaries and 1,267 edges across the vectors and restored
the previously witnessed TLS slot 7 value before entering the lock.
The 99-byte formatter earned a ledger entry. The clock and insertion
bodies also linked exactly and retain unexecuted paths. All six graph
hashes and all 22 Verification Mode tests passed.
See [the registration formatter verifier](../tools/source-reconstruction/README.md#verify-the-bfbc2-registration-formatter).

The consolidated source comparison gate accepted the authored Win32
fixture and the bounded BFBC2 resource constructor with ten matched
inputs each. It binds all three results to the original image and vector
digests, includes the authored hybrid failure and retry checks, and lists
linked body byte and relocation differences separately.

The Ghidra 12.2 pilot recovered both non-leaf constructors and their
direct callees after importing the pinned boundaries, calling convention,
field layout, and guest vtable evidence. The restricted source emitter
produced C++ from all four candidates. Both generated Win32 probes
matched all ten native source cases for their fixture, and both
compatibility x64 comparisons passed on the same vectors. This pilot
qualifies two constructor families. Unresolved RTTI, full vtable extents,
and native inheritance layouts remain recorded.

The insertion batch follows both locks and TLS publications to the pool
allocation at `0x004fa9b2` in five retained startup vectors. Five further
controlled vectors reuse the verified reserve-pool initializer's backing
hash and image-initial registry count. In each, the linked image takes the
first node, writes the matching identifier, increments the count, restores
TLS and releases both locks in reverse order, and returns through
`0x0042a90f` to `0x004ba124`. The authored Win32 lock fixture passed
ten launches and 180 worker observations. The joined replay models the
lock and TLS APIs. The controlled return added 144–146 matching
instruction steps and 434–442 exact executed bytes per vector. It
fully witnessed the 107-byte insertion body and added it to the ledger.
The ten cases preserved 1,383 required boundaries and 1,362 edges
across all six graph pins. All 22 Verification Mode tests passed.
The naturally allocated game pool and live counter still require evidence.
See [the insertion verifier](../tools/source-reconstruction/README.md#verify-bfbc2-registration-insertion).

The standalone native x64 formatter gate builds an AMD64 PE32+ directly
from the recovered C++ with the static MSVC runtime. Its executable
imports only `KERNEL32.dll` and has no delay imports. The five original
offline and rebuilt Win32 cases matched in native x64, including clock
state and identifier bytes. Six shared failure cases matched exit codes
and diagnostics without partial output. The gate covers the formatter
module. The full native x64 application and full-application unattended
build remain open.
See [the standalone formatter gate](../tools/source-reconstruction/native_formatter/README.md).

The settings continuation resumed the controlled insertion return at
`0x004ba124`, carried the retained `ResourceManager` key and owner through
the this-adjusting thunk, and matched hash `0xdc72241c`. A projection of the
archived bucket table limited the comparison to bucket 18, its observed
`Monitoring` node, and the miss sentinel. The projection uses a controlled
address for the node's key bytes. The original and rebuilt lookup both
missed and reached `0x004fd688` before settings-cell creation. Five vectors
matched 290 additional instruction steps, 759 exact executed bytes, and 40
ordered writes each. They preserved 1,503 required pinned boundaries and
1,481 edges. The 53-byte hash function entered the exact-body ledger. All
six graph hashes and 22 Verification Mode tests passed.

The next controlled Win32 replay followed settings-cell creation through
the temporary key copy and the call requesting a 24-byte settings node
at `0x004f92b3` → `0x00420eb0`. Across five vectors, the original and
rebuilt image matched 726 additional instruction steps, 1,875 exact
executed bytes, and 115 ordered writes per vector. Discovery checked 382
additional pinned boundaries. Dispatch checked 373 pinned edges per
vector and recorded return and modeled-import continuations separately.
All six full-graph hashes matched. Six copied code ranges matched
byte for byte with zero relocation rows in either image. The controlled
table used the archived occupancy of 15 and growth threshold of 23.
Node allocation and publication, whole-PE identity, and standalone
startup remain open.

The [unattended formatter profile](../tools/source-reconstruction/native_formatter_profile/README.md)
takes a local original PE and its six graph pins, runs fresh bounded
offline original-function replay, and builds fresh Win32 and AMD64
executables from the checked-in C++ in one command. All five matched
inputs and six shared failure cases passed. Three wrong-input controls
failed before the build. The profile gate covers the formatter module.

The authored Clang width gate uses an AST-backed host-address annotation
to authorize two type edits. The original and rewritten Win32 behavior
matched, and the native AMD64 probe retained a value above the 32-bit
range. The gate rejected a pointer cast into a fixed guest word and a
guest layout whose pointer offset would change. Applying width rewrites
to recovered modules still requires evidence for their address semantics
and layout consumers.

The [native AMD64 resource consumer](../tools/source-reconstruction/native_resource_object/README.md)
matched all ten pinned original, freshly rebuilt Win32, and native AMD64
16-byte snapshots. Two additional opaque-tail vectors matched fresh
original replay, and three malformed-input and six ownership and buffer
controls passed. The bridge keeps native ownership behind an opaque handle
and serializes the guest vtable tag as a 32-bit value. The
[Clang type audit](../tools/source-reconstruction/recovered_type_audit/README.md)
confirmed the resource and formatter widths on i686 and AMD64, verified
the method ABI from emitted IR, and rejected three unsafe widening or
narrowing cases. Native virtual layout and original caller lifetime remain
open.

The authored Win32 startup gate enters through the original PE entry
point and checks eight recovered routines and one TLS callback against
the Win2Win graph. The original, rebuilt, and alternate-base images
matched across 30 native launches. Three malformed cases were rejected
before emission. Exact function bytes matched for five of nine routines
at the original base and zero of nine at the alternate base. Each
rebuilt image added 21 relocation sites and removed 21 original sites.
Both whole PE comparisons differed.
See [the PE startup gate](../tools/source-reconstruction/README.md#verify-recovery-from-a-real-pe-entry-point).

The [BFBC2 CRT startup guard and lock](../tools/source-reconstruction/README.md#verify-the-bfbc2-crt-startup-guard-and-lock)
now have native fixture gates. The batch checked all six graph pins,
62 ordinary instruction boundaries, 72 direct edges, four import
sites, and four static SEH ingress records. Three guard cases and
eight lock cases matched original offline emulation across 40 native
fixture launches. The reference and recovered function bytes and
whole-PE bytes differed for both fixtures. The guard fixtures had
three matching relative function relocation sites and the lock
fixtures had zero. The lock gates the handoff to the C and C++
initializer callbacks.

The [C initializer gate](../tools/source-reconstruction/README.md#verify-the-three-bfbc2-c-initializers)
runs the three recovered original C initializer bodies in table order
through the recovered startup lock, starting at the authored Win32 PE
entry point. Four original offline cases matched ten fresh native
launches. The fixture checks the CRT configuration, the guarded SSE2
probe, the installed exception filter, and callback and state order.
All six full-graph hashes matched. The recovered scope contains 174 pinned
instruction boundaries plus 20 in explicitly seeded callback CFGs.
All three recovered bodies differ byte for byte and the native fixture
differs from the original PE. The original bodies contained no
relocation sites in the compared spans. The rebuilt bodies contained
one, zero, and two respectively. Legacy CRT calls and the C++
initializer handoff still use fixture callbacks.

The [C++ initializer gate](../tools/source-reconstruction/README.md#verify-the-first-bfbc2-c-initializer-and-later-copies)
runs the first non-null C++ initializer through the recovered lock and
compares 31 later dword-copy routines in isolation. Both offline
original vectors matched ten fresh Win32 fixture launches. All six
graph pins and all 2,989 non-null table slots checked against the
pinned graph. The first initializer's 75 original bytes differ from
the 70 linked fixture bytes. It has zero original relocation sites
and one rebuilt site. The whole fixture PE differs from BFBC2.
The C runner and legacy CRT operations in this fixture are controlled.

The [platform initializer gate](../tools/source-reconstruction/README.md#verify-the-bfbc2-platform-initializer-and-cleanup)
advances the ordered prefix through slot `0x01405b5c`, target `0x0136f970`.
The six platform callees cover reservation retries and exhaustion,
registry publication, and TLS allocation. Five offline original cases
matched ten native launches. The fixture executes the first two C++
initializers through the recovered lock and exercises real Win32
reservation and TLS calls. Deferred cleanup leaves the reservation and
TLS intact and matches the original one-byte return. The all-six-pin
check accounted for 81 instruction boundaries and 102 scoped edge
records. The composed platform body has one rebuilt relocation site and
the original regions have none. The fixture PE differs from BFBC2.
The next ordered slot after the platform initializer is `0x01405b60`, target
`0x0136f990`. The original CRT registration backend and five registry
descriptor routines remain outside that gate.

The [declarative profile runner](../tools/source-reconstruction/README.md#verify-a-declarative-reconstruction-profile)
(`reconstruction_runner.py` + `run_profile.py`, schema `win2win.reconstruction-profile.v1`)
now consolidates shared x86 Unicorn emulation, Win32 fixture builds, map-symbol
extraction, and 10-launch behavioral reporting across reconstruction gates
(`verify_cpp_initializers.py` and `verify_platform_initializer.py` migrated onto
the shared runner). Using a declarative profile with zero per-stage scripts,
[profiles/thread_handle_table/profile.json](../tools/source-reconstruction/profiles/thread_handle_table/profile.json)
advances the ordered C++ initializer prefix across three consecutive slots:
`0x01405b60` (`0x0136f990`, `ThreadHandleTable32` critical section init and
`atexit` registration for `0x01381850` -> `0x00518210` `close_all` +
`DeleteCriticalSection`), `0x01405b64` (`0x0136f9b0`, lazy `TlsAlloc` for
`0x01502e10`), and `0x01405b68` (`0x0136f9d0`, `InterlockedExchange` zero-reset
of `0x015661bc`). Three original emulation scenarios matched ten fresh native
Win32 launches (including live Win32 `CRITICAL_SECTION` and `TlsAlloc`/`TlsFree`
checks), with all five code regions, seven IAT bindings, and three table slots
cryptographically pinned.

A second declarative profile,
[profiles/startup_slots_01405b6c/profile.json](../tools/source-reconstruction/profiles/startup_slots_01405b6c/profile.json),
advances the ordered prefix through slot `0x01405b6c` (`0x0137e1a0`,
`SingleMgr32` process-wide singleton registry acquire/alloc/release/cleanup
across five code regions and 14 pinned Win32/CRT imports), matching six
scenarios across ten fresh native Win32 launches.

A third declarative profile,
[profiles/startup_slots_01405b74/profile.json](../tools/source-reconstruction/profiles/startup_slots_01405b74/profile.json),
recovers and verifies the contiguous 3-slot block `0x01405b74` (`ATL::_AtlBaseModule`),
`0x01405b78` (`ATL::_AtlWinModule`), and `0x01405b7c` (`Vec4f32` `1.0e9f`
broadcast) across 16 linked functions, matching six scenarios across ten fresh
native Win32 launches.

A fourth declarative profile,
[profiles/startup_slots_01405b80/profile.json](../tools/source-reconstruction/profiles/startup_slots_01405b80/profile.json),
uses `run_profile.py`'s in-emulator x87 `fsin`/`fcos` (`code_hex` +
`preserve_eax`) and `data_regions` support (unit-tested in
`tests/test_run_profile.py`) to recover and verify slots `0x01405b80`
(`SinCosTable91` 91-entry sin/cos lookup table at `0x015493b8`, matching all
182 float bit-patterns 100% bit-for-bit), `0x01405b84` (`atexit` vtable reset),
and `0x01405b88` (`atexit` conditional `TlsFree`), matching three scenarios
across ten fresh native Win32 launches.

Two additional declarative profiles close the sole intervening gap and advance
further down the table:
[profiles/startup_slot_01405b70/profile.json](../tools/source-reconstruction/profiles/startup_slot_01405b70/profile.json)
recovers and verifies slot `0x01405b70` (`0x0137e1c0` -> `0x00fb3f90`,
RDTSC/QPC timer calibration fast/slow paths and 8-iteration call overhead across
all five `rdtsc` sites), and
[profiles/startup_slots_01405b8c/profile.json](../tools/source-reconstruction/profiles/startup_slots_01405b8c/profile.json)
recovers and verifies slots `0x01405b8c`–`0x01405b98` (19+1 lock array +
allocator dtor, vtable reset, conditional `TlsFree`, and hashtable bucket
teardown), each matching three scenarios across ten fresh native Win32 launches.
Two further declarative profiles complete the **entire first contiguous BFBC2
C++ initializer block** before the NULL terminator at `0x01405bd4`:
[profiles/startup_slots_01405b9c/profile.json](../tools/source-reconstruction/profiles/startup_slots_01405b9c/profile.json)
recovers and verifies slots `0x01405b9c`–`0x01405bb0` (21 functions across 6
slots), and
[profiles/startup_slots_01405bb4/profile.json](../tools/source-reconstruction/profiles/startup_slots_01405bb4/profile.json)
recovers and verifies slots `0x01405bb4`–`0x01405bd0` (28 functions across 8
slots), each matching three scenarios across ten fresh native Win32 launches.
The ordered BFBC2 C++ initializer prefix is now **100% unbroken from
`0x01405b58` through `0x01405bd0`** (31 consecutive slots across 8 declarative
profiles), plus eight auto-generated bulk initializer profiles from
[bulk_init_recovery.py](../tools/source-reconstruction/bulk_init_recovery.py)
(which classifies **2,541 / 2,811 (90.39%)** and auto-emits **2,448 / 2,811
(87.09%)** of all remaining BFBC2 initializer slots):
[profiles/startup_bulk_auto/profile.json](../tools/source-reconstruction/profiles/startup_bulk_auto/profile.json)
(**52 slots / 69 regions**),
[profiles/startup_bulk_cs/profile.json](../tools/source-reconstruction/profiles/startup_bulk_cs/profile.json)
(**all 29 `cs_init_atexit` slots / 60 regions**),
[profiles/startup_bulk_typeinfo/profile.json](../tools/source-reconstruction/profiles/startup_bulk_typeinfo/profile.json)
(**all 300 `typeinfo_register` `12arg_static` slots / 301 regions**),
four sharded `4arg_atexit` `ClassInfo` profiles
(`profiles/startup_bulk_typeinfo_4arg_{0,1,2,3}/profile.json`, covering **all
1,442 `4arg_atexit` slots / 2,908 regions**), and
[profiles/startup_bulk_ctors/profile.json](../tools/source-reconstruction/profiles/startup_bulk_ctors/profile.json)
(**581 slots / 1,169 regions**: 511 `typeinfo_1arg_atexit` + 70
`descriptor_quad_init`), plus sixty-five real non-initializer BFBC2 engine/Frostbite/Havok/Kaim profiles —
[profiles/havok_mopp_assembler/profile.json](../tools/source-reconstruction/profiles/havok_mopp_assembler/profile.json)
(`hkpMoppDefaultAssembler`, 5 recovered functions),
[profiles/havok_core_classes/profile.json](../tools/source-reconstruction/profiles/havok_core_classes/profile.json)
(**10 real Havok RTTI classes / 25 non-trivial methods**, including 644B
`projectPrimitives`, 562B `findExtents`, and 130B TLS bump allocator
`requestResources`),
[profiles/havok_physics_and_anim/profile.json](../tools/source-reconstruction/profiles/havok_physics_and_anim/profile.json)
(**54 real Havok Physics `hkVector4`/`hkQuaternion`/`hkMatrix3`/`hkpClosestRayHitCollector`/`getPointVelocity`/Vehicle/SSE2
float4→half4 & Granny3D Skeleton/Animation functions**),
[profiles/frostbite_core_rtti/profile.json](../tools/source-reconstruction/profiles/frostbite_core_rtti/profile.json)
(**16 real Kaim AI & NavMesh RTTI classes / 29 non-trivial methods**, including
SSE `_mm_sqrt_ss` Euclidean heuristics, sphere-bounded nav-graph constraints,
4D `CUdgAlts` lookup, and `CMpdBFolder` virtual foreach),
[profiles/frostbite_memory_and_streams/profile.json](../tools/source-reconstruction/profiles/frostbite_memory_and_streams/profile.json)
(**28 core Frostbite engine functions / 1,864 code bytes**, including
`BitStream`, `dice::BitArray`, LEB128 VarInt, Fletcher-16, `TypeInfo`
comparators, `CorePoolFree` intrusive freelist, `StringBuilder`,
`HashTable::load_factor`, and EASTL string helpers),
[profiles/frostbite_math_and_io/profile.json](../tools/source-reconstruction/profiles/frostbite_math_and_io/profile.json)
(**38 core Frostbite math, geometry, hashing & archive I/O functions**,
including SSE `Mat4` transpose, `LinearTransform`, `Vec3`/`Vec4`/`AABB`,
DJB2-XOR/FNV-1a/IEEE 802.3 CRC32, RefPack/FBQ header parser, big-endian `GUID`
and `BitStream` readers/writers),
[profiles/frostbite_vfs_and_platform/profile.json](../tools/source-reconstruction/profiles/frostbite_vfs_and_platform/profile.json)
(**41 core Win32 File I/O, Directory, Archive CRC32, QPC Timer & `EA::Thread`
Mutex/Semaphore/TLS functions**, 42 pinned IAT imports),
[profiles/frostbite_render_and_input/profile.json](../tools/source-reconstruction/profiles/frostbite_render_and_input/profile.json)
(**44 core Frostbite Renderer, GPU Dynamic Buffer, RenderState Stack,
Normal-Map BGRA8 Packer, GPU Skinning Batch Transpose, Camera Math & Win32
Window/Cursor/Keyboard/Gamepad Input functions**),
[profiles/frostbite_audio_and_net/profile.json](../tools/source-reconstruction/profiles/frostbite_audio_and_net/profile.json)
(**46 core Frostbite Audio, SSE DSP Mixers, Audio Bank Swizzle, WinMM VoIP
ADPCM, Bink Movie Player & Winsock2 TCP/UDP/Blaze Networking functions**),
[profiles/frostbite_entity_and_gameplay/profile.json](../tools/source-reconstruction/profiles/frostbite_entity_and_gameplay/profile.json)
(**49 core Frostbite Entity, Hierarchy, Spatial/AABB/LOD, Combat/Ballistics,
Weapon/Soldier & Gameplay Simulation functions**),
[profiles/frostbite_ui_and_hud/profile.json](../tools/source-reconstruction/profiles/frostbite_ui_and_hud/profile.json)
(**61 core Frostbite UI, HUD, Flash/Scaleform, XML/UTF-8/UTF-16 & Profile
Persistence/Settings functions**),
[profiles/frostbite_world_and_fx/profile.json](../tools/source-reconstruction/profiles/frostbite_world_and_fx/profile.json)
(**58 core Frostbite World, Draw-Call Sorting, DX10/11 Shader State Hashing,
Particles/FX, Terrain Quadtree, Destruction Mask & Undergrowth Atomic
functions**),
[profiles/frostbite_ai_and_pathfinding/profile.json](../tools/source-reconstruction/profiles/frostbite_ai_and_pathfinding/profile.json)
(**60 core Frostbite AI & Kynapse/Kaim Pathfinding, NavMesh, Squad/Behavior
Tree, Perception, A* Search & Steering functions**),
[profiles/frostbite_weapons_and_vehicles/profile.json](../tools/source-reconstruction/profiles/frostbite_weapons_and_vehicles/profile.json)
(**60 core Frostbite Weapons, Recoil/Spread/Overheat, Vehicles/Chassis/Turrets,
Camera/FOV & Kit/Loadout/Scoring functions**),
[profiles/frostbite_mp_and_replication/profile.json](../tools/source-reconstruction/profiles/frostbite_mp_and_replication/profile.json)
(**60 core Frostbite Multiplayer, Ghost Replication, Network Bit-Packing,
Snapshot Delta, Lag Compensation & Server/Client Session Sync functions**),
[profiles/frostbite_dx11_and_lighting/profile.json](../tools/source-reconstruction/profiles/frostbite_dx11_and_lighting/profile.json)
(**60 core Frostbite DX10/DX11 Pipeline, Shader Constant Packing, Lighting/Shadow
Cascades, Frustum Culling, Mesh/Vertex Format & Post-Process functions**),
[profiles/frostbite_bundles_and_streaming/profile.json](../tools/source-reconstruction/profiles/frostbite_bundles_and_streaming/profile.json)
(**60 core Frostbite Bundles/Superbundles/TOC, Asset Streaming, Binary
Serialization, GUID/Partition Lookup & Chunked Stream Pool functions**),
[profiles/frostbite_ragdoll_and_collision/profile.json](../tools/source-reconstruction/profiles/frostbite_ragdoll_and_collision/profile.json)
(**60 core Havok/Frostbite Ragdoll, Character Controller, Broadphase/Narrowphase
Collision, Raycast/Sweep/MOPP Geometry, Contact Manifolds & Constraint Solver
functions**),
[profiles/frostbite_scripting_and_events/profile.json](../tools/source-reconstruction/profiles/frostbite_scripting_and_events/profile.json)
(**60 core Frostbite Event/Property/Link Connections, Logic/Scripting Graph,
Triggers/Timers, Mission Objectives & DataContainer/FieldInfo functions**),
[profiles/frostbite_sound_and_mixer/profile.json](../tools/source-reconstruction/profiles/frostbite_sound_and_mixer/profile.json)
(**60 core Frostbite Sound Engine, SSE Bus Mixers, Envelope/Reverb DSP,
EALayer3/PCM Wave Decoders, Voice Pool & 3D Spatialization functions**),
[profiles/frostbite_terrain_and_destruction/profile.json](../tools/source-reconstruction/profiles/frostbite_terrain_and_destruction/profile.json)
(**60 core Frostbite Terrain Heightfield/Quadtree, Destruction/Damage Mask,
Decals, Water/Buoyancy & Foliage/Undergrowth functions**),
[profiles/frostbite_animation_and_ik/profile.json](../tools/source-reconstruction/profiles/frostbite_animation_and_ik/profile.json)
(**60 core Frostbite/Granny3D/Havok `hkPose` Animation Blending, B-Spline
Keyframes, Skeleton/DAG Transforms & IK/LookAt functions**),
[profiles/frostbite_rtti_and_reflection/profile.json](../tools/source-reconstruction/profiles/frostbite_rtti_and_reflection/profile.json)
(**60 core Frostbite TypeInfo/ClassInfo/FieldInfo/Enum Reflection, Memory
Arena/Slab Allocators, RefCounting & EASTL Container functions**),
[profiles/frostbite_hot_path_callees/profile.json](../tools/source-reconstruction/profiles/frostbite_hot_path_callees/profile.json)
(**60 substantive 96–295B hot-path pure-leaf functions covering 1,240+ direct
call sites**, including `fb_hp_pool_init_aligned`, `fb_hp_str_span_equals_cstr`,
TLSF `bsr` unlink, 16x-unrolled Adler-32, and EASTL hash/RB-tree lookups),
[profiles/rtti_bulk_methods/profile.json](../tools/source-reconstruction/profiles/rtti_bulk_methods/profile.json)
from [bulk_rtti_recovery.py](../tools/source-reconstruction/bulk_rtti_recovery.py)
(**48 unique non-initializer RTTI virtual methods across 34 distinct BFBC2
engine/Havok RTTI classes**), twenty-six disjoint leaf shards
(`profiles/engine_bulk_leaves_{0..25}/profile.json`) from
[bulk_leaf_recovery.py](../tools/source-reconstruction/bulk_leaf_recovery.py)
(**12,113 distinct non-initializer `.text` + vtable/RTTI pure-leaf functions**
across 90+ MSVC 8.0 families including fixed-point loop lifting, `chain2`,
2-pointer-range loops, CFG `rep movs/stos`, SSE2 scalar/vector, full x87
arithmetic, atomic ops, and `--priority-vas`, 0 overlap), and one
hundred thirty-six disjoint non-leaf call-graph shards
(`profiles/engine_bulk_callgraph_{0..125,128..137}/profile.json`) from
[bulk_callgraph_recovery.py](../tools/source-reconstruction/bulk_callgraph_recovery.py)
(**62,875 real non-leaf BFBC2 call-graph + multi-exec-section `.text`/`ctr`/`CONST`
+ full-index vtable/RTTI functions** across 33 families with `--priority-vas`,
backward `jcc` epilogues, mutated-arg tail-calls, and 2,759 more cached for
Wave 27, 0 overlap) — each verified across 10 fresh native Win32 launches.
`generate_checkpoint_cmake.py` (with `/MP`) now builds all **203 declarative
BFBC2 profiles (2,530 ordered slots, 80,834 verified functions = 82.18% of
BFBC2's 98,358 indexed functions, 899+ structs, 0 unknown fields)** into
`win2win_recovered_modules.lib` under MSVC `/W4` with zero warnings, while
batched dual-arch `classify_widths.py` (`cl /MP @batch.rsp` + SHA-256 DAG
`--cache-dir`) keeps end-to-end `test_autonomous_pipeline.py` fast at 203+
profiles, the derived SQLite Program DB
([program_db.py](../tools/source-reconstruction/program_db.py)) + Whole-Program
Struct Propagator
([propagate_structs.py](../tools/source-reconstruction/propagate_structs.py))
indexes the full call graph and infers **56,406+ struct fields**, and the
**SEH4 / `__CxxFrameHandler3` & 8-Thread Job-System Stress Harness**
([verify_mt_seh_stress.py](../tools/source-reconstruction/verify_mt_seh_stress.py))
proves thread-safe detour dispatch, TLS isolation, and cross-boundary C++/SEH4
unwinding (136,000 concurrent detoured calls × 3 launches).

In parallel, Stage S2 expanded `bfbc2_hybrid.dll` to **77,206 unique verified
BFBC2 hooks** (`imports == ['kernel32.dll']` only, all 77,206 exact 5-byte
prefixes verified against `BFBC2Game.exe`, `kMaxHooks = 131072`, `/bigobj`,
`@bfbc2_hybrid_cl_args.rsp`, 0 overlaps, 0 unpadded `<5`-byte hooks),
integrated the **Dynamic Hot-Path Prioritizer & Live Fallback Burn-Down Metric**
([hot_path_prioritizer.py](../tools/source-reconstruction/hot_path_prioritizer.py)),
and proved live `CREATE_SUSPENDED` hybrid execution inside real `BFBC2Game.exe`
across **54,417 simultaneous installed detours** (`host_module_base =
0x00400000`, 0 crashes, 0 fallbacks, `launcher_exit = 0`, **17,131** live
recovered calls across **3,200** firing hooks, **100.0%** live recovered ratio
on hooked paths); Stage S5 (Phase 2) doubled native AMD64 PE32+ widening from
29 to **58 verified native x64 modules (14,333 widened functions)** — including
all 19 curated Frostbite/Havok subsystems + `engine_bulk_leaves_0..16`, passing
10/10 fresh native Win64 launches on both MSVC x64 (`/W4`, 0 warnings) and
`clang++` x86_64, backed by >4 GB `MEM_TOP_DOWN` torture testing
([verify_high_addr_x64.py](../tools/source-reconstruction/verify_high_addr_x64.py))
and the Hot-Path Performance Regression Gate (**2.944x** overall geomean x64
speedup, [perf_regression_gate.py](../tools/source-reconstruction/perf_regression_gate.py)).

In parallel, Stage S2 landed the in-process Win32 x86 hybrid detour and
telemetry harness (`tools/source-reconstruction/hybrid_loader/`), the
`CREATE_SUSPENDED` remote-injection launcher (`bfbc2_hybrid_launcher.cpp` +
`verify_hybrid_launcher.py`), the real `/MT`-isolated BFBC2 hybrid DLL
(`bfbc2_hybrid_dll.cpp` + `verify_bfbc2_hybrid_dll.py`, importing only
`kernel32.dll`, linking our recovered BFBC2 modules with 10 verified exact
5-byte prefixes against `BFBC2Game.exe`), and the unified end-to-end
launcher+DLL live detour verifier (`verify_hybrid_end_to_end.py`, verifying
ASLR-safe `DllMain` auto-hooking, `win2win.hybrid-telemetry.v1`, and
fail-closed prefix rejection); Stage S3 landed the generalized Ghidra bulk
module adapter (`ghidra/RecoverModule.java` + `recover_module.py` +
`export_module_plan.py` + `plan_from_cfg.py` with direct `--pe` PE32/RTTI
extraction discovering 282 vtables / 280 MSVC RTTI classes in `BFBC2Game.exe`
in 0.22s + `tests/test_recover_module.py` + `tests/test_plan_from_cfg.py`) and
manifest-driven `generate_checkpoint_cmake.py` (building all 8 declarative
BFBC2 profiles / 29 ordered slots into `win2win_recovered_modules.lib` with
zero warnings); and Stage S5 landed the generalized Clang AST x86→x64 widener
(`widen_x64.py` + `tests/test_widen_x64.py`), the end-to-end native AMD64 PE32+
parity verifier (`verify_native_x64_profile.py` +
`tests/test_native_x64_profile.py`), and the unattended autonomous Win32-to-x64
pipeline and performance benchmark (`run_autonomous_pipeline.py` +
`tests/test_autonomous_pipeline.py`, achieving 7.85x native x64 speedup vs
Win32 x86 with bit-exact checksum parity). All gates are wired into
`.github/workflows/win32-reconstruction.yml`.

The standalone Win32 checkout rebuilt the authored PE fixture byte for byte
and passed 20 native launches. Its consumer accounted for all 82 indexed
entries and verified all six graph artifacts from the reconstructed fixture.
Core CI has a producer-only smoke check in addition to the full compatibility
workflow. A failed bundle validation leaves its destination available for a
retry. Standalone commit `0758460` adds a manually dispatched job that downloads
the authored fixture for a specified Win2Win run, verifies the producer
revision and independent receipt digest, and publishes its accounting report.
The local transport test produced and ZIP-extracted a fresh fixture from
Win2Win `1f78c5b`. The consumer reproduced its two indexed entries and four
instruction boundaries against all six graph files. Standalone commit
`47be61e` can also qualify a producer analyzer using its independent CI
digest. The local check rejected an incorrect digest before creating output.
With the correct digest, the authored fixture matched all 47 function
bodies and the relocation control, passed 20 native launches, and matched
the original PE and all six graph files. The resumed checkpoint matches the
full replay's observations and guest state. Hosted dispatch remains
unverified because the standalone checkout has no remote.

Standalone commit `28c199d` binds the portable entry ledger and the four
native matching reports to their verification receipts. The offline
transport check accepted the copied authored reports and rejected changed
ledger and behavior bytes. A fresh native fixture matched 47 function
bodies, the relocation control, all 20 launches, and the whole PE.

The producer can opt in to a v2 portable receipt with
`--bind-producer-analyzer`. It records the SHA-256 of the analyzer that
produced the bundle. The standalone verifier then checks independently
pinned portable and native receipts against the same analyzer hash and
the expected portable producer revision. An offline ZIP transfer passed
the pair check for the two-entry portable fixture and the native matching
fixture. The check rejected a separately valid native receipt from a
different analyzer. Default producer output remains v1. Hosted
verification still requires the producer and consumer Actions run IDs.
A fresh local transfer verified producer `bc9e775` with standalone
consumer `8b95d50`. Both receipts bound the same analyzer. The native
fixture matched all six graph files and the whole PE across 20 launches.

A second local ZIP transfer verified producer `f403f29` and standalone
consumer `8b95d50` using independent receipt and analyzer hashes. The
portable fixture accounted for both entries and all four boundaries.
The native fixture matched 47 function bodies, the relocation control,
all six graph files, the whole PE, and 20 fresh launches. The resumed
replay matched the full replay across 450,035 instructions and
rejected both mismatched and corrupt checkpoints.

Standalone commit `c041160` qualifies the portable fixture and native
rebuild with one command. It publishes their paired receipt only after
both checks pass. Local qualification reproduced the previous paired
receipt byte for byte. A wrong analyzer or fixture pin left no published
output. The native fixture matched all 47 function bodies, the relocation
control, and the whole PE across 20 launches. Hosted verification remains
open.

The Win2Win repository now carries the paired verifier in its optional
Win32 reconstruction workflow. The job produces an authored v2 handoff and
qualifies it against the same pinned analyzer before publishing the paired
receipt. A separate checkout is no longer required.

The Win32 reconstruction batch now verifies the observed resource-loader path
up to its first allocator call. Two offline replays each matched 162,420
archived trace records. The linked fixture matched the original across the 11
instructions before the call, all 43 prefix bytes, the general registers and
flags, and ten ordered memory writes. The prefix has zero PE base relocations
on both sides. The call's relative displacement differs because the fixture
uses a local stub. Whole-image identity, the alternate branch, and the
allocator's behavior remain open. The batch verified 12 pinned instruction
boundaries and the direct call edge, and all 22 Verification Mode tests passed.

A separate linked fixture also matched the allocator wrapper through its
inner call. The retained offline model substitutes a return at the wrapper
entry. The comparison restored the pinned PE byte in an isolated replay,
then restored the model's byte after the observation. Both replays matched
the archived prefix and reached the inner call with the same three argument
values. The linked wrapper matched all 50 prefix bytes, register and flag
state, and four ordered writes. This prefix also has zero base relocations
on either side. The second batch verified 22 pinned boundaries and the
inner direct call edge, and all 22 Verification Mode tests passed. The
inner allocator and wrapper return remain open.

The selected inner allocator path now matches through the next call to
`KERNEL32.dll!TlsGetValue`. Two offline replays used the same TLS index,
11, and the verifier checked the original import slot against the modeled
target. The linked fixture matched all 32 executed prefix bytes, the
six-byte call instruction, three ordered writes, and register and flag
state. The 105-byte contiguous prefix differs in the unvisited branch.
Neither prefix has base relocations, and whole-image identity remains
open. The batch preserved all six graph pins and checked 11 boundaries,
ten traversed edges, and all 22 Verification Mode tests.

The modeled TLS lookup returned zero in both replays. A second fixture
matched the resulting seven-instruction continuation to the direct
allocator call at `0x00420c0f`, including all 16 executed bytes, three
ordered writes, and the argument registers and stack. The relative call
displacement differs because it points at a local fixture stub. The eight
required pinned boundaries and eight edges matched, and all 22 Verification
Mode tests passed. The called allocator and its return are the next gate.

The Win32 verifier now follows calls across separately declared code ranges.
The BFBC2 fixture runs from the post-TLS continuation through the allocator
and owner helper in one replay, executing both internal calls. The fixture
uses the original preferred addresses so both return addresses on the
stack can be compared directly. All 76 executed bytes, the six-byte TLS
call, and ten ordered memory writes matched. The owner helper prepared TLS
index 12. Its modeled TLS value was zero in both offline replays.

A second fixture matches the owner helper after that modeled TLS result
through its next direct call, to `0x0041a150`. It matched all 27 prefix
bytes, the five-byte call instruction, and five ordered writes. The two
batches verified 40 pinned boundaries and 39 edges, and all 22 Verification
Mode tests passed. Both code prefixes had zero base relocations. Whole-PE
identity, both allocator returns, and the standalone game entry remain open.

The Win32 allocation at `0x0041a150` is now verified through its nested
mount TLS lookup and the lookup helper's return back into the allocator.
Two offline traces reached TLS slot 7 and captured its nonzero value from
the retained mount model. The rebuilt PE matched the 139 executed bytes
leading to that import, then the 11 executed bytes including the lookup return
through the next allocator call. The full 13-byte TLS lookup helper also
matched the linked bytes, with zero base relocations. This was a scoped
helper comparison. It leaves the indexed function-body ledger unchanged.

The three batches checked 57 distinct pinned boundaries, 55 pinned edges,
and 15 ordered writes. They verified the caller-specific return address
from the saved stack, which the static graph records only as a return.
The full pinned graph matched and all 22 Verification Mode tests passed.
The allocator's lock, block acquisition, and final return remain open.

The selected allocator path now reaches the empty-bin refill call at
`0x00413e80`. Both offline replays found the size-class critical section
initialized and unlocked. The reconstructed path executed the real x86
calls and used the retained model's stdcall returns for
`EnterCriticalSection` and `TlsSetValue`. This preserves the return-address
writes, stack cleanup, and recorded result while leaving host-side lock
and TLS behavior separately evidenced. The joined fixture matched all 81
executed instruction bytes, the refill call bytes, and 12 ordered writes.
It verified 28 pinned boundaries and 25 static edges. The full 33-byte
critical-section wrapper also linked byte for byte with zero relocations.
An independent authored Win32 fixture matched the native blocking,
recursive, contended, and reacquisition results in ten fresh processes.

The two batches preserved all six full-graph fingerprints and passed
all 22 Verification Mode tests. The selected refill's block acquisition,
the lock releases, and final allocation return remain open.

A separate joined replay follows the refill through its nested TLS read to
the allocator-wide critical section. The TLS read returns the value
recorded by the prior modeled TLS update. The rebuilt fixture matched 62
executed bytes, the six-byte import call, and ten ordered writes. Both
retained traces record the lock's initialization and an earlier acquire
and release. The refill batch checked 19 pinned boundaries and 17 static
edges. All three batches passed the 22 Verification Mode tests.
The next selected refill branch leads to `VirtualAlloc`. Its arguments,
result, and the remaining releases and returns still need verification.

The selected refill at `0x00413e80` now matches through its return to the
allocator. Two offline replays used the retained reservation and modeled
the 64 KiB `VirtualAlloc` commit. The rebuilt fixture matched 4,296
executed instruction bytes and 364 ordered writes, including block-list
construction, TLS restoration, and owner-lock release. It returned
`0x43fe00c0` to `0x0041a1f0`. The entire 316-byte refill body matched
with zero base relocations. The pinned source index admits this body and
the ledger preserves all 14,203 earlier entries. A separate native Win32
fixture checked the reserve, commit, zero-fill, block links, and release
in ten fresh processes.

The refill batch verified 74 pinned boundaries and 71 edge records. The
allocator at `0x0041a150` then matched the free-list pop, previous TLS
restoration, and size-class lock release through the CRT zeroing call.
After the modeled 180-byte zeroing, the final return matched EAX, the
preserved registers, and the 12-byte stack cleanup at `0x0041a602`.
The returned pointer was `0x43fe00c0` in the retained address layout.
The complete 278-byte allocator body matched with zero base relocations
and is admitted in the body ledger. Both tail comparisons preserved
all six graph fingerprints and passed all 22 Verification Mode tests.
The enclosing owner's initialization and subsequent startup remain open.

The rebuilt owner initialization now reaches its second allocation at
`0x0041a67b` with matching arguments for 152 bytes and four-byte
alignment. The offline replay matched the process and thread
pseudo-handles, a modeled `DuplicateHandle` output, and both 76-byte
zeroing calls via the original CRT thunk. The handle token is local to the
replay. A separate native Win32 fixture confirmed that the duplicate
refers to the current thread, is noninheritable, and can be closed in ten
fresh processes. The joined replay matched 133 executed bytes and 25
guest memory writes and checked 40 pinned boundaries and 39 edges.

Four previously observed wrappers were admitted to the whole-body
ledger after their complete linked bytes, relocations, pinned entries,
and executed returns were independently checked. A separate constructor
cohort admitted 17 exact bodies whose initial immediate field stores
precede the ECX zeroing instruction. Fifty-one native fixture launches
and 51 matched offline state pairs checked those bodies.

The second owner allocation now matches through its return to
`0x0041a680`. The selected path commits a separate 64 KiB block,
returns `0x43fd00a0`, and stores a stride of 160. The rebuilt replay
matched 5,483 executed bytes and 478 ordered guest writes. The batch
checked 176 pinned boundaries and 170 edge records, and all 22
Verification Mode tests passed.

The selected owner now matches through publication and return to
`0x0041afe3`. The replay matched 268 executed bytes and 37 ordered
writes, including the secondary block links, the owner-list update, and
the modeled TLS slot 12 publication with slot 7 restored. The entire
368-byte owner initializer matched with zero base relocations and joined
the verified body ledger. The publication batch checked 72 pinned
boundaries and 66 static edge records. All 22 Verification Mode tests
passed.

The enclosing allocator now matches through its return to `0x00420c14`.
It returned `0x43fc0010` and reported a stride of 16. The selected offline
path matched 122,367 executed bytes and 10,214 ordered guest writes,
checked 267 pinned instruction boundaries and 264 edge records, and
passed all 22 Verification Mode tests. Three complete linked bodies
matched byte for byte with zero base relocations. The earlier replay
supplies the enclosing allocator's entry through owner initialization.

The successful allocation path now executes both enclosing returns,
from `0x00420c14` through `0x00420ee7` back to the resource loader at
`0x004ba0f6`. The prior stack capture ended before the saved ESI and
outer return address. The pinned push and call, together with two
matching prior call observations, recover those two words. The linked
fixture matched all 12 bytes of the eight newly executed instructions
with zero base relocations and no additional writes. The joined replay
matched 122,379 executed bytes and 10,214 ordered writes, including the
returned pointer and restored stack and ESI. The automated batch checked
279 pinned boundaries and 272 static edge records with all six graph
pins preserved. The alternate allocation branch, the loader's next
call at `0x004ba10f`, whole-PE identity, and standalone gameplay remain
open.

The resource loader now matches through its CRT copy and up to the
direct call at `0x004ba11f`. Two offline replays each matched 162,420
archived trace records and captured the caller stack. The pinned IAT
load and both replays identify the register call at `0x004ba10f` as
`MSVCR80.dll!memmove`. The fixture models its cdecl return and the
15-byte copy of `ResourceManager`, then executes the original caller
stack adjustment and terminating byte store. An independent Win32 CRT
fixture passed the copy, overlapping moves, return pointer, and caller
stack checks in ten fresh processes.

The linked replay matched 41 new executed bytes, the five-byte next
call instruction, 11 new ordered guest writes, and the modeled output
bytes. The joined comparison matched 122,420 executed bytes and
10,225 ordered guest writes with zero base relocations. The automated
batch verified 296 pinned boundaries and 288 static edge records. All
six graph pins and 22 Verification Mode tests passed. The next helper
at `0x0042a8e0` and the standalone game entry remain open.

The resource helper at `0x0042a8e0` now matches through its nested
16-byte allocation request and up to the allocator's
`TlsGetValue(11)` call at `0x00420bf9`. The joined replay matched
43 additional instructions, 120 executed bytes, and 16 ordered writes.
Across the joined path, 122,540 executed bytes and 10,241 writes matched.
Both allocation wrappers linked byte for byte across 18 and 66 bytes,
with zero base relocations. Their returns were outside this run, so the
whole-body ledger count stays at 14,239. The automated batch checked
338 pinned boundaries and 330 static edge records. All six graph pins
and all 22 Verification Mode tests passed. The TLS return and object
construction remain open.

The resource helper now reuses the cached owner after the modeled
TLS lookups, takes the warm free-list path, and returns through both
allocation wrappers. The linked fixture executes the two resource
constructors and stops before registration at `0x0042a907`. The
joined replay matched 150 more instructions, 397 more executed bytes,
and 32 more ordered writes. It preserved the earlier resource name
and matched the constructed object's bytes, returned pointer, and
stack. Both wrappers and both constructors matched their full body
bytes and executed returns, with zero base relocations. All four
were admitted to the byte-verified body ledger.

The automated batch checked 410 pinned boundaries and 398 static
edge records. All six graph pins and all 22 Verification Mode tests
passed. The registration call, subsequent startup, and whole-game
PE identity remain open.

The fixed-address byte-load cohort adds nine byte-exact bodies. Its
independent checks matched 27 native fixture runs, 27 paired offline
valid states, and nine paired unmapped-read faults. The linked fixtures
use a fixed PE data layout for the original absolute addresses. All
six graph fingerprints matched.

## Checkpoint history and next build

Checkpoints 1782 and 1783 are retired. Their logs, graph pins, and differential
evidence remain archived. Checkpoint 1782 linked as a private runner.
Checkpoint 1783 completed standard and fast-codegen emission. Its standard
Release build stopped at step 161 of 258, before linking.

Checkpoint 1784 is planned after the current maintenance pass and the fresh
architecture and technical debt audit. It will use the verified source and
accepted graph available after that audit. Generation, native build, and
Aurora measurements for 1784 have not started.

## Historical evidence

The [experiment log](experiment-log.md) preserves historical private-target
milestones, architecture and runtime changes, and published build results.

## What remains

The next measured BFBC2 milestone is a repeatable Aurora opening with matched
original and recompiled inputs, gameplay behavior, and in-mission graphics and
audio. The full roadmap also requires original-versus-recompiled parity across
the complete campaign, multiplayer, and every DLC. Cross-boundary TLS and
exception behavior, parity regression, and end-user packaging remain open.

## Gate interpretation

The December 9 [full-parity audit](roadmap.md) records **13 of 33 checks
accepted (35/100)**. Passing the opening Aurora protocol would bring the
score to **43/100**. Runtime `a9988b3` was validated in run
`36993865298`; windowing `b02db47` in `37162230094`. Their exact evidence is
retained in `verification/runtime-ci.json`, `verification/runtime-local.json`,
`verification/windowing-ci.json` and the earlier foundation/revalidation
records. None is substituted for actual private-target native Windows execution.
