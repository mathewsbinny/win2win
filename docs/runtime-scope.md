# Native runtime profile and limits

The 0.2 runtime is a correctness-first static x86-to-x64 pipeline. It generates
C++, compiles it with a native compiler, and dispatches guest program counters
to compiled instruction bodies. It does not run the input EXE, interpret its
opcodes, or use Unicorn as a runtime fallback. Test oracles are separate.

## Guest machine

Guest GPRs, flags, stack addresses and pointers remain 32-bit. Byte/word register
writes preserve unaffected bits. Explicit EFLAGS definedness controls differential
comparisons. Integer operations cover shifts/rotates, wide multiply/divide,
conditional moves, loop/control instructions, LOCK operations and restartable
REP/REPE/REPNE strings. Instructions still undergo operand/prefix preflight;
there is no claim to support every far/system/MMX/AVX form of each mnemonic.
Indirect calls snapshot their original target before stack mutation. Calls,
returns, switches and callbacks all use checked guest addresses.

The sparse memory model tracks reservations, commitments, page protections,
allocation ownership and 32-bit range overflow. Multi-byte writes validate the
entire range before modifying memory. Failed divide operations and repeated
string faults preserve the architecturally relevant restart state. A process
budget also bounds REP iteration and callback recursion. This is not a security
sandbox for hostile programs, a scheduler, or a resumable Windows exception model.

SSE and SSE2 streaming XMM stores use aligned, checked guest writes.
SFENCE, LFENCE, and MFENCE emit host fence instructions. Win2Win ignores
prefetch hints, including hints for unmapped addresses.

The D3DX9_42 half-float array bridges reproduce the x86 library's
scalar and packed conversions, including their rounding behavior and
overlapping buffers. The runtime performs these conversions directly.
MSIMG32 AlphaBlend converts guest DC handles and the packed blend
function into the corresponding native GDI call.

## Floating point

x87 values use the 80-bit format inside an aligned FXSAVE64 representation, not
host `double` or MSVC `long double`. Build-time generated GAS/MASM helpers execute
fixed, whitelisted x87, MMX, SSE, and SSE2 operations and preserve the host
FP environment. The MMX helpers operate on the physical registers shared
with x87. They support the listed MOVD/MOVQ, packed arithmetic, unpack,
saturation, shift, XOR and EMMS forms using checked guest memory operands.
SSE2 MOVD and PSHUFD preserve the specified XMM lane behavior.
The legacy MOVLPS, MOVHPS, MOVLPD, and MOVHPD memory forms transfer exactly
eight bytes. Loads preserve the other XMM half, and stores preserve surrounding
memory. The native differential covers unaligned addresses, register bits,
memory and flags. [Intel instruction reference](https://cdrdv2-public.intel.com/774492/325383-sdm-vol-2abcd.pdf)
There is no runtime JIT or arbitrary native execution of input instruction bytes.
Precision control, rounding, sticky status, DAZ/FTZ and guest stack TOP are tested
against native uninterrupted instruction fixtures. Host FIP/FDP addresses never
leak into guest state. FLDENV restores physical/logical stack association correctly.
The flat profile stores zero FCS/FDS selectors and rejects nonzero-selector restores
without altering guest FP state; host selector values are not guest state.

The oracle tests x87/SSE on x64 hardware. It is not a proof of bit-identical
transcendental behavior on every historical x86 CPU. Native i386 integer tests
are a distinct Linux CI suite. Unmasked FP exceptions stop explicitly, before
committing data, rather than pretending to deliver Windows SEH. Noncanonical
full x87 tags that the abridged backend cannot represent, and unsupported
16-bit environment formats, are rejected. MMX/AVX and general privileged/system
instruction behavior are not implemented.

VC80 _control87 reads and updates guest x87 and MXCSR controls, including
independent exception masks, rounding, x87 precision and infinity mode, and
SSE denormal handling. It reports disagreement between the units for
settings they share. _clearfp clears sticky flags in both units and returns
VC80's x87 status mapping. Pending x87 exceptions at _control87 stop through
the guest floating-point fault path.

The MSVCR80 _CIsin bridge consumes ST(0) and returns its result there.
It uses host double-precision sine for finite inputs. The installed x86
VC80 CRT produces a different result at 1e20 because the libraries use
different large-angle reduction. Extended-precision result parity and
full x87 status parity remain outside the verified fixture coverage.

Win2Win registers all thirteen MSVCR80 _CI math imports in the BFBC2
inventory. The x86 fixture verifies binary operand order, stack depth, the
six FP exception flags, errno, and double results across 51 cases for the
twelve imports added after _CIsin. The bridge executes FPATAN and FSQRT
directly in the saved guest x87 state. Other finite inputs use host double
math, so the fixture does not establish full extended-precision parity.

The MSVCR80 ceil, floor, and modf bridges return on the guest x87 stack.
The native comparison covers signed zero, infinities, quiet and signaling
NaNs, subnormals, and modf's integral output. The same fixture verifies
VC80 rand and srand sequences and independent seeds on guest threads.

The MSVCR80 atof, strtod, and wcstod bridges use the Windows legacy CRT
with the default C locale. They marshal guest end-pointer addresses and
return on the guest x87 stack. The x86 comparison covers decimal grammar,
range errors, wide whitespace, and invalid-parameter handling.

## PE startup and ABI

A generated project is SHA-256-bound to its original input file. It loads the
fixed-base PE image, zero-fill, section/header permissions and a guarded stack;
creates a minimal TEB/FS model; and binds normal IAT slots to guest thunk tokens.
API buffers are copied and validated, and host pointers/handles do not enter
32-bit guest structures. Runtime opcode checks reject modified code rather than
silently running a stale translation. A report path cannot overwrite the input,
including through a hard link or an argument-error path.

A PE32 static TLS template can extend into the zero-filled portion of a
mapped section. Win2Win assigns distinct slots to the primary image and
statically imported helper DLLs, initializes each thread from every mapped
template, and appends each TLS directory's requested zero-fill bytes. Helper
TLS callbacks run before that helper's DllMain process/thread notification.
`DisableThreadLibraryCalls` fails for helpers with active static TLS, matching
the loader requirement to initialize and detach each worker's TLS block.

For known callback-taking imports, discovery can recover a callback
address pushed from a register if a same-block MOV establishes its
full value. Partial register writes, intervening calls, and control
paths that bypass the assignment prevent that inference.

Generated projects and runtime reports include instruction_map_sha256.
It hashes the sorted emitted guest addresses as little-endian DWORDs,
so reports can distinguish different address maps for the same input PE.
The manifest also lists the roots used to build that map.

Ordinary discovery can recover one method slot when local instructions
establish an object table, load a read-only slot into a register, and
call or jump through that register. The proof rejects alternate entries
and overlapping or unknown writes to the table field. A disjoint member
store can be recognized through a local address calculation. If that
calculation predates a call, both base registers must be callee-saved
under the Windows x86 ABI. The translated instruction still uses its
actual runtime target.

The optional --discover-object-tables mode adds candidates from absolute
read-only dispatch tables assigned by discovered x86 object constructors.
It makes one bounded pass over the ordinary control-flow graph. The scan
can substantially increase the set of candidate instructions. A confirmed
runtime address can be passed separately with --seed.

The runtime has dynamic TLS slots, a scoped virtual C: drive, an explicit virtual
user (`Win2Win`), and process-local guest handles. Recent API transfers report the guest thread ID
and callback depth at dispatch, and the guest last-error value at return. For
APIs that leave last error unchanged, that value can come from an earlier call.

Untranslated-target faults report the preceding translated guest instruction
as previous_guest_pc when the same execution context took that step without
an intervening API dispatch. Faults in callbacks also report callback_entry.
This gives the source and target addresses of a missing guest transfer when
both are available.

`DuplicateHandle` supports same-access aliases for files, waitable synchronization
objects, and the current guest process and its threads. Event, mutex, and semaphore
aliases can narrow access. Handle flags are tracked per alias, and closing one alias
keeps the object alive while other aliases remain. Cross-process duplication and
child-process inheritance are outside the guest profile.

Tool Help module snapshots describe the current guest's module table. The input
image reports its guest base and size. Bridge modules have an HMODULE token and
a virtual path, with zero image base and size because they have no mapped PE
image. Enumeration uses PE32 ANSI and UTF-16 layouts. Other Tool Help snapshot
types are outside this bridge's scope.
The runtime schedules guest workers
cooperatively on one host thread. Recursive critical sections and mutexes track
guest ownership. Top-level worker waits can park. Waits inside callbacks run
synchronously and remain bounded. Process and thread priority, the sole
guest processor, and error modes are guest state. Priority settings do not
change cooperative scheduling order or host thread priority. Error-mode bits
do not change host dialog behavior.

On Windows, ownership can survive closing the last guest handle when an
external handle keeps the named mutex alive. Win2Win retains a backing handle
in that case until guest release or thread exit.
On Windows, `CreateMutexA/W` and `OpenMutexA/W` use native named objects. Guest
handles share ownership state and retain their individual wait access. The Linux
diagnostic backend resolves names within one guest process. Guest thread exit
reports mutex abandonment to guest waiters. An external Windows waiter sees the
host mutex released normally because the native host thread remains alive.
Guest security attributes and handle inheritance are unsupported for these APIs.

Primary-image static TLS, cooperative thread creation, callback-based window
dispatch, supplied-DLL relocation and bounded SEH/C++ unwind paths are present.
Helper-DLL static TLS, arbitrary guest DLL loading, host-parallel scheduling and
the unsupported exception paths documented below still have explicit boundaries.
Memory-status APIs report host physical and commit statistics alongside the
guest's modeled 2 GiB user address range. Non-large-address-aware images get
32-bit signed saturation for legacy physical-memory fields. The PE large-address
flag affects legacy saturation in this profile; the guest address range remains
fixed.
Unknown dynamic exports fail closed; they are not passed off as absent exports.

USER32 window query bridges return guest window tokens and copy
WINDOWINFO, WINDOWPLACEMENT, points, and ANSI text through validated guest
buffers. The window updates in this profile target guest-owned windows.
Window ownership queries return the creating guest thread and virtual
process ID for guest windows. They use native IDs for foreign windows.

USER32 dialog-item calls look up guest-registered child windows by
control ID and marshal ANSI and UTF-16 captions through bounded guest
buffers. The dialog lifecycle bridges support standard and extended
templates supplied in guest memory or named and numbered PE resources.
They marshal DLGPROC callbacks, modeless message routing, and modal
EndDialog results. Menus, owner-drawn and custom controls, and
creation data remain pending. GetOpenFileNameA supports single-file
selection under the guest data root with 76-byte and 88-byte PE32
OPENFILENAMEA structures. It returns a guest path and exposes dialog
errors via CommDlgExtendedError. Hooks, templates, and multiselect
remain pending.

ClipCursor keeps a rectangle per guest process. GetClipCursor reads it,
and GetCursorPos clamps coordinates reported to the guest. Physical
cursor confinement and clipping of mouse messages remain outside this
profile.

MessageBoxA and MessageBeep use the native
Win32 backend. MessageBoxA supports guest owners, ownerless dialogs and
native last-error behavior. Help notifications and desktop-routing flags
remain pending.

SystemParametersInfoA supports read-only queries for work area, input,
screen saver, UI preferences, and selected font and metrics records.
The bridge uses bounded PE32 output layouts, including both supported
NONCLIENTMETRICSA sizes. Other actions return ERROR_NOT_SUPPORTED.

The Windows wsprintfA bridge marshals cdecl varargs with PE32 pointer
widths and the USER32 formatting dialect, including its 1,024-byte limit.

COMCTL32 ordinal #17 delegates to native InitCommonControls. Guest
common-control creation and message layouts remain separate work.

The USER32 clipboard is shared by threads within a guest process. It
accepts eagerly rendered standard formats backed by movable global
memory. The runtime tracks ownership across replacement, window
destruction, and thread exit. Host clipboard sharing and delayed
rendering remain outside this profile.

GDI drawing uses guest handles for native memory device contexts, compatible
bitmaps, pens, brushes, and clip regions. Object queries marshal PE32 records.
Win2Win destroys owned GDI objects and their contexts when the guest exits.
Fonts accept PE32 LOGFONT records for ANSI or UTF-16 text measurement and drawing.
CreateDC supports the default desktop display and the primary monitor. ExtEscape supports capability,
technology, and scaling queries on guest display contexts.
GetTopWindow and IsIconic use mapped window identities. RegisterClassA
and GetClassLongA cover legacy PE32 class fields and lifted DLL instance
handles. GetDIBits provides guest bitmap metadata and bounded scanline
readback, including palette data and row orientation.

ChangeDisplaySettingsA validates CDS_TEST against Windows. Supported
mode changes update guest metrics, enumeration, display DC caps, and
WM_DISPLAYCHANGE notifications. The physical current and registry modes
stay unchanged. Persistent and monitor topology changes remain pending.

SetPixel, SetStretchBltMode, and StretchBlt use native GDI with guest
device-context handles. The fixture verifies offscreen pixel writes
and stretched bitmap pixels.
System-allocated DIB sections expose bounded guest pixel addresses backed by the
native bitmap. The guest uses the standard `GdiFlush` synchronization contract.
This path supports `BITMAPINFOHEADER`, literal RGB color tables, and `BI_RGB` or
`BI_BITFIELDS` compression without an application-supplied file mapping.

The GDI+ flat API bridges support version 1 startup, allocation, cloning,
and bitmap conversion from seekable guest IStreams. They use the native
background thread, built-in Windows codecs, and a 16 MiB stream snapshot
limit. Exported DIB pixels remain accessible through the guest GDI handle.

The HGLOBAL stream bridges share guest global memory across IStream clones.
They marshal read, write, resize, seek, status, and reference counting.
CopyTo returns E_NOTIMPL, and growth follows the 512 MiB guest allocator limit.

The OLE bridges track COM apartment initialization and nesting per guest
thread. CoCreateInstance activates the guest-owned Global Interface Table
for IUnknown and IGlobalInterfaceTable. Registration and retrieval cover
guest HGLOBAL streams and their stream interfaces on the same guest
thread. CoSetProxyBlanket queries a supplied guest proxy for
IClientSecurity, delegates SetBlanket, and releases the interface.
Other classes, general cross-apartment marshaling, and out-of-process
activation remain pending.

The Automation bridges allocate guest BSTRs and initialize or clear PE32
VARIANT records for scalar, BSTR, and by-reference values.
Clearing an owned interface, record, or SAFEARRAY still requires
support for that guest object type.

The VC80 error-reporting bridges expose _sys_errlist and _sys_nerr as
PE32 guest data. strerror uses a per-thread guest buffer. perror writes
via the guest stderr descriptor without flushing pending stdio output.

VC80 getenv reads the guest CRT environment initialized from the launch
environment. _putenv and _putenv_s update the guest CRT and Win32 views.
Direct Win32 changes stay in the Win32 view. The CRT maintains guest
environment table and value pointers. The guest CRT exports the writable
_acmdln pointer cell, initially pointing to the GetCommandLineA buffer.
__getmainargs reparses changed command-line bytes and reuses argv while the
bytes stay the same and keeps prior argv snapshots readable. _getpid uses
the Win32 guest process ID. _HUGE holds the VC80 binary64 positive-infinity value.

The VC80 qsort bridge sorts records in guest memory and invokes x86 cdecl
comparators with guest element pointers. It validates the guest array extent
before sorting and supports nested sorts. The in-place heapsort can order
equal keys differently and call the comparator in a different sequence
from VC80. Static discovery recognizes comparators pushed or stored in qsort's
fourth stack argument.

The VC80 _ecvt and _fcvt bridges share a per-guest-thread digit buffer.
They marshal the x86 binary64 input and 32-bit decimal-point and sign outputs
through the Windows legacy CRT. strtok scans caller-owned guest bytes,
writes token terminators in place, and retains continuation per guest thread.

The VC80 _mbscmp and _mbsnbcpy_s bridges use the guest-selected multibyte
code page, with single-byte and DBCS paths. wcsrtombs_s covers the default
C locale, tracks restart pointers, and limits writes to the caller's
destination capacity.

VC80 _open, _wopen and _close use guest descriptors and the existing
file access policy. The directory enumeration bridges marshal the PE32
32-bit timestamp record and track search tokens per process. The
_stat32 and _wstat32 bridges marshal the 36-byte VC80 metadata record
and synthesize metadata for the virtual drive root. The stat and find
bridges use VC80 timestamp narrowing, including signed
wraparound at the January 2038 boundary. Win2Win
returns EINVAL for stale search tokens, which faulted in the native probe.
Closing a FILE after its descriptor has already closed can invoke fewer
invalid-parameter callbacks than native VC80.

The VC80 time bridges marshal signed 32-bit and 64-bit time values and
the nine-field PE32 tm structure. UTC conversion uses per-thread guest
storage, and difftime returns the integer delta on the guest x87 stack.
The original fixture covers 2038 and legacy UTC range boundaries,
normalization, and invalid-parameter behavior.
The local-time, mktime, and ctime bridges share per-thread tm storage
with gmtime and preserve secure-call failure buffer behavior. The VC80
timezone exports maintain independent CRT state for each guest process.
Explicit guest CRT TZ values use the VC80 US daylight rules. An unset TZ
uses the existing Windows calendar backend.
The asctime bridge shares the per-thread ctime buffer. strftime uses
the Windows legacy formatter and preserves partial writes, errno and
guest invalid-parameter callbacks. The original VC80 comparison covers
both calls in the default C locale.

VC80 narrow and wide basic_string bridges use the original 28-byte
PE32 layout with inline small-string storage and guest CRT heap ownership.
The narrow iterator uses two DWORDs for owner and element addresses.
String operations that need C++ exception delivery stop with a guest fault.
The MSVCP80 floating data exports preserve binary32 infinity and signaling
NaN bits, and wctype returns the legacy classification masks.

VC80 narrow istringstream construction and virtual-base destruction use
the original PE32 object layout. The numeric extraction bridges implement
signed 64-bit and unsigned 32-bit reads in the classic locale. Tied streams,
custom buffers, other virtual methods, and C++ exception delivery remain
outside these bridges.

The VC80 `sscanf`, `swscanf`, and `fscanf` bridges parse classic C locale
input with PE32 argument widths. They cover decimal floating-point values,
integer and pointer fields, character and string fields, scan sets, widths,
suppression, and `%n`. `fscanf` shares guest FILE position and EOF state.
Formats are bounded to 32 Ki code units and scanning to 1 Mi input units.
Other locales and secure or positional variants remain pending.

The VC80 pure-call bridges preserve guest handler identity and dispatch.
_purecall terminates with status 3 when its handler returns. _amsg_exit
terminates with status 255. Win2Win routes both APIs' fatal diagnostics to
guest stderr and skips registered CRT exit handlers.

The VC80 C++ object bridges preserve the 12-byte std::exception layout,
owned and borrowed messages, copy semantics, virtual what(), and cleanup.
The type_info destructor frees its cached name. terminate uses the guest
thread's registered handler and emits the VC80 abort diagnostic if the
handler returns. Message copies are bounded to 1 MiB. C++ exception
delivery and unwinding, RTTI traversal, and configurable abort behavior
remain pending.

VC80 _lock and _unlock share a process-wide table of 36 recursive CRT
locks. __dllonexit uses lock 8 to append callbacks and grow the caller's
guest heap table. The caller owns the table and invokes its entries.
_crt_debugger_hook clears the guest's private CRT state and preserves EAX.

VC80 signal registration preserves per-thread exception dispositions and
process-wide console and termination dispositions. Direct _XcptFilter
calls translate ten exception codes and seven floating-point subcodes
and expose the guest callback context through the companion CRT getters.
Console delivery, abort and raise dispatch, and automatic routing from
CPU and OS faults remain pending.

VC80 _setjmp3 fills the 64-byte PE32 jump buffer. longjmp restores the
saved stack, program counter, and nonvolatile registers within the active
guest frame. Jumps within a single active callback are supported. Jumps
that require SEH unwind or cross a host callback boundary stop explicitly.

RaiseException and VC80 _except_handler3 dispatch first-chance software
exceptions through the bounded PE32 guest registration chain. The supported
filter path resumes a continuable exception with an unchanged guest context.
Unwinding, execute-handler dispositions, and edited contexts remain
pending for _except_handler3. The VC80 _except_handler4_common bridge
validates the PE32 GS/EH cookie checks and supports the recognized
MSVC landing path for a software RaiseException. This includes same-frame
and outer-frame handlers and finally callbacks. VC80 _CxxThrowException
and __CxxFrameHandler3 support by-value scalar and nontrivial class
catches, catch-all handlers, and cleanup funclets across guest frames.
Class catches support verified const-reference and nonvirtual base
adjustment paths. Virtual bases, ambiguous matches, rethrows, nested and
collided unwind, cross-callback unwinding, and vectored or terminal
dispatch remain pending.

The guest stack guard can deliver a translated stack overflow through
the supported Handler4 unwind path. _resetstkoflw restores the guard
after unwind and updates the guest TEB stack limit. Faults that skip the
guard, demand stack growth, and nested callback faults remain pending.

## Files, text and host differences

Ordinary Windows disk files support overlapped reads and writes through the
PE32 OVERLAPPED record. GetOverlappedResult handles pending status,
bounded waits, byte counts, completion events, errors, and EOF.
The runtime limits individual transfers to 64 MiB, pending file buffers to
128 MiB, and concurrent requests to 64. Completion ports and public
cancellation APIs remain pending. DeviceIoControl supports synchronous
compression and allocated-range queries on ordinary files inside the
guest data root. The output limit is 1 MiB. Other control codes, raw device
paths, and overlapped DeviceIoControl requests remain outside this profile.

The Windows named-pipe bridges support synchronous, guest-local byte and
message pipes. ANSI servers and ANSI or wide clients share a private guest
namespace and use bounded guest waits. Guest handles support reads, writes,
peeking, duplication and close. Overlapped I/O, remote pipe names, custom
security descriptors and pipe flushing remain pending.

The MSVCR80 path bridges use the guest working directory, data root,
write policy, and open-file delete sharing. The Windows comparison
covers ANSI and UTF-16 access, delete and rename calls, directory
creation, permissions, and current or full path buffers. Mutations
remain subject to --allow-write.

The C-locale byte classification bridges expose the PE32 _pctype
pointer and __mb_cur_max data, plus _isctype and _ismbblead. The
fixture covers all 256 bytes and EOF. The runtime models a single-byte
locale with no multibyte lead bytes.

Host file operations are confined to a configured data root, with writes off by
default. Explicit `--allow-write` enables actual file/directory mutations there.
The lexical/canonical path guard is not an adversarial filesystem race sandbox.
Windows calls use native sharing and handle operations behind guest marshalling.
The Linux diagnostic backend has documented narrower flags and sharing semantics;
it does not promise cross-process Windows sharing, every DOS wildcard, or 8.3 names.
A guest cannot directly access unrelated host drives.

Path discovery APIs return paths under the virtual working directory
`C:\Win2Win`. Windows and system directory results name guest locations in the
configured data root. Temp paths come from guest `TMP`, `TEMP` or `USERPROFILE`
before falling back to the guest Windows directory. Default file search checks the guest working, system and
Windows directories, then the guest `PATH`. Search results are restricted to
regular files inside the configured data root.

Linux presents one fixed
virtual drive and UTC; Windows derives supported time/volume facts from native APIs.

Windows NLS calls use native APIs with validated guest buffers. Portable CP1252
classification/casing/conversion is restricted to a recorded Windows-measured
corpus: 283 codepoints and 284 encoding inputs, including measured best-fit results.
The exact data and reproducible header generator are retained. This is not a full
Unicode or historical Windows 2000 database. Portable arbitrary collation, formatted
system-message text and pipe-data peeking are explicit unsupported boundaries.
Windows supports those paths through native API marshalling, within the documented
argument/flag profile. Variadic FormatMessage inserts and guest resource-module
formatting remain rejected instead of forwarding guest pointers to host varargs.

The MSVCR80 case-insensitive comparisons and in-place case conversion use
the default C locale for narrow strings and UTF-16 code units. The x86
Visual C++ 2005 CRT fixture checks exact comparison results, original
buffer pointers, unchanged non-ASCII code units, and bounded comparisons
at inaccessible page boundaries. Locale-specific casing is pending.

The MSVCR80 integer conversions use Windows x86 integer widths and return
64-bit results in EDX:EAX. They update guest thread-local errno and write
a guest end pointer when supplied. The Visual C++ 2005 CRT fixture checks
overflow, signs, radix detection, partial parses, and errno isolation
between two threads.

The MSVCR80 secure memory and string copies preserve the VC80 destination
contents, return codes, and errno on failure. Integer conversions and
secure copies dispatch the registered x86 invalid-parameter callback.
Without a handler, the guest exits with the VC80 invalid-parameter status
0xC000000D. The direct _invoke_watson import uses the same exit status.

MSVCR80 thread creation uses the guest scheduler. The CRT retains the
distinction between a basic worker's automatic handle close and an extended
worker's caller-owned handle. The fixture compares normal return, explicit
termination, suspended startup, handle inheritance, and thread-local errno
with the native x86 CRT. Custom security descriptors, demand-grown stacks,
and primary-thread exit while workers are live remain outside this profile.

The MSVCR80 aligned allocator supports offset alignment, reallocation,
zeroed growth, and allocated-size queries. It preserves the original
allocation after a failed reallocation. The CRT heap's 128 MiB limit
applies to the backing allocation, including alignment padding.

The MSVCR80 buffered stream bridges support ordinary file opens, reads and
writes, pushback, EOF and error queries, and 32-bit and 64-bit seeks. They
use Windows text translation in the native Windows backend. Paths
resolve under the guest data root, and writable modes require
--allow-write. The _iob data export and __iob_func share the first three 32-byte guest
FILE records for stdin, stdout, and stderr. The runtime supports narrow
and wide freopen and routes legacy getc and putc macros through their
slow paths. Direct FILE buffer-pointer manipulation and synchronization
with Win32 standard-handle redirection remain outside the verified profile.

The MSVCR80 integer formatting families accept Windows 32-bit and 64-bit
values and write narrow or UTF-16 strings for radices 2 through 36. Their
secure variants preserve VC80's buffer contents, errno, and callback
behavior on invalid arguments and short buffers.

The MSVCR80 printf bridges read x86 cdecl stack slots and guest va_list
pointers. Narrow forms write to guest buffers and CRT streams. UTF-16
buffer forms count code units and handle mixed-width text conversions
in the default C locale. Both support legacy and secure truncation,
integers, pointers, and legacy decimal floating-point formatting on
Windows. Wide text conversions in narrow output, UTF-16 streams, and
%n remain outside this profile.

## Real-target checkpoint (2026-12-07)

The metadata-only runtime profile pins the private BFBC2 input SHA-256 and
observed extra entry seeds. A native Windows run creates one window, reaches
DXGI/D3D11 resource setup, runs seven cooperative guest workers and records
1,115,408,433 translated guest instructions plus 2,026,617 API calls. It stops
explicitly on an untranslated audio-worker target at `0x01330960` before a
presented game frame. The old Linux `LoadIconA` stop is historical.

This does not establish rendered gameplay, working game audio/input, a playable
loop, or original-versus-recompiled whole-game fidelity. Hosted CI still uses
author-written fixtures; private game inputs and generated code remain local.

## Process and module inspection

Process enumeration and module handles describe the translated guest. The
current guest process is the target for process handles and memory reads.
Those reads use checked guest memory and leave the target buffer intact for
unreadable ranges. Process handles retain their requested access when
duplicated. Windows memory statistics describe the host process that runs
the guest and are marshalled into PE32 structures. Instruction-cache calls
are no-ops for static dispatch, whose native instructions are immutable.

## Windows INI profiles

The Windows runtime supports ANSI and UTF-16 private profile integer and
string reads, section and key enumeration, and per-key or per-section
updates through the native profile APIs. Relative names resolve under the
guest Windows directory. Explicit guest paths use the normal data-root
mapping. File mutations require `--allow-write`, and files with a native
IniFileMapping entry also require `--allow-registry-write`.

## Windows registry

The Windows runtime supports ANSI and UTF-16 registry key open, creation,
enumeration, and value query, update, and deletion. Guest key tokens identify
native handles. The default view is the original x86 registry view, and an
explicit WOW64 view follows the opened key into child opens. Metadata and
data lengths use 32-bit guest layouts. Host registry mutations require
`--allow-registry-write`. Custom security attributes and registry link
creation are outside this profile.

## Winsock

The Windows runtime maps guest socket tokens to native IPv4 and IPv6
sockets. Named and legacy ordinal imports support initialization, TCP and
UDP operations, socket options, nonblocking mode, readiness with
`select`, and IPv4 address conversion. The runtime marshals PE32
`WSADATA`, socket address buffers, and descriptor sets. Guest blocking
operations use nonblocking native calls and a bounded wait. The conformance
fixture uses TCP and UDP loopback and exercises the PE32 ordinal imports.
Legacy hosts and protocol lookups use the native Windows resolver and
return PE32 pointer lists in separate guest thread-local buffers. Native
resolver timing governs those synchronous lookup calls. Winsock events
share the guest Win32 event table and support alertable waits.
PE32 overlapped receives scatter data across guest buffers and deliver
completion through events, result polling, or a completion routine in an
alertable wait. Closing a socket cancels queued receives. `WSAIoctl`
supports FIONBIO, FIONREAD, SIOCATMARK, and the UDP connection and network
reset controls. `WSAAsyncSelect` posts application-defined messages to
owned guest windows with translated socket tokens and native event and
error values. Accepted sockets inherit the listener's registration.
Other control codes and I/O completion ports remain outside this profile.

## DirectInput

The Windows DirectInput 8 ANSI bridge covers keyboard and mouse devices,
COM identity, device and object enumeration, and the stock data formats.
Snapshot and buffered input require an explicit nonexclusive cooperative
level. Exclusive acquisition, Windows-key suppression, force feedback,
and event notifications remain pending.

## DirectSound

The Windows DirectSound bridges expose render-device creation, enumeration,
and device GUID lookup. They marshal guest COM identities, cooperative
levels, secondary buffers, formatting and playback controls. Lock and
Unlock stage guest sample bytes across wrapped regions. Capture and the
advanced 3D, notification, and effects COM interfaces remain pending.

## WinMM waveform audio

Windows waveform playback and capture support native device enumeration,
format queries, PE32 buffer headers, reset, and guest completion events.
The driver owns native buffers. On capture completion the runtime copies
the recorded bytes and publishes the byte count and header flags before
the guest resumes. The two system device-interface messages are supported.
Function notifications execute on the cooperative guest scheduler. Window
and main-thread notifications carry guest stream handles and header
addresses through the message queue. Static discovery recovers function
callbacks when the callback pointer and open flags are known at the call
site. Applications that build the callback pointer at runtime can supply an
explicit entry seed.

The playback fixture uses silence. The capture lifecycle fixture queues
and resets a buffer before starting the endpoint. The separate loopback
fixture starts capture only if the named Steam virtual input and playback
endpoints are available, and checks the returned length and guest buffer
update. These fixtures skip if the required endpoints are unavailable.

## Direct3D 9

The Windows runtime exposes `Direct3DCreate9` with 32-bit guest COM objects for
adapter and mode queries, windowed device creation, and backbuffer surfaces.
The bridge forwards scene begin/end, clear, present and supported backbuffer
locks to native Direct3D 9. Locking supports packed 16-bit and 32-bit formats
with bounded guest memory access. The conformance fixture checks COM identity,
guest window handles, the cleared pixel and successful presentation in both
the original PE32 and generated x64 programs. D3DXCreateTextureFromFileInMemory
loads 2D textures through the installed Windows D3DX9_42 library.
D3DXSaveTextureToFileInMemory exports 2D textures through the same library
and keeps its writable guest buffer mapped until the final COM release.
D3DXGetShaderConstantTableEx supports Shader Model 2 and 3 constant-table
reflection, both handle modes, and COM object lifetime via installed D3DX9_42.
ID3DXConstantTable device setter methods are pending. Texture
binding, level access and surface locks use guest COM objects. Direct
texture locking, non-2D textures, fullscreen and multi-adapter creation,
shader objects, and draw calls remain outside this profile.

## Direct3D 10 and 11 textures

The Windows runtime exposes headless WARP devices and marshals 2D
texture resources, context and device identity, and blob lifetimes.
D3DX10/11 load textures from memory through the installed D3DX libraries.
Both versions export DDS to guest memory. D3DX10 also writes DDS files
inside the guest data root when writes are enabled. Renderer and DXGI
methods, thread pumps, and 1D or 3D resources remain pending.

## Direct3D shader compilation and reflection

D3DX11CompileFromFileA uses the installed D3DX11_42 library for synchronous
compilation. Source and built-in include paths resolve inside the guest
data root. Guest include callbacks support nested files and parent
pointers. Shader and diagnostic blobs preserve guest COM identity and
lifetime. Thread-pump compilation remains pending.

D3DReflect uses the installed System32 D3DCompiler_42 library and marshals
the legacy Direct3D 11 reflection interface and its PE32 descriptors.
The fixture covers shader, resource, signature, buffer, variable and type
metadata. Advanced methods outside these groups remain pending. Individual
shader inputs are capped at 16 MiB and aggregate retained inputs at 128 MiB.

The VC80 _spawnv bridge supports synchronous _P_WAIT for explicitly
registered translated guest children. The operator supplies each
`--guest-child <guest-image> <generated-runner>` pair, with the runner
outside the guest data root. Win2Win verifies its PE32 input binding
and preserves the full child exit status. The child inherits permitted
file writes. Asynchronous and PATH-searching modes and registry write
permission inheritance remain outside this profile.

_popen and _pclose use a command processor explicitly registered as a
guest PE32 image and its generated x64 runner. The command is interpreted
by the registered guest program. Win2Win exposes live pipes through its
CRT FILE model, supports text and binary read and write modes, and
preserves the child status. The wait budget bounds pipe activity.
The bridge supports ASCII commands and an explicit inherited handle list.

## PE32 helper DLLs

A generated project can lift explicit PE32 DLLs along with its executable.
Win2Win assigns disjoint guest ranges and applies HIGHLOW relocations
when a DLL's preferred range is occupied. It binds static and dynamic
names and ordinals to guest code or data, tracks mapped image bounds,
and runs dependency-ordered DllMain process notifications. The manifest
pins each original input hash. The runner verifies every hash before
guest execution.

The supported profile includes up to 16 supplied DLLs. It preserves
the stock PE32 delay thunks and activates supplied dormant providers
when the guest loads them. DisableThreadLibraryCalls suppresses worker
thread attach and detach notifications for the selected mapped module.
The module still receives process notifications. Named, ordinal, and data forwarders resolve
through the hash-pinned module set. Unbundled delay imports remain
deferred. A missing provider faults if its thunk runs. The manifest
records the per-IAT lifted bindings and unbundled delay imports.
Static TLS in a helper that is only delay-loaded, explicit delay unload,
circular dependencies, and other collision relocation forms remain pending.
DLL resource lookup needs separate verification.

The runner reports exact lifted IAT calls and jumps in
`lifted_iat_transfers`. It counts a return when the translated RET
reaches the original continuation at the expected guest stack address.
Calls through dynamically resolved pointers and first-time delay
resolution can appear in `unattributed_lifted_entries` when the original
IAT slot cannot be proven. These counters measure dispatch and return.
Behavioral verification requires comparison with an independent result.

## Guest COM stream apartments

Win2Win can marshal a guest HGLOBAL IStream between apartments in the
same process. Calls on the resulting proxy run on the owning guest
thread. An STA can dispatch queued calls while in CoWaitForMultipleHandles.
The proxy retains its source until release or apartment shutdown.
The packet is process-local and one-shot. Support covers the HGLOBAL
stream interface and local proxy security settings.

## DbgHelp modules and x86 frame metadata

DbgHelp enumerates mapped guest images and resolves guest addresses to
module bases. Enumeration passes guest-owned strings and the original
context to callbacks. Symbol lookup uses a guest-only session.
SymFunctionTableAccess64 returns PE32 FPO entries when a local MSF 7 PDB
in the guest data root matches the input executable's CodeView GUID and
age. It supports legacy FPO and simple compiler frames. StackWalk64
walks conventional EBP frames on the current guest x86 thread with an
optional PE32 CONTEXT. Alternative architectures, optional stack walk
callbacks and complex frame programs remain pending.

MiniDumpWriteDump writes a MiniDumpNormal snapshot for one active guest
thread to a permitted guest disk file. It contains guest x86 context,
bounded stack memory, and mapped module identities. Windows'
MiniDumpReadDumpStream reads the five generated streams. Other dump
modes, multithreaded snapshots, exception streams, user streams, and
callbacks remain pending.

## Legacy NetBIOS

Netbios supports synchronous local adapter enumeration and reset requests
through the installed Windows API, with PE32 NCB marshalling. The native
comparison covers adapter enumeration, short buffers, and an invalid-adapter
reset. Asynchronous requests, event and post callbacks, other commands,
and a reset of a valid adapter remain outside the verified scope.

## WinHTTP

The Windows runtime bridges synchronous sessions, connections, and requests.
It maps guest handles to native WinHTTP handles and marshals UTF-16 strings,
accept-type pointer arrays, binary request bodies, and response buffers.
Native WinHTTP controls the timing of synchronous network operations.
WinHttpSetStatusCallback supports synchronous progress and handle
notifications on the guest thread after each call. Callback payloads
carry guest-width handle tokens and the original request context.
Asynchronous sessions and cancelling an in-progress redirect from a
callback remain outside this profile.

The loopback conformance fixture exercises binary uploads and downloads,
header size probes and enumeration, numeric and SYSTEMTIME results, EOF,
and handle lifetimes in native PE32 and translated x64. Asynchronous sessions
and status callbacks are pending.

## Acceptance evidence

`verification/runtime-ci.json` and `verification/runtime-local.json` bind results
to an exact source commit. The Windows end-to-end synthetic PE executes both as
an original PE32 under Windows and as generated native x64, and must produce the
same 16-byte output record and exit status. Tests also check real volume metadata,
text conversions, allocations, handles, callbacks and error paths. Windows ASan
checks process and NLS boundaries separately from normal optimized tests.

Fault reports include the faulting guest thread and instruction pointer.
When an API dispatch faults, the report identifies its API and dispatch
sequence, including deferred waits whose entries have aged out of the
recent-transfer list.

The real-target x87 corpus is selected with a SHA-bound, bounded whitelist and
is not published: 24 distinct contiguous sequences, 207 original instructions,
9,216 local hardware comparisons over 12 precision/rounding modes. Input and output
buffers are controlled. The harness adds only RET after the selected original
sequence. This is stronger than only synthetic cases, but is not complete-function
or whole-game validation. Host pointer/selector environment fields and undefined
empty-stack payloads are excluded explicitly; arithmetic data/control/status remain
checked. A separate guest-environment regression checks guest addresses, zero
selectors, reserved bytes and fail-closed unsupported restores.

`native_instructions` in runtime reports counts translated **guest** instructions
that completed in native code, not the number of physical x64 instructions. The
`api_calls` counter includes implemented calls returning normal failure values;
it must not be interpreted as the number of successful Windows API requests.
