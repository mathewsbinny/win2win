# Current status (2026-12-07)

Windows x64 is the primary target. A private target-derived executable has been
generated, linked, and inspected as AMD64/PE32+. It was generated without partial
mode; target binaries and identifying build details remain local.

Actual private-target execution on native Windows is now verified, but no game
is claimed playable. The current BFBC2 checkpoint creates a native window,
runs seven cooperative guest workers, reaches DXGI/D3D11 resource setup and
executes more than 1.1 billion translated guest instructions. It stops on an
untranslated audio-worker target before a present or game-generated frame.
Responsive player control has not been demonstrated.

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

## What remains

The first game-generated present, complete renderer route, demonstrated game
audio/input, complete TLS/SEH/thread failure semantics, and the interactive loop
remain unfinished. Primary static TLS, cooperative workers, bounded exception
paths and multiple real host backends now exist, so older statements that all of
those areas are wholly absent are obsolete. Their gates remain unaccepted because
the missing end-to-end behavior is material.

## Gate interpretation

The strict accepted planning total remains 50/100, not a measured fraction of
implementation or gameplay. Gates 8–11 are partial and receive zero binary
points. See `roadmap.md` for the dated audit. Runtime `a9988b3` was validated in run
`36993865298`; windowing `b02db47` in `37162230094`. Their exact evidence is
retained in `verification/runtime-ci.json`, `verification/runtime-local.json`,
`verification/windowing-ci.json` and the earlier foundation/revalidation
records. None is substituted for actual private-target native Windows execution.
