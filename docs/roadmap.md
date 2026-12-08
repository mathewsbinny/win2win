# Roadmap and acceptance audit

The first scope is a validated PE32-to-Windows-x64 recompiler/runtime, not
universal support for arbitrary Windows programs. Gate weights are planning
weights. They are not percentages of code, effort, elapsed time, instruction
coverage, or probability of reaching gameplay.

## Current audit (2026-12-07)

The strict accepted-gate total is still **50/100** because Gates 8–11 have not
met their original end-to-end acceptance evidence. That number is now a poor
standalone progress summary: substantial threading, exception, windowing,
graphics, audio, and input slices exist beyond Gate 7, but partial work earns no
binary gate points.

| # | Gate | Weight | Status | Evidence and remaining acceptance gap |
|---:|---|---:|---|---|
| 1 | Reproducible native toolchain and source retention | 2 | Accepted | Linux and Windows x64 builds, pinned Zydis, retained source and recorded CI artifacts. See `verification/runtime-ci.json` and `verification/windows-x64-build.json`. |
| 2 | Validated PE image model | 3 | Accepted | Malformed/truncated PE, layout, imports, delay imports, resources, TLS metadata, relocation and SHA-binding checks are exercised by repository tests. |
| 3 | In-process decoder and bounded CFG | 4 | Accepted | Zydis decoding, deterministic bounded traversal, block splitting, unresolved edges and guarded table recovery have synthetic and private-target evidence. |
| 4 | First independently checked native translation slice | 6 | Accepted | Generated x64 executes and is compared with independent Unicorn/native PE32 oracles in the conformance and generated-program suites. |
| 5 | Remaining target-profile integer semantics and indirect flow recovery | 10 | Accepted for the documented profile | Broad integer/prefix suites and guarded indirect-flow tests passed the recorded checkpoint. This is not every x86 encoding or every BFBC2 function. |
| 6 | x87/SIMD and floating-point fidelity | 10 | Accepted for the documented profile | Independent hardware/oracle suites and the bounded target corpus are recorded in `verification/runtime-ci.json` and `verification/runtime-local.json`. Excluded undefined/environment fields remain documented. |
| 7 | Guest loader, memory, Win32 ABI and imports | 15 | Accepted for the documented profile | Fixed-image startup, guest memory, checked marshalling, handles and the declared import boundary passed the recorded synthetic and target-profile checks. This never meant the complete Win32 API. |
| 8 | TLS, callbacks, SEH and threading | 15 | **Partial — not accepted** | Primary and statically imported helper-DLL TLS, dynamic TLS, compiled callbacks, cooperative guest workers, waits/APCs, and bounded VC80 SEH/C++ EH paths exist. Focused native-versus-translated fixtures now cover Handler3 positive-filter landing, local `__finally` unwind and per-thread isolation. Full guest-to-host-to-guest failure behavior is not complete: delay-loaded helper TLS, host-parallel scheduling, cross-callback/nested/collided unwind, vectored/terminal delivery and several edited-context paths remain outside scope. |
| 9 | Graphics, audio and input | 20 | **Partial — not accepted** | Real Windows USER32, DirectDraw/D3D9/DXGI/D3D11, DirectInput, XInput, DirectSound and waveform slices have focused fixtures. The current BFBC2 run creates one window and reaches D3D11 resource setup, but records zero swaps/presents and has no demonstrated game audio or player-input route. |
| 10 | Target initialization and playable loop | 10 | **Partial — not accepted** | A SHA-bound native Windows BFBC2 run now executes more than 1.1 billion translated guest instructions, services more than 2 million API calls and runs seven guest workers. It still stops on an untranslated audio-worker target before a presented game frame; no interactive gameplay loop is demonstrated. |
| 11 | Fidelity/regression and packaging | 5 | **Partial — not accepted** | Deterministic manifests, reports, batch seed validation and synthetic original-versus-recompiled tests exist. The optional ReAgent adapter now exports binary-bound function evidence, conflict-aware worker manifests and bounded differential-ready leaf batches, improving orchestration without replacing Win2Win. There is still no repeatable whole-route BFBC2 comparison and no accepted redistributable end-user package. |

Strict accepted points: **2 + 3 + 4 + 6 + 10 + 10 + 15 = 50**.
Partial Gates 8–11 contribute **zero** accepted points until their stated evidence
is complete. Do not convert their implementation coverage into invented
fractional points.

## Evidence boundary

The accepted first seven gates are the historical bounded profile recorded in
`verification/runtime-ci.json`, `verification/runtime-local.json`, and the
checkpoint revalidation files. Current repository tests add regression evidence;
they do not retroactively broaden those gates to universal Windows or x86 support.

The 2026-12-07 BFBC2 checkpoint is local private-target evidence. Its retained
process report records one native window, seven active guest workers,
1,115,408,433 translated guest instructions, 2,026,617 API calls, and an
untranslated worker stop at guest address `0x01330960`. It also records zero GL
swaps, DirectDraw/D3D9 presents, or completed game frames. These facts justify
“partial” for Gates 8–10, not acceptance.

A reference collection, compile-only stub, dummy-success API, self-consistent
model, or generated binary that has not executed its acceptance route does not
pass a gate. A playable claim requires a SHA-identified target to load content,
present a game-generated scene, sustain its loop, and respond to player input.
