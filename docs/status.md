# Current status (2026-12-08)

Windows x64 is the primary target. A private target-derived executable has been
generated, linked, and inspected as AMD64/PE32+. It was generated without partial
mode; target binaries and identifying build details remain local.

Actual private-target execution on native Windows is now verified, but no game
is claimed playable. The latest completed BFBC2 checkpoint creates a native
window, runs cooperative guest workers (up to 7–8 active threads), exercises
DirectInput device enumeration/acquisition, DirectSound initialization, and
DXGI/D3D11 device, swap-chain, shader (145 pixel / 65 vertex / 51 input
layouts / 126 `D3DReflect`), buffer, texture (386 Texture2D / 55+ SRVs / 28
samplers), view, clear, and state setup, **renders 1,627 live D3D11
`IDXGISwapChain::Present` frames and 4,878 `ID3D11DeviceContext::Draw` calls**
across **2.85 billion translated guest instructions** and **6.86M API calls**
(10 continuous minutes of fault-free live rendering with zero untranslated
targets and zero runtime errors), sustaining the live `PeekMessageA` /
`TranslateMessage` / `DispatchMessageA` frame loop (`12,306` window callbacks,
`685` dispatched messages, `25.16M` hot-block runs executing `161.1M`
straight-line instructions, and isolated writable
`Documents\BFBC2\settings.ini` persistence via `--profile-root`).
Interactive main-menu navigation and playable campaign progression remain in
progress.

## Recent architecture, CFG, and runtime improvements

- **Modular runtime translation units:** Deduplicated shared Win32 helpers into
  `src/runtime/win32_common.hpp`, split `src/runtime/win32.cpp` into focused
  modules (`win32_files.cpp`, `win32_sync.cpp`, `win32_threads.cpp`, and
  `win32_crt.cpp` with parameterized CRT module registration), and separated
  `ID3D11Device` / `ID3D11DeviceContext` (including draw/upload/state bridges)
  out of `d3dx_textures.cpp` into `src/runtime/direct3d11.cpp`.
- **Generalized CFG pattern recovery:** Extended `src/cfg.cpp` and
  `src/cfg_forwarded_callbacks.hpp` to recognize `_initterm` and CRT callback
  imports across standard MSVC CRT DLL names (`msvcrt.dll`, `msvcr70–120.dll`,
  `ucrtbase.dll`) and to recover direct stack-forwarded callbacks (such as
  `__ehvec_ctor`/`__ehvec_dtor` immediate callbacks, preserving stack tracking
  across TEB `fs:[0]` writes).
- **Large-profile tooling:** Added `--seed-file <path>` in `src/main.cpp` and
  automatic spillover in `tools/dev_loop.py` to avoid Windows command-line
  length limits on profiles with thousands of seeds.
- **Hot-loop performance (preserving Verification Mode):** Added a flat 4 GiB
  page-pointer table in `include/win2win/memory.hpp` for O(1) single-page
  `load`/`store`/`fetch`/`check` fast paths, allowed hot blocks to run while
  workers are parked, throttled parked-worker polling in `Process::run()` when
  no workers are runnable (while still waking immediately on any API call), and
  short-circuited `Process::dispatch_api()` with an O(1) thunk-range check
  (verified ~2.15× wall-time speedup on BFBC2 checkpoints).
- **D3D11/DXGI, DirectSound, Input, and Profile Isolation:** Raised the live
  D3D11 object cap to 65,536; added `CreateTexture3D`, buffer/3D-texture SRVs,
  `CreateGeometryShader`/`CreateComputeShader`/`CheckFormatSupport`, and
  `IDXGISwapChain::GetDesc`/`GetContainingOutput`/`GetLastPresentCount` +
  `IDXGIOutput::WaitForVBlank`; added DirectSound8 COM interfaces
  (`IDirectSound8`, `IDirectSoundBuffer8`, `IDirectSoundNotify`,
  `IDirectSound3DListener`, `IDirectSound3DBuffer`, `SetSpeakerConfig`); added
  Win32 cursor/capture/keyboard state bridges (`GetKeyboardState`,
  `GetKeyNameTextA`, `GetCapture`/`SetCapture`/`ReleaseCapture`,
  `TrackMouseEvent`, `SetCursorPos`) and DirectInput8 `SetEventNotification` +
  axis properties; and added `--profile-root` to redirect `C:\Win2Win\Users\...`
  and `C:\Win2Win\ProgramData\...` to an isolated writable profile directory
  while keeping `--root` strictly read-only.
- **Verification:** Full native Windows CTest suite passes (`20/20`).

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
