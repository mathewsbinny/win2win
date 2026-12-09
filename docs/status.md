# Current status (2026-12-09)

Windows x64 is the primary target. A private target-derived executable has been
generated, linked, and inspected as AMD64/PE32+. It was generated without partial
mode; target binaries and identifying build details remain local.

Actual private-target execution on native Windows now reaches and interactively
navigates the **live Battlefield: Bad Company 2 Main Menu** across all top-level
tabs, submenus, and persistent settings (full singleplayer gameplay is not yet
claimed playable). The latest completed BFBC2 checkpoints (`12,984` validated
seeds across `BFBC2Game.exe` + `binkw32.dll`, **`1,766,757` admitted
instructions** with **`0` unsupported sites**) create a native window in
**3–6 s**, reach their first live D3D11 `IDXGISwapChain::Present` in **22–26 s**
(**~38× faster** than pre-Tier-1), clear `LOADING` in **2.2 min** (`133–142 s`
under **`--multithreaded`**, -31% vs cooperative mode), decode and render **both
full-screen `1024×768` Bink HD intro movies** (`ea_logo_hd.res`: `EA™` →
`DICE™` → `FROSTBITE™`, and `dolby_hd.res`: `DD DOLBY DIGITAL`) entirely through
statically recompiled `binkw32.dll` + `BFBC2Game.exe`, render the full
`BATTLEFIELD: BAD COMPANY 2` title screen, and run the **live, interactive
Scaleform GFx Main Menu** across **59.79 billion translated guest instructions**,
**22.69M–25.87M API calls**, **7,004 D3D11 `Present`s**, **99,185
`ID3D11DeviceContext::Draw` calls**, and **1,045 `Texture2D`s** with **zero
crashes, deadlocks, or data races** in both cooperative and **`--multithreaded`**
modes. Live mouse interaction has been visually and functionally verified through
**`OPTIONS → SETTINGS`** (full controls/video/audio/gameplay/VOIP panel,
including live **`COLOR BLIND`** checkbox toggle persisted to
`GameSettings.ini` as `ColorBlindMode=1` alongside `settings.ini` and
`GameSettings.bin` in `--profile-root`), **`OPTIONS → ON FOOT`** (full keyboard/
mouse/joystick keybindings table), **`EXTRAS → CREDITS`**, **`MULTIPLAYER`**
dropdown (zero hangs under `WIN2WIN_OFFLINE=1`), and **`SINGLEPLAYER → NEW
CAMPAIGN → SELECT DIFFICULTY`** (`EASY`/`NORMAL`/`HARD` + **`> START`**).
Vietnam DLC alternate menu verification and playable singleplayer Mission 1
("Operation Aurora") are in progress.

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
    `src/runtime/file_overlap.cpp`, `src/runtime/guest_apartment_scheduler.hpp`,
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
