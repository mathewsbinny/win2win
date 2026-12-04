# Additional objectives

The first release target for this roadmap is **BFBC2's offline campaign on Windows x64**. After that, use the same game and reference scenes to validate Vulkan, prove that the runtime works for other older games, and expand to new hosts. The existing [engineering gates](docs/roadmap.md) and [runtime scope](docs/runtime-scope.md) remain the reference for Win2Win's core behavior.

**Starting point, December 3, 2026.** A local BFBC2 checkpoint created one native window and stopped at an untranslated guest target. Its report recorded zero D3D9 devices and presents. A game-rendered frame and player control have yet to be verified. Use the milestones below as the progress measure. Instruction totals are useful for comparing discovery runs and diagnosing stops.

## 1. Make BFBC2 playable on Windows x64

| Order | Milestone | Evidence required |
| --- | --- | --- |
| 1 | Reproduce the first window | Pin the game executable hash, installed files, display settings, and offline launch route. Repeat the startup run and capture the first divergence from the original x86 game. |
| 2 | Render the first game frame | Observe which graphics backend the original actually selects. Complete the guest API path needed for device creation, resource uploads, shader and state binding, drawing, and presentation. Save matching original and recompiled captures of a controlled frame, with a documented tolerance where pixels legitimately differ. |
| 3 | Reach the menu and load a campaign level | Verify that menu input works, assets open, and loading completes. Compare file operations, scheduling, renderer calls, and intro-video or audio behavior where they diverge. |
| 4 | Play through a checkpoint and reload it | Run a fixed campaign route with controllable movement, working audio, and visible rendering. Save, restart, reload, and quit cleanly. Repeat from a fresh guest profile and log frame times on the reference host. |

Run the original x86 game under a local tracer in parallel. Capture executed basic blocks and indirect source-to-target pairs with module-relative addresses and executable hashes. Reconcile the observations against Win2Win's static graph and import any verified targets in batches. Generalize recurring compiler patterns in discovery and keep game-build-specific addresses in a private profile. Add a focused regression fixture whenever a fix changes CPU or guest API semantics.

Prioritize the first failing dependency on the reference route. That may be a missing indirect target, a helper DLL or callback, a wait or timer, virtual filesystem behavior, or a graphics call. Leave multiplayer and online services outside the first playability milestone.

## 2. Add an optional Vulkan backend

1. **Define the graphics boundary while finishing the native backend.** Guest COM identity, handles, pointers, and validation stay in Win2Win. The host backend owns resources, command submission, presentation, and device lifecycle. Keep window integration separate enough to reuse the renderer on another OS.
2. **Prototype one Direct3D generation.** Choose it from a trace of BFBC2 or a small representative fixture. Evaluate reusing DXVK for the complete Direct3D path, including the integration boundary for Win2Win's native host. DXVK's main upstream target is Linux through Wine, so validate the intended deployment rather than assuming a drop-in interface. If only shader compilation is needed, evaluate a reusable compiler such as vkd3d-shader. [DXVK upstream](https://github.com/doitsujin/dxvk) · [Wine vkd3d release notes](https://list.winehq.org/hyperkitty/list/wine-announce%40list.winehq.org/message/M63NPTNAW7HWAN7YAH5JUXFCH4WQRJSO/)
3. **Validate the backend in stages.** Match a native textured draw, then exercise render targets, depth and stencil, blending, resource locks or uploads, shader constants, resize, and presentation. Compare the first BFBC2 frame and checkpoint against the native run. Measure frame times and shader or pipeline creation stalls before making Vulkan a default anywhere.

## 3. Prove support for other older games

Choose the next PE32 game for overlap with BFBC2's verified APIs. Use it to test whether the same loader, graphics bridge, input, audio, and asset plumbing work with a new game profile. Then choose a contrasting target on purpose, such as a DirectDraw or fixed-function title. Use findings from that target to prioritize older graphics state, texture formats, surface operations, input, and audio as needed.

For each supported game, record the build hash, exercised renderer and middleware, required dependencies, and a repeatable route. Promote a title to playable after its route reaches player control and clean exit. Keep generated game output, traces, and game assets local.

## 4. Investigate Linux, ARM64, and Android

| Target | First experiment | Gate before claiming game support |
| --- | --- | --- |
| **Linux x86-64** | Expand the existing Linux diagnostics into a host that runs a translated PE32 fixture with files, threads, a window, input, audio, and Vulkan. Reuse the x64 instruction helpers while validating Windows guest semantics on the new OS. | Match the reference fixture and then reach the same game checkpoint on Linux. Use real file, synchronization, and lifecycle behavior. |
| **Linux ARM64** | On physical AArch64 hardware, build integer fixtures with the existing C++ emission path. Replace the x64-only helpers with portable reference implementations, then optimize hot operations as needed. Keep all guest registers and pointers 32-bit. | Match an x86 reference for integer flags, x87 80-bit state and rounding, SSE/MXCSR behavior, guest atomics and memory ordering, faults, and callback state. A multithreaded fixture and the game checkpoint are separate gates. [Arm AArch64 memory model](https://documentation-service.arm.com/static/6298a839b334256d9ea8af70) |
| **Android ARM64** | After the ARM64 fixtures pass, build a small `arm64-v8a` NDK app with a Vulkan surface, controller input, and audio. Exercise suspend, resume, and surface recreation on a physical device. | Run a smaller older game through player control first, with local assets, persistent saves, and reliable lifecycle behavior. Measure sustained frame times, memory use, and heat before committing to BFBC2 on mobile. [Android NDK ABIs](https://developer.android.com/ndk/guides/abis) · [GameActivity](https://developer.android.com/games/agdk/game-activity) · [Android Vulkan guide](https://developer.android.com/games/develop/vulkan/overview) |

Linux host support and ARM64 instruction semantics should be tested independently so failures can be isolated. Win2Win's CMake configuration currently requires an x64 host and builds native x64 floating-point helpers. Start the ARM64 investigation with a small conformance target before attempting a full game build. [Build configuration](CMakeLists.txt)

Keep the main implementation focused on the BFBC2 reference route. Original-game tracing, a native-versus-Vulkan fixture, and headless ARM64 conformance can proceed in parallel. Bring each back into the game build once it passes its own acceptance check.
