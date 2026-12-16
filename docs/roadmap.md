# BFBC2 full-parity roadmap and acceptance audit

This document defines the BFBC2 gameplay acceptance matrix. The
[reconstruction roadmap](reconstruction-roadmap.md) tracks source recovery,
standalone Win32, and native ports against their own milestones.

## Current audit (2026-12-09)

**35/100 across 13 of 33 accepted checks.** Win2Win reaches the BFBC2 menu
and persists settings. Archived x64 runs also show live 3D rendering in
Operation Aurora. The formal Aurora checks require matched comparisons and
the repeatable opening protocol below. Passing all five would bring this
audit to **43/100**. See [current status](status.md) for the latest offline
audit and Checkpoint 1783 build state.

The previous **69/100** tracked the narrower Aurora-focused roadmap.
The earlier **50/100** used all-or-nothing scoring for the original eleven
gates. Those are historical snapshots under different scoring rules.

## Scope and definition of 1:1 parity

**100/100 requires the complete singleplayer campaign, multiplayer, and all
DLC to be fully playable with 1:1 parity** for the documented Windows PE32
release and content set on native Windows x64. Before accepting a full-content
gate, record the original executable and module hashes, releases and languages
covered, base-game and add-on content, modes, maps, difficulties, and supported
service paths. Trace every item in that inventory to a pass/fail result.
The inventory must cover all gameplay content and modes in the reference
release, including content that needs an entitlement or an online service.

Use the original PE32 game as the reference with matched content, settings,
starting state, inputs, and network conditions. Match observable behavior,
including objectives, rules, state transitions, save/profile data, progression,
network events, graphics, audio, input, and failure/recovery behavior. Compare
deterministic outcomes exactly. Where the original itself varies, measure its
repeat-run variation and document comparison tolerances for timing, frame/audio
output, and network conditions before scoring the translated run. A tolerated
difference may never change a gameplay outcome or omit a required feature.

Exercise multiplayer with independent clients and the original server or
service path where available. If a reference service is unavailable, document
the dependency. A replacement may earn credit only where original-client
behavior or retained original evidence can verify equivalent outcomes,
including entitlement and progression. Unverifiable paths remain open and
block 100/100. An offline launch, a server browser, and a DLC purchase or
connection screen establish only their corresponding startup or UI behavior.

## Weighted checks

Each accepted check earns its full weight. The score measures completion of this
evidence plan. Foundation acceptance applies to the documented PE32 profile.
The campaign, multiplayer, and DLC rows require the complete applicable content
matrix. Shared systems may reuse evidence, with each content row still
requiring coverage of its own routes.

| Track | Accepted / available |
|---|---:|
| F. Recompiler foundation | 24 / 24 |
| R. Runtime correctness | 6 / 8 |
| B. BFBC2 boot and front end | 5 / 5 |
| A. Operation Aurora opening | 0 / 8 |
| S. Full singleplayer | 0 / 15 |
| M. Full multiplayer | 0 / 17 |
| D. Full DLC | 0 / 13 |
| P. Parity regression and delivery | 0 / 10 |
| **Total** | **35 / 100** |

| Check | Points | State | Evidence or pass condition |
|---|---:|---|---|
| F1. Native toolchain | 2 | Accepted | Linux and Windows x64 builds, pinned decoder, retained source and CI artifacts. |
| F2. PE image model | 2 | Accepted | Malformed-image, layout, import, resource, TLS metadata, relocation, and SHA-binding tests. |
| F3. Decoder and CFG | 2 | Accepted | Deterministic traversal, guarded table recovery, and explicit unresolved edges. |
| F4. Independently checked lifting | 2 | Accepted | Generated x64 compared with Unicorn and native PE32 oracles. |
| F5. Integer semantics and indirect flow | 5 | Accepted | Integer, prefix, and guarded indirect-flow suites for the accepted profile. |
| F6. Floating-point and SIMD fidelity | 5 | Accepted | Hardware and differential tests for the bounded x87/SIMD profile. |
| F7. Loader, memory, ABI, and imports | 6 | Accepted | Fixed-image startup, checked guest memory and marshalling, handles, and declared imports. |
| R1. TLS and callbacks | 2 | Accepted | Primary and statically imported helper DLL TLS, dynamic TLS, compiled window callbacks, and per-thread isolation have focused evidence. |
| R2. Workers and synchronization | 2 | Accepted | Cooperative and host-thread modes have recorded execution evidence. The concurrent atomic-operation and multi-object wait stress test covers the exercised path. |
| R3. Bounded SEH and C++ exceptions | 2 | Accepted | Native-versus-translated fixtures cover Handler3 positive-filter landing, local `__finally` unwind, and bounded VC80 exception behavior. |
| R4. Cross-boundary TLS and exceptions | 2 | Open | Verify delay-loaded helper TLS lifecycle, cross-callback and nested/collided unwind, vectored and terminal delivery, and edited-context behavior. |
| B1. Intro and menu presentation | 2 | Accepted | Both Bink intros run through the recompiled EXE/DLL pair. D3D11 captures show the title screen and live menus. |
| B2. Menu input and settings | 2 | Accepted | Mouse navigation works and a settings change persists through the isolated profile root. |
| B3. Campaign start | 1 | Accepted | The menu accepts difficulty selection and Start, then enters Aurora level loading. |
| A1. First player control | 2 | Open | Finish loading and match the original's control handoff. |
| A2. Opening 3D graphics | 1 | Open | Capture matching scenes through traversal and the first objective transition. |
| A3. Opening audio | 1 | Open | Capture and compare in-world and action-linked audio. |
| A4. Opening input | 1 | Open | Show original-equivalent movement, look, contextual action, and pause/resume. |
| A5. Repeatable opening loop | 3 | Open | Meet the two-launch Aurora protocol below. |
| S1. Every campaign mission | 6 | Open | Complete each base-game mission on every shipped difficulty, including scripted events and objective transitions. |
| S2. Campaign progression and persistence | 5 | Open | Complete a fresh campaign through its ending. Compare transitions, unlocks, settings, death/retry, checkpoint restore, and resume after restarting the game. |
| S3. Campaign gameplay fidelity | 4 | Open | Compare mission rendering and audio, controls, AI, combat, vehicles, interactions, and difficulty behavior wherever the original route uses them. |
| M1. Online access and discovery | 3 | Open | Verify identity, required service flows, browser/filtering, lobby or matchmaking where supported, and join/leave behavior. |
| M2. Every base-game mode and map | 6 | Open | Complete a full round for each shipped base-game mode/map combination supported by the original, with independent clients and stock-client/server interoperability where supported. |
| M3. Network and rules fidelity | 4 | Open | Compare simulation, hit and damage outcomes, team/objective/score rules, vehicles, round transitions, reconnects, and recovery under representative network conditions and player counts. |
| M4. Online progression and persistence | 4 | Open | Compare match results, stats, ranks, unlocks, and profile persistence across matches and restarts. |
| D1. DLC entitlement and content loading | 5 | Open | Verify discovery, authorized access, loading, and expected behavior when entitlement or content is absent for every shipped add-on. |
| D2. Every DLC gameplay route | 4 | Open | Complete each add-on campaign, mission, or supported mode/map route, including Vietnam, with the same reference checks used for base content. |
| D3. DLC fidelity and persistence | 4 | Open | Compare add-on gameplay, features, assets, progression, and available interoperability for every add-on, including transitions between base and DLC content where supported. |
| P1. Full content evidence matrix | 3 | Open | Tie every inventory entry to a passing original-versus-recompiled comparison with traceable build, content, and configuration identities. |
| P2. Repeatable parity regression | 3 | Open | Retain rerunnable routes, expected observations and tolerances, and results across campaign, multiplayer, and DLC. Include representative failures and recovery. |
| P3. Clean-system packaging | 2 | Open | Install and use a redistributable tool package on a clean supported Windows x64 environment with user-supplied game content and entitlements. |
| P4. Release-candidate acceptance | 2 | Open | Recheck the full parity matrix for the same release candidate. Resolve every known in-scope divergence and evidence gap before sign-off. |

Foundation references include the [runtime CI evidence](../verification/runtime-ci.json),
[local runtime evidence](../verification/runtime-local.json), and
[Windows build evidence](../verification/windows-x64-build.json).

## Retained BFBC2 evidence

The [status report](status.md) summarizes the later live Aurora rendering
evidence and the latest offline graph. The earlier local
`checkpoint-1777-aurora-report.json` records
**59,964,685,416 translated instructions, 3,867 completed D3D11 Presents,
53,859 completed Draws, and 916 completed Texture2D creations**. The run ended
during level loading with an untranslated-target fault at guest VA
`0x00C702E0`. These counters establish activity during the run. First player
control and the five Aurora checks remain open. Keep target-derived artifacts
and captures in local storage.

## Native-pointer x64 port track

Keep the 32-bit guest build as Win2Win's parity baseline alongside the
original PE32 game. The baseline runs in a native x64 Windows process while
preserving the guest's pointer widths and object layouts. Track the native-
pointer port separately from the 100-point parity audit. Compare the port
against both builds on matching content, settings, starting state, and inputs.

### Prepare now

- Measure peak committed guest memory, reservations, allocation failures,
  and the largest or longest-lived allocations on repeatable routes. Record
  native host allocations separately.
- Inventory allocation ownership, object layouts and lifetimes, pointer
  fields, callbacks, and helper-DLL dependencies. Identify which boundaries
  carry pointers, handles, or offsets and which layouts are shared with files,
  saves, replays, or network messages.
- Choose a candidate subsystem with clear ownership and a testable interface.
  Capture its baseline behavior and write targeted allocation, teardown,
  and boundary tests. Keep existing asset, save, and wire formats stable
  through explicit conversion at their boundaries.

### Start widening pointers

Start an opt-in prototype in a separate branch after the 32-bit guest build
passes the two-launch Aurora protocol below and a repeatable baseline route
exercises the selected subsystem. A subsystem first used later in the game
needs its own stable reference route. Full-parity work can continue in
parallel with the prototype.

Migrate one subsystem at a time. Use native 64-bit pointers for its owned
objects and explicit adapters at boundaries with 32-bit guest code. Before
expanding, prove that migrated game logic can allocate and directly use
objects above the 32-bit address range. If the goal is more than 4 GiB of
live game-owned memory, demonstrate that separately under a representative
workload. Verify behavioral parity on the subsystem's reference route,
including any affected save/load, multiplayer, and DLC behavior.

Consider making the native-pointer build the default after the same release
candidate passes the full campaign, multiplayer, and DLC parity matrix.

## Operation Aurora early acceptance protocol

### Set up the reference and record the run

1. Run the original BFBC2 build through the route below on the same host with
   matching difficulty, graphics, audio, and controls. Record the visible
   marker for first player control, the first objective transition reachable
   from there, and the cues used for audio comparison.
2. Record the Win2Win revision, Windows and GPU/driver versions, SHA-256 of
   the guest EXE and each guest DLL used by the generated bundle, and the
   generated manifest and profile hashes. Record the difficulty, launch
   command, runtime flags, scheduling mode, and settings. Use an isolated
   clean profile for each measured run. A recorded offline option is
   acceptable for this singleplayer route. Use the translated EXE/DLL bundle
   without a hook, patch, or state edit that bypasses mission loading,
   substitutes a required effect, or advances the objective.
3. Start capture before selecting **Singleplayer → New Campaign → difficulty
   → Start**. Retain synchronized screen or backbuffer capture, game-process
   audio, timestamped input/actions, the process report, and applicable fault
   or API diagnostics. Use timestamps to pair each action and observed
   response and retain the original comparison locally.

### Graphics, audio, and input

- **A2, rendering.** Clear loading and capture the playable 3D world with
  terrain or geometry, relevant actors or objects, and the gameplay HUD where
  visible on the original route. Capture scene changes during mouse look,
  movement, and the first objective transition. The scene stays live without
  persistent black or frozen frames, missing required geometry, or rendering
  errors that block the route.
- **A3, audio.** Record audible in-world ambience, dialogue, or music and at
  least one distinct sound tied to a recorded gameplay action, such as
  footsteps while moving. Check the event and timing against the original
  route. Capture audio from the recompiled process so silence, menu music
  alone, or successful API counters cannot stand in for mission playback.
- **A4, input.** Record mouse look and keyboard movement with matching changes
  in view and player position. Perform an original-route contextual gameplay
  action that changes game state. Pause, resume, and show that gameplay
  controls respond again. Record the actions and the resulting changes.

### First control and sustained play

- **A1, handoff.** From a fresh launch, use the in-game campaign menus.
  Complete Aurora loading and any mandatory scripted lead-in. Match the
  native reference's first controllable point and record a visible response
  to player input there.
- **A5, sustained loop.** From that point, play for at least **three minutes
  of unpaused player-controlled time** and reach the predefined first
  objective transition. Show the objective state change, then return to the
  menu and exit normally. Repeat the whole route from a second fresh launch
  with the same bundle, settings, and scheduling mode. Both runs must meet
  the duration and progression criteria, with no crash, hang, untranslated
  fault, or forced termination on the route.

A passing pair of runs can supply evidence for all five Aurora checks. Assess
each check separately against its artifacts. The protocol covers the opening
Aurora route. The full campaign, multiplayer, and DLC gates require their own
content coverage and reference comparisons.
