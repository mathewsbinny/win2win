---
trigger: always_on
description: Proactively run native dynamic traces (Stalker / bounded --sites / onboard_target.py) instead of grinding through untranslated indirect-target stops one checkpoint at a time.
---

# Proactive Dynamic Tracing for Win2Win Compatibility Campaigns

Apply this workflow when the active campaign authorizes live execution of the
original target. If the campaign pauses live launches, use archived traces
and offline comparisons until that authorization changes.

When advancing a Win2Win static-recompilation target (such as BFBC2 or any 2000–2015 Win32 PE32 app):

1. **Do not grind through untranslated indirect targets one slow Verification-Mode run at a time.** Whenever a target hits 2 consecutive untranslated indirect-target stops — or enters a new execution phase (e.g., post-`D3D11CreateDevice`, post-first-`Present`, intro movies, main menu, or level load) — proactively run a bounded **native x86 dynamic trace** on the original executable to harvest the entire upcoming batch of indirect targets in 30–120 seconds.
2. **Prefer Stalker (`--branches-after-device --game-code-only`) over huge all-at-once INT3 `--sites` plans** on multi-threaded targets: arming 10,000+ simultaneous INT3 breakpoints can trigger multi-thread single-step races (`crashreport.xml`), whereas Stalker traces indirect branches cleanly without code-byte patching. Use bounded `--sites` / `tools/onboard_target.py` for targeted sweeps or single-threaded phases.
3. **Batch-validate and merge:** Diff captured native targets against `generated/` (`merge_observations.py --generated`), validate the entire missing set in one pass via `tools/compile_seed_batch.py`, merge all accepted seeds into `profile.json`, and run a second pass if needed for second-hop indirect calls.
4. **Capture native API/COM call lists up front:** Run `--resource-boundary --d3d11-header` (or equivalent native API capture) whenever entering a new rendering/audio/input phase so missing runtime bridges are patched *before* spending a full Win2Win verification run.
5. **Respect single-instance mutexes:** Run native traces between Win2Win checkpoints (when no `recompiled_program.exe` is active) and use a clean staging copy without third-party mod-loader DLL hooks (e.g., `system-directinput\BFBC2Game.exe`).
