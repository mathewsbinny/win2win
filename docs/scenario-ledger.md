# Scenario coverage ledger

Use the ledger to compare the recorded stop in one Win2Win run with the next
run of the same scenario. It reads existing artifacts and emits a local
`win2win.scenario-ledger.v1` JSON report.

## Operation Aurora

Use matching BFBC2 content and settings and follow the
[Aurora route](roadmap.md#operation-aurora-early-acceptance-protocol).
Keep the original trace, ordered Win2Win process reports, and seed-validation
reports alongside the ledger in local storage. Convert a raw native capture
with the existing [Frida adapter](../tools/compile_frida_trace.py) when needed.

```sh
python tools/scenario_ledger.py --scenario operation-aurora \
  --image local/BFBC2Game.exe --original-trace local/aurora.trace.json \
  --seed-report local/aurora.seed-batch.json \
  --report local/aurora.baseline.json --report local/aurora.next.json \
  --out local/aurora.ledger.json
```

Repeat `--report` in chronological order and `--seed-report` for each batch
to include. Supply `--module` for each referenced helper DLL in its verified
guest layout. Original-trace addresses are joined by image SHA-256 and RVA
using the PE32 preferred layout, so a trace captured under ASLR still matches.
Use process reports alone for a partial audit. Omit `--out` to print JSON.

The first run records a baseline. Each subsequent run describes its reported
terminal blocker and compares it with the immediately preceding run. The
counts and seed results provide context. An accepted seed establishes that
isolated validation admitted it. Record the bundle identity separately when
checking whether a particular run used the proposed profile.

| Comparison | Meaning |
|---|---|
| `same_blocker` | The next report stopped at the same untranslated guest VA or matching structured fault. |
| `passed_previous_blocker` | A completed first-hit event at the old site recorded a different next PC, or a subsequent execution fault named the old site as its completed predecessor. |
| `different_blocker_unverified` | The reported stop changed. The report lacks direct evidence that the old site executed and advanced. |
| `no_reported_blocker_unverified` | The next report has no blocker, with no direct evidence of advancement past the old site. |

For a rerun, pass `--first-hit <old-guest-va>` to the generated runner. The
ledger recognizes the completed event in the process report. Native trace
observations establish that a recorded native run targeted that location.
An unobserved location may be outside the capture's route or instrumentation.
Advancing from one instruction is narrower than passing the Aurora milestone.

## Prioritize indirect transfers against the pinned graph

Pass existing raw captures from the same executable to repeated
`--input` arguments on `compile_frida_trace.py` to combine their observations.
Then compare the unified source and target pairs with the verified graph export.

```sh
python tools/audit_trace_edges.py --trace local/combined.trace.json \
  --graph local/pinned-graph --out local/trace-edge-audit.json
```

The output includes graph hashes, observed transfer counts, and a
`candidates` list for `compile_seed_batch.py`. Only targets without a known
instruction boundary enter that list. A pair with two indexed addresses
and no matching graph edge is a dispatch investigation. The report is
limited to the transfers captured in the supplied traces.

Run the full offline seed-batch check against an existing graph export:

```sh
python tools/verify_trace_batch.py --tool build/win2win --image local/game.exe \
  --trace local/combined.trace.json --graph local/pinned-graph --out local/seed-trial
```

Use repeated `--frida-input` in place of `--trace` for raw captures. Supply
the same helper DLLs as the graph export with `--module`. Target-only
archives can propose entries and keep their observation counts. Paired
observations also produce a separate dispatch audit. For an indexed pair
without a recorded transfer, the audit records whether the source has an
indirect graph edge of the matching kind. That is static evidence about
the source site. Execution of the translated pair requires separate evidence.

The command reconstructs the baseline with the archived graph settings and
requires all six graph files to match. Each candidate is checked against the
same baseline with instruction boundaries protected. The accepted candidates
then undergo a combined trial before `verified-seeds.txt` is written. Use
`--limit` to try the most frequently observed candidates first. The batch
report lists deferred candidates and records individual rejections.

Add `--cache-dir local/seed-isolation-cache` to reuse completed per-root
trials in trace and vtable batches. The cache binds each result to the
Win2Win executable, ordered images, discovery settings, protected PCs,
candidate address, and all six pinned graph files. Unreadable or mismatched
receipts are rerun in the same native isolation command as new roots.
Each batch still runs the combined trial for the accepted set. When a batch
has only cached rejections, the current baseline is verified independently.

### Replay archived indirect dispatch

Use the pair audit with Capstone and Unicorn to prepare a private fixture:

```sh
python tests/replay_trace_dispatch.py prepare --image local/game.exe \
  --graph local/pinned-graph --audit local/seed-trial/trace-edge-audit.json \
  --out local/dispatch-replay
win2win project local/dispatch-replay/dispatch-fixture.exe local/dispatch-project \
  --entry-only --seed-file local/dispatch-replay/seeds.txt --function-lift --fast-codegen
python tests/replay_trace_dispatch.py verify --out local/dispatch-replay \
  --runner "local/dispatch-project/build/dispatch-fixture Recompiled.exe"
```

Build the generated project before running `verify`. The replay uses
synthetic registers and stack values to select the observed target. Unicorn
executes one original branch and stops at that address. The fixture keeps
the original source bytes and address, then uses a marker instruction at the
target address to test that the translated dispatcher reaches it. The reports
separate the transfer and target-marker results and retain skipped operands
or overlapping fixture addresses. The evidence covers those explicit inputs.
Original target behavior and live guest state require separate verification.
Keep the generated fixture private because it contains input-derived bytes.
Verification binds the plan, fresh runner receipt, and runner executable
with SHA-256 hashes. It checks that each returned case belongs to its
requested source and records skipped and mismatched pairs separately.

To avoid rebuilding verified pairs, repeat `--reuse-receipt PATH SHA256`
on `prepare`. Supply the SHA-256 recorded for each verification report.
The planner checks each receipt's graph, image, plan, fixture, vectors,
oracle and translated result. It writes `reuse.json` before preparing any
remaining pairs. With `--original-target`, only original-instruction
receipts qualify. A batch covered entirely by receipts emits the reuse
report and requires no runner build. Reused rows retain their original
runner hashes. The fresh verification counts cover only the cases
executed by the current runner.

Add `--original-target` to replay the first original instruction at each
target. The fixture copies both instructions at their observed addresses.
For a target that reads data, the plan records the initial stack or memory
bytes. A target that immediately returns is checked against the return
address and stack adjustment. The report also compares defined status flags
and floating-point status. The replay stops after the first target
instruction.

Absolute branch operands can bind a pointer in a readable, non-executable
page of the original image. The saved plan identifies the pointer slot and
the synthetic input it receives. If the first target instruction is a
direct relative call or jump, the replay stops at its pinned destination.

For PE32 vtable evidence, run
`python tools/audit_relocated_vtables.py --image local/game.exe --graph local/pinned-graph --out local/vtables.json`
with `pefile` installed. The audit follows HIGHLOW relocations when present.
For images without a relocation directory, it requires an MSVC type
descriptor and a class hierarchy whose first base descriptor points to the
same type. It scans aligned slots in `.rdata` and `.data` in that mode.
The report keeps secondary RTTI locators, separates unindexed targets from
indexed boundaries without function-entry evidence, and records how it
found each table. The `target_references` list preserves all contributing
slots, including duplicate pointers to one secondary-table entry. It also
records HIGHLOW-backed executable addresses in ordinary initialized data.
Ordinary references give the stored pointer value. The candidate list uses
RTTI-backed references. Each reference records
whether its guest page is writable, including when sections share a page.
A writable table may change after load. Pass the audit report directly to
the pinned seed verifier with the same graph and helper DLLs.

```sh
python tools/verify_trace_batch.py --tool build/win2win --image local/game.exe \
  --graph local/pinned-graph --vtable-audit local/vtables.json --out local/vtable-trial
```

Before starting a trial or reading cached results, the verifier rescans the
pinned PE32 image and checks the target, slot, and reference kind against
the saved inventory. The batch report uses the fresh scan's table and
locator metadata. It records which entries the graph already contains,
which references carry only stored data, and which trials hit protected
instruction boundaries. Native receipts identify the primary image and the
six-file baseline they checked. Trial receipts also record layout mode and
the complete explicit seed set, including the original baseline seeds.
The verifier checks those fields for fresh and cached results. Only seeds
that pass both the isolated trial and a combined trial enter
`verified-seeds.txt`.

Add `--combined-conflict-probes N` to check a rejected combination without
choosing between competing roots. The verifier reserves one trial for each
omission and one for the remainder. If omitting either of several roots
makes the original combination pass, the verifier holds all such roots
and tests the remaining roots together against the original pins.
Only a passing remainder is published. The report keeps every omission
and any held roots visible for review. This also works for trace batches.
With `--limit`, a passing subset is still written to `verified-seeds.txt`.
If the limit leaves any candidates untried, the batch reports
`partially_verified` and exits with status 3.

Add `--audit-layout-control` to a trace or vtable batch to run the same
pinned, layout-preserving scan with the baseline seeds alone. The batch
records the control receipt hash and compares the exact unliftable
boundary and newly open indirect-site addresses for every isolated
trial. Shared addresses reproduce without the additional root. Addresses
unique to a trial identify a difference worth investigating. The
comparison does not trace a path to the address or change seed admission.

Run a native `verify-indirect-batch` trial with `--audit-flag-branches` to
trace reachability from recorded entry points after applying the flag and
adjacent branch witnesses. The report gives separate address lists for
unliftable instructions and newly open indirect sites excluded by the
projection. It retains newly open sites at baseline instruction boundaries
and sites outside the unfiltered projection. A shortest path is sampled
for up to 64 surviving sites in each category. The sampled entries include
root and protection status, plus trial incoming edges grouped by whether
their source instruction existed in the baseline. The raw gate still
evaluates all recorded boundaries, edges, and open sites.

## Compare observed API returns by scenario segment

Record sequence bounds on both runs for each independently observed transition
segment, such as loading, scripted lead-in, or player-control handoff. Use
`--trace-api` on the generated runner for the selected Win32 calls. The
comparison expects one comparable stream per segment, with the same game call
sites and requests in the same sequence. Keep ambiguous worker interleavings
in separate segments.

```json
{"segments":[{"name":"loading","original":[100,110],"translated":[250,270]}]}
```

```sh
python tools/compare_scenario_apis.py --original local/original.jsonl \
  --translated local/translated.json --segments local/segments.json \
  --out local/api-comparison.json
```

This compares selected file-open, library-load, and wait results. It classifies
returned handles and drops pointer and handle values from request matching.
Use `--native-module` to choose a single observed API layer when the collector
captures both a Win32 forwarder and its implementation. The comparator reports
incomplete data and alignment differences separately from return mismatches.
Truncated translated traces and recent-only buffers limit the comparison to
retained observations. The resulting report names output buffers and callback
order as uncaptured for these inputs.
