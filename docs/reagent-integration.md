# Using Win2Win with ReAgent

ReAgent is an optional evidence and work-orchestration layer around Win2Win. It
does not replace the decoder, lifter, generated native project, guest loader, or
Windows runtime.

| Layer | Responsibility |
|---|---|
| Win2Win | Decode PE32/x86 code, recover bounded control flow, emit native x64, run the guest, and record runtime evidence. |
| ReAgent | Import and index Win2Win-provided function inventories, preserve evidence and gaps, rank work, split conflict-aware batches, and coordinate differential cases. |
| Ghidra or another decompiler | Supply source-level pseudocode, types, P-code, and richer semantic evidence when autonomous C/C++ reconstruction is requested. |

The standalone ReAgent Win2Win backend is intentionally read-only and reports
decompilation as unsupported. Win2Win lift output is CPU-state implementation
code, not source-level pseudocode. ReAgent does not currently ship a Ghidra +
Win2Win composite backend; use a decompiler-capable backend, or supply and
validate a project-specific composite, before autonomous source reconstruction.

## 1. Stage a binary-bound evidence bundle

Create a flat directory containing exactly one
`win2win.function-index.v1` JSON file and zero or more matching
`win2win.cfg.v1` JSON files. All addresses exposed to ReAgent are preferred
image virtual addresses, not ASLR-observed addresses or RVAs.

Build the function index from Win2Win CFG, coverage, and optional local-trace
evidence:

```sh
python tools/build_function_index.py \
  --image local/target/program.exe \
  --cfg local/evidence/program.cfg.json \
  --coverage local/evidence/program.coverage.json \
  --trace local/evidence/program.trace.json \
  --out local/evidence/win2win-bundle/program.function-index.json
```

Copy or content-sync the matching CFG JSON into the same bundle. Do not mix
modules or executable builds in one bundle. The adapter validates the image
base, image size, address ranges, duplicate records, and function-index schema;
the index carries the executable SHA-256.

## 2. Import the inventory and export evidence packets

Run from a ReAgent checkout or installed environment:

```sh
python -m re_agent import-win2win \
  --export-dir local/evidence/win2win-bundle \
  --manifest local/reagent/program.manifest.json \
  --evidence local/reagent/evidence
```

The command writes a deterministic `TargetPlan`, one JSON packet per function,
and searchable TSV indexes. Stored context includes trace hits, admitted
instruction counts, translation status, blocking forms, callers/callees,
imports, and explicit evidence gaps. By default, `--evidence` must be new or
empty; pass `--update-evidence` for content-synced incremental refreshes,
`--no-packets` for fast index-only exports (TSV + manifest without per-function
JSON packets), or `--packets-for-batch <batch.json>` to emit packets only for a
selected worker batch.

Use `diff-win2win` to summarize newly admitted functions and newly closed
`unresolved_call` gaps between snapshots, and `export-sites` to turn ranked
unresolved indirect-call gaps directly into a native breakpoint site plan:

```sh
python -m re_agent diff-win2win \
  --before local/reagent/old.manifest.json \
  --after local/reagent/new.manifest.json \
  --output local/reagent/diff.json

python -m re_agent export-sites \
  --manifest local/reagent/new.manifest.json \
  --min-va 0x00950000 --max-va 0x009dffff \
  --out local/reagent/renderer-sites.json
```

An optional preferred-VA address map can add recovered symbols with
`--address-map local/evidence/names.json`.

`--limit N` truncates the inventory in preferred-VA order before differential
matching and ranking. A low limit can exclude every differential candidate; use
an unbounded inventory unless that cutoff is intentional.

## 3. Attach function-level differential evidence

Win2Win's `tests/conformance.py` compares original x86 instructions under
Unicorn with isolated lifted x64 functions. A compatible worker differential
report can be imported while selecting a bounded trace-hot leaf corpus:

```sh
python -m re_agent import-win2win \
  --export-dir local/evidence/win2win-bundle \
  --manifest local/reagent/program.manifest.json \
  --evidence local/reagent/evidence \
  --differential-report local/evidence/worker-function-differential.json \
  --differential-limit 5 \
  --function-cases local/reagent/function-cases.json
```

`--function-cases` requires `--differential-report`. A differential report may
be imported without writing a case file when only manifest/evidence augmentation
is wanted.

Selection requires passing cases, a matching executable SHA-256, no recovered
outgoing call, and no unresolved-call gap. Replay the emitted cases from a
Visual Studio developer shell on Windows. Install the Unicorn test dependency
documented and pinned in this checkout first; the conformance script imports it
before processing command-line options. Use a new, isolated `--out` directory so
stale generated objects cannot be mistaken for this run's evidence.

```sh
python tests/conformance.py \
  --tool <path-to-win2win-executable> \
  --target local/target/program.exe \
  --function-cases local/reagent/function-cases.json \
  --out local/reagent/conformance \
  --cxx cl
```

For a Visual Studio build, the executable is normally
`build/Release/win2win.exe`; Ninja on Windows normally uses
`build/win2win.exe`. Unicorn is an optional test dependency, not a product
runtime dependency. Passing vectors prove only the supplied
initial states and observed memory/register effects, not every possible state or
engine-wide behavior.

## 4. Assign ranked, non-overlapping batches

Split the manifest without backend, model, or game execution:

```sh
python -m re_agent assign \
  --manifest local/reagent/program.manifest.json \
  --workers 3 \
  --max-functions 8 \
  --output local/reagent/batches
```

Ranking orders known direct-call-free functions first, then trace hits
descending, blocking status, admitted/instruction count, caller count descending,
and address.
Functions sharing a known generated `code_page_N.cpp` conflict key stay in the
same worker batch. `index.json` binds every worker assignment to the exact
parent-manifest SHA-256; each child file is a loadable TargetPlan subset.
Unresolved indirect calls make leaf status unknown and should be investigated,
not silently treated as proof of a leaf.

Agents should receive separate child manifests and output/session directories.
Do not let multiple agents edit the active runtime profile or the same generated
page concurrently. Batch assignment coordinates evidence work; merging source
or seed-profile changes still requires Win2Win seed-batch, build, and runtime
validation.

## 5. Read the results conservatively

```text
discovered -> traced -> seed-validated -> admitted -> executed
           -> unsupported instruction
           -> unresolved indirect edge
           -> runtime/API blocker
```

`admitted` means Win2Win can translate the discovered instruction region. It
does not mean the function was exercised, source-reconstructed, or proven
equivalent. A ReAgent evidence gap is a recorded limitation, not a failed lift.

## BFBC2 integration checkpoint

The first local BFBC2 ReAgent export used the immutable 1,716-seed function-index
snapshot, not the newer active runtime profile. It exported 15,888 functions,
32,372 recovered call edges, 15,888 evidence packets, and 10,133 explicit
unresolved-indirect gaps. Five trace-hot formal leaves supplied 16 existing
function-level differential vectors. This validates the integration workflow;
it is not a current gameplay/coverage claim and does not change the strict
accepted-gate score.

## Current limitations

- `reverse --manifest` still requires a decompiler-capable or composite backend
  and a project identity compatible with ReAgent's source/acceptance policy.
- Win2Win evidence alone does not provide recovered C++ types, signatures, or
  source-level pseudocode.
- Generated-page ownership is deterministic for standard Win2Win projects, but
  shared runtime/profile mutations still need explicit coordination.
- Whole-program CFGs can remain partial; unresolved edges stay visible rather
  than being guessed.
- Autonomous C++ reconstruction should begin only with small, trace-hot,
  differential-ready semantic hotspots after inventory and batching.
