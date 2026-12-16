# Function index

`tools/build_function_index.py` produces a deterministic,
SHA-256-bound `win2win.function-index.v1` artifact for one PE32 image. It merges
three different kinds of evidence without pretending that any one is a complete
function oracle:

- `win2win.cfg.v1` roots, candidates, admitted instructions, and callers;
- optional `win2win.coverage.v1` unsupported instruction sites;
- optional `win2win.local-trace.v1` indirect targets and observation counts.

```sh
python tools/build_function_index.py --image game.exe --cfg game.cfg.json \
  --coverage game.coverage.json --trace menu.trace.json \
  --out game.function-index.json
```

Each row records the RVA, preferred VA, discovery sources, trace hits, callers,
admitted instruction count, blocking forms, and a translation status. Status is
deliberately evidence-based: `admitted` means the candidate entry was admitted
and no known unsupported site lies before the next candidate;
`unsupported-instruction` identifies a known code-generation blocker; and
`candidate-only` means the entry has not been admitted. Candidate-to-candidate
ranges are useful ownership buckets, not assertions of proven function extent.

Observed indirect destinations that land on admitted instructions but are not
already static roots or function candidates are emitted in `trace_entries`, not
promoted to functions. This preserves the enclosing candidate's instruction
range while keeping interior basic-block and tail-call evidence available.

Run the command once per executable or DLL. Image SHA-256 and preferred PE base
keep rows stable across ASLR-relocated native traces; downstream tooling can
join module indexes by `(image_sha256, rva)`.

## Hand off evidence to the standalone Win32 consumer

Package an index and its graph export from the analyzer checkout:

```sh
python tools/package_reconstruction_handoff.py --image game.exe \
  --index game.function-index.json --graph pinned-graph --out win32-handoff
```

The `win2win.reconstruction-handoff.v1` manifest records the image hash and
the SHA-256 of the index, graph pins, and all six graph files. The bundle
uses relative paths and contains no PE input. The packager checks the
artifacts before it publishes the output directory. A failed validation
leaves the output path available for a retry. The standalone Win32 checkout
reads the bundle alongside the separately held original image.

```sh
python tools/source-reconstruction/audit_graph_index.py --image game.exe \
  --handoff win32-handoff --out index-audit
```

The consumer checks each artifact before accounting for entries. An index
bound to a module must use the same preferred address as its graph record.

Run the core producer gate with an authored PE32 fixture:

```sh
python -B tests/reconstruction_producer.py \
  --tool build/win2win.exe --out build/win32-handoff-producer
```

This check uses the host analyzer and Python to build the index, export the
graph, and verify the package. The Win32 compatibility workflow separately
compares the graphs of original and rebuilt fixtures and runs the consumer.
To check the handoff against a separate reconstruction checkout, pass
its `tools/source-reconstruction` directory through `--consumer-tools`
when running `tests/reconstruction_handoff.py` with the original and rebuilt
PE32 files.

Core Windows CI also passes `--producer-revision` with the full source
commit SHA. This publishes the authored PE32 sample, verified handoff
bundle, and `receipt.json` under the `win32-reconstruction-fixture`
artifact. The producer step logs the revision and the receipt SHA-256.
Use those values from the expected run when checking the artifact in the
standalone checkout:

```sh
python -B tests/portable_handoff.py --artifact path/to/extracted-artifact \
  --producer-revision FULL_COMMIT_SHA --receipt-sha256 RECEIPT_SHA256 \
  --out build/portable-handoff-accounting
```

The receipt binds the revision, fixture, and handoff manifest to the
expected run. This upload contains only the authored fixture and its
evidence. Game images and their evidence continue through the separate
local handoff.

## Account for indexed entries against a pinned graph

Run the full pin comparison workflow from [Quick start](quick-start.md#verify-a-full-pinned-graph),
then pass its fresh graph directory and pins to the index audit.

```sh
python tools/source-reconstruction/audit_graph_index.py \
  --image game.exe --index game.function-index.json \
  --pins graph-pins.json --graph fresh-graph --out index-audit
```

The audit checks the image against the graph manifest and emits one JSONL record
for every indexed address. It reports exact admissions, interior addresses in
pinned instructions, and incoming pinned edges to open entries. A standalone
decode is recorded as evidence for review. Pinned incoming edges and reviewed
callback publications rank ahead of generic pointer-like operands. Reviewed
non-pointer uses rank below entries with unresolved provenance. A legacy raw CSV with a `pc` column requires
`--raw-index-sha256` from the archived index receipt.

Optional `--reviews` points to a JSON document with schema
`win2win.graph-index-review.v1`, the `image_sha256`, `index_sha256`, all
three `graph_pins`, and an `entries` list. Each review specifies an indexed
`entry` as an integer, a `disposition` of `historical_exclusion`, `explained`,
or `open`, a `reason`, and one or more evidence records with `path` and
`sha256`. Relative evidence paths resolve from the review document. An optional
`blocked_by` list identifies unadmitted entries to review before a callback that calls them.
The audit rejects stale reviews for admitted entries and checks evidence hashes.
An explanation that conflicts with a pinned incoming edge stays open.
`--require-reviewed` returns 3 for missing or conflicting reviews.
An open row with a review still needs entry evidence before admission.
The report keeps historical exclusions in the raw denominator and records
static admission separately from dispatch and behavior.

## Admit an observed standalone leaf

Use the source-reconstruction tool promote_observed_leaf_entries.py with a
review receipt from the pointer-publication audit and the retained traces.
The tool rechecks each trace's hash and image identity, confirms the
indirect call and both pinned endpoints, and verifies that the destination
is a self-contained leaf. Forward conditional arms are eligible when every
edge is pinned and no edge from outside the body reaches its interior.
An incoming non-call edge to the entry, byte overlap, or unsupported
instruction keeps the entry out of the derived index.

The original index and full graph remain the reference artifacts. The
derived index keeps every existing row and adds only the verified leaf
entries. Dispatch ownership and byte-exact x86 reconstruction are verified
separately.
