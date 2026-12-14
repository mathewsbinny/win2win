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
