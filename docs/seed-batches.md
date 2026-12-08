# Batch seed validation

`tools/compile_seed_batch.py` validates proposed guest entry VAs before they
enter a runtime profile. It never edits the input profile. Each new candidate
must belong to exactly one supplied PE32 image and must have isolated CFG and
coverage evidence with no diagnostics, exhausted budget, or unsupported forms.

Candidate files may be newline-delimited numeric addresses (with `#` comments)
or JSON lists. JSON rows may provide explicit `cfg` and `coverage` paths.

Run fresh isolated evidence and compile a proposed profile:

```sh
python tools/compile_seed_batch.py --tool build/win2win --image game.exe \
  --module helper.dll --candidates candidates.txt --profile current.json \
  --evidence-dir evidence --out-profile proposed.json --report batch-report.json
```

To consume previously generated evidence, omit `--tool`. Files in the evidence
directory are named by lowercase eight-digit VA, for example
`0132d810.cfg.json` and `0132d810.coverage.json`.

The `win2win.seed-batch-report.v1` report records accepted, already-present,
and rejected rows plus rejection reasons. Only accepted addresses are merged
into the new `win2win.runtime-profile.v1`; existing seeds are preserved and
deduplicated.
