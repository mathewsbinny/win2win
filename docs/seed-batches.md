# Batch seed validation

`win2win-seed-batch` is a standalone Rust command for validating proposed guest
entry VAs. It writes a separate profile and report. Each new candidate must
belong to exactly one supplied PE32 image and must have isolated CFG and
coverage evidence with no diagnostics, exhausted budget, or unsupported forms.

Onboarding uses an installed `win2win-seed-batch` from PATH. Use
`--seed-batch-tool` to select a specific build. Python-only installations can
still use `tools/compile_seed_batch.py`. Keep the compatibility command until
the supported onboarding packages include the Rust executable. Both validators
use the same profile and report schemas.

Fresh coverage reports identify the image and entry. Both validators reject
an identity or entry mismatch when those fields are present, and require
the admitted and supported counts to agree with the isolated CFG.

Candidate files may be newline-delimited numeric addresses (with `#` comments)
or JSON lists. JSON rows may provide explicit `cfg` and `coverage` paths.

Run fresh isolated evidence and compile a proposed profile:

```sh
cargo run --release --locked --manifest-path tools/seed-batch/Cargo.toml -- \
  --tool build/win2win --image game.exe \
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
