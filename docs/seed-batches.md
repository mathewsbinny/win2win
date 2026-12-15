# Batch seed validation

`win2win-seed-batch` is a standalone Rust command for validating proposed guest
entry VAs. It writes a separate profile and report. Each new candidate must
belong to exactly one supplied PE32 image and must have isolated CFG and
coverage evidence with no diagnostics, exhausted budget, or unsupported forms.

The Windows `windows-x64-onboarding-tools` CI artifact bundles
`win2win-seed-batch.exe` beside `win2win.exe`. Keep the executables together
and select Win2Win with `tools/onboard_target.py sweep --tool`.
Onboarding selects `--seed-batch-tool` first, then the validator next to
the selected Win2Win executable, then the validator on PATH. Python-only
source checkouts use `tools/compile_seed_batch.py` as a compatibility path.
Both validators use the same profile and report schemas. CI checks that
the packaged and Python commands agree on a saved-evidence batch.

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
