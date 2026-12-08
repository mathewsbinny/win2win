# Local trace interchange

`win2win.local-trace.v1` is the neutral, local-only interchange between a
native tracer adapter and Win2Win's seed-profile compiler. It records image
identity and RVAs rather than assuming a particular tracer or load address.

```json
{
  "schema": "win2win.local-trace.v1",
  "images": [
    {"role":"primary", "name":"game.exe", "sha256":"...", "image_base":4194304, "image_size":1048576},
    {"role":"module", "name":"helper.dll", "sha256":"...", "image_base":268435456, "image_size":65536}
  ],
  "indirect_targets": [
    {"image_sha256":"...", "target_rva":4660, "kind":"indirect-call", "count":7},
    {"image_sha256":"...", "target_rva":8192, "kind":"callback"}
  ],
  "loaded_modules": [{"name":"helper.dll", "sha256":"..."}],
  "export_lookups": [{"module":"helper.dll", "symbol":"Run", "resolver":"GetProcAddress"}]
}
```

Target kinds are `indirect-call`, `indirect-jump`, `callback`, and
`thread-entry`. Adapters should deduplicate targets by image SHA-256, RVA, and
kind and may attach a positive observation `count`. Paths are deliberately not
required in the interchange.

Compile the trace only with the exact local files that supplied observed code:

```sh
python tools/compile_trace_profile.py --trace run.trace.json --exe game.exe \
  --module helper.dll --out runtime-profile.json
```

The compiler verifies every used image by SHA-256, reads its preferred PE32
`ImageBase` and `SizeOfImage` from the supplied local file, rejects out-of-image
RVAs, and converts RVAs to the preferred virtual addresses expected by `--seed`.
The trace `image_base` remains observation metadata and is never used for seed
addressing, so ASLR-relocated native modules compile correctly. The result is a
deduplicated `win2win.runtime-profile.v1`. No target binary or trace data is
uploaded.
