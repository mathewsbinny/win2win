# Block manifest v1

`win2win cfg input.exe output.json [--entry VA] [--max-instructions N]`

The schema name is `win2win.cfg.v1`. Addresses and exclusive block ends are
unsigned 32-bit guest VAs represented as JSON numbers. `image` contains
`win2win.pe.v1`, sections, all 16 recorded directory descriptors, normal imports,
exported-code entries and TLS callbacks. No machine-specific file paths or run
timestamps appear in the manifest, so identical input/options/pins yield the same
bytes.

`instructions` contain address, size, raw bytes as hexadecimal, disassembly,
mnemonic and typed visible operands. Register and memory widths are explicit.
Immediate values are hexadecimal strings (`value_hex`), with separate `signed`
and `relative` flags. This preserves all decoder bits even in JSON consumers that
otherwise round large integers. Instruction bytes remain the authoritative encoding.

`blocks` list start, exclusive end and ordered instruction addresses. Every
admitted instruction is assigned exactly once. `edges` refer to the terminating
or originating instruction, not necessarily to a block start. Kinds include
fallthrough, call_continuation, branch_taken/not_taken, call_direct, jump_direct,
call_import, jump_import, call_indirect, jump_indirect, return and stop.

Null targets are intentional: the detail field identifies an import or unresolved
operand where available. An import edge is resolved *by name*, not implemented.
`function_candidates` and `jump_table_candidates` state evidence, not certainty.
`diagnostics` records rejected paths. `budget_exhausted` makes a truncated run
machine-detectable and the CLI returns 3. `whole_program_complete` is always false
in this version; absence of diagnostics never overrides unknown indirect flow.

## Modding map for the original x86 image

Generate a CFG for one PE32 executable or DLL, then export the modding map.
Generate a separate map for each module. These commands read the original file
and write JSON evidence without building a replacement executable.

```sh
win2win cfg input.exe cfg.json --max-instructions 1000000
python tools/export_mod_map.py --image input.exe --cfg cfg.json --out input.mod-map.json
```

The `win2win.mod-map.v1` output includes the local image SHA-256, function
candidates and their evidence, call sites, unresolved indirect transfers, and
imports with IAT RVAs. RVAs are unsigned JSON integers relative to the module
base. Function candidates and admitted instruction counts are analysis results,
and do not establish verified functions or exact extents. If a CFG hits its
instruction budget, the map preserves that status.

Use `--coverage coverage.json` for translation blockers and `--trace trace.json`
for evidence from a `win2win.local-trace.v1` trace. Prepare those files for the
same input build. The exporter checks the CFG layout and its recorded instruction
bytes against the local file. A CFG v1 does not contain a full image digest.

Use `--symbols symbols.json` to carry independently reviewed function and data
annotations. Supply the exact image SHA-256 and one record per RVA. `name`,
`kind`, `rva`, and `evidence` are required. `type` and a function's
`calling_convention` are optional free-form text for consumers of the map.

```json
{
  "schema": "win2win.mod-symbols.v1",
  "image_sha256": "<SHA-256 of input.exe>",
  "symbols": [
    {"rva": 4096, "kind": "function", "name": "ReadSetting",
     "calling_convention": "__cdecl", "type": "int(const char *)",
     "evidence": "Reviewed decompiler output and two call sites"}
  ]
}
```

The output retains supplied symbols alongside the function candidates. Annotations
can describe addresses outside the discovered function set, including data symbols.

### Review candidates in Ghidra

Add `tools/ghidra` to Ghidra's Script Manager directories and open the original
PE32 program. Run `Win2WinModMap.java` and choose **import** to add bookmarks to
the function candidates in executable memory. The script checks the image
SHA-256 and uses the current Ghidra image base, including after a rebase. It
adds a candidate label only at an address with no primary symbol. Existing names
and function definitions stay in place.

Inspect a candidate's callers in the Listing or Decompiler. At an exact
function entry or a defined data address, apply a verified name and any verified
types, then run the script with **review** and enter a short evidence note.
Review requires a user-defined or imported name. Ghidra's automatically
inferred function signatures are omitted from the export. A saved review note
can be edited or removed in Ghidra's Bookmarks window. Run **export** and choose
a new JSON path to write all current `Win2Win Reviewed` notes as symbols.
Use `--symbols` with the resulting file when regenerating the mod map.

For an existing local Ghidra project, the equivalent headless invocations are:

```sh
analyzeHeadless path/to/projects Project -process input.exe -noanalysis \
  -scriptPath tools/ghidra -postScript Win2WinModMap.java import input.mod-map.json
analyzeHeadless path/to/projects Project -process input.exe -noanalysis \
  -scriptPath tools/ghidra -postScript Win2WinModMap.java review 0x1000 "Reviewed callers and signature"
analyzeHeadless path/to/projects Project -process input.exe -noanalysis \
  -scriptPath tools/ghidra -postScript Win2WinModMap.java export input.symbols.json
python tools/export_mod_map.py --image input.exe --cfg cfg.json \
  --symbols input.symbols.json --out input.reviewed.mod-map.json
```

### Run the headless workflow in automation

Ghidra can return process exit code 0 even when a script throws an exception.
Use the wrapper to require a completion receipt from the script and a successful
Ghidra process exit. The receipt is held in a temporary directory under the
project directory and cleaned up by the wrapper.

```sh
python tools/run_ghidra_mod_map.py --launcher path/to/analyzeHeadless \
  --project-dir path/to/projects --project Project --program input.exe \
  import input.mod-map.json
```

Use `analyzeHeadless.bat` on Windows. `review 0x1000 "Evidence note"` and
`export input.symbols.json` work with the same options. The wrapper exits 1 if
the Ghidra process or Win2Win script fails. Ghidra's own output includes the
underlying error.

### Compare with Battlefield-OPFOR detours

Run `python tools/verify_detour_abi.py --inventory detours.json` from the
Battlefield-OPFOR checkout, then compare its output with a Win2Win mod map that
includes the reviewed symbols for the same binary:

```sh
python tools/compare_opfor_inventory.py --mod-map input.reviewed.mod-map.json \
  --inventory detours.json --out detour-comparison.json
```

The comparison requires an exact image SHA-256 and joins records by RVA. It
reports OPFOR detour names and original symbol names side by side, and preserves
the verifier's observed prologue and return-cleanup results. A recognized
calling-convention disagreement or a reviewed data symbol at a detour address
causes exit 1 after writing the report. Invalid or mismatched input causes
exit 2. An unreviewed site or missing calling convention remains an evidence
gap. This comparison covers the resolved non-naked detours exported by the
verifier and does not establish complete ABI equivalence.
