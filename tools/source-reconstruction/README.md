# Win32 source reconstruction

The source exporter recovers selected i386 PE leaf routines as C++. It accepts original virtual addresses and writes a source manifest with the original image hash and verified instruction bytes. The generated replay executable calls the recovered functions using Win32.

## Recover and build simple leaves

Install `pefile` in the Python environment. Run the following commands from the repository root in an MSVC x86 developer shell. Set `$game` to your original PE and `$replay` to a new scratch directory.

```powershell
$tools = 'tools/source-reconstruction'
python -B "$tools/export_leaf.py" --input $game --entry 0x875550 --entry 0x40edb0 --out $replay --build
python -B "$tools/compare_bytes.py" --original $game --rebuilt "$replay/replay.exe" --manifest "$replay/source-manifest.json" --map "$replay/replay.map" --out "$replay/byte-comparison.json"
& "$replay/replay.exe" leaf_0040edb0 deadbeef
```

The automatic exporter supports `mov eax, imm32; ret` and `mov eax, [ecx + displacement]; ret`, including zero, signed 8-bit, and signed 32-bit displacements. It rejects a selection containing an unsupported or non-executable entry before writing the project. Omit `--build` to export source only. The optional build emits a PE32/i386 executable and an MSVC linker map. The field replay allocates storage for displacements up to 64 KiB in either direction. For larger offsets, call the exported function with your own valid storage.

## Reproduce the BFBC2 comparison

The BFBC2 profile works with the pinned original image and verifies the complete instruction signatures before exporting its three audited C++ routines.

| Original virtual address | Routine |
| --- | --- |
| `0x00875550` | Return a constant |
| `0x0040edb0` | Read a 32-bit field at offset `0x38` |
| `0x00c80130` | Expand a table and offset array into tagged records |

Use a fresh `$replay` directory. The optional lift input is private and differs from the original only in its PE entry-point field.

```powershell
python -B "$tools/export_bfbc2.py" --game $game --out $replay --emit-lift-input
python -B "$replay/build_win32.py" "$replay/leaves.cpp" "$replay/main.cpp" --out "$replay/leaf-replay.exe" --map
$liftInput = "$replay/BFBC2Game-leaf-input.exe"
win2win project $liftInput "$replay/lifted" --entry-only --seed 0x40edb0 --seed 0xc80130 --max-instructions 1024 --function-lift
```

Build the generated project with the x64 Win2Win runtime for your checkout. Set `$liftedExe` to that executable and install the existing differential harness dependencies.

```powershell
python -B "$tools/verify_bfbc2.py" --game $game --lift-image $liftInput --win32 "$replay/leaf-replay.exe" --lifted $liftedExe --out "$replay/three-way"
```

`verification.json` records separately whether the Win32 result matched the original for each vector and which x64 machine-state observations differed. The original routine bytes run in Unicorn. The Win32 replay compares returned values and output bytes, including the bytes beyond the last written record.

## Compare function bytes

With an automatic export manifest, `compare_bytes.py` uses the linker map to find the candidate function and decodes its body independently of the reference body. For other routines, pass one or more `--pair ORIGINAL_VA:SIZE:REBUILT_VA:SIZE` values, using independently established boundaries for both functions. Include the return instruction and exclude unrelated padding after it.

The report records exact, different, and unresolved results and gives the first differing byte for each difference. Exit status 0 means every compared function matched. Status 1 means a differing or unresolved function was reported. Status 2 means the inputs or invocation were invalid.

With MSVC 14.52.37025, the constant return and field getter matched all 6 and 4 original bytes respectively. The table routine passed the behavior comparison. Its 87-byte rebuilt body differs from the 70-byte original.

## Plan a complete PE image

`plan_image.py` accepts the SHA-bound function index documented in `docs/function-index.md`. It records the PE entry point, sections and populated data directories. Each indexed row receives a source disposition. Pass a pinned, sorted little-endian u32 instruction address stream when available to check the entry and return against the exact graph snapshot.

```powershell
python -B "$tools/plan_image.py" --input $game --index $index --graph-pcs $pcs --graph-pcs-sha256 $pcsSha256 --out $plan --batch-size 128
```

Both graph arguments may be omitted when the index is the available evidence. With `--batch-size`, the planner emits a separate replay project for each batch of source-ready leaves. Each project contains C++, a replay driver and a manifest for `build_win32.py --map` and `compare_bytes.py`. The `source-plan.json` report accounts for the supplied index. Source-ready status means the exporter recognizes the routine and the supplied evidence supports its boundaries. Byte identity is established by building and checking each linked body.

Unsupported instruction sequences, unadmitted entries and overlapping entries remain visible in the plan. The plan's entry point and PE directories identify integration work beyond routine recovery, including imports, relocations, initialized data and startup. The generated projects are batch replay executables.


## Rebuild a closed call chain as a Win32 program

`export_call_chain.py` recovers a selected zero-argument routine that consists of a direct relative call followed by `ret`. It follows the chain until a supported constant-return function and emits C++ for each routine and a Win32 entry driver. The driver passes the recovered value to `ExitProcess`. The exporter checks executable file bounds and rejects cycles and overlapping function bodies.

From an MSVC x86 developer shell, build the original fixture with a linker map.

```powershell
python -B "$tools/build_win32.py" "$tools/fixtures/call_chain.cpp" --out "$fixture/fixture.exe" --map
```

Set `$entry` to the preferred virtual address in the `Rva+Base` column for `_fixture_entry` in `fixture.map`. Choose a fresh output directory in `$replay`.

```powershell
python -B "$tools/export_call_chain.py" --input "$fixture/fixture.exe" --entry $entry --out $replay --build
& "$fixture/fixture.exe"
$LASTEXITCODE
& "$replay/program.exe"
$LASTEXITCODE
```

Both fixture programs exit with 37. The `_fixture_cycle` symbol supplies a negative test. Selecting it returns an error before output is written. This workflow supplies its own startup driver and is limited to the supported call-chain shape.


The exporter also supports a conditional branch that tests a recovered call's return value for zero and jumps to either of two recovered routines. To test it, build `fixtures/branch.cpp` with `--map`, then export `_branch_zero` and `_branch_nonzero` separately using their original virtual addresses. The fixture accepts `zero` or `nonzero` on its command line. The corresponding rebuilt programs exit with 17 and 43, respectively. Both branch destinations must be recoverable before the exporter writes a project.


## Resolve supported Win32 imports

The program exporter can resolve an absolute indirect call followed by `ret`, or an indirect tail jump, through the original PE's import address table. It verifies the named import and emits the corresponding Windows API call. The supported signatures are currently `kernel32.dll!GetACP` and `kernel32.dll!GetOEMCP`. Other IAT slots are rejected.

Build `fixtures/imports.cpp` with `--map` and export `_import_entry` and `_import_tail` using their original virtual addresses. Run the original fixture with no arguments for `GetACP` and with `tail` for `GetOEMCP`. Run each rebuilt program with no arguments. Each rebuilt program should return the same system code page as its corresponding original path. `_unsupported_import` exercises rejection before project emission.
