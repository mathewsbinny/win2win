# Native x64 registration formatter gate

Run from the Win2Win checkout with Python, pefile, CMake, and the Visual Studio C++ x64 toolchain. The default generator is Visual Studio 18 2026.

```powershell
python -B tools/source-reconstruction/verify_native_formatter.py --replay $formatterReplay --original $game --graph $pinnedGraph --out $newOutput
```

The replay directory contains the qualified formatter batch, its joined contracts, and the rebuilt Win32 probe. The graph directory contains the six pinned artifacts recorded in the batch. Use a new output directory. The original BFBC2 file is read for hashing, and only the two standalone formatter executables run.

The target compiles `fixtures/registration_format` directly as C++ with checked Win64 layout and a static MSVC runtime. The gate validates the compiler and linker input inventories, the resulting AMD64 PE32+ architecture, and the import table. It compares native outputs and state with the original emulator snapshots and the qualified Win32 formatter. It runs each x64 vector twice and checks authored failure inputs for exit codes, diagnostics, and absence of partial output.

The output directory contains the native executable, build log, and `report.json` with artifact hashes and per-case results. The verified scope is the standalone formatter module.
