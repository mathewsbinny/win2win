# Native x64 resource-object consumer

Run from the Win2Win checkout with the reconstruction Python requirements, CMake, and Visual Studio Win32 and AMD64 C++ toolchains. The default generator is Visual Studio 18 2026.

```powershell
python -B tools/source-reconstruction/native_resource_object/verify_resource64_consumer.py --original $game --graph $pinnedGraph --reference $resourceSourceReceipt --out $newOutput
```

Supply the original local BFBC2 PE, the six pinned graph artifacts, and the saved source-object verification report for `ResourceObject32`. Use a new output directory. The driver builds the existing Win32 constructor probe and replays the pinned original bodies. The AMD64 consumer builds separately from the typed bridge. All ten records must match the historical original, fresh original replay, rebuilt Win32, and AMD64 output.

The bridge's C ABI creates, exports, and destroys an opaque native heap object. It stores the recovered constructor's low 16 argument bits and copies the three opaque tail bytes by value. The caller owns the 16-byte guest image buffer. The bridge explicitly writes its little-endian fields, including the fixed 32-bit guest vtable tag. The host pointer and native padding stay inside the module. This gate qualifies the constructor snapshot and host ownership boundary.

The harness tests independent ownership and destruction, copy-in and copy-out, malformed inputs, output bounds, and two nonuniform opaque suffixes. The nonuniform cases also get fresh original replay. `report.json`, `fresh-win32-source-report.json`, and both build logs record the evidence.
