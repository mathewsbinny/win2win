# Recovered formatter and resource type audit

Run with an existing Windows Clang installation that can find the Windows SDK
and MSVC C++ headers. Supply a new output directory outside the checkout.

```powershell
python -B tools/source-reconstruction/recovered_type_audit/audit_recovered_types.py --clang $clangxx --out $newOutput
```

Use --repo to audit another Win2Win checkout.

The audit reads the checkout's recovered resource header, implementation,
recovery JSON, and registration formatter header. The checked-in recovery JSON
drives the resource field offsets, widths, classifications, and guest vtable
constants. A scratch translation unit instantiates the real formatter template
and measures field and buffer layouts. No guest executable is read or run.

Clang emits typed AST and LLVM IR on i686 and AMD64. The receipt records the
fixed 16-byte resource record, its guest vtable stores, the constructor's
explicit scalar 32-to-16-bit projection, and the ABI change from x86 thiscall
to the native Win64 calling convention. The formatter keeps its 8-byte seed
and 16-byte identifier, while the authored instantiation probe passes native
addresses. The receipt hashes the checked-in sources and compiler.

Three controls exercise the protection. Scratch revisions change the guest
vtable word to uintptr_t and the seed's byte elements to uint32_t. The audit
rejects both layouts. A separate authored Win64 pointer-to-uint32_t cast must
fail Clang's strict pointer narrowing diagnostic.

Ownership and complete consumer coverage remain separate work. This audit has
no evidence for recovered native class inheritance or for reinterpreting guest
vtable tokens as native pointers.
