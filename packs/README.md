# Win2Win Clean-Room Signature & Type Packs

This directory contains 100% clean-room compiler, CRT, framework, and middleware signature packs (`schema: win2win.signature-pack.v1`) consumed by [`tools/source-reconstruction/win2win_packs.py`](../tools/source-reconstruction/win2win_packs.py).

## Clean-Room Guarantee

Every pack in `packs/*.json` is strictly limited to public, non-copyrighted metadata:
- DLL import fingerprints (`dll_imports`)
- Public exported/imported symbol names (`symbol_imports`)
- Public RTTI / type-name patterns (`rtti_patterns`)
- Public string/runtime markers (`string_markers`)
- Normalized mnemonic-skeleton patterns (`skeleton_patterns`, instruction mnemonics only — no raw opcodes)
- ABI calling-convention descriptors (`calling_conventions`, `abi_notes`)
- Public library signature hints (`library_hints`) and public struct layout descriptors (`struct_hints`)

**Forbidden content:** Packs must NEVER contain `code_hex`, `prefix_hex`, `expected_prefix_hex`, `expected_prefix`, `bytes_hex`, or raw machine-code bytes extracted from any copyrighted binary. Both `win2win_packs.py --validate` and `tools/source-reconstruction/cleanroom_recipes.py --audit --strict` enforce this invariant fail-closed.

## Shipped Packs

| Pack | Category | Ecosystems Covered |
| --- | --- | --- |
| `msvc_crt.json` | `compiler_crt` | MSVC 6 (`MSVCRT`), MSVC 7.1 (`MSVCR71`), MSVC 8.0 (`MSVCR80`), MSVC 9.0 (`MSVCR90`), MSVC 10.0 (`MSVCR100`), MSVC 12.0 (`MSVCR120`), MSVC 14.x (`VCRUNTIME140`/UCRT), and common MSVC CRT helpers (`__security_cookie`, `__chkstk`, `_EH_prolog3`, `operator new`/`delete`, `atexit`) |
| `mfc_atl.json` | `framework` | MFC (`mfc*.dll`, `CObject`, `CCmdTarget`, `CWinApp`, `CStringT`, `AFX_MSGMAP`) and ATL (`atl*.dll`, `CComObjectRootBase`, `CAtlModule`) |
| `borland_watcom.json` | `compiler_crt` | Borland C++ / Delphi (`eax/edx/ecx` `__borland_fastcall`/`__register` ABI, `TObject`, `System::TObject`, `@System@`) and Open Watcom (`eax/edx/ebx/ecx` `__watcom_register` ABI, `WATCOM`) |
| `game_middleware.json` | `middleware` | Havok, Scaleform GFx, PhysX, FMOD, Miles Sound System, Bink Video, RenderWare, Unreal Engine 2/3, and Source Engine |

## Schema (`win2win.signature-pack.v1`)

```json
{
  "schema": "win2win.signature-pack.v1",
  "pack_id": "example_pack",
  "name": "Example Clean-Room Pack",
  "version": "1.0.0",
  "category": "middleware",
  "clean_room": true,
  "description": "...",
  "ecosystems": [
    {
      "id": "example_eco",
      "name": "Example Middleware",
      "kind": "middleware",
      "calling_conventions": ["__thiscall", "__cdecl"],
      "abi_notes": "...",
      "signatures": {
        "dll_imports": [{ "pattern": "example.dll", "match": "exact", "weight": 1.0, "label": "example.dll" }],
        "symbol_imports": [],
        "rtti_patterns": [],
        "string_markers": [],
        "skeleton_patterns": []
      },
      "library_hints": [],
      "struct_hints": []
    }
  ]
}
```

## CLI Usage

```bash
# List all shipped packs and their ecosystems
python -B tools/source-reconstruction/win2win_packs.py --list

# Validate all packs (schema + clean-room invariants)
python -B tools/source-reconstruction/win2win_packs.py --validate

# Scan a PE32/PE32+ executable and emit win2win.pack-scan.v1 JSON
python -B tools/source-reconstruction/win2win_packs.py --scan-pe path/to/target.exe --report-out scan.json

# Restrict scan to specific packs
python -B tools/source-reconstruction/win2win_packs.py --scan-pe path/to/target.exe --packs msvc_crt,game_middleware
```
