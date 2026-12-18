# Local Materialized Target Profiles (Clean-Room Directory)

This public Win2Win repository intentionally contains **zero copyrighted game binaries, zero extracted machine-code bytes (`code_hex`), zero 5-byte binary prefixes, and zero game-derived C++ sources**.

All target-specific reconstruction profiles live here **locally only** (gitignored) and are generated from the user's own legally owned PE32 executable via Win2Win's clean-room toolchain:

```powershell
# Audit the public repository (must report 0 flagged files)
python -B win2win.py cleanroom audit

# Materialize a SHA-256-bound recipe locally from your own PE32 executable
python -B win2win.py cleanroom materialize --recipe <recipe.json> --pe <your_app.exe> --out-dir tools/source-reconstruction/profiles/<module>

# Or run the built-in zero-game-required 2-minute quickstart demo
python -B demo/quickstart_demo.py
```

See [docs/security-and-av.md](../../../docs/security-and-av.md) and `tools/source-reconstruction/cleanroom_recipes.py` for full clean-room provenance and private-pack backup details.
