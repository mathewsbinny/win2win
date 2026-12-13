"""Run Windows SDK bridge signature checks for every selected, pinned PE profile."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

from audit_stdcall import audit


def checked_image(root, descriptor):
    relative = Path(descriptor["path"])
    path = (root / relative).resolve()
    if relative.is_absolute() or not path.is_relative_to(root):
        raise ValueError(f"binary must be relative to the supplied root: {relative}")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != descriptor["sha256"]:
        raise ValueError(f"unexpected SHA-256 for {relative}: {digest}")
    return path, digest


def audit_profile(profile, root, tool, sdk, dumpbin):
    image, digest = checked_image(root, profile["image"])
    command = [tool, "imports", image]
    module_digests = []
    for descriptor in profile.get("modules", []):
        module, module_digest = checked_image(root, descriptor)
        command.extend(("--module", module))
        module_digests.append(module_digest)
    document = json.loads(subprocess.check_output(command, encoding="utf-8"))
    if (document["input_sha256"] != digest or
            Counter(module["input_sha256"] for module in document.get("modules", []))
            != Counter(module_digests)):
        raise ValueError("Win2Win import inventory does not match the pinned profile")
    rows = audit(document, sdk, dumpbin)
    counts = Counter(row["status"] for row in rows)
    if not counts["match"] and not counts["mismatch"]:
        raise ValueError("SDK audit has no comparable signatures")
    return {"image_sha256": digest, "module_sha256": module_digests,
            "counts": dict(counts), "imports": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "root", "tool", "sdk-lib", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--dumpbin", default="dumpbin.exe")
    args = parser.parse_args()
    sdk = args.sdk_lib.resolve()
    if not sdk.is_dir() or sdk.name.lower() != "x86":
        parser.error("--sdk-lib must point to an x86 import-library directory")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if manifest.get("schema") != "win2win.import-profiles.v1" or not manifest.get("profiles"):
        parser.error("expected a nonempty win2win.import-profiles.v1 manifest")
    profiles = {}
    for name, profile in manifest["profiles"].items():
        try:
            profiles[name] = audit_profile(profile, args.root.resolve(), args.tool, sdk, args.dumpbin)
        except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
            profiles[name] = {"error": str(error)}
    report = {"schema": "win2win.import-profiles-audit.v1", "sdk_lib": str(sdk), "profiles": profiles}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(any("error" in result or result["counts"].get("mismatch") for result in profiles.values()))


if __name__ == "__main__":
    raise SystemExit(main())
