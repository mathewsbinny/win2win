"""Materialize sources selected by a verified checkpoint composition."""

from hashlib import sha256
import shutil


def emit_verified_sources(out, receipts, *, exclude, transforms):
    """Copy selected source files in receipt order and hash the resulting project."""
    files = {}
    module_hashes = {}
    out.mkdir(parents=True, exist_ok=False)
    for module, source, names, manifest, behavior in receipts:
        destination = out / "src" / module
        destination.mkdir(parents=True)
        for name in names:
            if (module, None) in exclude or (module, name) in exclude:
                continue
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, target)
            transform = transforms.get((module, name))
            if transform is not None:
                transform(target)
            files[target.relative_to(out).as_posix()] = sha256(target.read_bytes()).hexdigest()
        module_hashes[module] = {
            "source_manifest_sha256": sha256(manifest.read_bytes()).hexdigest(),
            "behavior_report_sha256": sha256(behavior.read_bytes()).hexdigest(),
        }
    return files, module_hashes
