"""Compile a neutral local trace into a SHA-bound Win2Win seed profile."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile


SHA256 = re.compile(r'^[0-9a-f]{64}$')
TARGET_KINDS = {'indirect-call', 'indirect-jump', 'callback', 'thread-entry'}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def pe32_image_layout(path: Path) -> tuple[int, int]:
    """Return the preferred ImageBase and SizeOfImage from a local PE32 file."""
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b'MZ':
        raise ValueError(f'{path} is not a PE image')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    optional = pe + 24
    if pe + 24 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        raise ValueError(f'{path} has an invalid PE header')
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    if optional_size < 60 or optional + optional_size > len(data):
        raise ValueError(f'{path} has a truncated PE optional header')
    if struct.unpack_from('<H', data, optional)[0] != 0x10b:
        raise ValueError(f'{path} is not PE32')
    image_base = struct.unpack_from('<I', data, optional + 28)[0]
    image_size = struct.unpack_from('<I', data, optional + 56)[0]
    if not image_size or image_base + image_size > 0x100000000:
        raise ValueError(f'{path} has an invalid preferred image range')
    return image_base, image_size


def write_json_atomic(path: Path, document: dict) -> None:
    """Replace a JSON artifact only after writing a complete sibling file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent,
                                         prefix=path.name + '.', suffix='.tmp', delete=False) as stream:
            stream.write(json.dumps(document, indent=2) + '\n')
            temporary = Path(stream.name)
        temporary.replace(path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def uint32(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise ValueError(f'{label} must be uint32')
    return value


def digest(value: object, label: str) -> str:
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError(f'{label} must be a lowercase SHA-256')
    return value


def validate_auxiliary_rows(trace: dict) -> None:
    for index, row in enumerate(trace.get('loaded_modules', [])):
        if not isinstance(row, dict) or not isinstance(row.get('name'), str) or not row['name']:
            raise ValueError(f'loaded_modules[{index}] needs a name')
        if 'sha256' in row:
            digest(row['sha256'], f'loaded_modules[{index}].sha256')
    for index, row in enumerate(trace.get('export_lookups', [])):
        if not isinstance(row, dict):
            raise ValueError(f'export_lookups[{index}] must be an object')
        for field in ('module', 'symbol'):
            if not isinstance(row.get(field), str) or not row[field]:
                raise ValueError(f'export_lookups[{index}].{field} must be text')
        if row.get('resolver') not in ('GetProcAddress', 'wglGetProcAddress'):
            raise ValueError(f'export_lookups[{index}].resolver is invalid')


def compile_profile(trace: dict, executable: Path, modules: list[Path]) -> dict:
    if trace.get('schema') != 'win2win.local-trace.v1':
        raise ValueError('unknown local trace schema')
    images = trace.get('images')
    targets = trace.get('indirect_targets')
    if not isinstance(images, list) or not images:
        raise ValueError('trace images must be a nonempty list')
    if not isinstance(targets, list):
        raise ValueError('trace indirect_targets must be a list')
    actual_paths = [executable, *modules]
    actual: dict[str, tuple[int, int, Path]] = {}
    actual_names: dict[str, str] = {}
    actual_ranges: list[tuple[int, int, Path, str]] = []
    for path in actual_paths:
        sha = file_sha256(path)
        layout = pe32_image_layout(path)
        folded = path.name.casefold()
        if folded in actual_names and actual_names[folded] != sha:
            raise ValueError(f'ambiguous supplied image name: {path.name}')
        actual_names[folded] = sha
        actual[sha] = (*layout, path)
        actual_ranges.append((layout[0], layout[0] + layout[1], path, sha))
    actual_ranges.sort(key=lambda row: (row[0], row[1], str(row[2])))
    for left, right in zip(actual_ranges, actual_ranges[1:]):
        if right[0] < left[1] and left[3] != right[3]:
            raise ValueError(f'overlapping preferred image ranges: {left[2].name} and {right[2].name}')
    primary_sha = file_sha256(executable)
    by_sha: dict[str, tuple[int, int, str]] = {}
    trace_names: dict[str, str] = {}
    primary_count = 0
    for index, row in enumerate(images):
        if not isinstance(row, dict):
            raise ValueError(f'images[{index}] must be an object')
        sha = digest(row.get('sha256'), f'images[{index}].sha256')
        name = row.get('name')
        if not isinstance(name, str) or not name:
            raise ValueError(f'images[{index}].name must be text')
        base = uint32(row.get('image_base'), f'images[{index}].image_base')
        size = uint32(row.get('image_size'), f'images[{index}].image_size')
        if not size or base + size > 0x100000000:
            raise ValueError(f'images[{index}] has an invalid address range')
        if sha in actual and size != actual[sha][1]:
            raise ValueError(f'images[{index}] size does not match the verified local PE image')
        role = row.get('role')
        if role not in ('primary', 'module'):
            raise ValueError(f'images[{index}].role must be primary or module')
        if role == 'primary':
            primary_count += 1
            if sha != primary_sha:
                raise ValueError('trace primary SHA-256 does not match the input executable')
        folded = name.casefold()
        if folded in trace_names and trace_names[folded] != sha:
            raise ValueError(f'ambiguous trace image name: {name}')
        trace_names[folded] = sha
        previous = by_sha.get(sha)
        value = (base, size, name)
        if previous is not None and previous != value:
            raise ValueError(f'conflicting image metadata for {sha}')
        by_sha[sha] = value
    if primary_count != 1:
        raise ValueError('trace must contain exactly one primary image')
    seeds: set[int] = set()
    used_images: set[str] = set()
    for index, row in enumerate(targets):
        if not isinstance(row, dict):
            raise ValueError(f'indirect_targets[{index}] must be an object')
        sha = digest(row.get('image_sha256'), f'indirect_targets[{index}].image_sha256')
        if sha not in by_sha:
            raise ValueError(f'indirect_targets[{index}] references an unknown image')
        if row.get('kind') not in TARGET_KINDS:
            raise ValueError(f'indirect_targets[{index}].kind is invalid')
        rva = uint32(row.get('target_rva'), f'indirect_targets[{index}].target_rva')
        _, traced_size, _ = by_sha[sha]
        if rva >= traced_size:
            raise ValueError(f'indirect_targets[{index}] RVA is outside its image')
        if 'count' in row and (type(row['count']) is not int or row['count'] <= 0):
            raise ValueError(f'indirect_targets[{index}].count must be positive')
        used_images.add(sha)
    missing = sorted(used_images - actual.keys())
    if missing:
        raise ValueError('no verified local file supplied for traced image(s): ' + ', '.join(missing))
    for index, row in enumerate(targets):
        sha = row['image_sha256']
        preferred_base, preferred_size, _ = actual[sha]
        rva = row['target_rva']
        if rva >= preferred_size:
            raise ValueError(f'indirect_targets[{index}] RVA is outside its local PE image')
        seeds.add(preferred_base + rva)
    validate_auxiliary_rows(trace)
    return {'schema': 'win2win.runtime-profile.v1', 'sha256': primary_sha, 'seeds': sorted(seeds)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trace', type=Path, required=True)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--module', type=Path, action='append', default=[])
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    trace = json.loads(args.trace.resolve(strict=True).read_text(encoding='utf-8'))
    executable = args.exe.resolve(strict=True)
    modules = [path.resolve(strict=True) for path in args.module]
    profile = compile_profile(trace, executable, modules)
    write_json_atomic(args.out, profile)
    print(f"profile: {len(profile['seeds'])} unique seeds for {profile['sha256']}")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f'compile_trace_profile: {error}', file=sys.stderr)
        raise SystemExit(1)
