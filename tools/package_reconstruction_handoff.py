"""Package a function index and graph export for a standalone Win32 consumer."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from audit_trace_edges import GRAPH_FILES
from compile_trace_profile import file_sha256, pe32_image_layout, write_json_atomic


STREAM_WIDTHS = {'pcs.u32le': 4, 'edges.u32le': 12, 'switches.u32le': 12}


def package(image: Path, index: Path, graph: Path, out: Path) -> dict:
    if out.exists() or out.is_symlink():
        raise FileExistsError(f'handoff output already exists: {out}')
    out.parent.mkdir(parents=True, exist_ok=True)
    # Stage on the destination filesystem, and publish only the checked bundle.
    with TemporaryDirectory(prefix='.win2win-handoff-', dir=out.parent) as temporary:
        staged = Path(temporary) / 'bundle'
        receipt = write_bundle(image, index, graph, staged)
        if out.exists() or out.is_symlink():
            raise FileExistsError(f'handoff output already exists: {out}')
        staged.rename(out)
    return receipt


def write_bundle(image: Path, index: Path, graph: Path, out: Path) -> dict:
    image_hash = file_sha256(image)
    base, size = pe32_image_layout(image)
    out.mkdir(parents=True, exist_ok=False)
    graph_out = out / 'graph'
    graph_out.mkdir()
    files = {}
    for name in GRAPH_FILES:
        destination = graph_out / name
        shutil.copyfile(graph / name, destination)
        files[f'graph/{name}'] = file_sha256(destination)
    index_out = out / 'function-index.json'
    shutil.copyfile(index, index_out)
    files[index_out.name] = file_sha256(index_out)

    document = json.loads(index_out.read_bytes())
    if (document['schema'], document['image_sha256'], document['preferred_image_base'], document['image_size']) != (
            'win2win.function-index.v1', image_hash, base, size):
        raise ValueError('function index belongs to a different PE32 image')
    manifest = json.loads((graph_out / 'graph-manifest.json').read_bytes())
    if (not isinstance(manifest, dict) or manifest.get('schema') != 'win2win.graph-export.v1' or
            manifest['diagnostics']):
        raise ValueError('expected a diagnostic-free graph export')
    if not any((row['sha256'], row['base'], row['size']) == (image_hash, base, size)
               for row in manifest['images']):
        raise ValueError('graph does not contain the indexed PE32 image at its preferred base')
    for name, width in STREAM_WIDTHS.items():
        if (graph_out / name).stat().st_size != width * manifest['records'][name]:
            raise ValueError(f'graph stream size does not match manifest: {name}')
    for name, key, width in (('ingress.u32le', 'ingress', 4),
                             ('ingress-provenance.u32le', 'ingress_provenance', 12)):
        if ((graph_out / name).stat().st_size != width * manifest[key]['records'] or
                files[f'graph/{name}'] != manifest[key]['sha256']):
            raise ValueError(f'graph stream does not match manifest: {name}')

    pins = out / 'graph-pins.json'
    write_json_atomic(pins, {'directory': 'graph',
                             'sha256': {name: files[f'graph/{name}'] for name in STREAM_WIDTHS}})
    files[pins.name] = file_sha256(pins)
    receipt = {'schema': 'win2win.reconstruction-handoff.v1', 'image_sha256': image_hash, 'files': files}
    write_json_atomic(out / 'handoff-manifest.json', receipt)
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image', 'index', 'graph', 'out'):
        parser.add_argument(f'--{name}', type=Path, required=True)
    args = parser.parse_args()
    try:
        package(args.image, args.index, args.graph, args.out)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'package_reconstruction_handoff: {error}', file=sys.stderr)
        return 1
    print(f'Packaged the function index and six graph files in {args.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
