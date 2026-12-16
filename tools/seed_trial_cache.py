"""Content-addressed results of pinned native single-root seed trials."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

from audit_trace_edges import GRAPH_FILES
from compile_trace_profile import file_sha256, write_json_atomic


SCHEMA = 'win2win.isolation-result-cache.v1'


def content_hash(value: object) -> str:
    data = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return sha256(data.encode('utf-8')).hexdigest()


def graph_digest(graph_hashes: dict[str, str]) -> str:
    return sha256(''.join(graph_hashes[name] for name in sorted(GRAPH_FILES)).encode('ascii')).hexdigest()


def matches_batch(report: object, input_sha256: str, baseline_sha256: str,
                  requested_roots: set[int]) -> bool:
    if not isinstance(report, dict):
        return False
    roots = report.get('requested_trial_roots')
    return (report.get('schema') == 'win2win.indirect-batch.v1'
            and report.get('input_sha256') == input_sha256
            and report.get('baseline_graph_sha256') == baseline_sha256
            and type(report.get('accepted')) is bool
            and report.get('preserve_baseline_layout') is True
            and isinstance(roots, list) and all(type(root) is int for root in roots)
            and roots == sorted(requested_roots))


def matches_trial(row: dict, root: int, input_sha256: str, baseline_sha256: str,
                  baseline_roots: set[int]) -> bool:
    return (isinstance(row, dict) and type(row.get('root')) is int and row['root'] == root
            and matches_batch(row.get('report'), input_sha256, baseline_sha256, baseline_roots | {root}))


class IsolationCache:
    def __init__(self, directory: Path, tool: Path, images: list[Path], graph: Path,
                 graph_hashes: dict, manifest: dict, protected_pcs: set[int]):
        if set(graph_hashes) != set(GRAPH_FILES):
            raise ValueError('isolation cache requires all six graph pins')
        tool_sha = file_sha256(tool)
        self.input_sha = manifest['images'][0]['sha256']
        self.baseline_roots = set(manifest['discovery']['seeds'])
        self.baseline_sha = graph_digest(graph_hashes)
        scope = {'schema': SCHEMA, 'tool_sha256': tool_sha, 'images': manifest['images'],
                 'discovery': manifest['discovery'], 'graph_sha256': graph_hashes,
                 'protected_pcs': sorted(protected_pcs), 'preserve_baseline_layout': True}
        self.scope_sha = content_hash(scope)
        self.directory = directory / self.scope_sha
        self.inputs = [(tool, tool_sha)]
        self.inputs.extend((path, row['sha256']) for path, row in zip(images, manifest['images']))
        self.inputs.extend((graph / name, graph_hashes[name]) for name in GRAPH_FILES)
        self.activity = {'hits': [], 'misses': [], 'invalid': [], 'write_failures': []}

    def path(self, root: int) -> Path:
        return self.directory / f'{root:08x}.json'

    def load(self, roots: list[int]) -> dict[int, dict]:
        ready = {}
        for root in roots:
            try:
                receipt = json.loads(self.path(root).read_text(encoding='utf-8'))
                row = receipt['trial']
                if (receipt['schema'] != SCHEMA or receipt['scope_sha256'] != self.scope_sha
                        or receipt['trial_sha256'] != content_hash(row)
                        or not matches_trial(row, root, self.input_sha, self.baseline_sha, self.baseline_roots)):
                    raise ValueError('cached trial did not match its receipt')
            except FileNotFoundError:
                self.activity['misses'].append(root)
            except (OSError, ValueError, KeyError, TypeError):
                self.activity['invalid'].append(root)
                self.activity['misses'].append(root)
            else:
                self.activity['hits'].append(root)
                ready[root] = row
        return ready

    def finish(self, trials: list[dict]) -> None:
        if any(file_sha256(path) != digest for path, digest in self.inputs):
            raise ValueError('isolated trial inputs changed during verification')
        for row in trials:
            receipt = {'schema': SCHEMA, 'scope_sha256': self.scope_sha, 'trial': row,
                       'trial_sha256': content_hash(row)}
            try:
                write_json_atomic(self.path(row['root']), receipt)
            except OSError:
                # The native proof is usable even if this cache cannot be written.
                self.activity['write_failures'].append(row['root'])
