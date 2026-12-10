"""Compare bounded native and translated file-open and wait observations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from compile_trace_profile import digest, file_sha256, write_json_atomic
from scenario_ledger import read_object, read_run


FILE_OPENS = {'CreateFileA', 'CreateFileW', 'LoadLibraryA', 'LoadLibraryW'}
WAITS = {'WaitForSingleObject', 'WaitForSingleObjectEx',
         'WaitForMultipleObjects', 'WaitForMultipleObjectsEx'}
APIS = FILE_OPENS | WAITS


def relative_path(value):
    if not isinstance(value, str):
        return None
    value = value.replace('\\', '/').casefold()
    return value.removeprefix('<game>/').removeprefix('./')


def handle_class(value):
    if isinstance(value, str):
        return value if value in {'null', 'invalid-handle', 'handle'} else None
    if type(value) is not int:
        return None
    if value == 0:
        return 'null'
    if value == 0xffffffff:
        return 'invalid-handle'
    return 'handle'


def observation(row, native):
    api = row.get('api', '').split('!')[-1]
    if api not in APIS or row.get('write_suppressed'):
        return None
    if native:
        caller = row.get('caller', {}).get('preferred_va')
        if api in WAITS:
            request = {'timeout': row.get('timeout')}
            if 'MultipleObjects' in api:
                request.update(count=row.get('handle_count'), wait_all=row.get('wait_all'))
            if api.endswith('Ex'):
                request['alertable'] = row.get('alertable')
        else:
            request = {'path': relative_path(row.get('path'))}
        if api.startswith('CreateFile'):
            request.update((name, row.get(name)) for name in ('access', 'share', 'disposition'))
    else:
        caller = row.get('return')
        args = row.get('arguments', [])
        if api in WAITS:
            if 'SingleObject' in api:
                request = {'timeout': args[1]}
                if api.endswith('Ex'):
                    request['alertable'] = bool(args[2])
            else:
                request = {'count': args[0], 'wait_all': bool(args[2]), 'timeout': args[3]}
                if api.endswith('Ex'):
                    request['alertable'] = bool(args[4])
        else:
            request = {'path': relative_path(row.get('detail'))}
            if api.startswith('CreateFile'):
                request.update(access=args[1], share=args[2], disposition=args[4])
    result = row.get('result')
    return {'api': api, 'caller': caller, 'request': request,
            'sequence': row.get('seq' if native else 'sequence'),
            'result': handle_class(result) if api in FILE_OPENS else result,
            'last_error': row.get('last_error'),
            'complete': 'result' in row and (native or row.get('completed') is True)}


def compare_events(native, translated):
    """Compare an explicitly scoped stream until alignment or behavior differs."""
    compared = 0
    for left, right in zip(native, translated):
        if (left['caller'] is None or right['caller'] is None or not left['complete']
                or not right['complete'] or None in left['request'].values()
                or None in right['request'].values()):
            return {'state': 'incomplete_observation', 'compared': compared,
                    'original': left, 'translated': right}
        for key in ('api', 'caller', 'request'):
            if left[key] != right[key]:
                return {'state': 'alignment_unverified', 'field': key, 'compared': compared,
                        'original': left, 'translated': right}
        fields = ['result']
        if left['api'] in WAITS and left['result'] == right['result'] == 0xffffffff:
            fields.append('last_error')
        if left['api'] in FILE_OPENS and left['result'] == right['result'] and left['result'] != 'handle':
            fields.append('last_error')
        for key in fields:
            if left[key] is None or right[key] is None:
                return {'state': 'incomplete_observation', 'field': key, 'compared': compared,
                        'original': left, 'translated': right}
            if left[key] != right[key]:
                return {'state': 'behavior_mismatch', 'field': key, 'compared': compared,
                        'original': left, 'translated': right}
        compared += 1
    state = ('matched_observed_results' if compared and len(native) == len(translated)
             else 'unpaired_observations' if native or translated else 'no_observations')
    return {'state': state, 'compared': compared}


def bounded(rows, key, span, *, native):
    start, stop = span
    if type(start) is not int or type(stop) is not int or not 0 <= start <= stop:
        raise ValueError('each segment range must be an inclusive ordered sequence pair')
    selected = []
    for row in sorted((r for r in rows if type(r.get(key)) is int and start <= r[key] <= stop),
                      key=lambda r: r[key]):
        item = observation(row, native)
        if item is not None:
            selected.append(item)
    return selected


def run(original, translated, segment_file, native_module):
    with original.open(encoding='utf-8-sig') as stream:
        records = [json.loads(line) for line in stream if line.strip()]
    headers = [row for row in records if row.get('type') == 'run']
    if len(headers) != 1:
        raise ValueError('expected exactly one original trace run header')
    sha = digest(headers[0].get('sha256'), 'native trace image')
    _, process, _ = read_run(translated, sha, allow_legacy=True)
    native = [row for row in records if row.get('type') == 'api'
              and row.get('module', '').casefold() == native_module.casefold()]
    retained = process.get('traced_transfers', process.get('recent_transfers', []))
    segments = read_object(segment_file).get('segments')
    if not isinstance(segments, list) or not segments:
        raise ValueError('expected a nonempty segments array')
    comparisons = []
    for segment in segments:
        left = bounded(native, 'seq', segment['original'], native=True)
        right = bounded(retained, 'sequence', segment['translated'], native=False)
        comparisons.append({'segment': segment['name'], 'original_count': len(left),
                            'translated_count': len(right), **compare_events(left, right)})
    return {'schema': 'win2win.scenario-api-comparison.v1', 'image_sha256': sha,
            'original_sha256': file_sha256(original), 'translated_sha256': file_sha256(translated),
            'native_module': native_module, 'translated_trace_retained': 'traced_transfers' in process,
            'omitted_traced_transfers': process.get('omitted_traced_transfers'),
            'output_buffers': 'not_captured', 'callback_order': 'not_captured',
            'segments': comparisons}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', required=True, type=Path)
    parser.add_argument('--translated', required=True, type=Path)
    parser.add_argument('--segments', required=True, type=Path)
    parser.add_argument('--native-module', default='kernel32.dll')
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.out.resolve() in {p.resolve() for p in (args.original, args.translated, args.segments)}:
            raise ValueError('--out must not overwrite an input')
        write_json_atomic(args.out, run(args.original, args.translated, args.segments, args.native_module))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        print(f'compare_scenario_apis: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
