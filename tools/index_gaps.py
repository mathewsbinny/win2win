"""Aggregate Win2Win import, coverage, and trace/runtime reports into a blocker index."""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys


PROFILE_SCHEMAS = {'win2win.runtime-profile.v1', 'winrecomp.runtime-profile.v1'}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def load_profile_seeds(path: Path, executable: Path) -> list[int]:
    profile = json.loads(path.read_text(encoding='utf-8'))
    if profile.get('schema') not in PROFILE_SCHEMAS:
        raise ValueError('unknown runtime profile schema')
    if profile.get('sha256') != file_sha256(executable):
        raise ValueError('profile/input SHA-256 mismatch; no addresses applied')
    seeds = profile.get('seeds')
    if not isinstance(seeds, list) or any(type(s) is not int or not 0 <= s <= 0xffffffff for s in seeds):
        raise ValueError('profile seeds must be uint32 addresses')
    return sorted(set(seeds))


def run_win2win_json(command: list[str], allowed_codes: tuple[int, ...] = (0,)) -> dict:
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode not in allowed_codes:
        detail = result.stderr.strip() or result.stdout.strip() or f'exit {result.returncode}'
        raise RuntimeError(f"{' '.join(command)} failed: {detail}")
    return json.loads(result.stdout)


def collect_missing_imports(report: dict, target_label: str) -> list[dict]:
    if report.get('schema') != 'win2win.imports.v1':
        raise ValueError('unknown imports report schema')
    rows: list[dict] = []

    def scan(entries: list[dict], source_image: str, kind: str) -> None:
        for entry in entries:
            if entry.get('support') != 'missing':
                continue
            rows.append({
                'dll': str(entry.get('dll', '')),
                'symbol': str(entry.get('symbol', '')),
                'kind': kind,
                'target': target_label,
                'image': source_image,
            })

    scan(report.get('imports', []), target_label, 'import')
    scan(report.get('delay_imports', []), target_label, 'delay_import')
    for module in report.get('modules', []):
        mod_name = str(module.get('name', 'module'))
        scan(module.get('imports', []), mod_name, 'import')
        scan(module.get('delay_imports', []), mod_name, 'delay_import')
    return rows


def collect_unsupported_forms(report: dict, target_label: str) -> tuple[dict, list[dict]]:
    if report.get('schema') != 'win2win.coverage.v1':
        raise ValueError('unknown coverage report schema')
    admitted = int(report.get('admitted_instructions', 0))
    supported = int(report.get('supported_instruction_forms', 0))
    summary = {
        'admitted_instructions': admitted,
        'supported_instructions': supported,
        'unsupported_instructions': max(0, admitted - supported),
        'budget_exhausted': bool(report.get('budget_exhausted', False)),
    }
    forms: list[dict] = []
    for entry in report.get('unsupported_forms', []):
        sites = []
        for site in (entry.get('sites') or [])[:3]:
            sites.append({
                'address': int(site.get('address', 0)),
                'text': str(site.get('text', '')),
                'bytes': str(site.get('bytes', '')),
            })
        forms.append({
            'form': str(entry.get('form', '')),
            'reason': str(entry.get('reason', '')),
            'count': int(entry.get('count', 0)),
            'target': target_label,
            'sites': sites,
        })
    return summary, forms


def collect_dynamic_lookups_from_trace(trace: dict, label: str) -> list[dict]:
    if trace.get('schema') != 'win2win.local-trace.v1':
        raise ValueError('unknown local trace schema')
    rows: list[dict] = []
    for entry in trace.get('export_lookups', []):
        rows.append({
            'dll': str(entry.get('module', '')),
            'symbol': str(entry.get('symbol', '')),
            'resolver': str(entry.get('resolver', '')),
            'status': 'traced',
            'source': label,
        })
    return rows


def collect_dynamic_lookups_from_run_report(report: dict, label: str) -> list[dict]:
    process = report.get('process') or {}
    rows: list[dict] = []
    for entry in process.get('dynamic_lookups', []):
        status = str(entry.get('status', ''))
        if status == 'resolved':
            continue
        rows.append({
            'dll': str(entry.get('dll', '')),
            'symbol': str(entry.get('symbol', '')),
            'resolver': str(entry.get('resolver', 'GetProcAddress')),
            'status': status or 'missing',
            'source': label,
        })
    return rows


def build_gap_index(
    target_summaries: list[dict],
    raw_missing_imports: list[dict],
    raw_unsupported_forms: list[dict],
    raw_dynamic_lookups: list[dict],
) -> dict:
    import_agg: dict[tuple[str, str], dict] = {}
    for row in raw_missing_imports:
        key = (row['dll'].lower(), row['symbol'])
        bucket = import_agg.get(key)
        if bucket is None:
            bucket = {
                'dll': row['dll'],
                'symbol': row['symbol'],
                'kinds': set(),
                'targets': set(),
                'images': set(),
                'slots': 0,
            }
            import_agg[key] = bucket
        bucket['kinds'].add(row['kind'])
        bucket['targets'].add(row['target'])
        bucket['images'].add(row['image'])
        bucket['slots'] += 1

    missing_imports = []
    dll_counts: dict[str, int] = defaultdict(int)
    dll_display: dict[str, str] = {}
    for bucket in import_agg.values():
        dll_key = bucket['dll'].lower()
        dll_counts[dll_key] += 1
        dll_display.setdefault(dll_key, bucket['dll'])
        missing_imports.append({
            'dll': bucket['dll'],
            'symbol': bucket['symbol'],
            'kinds': sorted(bucket['kinds']),
            'targets': sorted(bucket['targets']),
            'images': sorted(bucket['images']),
            'slots': bucket['slots'],
        })
    missing_imports.sort(key=lambda r: (-len(r['targets']), -r['slots'], r['dll'].lower(), r['symbol']))

    by_dll = [
        {'dll': dll_display[key], 'missing_symbols': count}
        for key, count in sorted(dll_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    form_agg: dict[tuple[str, str], dict] = {}
    for row in raw_unsupported_forms:
        key = (row['form'], row['reason'])
        bucket = form_agg.get(key)
        if bucket is None:
            bucket = {
                'form': row['form'],
                'reason': row['reason'],
                'count': 0,
                'targets': set(),
                'sites': [],
            }
            form_agg[key] = bucket
        bucket['count'] += row['count']
        bucket['targets'].add(row['target'])
        for site in row['sites']:
            if len(bucket['sites']) < 3 and site not in bucket['sites']:
                bucket['sites'].append(site)

    unsupported_forms = [
        {
            'form': bucket['form'],
            'reason': bucket['reason'],
            'count': bucket['count'],
            'targets': sorted(bucket['targets']),
            'sites': bucket['sites'],
        }
        for bucket in form_agg.values()
    ]
    unsupported_forms.sort(key=lambda r: (-r['count'], -len(r['targets']), r['form'], r['reason']))

    lookup_agg: dict[tuple[str, str, str], dict] = {}
    for row in raw_dynamic_lookups:
        key = (row['dll'].lower(), row['symbol'], row['status'])
        bucket = lookup_agg.get(key)
        if bucket is None:
            bucket = {
                'dll': row['dll'],
                'symbol': row['symbol'],
                'resolvers': set(),
                'status': row['status'],
                'sources': set(),
            }
            lookup_agg[key] = bucket
        if row['resolver']:
            bucket['resolvers'].add(row['resolver'])
        bucket['sources'].add(row['source'])

    dynamic_lookups = [
        {
            'dll': bucket['dll'],
            'symbol': bucket['symbol'],
            'resolvers': sorted(bucket['resolvers']),
            'status': bucket['status'],
            'sources': sorted(bucket['sources']),
        }
        for bucket in lookup_agg.values()
    ]
    dynamic_lookups.sort(key=lambda r: (-len(r['sources']), r['dll'].lower(), r['symbol'], r['status']))

    return {
        'schema': 'win2win.gap-index.v1',
        'targets': target_summaries,
        'summary': {
            'target_count': len(target_summaries),
            'unique_missing_imports': len(missing_imports),
            'unique_unsupported_forms': len(unsupported_forms),
            'unique_dynamic_lookups': len(dynamic_lookups),
        },
        'by_dll': by_dll,
        'missing_imports': missing_imports,
        'unsupported_forms': unsupported_forms,
        'dynamic_lookups': dynamic_lookups,
    }


def render_markdown(index: dict) -> str:
    lines: list[str] = ['# Win2Win Blocker Index', '']
    summary = index['summary']
    lines.append(
        f"- **Targets analyzed:** {summary['target_count']}\n"
        f"- **Unique missing imports:** {summary['unique_missing_imports']}\n"
        f"- **Unique unsupported instruction forms:** {summary['unique_unsupported_forms']}\n"
        f"- **Dynamic lookups recorded:** {summary['unique_dynamic_lookups']}"
    )
    lines.append('')

    if index['targets']:
        lines.append('## Targets')
        lines.append('')
        lines.append('| Target | Missing Imports | Admitted Insns | Unsupported Insns | Budget Exhausted |')
        lines.append('|---|---:|---:|---:|---|')
        for target in index['targets']:
            lines.append(
                f"| `{target['name']}` | {target.get('missing_imports', 0)} | "
                f"{target.get('admitted_instructions', 0)} | "
                f"{target.get('unsupported_instructions', 0)} | "
                f"{'yes' if target.get('budget_exhausted') else 'no'} |"
            )
        lines.append('')

    lines.append('## Missing Imports by DLL')
    lines.append('')
    if not index['by_dll']:
        lines.append('_None._')
        lines.append('')
    else:
        lines.append('| DLL | Missing Symbols |')
        lines.append('|---|---:|')
        for row in index['by_dll']:
            lines.append(f"| `{row['dll']}` | {row['missing_symbols']} |")
        lines.append('')

        grouped: dict[str, list[dict]] = defaultdict(list)
        for row in index['missing_imports']:
            grouped[row['dll'].lower()].append(row)
        for dll_row in index['by_dll']:
            dll_name = dll_row['dll']
            lines.append(f"### `{dll_name}` ({dll_row['missing_symbols']})")
            for item in grouped[dll_name.lower()]:
                kinds = ', '.join(item['kinds'])
                targets = ', '.join(item['targets'])
                lines.append(f"- [ ] `{item['symbol']}` ({kinds}; slots={item['slots']}; targets: {targets})")
            lines.append('')

    lines.append('## Unsupported Instruction Forms')
    lines.append('')
    if not index['unsupported_forms']:
        lines.append('_None._')
        lines.append('')
    else:
        lines.append('| Form | Reason | Sites | Targets | Example |')
        lines.append('|---|---|---:|---|---|')
        for row in index['unsupported_forms']:
            example = ''
            if row['sites']:
                s = row['sites'][0]
                example = f"`0x{s['address']:08X}` `{s['text']}`"
            lines.append(
                f"| `{row['form']}` | {row['reason']} | {row['count']} | "
                f"{', '.join(row['targets'])} | {example} |"
            )
        lines.append('')

    lines.append('## Dynamic Export Lookups')
    lines.append('')
    if not index['dynamic_lookups']:
        lines.append('_None._')
        lines.append('')
    else:
        lines.append('| DLL | Symbol | Status | Resolvers | Sources |')
        lines.append('|---|---|---|---|---|')
        for row in index['dynamic_lookups']:
            lines.append(
                f"| `{row['dll']}` | `{row['symbol']}` | {row['status']} | "
                f"{', '.join(row['resolvers'])} | {', '.join(row['sources'])} |"
            )
        lines.append('')

    return '\n'.join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool', type=Path, help='Path to win2win CLI executable (required with --exe)')
    parser.add_argument('--exe', type=Path, action='append', default=[], help='Target PE32 executable (repeatable)')
    parser.add_argument('--module', type=Path, action='append', default=[], help='Helper PE32 DLL passed to win2win (repeatable)')
    parser.add_argument('--profile', type=Path, help='Optional SHA-bound runtime profile for --exe (single-exe mode)')
    parser.add_argument('--max-instructions', type=int, help='Instruction budget for win2win coverage')
    parser.add_argument('--discover-object-tables', action='store_true')
    parser.add_argument('--imports-json', type=Path, action='append', default=[], help='Existing win2win.imports.v1 JSON report')
    parser.add_argument('--coverage-json', type=Path, action='append', default=[], help='Existing win2win.coverage.v1 JSON report')
    parser.add_argument('--trace', type=Path, action='append', default=[], help='Optional win2win.local-trace.v1 JSON file')
    parser.add_argument('--run-report', type=Path, action='append', default=[], help='Optional Win2Win runner report JSON file')
    parser.add_argument('--out-json', type=Path, help='Write structured win2win.gap-index.v1 JSON')
    parser.add_argument('--out-md', type=Path, help='Write Markdown checklist')
    args = parser.parse_args()

    if not args.exe and not args.imports_json and not args.coverage_json and not args.trace and not args.run_report:
        parser.error('supply at least one of --exe, --imports-json, --coverage-json, --trace, or --run-report')
    if args.exe and not args.tool:
        parser.error('--tool is required when using --exe')
    if args.profile and len(args.exe) != 1:
        parser.error('--profile requires exactly one --exe')

    target_summaries: list[dict] = []
    raw_missing_imports: list[dict] = []
    raw_unsupported_forms: list[dict] = []
    raw_dynamic_lookups: list[dict] = []

    modules = [path.resolve(strict=True) for path in args.module]
    tool = args.tool.resolve(strict=True) if args.tool else None

    for exe_path in args.exe:
        exe = exe_path.resolve(strict=True)
        label = exe.name
        import_cmd = [str(tool), 'imports', str(exe)]
        for mod in modules:
            import_cmd += ['--module', str(mod)]
        imports_report = run_win2win_json(import_cmd)
        missing = collect_missing_imports(imports_report, label)
        raw_missing_imports.extend(missing)

        coverage_cmd = [str(tool), 'coverage', str(exe)]
        for mod in modules:
            coverage_cmd += ['--module', str(mod)]
        if args.max_instructions is not None:
            coverage_cmd += ['--max-instructions', str(args.max_instructions)]
        if args.discover_object_tables:
            coverage_cmd.append('--discover-object-tables')
        if args.profile:
            for seed in load_profile_seeds(args.profile.resolve(strict=True), exe):
                coverage_cmd += ['--seed', hex(seed)]
        coverage_report = run_win2win_json(coverage_cmd, allowed_codes=(0, 3))
        cov_summary, forms = collect_unsupported_forms(coverage_report, label)
        raw_unsupported_forms.extend(forms)

        target_summaries.append({
            'name': label,
            'sha256': imports_report.get('input_sha256', file_sha256(exe)),
            'missing_imports': len({(r['dll'].lower(), r['symbol']) for r in missing}),
            **cov_summary,
        })

    for path in args.imports_json:
        resolved = path.resolve(strict=True)
        report = json.loads(resolved.read_text(encoding='utf-8'))
        missing = collect_missing_imports(report, resolved.stem)
        raw_missing_imports.extend(missing)
        target_summaries.append({
            'name': resolved.stem,
            'sha256': report.get('input_sha256', ''),
            'missing_imports': len({(r['dll'].lower(), r['symbol']) for r in missing}),
        })

    for path in args.coverage_json:
        resolved = path.resolve(strict=True)
        report = json.loads(resolved.read_text(encoding='utf-8'))
        cov_summary, forms = collect_unsupported_forms(report, resolved.stem)
        raw_unsupported_forms.extend(forms)
        target_summaries.append({'name': resolved.stem, **cov_summary})

    for path in args.trace:
        resolved = path.resolve(strict=True)
        trace = json.loads(resolved.read_text(encoding='utf-8'))
        raw_dynamic_lookups.extend(collect_dynamic_lookups_from_trace(trace, resolved.name))

    for path in args.run_report:
        resolved = path.resolve(strict=True)
        report = json.loads(resolved.read_text(encoding='utf-8'))
        raw_dynamic_lookups.extend(collect_dynamic_lookups_from_run_report(report, resolved.name))

    index = build_gap_index(target_summaries, raw_missing_imports, raw_unsupported_forms, raw_dynamic_lookups)
    markdown = render_markdown(index)

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(index, indent=2) + '\n', encoding='utf-8')
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown + '\n', encoding='utf-8')
    if not args.out_json and not args.out_md:
        print(markdown)
    else:
        s = index['summary']
        print(
            f"gap-index: {s['target_count']} target(s), "
            f"{s['unique_missing_imports']} missing import(s), "
            f"{s['unique_unsupported_forms']} unsupported form(s), "
            f"{s['unique_dynamic_lookups']} dynamic lookup(s)"
        )
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f'index_gaps: {error}', file=sys.stderr)
        raise SystemExit(1)
