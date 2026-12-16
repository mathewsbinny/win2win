"""Replay archived x86 transfers and exercise exact-VA dispatch in a fixture."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

from fixtures import make_pe

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from audit_trace_edges import GRAPH_FILES, select_records
from compile_trace_profile import file_sha256, write_json_atomic
import diff_unicorn as diff


TARGET_MARKER = b'\x46\xc3'  # Synthetic target body: inc esi; ret.
CODE_PAGE = 0x1000


def operand_context(instruction, target: int, capstone_x86) -> tuple[list[int], list[tuple[int, bytes]]]:
    reg = [0x10203040 + i * 0x100 for i in range(8)]
    reg[4] = diff.STACK_INIT_ESP
    stack = [(reg[4] - 4, b'\xa5' * 8)]
    op = instruction.operands[0]
    if op.type == capstone_x86.X86_OP_REG:
        operand = instruction.reg_name(op.reg)
        if operand == 'esp' or operand not in diff.GPR_NAMES:
            raise ValueError('indirect register needs an unsupported stack context')
        reg[diff.GPR_NAMES.index(operand)] = target
    elif (op.type == capstone_x86.X86_OP_MEM and op.mem.base == capstone_x86.X86_REG_ESP
          and op.mem.index == 0 and op.mem.segment == 0 and instruction.addr_size == 4):
        address = reg[4] + op.mem.disp
        if not diff.STACK_BASE <= address <= diff.STACK_BASE + diff.STACK_SIZE - 4:
            raise ValueError('indirect operand lies outside the replay stack arena')
        stack.append((address, struct.pack('<I', target)))
    else:
        raise ValueError('expected an indirect register or a flat ESP-relative operand')
    return reg, stack


def allocate_slots(rows: list[dict]) -> tuple[dict[int, bytes], set[int]]:
    slots: dict[int, bytes] = {}
    conflicts: set[int] = set()
    occupied: dict[int, int] = {}
    for row in rows:
        source, target = row['source_va'], row['target_va']
        for start, body in ((source, bytes.fromhex(row['bytes']) + b'\xc3'), (target, TARGET_MARKER)):
            if start in slots and slots[start] != body:
                conflicts.add(start)
            slots[start] = body
            for address in range(start, start + len(body)):
                previous = occupied.setdefault(address, start)
                if previous != start:
                    conflicts.update((previous, start))
    return slots, conflicts


def prepare(image: Path, graph: Path, audit: Path, out: Path) -> tuple[int, int]:
    if diff.Uc is None:
        raise ValueError('Unicorn is required to replay archived transfers')
    try:
        import capstone
        from capstone import x86_const as capstone_x86
    except ImportError as error:
        raise ValueError('Capstone is required to decode archived transfer operands') from error
    evidence = json.loads(audit.read_bytes())
    pins = {name: file_sha256(graph / name) for name in GRAPH_FILES}
    if evidence.get('schema') != 'win2win.trace-edge-audit.v1' or evidence.get('graph_sha256') != pins:
        raise ValueError('edge audit does not match the six pinned graph files')
    manifest = json.loads((graph / 'graph-manifest.json').read_bytes())
    image_hash = file_sha256(image)
    base, size, mapped, permissions = diff.parse_pe32_mapped(image)
    primary = manifest['images'][0]
    if (image_hash, base, size) != (primary['sha256'], primary['base'], primary['size']):
        raise ValueError('image does not match the pinned primary PE32 image')
    rows = [dict(row) for row in evidence['edges'] if row['status'] == 'unrecorded_transfer']
    requested = {row[k] for row in rows for k in ('source_va', 'target_va')}
    indexed = {pc for pc, in select_records(graph / 'pcs.u32le', struct.Struct('<I'), requested)}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    decoder.detail = True
    for row in rows:
        source, target = row['source_va'], row['target_va']
        try:
            if row['image_sha256'] != image_hash:
                raise ValueError('pair is outside the supplied primary image')
            for va in (source, target):
                if (va not in indexed or not base+CODE_PAGE <= va < base+size or
                        not permissions[(va-base)//CODE_PAGE] & diff.UC_PROT_EXEC):
                    raise ValueError('source or target is not an indexed executable boundary')
            if source == target:
                raise ValueError('source equals the one-instruction stop address')
            ins = next(decoder.disasm(mapped[source-base:source-base+15], source, count=1), None)
            mnemonic = {'indirect-call': 'call', 'indirect-jump': 'jmp'}[row['kind']]
            if ins is None or ins.mnemonic != mnemonic or len(ins.operands) != 1 or ins.operands[0].size != 4:
                raise ValueError('source does not decode as the recorded 32-bit near transfer')
            reg, stack = operand_context(ins, target, capstone_x86)
            row.update(bytes=ins.bytes.hex(), operand=ins.op_str, registers=reg,
                       memory=[(address, data.hex()) for address, data in stack])
        except ValueError as error:
            row['skipped'] = str(error)
    _, conflicts = allocate_slots([row for row in rows if 'skipped' not in row])
    for row in rows:
        if row['source_va'] in conflicts or row['target_va'] in conflicts:
            row['skipped'] = 'fixture instruction ranges overlap at the observed addresses'
    slots, _ = allocate_slots([row for row in rows if 'skipped' not in row])
    if not slots:
        out.mkdir(parents=True, exist_ok=False)
        write_json_atomic(out / 'plan.json', {'image_sha256': image_hash, 'graph_sha256': pins, 'pairs': rows})
        raise ValueError('no supported transfer contexts, see plan.json')

    out.mkdir(parents=True, exist_ok=False)
    text = bytearray(b'\xcc' * (max(va+len(body) for va, body in slots.items()) - base - CODE_PAGE))
    text[0] = 0xc3
    for va, body in slots.items():
        offset = va - base - CODE_PAGE
        text[offset:offset+len(body)] = body
    fixture = out / 'dispatch-fixture.exe'
    fixture.write_bytes(make_pe(text, base=base))
    (out / 'seeds.txt').write_text(''.join(f'{va:#x}\n' for va in sorted(slots)), encoding='ascii')
    original = diff.UnicornOracle([(base, size, mapped, permissions)])
    synthetic = diff.UnicornOracle([diff.parse_pe32_mapped(fixture)])
    vectors, expected = [], []
    rng = random.Random(0)
    for row in rows:
        if 'skipped' in row:
            continue
        target = row['target_va']
        vector = diff.build_vector(rng, row['source_va'], 1, False)
        memory = [(address, bytes.fromhex(data)) for address, data in row['memory']]
        vector.update(regs=row['registers'], sentinel=target,
                      mem=memory, dumps=[(address, len(data)) for address, data in memory])
        dispatch = dict(vector, budget=2, sentinel=target+1)
        outcomes = [original.run_vector(vector), synthetic.run_vector(dispatch)]
        if not all(observation['ok'] for observation in outcomes):
            row['skipped'] = 'x86 oracle did not reach the expected stop address'
            row['oracle_errors'] = outcomes
            continue
        row['vector'] = len(vectors)
        vectors.extend((vector, dispatch))
        expected.extend(outcomes)
    spec = out / 'vectors.diff'
    diff.write_diff_spec(spec, vectors)
    oracle = out / 'oracle.json'
    write_json_atomic(oracle, {'cases': expected})
    write_json_atomic(out / 'plan.json', {
        'schema': 'win2win.trace-dispatch-replay.v1', 'image_sha256': image_hash,
        'graph_sha256': pins, 'audit_sha256': file_sha256(audit), 'pairs': rows,
        'fixture_sha256': file_sha256(fixture), 'spec_sha256': file_sha256(spec),
        'oracle_sha256': file_sha256(oracle),
    })
    return len(vectors)//2, len(rows)


def verify(out: Path, runner: Path) -> tuple[int, int]:
    plan = json.loads((out / 'plan.json').read_bytes())
    if plan.get('schema') != 'win2win.trace-dispatch-replay.v1':
        raise ValueError('unsupported replay plan schema')
    fixture, spec, oracle = [out / name for name in ('dispatch-fixture.exe', 'vectors.diff', 'oracle.json')]
    for label, path in [('fixture', fixture), ('spec', spec), ('oracle', oracle)]:
        if file_sha256(path) != plan[label+'_sha256']:
            raise ValueError(f'{label} changed after preparing the replay')
    actual = out / 'translated.json'
    command = [str(runner.resolve(strict=True)), str(fixture.resolve()), '--diff-function',
               str(spec.resolve()), str(actual.resolve()), '--root', str(out.resolve())]
    subprocess.run(command, check=True, timeout=180)
    translated = json.loads(actual.read_bytes())['cases']
    expected = json.loads(oracle.read_bytes())['cases']
    if len(translated) != len(expected):
        raise ValueError('runner returned the wrong number of cases')
    passed = transfer_passed = dispatch_passed = 0
    for row in plan['pairs']:
        if 'vector' not in row:
            continue
        start = row['vector']
        for offset, phase in enumerate(('transfer', 'target_dispatch')):
            case = translated[start+offset]
            differences = diff.compare_states(expected[start+offset], case)
            if case.get('defined_flags', 0) & diff.STATUS_FLAGS_MASK != diff.STATUS_FLAGS_MASK:
                differences.append('expected all six status flags to remain defined')
            if case.get('executed_instructions') != offset+1:
                differences.append(f'expected {offset+1} retired instructions')
            row[phase] = differences
        passed += not row['transfer'] and not row['target_dispatch']
        transfer_passed += not row['transfer']
        dispatch_passed += not row['target_dispatch']
    write_json_atomic(out / 'verification.json',
                      dict(plan, matched_pairs=passed, total_pairs=len(plan['pairs']),
                           matched_transfers=transfer_passed, matched_target_dispatch=dispatch_passed,
                           runner_sha256=file_sha256(runner), command=command))
    return passed, len(plan['pairs'])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    for mode, paths in [('prepare', ('image', 'graph', 'audit', 'out')), ('verify', ('out', 'runner'))]:
        sub = modes.add_parser(mode)
        for name in paths:
            sub.add_argument(f'--{name}', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.mode == 'prepare':
            matched, total = prepare(args.image, args.graph, args.audit, args.out)
        else:
            matched, total = verify(args.out, args.runner)
    except (OSError, ValueError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
        print(f'replay_trace_dispatch: {error}', file=sys.stderr)
        return 1
    print(f'{args.mode}: {matched}/{total} pairs')
    return 0 if matched == total else 3


if __name__ == '__main__':
    raise SystemExit(main())
