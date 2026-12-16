"""Replay archived x86 transfers and exercise exact-VA dispatch in a fixture."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

from fixtures import make_pe

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from audit_trace_edges import GRAPH_FILES, select_records
from compile_trace_profile import file_sha256, write_json_atomic
import diff_unicorn as diff


TARGET_MARKER = b'\x46\xc3'  # Synthetic target body: inc esi; ret.
CODE_PAGE = 0x1000
TARGET_OPERATIONS = {
    'add', 'call', 'cmp', 'fld', 'fldz', 'jmp', 'lea', 'mov', 'movss', 'movzx',
    'push', 'ret', 'sub', 'test', 'xor', 'xorps',
}


def absolute_pointer_slot(instruction, x86) -> int | None:
    operand = instruction.operands[0]
    if (operand.type == x86.X86_OP_MEM and operand.size == 4 and instruction.addr_size == 4
            and not (operand.mem.base or operand.mem.index or operand.mem.segment)):
        return operand.mem.disp & 0xffffffff
    return None


def operand_context(instruction, target: int, capstone_x86, *,
                    image=None) -> tuple[list[int], list[tuple[int, bytes]]]:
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
    elif image is not None and (address := absolute_pointer_slot(instruction, capstone_x86)) is not None:
        base, size, _, permissions = image
        offset = address - base
        if not 0 <= offset <= size - 4 or any(
                not permissions[page] & diff.UC_PROT_READ or permissions[page] & diff.UC_PROT_EXEC
                for page in range(offset // CODE_PAGE, (offset + 3) // CODE_PAGE + 1)):
            raise ValueError('absolute branch pointer must lie in readable non-executable image memory')
        stack.append((address, struct.pack('<I', target)))
    else:
        raise ValueError('expected an indirect register, flat ESP-relative operand, or mapped absolute pointer')
    return reg, stack


def target_context(source, target, reg: list[int], memory: list[tuple[int, bytes]],
                   base: int, mapped: bytes, capstone, x86) -> int:
    if target.mnemonic not in TARGET_OPERATIONS:
        raise ValueError('first target instruction needs an unsupported replay context')
    esp = reg[4]
    memory[0] = (esp - 8, b'\xa5' * 16)
    return_pc = source.address + source.size
    if target.mnemonic == 'ret':
        if source.mnemonic == 'jmp':
            memory.append((esp, struct.pack('<I', return_pc)))
        return return_pc
    if target.mnemonic in ('call', 'jmp'):
        op = target.operands[0]
        if op.type != x86.X86_OP_IMM or target.bytes[0] not in (0xe8, 0xe9, 0xeb):
            raise ValueError('first target transfer needs a direct relative destination')
        destination = op.imm & 0xffffffff
        if destination in (source.address, target.address):
            raise ValueError('first target transfer destination overlaps a replay entry')
        return destination
    if target.mnemonic == 'lea':
        return target.address + target.size
    bound = source.operands[0]
    source_reg = bound.reg if bound.type == x86.X86_OP_REG else None
    for operand in target.operands:
        if operand.type != x86.X86_OP_MEM:
            continue
        addr = operand.mem
        if target.addr_size != 4 or addr.index or addr.segment or not 1 <= operand.size <= 8:
            raise ValueError('target memory operand needs a different addressing context')
        data = bytes.fromhex('0000803f7f55aacc')[:operand.size]
        if addr.base == x86.X86_REG_ESP:
            address = esp + addr.disp - (4 if source.mnemonic == 'call' else 0)
            if not diff.STACK_BASE <= address <= diff.STACK_BASE + diff.STACK_SIZE - operand.size:
                raise ValueError('target stack operand lies outside the replay stack')
            for start, contents in memory[1:]:
                if address < start + len(contents) and start < address + operand.size:
                    raise ValueError('target stack input overlaps the branch operand')
        elif addr.base:
            name = target.reg_name(addr.base)
            if name not in diff.GPR_NAMES or addr.base == source_reg:
                raise ValueError('target memory base is unavailable after binding the branch operand')
            address = diff.SCRATCH_BASE + 0x100
            reg[diff.GPR_NAMES.index(name)] = (address - addr.disp) & 0xffffffff
        else:
            address = addr.disp & 0xffffffff
            offset = address - base
            if operand.access & capstone.CS_AC_WRITE or not 0 <= offset <= len(mapped) - operand.size:
                raise ValueError('target uses an unsupported absolute memory operand')
            binding = next(((start, raw) for start, raw in memory[1:]
                            if address < start + len(raw) and start < address + operand.size), None)
            if binding:
                start, raw = binding
                if start <= address and address + operand.size <= start + len(raw):
                    continue  # The target reads the already bound pointer bytes.
                raise ValueError('target only partially overlaps a supplied absolute input')
            data = mapped[offset:offset+operand.size]
        memory.append((address, data))
    return target.address + target.size


def allocate_slots(rows: list[dict]) -> tuple[dict[int, bytes], set[int]]:
    slots: dict[int, bytes] = {}
    conflicts: set[int] = set()
    occupied: dict[int, int] = {}
    for row in rows:
        source, target = row['source_va'], row['target_va']
        target_body = bytes.fromhex(row['target_bytes']) + b'\xc3' if 'target_bytes' in row else TARGET_MARKER
        for start, body in ((source, bytes.fromhex(row['bytes']) + b'\xc3'), (target, target_body)):
            if start in slots and slots[start] != body:
                conflicts.add(start)
            slots[start] = body
            for address in range(start, start + len(body)):
                previous = occupied.setdefault(address, start)
                if previous != start:
                    conflicts.update((previous, start))
    return slots, conflicts


def replay_key(row: dict) -> tuple[int, int, str]:
    return row['source_va'], row['target_va'], row['kind']


def reusable_receipts(receipts, pins, image_hash, original_target):
    covered = {}
    reviewed = []
    for receipt_path, pinned_sha in receipts:
        path = Path(receipt_path)
        raw = path.read_bytes()
        digest = sha256(raw).hexdigest()
        if digest != pinned_sha:
            raise ValueError(f'replay receipt SHA-256 mismatch: {path}')
        receipt = json.loads(raw)
        if (not isinstance(receipt, dict) or receipt.get('schema') != 'win2win.trace-dispatch-replay.v1'
                or receipt.get('graph_sha256') != pins or receipt.get('image_sha256') != image_hash):
            raise ValueError(f'replay receipt does not match the pinned graph and image: {path}')
        plan_raw = (path.parent / 'plan.json').read_bytes()
        if sha256(plan_raw).hexdigest() != receipt.get('plan_sha256'):
            raise ValueError(f'replay receipt plan SHA-256 mismatch: {path}')
        plan = json.loads(plan_raw)
        stage = receipt.get('target_code', 'synthetic_marker')
        if (stage not in ('original_first_instruction', 'synthetic_marker')
                or stage != plan.get('target_code', 'synthetic_marker')
                or any(receipt.get(key) != value for key, value in plan.items() if key != 'pairs')):
            raise ValueError(f'replay receipt metadata disagrees with its plan: {path}')
        artifacts = [('translated.json', 'translated_sha256'), ('dispatch-fixture.exe', 'fixture_sha256'),
                     ('vectors.diff', 'spec_sha256'), ('oracle.json', 'oracle_sha256')]
        if 'reuse_sha256' in plan:
            artifacts.append(('reuse.json', 'reuse_sha256'))
        for name, field in artifacts:
            if file_sha256(path.parent / name) != receipt.get(field):
                raise ValueError(f'replay receipt has a missing or changed artifact: {name}')
        matched = set()
        outcomes = {'verification_status', 'transfer', 'target_dispatch'}
        for planned, row in zip(plan['pairs'], receipt['pairs'], strict=True):
            if planned != {key: value for key, value in row.items() if key not in outcomes}:
                raise ValueError(f'replay receipt pair disagrees with its plan: {path}')
            if (type(planned.get('vector')) is int and row.get('verification_status') == 'matched'
                    and row.get('transfer') == [] and row.get('target_dispatch') == []):
                matched.add(replay_key(row))
        if len(matched) != receipt['matched_pairs']:
            raise ValueError(f'replay receipt has inconsistent matched pair counts: {path}')
        eligible = not original_target or stage == 'original_first_instruction'
        reviewed.append({'receipt_sha256': digest, 'runner_sha256': receipt['runner_sha256'],
                         'target_code': stage, 'eligible': eligible,
                         'matched_pairs': len(matched)})
        if eligible:
            for key in matched:
                covered.setdefault(key, digest)
    return covered, reviewed


def prepare(image: Path, graph: Path, audit: Path, out: Path, original_target: bool = False, *,
            reuse_receipts=()) -> tuple[int, int]:
    evidence = json.loads(audit.read_bytes())
    pins = {name: file_sha256(graph / name) for name in GRAPH_FILES}
    if evidence.get('schema') != 'win2win.trace-edge-audit.v1' or evidence.get('graph_sha256') != pins:
        raise ValueError('edge audit does not match the six pinned graph files')
    manifest = json.loads((graph / 'graph-manifest.json').read_bytes())
    image_hash = file_sha256(image)
    mapped_image = diff.parse_pe32_mapped(image)
    base, size, mapped, permissions = mapped_image
    primary = manifest['images'][0]
    if (image_hash, base, size) != (primary['sha256'], primary['base'], primary['size']):
        raise ValueError('image does not match the pinned primary PE32 image')
    rows = [dict(row) for row in evidence['edges'] if row['status'] == 'unrecorded_transfer']
    target_code = 'original_first_instruction' if original_target else 'synthetic_marker'
    reuse = None
    if reuse_receipts:
        covered, reviewed = reusable_receipts(reuse_receipts, pins, image_hash, original_target)
        reused = []
        pending = []
        for row in rows:
            digest = covered.get(replay_key(row)) if row['image_sha256'] == image_hash else None
            if digest is not None:
                reused.append(dict(row, receipt_sha256=digest))
            else:
                pending.append(row)
        rows = pending
        reuse = {'schema': 'win2win.trace-dispatch-reuse.v1', 'image_sha256': image_hash,
                 'graph_sha256': pins, 'audit_sha256': file_sha256(audit),
                 'target_code': target_code, 'receipts': reviewed, 'reused_pairs': reused, 'pending_pairs': len(rows)}
        out.mkdir(parents=True, exist_ok=False)
        write_json_atomic(out / 'reuse.json', reuse)
        if not rows:
            return 0, 0
    if diff.Uc is None:
        raise ValueError('Unicorn is required to replay archived transfers')
    try:
        import capstone
        from capstone import x86_const as capstone_x86
    except ImportError as error:
        raise ValueError('Capstone is required to decode archived transfer operands') from error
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
            reg, stack = operand_context(ins, target, capstone_x86, image=mapped_image)
            if (slot := absolute_pointer_slot(ins, capstone_x86)) is not None:
                row['source_pointer_slot'] = slot
            if original_target:
                target_ins = next(decoder.disasm(mapped[target-base:target-base+15], target, count=1), None)
                if target_ins is None:
                    raise ValueError('first target instruction could not be decoded')
                row.update(target_bytes=target_ins.bytes.hex(), target_mnemonic=target_ins.mnemonic,
                           target_operand=target_ins.op_str)
                row['target_stop'] = target_context(ins, target_ins, reg, stack, base, mapped,
                                                   capstone, capstone_x86)
            row.update(bytes=ins.bytes.hex(), operand=ins.op_str, registers=reg,
                       memory=[(address, data.hex()) for address, data in stack])
        except ValueError as error:
            row['skipped'] = str(error)
    transfer_rows = [row for row in rows
                     if row.get('target_mnemonic') in ('call', 'jmp') and 'skipped' not in row]
    if transfer_rows:
        destinations = {row['target_stop'] for row in transfer_rows}
        pinned_stops = {pc for pc, in select_records(graph / 'pcs.u32le', struct.Struct('<I'), destinations)}
        for row in transfer_rows:
            if row['target_stop'] not in pinned_stops:
                row['skipped'] = 'first target transfer destination lacks a pinned instruction boundary'
    _, conflicts = allocate_slots([row for row in rows if 'skipped' not in row])
    for row in rows:
        if row['source_va'] in conflicts or row['target_va'] in conflicts:
            row['skipped'] = 'fixture instruction ranges overlap at the observed addresses'
    slots, _ = allocate_slots([row for row in rows if 'skipped' not in row])
    if reuse is None:
        out.mkdir(parents=True, exist_ok=False)
    if not slots:
        write_json_atomic(out / 'plan.json', {'image_sha256': image_hash, 'graph_sha256': pins, 'pairs': rows})
        raise ValueError('no supported transfer contexts, see plan.json')

    text = bytearray(b'\xcc' * (max(va+len(body) for va, body in slots.items()) - base - CODE_PAGE))
    text[0] = 0xc3
    for va, body in slots.items():
        offset = va - base - CODE_PAGE
        text[offset:offset+len(body)] = body
    fixture = out / 'dispatch-fixture.exe'
    fixture.write_bytes(make_pe(text, base=base))
    (out / 'seeds.txt').write_text(''.join(f'{va:#x}\n' for va in sorted(slots)), encoding='ascii')
    original = diff.UnicornOracle([mapped_image])
    fixture_image = diff.parse_pe32_mapped(fixture)
    extra_pages = {
        page for row in rows if 'skipped' not in row and 'source_pointer_slot' in row
        and row['source_pointer_slot'] >= base + fixture_image[1]
        for page in range(row['source_pointer_slot'] & ~(CODE_PAGE - 1),
                          ((row['source_pointer_slot'] + 3) & ~(CODE_PAGE - 1)) + CODE_PAGE,
                          CODE_PAGE)
    }
    extra_images = [(page, CODE_PAGE, bytes(CODE_PAGE), [diff.UC_PROT_READ | diff.UC_PROT_WRITE])
                    for page in sorted(extra_pages)]
    dispatch_oracle = original if original_target else diff.UnicornOracle([fixture_image, *extra_images])
    vectors, expected = [], []
    rng = random.Random(0)
    for row in rows:
        if 'skipped' in row:
            continue
        target = row['target_va']
        vector = diff.build_vector(rng, row['source_va'], 1, False)
        memory = [(address, bytes.fromhex(data)) for address, data in row['memory']]
        if any(address < base + fixture_image[1] and address + len(data) > base for address, data in memory):
            row['skipped'] = 'replay input would overwrite the synthetic image'
            continue
        vector.update(regs=row['registers'], sentinel=target,
                      mem=memory, dumps=[(address, len(data)) for address, data in memory])
        dispatch = dict(vector, budget=2, sentinel=row.get('target_stop', target+1))
        try:
            outcomes = [original.run_vector(vector), dispatch_oracle.run_vector(dispatch)]
        finally:
            if (slot := row.get('source_pointer_slot')) is not None:
                original.mu.mem_write(slot, mapped[slot-base:slot-base+4])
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
    plan = {
        'schema': 'win2win.trace-dispatch-replay.v1', 'image_sha256': image_hash,
        'graph_sha256': pins, 'audit_sha256': file_sha256(audit), 'pairs': rows,
        'target_code': target_code,
        'fixture_sha256': file_sha256(fixture), 'spec_sha256': file_sha256(spec),
        'oracle_sha256': file_sha256(oracle),
    }
    if reuse is not None:
        plan['reuse_sha256'] = file_sha256(out / 'reuse.json')
        plan['reused_pair_count'] = len(reuse['reused_pairs'])
    write_json_atomic(out / 'plan.json', plan)
    return len(vectors)//2, len(rows)


def verify(out: Path, runner: Path) -> tuple[int, int]:
    plan_path = out / 'plan.json'
    plan_raw = plan_path.read_bytes()
    plan_sha = sha256(plan_raw).hexdigest()
    plan = json.loads(plan_raw)
    if not isinstance(plan, dict) or plan.get('schema') != 'win2win.trace-dispatch-replay.v1':
        raise ValueError('unsupported replay plan schema')
    fixture, spec, oracle = [out / name for name in ('dispatch-fixture.exe', 'vectors.diff', 'oracle.json')]
    runner = runner.resolve(strict=True)
    runner_sha = file_sha256(runner)
    prepared = [(fixture, plan['fixture_sha256']), (spec, plan['spec_sha256']),
                (oracle, plan['oracle_sha256'])]
    if 'reuse_sha256' in plan:
        prepared.append((out / 'reuse.json', plan['reuse_sha256']))
    inputs = [*prepared, (plan_path, plan_sha), (runner, runner_sha)]
    for path, expected_sha in prepared:
        if file_sha256(path) != expected_sha:
            raise ValueError(f'{path.name} changed after preparing the replay')

    expected = json.loads(oracle.read_bytes())['cases']
    entries = []
    for index, row in enumerate(plan['pairs']):
        if 'skipped' in row:
            if not row['skipped'] or 'vector' in row:
                raise ValueError(f'invalid skipped pair at index {index}')
        else:
            if type(row.get('vector')) is not int or row['vector'] != len(entries):
                raise ValueError(f'invalid vector offset for pair {index}')
            entries.extend([row['source_va']] * 2)
    if len(entries) != len(expected):
        raise ValueError('replay plan and x86 oracle have different case counts')

    # A runner must produce a fresh receipt for this invocation.
    with tempfile.TemporaryDirectory(prefix='replay-', dir=out) as staging:
        actual = Path(staging) / 'translated.json'
        command = [str(runner), str(fixture.resolve()), '--diff-function',
                   str(spec.resolve()), str(actual.resolve()), '--root', str(out.resolve())]
        subprocess.run(command, check=True, timeout=180)
        receipt = actual.read_bytes()
        result = json.loads(receipt)
        if not isinstance(result, dict) or result.get('schema') != 'win2win.diff-results.v1':
            raise ValueError('unexpected replay runner receipt schema')
        translated = result['cases']
        if not isinstance(translated, list) or len(translated) != len(entries):
            raise ValueError('runner returned the wrong number of cases')
        for index, (entry, case) in enumerate(zip(entries, translated)):
            if (not isinstance(case, dict) or case.get('entry') != entry
                    or type(case.get('ok')) is not bool):
                raise ValueError(f'runner case {index} does not identify the requested replay')
        for path, expected_sha in inputs:
            if file_sha256(path) != expected_sha:
                raise ValueError(f'{path.name} changed while verifying the replay')
        actual.replace(out / 'translated.json')

    passed = transfer_passed = dispatch_passed = 0
    skipped = mismatched = 0
    for row in plan['pairs']:
        if 'vector' not in row:
            row['verification_status'] = 'skipped'
            skipped += 1
            continue
        start = row['vector']
        for offset, phase in enumerate(('transfer', 'target_dispatch')):
            case = translated[start+offset]
            differences = diff.compare_states(expected[start+offset], case)
            expected_mask = diff.STATUS_FLAGS_MASK
            if offset and row.get('target_mnemonic') in ('test', 'xor'):
                expected_mask &= ~0x10  # AF is undefined after these logical instructions.
            if case.get('defined_flags', 0) & diff.STATUS_FLAGS_MASK != expected_mask:
                differences.append(f'expected defined status flags {expected_mask:#x}')
            for observation in diff.compare_fp_status(expected[start+offset], case):
                differences.append(f"floating-point status differs: {observation['field']}")
            if case.get('executed_instructions') != offset+1:
                differences.append(f'expected {offset+1} retired instructions')
            row[phase] = differences
        matched = not row['transfer'] and not row['target_dispatch']
        row['verification_status'] = 'matched' if matched else 'mismatch'
        passed += matched
        mismatched += not matched
        transfer_passed += not row['transfer']
        dispatch_passed += not row['target_dispatch']
    write_json_atomic(out / 'verification.json',
                      dict(plan, matched_pairs=passed, total_pairs=len(plan['pairs']),
                           matched_transfers=transfer_passed, matched_target_dispatch=dispatch_passed,
                           skipped_pairs=skipped, mismatched_pairs=mismatched, plan_sha256=plan_sha,
                           translated_sha256=sha256(receipt).hexdigest(), runner_sha256=runner_sha,
                           command=command))
    return passed, len(plan['pairs'])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    for mode, paths in [('prepare', ('image', 'graph', 'audit', 'out')), ('verify', ('out', 'runner'))]:
        sub = modes.add_parser(mode)
        for name in paths:
            sub.add_argument(f'--{name}', required=True, type=Path)
        if mode == 'prepare':
            sub.add_argument('--original-target', action='store_true')
            sub.add_argument('--reuse-receipt', nargs=2, metavar=('PATH', 'SHA256'), action='append',
                             help='Reuse matching pairs from a SHA-256-pinned verification receipt')
    args = parser.parse_args()
    try:
        if args.mode == 'prepare':
            matched, total = prepare(args.image, args.graph, args.audit, args.out, args.original_target,
                                     reuse_receipts=args.reuse_receipt)
            if args.reuse_receipt:
                reuse = json.loads((args.out / 'reuse.json').read_bytes())
                print(f"reuse: {len(reuse['reused_pairs'])} pairs; {reuse['pending_pairs']} pending")
        else:
            matched, total = verify(args.out, args.runner)
    except (OSError, ValueError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
        print(f'replay_trace_dispatch: {error}', file=sys.stderr)
        return 1
    print(f'{args.mode}: {matched}/{total} pairs')
    return 0 if matched == total else 3


if __name__ == '__main__':
    raise SystemExit(main())
