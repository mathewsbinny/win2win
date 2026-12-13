"""Check bounded PCRecomp entry suggestions against a pinned Win2Win PC map."""

import argparse
from array import array
from bisect import bisect_left
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys


def read_pinned_pcs(path, expected_sha256):
    data = path.read_bytes()
    if sha256(data).hexdigest() != expected_sha256.lower():
        raise ValueError("Win2Win PC map hash differs from its pin")
    pcs = array("I")
    pcs.frombytes(data)
    if sys.byteorder != "little":
        pcs.byteswap()
    if any(a >= b for a, b in zip(pcs, memoryview(pcs)[1:])):
        raise ValueError("Win2Win PC map must contain strictly increasing addresses")
    return pcs


def read_source_ranges(path, start, end):
    ranges = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        fields = line.split("#", 1)[0].split()
        if fields:
            first, last = (int(field, 0) for field in fields)
            if not start <= first < last <= end:
                raise ValueError(f"source range outside the executable window: {line}")
            ranges.append((first, last))
    ranges.sort()
    if not ranges or any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
        raise ValueError("expected nonoverlapping source ranges")
    return ranges


def executable_bytes(data, start, end):
    import pefile

    image = pefile.PE(data=data, fast_load=True)
    try:
        if image.FILE_HEADER.Machine != 0x14c or image.OPTIONAL_HEADER.Magic != 0x10b:
            raise ValueError("expected a PE32/i386 image")
        rva = start - image.OPTIONAL_HEADER.ImageBase
        for section in image.sections:
            offset = rva - section.VirtualAddress
            size = min(section.SizeOfRawData, section.Misc_VirtualSize or section.SizeOfRawData)
            if section.Characteristics & 0x20000000 and 0 <= offset and offset + end - start <= size:
                file_offset = section.PointerToRawData + offset
                if file_offset + end - start <= len(data):
                    return data[file_offset:file_offset + end - start]
        raise ValueError("the complete range must be in one file-backed executable section")
    finally:
        image.close()


def source_references(code, start, known, targets, pcs):
    from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_32, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM

    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    references = {target: [] for target in targets}
    for lo, hi in known:
        for instruction in decoder.disasm(code[lo - start:hi - start], lo):
            operands = instruction.operands
            for index, operand in enumerate(operands):
                if operand.type != X86_OP_IMM:
                    continue
                target = operand.imm & 0xffffffff
                if target not in references:
                    continue
                if index == 0 and (instruction.group(CS_GRP_CALL) or instruction.group(CS_GRP_JUMP)):
                    kind = "direct_transfer"
                elif instruction.mnemonic == "mov" and index == 1 and operands[0].type == X86_OP_MEM:
                    kind = "immediate_store"
                else:
                    kind = "address_literal"
                source = instruction.address
                at = bisect_left(pcs, source)
                references[target].append({
                    "from": source, "kind": kind, "bytes": bytes(instruction.bytes).hex(),
                    "pinned_instruction_boundary": at < len(pcs) and pcs[at] == source,
                })
    return references


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--image-sha256", required=True)
    parser.add_argument("--pcrecomp", type=Path, required=True, help="PCRecomp checkout")
    parser.add_argument("--window", nargs=2, required=True, type=lambda s: int(s, 0),
                        metavar=("START_VA", "END_VA"))
    parser.add_argument("--sources", type=Path, required=True, help="Known start and exclusive end VAs per line")
    parser.add_argument("--pcs", type=Path, required=True, help="Pinned Win2Win pcs.u32le")
    parser.add_argument("--pcs-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    start, end = args.window
    if not 0 <= start < end <= 0x100000000:
        parser.error("expected an ordered 32-bit executable window")

    image_data = args.image.read_bytes()
    image_hash = sha256(image_data).hexdigest()
    if image_hash != args.image_sha256.lower():
        raise ValueError("image hash differs from the audit input")
    code = executable_bytes(image_data, start, end)
    known = read_source_ranges(args.sources, start, end)
    pcs = read_pinned_pcs(args.pcs, args.pcs_sha256)
    for entry, _ in known:
        index = bisect_left(pcs, entry)
        if index == len(pcs) or pcs[index] != entry:
            raise ValueError(f"known source entry {entry:#x} is absent from the pin")

    script = args.pcrecomp.resolve() / "tools" / "lift" / "recover.py"
    spec = spec_from_file_location("pcrecomp_recover", script)
    recover = module_from_spec(spec)
    spec.loader.exec_module(recover)
    recovered = recover.recover_functions(code, start, end, known)
    references = source_references(code, start, known, {entry for entry, _ in recovered}, pcs)
    entries = []
    for entry, limit in recovered:
        index = bisect_left(pcs, entry)
        status = "pinned_instruction_boundary" if index < len(pcs) and pcs[index] == entry else "outside_pinned_map"
        entries.append({"va": entry, "exclusive_end_va": limit, "status": status,
                        "source_references": references[entry]})
    document = {"schema": "win2win.pcrecomp-entry-audit.v1", "image_sha256": image_hash,
                "pcs_sha256": args.pcs_sha256.lower(), "window": [start, end],
                "source_ranges": known, "recover_script_sha256": sha256(script.read_bytes()).hexdigest(),
                "entries": entries}
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
