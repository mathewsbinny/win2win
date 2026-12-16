"""Validate a persisted checkpoint with a fresh Win32 Unicorn replay."""

import argparse
from hashlib import sha256
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
from time import perf_counter
from zipfile import ZipFile

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import x86_const as x86

from compare_bytes import link_symbols
from reconstruction_runner import require
from replay_checkpoint import checkpoint_identity, read_checkpoint, write_checkpoint
from verify_read_only_file_trace import verify_file_trace


HERE = Path(__file__).resolve().parent
STACK, HOST_HEAP, STOP = 0x20000000, 0x20100000, 0x20200000
REGS = tuple(getattr(x86, f"UC_X86_REG_{name}") for name in (
    "EAX", "EBX", "ECX", "EDX", "EBP", "ESI", "EDI", "ESP", "EIP", "EFLAGS", "XMM0"))


def digest(data):
    return sha256(data).hexdigest()


def execute(folder, mode):
    exe, storage = folder / "fixture.exe", folder / "input.bin"
    data = storage.read_bytes()
    linker_map = exe.with_suffix(".map")
    sym = link_symbols(linker_map)
    outputs = dict(checkpoint_first=12, checkpoint_cached=3, checkpoint_refill=8, checkpoint_result=4)
    for line in linker_map.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*[\da-fA-F]{4}:[\da-fA-F]{8}\s+_(checkpoint_\w+)\s+([\da-fA-F]+)\s", line)
        if match and match[1] in outputs:
            sym[match[1]] = int(match[2], 16)
    with pefile.PE(str(exe)) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        image = pe.get_memory_mapped_image()
        require(entry == sym["_checkpoint_entry"], "fixture entry point mismatch")
        text = next(sec for sec in pe.sections if sec.Name.rstrip(b"\0") == b".text")
        code_start = base + text.VirtualAddress
        code_end = code_start + ((max(text.Misc_VirtualSize, text.SizeOfRawData) + 0xfff) & ~0xfff)
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    cpu.mem_map(base, (len(image) + 0xfff) & ~0xfff)
    cpu.mem_write(base, image)
    cpu.mem_protect(code_start, code_end - code_start, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(STACK, 0x4000)
    cpu.mem_write(STACK + 0x2000, struct.pack("<I", STOP))
    cpu.reg_write(x86.UC_X86_REG_ESP, STACK + 0x2000)
    cpu.reg_write(x86.UC_X86_REG_EIP, entry)
    identity = checkpoint_identity({"guest": exe, "input": storage, "model": Path(__file__),
                                    "serialization": HERE / "replay_checkpoint.py"},
                                   profile={"stage": "first read returned", "read_quantum": 16, "format": "x86"})
    state = {"raw_offset": 0, "buffer": "", "heap_cursor": HOST_HEAP, "allocations": [], "instructions": 0,
             "trace_chain": "00" * 32, "trace_tail": ""}
    observations = {"read_calls": [], "file_events": [
        {"operation": "CreateFileA", "args": [0x80000000, 1, 0, 3, 0, 0], "position_after": 0,
         "size": len(data), "handle": 17}]}
    cache = folder / "checkpoint.zip"
    started = perf_counter()
    if mode == "resume":
        require(not any(start <= HOST_HEAP <= end for start, end, _ in cpu.mem_regions()),
                "dynamic heap mapped before checkpoint resume")
        state, observations = read_checkpoint(cache, cpu, REGS, identity, allow_dynamic_memory=True)
        require(any(start <= HOST_HEAP <= end for start, end, _ in cpu.mem_regions()),
                "dynamic heap not restored after checkpoint resume")
    initial_instructions = state["instructions"]
    trace_chain = bytes.fromhex(state["trace_chain"])
    trace_tail = bytearray.fromhex(state["trace_tail"])

    def ret(sp, count, result):
        resume = struct.unpack("<I", cpu.mem_read(sp, 4))[0]
        cpu.reg_write(x86.UC_X86_REG_EAX, result)
        cpu.reg_write(x86.UC_X86_REG_EIP, resume)
        cpu.reg_write(x86.UC_X86_REG_ESP, sp + 4 + count)

    def step(machine, pc, size, user):
        nonlocal trace_chain
        if mode == "capture" and pc == sym["_checkpoint_boundary"]:
            machine.emu_stop()
            return
        state["instructions"] += 1
        trace_tail.extend(struct.pack("<II", pc, size))
        if len(trace_tail) == 8192:
            trace_chain = sha256(trace_chain + trace_tail).digest()
            trace_tail.clear()
        sp = machine.reg_read(x86.UC_X86_REG_ESP)
        if pc == sym["_checkpoint_allocate@4"]:
            length, = struct.unpack("<I", machine.mem_read(sp + 4, 4))
            allocated = state["heap_cursor"]
            if allocated == HOST_HEAP:
                machine.mem_map(HOST_HEAP, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
            require(allocated + length <= HOST_HEAP + 0x1000, "dynamic heap overflow")
            state["heap_cursor"] += length
            state["allocations"].append([allocated, length])
            ret(sp, 4, allocated)
        if pc == sym["_checkpoint_read@8"]:
            dest, requested = struct.unpack("<II", machine.mem_read(sp + 4, 8))
            unread = bytes.fromhex(state["buffer"])
            events = observations["file_events"]
            first, before = len(events), len(unread)
            while len(unread) < requested and state["raw_offset"] < len(data):
                offset = state["raw_offset"]
                payload = data[offset:offset + 16]
                state["raw_offset"] += len(payload)
                events.append(dict(operation="ReadFile", handle=17, offset=offset, requested=16,
                                   returned=len(payload), position_after=state["raw_offset"], sha256=digest(payload)))
                unread += payload
            output, retained = unread[:requested], unread[requested:]
            machine.mem_write(dest, output)
            state["buffer"] = retained.hex()
            observations["read_calls"].append(dict(first_file_event=first, end_file_event=len(events),
                unread_before=before, unread_after=len(retained), requested=requested,
                returned=len(output), sha256=digest(output)))
            ret(sp, 8, len(output))

    cpu.hook_add(UC_HOOK_CODE, step)
    cpu.emu_start(cpu.reg_read(x86.UC_X86_REG_EIP), STOP, count=1_000_000)
    state["trace_chain"], state["trace_tail"] = trace_chain.hex(), trace_tail.hex()
    if mode == "capture":
        require(cpu.reg_read(x86.UC_X86_REG_EIP) == sym["_checkpoint_boundary"],
                "capture did not stop at checkpoint boundary")
        require(len(observations["read_calls"]) == 1 and state["heap_cursor"] == HOST_HEAP + 16,
                "unexpected capture read count or heap cursor")
        write_checkpoint(cache, cpu, REGS, identity, model_state=state, observations=observations)
        return {"instructions": state["instructions"], "seconds": perf_counter() - started}
    require(cpu.reg_read(x86.UC_X86_REG_EIP) == STOP, "replay did not reach STOP")
    trace_digest = sha256(trace_chain + trace_tail).hexdigest()
    require(state["allocations"] == [[HOST_HEAP, 16], [HOST_HEAP + 16, 8]], "unexpected heap allocations")
    require(bytes(cpu.mem_read(HOST_HEAP + 16, 4)) == bytes.fromhex("01dec0de"), "unexpected heap marker")
    report = verify_file_trace(storage, len(data), digest(data), observations["file_events"],
                               logical_reads=observations["read_calls"])
    require([row["physical_reads"] for row in report["logical_reads"]] == [True, False, True],
            "unexpected physical read pattern")
    require([row["returned"] for row in report["logical_reads"]] == [12, 3, 5],
            "unexpected logical read sizes")
    result = {region: bytes(cpu.mem_read(sym[region], size)).hex() for region, size in outputs.items()}
    expected = ((150000 * 150001 // 2) & 0xffffffff) ^ 20
    require(int.from_bytes(bytes.fromhex(result["checkpoint_result"]), "little") == expected,
            "checkpoint result mismatch")
    return {"model": state, "observations": observations, "result": result, "file_verification": report,
            "instruction_trace_sha256": trace_digest,
            "executed_instructions": state["instructions"] - initial_instructions, "seconds": perf_counter() - started}


def test_rejected_checkpoint(out):
    checkpoint = out / "checkpoint.zip"
    with ZipFile(checkpoint) as source:
        manifest = json.loads(source.read("manifest.json"))
        member = next(region["member"] for region in manifest["memory"] if region["member"] is not None)
        path = out / "corrupt-checkpoint.zip"
        with ZipFile(path, "w") as changed:
            for name in source.namelist():
                data = source.read(name)
                if name == member:
                    data = bytes((data[0] ^ 1,)) + data[1:]
                changed.writestr(name, data)
        wrong = json.loads(json.dumps(manifest["identity"]))
        wrong["inputs"]["input"] = "0" * 64
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    for start, size, perms in manifest["layout"]:
        if start != HOST_HEAP:
            cpu.mem_map(start, size, perms)
    with pefile.PE(str(out / "fixture.exe")) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        image = pe.get_memory_mapped_image()
    cpu.mem_write(base, image)
    for saved, identity, reason, permit_dynamic in (
            (checkpoint, wrong, "does not match", True),
            (path, manifest["identity"], "differs from its digest", True),
            (checkpoint, manifest["identity"], "does not match the memory layout", False)):
        try:
            read_checkpoint(saved, cpu, REGS, identity, allow_dynamic_memory=permit_dynamic)
        except ValueError as exc:
            if reason not in str(exc):
                raise
        else:
            raise AssertionError(f"corrupt or stale checkpoint accepted: {saved}")
        require(cpu.reg_read(x86.UC_X86_REG_EIP) == 0, "rejected checkpoint modified EIP")
        require(not any(start <= HOST_HEAP <= end for start, end, _ in cpu.mem_regions()),
                "rejected checkpoint leaked dynamic heap mapping")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--worker", choices=("full", "capture", "resume"))
    args = parser.parse_args()
    out = args.out.resolve()
    if args.worker:
        (out / (args.worker + ".json")).write_text(json.dumps(execute(out, args.worker), indent=2) + "\n")
        return
    out.mkdir()
    (out / "input.bin").write_bytes(bytes(range(20)))
    exe = out / "fixture.exe"
    fixture = HERE / "fixtures/replay_checkpoint_win32.cpp"
    subprocess.run([sys.executable, "-B", str(HERE / "build_win32.py"), str(fixture), "--out", str(exe),
                    "--map", "--deterministic", "--entry-symbol", "checkpoint_entry"], check=True, timeout=120)
    argv = [sys.executable, "-B", str(Path(__file__).resolve()), "--out", str(out), "--worker"]
    for worker in ("full", "capture", "resume"):
        subprocess.run([*argv, worker], check=True, timeout=120)
    full, capture, resume = (json.loads((out / (mode + ".json")).read_bytes())
                             for mode in ("full", "capture", "resume"))
    require(all(full[key] == resume[key] for key in ("model", "observations", "result", "file_verification", "instruction_trace_sha256")),
            "full and resumed replay outputs differ")
    require(full["executed_instructions"] == capture["instructions"] + resume["executed_instructions"],
            "instruction count mismatch between full and checkpointed replay")
    test_rejected_checkpoint(out)

    result = {"whole_replay_instructions": full["executed_instructions"],
              "checkpoint_prefix_instructions": capture["instructions"],
              "resumed_instructions": resume["executed_instructions"],
              "full_replay_seconds": full["seconds"], "checkpoint_capture_seconds": capture["seconds"],
              "resumed_replay_seconds": resume["seconds"], "observations_and_guest_state_match": True,
              "instruction_trace_sha256": resume["instruction_trace_sha256"],
              "checkpoint_bytes": (out / "checkpoint.zip").stat().st_size,
              "wrong_input_and_corrupt_state_rejected": True, "dynamic_heap_restored": True}
    (out / "checkpoint-verification.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result)


if __name__ == "__main__":
    main()
