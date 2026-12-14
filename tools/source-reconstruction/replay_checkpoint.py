"""Save and restore a declared Unicorn replay boundary with JSON host state."""

from hashlib import file_digest, sha256
import json
from os import replace
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZIP_DEFLATED, ZipFile

from unicorn import (UC_PROT_READ, UC_PROT_WRITE, UC_QUERY_ARCH, UC_QUERY_MODE, UC_QUERY_PAGE_SIZE,
                     uc_version)


SCHEMA = "win2win.offline-replay-checkpoint.v1"


def checkpoint_identity(inputs, *, profile):
    """Bind the checkpoint to exact input files and a replay-model profile."""
    fingerprints = {}
    for name, path in sorted(inputs.items()):
        with Path(path).open("rb") as stream:
            fingerprints[name] = file_digest(stream, "sha256").hexdigest()
    return {"inputs": fingerprints, "profile": profile}


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def machine_profile(cpu, registers):
    return {"arch": cpu.query(UC_QUERY_ARCH), "mode": cpu.query(UC_QUERY_MODE),
            "unicorn": list(uc_version()), "registers": list(registers)}


def make_layout(cpu):
    return [[start, end - start + 1, perms] for start, end, perms in cpu.mem_regions()]


def write_checkpoint(path, cpu, registers, identity, *, model_state, observations):
    """Save writable regions and record the digest of every immutable region.

    The caller supplies the CPU registers and model state required at the
    boundary. Hooks, backing files, and the layout are installed by the replay
    before it restores a checkpoint.
    """
    path = Path(path)
    registers = tuple(registers)
    layout = make_layout(cpu)
    records = []
    state = json_bytes({"model": model_state, "observations": observations,
                        "values": [cpu.reg_read(reg) for reg in registers]})
    with NamedTemporaryFile(dir=path.parent, suffix=".checkpoint.tmp", delete=False) as temporary:
        staging = Path(temporary.name)
    try:
        with ZipFile(staging, "w", compression=ZIP_DEFLATED, compresslevel=1) as archive:
            for index, (start, size, perms) in enumerate(layout):
                data = bytes(cpu.mem_read(start, size))
                name = f"memory/{index}.bin" if perms & UC_PROT_WRITE else None
                if name is not None:
                    archive.writestr(name, data)
                records.append({"member": name, "sha256": sha256(data).hexdigest()})
            header = {"schema": SCHEMA, "identity": identity, "machine": machine_profile(cpu, registers),
                      "layout": layout, "memory": records, "state_sha256": sha256(state).hexdigest()}
            archive.writestr("state.json", state)
            archive.writestr("manifest.json", json_bytes(header))
        replace(staging, path)
    finally:
        staging.unlink(missing_ok=True)


def missing_mappings(cpu, saved, allow_dynamic_memory):
    current = make_layout(cpu)
    if current == saved:
        return []
    if not allow_dynamic_memory:
        raise ValueError("checkpoint does not match the memory layout")
    page = cpu.query(UC_QUERY_PAGE_SIZE)
    seen_end = 0
    for start, size, perms in saved:
        if (type(start) is not int or type(size) is not int or type(perms) is not int
                or start < seen_end or start % page or size < page or size % page):
            raise ValueError("checkpoint has an invalid or overlapping memory mapping")
        seen_end = start + size
    unmatched = {tuple(row) for row in current} - {tuple(row) for row in saved}
    missing = [tuple(row) for row in saved if row not in current]
    if unmatched or any(perms != (UC_PROT_READ | UC_PROT_WRITE) for _, _, perms in missing):
        raise ValueError("checkpoint does not match the original mappings and non-executable dynamic memory")
    return missing


def read_checkpoint(path, cpu, registers, identity, *, allow_dynamic_memory=False):
    """Restore only after validating the whole checkpoint and fresh layout.

    With allow_dynamic_memory, create saved read/write regions that can only
    have been mapped after the caller installed the fresh replay's mappings.
    """
    registers = tuple(registers)
    pending = []
    with ZipFile(path, "r") as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("checkpoint contains duplicate members")
        header = json.loads(archive.read("manifest.json"))
        if (header["schema"], json_bytes(header["identity"]), header["machine"]) != (
                SCHEMA, json_bytes(identity), machine_profile(cpu, registers)):
            raise ValueError("checkpoint does not match the input, emulator or registers")
        layout = header["layout"]
        missing = missing_mappings(cpu, layout, allow_dynamic_memory)
        state_data = archive.read("state.json")
        if sha256(state_data).hexdigest() != header["state_sha256"]:
            raise ValueError("checkpoint model state or observations differ from their digest")
        state = json.loads(state_data)
        values = state["values"]
        if len(values) != len(registers) or any(
                type(value) is not int and (not isinstance(value, list) or any(type(part) is not int for part in value))
                for value in values):
            raise ValueError("checkpoint register values are malformed")
        for index, ((start, size, perms), region) in enumerate(zip(layout, header["memory"], strict=True)):
            name = f"memory/{index}.bin" if perms & UC_PROT_WRITE else None
            if region["member"] != name:
                raise ValueError(f"checkpoint region {index} has a different memory role")
            if name is None:
                data = bytes(cpu.mem_read(start, size))
            else:
                if archive.getinfo(name).file_size != size:
                    raise ValueError(f"checkpoint region {index} has a different size")
                data = archive.read(name)
                pending.append((start, data))
            if sha256(data).hexdigest() != region["sha256"]:
                raise ValueError(f"checkpoint region {index} differs from its digest")
    for start, size, perms in missing:
        cpu.mem_map(start, size, perms)
    for start, data in pending:
        cpu.mem_write(start, data)
        cpu.ctl_remove_cache(start, start + len(data))
    for register, value in zip(registers, values, strict=True):
        cpu.reg_write(register, tuple(value) if isinstance(value, list) else value)
    return state["model"], state["observations"]
