"""Verify recorded Win32 read-only file operations against the original bytes."""

import argparse
from hashlib import file_digest, sha256
import json
from os import fstat
from pathlib import Path


def read_digest(file, length):
    digest = sha256()
    received = 0
    while received < length:
        chunk = file.read(min(length - received, 1024 * 1024))
        if not chunk:
            break
        digest.update(chunk)
        received += len(chunk)
    return received, digest.hexdigest()


def verify_buffered_reads(file, size, events, positions, logical_reads):
    if not isinstance(logical_reads, list):
        raise ValueError("expected a list of buffered reads")
    verified = []
    for i, row in enumerate(logical_reads):
        first, end = row["first_file_event"], row["end_file_event"]
        if (type(first) is not int or type(end) is not int or not 1 <= first <= end <= len(events)
                or events[first - 1]["operation"] == "CloseHandle"
                or any(event["operation"] == "CloseHandle" for event in events[first:end])):
            raise ValueError(f"buffered read {i} has an invalid physical event interval")
        before, after = row["unread_before"], row["unread_after"]
        raw_before, raw_after = positions[first - 1], positions[end - 1]
        if (type(before) is not int or type(after) is not int or not 0 <= before <= raw_before
                or not 0 <= after <= raw_after):
            raise ValueError(f"buffered read {i} has an invalid unread count")
        start, finish = raw_before - before, raw_after - after
        requested, returned = row["requested"], row["returned"]
        if (type(requested) is not int or type(returned) is not int
                or not 0 <= returned <= requested <= 0xffffffff
                or returned > max(0, size - start) or finish != start + returned):
            raise ValueError(f"buffered read {i} does not advance the logical cursor by its output size")
        if returned:
            file.seek(start)
        received, digest = read_digest(file, returned)
        if received != returned or not isinstance(row["sha256"], str) or digest != row["sha256"].lower():
            raise ValueError(f"buffered read {i} differs from the local file bytes")
        refill = any(event["operation"] == "ReadFile" for event in events[first:end])
        verified.append(dict(index=i, offset=start, requested=requested, returned=returned, sha256=digest,
                             logical_offset_after=finish, raw_offset_before=raw_before, raw_offset_after=raw_after,
                             unread_before=before, unread_after=after, physical_reads=refill))
    return verified


def verify_file_trace(path, size, expected_hash, events, *, logical_reads=None):
    if (type(size) is not int or size < 0 or not isinstance(expected_hash, str) or len(expected_hash) != 64
            or any(char not in "0123456789abcdef" for char in expected_hash.lower())):
        raise ValueError("expected a file size and a SHA-256 digest")
    if not isinstance(events, list) or not events:
        raise ValueError("expected a nonempty file trace")
    opening = events[0]
    args = opening["args"]
    handle = opening["handle"]
    if (opening["operation"] not in ("CreateFileA", "CreateFileW") or len(args) != 6
            or args[0] != 0x80000000 or args[3] != 3 or opening["position_after"] != 0
            or opening["size"] != size or type(handle) is not int or handle in (0, -1, 0xffffffff)):
        raise ValueError("expected a successful read-only open of an existing file at offset zero")

    position = 0
    reads, seeks = [], []
    positions = [position] if logical_reads is not None else None
    closed = False
    with path.open("rb") as file:
        opened = fstat(file.fileno())
        if opened.st_size != size or file_digest(file, "sha256").hexdigest() != expected_hash.lower():
            raise ValueError("local file identity differs from the recorded size or SHA-256")
        for index, event in enumerate(events[1:], 1):
            operation = event["operation"]
            if closed or event["handle"] != handle:
                raise ValueError(f"event {index} references a closed or different handle")
            if operation in ("GetFileSize", "GetFileSizeEx"):
                if event["size"] != size:
                    raise ValueError(f"event {index} reports a different file size")
            elif operation in ("SetFilePointer", "SetFilePointerEx"):
                mode, delta = event["mode"], event["delta"]
                if type(mode) is not int or not 0 <= mode <= 2 or type(delta) is not int:
                    raise ValueError(f"event {index} has an invalid seek mode or displacement")
                after = (0, position, size)[mode] + delta
                if not 0 <= after < (1 << 63) or event["position_before"] != position or event["position_after"] != after:
                    raise ValueError(f"event {index} has a different seek result")
                seeks.append(dict(index=index, from_offset=position, to_offset=after, mode=mode))
                position = after
            elif operation == "ReadFile":
                requested = event["requested"]
                if type(requested) is not int or not 0 <= requested <= 0xffffffff or event["offset"] != position:
                    raise ValueError(f"event {index} has an invalid read length or offset")
                if position < size and requested:
                    file.seek(position)
                returned, digest = read_digest(file, min(requested, max(0, size - position)))
                after = position + returned
                expected_read_hash = event["sha256"]
                if (event["returned"] != returned or event["position_after"] != after
                        or not isinstance(expected_read_hash, str) or expected_read_hash.lower() != digest):
                    raise ValueError(f"event {index} differs from the local bytes or final offset")
                reads.append(dict(index=index, offset=position, requested=requested,
                                  returned=returned, sha256=digest))
                position = after
            elif operation == "CloseHandle":
                if event["last_position"] != position:
                    raise ValueError(f"event {index} closes a handle at a different offset")
                closed = True
            else:
                raise ValueError(f"event {index} has unsupported operation {operation!r}")
            if positions is not None:
                positions.append(position)
        buffered = verify_buffered_reads(file, size, events, positions, logical_reads) if positions is not None else None
        finished = fstat(file.fileno())
        if (finished.st_size, finished.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
            raise ValueError("local file changed during verification")
    report = dict(schema="win2win.read-only-file-verification.v1", size=size, sha256=expected_hash.lower(),
                  events=len(events), reads=reads, seeks=seeks, final_offset=position, handle_closed=closed)
    if buffered is not None:
        report["logical_reads"] = buffered
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("file", "trace", "out"):
        cli.add_argument(f"--{name}", type=Path, required=True)
    args = cli.parse_args()
    try:
        trace = json.loads(args.trace.read_bytes())
        report = verify_file_trace(args.file, trace["size"], trace["sha256"], trace["events"],
                                   logical_reads=trace.get("logical_reads"))
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    except (KeyError, OSError, TypeError, ValueError) as error:
        cli.exit(1, f"{error}\n")
    print(args.out)


if __name__ == "__main__":
    main()
