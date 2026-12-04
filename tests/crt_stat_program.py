"""Compare VC80 x86 stat records and failure behavior with generated x64."""
from ctypes import WinDLL
from pathlib import Path
import struct
from time import mktime

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {"_stat32", "_wstat32", "_errno", "_set_invalid_parameter_handler", "memset", "memcpy"}
RECORD = struct.Struct("<iiiI5H2sIiiii")
STAMP = 1609459284
DRIVE_ROOT_STAMP = int(mktime((1980, 1, 1, 0, 0, 0, 0, 1, -1)))


def normalize(record):
    # Each runner has its own data root and creates its own test directory.
    rows = list(struct.iter_unpack(RECORD.format, record))
    directory = rows[6]
    assert all(value >= 0 for value in directory[-3:])
    rows[6] = directory[:-3] + (0, 0, 0)
    return rows


def success(error, mode, size, timestamp):
    return (0, error, 0, 2, 0, mode, 1, 0, 0, b"\xa5\xa5", 2, size, *([timestamp] * 3))


def failure(error, calls=0):
    return RECORD.unpack(struct.pack("<iii", -1, error, calls) + b"\xa5" * 36)


EXPECTED = [
    success(73, 0x816D, 5, STAMP),
    success(73, 0x816D, 5, STAMP),
    success(22, 0x81B6, 4, -1),
    success(22, 0x81B6, 3, -1),
    success(73, 0x81B6, 6, STAMP),
    success(73, 0x81B6, 2, STAMP),
    success(73, 0x41FF, 0, 0),
    failure(2), failure(2), failure(2), failure(2), failure(22, 1), failure(22, 1), failure(2),
    success(73, 0x81B6, 1, 2147471999),
    success(73, 0x81B6, 1, 2147483647),
    success(73, 0x81B6, 1, -2147483648),
    success(73, 0x41FF, 0, DRIVE_ROOT_STAMP),
    success(73, 0x41FF, 0, DRIVE_ROOT_STAMP),
    failure(2),
    success(73, 0x41FF, 0, DRIVE_ROOT_STAMP),
    success(73, 0x41FF, 0, DRIVE_ROOT_STAMP),
]


def check(native, translated):
    assert normalize(native) == EXPECTED, normalize(native)
    assert normalize(translated) == EXPECTED, normalize(translated)


if __name__ == "__main__":
    args = fixture_options()
    if WinDLL("kernel32.dll").GetACP() != 1252 or Path(args.out).resolve().drive.upper() != "C:":
        print("The native x86 stat oracle requires a C: workspace and Windows code page 1252.")
        raise SystemExit(77)
    raise SystemExit(compare_fixture(args, Path(__file__).with_suffix(".c"), FUNCTIONS, None, check))
