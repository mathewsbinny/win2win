
"""Compare VC80 x86 finddata32 layout and enumeration with generated x64."""
from ctypes import WinDLL
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_findfirst32", "_findnext32", "_findclose", "_errno",
    "_set_invalid_parameter_handler", "memset",
}


def row(status, error, callbacks, attrib=None, times=(), size=0, name=b""):
    data = b"\xa5" * 280
    if attrib is not None:
        prefix = struct.pack("<IiiiI", attrib, *times, size) + name + b"\0"
        data = prefix + data[len(prefix):]
    return struct.pack("<iii", status, error, callbacks) + data


EXPECTED = b"".join((
    row(0,22,0,0x21,(-1,)*3,4,b"Alpha.DAT"),
    row(-1,22,1),
    row(0,73,0,0x02,(1609459284,)*3,2,b"beta.dat"),
    row(0,22,0,0,(-1,)*3,6,b"Caf\xe9.dat"),
    row(0,73,0,0,(-2147483648,)*3,1,b"wrapped.dat"),
    row(-1,2,0),
    row(-1,2,0),
    row(0,73,0),
    row(-1,22,1),
    row(-1,22,0),
    row(-1,22,1),
    row(-1,22,1),
    row(-1,2,0),
    row(-1,2,0),
    row(-1,2,0),
    row(-1,22,0),
    row(-1,2,0),
    row(0,73,0,0x10,(0,)*3,0,b"sub"),
    row(0,73,0,0x2000,(1609459284,)*3,3,b"ignored.txt"),
    row(0,73,0,0,(-2147483648,)*3,1,b"wrapped.dat"),
))


def check_records(native, translated):
    assert native == translated, "Native and translated find records differ"
    size = struct.calcsize("<iii280s")
    rows = [native[i:i+size] for i in range(0,len(native),size)]
    expected = [EXPECTED[i:i+size] for i in range(0,len(EXPECTED),size)]
    assert len(rows) == len(expected)
    # The native filesystem supplies the order. Check enumeration contents
    # independently while still requiring the guest to preserve that order.
    entries = (0,2,3,4)
    assert sorted(rows[i] for i in entries) == sorted(expected[i] for i in entries)
    assert all(row == expected[i] for i,row in enumerate(rows) if i not in entries)


if __name__ == "__main__":
    if WinDLL("kernel32.dll").GetACP() != 1252:
        print("The native x86 filename oracle requires Windows code page 1252.")
        raise SystemExit(77)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS,
        None, compare_records=check_records,
    ))
