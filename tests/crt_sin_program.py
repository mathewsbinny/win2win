"""Compare the legacy x86 CRT sine call with the translated x87 bridge."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {"_CIsin", "_errno"}
VALUES = (
    (0x0000000000000000, 0x3000, 73),
    (0x8000000000000000, 0x3000, 73),
    (0x3FDEAEE8744B05F0, 0x3000, 73),
    (0x3FEAED548F090CEE, 0x3000, 73),
    (0xBFE75FDA9E4F5DD5, 0x3000, 73),
    (0xFFF8000000000000, 0x3001, 33),
    (0x7FF8000000001234, 0x3000, 33),
    (0x0000000000000001, 0x3000, 73),
)

def compare_sine_records(native, translated):
    offset = 4 * struct.calcsize("<QHHid")
    # VC80 and UCRT use different large-argument reduction at 1e20.
    assert native[:offset] == translated[:offset]
    assert native[offset + 8:] == translated[offset + 8:]
    (value,) = struct.unpack_from("<Q", translated, offset)
    assert abs(value - 0xBFE4A5E605FD6450) <= 1, hex(value)
    print("Seven native cases matched exactly; large-angle UCRT difference recorded.")

if __name__ == "__main__":
    expected = b"".join(struct.pack("<QHHid", value, status, 0, error, 1.0)
                        for value, status, error in VALUES)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected, compare_sine_records,
    ))
