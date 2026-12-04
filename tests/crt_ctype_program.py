"""Compare VC80 byte classification and the PE32 ctype data exports."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {"_isctype", "_ismbblead"}
DATA = {"_pctype", "__mb_cur_max"}

# The native C-locale WORD table, from the EOF entry through byte 255.
FLAGS = bytes.fromhex(
    "00 20 20 20 20 20 20 20 20 20 28 28 28 28 28 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
    "20 48 10 10 10 10 10 10 10 10 10 10 10 10 10 10 10 84 84 84 84 84 84 84 84 84 84 10 10 10 10 10 "
    "10 10 81 81 81 81 81 81 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 10 10 10 10 "
    "10 10 82 82 82 82 82 82 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 10 10 10 10 "
    "20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 "
    "00 "
)


if __name__ == "__main__":
    results = [1, *FLAGS]
    for flags in FLAGS:
        results.extend((flags, flags & 0x0103, 0))
    expected = struct.pack(f"<{len(results)}i", *results)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS,
        expected, data_symbols=DATA,
    ))
