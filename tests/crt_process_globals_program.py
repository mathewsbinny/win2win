"""Compare PE32 process ID, command line and CRT data imports with VC80."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"),
        {"_getpid", "__getmainargs"},
        struct.pack("<12I", 1, 1, 1, 1, 0, 0x7ff00000, 1, 1, 1, 0, 0, 1),
        data_symbols={"_acmdln", "_HUGE"},
    ))
