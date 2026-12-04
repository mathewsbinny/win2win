"""Compare VC80 x86 jump-buffer values and nonlocal returns with translated x64."""

from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


EXPECTED = (1, *(1,) * 8, 0xffffffef, *(1,) * 8)


if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"),
        {"_setjmp3", "longjmp", "_initterm"},
        struct.pack("<18I", *EXPECTED),
    ))
