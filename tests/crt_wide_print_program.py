"""Compare PE32 and translated MSVCR80 UTF-16 formatted buffer output."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_errno", "_set_invalid_parameter_handler",
    "_snwprintf", "_snwprintf_s", "_vsnwprintf", "_vsnwprintf_s",
}

# Each case records the return value, errno, invalid-parameter calls and all
# 40 UTF-16 destination units, including units outside the write extent.
CASES = (
    (11, 73, 0, '\u03a9:\u20ac|ansi|\u03a9A\x00'),
    (5, 73, 0, 'n|\xe9|\u03a9\x00'),
    (4, 73, 0, '\x80\xe9|\x80\x00'),
    (12, 73, 0, '[    \u03a9\u20ac] 1.3\x00'),
    (18, 73, 0, '100000099:00123456\x00'),
    (13, 73, 0, '(null)|(null)\x00'),
    (3, 34, 0, 'abc'),
    (-1, 34, 0, 'abc'),
    (3, 73, 0, 'abc\x00'),
    (3, 73, 0, ''),
    (2, 73, 0, 'a\u03a9\x00'),
    (-1, 73, 0, 'ab\x00'),
    (-1, 73, 0, 'abc\x00'),
    (-1, 34, 1, '\x00bc\x00'),
    (1, 73, 0, '\ud83d\x00'),
    (2, 73, 0, '\x00X\x00'),
)
EXPECTED = b"".join(
    struct.pack("<3i40H", result, error, callbacks, *map(ord, output.ljust(40, "~")))
    for result, error, callbacks, output in CASES
)

if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, EXPECTED,
    ))
