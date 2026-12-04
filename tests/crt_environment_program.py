"""Compare VC80 CRT and Win32 environment behavior using a private fixture."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "getenv", "_putenv", "_putenv_s", "__getmainargs",
    "_errno", "_set_invalid_parameter_handler",
}
RECORDS = (
    (0, 73, 0, 0, 3, 0),
    (0, 73, 0, 1, 1, 0),
    (1, 73, 0, 1, 1, 1),
    (1, 73, 0, 1, 3, 0),
    (0, 73, 0, 2, 2, 0),
    (0, 73, 0, 2, 2, 0),
    (1, 73, 0, 2, 2, 2),
    (0, 73, 0, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (-1, 22, 0, 0, 0, 0),
    (-1, 22, 1, 0, 0, 0),
    (-1, 22, 0, 0, 0, 0),
    (22, 22, 1, 0, 0, 0),
    (22, 22, 1, 0, 0, 0),
    (22, 22, 0, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (0, 22, 1, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (0, 73, 0, 0, 0, 0),
    (1, 73, 0, 0, 0, 0),
    (0, 73, 0, 1, 1, 0),
    (0, 73, 0, 1, 1, 1),
    (0, 73, 0, 2, 2, 0),
    (0, 73, 0, 2, 2, 3),
    (0, 73, 0, 0, 0, 0),
    (1, 73, 0, 0, 3, 0),
    (0, 73, 0, 0, 3, 0),
    (0, 73, 0, 0, 3, 0),
)


if __name__ == "__main__":
    expected = b"".join(struct.pack("<6i", *row) for row in RECORDS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, expected,
    ))
