"""Compare MSVCR80 secure copy outputs and invalid-parameter dispatch."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "memcpy_s", "memmove_s", "strcpy_s", "strcat_s", "strncpy_s",
    "_errno", "_set_invalid_parameter_handler", "strtol",
}
UNCHANGED = 0x78787878
CASES = (
    (0, 19, 0, -1, 0x78620061, UNCHANGED),
    (34, 34, 1, 34, 0x78000000, UNCHANGED),
    (22, 22, 1, 22, 0, UNCHANGED),
    (22, 22, 1, 22, UNCHANGED, UNCHANGED),
    (0, 19, 0, -1, UNCHANGED, UNCHANGED),
    (0, 19, 0, -1, 0x63626161, 0x78787864),
    (34, 34, 1, 34, UNCHANGED, UNCHANGED),
    (22, 22, 1, 22, UNCHANGED, UNCHANGED),
    (0, 19, 0, -1, UNCHANGED, UNCHANGED),
    (0, 19, 0, -1, 0x00636261, UNCHANGED),
    (34, 34, 1, 34, 0x78636200, UNCHANGED),
    (22, 22, 1, 22, 0x78787800, UNCHANGED),
    (22, 22, 1, 22, UNCHANGED, UNCHANGED),
    (0, 19, 0, -1, 0x00636261, UNCHANGED),
    (34, 34, 1, 34, 0x78636200, UNCHANGED),
    (22, 22, 1, 22, 0x78787800, UNCHANGED),
    (22, 22, 1, 22, 0x78780000, UNCHANGED),
    (0, 19, 0, -1, 0x00636261, UNCHANGED),
    (80, 19, 0, -1, 0x00636261, UNCHANGED),
    (0, 19, 0, -1, 0x00636261, UNCHANGED),
    (34, 34, 1, 34, 0x78636200, UNCHANGED),
    (0, 19, 0, -1, 0x78787800, UNCHANGED),
    (0, 19, 0, -1, UNCHANGED, UNCHANGED),
    (22, 22, 1, 22, 0x78787800, UNCHANGED),
    (0, 22, 1, 22, UNCHANGED, UNCHANGED),
)

if __name__ == "__main__":
    record = b"".join(struct.pack("<4i2I", *sample) for sample in CASES)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, record,
    ))
