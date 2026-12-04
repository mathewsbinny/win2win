"""Compare Win2Win's legacy CRT integers and errno with native MSVCR80."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {"_atoi64", "_errno", "_strtoi64", "_strtoui64", "atoi", "atol", "strtol", "strtoul"}
S32_MIN = -(1 << 31)
S64_MIN = -(1 << 63)
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
CASES = (
    (0, -1, 19),
    (S32_MIN, -1, 34), (~S32_MIN, -1, 34), (~S32_MIN, -1, 34), (~S32_MIN, -1, 34),
    (~S64_MIN, -1, 34), (S64_MIN, -1, 34), (~S64_MIN, -1, 34), (0, -1, 19),
    (S32_MIN, 11, 34), (~S32_MIN, 11, 34), (S32_MIN, 11, 19),
    (0, 0, 19), (0, 0, 19), (1204, 3, 19), (0, 0, 19), (0, 4, 19), (0, 0, 19),
    (U32_MAX, 10, 19), (U32_MAX, 10, 34), (1, 11, 34), (U32_MAX, 2, 19),
    (U64_MAX, 20, 19), (U64_MAX, 20, 34), (1, 21, 34), (1, 21, 19),
    (S64_MIN, 19, 19), (S64_MIN, 20, 34), (~S64_MIN, 20, 34),
    (1, 2, 19), (35, 1, 19), (3, 1, 19),
    (0, -1, 34),
)

if __name__ == "__main__":
    record = b"".join(struct.pack("<Qii", value & U64_MAX, end, error)
                      for value, end, error in CASES)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, record,
    ))
