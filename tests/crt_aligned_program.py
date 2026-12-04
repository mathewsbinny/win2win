"""Compare x86 MSVCR80 aligned allocation with the translated x64 fixture."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_aligned_malloc", "_aligned_offset_malloc", "_aligned_realloc",
    "_aligned_offset_realloc", "_aligned_free", "_aligned_recalloc",
    "_aligned_offset_recalloc", "_aligned_msize", "_errno",
    "_set_invalid_parameter_handler",
}
RESULTS = (
    (1, 73, 0, 0, 0),
    (1, 73, 0, 0, 0),
    (0, 22, 1, 22, 0),
    (0, 22, 1, 22, 0),
    (1, 73, 0, 0, 62),
    (0, 22, 1, 22, 77),
    (0, 73, 0, 0, 0),
    (1, 73, 0, 0, 0),
    (1, 73, 0, 0, 47),
    (1, 73, 0, 0, 126),
    (1, 73, 0, 0, 55),
    (1, 73, 0, 0, 71),
    (0, 22, 1, 22, 0xffffffff),
)

if __name__ == "__main__":
    expected = b"".join(struct.pack("<5I", *result) for result in RESULTS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected,
    ))
