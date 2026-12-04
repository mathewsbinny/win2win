"""Verify the Win32 VC80 narrow and UTF-16 integer formatting families."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    stem + width + suffix
    for stem in ("_ito", "_lto", "_ulto", "_i64to", "_ui64to")
    for width in ("a", "w")
    for suffix in ("", "_s")
} | {"_errno", "_set_invalid_parameter_handler"}

KEEP = 0x78787878
RESULTS = (
    (1, 73, 0, 0, 0x0037312d, KEEP),
    (1, 73, 0, 0, 0x7878007a, KEEP),
    (34, 34, 1, 34, 0x66666600, 0x78787866),
    (22, 22, 1, 22, KEEP, KEEP),
    (34, 34, 1, 34, 0x78783100, KEEP),
    (34, 34, 1, 34, 0x78313700, KEEP),
    (22, 22, 1, 22, 0x78787800, KEEP),
    (22, 22, 1, 22, KEEP, KEEP),
    (34, 34, 1, 34, 0x00660000, 0x00660066),
    (0, 73, 0, 0, 0x0031002d, 0x00000039),
    (34, 34, 1, 34, 0x00310000, KEEP),
    (22, 22, 1, 22, 0x78780000, KEEP),
)

if __name__ == "__main__":
    expected = b"".join(struct.pack("<4i2I", *result) for result in RESULTS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected,
    ))
