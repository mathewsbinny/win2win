"""Compare the legacy x86 CRT math stack ABI with the translated runtime."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_CIacos", "_CIasin", "_CIatan", "_CIatan2", "_CIcos", "_CIexp", "_CIfmod",
    "_CIlog", "_CIlog10", "_CIpow", "_CIsqrt", "_CItan", "_errno",
}
FORMAT = "<QHHid"
RESULTS = (
    (0x3ff0c152382d7366, 0x3000, 73),
    (0xfff8000000000000, 0x3000, 33),
    (0x3fe0c152382d7366, 0x3000, 73),
    (0xfff8000000000000, 0x3000, 33),
    (0x3fe921fb54442d18, 0x3000, 73),
    (0x3ff921fb54442d18, 0x3020, 73),
    (0x7ff8000000001234, 0x3000, 33),
    (0x3fddac670561bb4f, 0x3020, 73),
    (0xc00921fb54442d18, 0x3020, 73),
    (0x0000000000000000, 0x3000, 73),
    (0x3fec1528065b7d50, 0x3000, 73),
    (0xfff8000000000000, 0x3001, 33),
    (0x4005bf0a8b145769, 0x3000, 73),
    (0x7ff0000000000000, 0x3028, 34),
    (0x0000000000000000, 0x3030, 73),
    (0x7ff8000000001234, 0x3000, 33),
    (0x4008000000000000, 0x3000, 73),
    (0xfff8000000000000, 0x3001, 33),
    (0xfff8000000000000, 0x3001, 33),
    (0xfff8000000000000, 0x3001, 33),
    (0x3fe62e42fefa39ef, 0x3000, 73),
    (0xfff0000000000000, 0x3000, 34),
    (0xfff8000000000000, 0x3000, 33),
    (0x7ff0000000000000, 0x3000, 73),
    (0x4000000000000000, 0x3000, 73),
    (0xfff0000000000000, 0x3000, 34),
    (0xfff8000000000000, 0x3000, 33),
    (0x4020000000000000, 0x3000, 73),
    (0xc020000000000000, 0x3000, 73),
    (0xfff8000000000000, 0x3000, 33),
    (0x7ff0000000000000, 0x3000, 34),
    (0x7ff0000000000000, 0x3000, 34),
    (0x7ff8000000001234, 0x3000, 33),
    (0x3ff0000000000000, 0x3000, 73),
    (0x4000000000000000, 0x3000, 73),
    (0xfff8000000000000, 0x3001, 33),
    (0x7ff0000000000000, 0x3000, 73),
    (0x3fe17b4f5bf3474a, 0x3000, 73),
    (0x7ff0000000000000, 0x3000, 73),
    (0x0000000000000000, 0x3000, 73),
    (0x0000000993b4dc95, 0x3032, 73),
    (0x7ff8000000001234, 0x3000, 33),
    (0x7ff8000000001234, 0x3000, 33),
    (0x0000000000000000, 0x3000, 73),
    (0x7ff8000000001234, 0x3000, 33),
    (0x7ff8000000001234, 0x3000, 33),
    (0xfff8000000000000, 0x3001, 33),
    (0x7ff0000000000000, 0x3000, 73),
    (0x0000000000000000, 0x3000, 73),
    (0x0000000000000000, 0x3000, 73),
    (0xfff8000000000000, 0x3000, 33),
)


if __name__ == "__main__":
    expected = b"".join(struct.pack(FORMAT, value, status, 0, error, 1.0)
                        for value, status, error in RESULTS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected,
    ))
