"""Compare native VC80 floating constants and wctype with generated x64."""

from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


EXPECTED = (
    0x7f800000, 0x7f800001, 1, 0x107, 0x103, 0, 0x20, 0x04, 0x117, 0x02,
    0x157, 0x10, 0x08, 0x01, 0x80, 0, 0, 0, 0, 0x7821,
)

if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), {"wctype"},
        struct.pack("<20I", *EXPECTED), data_symbols={"_FInf", "_FSnan"},
        library="msvcp80.dll",
    ))
