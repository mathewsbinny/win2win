"""Compare VC80 calendar text and buffer effects against an original PE32."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "asctime", "strftime", "_ctime64", "_errno", "memset",
    "_set_invalid_parameter_handler",
}

# Return value, guest errno, invalid-parameter calls, and buffer prefix.
RECORDS = (
    (1, 73, 0, b'Wed Jan 02 02:03:55 1980\n\x00'),
    (1, 73, 0, b''),
    (1, 73, 0, b'Tue Feb 29 02:03:55 2000\n\x00'),
    (0, 22, 1, b''),
    (0, 22, 1, b''),
    (0, 22, 1, b''),
    (0, 22, 1, b''),
    (0, 22, 1, b''),
    (0, 22, 1, b''),
    (1, 73, 0, b'Wed Jan 02 02:03:55 :000\n\x00'),
    (0, 22, 1, b''),
    (68, 73, 0, b'Wed|Wednesday|Jan|January|02|02|02|002|01|03|AM|55|00|3|00|80|1980|%\x00'),
    (104, 73, 0, b'01/02/80 02:03:55|01/02/80|02:03:55|Wednesday, January 02, 1980 02:03:55|Wednesday, January 02, 1980|2|2\x00'),
    (0, 34, 0, b'\x00bc'),
    (3, 73, 0, b'abc\x00'),
    (0, 22, 1, b''),
    (0, 34, 0, b'\x00980:Ja'),
    (12, 73, 0, b'1980:January\x00'),
    (0, 22, 1, b'\x00'),
    (0, 22, 1, b'\x00'),
    (0, 22, 1, b'\x00'),
    (0, 22, 1, b'\x00refix '),
    (0, 22, 1, b'\x00'),
    (7, 73, 0, b'literal\x00'),
    (0, 22, 0, b'\x00'),
    (0, 22, 2, b'\x00'),
    (0, 22, 2, b'\x00'),
    (0, 22, 2, b'\x00'),
    (4, 73, 0, b'1899\x00'),
    (0, 22, 2, b'\x00'),
    (0, 22, 0, b'\x00'),
    (0, 22, 0, b'\x00'),
    (0, 22, 0, b'\x00'),
    (0, 22, 0, b'literal '),
    (0, 22, 2, b'\x00'),
    (0, 22, 1, b'\x00'),
    (0, 22, 1, b'\x00ed Jan 02 02:03:55 1980\n\x00'),
    (0, 22, 1, b'\x00ed Jan 02 02:03:55 1980\n\x00'),
)


if __name__ == "__main__":
    expected = b"".join(struct.pack("<iii128s", result, error, callbacks, text.ljust(128, b"~"))
                        for result, error, callbacks, text in RECORDS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, expected,
    ))
