"""Compare VC80 error table exports, strerror storage and perror descriptor output."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {"__iob_func", "strerror", "perror", "freopen", "fclose", "fwrite", "_errno"}
DATA_SYMBOLS = {"_sys_errlist", "_sys_nerr"}
FIELDS = (43, 43, 43, 43, 1, 1, 1, 73, 1, 107, 10000, 1, 43, 9)
MESSAGES = (
    b'No error',
    b'Operation not permitted',
    b'No such file or directory',
    b'No such process',
    b'Interrupted function call',
    b'Input/output error',
    b'No such device or address',
    b'Arg list too long',
    b'Exec format error',
    b'Bad file descriptor',
    b'No child processes',
    b'Resource temporarily unavailable',
    b'Not enough space',
    b'Permission denied',
    b'Bad address',
    b'Unknown error',
    b'Resource device',
    b'File exists',
    b'Improper link',
    b'No such device',
    b'Not a directory',
    b'Is a directory',
    b'Invalid argument',
    b'Too many open files in system',
    b'Too many open files',
    b'Inappropriate I/O control operation',
    b'Unknown error',
    b'File too large',
    b'No space left on device',
    b'Invalid seek',
    b'Read-only file system',
    b'Too many links',
    b'Broken pipe',
    b'Domain error',
    b'Result too large',
    b'Unknown error',
    b'Resource deadlock avoided',
    b'Unknown error',
    b'Filename too long',
    b'No locks available',
    b'Function not implemented',
    b'Directory not empty',
    b'Illegal byte sequence',
)
EMPTY_ROWS = (b"",) * 15 + (b"?",)
SENTINEL = b"Unknown error"
EXTRA_ERRORS = (b'Unknown error', b'Unknown error', b'File exists', b'No such file or directory')
STDERR = b'probe: No such file or directory\nPermission denied\nFile exists\nunknown: Unknown error\nUnknown error\nbefore;'
EXPECTED = (struct.pack("<14I", *FIELDS) +
            b"".join(text.ljust(80, b"\0") for text in MESSAGES+EMPTY_ROWS+(SENTINEL,)+EXTRA_ERRORS) +
            STDERR.ljust(512, b"\0"))

if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, EXPECTED,
        data_symbols=DATA_SYMBOLS,
    ))
