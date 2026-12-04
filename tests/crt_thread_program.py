"""Compare native MSVCR80 thread lifecycle with Win2Win's guest scheduler."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_beginthread", "_beginthreadex", "_endthread", "_endthreadex",
    "_errno", "_set_invalid_parameter_handler",
}
RESULTS = (
    42, 0, 0, 6,       # Basic return closes the original handle.
    42, 0, 0, 6,       # _endthread does the same.
    42, 51, 1, 0,      # _endthreadex leaves its original handle open.
    1, 258, 1, 43, 61, # Extended: inherit, suspended, resume, return, parent errno.
    1, 258, 1, 0, 61,  # _endthread from an extended worker.
    1, 258, 1, 53, 61, # _endthreadex from an extended worker.
    0xffffffff, 22, 0, 0, 22, 2,
)

if __name__ == "__main__":
    record = struct.pack(f"<{len(RESULTS)}I", *RESULTS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, record,
    ))
