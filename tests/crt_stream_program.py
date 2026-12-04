"""Compare buffered MSVCR80 streams with the translated x64 runtime."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "fopen", "_wfopen", "fclose", "fflush", "fread", "fwrite", "fseek", "_fseeki64",
    "ftell", "_ftelli64", "feof", "ferror", "clearerr", "fgetc", "fgets", "ungetc", "_errno",
}
RESULTS = (
    7, 0, 7, 0, 65, 90, 90, 1, 0, 66, 10, 0, 1, 255, 67, 68, 16, 0, 0,
    0, 16, 1, -1, 22, 0, 1, 0, 65, -1, 73, 0, 0, 0, 1, 2,
    2, 0, 0, 3, 81, 13, 10,
)

if __name__ == "__main__":
    expected = struct.pack(f"<{len(RESULTS)}i", *RESULTS)
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected,
    ))
