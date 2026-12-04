"""Compare native VC80 standard streams with the Win2Win guest records."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "__iob_func", "freopen", "_wfreopen", "getchar", "fwrite", "fflush",
    "fclose", "fopen", "fgetc", "fputc", "fseek", "_filbuf", "_flsbuf",
    "putc", "putchar", "_fputchar", "getc", "_fgetchar", "_errno",
}
RESULTS = (
    1, 257, 2, 2, 0, 1, 2, 1, 1, 5, 5, 0, 0, 1, 105, 114, 1, 1, 102, 1,
    2, 0, 0, 0, 33, 50, 51, 52, 53, 102, 115, 116, 0, 0xffffffff, 16,
)

if __name__ == "__main__":
    args = fixture_options()
    expected = struct.pack(f"<{len(RESULTS)}I", *RESULTS)
    status = compare_fixture(
        args, Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected,
        data_symbols={"_iob"},
    )
    if status == 0:
        root = Path(args.out)
        for name, content in {"stdout.bin": b"first!2345", "stderr.bin": b"error",
                              "file.bin": b"q"}.items():
            assert (root / "native" / name).read_bytes() == content
            assert (root / "translated" / name).read_bytes() == content
    raise SystemExit(status)
