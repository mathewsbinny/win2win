"""Compare native VC80 narrow printf buffers and redirected stream output."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_snprintf", "_snprintf_s", "_vsnprintf", "_vsnprintf_s", "sprintf_s", "vsprintf",
    "vsprintf_s", "printf", "fprintf", "vprintf", "vfprintf", "__iob_func", "freopen",
    "fclose", "_set_invalid_parameter_handler", "_errno",
}
SAMPLES = (
    (-1, 34, 0, 0, 0x78636261, 0x78787878),
    (3, 34, 0, 0, 0x78636261, 0x78787878),
    (3, 73, 0, 0, 0x00636261, 0x78787878),
    (-1, 34, 0, 0, 0x78787878, 0x78787878),
    (3, 73, 0, 0, 0x78787878, 0x78787878),
    (-1, 34, 1, 34, 0x78006200, 0x78787878),
    (-1, 34, 1, 34, 0x78006200, 0x78787878),
    (2, 73, 0, 0, 0x78006261, 0x78787878),
    (-1, 73, 0, 0, 0x78006261, 0x78787878),
    (-1, 34, 1, 34, 0x00636200, 0x78787878),
    (-1, 73, 0, 0, 0x00636261, 0x78787878),
    (-1, 73, 0, 0, 0x78787800, 0x78787878),
    (0, 73, 0, 0, 0x78787878, 0x78787878),
    (3, 73, 0, 0, 0x00636261, 0x78787878),
    (-1, 22, 1, 22, 0x78787878, 0x78787878),
    (4, 73, 0, 0, 0x332d3a76, 0x78787800),
    (-1, 34, 0, 0, 0x78636261, 0x78787878),
    (-1, 34, 1, 34, 0x30303000, 0x00303030),
    (-1, 73, 0, 0, 0x00636261, 0x78787878),
    (-1, 73, 0, 0, 0x78006261, 0x78787878),
    (6, 73, 0, 0, 0x6c756e28, 0x7800296c),
    (3, 73, 0, 0, 0x00003531, 0x78787878),
    (5, 73, 0, 0, 0x2e312020, 0x78780033),
)

if __name__ == "__main__":
    args = fixture_options()
    expected = b"".join(struct.pack("<4i2I", *sample) for sample in SAMPLES)
    status = compare_fixture(
        args, Path(__file__).resolve().with_suffix(".c"), FUNCTIONS, expected,
    )
    if status == 0:
        root = Path(args.out)
        output = b"x:-5|[4294967297]#000a:Z:"
        for profile in ("native", "translated"):
            assert (root / profile / "formatted.bin").read_bytes() == output
    raise SystemExit(status)
