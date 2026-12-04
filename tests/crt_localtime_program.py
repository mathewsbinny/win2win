"""Compare local calendar calls in the same Windows timezone against native VC80."""
from pathlib import Path

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_localtime32", "_localtime64", "_localtime64_s", "_mktime32", "_mktime64",
    "_ctime64", "_gmtime32", "_errno", "_set_invalid_parameter_handler",
}


if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, None,
    ))
