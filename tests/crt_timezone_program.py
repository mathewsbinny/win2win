"""Verify per-process VC80 TZ overrides and guest ABI with native PE32."""
from pathlib import Path

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "__daylight", "__timezone", "_get_tzname", "_tzset", "_putenv_s",
    "_localtime64", "_mktime64", "_ctime64", "_errno", "_set_invalid_parameter_handler", "strftime",
}


if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, None,
    ))
