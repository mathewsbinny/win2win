"""Require native and cross-build FP generators to emit the same files."""

import argparse
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--native", type=Path, required=True)
    args = cli.parse_args()
    portable = Path(__file__).resolve().parents[1] / "tools/generate_fp_asm.py"
    with TemporaryDirectory(prefix="win2win-fp-parity-") as temp:
        for abi in ("sysv", "win64"):
            left = Path(temp) / abi / "native"
            right = Path(temp) / abi / "portable"
            subprocess.run([str(args.native.resolve()), "--out", str(left), "--gas-abi", abi], check=True)
            subprocess.run([sys.executable, "-B", str(portable), "--out", str(right), "--gas-abi", abi],
                           check=True)
            for filename in ("x87_helpers.S", "x87_helpers.asm", "x87_dispatch.hpp"):
                if (left / filename).read_bytes() != (right / filename).read_bytes():
                    cli.exit(1, f"{abi}: C++ and Python output differ for {filename}\n")
            print(f"{abi}: FP helper assembly and dispatch header match")


if __name__ == "__main__":
    main()
