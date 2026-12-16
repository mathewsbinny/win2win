"""Exercise a retired prefix and deferred stack fault inside two guest callbacks."""
import json
from pathlib import Path
import shutil
import subprocess

from crt_case_program import fixture_options, refresh_project
from fixtures import with_imports
from winsock_program import run


def test_image():
    code = bytes.fromhex("e81b000000 c3").ljust(0x20, b"\xcc")
    code += bytes.fromhex("ff15a0204000 c3").ljust(0x20, b"\xcc")
    code += bytes.fromhex("ff15a4204000 c3").ljust(0x20, b"\xcc")
    code += bytes.fromhex("e81b000000 c3").ljust(0x20, b"\xcc")
    code += bytes.fromhex("ff0580214000 50 a3fc0f0300 58 a180214000 c3")
    return with_imports(code)


def main():
    args = fixture_options()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".cpp")
    image = out / "nested-callback.exe"
    image.write_bytes(test_image())
    project = out / "project"
    refresh_project(args.tool, image, project,
                    seeds=("--entry-only", "--function-lift", "--fast-codegen", "--experimental-deferred-cpp-stack",
                           "--seed", "0x401040", "--seed", "0x401060"))
    shutil.copyfile(source, project / "main.cpp")
    results = []
    for mode, hardware in (("software", "OFF"), ("hardware", "ON")):
        build = out / mode
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             "-DWIN2WIN_OUTPUT_NAME=nested_callback_fault", f"-DWIN2WIN_SOURCE={source.parents[1]}",
             f"-DWIN2WIN_HW_FAULT_MEM={hardware}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "6"], out)
        result = subprocess.run([build / "nested_callback_fault.exe", image], cwd=out,
                                text=True, capture_output=True, timeout=40, check=False)
        if result.returncode:
            raise RuntimeError(f"{mode} nested callback fixture failed\n{result.stdout}\n{result.stderr}")
        observations = [json.loads(line) for line in result.stdout.splitlines()]
        assert len(observations) == 2 and [row["repaired"] for row in observations] == [False, True]
        for row in observations:
            hints = row["process"]["indirect_site_trace"]["rows"]
            assert [(hint["source"], hint["kind"]) for hint in hints] == [(0x401020, "call"), (0x401040, "call")], hints
            assert row["process"]["fallback_interpreted_instructions"] == 0
        (out / f"{mode}-observations.json").write_text(json.dumps(observations, indent=2) + "\n", encoding="utf-8")
        results.append(observations)
    assert results[0] == results[1], "hardware and software callback observations differ"
    print("Nested import calls, deferred fault, exact retry and original return stack match in both memory modes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
