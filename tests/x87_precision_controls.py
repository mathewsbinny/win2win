"""Compare x87 precision-control transitions against an authored native PE32."""

from hashlib import sha256
import json
from pathlib import Path

from crt_case_program import fixture_options, refresh_project
from crt_initializer_startup import run as run_expected
from crt_program import visual_studio
from winsock_program import run


SUCCESS = 42
CONTROL_WORD_VECTORS = 68


def main():
    args = fixture_options()
    assembly = Path(__file__).with_suffix(".asm").resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@ml /nologo /c /coff /Fofixture.obj "{assembly}"\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@link /nologo /machine:x86 /nodefaultlib /entry:probe /subsystem:console "
        "/dynamicbase /fixed:no /safeseh:no /brepro /out:fixture.exe fixture.obj\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    image = out / "fixture.exe"
    run_expected([str(image)], expected=SUCCESS, cwd=out)

    project = out / "project"
    build = out / "build"
    reports = []
    for label, options in (("exact", ()), ("fast", ("--fast-x87",))):
        refresh_project(args.tool, image, project, seeds=("--function-lift", *options))
        uses_fast_arithmetic = any(b"wr::f87_arithmetic_memory<" in unit.read_bytes()
                                   for unit in project.glob("fn_group_*.cpp"))
        if uses_fast_arithmetic != (label == "fast"):
            raise RuntimeError(f"{label} project generated the wrong x87 arithmetic path")
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             "-DWIN2WIN_OUTPUT_NAME=recompiled_program", f"-DWIN2WIN_SOURCE={assembly.parents[1]}",
             f"-DCMAKE_C_COMPILER={args.cxx}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "6"], out)
        report = out / f"{label}-process.json"
        run_expected([str(build / "recompiled_program.exe"), str(image), "--offline",
                      "--full-exit-code", "--report", str(report), "--quiet-report"],
                     expected=SUCCESS, cwd=out)
        reports.append(report.read_bytes())

    evidence = json.loads(reports[0])
    if reports[0] != reports[1] or evidence["fallback_interpreted_instructions"]:
        raise RuntimeError("Exact and fast dispatch reports differ or include interpreter fallback")
    summary = {"fixture_sha256": sha256(image.read_bytes()).hexdigest(),
               "control_word_vectors": CONTROL_WORD_VECTORS, "sticky_precision_transition_matched": True,
               "native_exit": SUCCESS, "exact_exit": SUCCESS, "fast_exit": SUCCESS,
               "translated_report_sha256": sha256(reports[0]).hexdigest(),
               "guest_instructions": evidence["guest_instructions"],
               "fallback_interpreted_instructions": 0}
    (out / "precision-parity.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Native, exact, and fast x87 passed all {CONTROL_WORD_VECTORS} vectors and the sticky flag transition.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
