"""Inspect authored PE32 executable/DLL bundles without running or generating them."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

from crt_case_program import fixture_options
from crt_program import visual_studio
from pe_delay_forward_program import local_fixture
from winsock_program import run


def main():
    args = fixture_options()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    local_fixture(out, Path(__file__).with_name("pe_delay_forward_program.c").resolve())
    primary, helper, facade = (out / name for name in ("fixture.exe", "helper.dll", "front.dll"))
    digests = {image.name: hashlib.sha256(image.read_bytes()).hexdigest()
               for image in (primary, helper, facade)}
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "direct.c").write_text(
        "#include <windows.h>\n"
        "__declspec(dllimport) int __stdcall late_calc(int, int);\n"
        "__declspec(dllimport) extern int late_value;\n"
        "void __cdecl probe(void) { ExitProcess(late_calc(7,5)+late_value); }\n"
    )
    build = out / "build-direct.cmd"
    build.write_text(
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@cl /nologo /O1 /GS- /arch:IA32 direct.c /Fe:direct.exe /link /NODEFAULTLIB "
        "/BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE /BASE:0x400000 /FIXED:NO kernel32.lib helper.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(build)], out)

    def report(command, image, options=(), status=0):
        process = subprocess.run([args.tool, command, str(image), *options], cwd=out,
                                 capture_output=True, text=True, timeout=20, check=False)
        assert process.returncode == status, process.stderr
        return json.loads(process.stdout)

    binding = ("--module", str(facade), "--module", str(helper))
    unbundled = report("imports", primary, ("--module", str(helper)))
    assert unbundled["schema"] == "win2win.imports.v1"
    assert unbundled["input_sha256"] == digests[primary.name]
    assert {(entry["symbol"], entry["binding"], entry["support"]) for entry in unbundled["delay_imports"]} == {
        ("#12", "unbundled_delay", "missing"), ("_late_sum@8", "unbundled_delay", "missing"),
    }
    assert any(entry["symbol"] == "ExitProcess" and entry["binding"] == "registered_bridge" and
               entry["support"] == "function" for entry in unbundled["imports"])
    assert unbundled["modules"][0]["input_sha256"] == digests[helper.name]
    assert unbundled["modules"][0]["base"] != 0x400000

    bundled = report("imports", primary, binding)
    assert all(entry["binding"] == "lifted" and entry["support"] == "function" and
               entry["target_module"] == helper.name and entry["target_address"] >= unbundled["modules"][0]["base"]
               for entry in bundled["delay_imports"])
    assert len(bundled["delay_imports"]) == 2
    assert [module["name"] for module in bundled["modules"]] == [facade.name, helper.name]
    direct = report("imports", out / "direct.exe", ("--module", str(helper)))
    assert {(entry["symbol"], entry["binding"], entry["support"]) for entry in direct["imports"] if
            entry["dll"].lower() == helper.name} == {
        ("_late_calc@8", "lifted", "function"), ("late_value", "lifted", "data"),
    }

    coverage = report("coverage", primary, binding)
    assert coverage["schema"] == "win2win.coverage.v1" and not coverage["budget_exhausted"]
    images = {image["name"]: image for image in coverage["images"]}
    assert images.keys() == digests.keys()
    assert {name: image["input_sha256"] for name, image in images.items()} == digests
    assert coverage["admitted_instructions"] == sum(row["admitted_instructions"] for row in images.values())
    assert coverage["supported_instruction_sites"] == coverage["supported_instruction_forms"] == sum(
        row["supported_instruction_sites"] for row in images.values()
    )
    assert images[helper.name]["supported_instruction_sites"] > 0
    assert images[helper.name]["base"] == unbundled["modules"][0]["base"]
    assert images[facade.name]["scanned"] and images[facade.name]["admitted_instructions"] == 0
    old = report("coverage", primary)
    assert "images" not in old and "supported_instruction_sites" not in old
    assert old["admitted_instructions"] == images[primary.name]["admitted_instructions"]
    limited = report("coverage", primary, (*binding, "--max-instructions", "1"), status=3)
    assert limited["budget_exhausted"]
    assert any(image["kind"] == "dll" and not image["scanned"] and image["budget_exhausted"]
               for image in limited["images"])

    alias = out / "protected-report.json"
    alias.unlink(missing_ok=True)
    protected = [helper]
    try:
        os.link(helper, alias)
    except PermissionError:
        # The Windows desktop sandbox can block hard link creation.
        pass
    else:
        protected.append(alias)
    for output in protected:
        rejected = subprocess.run([args.tool, "imports", str(primary), str(output), "--module", str(helper)],
                                  cwd=out, capture_output=True, text=True, timeout=20, check=False)
        assert rejected.returncode == 1 and "refusing to overwrite an input module" in rejected.stderr
    assert hashlib.sha256(helper.read_bytes()).hexdigest() == digests[helper.name]
    alias.unlink(missing_ok=True)
    assert not any((out / path).exists() for path in ("project", "forward.bin", "forward-detach.bin"))
    print("Verified bundled imports, forwarders, coverage site counts, partial scans, and input protection.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
