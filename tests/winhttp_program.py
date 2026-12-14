"""Compare native PE32 and translated x64 WinHTTP calls on loopback."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from crt_program import visual_studio
from winsock_program import run


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if (self.path != "/probe" or data != b"A\x00B\xff"
                or self.headers.get("X-Win2Win") != "fixture"
                or "application/octet-stream" not in self.headers.get("Accept", "")):
            self.send_error(400)
            return
        body = b"\x19\x00\x43\x80\xfe"
        self.send_response(201)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Response", "one")
        self.send_header("X-Response", "two")
        self.send_header("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def compare(args, out, port):
    source = Path(__file__).resolve().with_name("winhttp_program.c")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    flags = "/Od /DTEST_CALLBACKS" if args.callbacks else "/O1"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /GS- /DTEST_PORT={port} {flags} "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib winhttp.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], out)

    if args.callbacks:
        result = subprocess.run([args.tool, "cfg", str(fixture)], cwd=out, capture_output=True,
                                text=True, check=True, timeout=60)
        graph = json.loads(result.stdout)
        callbacks = {edge["to"] for edge in graph["edges"] if edge["kind"] == "winhttp_status_static"}
        assert len(callbacks) == 2, callbacks
    report = out / "process.json"
    with TemporaryDirectory(prefix="winhttp-", dir=out) as generated:
        project = Path(generated) / "project"
        build = project / "build"
        run([args.tool, "project", str(fixture), str(project)], out)
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             "-DWIN2WIN_OUTPUT_NAME=recompiled_program",
             f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
        run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(out),
             "--budget", "100000", "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    completed = {entry["symbol"] for entry in evidence["api_dispatch_totals"]
                 if entry["dll"] == "winhttp.dll" and entry["completed"]}
    expected = {
        "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest",
        "WinHttpReceiveResponse", "WinHttpQueryHeaders", "WinHttpQueryDataAvailable",
        "WinHttpReadData", "WinHttpCloseHandle",
    }
    if args.callbacks:
        expected.add("WinHttpSetStatusCallback")
        callbacks = [entry for entry in evidence["api_dispatch_totals"]
                     if entry["dll"] == "winhttp.dll" and entry["symbol"] == "WinHttpSetStatusCallback"]
        assert len(callbacks) == 1 and callbacks[0]["completed"] == 4, callbacks
    assert completed == expected, completed


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--callbacks", action="store_true")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            compare(args, out, server.server_port)
        finally:
            server.shutdown()
            thread.join()
    scope = " with status callbacks" if args.callbacks else ""
    print(f"Native PE32 and translated x64 passed synchronous WinHTTP conformance{scope}.")


if __name__ == "__main__":
    main()
