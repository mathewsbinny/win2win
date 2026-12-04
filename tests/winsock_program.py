"""Exercise Winsock through native PE32 and generated x64 fixtures."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from crt_program import visual_studio


WS2_ORDINALS = dict(enumerate((
    b"accept", b"bind", b"closesocket", b"connect", b"getpeername", b"getsockname",
    b"getsockopt", b"htonl", b"htons", b"ioctlsocket", b"inet_addr", b"inet_ntoa",
    b"listen", b"ntohl", b"ntohs", b"recv", b"recvfrom", b"select", b"send",
    b"sendto", b"setsockopt", b"shutdown", b"socket",
), start=1))
WS2_ORDINALS.update({
    57: b"gethostname", 111: b"WSAGetLastError", 115: b"WSAStartup",
    116: b"WSACleanup", 151: b"__WSAFDIsSet",
})
TRANSPORT_ORDINALS = tuple(WS2_ORDINALS)
LOOKUP_ORDINALS = (8, 51, 52, 53, 111, 115, 116)
LOOKUP_EVENTS = ("WSACreateEvent", "WSACloseEvent", "WSASetEvent", "WSAResetEvent",
                 "WSAWaitForMultipleEvents")
WS2_ORDINALS.update({
    51: b"gethostbyaddr", 52: b"gethostbyname", 53: b"getprotobyname", 101: b"WSAAsyncSelect",
})


def import_by_ordinal(input_path, output_path):
    """Rewrite only the import lookup entries of this test's generated PE32."""
    image = bytearray(input_path.read_bytes())
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    assert image[pe:pe + 4] == b"PE\0\0"
    section_count = struct.unpack_from("<H", image, pe + 6)[0]
    optional_size = struct.unpack_from("<H", image, pe + 20)[0]
    optional = pe + 24
    assert struct.unpack_from("<H", image, optional)[0] == 0x10B
    sections = [
        struct.unpack_from("<III", image, optional + optional_size + index * 40 + 12)
        for index in range(section_count)
    ]

    def file_offset(rva):
        return next(offset + rva - address for address, size, offset in sections
                    if address <= rva < address + size)

    def string(rva):
        offset = file_offset(rva)
        return bytes(image[offset:image.index(0, offset)])

    ordinal_by_name = {name: ordinal for ordinal, name in WS2_ORDINALS.items()}
    descriptor = file_offset(struct.unpack_from("<I", image, optional + 104)[0])
    while True:
        lookup, _, _, name, iat = struct.unpack_from("<IIIII", image, descriptor)
        if not name:
            raise RuntimeError("Missing Winsock imports in the PE32 fixture")
        if string(name).lower() == b"ws2_32.dll":
            break
        descriptor += 20
    index = 0
    while True:
        rva = struct.unpack_from("<I", image, file_offset((lookup or iat) + index * 4))[0]
        if not rva:
            break
        if rva & 0x80000000:
            ordinal = rva & 0xFFFF
            assert ordinal in WS2_ORDINALS
        else:
            ordinal = ordinal_by_name.get(string(rva + 2))
            if ordinal is None:
                index += 1
                continue
        entry = 0x80000000 | ordinal
        for table in {lookup or iat, iat}:
            struct.pack_into("<I", image, file_offset(table + index * 4), entry)
        index += 1
    assert index
    output_path.write_bytes(image)


def run(command, cwd):
    result = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"{command[0]} exited with {result.returncode}\n{result.stdout}\n{result.stderr}")


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--mode", choices=("transport", "lookup", "overlapped", "async-select"), default="transport")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    filename = {
        "transport": "winsock_program.c",
        "lookup": "winsock_lookup.c",
        "overlapped": "winsock_overlapped.c",
        "async-select": "winsock_async_select.c",
    }[args.mode]
    source = Path(__file__).resolve().with_name(filename)
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib ws2_32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    ordinal_fixture = out / "ordinal-fixture.exe"
    import_by_ordinal(fixture, ordinal_fixture)
    run([str(fixture)], out)
    run([str(ordinal_fixture)], out)

    seeds = []
    if args.mode == "async-select":
        procedure = re.search(r"\b_socket_window@16\s+([0-9a-fA-F]{8})\b", (out / "fixture.map").read_text())
        if not procedure:
            raise RuntimeError("Missing window procedure in fixture.map")
        seeds = ["--seed", "0x" + procedure[1]]
    if args.mode == "overlapped":
        callback = re.search(r"\b_completed@16\s+([0-9a-fA-F]{8})\b", (out / "fixture.map").read_text())
        if not callback:
            raise RuntimeError("Missing Winsock completion routine in fixture.map")
        cfg = out / "cfg.json"
        run([args.tool, "cfg", str(ordinal_fixture), str(cfg)], out)
        graph = json.loads(cfg.read_text())
        assert any(edge["kind"] == "winsock_completion_static" and edge["to"] == int(callback[1], 16)
                   for edge in graph["edges"])
    report = out / "process.json"
    with TemporaryDirectory(prefix="winsock-", dir=out) as generated:
        project = Path(generated) / "project"
        build = project / "build"
        run([args.tool, "project", str(ordinal_fixture), str(project), *seeds], out)
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
        run([str(build / "recompiled_program.exe"), str(ordinal_fixture), "--root", str(out),
             "--budget", "100000", "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    dispatches = {entry["symbol"]: entry for entry in evidence["api_dispatch_totals"]
                  if entry["dll"] == "ws2_32.dll"}
    expected = {
        "transport": TRANSPORT_ORDINALS,
        "lookup": LOOKUP_ORDINALS,
        "overlapped": (2, 3, 6, 8, 20, 23, 111, 115, 116),
        "async-select": (1, 2, 3, 4, 6, 8, 10, 13, 16, 17, 19, 20, 22, 23, 101, 111, 115, 116),
    }[args.mode]
    for ordinal in expected:
        assert dispatches[f"#{ordinal}"]["completed"], dispatches
    if args.mode == "lookup":
        for name in LOOKUP_EVENTS:
            assert dispatches[name]["completed"], dispatches
    if args.mode == "overlapped":
        for name in ("WSARecv", "WSARecvFrom", "WSAGetOverlappedResult", "WSAIoctl"):
            assert dispatches[name]["completed"], dispatches
    print(f"Native PE32 and generated x64 passed Winsock {args.mode} conformance.")


if __name__ == "__main__":
    main()
