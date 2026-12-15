"""Compare native PE32 DXGI 1.0 adapter discovery with the Win2Win guest."""
import argparse
import csv
import json
from pathlib import Path
import struct
import re

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_suffix(".c").resolve()
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "dxgi_fixture.hlsl").write_text(
        "float4 vertex(float4 input : TEXCOORD0) : SV_Position { return input; }\n"
        "float4 pixel() : SV_Target { return float4(0.25, 0.5, 0.75, 1.0); }\n",
        encoding="ascii",
    )
    (out / "build-oracle.cmd").write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@fxc /nologo /T vs_4_0 /E vertex /Vn dxgi_vs /Fh dxgi_vs.h dxgi_fixture.hlsl\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@fxc /nologo /T ps_4_0 /E pixel /Vn dxgi_ps /Fh dxgi_ps.h dxgi_fixture.hlsl\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /I . "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib dxguid.lib uuid.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)
    fixture = out / "fixture.exe"
    original, translated = out / "native", out / "translated"
    for folder in (original, translated):
        folder.mkdir(exist_ok=True)
    run([str(fixture)], original)
    project = out / "project"
    build = project / "build"
    symbol = re.search(r"\b_dxgi_window@16\s+([0-9a-fA-F]{8})\b", (out / "fixture.map").read_text())
    assert symbol, "Missing native window callback"
    refresh_project(args.tool, fixture, project, seeds=["--seed", "0x" + symbol[1]])
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "6"], out)
    report = translated / "process.json"
    present_timing = translated / "present-timing.csv"
    recompiled = build / f"{fixture.stem} Recompiled.exe"
    run([str(recompiled), str(fixture), "--root", str(translated),
         "--allow-write", "--profile-boundaries", "--present-timing", str(present_timing),
         "--report", str(report)], out)

    native = list(struct.iter_unpack("<I", (original / "record.bin").read_bytes()))
    guest = list(struct.iter_unpack("<I", (translated / "record.bin").read_bytes()))
    # The last five values report host-dependent row and slice pitches. Resource
    # contents must match even when native and translated mappings use different pitches.
    native, guest = native[:-5], guest[:-5]
    assert len(native) == len(guest), (native, guest)
    assert native == guest, [(i, before, after) for i, (before, after) in enumerate(zip(native, guest))
                              if before != after]
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    with present_timing.open(newline="") as stream:
        timings = list(csv.DictReader(stream))
    assert timings, "Present timing file contains no samples"
    for timing in timings:
        assert int(timing["start_qpc"]) > 0, timing
        assert int(timing["present_duration_qpc"]) >= 0, timing
        assert int(timing["thread_id"]) > 0, timing
        assert int(timing["qpc_frequency"]) > 0, timing
    expected = {"CreateDXGIFactory", "IDXGIFactory::EnumAdapters", "IDXGIAdapter::GetDesc", "IDXGIAdapter::EnumOutputs",
                "D3D11CreateDevice", "IDXGIFactory::CreateSwapChain",
                "IDXGISwapChain::GetBuffer", "IDXGISwapChain::Present", "ID3D11Device::CreateTexture2D",
                "ID3D11Device::CreateRenderTargetView", "ID3D11Device::CreateShaderResourceView",
                "ID3D11Device::CreateDepthStencilView", "ID3D11DeviceContext::OMSetRenderTargets",
                "ID3D11Device::CreateBuffer", "ID3D11Buffer::GetDesc",
                "ID3D11DeviceContext::RSSetViewports", "ID3D11DeviceContext::RSSetScissorRects",
                "ID3D11DeviceContext::PSSetShaderResources", "ID3D11DeviceContext::VSSetShaderResources",
                "ID3D11DeviceContext::CSSetShaderResources", "ID3D11DeviceContext::PSSetConstantBuffers",
                "ID3D11DeviceContext::VSSetConstantBuffers", "ID3D11DeviceContext::ClearRenderTargetView",
                "ID3D11DeviceContext::ClearDepthStencilView", "ID3D11DeviceContext::Map", "ID3D11DeviceContext::Unmap",
                "ID3D11DeviceContext::CopyResource", "ID3D11Device::CreateVertexShader",
                "ID3D11Device::CreatePixelShader", "ID3D11Device::CreateInputLayout",
                "ID3D11Device::CreateSamplerState", "ID3D11Device::CreateRasterizerState",
                "ID3D11Device::CreateDepthStencilState", "ID3D11Device::CreateBlendState", "ID3D11Device::CreateQuery",
                "ID3D11DeviceContext::VSSetShader", "ID3D11DeviceContext::PSSetShader",
                "ID3D11DeviceContext::PSSetSamplers", "ID3D11DeviceContext::IASetInputLayout",
                "ID3D11DeviceContext::IASetVertexBuffers", "ID3D11DeviceContext::IASetPrimitiveTopology",
                "ID3D11DeviceContext::RSSetState", "ID3D11DeviceContext::OMSetDepthStencilState",
                "ID3D11DeviceContext::OMSetBlendState", "ID3D11DeviceContext::Begin",
                "ID3D11DeviceContext::Draw", "ID3D11DeviceContext::DrawIndexed",
                "ID3D11DeviceContext::DrawIndexedInstanced", "ID3D11DeviceContext::DrawInstanced",
                "ID3D11DeviceContext::IASetIndexBuffer", "ID3D11DeviceContext::VSSetSamplers",
                "ID3D11DeviceContext::GSSetShader", "ID3D11DeviceContext::GSSetConstantBuffers",
                "ID3D11DeviceContext::GSSetShaderResources", "ID3D11DeviceContext::GSSetSamplers",
                "ID3D11DeviceContext::CSSetShader", "ID3D11DeviceContext::CSSetConstantBuffers",
                "ID3D11DeviceContext::CSSetSamplers", "ID3D11DeviceContext::CopySubresourceRegion",
                "ID3D11DeviceContext::GenerateMips", "ID3D11DeviceContext::Flush", "ID3D11DeviceContext::ClearState",
                "ID3D11DeviceContext::End", "ID3D11DeviceContext::GetData",
                "ID3D11DeviceContext::UpdateSubresource", "ID3D11Device::CreateTexture3D",
                "ID3D11Device::CheckFeatureSupport"}
    observed = {item["symbol"] for item in evidence["api_dispatch_totals"] if item["completed"]}
    assert expected <= observed, observed
    play = out / "play-profiled"
    play.mkdir(exist_ok=True)
    play_report = play / "process.json"
    run([str(recompiled), str(fixture), "--root", str(play), "--allow-write",
         "--play", "--profile-boundaries", "--report", str(play_report)], out)
    play_records = [value for value, in struct.iter_unpack("<I", (play / "record.bin").read_bytes())]
    assert [(value,) for value in play_records[:-5]] == native
    first_r8, second_r8, rgba, volume_row, volume_slice = play_records[-5:]
    assert min(first_r8, second_r8) >= 8 and rgba >= 16
    assert volume_row >= 4 and volume_slice >= volume_row + 4
    expected_readback = (3 * (first_r8 + second_r8) + 16 + rgba + 16 + 16 + 4096
                         + volume_slice + volume_row + 4)
    for data, readback, writeback in (
            (evidence, 0, 0),
            (json.loads(play_report.read_text()), expected_readback, 4096)):
        rows = {row["api"].partition("!")[2]: row for row in data["boundary_profile"]}
        for symbol, to_guest, from_guest in (
                ("ID3D11Device::CreateBuffer", 0, 48 + 6 + 16),
                ("ID3D11Device::CreateTexture2D", 0, 4 + 3 * 12 + 8),
                ("ID3D11Device::CreateTexture3D", 0, 24 + 8 + 4),
                ("ID3D11DeviceContext::UpdateSubresource", 0, 44 + 5 + 32 + 8 + 16 + 8 + 18),
                ("ID3D11DeviceContext::Map", readback, 0),
                ("ID3D11DeviceContext::Unmap", 0, writeback)):
            row = rows[symbol]
            assert (row["payload_to_guest_bytes"], row["payload_from_guest_bytes"]) == (
                to_guest, from_guest), row
    print(f"Native PE32 and translated x64 matched {len(native)} DXGI and D3D11 startup records.")
    print(f"D3D11 pooled readback copied {expected_readback} bytes; writeback copied 4096 bytes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
