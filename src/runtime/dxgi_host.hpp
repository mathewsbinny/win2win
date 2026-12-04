#pragma once
#include <cstdint>
#include <functional>

#ifdef _WIN32
struct IDXGIAdapter;
struct ID3D11Device;
struct ID3D11Texture2D;

namespace wr {
class Process;

// Lookups are host-only, borrowed handles. They are valid during synchronous
// calls and never exposed through a guest pointer.
using DxgiAdapterLookup=std::function<IDXGIAdapter*(std::uint32_t)>;
using D3D11DeviceLookup=std::function<ID3D11Device*(std::uint32_t)>;
using D3D11TextureWrap=std::function<std::uint32_t(ID3D11Texture2D&)>;
DxgiAdapterLookup install_dxgi(Process&,D3D11DeviceLookup,D3D11TextureWrap);
}
#endif
