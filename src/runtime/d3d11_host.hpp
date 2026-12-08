#pragma once

#include "win2win/process.hpp"
#include <memory>

#ifdef _WIN32
struct ID3D11Device;
struct ID3D11DeviceContext;
struct ID3D11Texture2D;
#endif

namespace wr {
class Process;

#ifdef _WIN32
struct D3d11Host {
    virtual ~D3d11Host() = default;
    virtual ID3D11Device* native_device(U32 token) = 0;
    virtual ID3D11DeviceContext* native_context(U32 token) = 0;
    virtual ID3D11Texture2D* native_texture11(U32 token) = 0;
    virtual U32 wrap_texture11(ID3D11Texture2D& texture) = 0;
};

std::shared_ptr<D3d11Host> install_direct3d11(Process& p);
#endif

}
