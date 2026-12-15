#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include "dxgi_vs.h"
#include "dxgi_ps.h"

typedef HRESULT (WINAPI *FactoryProc)(REFIID,void**);

int _fltused;

static DWORD records[320];
static DWORD count;
static UINT readback_pitches[5];
#define RECORD(value) records[count++]=(DWORD)(value)

static DXGI_MODE_DESC modes[256];

static ID3D11Device* check_device(IDXGIAdapter* adapter) {
    HMODULE module=LoadLibraryA("d3d11.dll");
    RECORD(module!=NULL);
    if(!module)return NULL;
    const PFN_D3D11_CREATE_DEVICE create=(PFN_D3D11_CREATE_DEVICE)GetProcAddress(module,"D3D11CreateDevice");
    RECORD(create!=NULL);
    if(!create)ExitProcess(17);
    const D3D_FEATURE_LEVEL level=D3D_FEATURE_LEVEL_11_0;
    D3D_FEATURE_LEVEL chosen=0;
    ID3D11Device* device=NULL;
    ID3D11DeviceContext* context=NULL;
    const HRESULT created=create(adapter,D3D_DRIVER_TYPE_UNKNOWN,NULL,D3D11_CREATE_DEVICE_SINGLETHREADED,
                                 &level,1,D3D11_SDK_VERSION,&device,&chosen,&context);
    RECORD(created);
    RECORD(device!=NULL);
    RECORD(context!=NULL);
    if(SUCCEEDED(created) && device) {
        RECORD(chosen);
        RECORD(ID3D11Device_GetFeatureLevel(device));
        RECORD(ID3D11Device_GetCreationFlags(device));
        D3D11_FEATURE_DATA_D3D10_X_HARDWARE_OPTIONS hardware={0};
        RECORD(ID3D11Device_CheckFeatureSupport(device,D3D11_FEATURE_D3D10_X_HARDWARE_OPTIONS,
                                                &hardware,sizeof(hardware)));
        RECORD(hardware.ComputeShaders_Plus_RawAndStructuredBuffers_Via_Shader_4_x);
        DWORD canary=0x13572468u;
        RECORD(ID3D11Device_CheckFeatureSupport(device,D3D11_FEATURE_D3D10_X_HARDWARE_OPTIONS,
                                                &canary,sizeof(canary)-1));
        RECORD(canary);
        for(UINT sample=0;sample<=4;++sample) {
            UINT quality=0x11223344;
            RECORD(ID3D11Device_CheckMultisampleQualityLevels(device,DXGI_FORMAT_R8G8B8A8_UNORM,sample,&quality));
            RECORD(quality);
        }
    }
    if(context)ID3D11DeviceContext_Release(context);
    return device;
}

static void check_output(IDXGIAdapter* adapter,ID3D11Device* device) {
    IDXGIOutput* display=NULL;
    const HRESULT enumerated=IDXGIAdapter_EnumOutputs(adapter,0,&display);
    RECORD(enumerated);
    RECORD(display!=NULL);
    if(FAILED(enumerated) || !display)return;

    DXGI_OUTPUT_DESC desc;
    const HRESULT description=IDXGIOutput_GetDesc(display,&desc);
    RECORD(description);
    if(SUCCEEDED(description)) {
        DWORD name=0;
        for(UINT ch=0;ch<32 && desc.DeviceName[ch];++ch)name=name*33u+desc.DeviceName[ch];
        RECORD(name);
        RECORD(desc.DesktopCoordinates.left);
        RECORD(desc.DesktopCoordinates.top);
        RECORD(desc.DesktopCoordinates.right);
        RECORD(desc.DesktopCoordinates.bottom);
        RECORD(desc.AttachedToDesktop);
        RECORD(desc.Rotation);
        RECORD(desc.Monitor!=NULL);
        const HMONITOR first=desc.Monitor;
        RECORD(IDXGIOutput_GetDesc(display,&desc));
        RECORD(first==desc.Monitor);
    }

    UINT count=0;
    const HRESULT counted=IDXGIOutput_GetDisplayModeList(display,DXGI_FORMAT_R8G8B8A8_UNORM,1,&count,NULL);
    RECORD(counted);
    RECORD(count);
    if(SUCCEEDED(counted) && count && count<=256) {
        const HRESULT filled=IDXGIOutput_GetDisplayModeList(display,DXGI_FORMAT_R8G8B8A8_UNORM,1,&count,modes);
        RECORD(filled);
        RECORD(count);
        if(SUCCEEDED(filled) && count) {
            DXGI_MODE_DESC closest;
            const HRESULT matched=IDXGIOutput_FindClosestMatchingMode(display,&modes[0],&closest,(IUnknown*)device);
            RECORD(matched);
            if(SUCCEEDED(matched)) {
                RECORD(closest.Width);
                RECORD(closest.Height);
                RECORD(closest.RefreshRate.Numerator);
                RECORD(closest.RefreshRate.Denominator);
                RECORD(closest.Format);
                RECORD(closest.ScanlineOrdering);
                RECORD(closest.Scaling);
            }
        }
    }
    IDXGIOutput_Release(display);
}

LRESULT CALLBACK dxgi_window(HWND window,UINT message,WPARAM wparam,LPARAM lparam) {
    return DefWindowProcA(window,message,wparam,lparam);
}

static void check_shaders(ID3D11Device* device,ID3D11DeviceContext* context) {
    static const D3D11_INPUT_ELEMENT_DESC element={
        "TEXCOORD",0,DXGI_FORMAT_R32G32B32A32_FLOAT,0,0,D3D11_INPUT_PER_VERTEX_DATA,0
    };
    static const D3D11_SAMPLER_DESC sampler_desc={
        D3D11_FILTER_MIN_MAG_MIP_LINEAR,D3D11_TEXTURE_ADDRESS_CLAMP,D3D11_TEXTURE_ADDRESS_CLAMP,
        D3D11_TEXTURE_ADDRESS_CLAMP,0,4,D3D11_COMPARISON_NEVER,{0,0,0,0},-100,100
    };
    ID3D11VertexShader* vertex=NULL;
    ID3D11PixelShader* pixel=NULL;
    ID3D11InputLayout* layout=NULL;
    ID3D11SamplerState* sampler=NULL;
    RECORD(ID3D11Device_CreateVertexShader(device,dxgi_vs,sizeof(dxgi_vs),NULL,&vertex));
    RECORD(ID3D11Device_CreatePixelShader(device,dxgi_ps,sizeof(dxgi_ps),NULL,&pixel));
    RECORD(ID3D11Device_CreateInputLayout(device,&element,1,dxgi_vs,sizeof(dxgi_vs),&layout));
    RECORD(ID3D11Device_CreateSamplerState(device,&sampler_desc,&sampler));
    if(!vertex || !pixel || !layout || !sampler)ExitProcess(32);
    ID3D11Device* owner=NULL;
    ID3D11InputLayout_GetDevice(layout,&owner);
    RECORD(owner==device);
    ID3D11Device_Release(owner);
    D3D11_SAMPLER_DESC actual;
    ID3D11SamplerState_GetDesc(sampler,&actual);
    RECORD(actual.Filter);
    RECORD(actual.AddressU);
    RECORD(actual.MaxAnisotropy);
    RECORD(actual.ComparisonFunc);
    static const D3D11_RASTERIZER_DESC raster_desc={
        D3D11_FILL_SOLID,D3D11_CULL_NONE,FALSE,0,0,0,TRUE,FALSE,FALSE,FALSE
    };
    static const D3D11_DEPTH_STENCIL_DESC depth_desc={
        FALSE,D3D11_DEPTH_WRITE_MASK_ZERO,D3D11_COMPARISON_ALWAYS,FALSE,0xff,0xff,
        {D3D11_STENCIL_OP_KEEP,D3D11_STENCIL_OP_KEEP,D3D11_STENCIL_OP_KEEP,D3D11_COMPARISON_ALWAYS},
        {D3D11_STENCIL_OP_KEEP,D3D11_STENCIL_OP_KEEP,D3D11_STENCIL_OP_KEEP,D3D11_COMPARISON_ALWAYS}
    };
    static const D3D11_BLEND_DESC blend_desc={
        FALSE,FALSE,{{FALSE,D3D11_BLEND_ONE,D3D11_BLEND_ZERO,D3D11_BLEND_OP_ADD,
                      D3D11_BLEND_ONE,D3D11_BLEND_ZERO,D3D11_BLEND_OP_ADD,D3D11_COLOR_WRITE_ENABLE_ALL}}
    };
    static const D3D11_QUERY_DESC query_desc={D3D11_QUERY_OCCLUSION,0};
    static const FLOAT vertices[3][4]={{-1,-1,0,1},{3,-1,0,1},{-1,3,0,1}};
    static const D3D11_BUFFER_DESC vertex_desc={
        sizeof(vertices),D3D11_USAGE_IMMUTABLE,D3D11_BIND_VERTEX_BUFFER,0,0,0
    };
    static const D3D11_SUBRESOURCE_DATA vertex_initial={vertices,0,0};
    ID3D11RasterizerState* raster=NULL;
    ID3D11DepthStencilState* depth=NULL;
    ID3D11BlendState* blend=NULL;
    ID3D11Query* query=NULL;
    ID3D11Buffer* vertex_buffer=NULL;
    RECORD(ID3D11Device_CreateRasterizerState(device,&raster_desc,&raster));
    RECORD(ID3D11Device_CreateDepthStencilState(device,&depth_desc,&depth));
    RECORD(ID3D11Device_CreateBlendState(device,&blend_desc,&blend));
    RECORD(ID3D11Device_CreateQuery(device,&query_desc,&query));
    RECORD(ID3D11Device_CreateBuffer(device,&vertex_desc,&vertex_initial,&vertex_buffer));
    if(!raster || !depth || !blend || !query || !vertex_buffer)ExitProcess(33);
    const UINT stride=sizeof(vertices[0]),offset=0;
    static const FLOAT blend_factors[4]={1,1,1,1};
    ID3D11DeviceContext_VSSetShader(context,vertex,NULL,0);
    ID3D11DeviceContext_PSSetShader(context,pixel,NULL,0);
    ID3D11DeviceContext_PSSetSamplers(context,0,1,&sampler);
    ID3D11DeviceContext_IASetInputLayout(context,layout);
    ID3D11DeviceContext_IASetVertexBuffers(context,0,1,&vertex_buffer,&stride,&offset);
    ID3D11DeviceContext_IASetPrimitiveTopology(context,D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_RSSetState(context,raster);
    ID3D11DeviceContext_OMSetDepthStencilState(context,depth,0);
    ID3D11DeviceContext_OMSetBlendState(context,blend,blend_factors,0xffffffffu);
    RECORD(ID3D11Query_GetDataSize(query));
    ID3D11DeviceContext_Begin(context,(ID3D11Asynchronous*)query);
    ID3D11DeviceContext_Draw(context,3,0);
    ID3D11DeviceContext_End(context,(ID3D11Asynchronous*)query);
    DWORD samples[2]={0,0};
    HRESULT query_result=S_FALSE;
    for(UINT i=0;i<200 && query_result==S_FALSE;++i) {
        query_result=ID3D11DeviceContext_GetData(context,(ID3D11Asynchronous*)query,samples,sizeof(samples),0);
        if(query_result==S_FALSE)Sleep(1);
    }
    RECORD(query_result);
    RECORD(samples[0]);
    RECORD(samples[1]);
    if(query_result!=S_OK || samples[0]!=1024 || samples[1])ExitProcess(34);

    static const WORD indices[3]={0,1,2};
    static const D3D11_BUFFER_DESC index_desc={
        sizeof(indices),D3D11_USAGE_IMMUTABLE,D3D11_BIND_INDEX_BUFFER,0,0,0
    };
    static const D3D11_SUBRESOURCE_DATA index_initial={indices,0,0};
    ID3D11Buffer* index_buffer=NULL;
    RECORD(ID3D11Device_CreateBuffer(device,&index_desc,&index_initial,&index_buffer));
    if(!index_buffer)ExitProcess(42);
    ID3D11DeviceContext_IASetIndexBuffer(context,index_buffer,DXGI_FORMAT_R16_UINT,0);
    ID3D11DeviceContext_VSSetSamplers(context,0,1,&sampler);
    ID3D11DeviceContext_GSSetShader(context,NULL,NULL,0);
    ID3D11DeviceContext_CSSetShader(context,NULL,NULL,0);
    ID3D11DeviceContext_Begin(context,(ID3D11Asynchronous*)query);
    ID3D11DeviceContext_DrawIndexed(context,3,0,0);
    ID3D11DeviceContext_End(context,(ID3D11Asynchronous*)query);
    samples[0]=samples[1]=0;
    query_result=S_FALSE;
    for(UINT i=0;i<200 && query_result==S_FALSE;++i) {
        query_result=ID3D11DeviceContext_GetData(context,(ID3D11Asynchronous*)query,samples,sizeof(samples),0);
        if(query_result==S_FALSE)Sleep(1);
    }
    RECORD(query_result);
    RECORD(samples[0]);
    if(query_result!=S_OK || samples[0]!=1024 || samples[1])ExitProcess(43);
    ID3D11DeviceContext_DrawIndexedInstanced(context,3,1,0,0,0);
    ID3D11DeviceContext_DrawInstanced(context,3,1,0,0);
    ID3D11DeviceContext_Flush(context);

    ID3D11Buffer* empty_buffer=NULL;
    ID3D11SamplerState* empty_sampler=NULL;
    ID3D11ShaderResourceView* empty_srv=NULL;
    ID3D11DeviceContext_GSSetConstantBuffers(context,0,1,&empty_buffer);
    ID3D11DeviceContext_GSSetShaderResources(context,0,1,&empty_srv);
    ID3D11DeviceContext_GSSetSamplers(context,0,1,&empty_sampler);
    ID3D11DeviceContext_CSSetConstantBuffers(context,0,1,&empty_buffer);
    ID3D11DeviceContext_CSSetSamplers(context,0,1,&empty_sampler);
    ID3D11DeviceContext_VSSetSamplers(context,0,1,&empty_sampler);
    ID3D11DeviceContext_IASetIndexBuffer(context,NULL,DXGI_FORMAT_R16_UINT,0);
    ID3D11DeviceContext_IASetVertexBuffers(context,0,1,&empty_buffer,&stride,&offset);
    ID3D11DeviceContext_IASetInputLayout(context,NULL);
    ID3D11DeviceContext_PSSetSamplers(context,0,1,&empty_sampler);
    ID3D11DeviceContext_PSSetShader(context,NULL,NULL,0);
    ID3D11DeviceContext_VSSetShader(context,NULL,NULL,0);
    ID3D11DeviceContext_RSSetState(context,NULL);
    ID3D11DeviceContext_OMSetDepthStencilState(context,NULL,0);
    ID3D11DeviceContext_OMSetBlendState(context,NULL,NULL,0xffffffffu);
    ID3D11DeviceContext_ClearState(context);
    ID3D11Buffer_Release(index_buffer);
    ID3D11Buffer_Release(vertex_buffer);
    ID3D11Query_Release(query);
    ID3D11BlendState_Release(blend);
    ID3D11DepthStencilState_Release(depth);
    ID3D11RasterizerState_Release(raster);
    ID3D11SamplerState_Release(sampler);
    ID3D11InputLayout_Release(layout);
    ID3D11PixelShader_Release(pixel);
    ID3D11VertexShader_Release(vertex);
}

static void check_video_plane(ID3D11Device* device,ID3D11DeviceContext* context) {
    static const D3D11_TEXTURE2D_DESC video_desc={
        8,4,1,1,DXGI_FORMAT_R8_UNORM,{1,0},D3D11_USAGE_DEFAULT,D3D11_BIND_SHADER_RESOURCE,0,0
    };
    static const D3D11_TEXTURE2D_DESC readback_desc={
        8,4,1,1,DXGI_FORMAT_R8_UNORM,{1,0},D3D11_USAGE_STAGING,0,D3D11_CPU_ACCESS_READ,0
    };
    static const BYTE pixels[4][12]={
        {10,11,12,13,14,15,16,17},
        {20,21,22,23,24,25,26,27},
        {30,31,32,33,34,35,36,37},
        {40,41,42,43,44,45,46,47}
    };
    static const BYTE replacement[2][3]={{201,202,255},{203,204,255}};
    static const D3D11_BOX box={3,1,0,5,3,1};
    ID3D11Texture2D* video=NULL;
    ID3D11Texture2D* readback=NULL;
    static const D3D11_TEXTURE2D_DESC solid_desc={
        1,1,1,1,DXGI_FORMAT_R8G8B8A8_UNORM,{1,0},D3D11_USAGE_IMMUTABLE,D3D11_BIND_SHADER_RESOURCE,0,0
    };
    static const BYTE solid_pixel[4]={17,89,203,255};
    static const D3D11_SUBRESOURCE_DATA solid_data={solid_pixel,4,0};
    ID3D11Texture2D* solid=NULL;
    RECORD(ID3D11Device_CreateTexture2D(device,&solid_desc,&solid_data,&solid));
    if(!solid)ExitProcess(41);
    ID3D11Texture2D_Release(solid);
    static const D3D11_SUBRESOURCE_DATA initial={pixels,12,sizeof(pixels)};
    RECORD(ID3D11Device_CreateTexture2D(device,&video_desc,&initial,&video));
    RECORD(ID3D11Device_CreateTexture2D(device,&readback_desc,NULL,&readback));
    if(!video || !readback)ExitProcess(35);
    ID3D11DeviceContext_CopyResource(context,(ID3D11Resource*)readback,(ID3D11Resource*)video);
    D3D11_MAPPED_SUBRESOURCE initial_mapping;
    const HRESULT initial_result=ID3D11DeviceContext_Map(context,(ID3D11Resource*)readback,0,D3D11_MAP_READ,0,&initial_mapping);
    RECORD(initial_result);
    if(FAILED(initial_result) || !initial_mapping.pData || initial_mapping.RowPitch<8)ExitProcess(39);
    readback_pitches[0]=initial_mapping.RowPitch;
    for(UINT y=0;y<4;++y) {
        const BYTE* row=(const BYTE*)initial_mapping.pData+y*initial_mapping.RowPitch;
        for(UINT x=0;x<8;++x) {
            if(row[x]!=pixels[y][x])ExitProcess(40);
            RECORD(row[x]);
        }
    }
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)readback,0);
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)video,0,NULL,pixels,12,sizeof(pixels));
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)video,0,&box,replacement,3,sizeof(replacement));
    ID3D11DeviceContext_CopyResource(context,(ID3D11Resource*)readback,(ID3D11Resource*)video);
    D3D11_MAPPED_SUBRESOURCE mapped;
    const HRESULT result=ID3D11DeviceContext_Map(context,(ID3D11Resource*)readback,0,D3D11_MAP_READ,0,&mapped);
    RECORD(result);
    if(FAILED(result) || !mapped.pData || mapped.RowPitch<8)ExitProcess(36);
    readback_pitches[1]=mapped.RowPitch;
    for(UINT y=0;y<4;++y) {
        DWORD digest=0x811c9dc5;
        const BYTE* row=(const BYTE*)mapped.pData+y*mapped.RowPitch;
        for(UINT x=0;x<8;++x) {
            BYTE expected=pixels[y][x];
            if(y>=1 && y<=2 && x>=3 && x<=4)expected=replacement[y-1][x-3];
            if(row[x]!=expected)ExitProcess(37);
            digest=(digest^row[x])*0x01000193u;
        }
        RECORD(digest);
    }
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)readback,0);
    ID3D11Texture2D_Release(readback);
    ID3D11Texture2D_Release(video);

    static const D3D11_TEXTURE2D_DESC rgba_desc={
        4,2,1,1,DXGI_FORMAT_R8G8B8A8_UNORM,{1,0},D3D11_USAGE_DEFAULT,D3D11_BIND_SHADER_RESOURCE,0,0
    };
    static const D3D11_TEXTURE2D_DESC rgba_readback_desc={
        4,2,1,1,DXGI_FORMAT_R8G8B8A8_UNORM,{1,0},D3D11_USAGE_STAGING,0,D3D11_CPU_ACCESS_READ,0
    };
    static const DWORD rgba_pixels[2][4]={
        {0x11223344u,0x55667788u,0x99aabbccu,0xddeeff00u},
        {0x01020304u,0x05060708u,0x090a0b0cu,0x0d0e0f10u}
    };
    static const DWORD rgba_patch[2]={0xdeadbeefu,0xcafebabeu};
    static const D3D11_BOX rgba_box={1,1,0,3,2,1};
    static const D3D11_BOX copy_box={0,0,0,4,2,1};
    ID3D11Texture2D* rgba=NULL;
    ID3D11Texture2D* rgba_readback=NULL;
    RECORD(ID3D11Device_CreateTexture2D(device,&rgba_desc,NULL,&rgba));
    RECORD(ID3D11Device_CreateTexture2D(device,&rgba_readback_desc,NULL,&rgba_readback));
    if(!rgba || !rgba_readback)ExitProcess(44);
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)rgba,0,NULL,rgba_pixels,16,sizeof(rgba_pixels));
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)rgba,0,&rgba_box,rgba_patch,8,sizeof(rgba_patch));
    ID3D11DeviceContext_CopySubresourceRegion(context,(ID3D11Resource*)rgba_readback,0,0,0,0,(ID3D11Resource*)rgba,0,&copy_box);
    D3D11_MAPPED_SUBRESOURCE rgba_mapped;
    const HRESULT rgba_hr=ID3D11DeviceContext_Map(context,(ID3D11Resource*)rgba_readback,0,D3D11_MAP_READ,0,&rgba_mapped);
    RECORD(rgba_hr);
    if(FAILED(rgba_hr) || !rgba_mapped.pData || rgba_mapped.RowPitch<16)ExitProcess(45);
    readback_pitches[2]=rgba_mapped.RowPitch;
    for(UINT y=0;y<2;++y) {
        const DWORD* row=(const DWORD*)((const BYTE*)rgba_mapped.pData+y*rgba_mapped.RowPitch);
        for(UINT x=0;x<4;++x) {
            DWORD expected=rgba_pixels[y][x];
            if(y==1 && x>=1 && x<=2)expected=rgba_patch[x-1];
            if(row[x]!=expected)ExitProcess(46);
            RECORD(row[x]);
        }
    }
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)rgba_readback,0);
    ID3D11Texture2D_Release(rgba_readback);
    ID3D11Texture2D_Release(rgba);

    static const D3D11_BUFFER_DESC default_buf_desc={16,D3D11_USAGE_DEFAULT,D3D11_BIND_VERTEX_BUFFER,0,0,0};
    static const D3D11_BUFFER_DESC buf_readback_desc={16,D3D11_USAGE_STAGING,0,D3D11_CPU_ACCESS_READ,0,0};
    static const DWORD buf_init[4]={0x10101010u,0x20202020u,0x30303030u,0x40404040u};
    static const DWORD buf_patch[2]={0xaaaa5555u,0x12345678u};
    static const D3D11_BOX buf_box={4,0,0,12,1,1};
    ID3D11Buffer* default_buf=NULL;
    ID3D11Buffer* buf_readback=NULL;
    RECORD(ID3D11Device_CreateBuffer(device,&default_buf_desc,NULL,&default_buf));
    RECORD(ID3D11Device_CreateBuffer(device,&buf_readback_desc,NULL,&buf_readback));
    if(!default_buf || !buf_readback)ExitProcess(47);
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)default_buf,0,NULL,buf_init,0,0);
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)default_buf,0,&buf_box,buf_patch,0,0);
    ID3D11DeviceContext_CopyResource(context,(ID3D11Resource*)buf_readback,(ID3D11Resource*)default_buf);
    D3D11_MAPPED_SUBRESOURCE buf_mapped;
    if(FAILED(ID3D11DeviceContext_Map(context,(ID3D11Resource*)buf_readback,0,D3D11_MAP_READ,0,&buf_mapped)) ||
       !buf_mapped.pData)
        ExitProcess(48);
    {
        static const DWORD expected_buf[4]={0x10101010u,0xaaaa5555u,0x12345678u,0x40404040u};
        const DWORD* actual_buf=(const DWORD*)buf_mapped.pData;
        for(UINT i=0;i<4;++i) {
            if(actual_buf[i]!=expected_buf[i])ExitProcess(49);
            RECORD(actual_buf[i]);
        }
    }
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)buf_readback,0);
    ID3D11Buffer_Release(buf_readback);
    ID3D11Buffer_Release(default_buf);

    static const D3D11_TEXTURE3D_DESC volume_desc={
        4,2,2,1,DXGI_FORMAT_R8_UNORM,D3D11_USAGE_DEFAULT,D3D11_BIND_SHADER_RESOURCE,0,0
    };
    static const D3D11_TEXTURE3D_DESC volume_readback_desc={
        4,2,2,1,DXGI_FORMAT_R8_UNORM,D3D11_USAGE_STAGING,0,D3D11_CPU_ACCESS_READ,0
    };
    static const BYTE volume_seed[2][3][8]={
        {{1,2,3,4},{5,6,7,8}},{{9,10,11,12},{13,14,15,16}}
    };
    static const BYTE volume_patch[2][3][4]={
        {{101,102},{103,104}},{{105,106},{107,108}}
    };
    static const D3D11_SUBRESOURCE_DATA volume_initial={volume_seed,8,24};
    static const D3D11_BOX volume_box={1,0,0,3,2,2};
    ID3D11Texture3D *volume=NULL, *volume_readback=NULL;
    RECORD(ID3D11Device_CreateTexture3D(device,&volume_desc,&volume_initial,&volume));
    RECORD(ID3D11Device_CreateTexture3D(device,&volume_readback_desc,NULL,&volume_readback));
    if(!volume || !volume_readback)ExitProcess(50);
    ID3D11DeviceContext_UpdateSubresource(context,(ID3D11Resource*)volume,0,&volume_box,volume_patch,4,12);
    ID3D11DeviceContext_CopyResource(context,(ID3D11Resource*)volume_readback,(ID3D11Resource*)volume);
    D3D11_MAPPED_SUBRESOURCE volume_mapping;
    if(FAILED(ID3D11DeviceContext_Map(context,(ID3D11Resource*)volume_readback,0,D3D11_MAP_READ,0,&volume_mapping)) ||
       !volume_mapping.pData || volume_mapping.RowPitch<4 || volume_mapping.DepthPitch<volume_mapping.RowPitch+4)
        ExitProcess(51);
    readback_pitches[3]=volume_mapping.RowPitch;
    readback_pitches[4]=volume_mapping.DepthPitch;
    for(UINT z=0;z<2;++z) {
        for(UINT y=0;y<2;++y) {
            const BYTE* row=(const BYTE*)volume_mapping.pData+z*volume_mapping.DepthPitch+y*volume_mapping.RowPitch;
            for(UINT x=0;x<4;++x) {
                const BYTE expected=x>=1 && x<=2?volume_patch[z][y][x-1]:volume_seed[z][y][x];
                if(row[x]!=expected)ExitProcess(52);
                RECORD(row[x]);
            }
        }
    }
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)volume_readback,0);
    ID3D11Texture3D_Release(volume_readback);
    ID3D11Texture3D_Release(volume);

    static const D3D11_TEXTURE2D_DESC mip_desc={
        4,4,2,1,DXGI_FORMAT_R8G8B8A8_UNORM,{1,0},D3D11_USAGE_DEFAULT,
        D3D11_BIND_SHADER_RESOURCE|D3D11_BIND_RENDER_TARGET,0,D3D11_RESOURCE_MISC_GENERATE_MIPS
    };
    ID3D11Texture2D* mip_tex=NULL;
    ID3D11ShaderResourceView* mip_srv=NULL;
    RECORD(ID3D11Device_CreateTexture2D(device,&mip_desc,NULL,&mip_tex));
    if(!mip_tex)ExitProcess(50);
    RECORD(ID3D11Device_CreateShaderResourceView(device,(ID3D11Resource*)mip_tex,NULL,&mip_srv));
    if(!mip_srv)ExitProcess(51);
    ID3D11DeviceContext_GenerateMips(context,mip_srv);
    ID3D11ShaderResourceView_Release(mip_srv);
    ID3D11Texture2D_Release(mip_tex);
}

static void check_resources(ID3D11Device* device,ID3D11Texture2D* backbuffer) {
    static const D3D11_RENDER_TARGET_VIEW_DESC rtv_desc={
        DXGI_FORMAT_R8G8B8A8_UNORM,D3D11_RTV_DIMENSION_TEXTURE2D,{0}
    };
    static const D3D11_TEXTURE2D_DESC texture_desc={
        32,32,1,1,DXGI_FORMAT_R24G8_TYPELESS,{1,0},D3D11_USAGE_DEFAULT,
        D3D11_BIND_DEPTH_STENCIL|D3D11_BIND_SHADER_RESOURCE,0,0
    };
    static D3D11_SHADER_RESOURCE_VIEW_DESC srv_desc;
    srv_desc.Format=DXGI_FORMAT_R24_UNORM_X8_TYPELESS;
    srv_desc.ViewDimension=D3D11_SRV_DIMENSION_TEXTURE2D;
    srv_desc.Texture2D.MipLevels=1;
    static const D3D11_DEPTH_STENCIL_VIEW_DESC dsv_desc={
        DXGI_FORMAT_D24_UNORM_S8_UINT,D3D11_DSV_DIMENSION_TEXTURE2D,0,{0}
    };
    ID3D11RenderTargetView* target=NULL;
    ID3D11Texture2D* texture=NULL;
    ID3D11DepthStencilView* depth=NULL;
    ID3D11ShaderResourceView* shader=NULL;
    RECORD(ID3D11Device_CreateRenderTargetView(device,(ID3D11Resource*)backbuffer,&rtv_desc,&target));
    RECORD(ID3D11Device_CreateTexture2D(device,&texture_desc,NULL,&texture));
    if(!target || !texture)ExitProcess(24);
    RECORD(ID3D11Device_CreateShaderResourceView(device,(ID3D11Resource*)texture,&srv_desc,&shader));
    RECORD(ID3D11Device_CreateDepthStencilView(device,(ID3D11Resource*)texture,&dsv_desc,&depth));
    if(!depth || !shader)ExitProcess(25);

    ID3D11Resource* resource=NULL;
    ID3D11RenderTargetView_GetResource(target,&resource);
    RECORD(resource==(ID3D11Resource*)backbuffer);
    ID3D11Resource_Release(resource);
    ID3D11DepthStencilView_GetResource(depth,&resource);
    RECORD(resource==(ID3D11Resource*)texture);
    ID3D11Resource_Release(resource);
    ID3D11ShaderResourceView_GetResource(shader,&resource);
    RECORD(resource==(ID3D11Resource*)texture);
    ID3D11Resource_Release(resource);

    D3D11_RENDER_TARGET_VIEW_DESC target_actual;
    D3D11_DEPTH_STENCIL_VIEW_DESC depth_actual;
    D3D11_SHADER_RESOURCE_VIEW_DESC shader_actual;
    ID3D11RenderTargetView_GetDesc(target,&target_actual);
    RECORD(target_actual.Format);
    RECORD(target_actual.ViewDimension);
    RECORD(target_actual.Texture2D.MipSlice);
    ID3D11DepthStencilView_GetDesc(depth,&depth_actual);
    RECORD(depth_actual.Format);
    RECORD(depth_actual.ViewDimension);
    RECORD(depth_actual.Flags);
    RECORD(depth_actual.Texture2D.MipSlice);
    ID3D11ShaderResourceView_GetDesc(shader,&shader_actual);
    RECORD(shader_actual.Format);
    RECORD(shader_actual.ViewDimension);
    RECORD(shader_actual.Texture2D.MostDetailedMip);
    RECORD(shader_actual.Texture2D.MipLevels);
    ID3D11DeviceContext* context=NULL;
    ID3D11Device_GetImmediateContext(device,&context);
    if(!context)ExitProcess(26);
    check_video_plane(device,context);
    static const D3D11_VIEWPORT viewport={0,0,32,32,0,1};
    static const D3D11_RECT scissor={0,0,32,32};
    static const FLOAT clear_color[4]={0,0.25f,0.5f,1};
    ID3D11DeviceContext_OMSetRenderTargets(context,1,&target,depth);
    ID3D11DeviceContext_RSSetViewports(context,1,&viewport);
    ID3D11DeviceContext_RSSetScissorRects(context,1,&scissor);
    ID3D11DeviceContext_ClearRenderTargetView(context,target,clear_color);
    ID3D11DeviceContext_ClearDepthStencilView(context,depth,D3D11_CLEAR_DEPTH|D3D11_CLEAR_STENCIL,0.25f,2);
    check_shaders(device,context);
    ID3D11DeviceContext_OMSetRenderTargets(context,0,NULL,NULL);
    ID3D11DeviceContext_PSSetShaderResources(context,1,1,&shader);
    ID3D11DeviceContext_VSSetShaderResources(context,1,1,&shader);
    ID3D11DeviceContext_CSSetShaderResources(context,1,1,&shader);
    ID3D11ShaderResourceView* empty_shader=NULL;
    ID3D11DeviceContext_PSSetShaderResources(context,1,1,&empty_shader);
    ID3D11DeviceContext_VSSetShaderResources(context,1,1,&empty_shader);
    ID3D11DeviceContext_CSSetShaderResources(context,1,1,&empty_shader);

    static const DWORD contents[4]={0x01234567u,0xcafebabeu,7u,42u};
    static const D3D11_BUFFER_DESC buffer_desc={sizeof(contents),D3D11_USAGE_IMMUTABLE,
                                               D3D11_BIND_CONSTANT_BUFFER,0,0,0};
    static const D3D11_SUBRESOURCE_DATA initial={contents,0,0};
    ID3D11Buffer* constant=NULL;
    RECORD(ID3D11Device_CreateBuffer(device,&buffer_desc,&initial,&constant));
    if(!constant)ExitProcess(27);
    D3D11_BUFFER_DESC buffer_actual;
    ID3D11Buffer_GetDesc(constant,&buffer_actual);
    RECORD(buffer_actual.ByteWidth);
    RECORD(buffer_actual.Usage);
    RECORD(buffer_actual.BindFlags);
    RECORD(buffer_actual.CPUAccessFlags);
    RECORD(buffer_actual.MiscFlags);
    RECORD(buffer_actual.StructureByteStride);
    ID3D11DeviceContext_VSSetConstantBuffers(context,2,1,&constant);
    ID3D11DeviceContext_PSSetConstantBuffers(context,2,1,&constant);
    ID3D11Buffer_Release(constant);
    constant=NULL;
    ID3D11DeviceContext_VSSetConstantBuffers(context,2,1,&constant);
    ID3D11DeviceContext_PSSetConstantBuffers(context,2,1,&constant);

    static const D3D11_BUFFER_DESC dynamic_desc={4096,D3D11_USAGE_DYNAMIC,D3D11_BIND_CONSTANT_BUFFER,
                                                D3D11_CPU_ACCESS_WRITE,0,0};
    RECORD(ID3D11Device_CreateBuffer(device,&dynamic_desc,NULL,&constant));
    if(!constant)ExitProcess(28);
    ID3D11Buffer_GetDesc(constant,&buffer_actual);
    RECORD(buffer_actual.ByteWidth);
    RECORD(buffer_actual.Usage);
    RECORD(buffer_actual.BindFlags);
    RECORD(buffer_actual.CPUAccessFlags);
    D3D11_MAPPED_SUBRESOURCE mapped;
    if(FAILED(ID3D11DeviceContext_Map(context,(ID3D11Resource*)constant,0,D3D11_MAP_WRITE_DISCARD,0,&mapped)))
        ExitProcess(29);
    RECORD(mapped.pData!=NULL);
    RECORD(mapped.RowPitch);
    RECORD(mapped.DepthPitch);
    ((DWORD*)mapped.pData)[0]=0x3f765432u;
    ((DWORD*)mapped.pData)[1023]=0xfaceabcdU;
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)constant,0);

    static const D3D11_BUFFER_DESC staging_desc={4096,D3D11_USAGE_STAGING,0,D3D11_CPU_ACCESS_READ,0,0};
    ID3D11Buffer* staging=NULL;
    RECORD(ID3D11Device_CreateBuffer(device,&staging_desc,NULL,&staging));
    if(!staging)ExitProcess(30);
    ID3D11DeviceContext_CopyResource(context,(ID3D11Resource*)staging,(ID3D11Resource*)constant);
    if(FAILED(ID3D11DeviceContext_Map(context,(ID3D11Resource*)staging,0,D3D11_MAP_READ,0,&mapped)))
        ExitProcess(31);
    RECORD(((const DWORD*)mapped.pData)[0]);
    RECORD(((const DWORD*)mapped.pData)[1023]);
    ID3D11DeviceContext_Unmap(context,(ID3D11Resource*)staging,0);
    ID3D11Buffer_Release(staging);
    ID3D11Buffer_Release(constant);
    ID3D11DeviceContext_Release(context);
    ID3D11ShaderResourceView_Release(shader);
    ID3D11DepthStencilView_Release(depth);
    ID3D11Texture2D_Release(texture);
    ID3D11RenderTargetView_Release(target);
}

static void check_swap_chain(IDXGIFactory* factory,ID3D11Device* device) {
    static WNDCLASSEXA cls;
    static DXGI_SWAP_CHAIN_DESC swap;
    const HINSTANCE module=GetModuleHandleA(NULL);
    cls.cbSize=sizeof(cls);
    cls.hInstance=module;
    cls.lpfnWndProc=dxgi_window;
    cls.lpszClassName="Win2WinDxgiFixture";
    if(!RegisterClassExA(&cls))ExitProcess(18);
    const HWND window=CreateWindowExA(0,cls.lpszClassName,"Win2Win DXGI test",WS_OVERLAPPEDWINDOW,
                                      0,0,80,80,NULL,NULL,module,NULL);
    if(!window)ExitProcess(19);
    swap.BufferDesc.Width=32;
    swap.BufferDesc.Height=32;
    swap.BufferDesc.Format=DXGI_FORMAT_R8G8B8A8_UNORM;
    swap.SampleDesc.Count=1;
    swap.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;
    swap.BufferCount=1;
    swap.OutputWindow=window;
    swap.Windowed=TRUE;
    swap.SwapEffect=DXGI_SWAP_EFFECT_DISCARD;
    IDXGISwapChain* chain=NULL;
    RECORD(IDXGIFactory_CreateSwapChain(factory,(IUnknown*)device,&swap,&chain));
    if(!chain)ExitProcess(20);
    RECORD(IDXGIFactory_MakeWindowAssociation(factory,window,7));
    ID3D11Texture2D* texture=NULL;
    RECORD(IDXGISwapChain_GetBuffer(chain,0,&IID_ID3D11Texture2D,(void**)&texture));
    if(!texture)ExitProcess(21);
    D3D11_TEXTURE2D_DESC desc;
    ID3D11Texture2D_GetDesc(texture,&desc);
    RECORD(desc.Width);
    RECORD(desc.Height);
    RECORD(desc.Format);
    check_resources(device,texture);
    ID3D11Texture2D_Release(texture);
    BOOL fullscreen=TRUE;
    RECORD(IDXGISwapChain_GetFullscreenState(chain,&fullscreen,NULL));
    RECORD(fullscreen);
    RECORD(IDXGISwapChain_ResizeBuffers(chain,1,40,36,DXGI_FORMAT_R8G8B8A8_UNORM,0));
    RECORD(IDXGISwapChain_GetBuffer(chain,0,&IID_ID3D11Texture2D,(void**)&texture));
    if(!texture)ExitProcess(22);
    ID3D11Texture2D_GetDesc(texture,&desc);
    RECORD(desc.Width);
    RECORD(desc.Height);
    ID3D11Texture2D_Release(texture);
    RECORD(IDXGISwapChain_Present(chain,0,0));
    IDXGISwapChain_Release(chain);
    if(!DestroyWindow(window))ExitProcess(23);
}

void WINAPI probe(void) {
    HMODULE module=LoadLibraryA("dxgi.dll");
    if(!module)ExitProcess(10);
    FactoryProc create=(FactoryProc)GetProcAddress(module,"CreateDXGIFactory");
    if(!create)ExitProcess(11);

    IDXGIFactory* factory=NULL;
    RECORD(create(&IID_IDXGIFactory,(void**)&factory));
    if(!factory)ExitProcess(12);
    IUnknown* identity=NULL;
    RECORD(IDXGIFactory_QueryInterface(factory,&IID_IUnknown,(void**)&identity));
    RECORD((void*)identity==(void*)factory);
    if(!identity)ExitProcess(13);
    IUnknown_Release(identity);
    for(UINT i=0;i<8;++i) {
        IDXGIAdapter* adapter=NULL;
        const HRESULT status=IDXGIFactory_EnumAdapters(factory,i,&adapter);
        RECORD(status);
        RECORD(adapter!=NULL);
        if(FAILED(status)) {
            if(status!=DXGI_ERROR_NOT_FOUND)ExitProcess(14);
            break;
        }
        DXGI_ADAPTER_DESC desc;
        for(UINT ch=0;ch<128;++ch)desc.Description[ch]=0;
        RECORD(IDXGIAdapter_GetDesc(adapter,&desc));
        DWORD name=0;
        for(UINT ch=0;ch<128 && desc.Description[ch];++ch)name=name*33u+desc.Description[ch];
        RECORD(name);
        RECORD(desc.VendorId);
        RECORD(desc.DeviceId);
        RECORD(desc.SubSysId);
        RECORD(desc.Revision);
        RECORD(desc.DedicatedVideoMemory);
        RECORD(desc.DedicatedSystemMemory);
        RECORD(desc.SharedSystemMemory);
        RECORD(desc.AdapterLuid.LowPart);
        RECORD(desc.AdapterLuid.HighPart);
        if(i==0) {
            ID3D11Device* device=check_device(adapter);
            check_output(adapter,device);
            if(device) {
                check_swap_chain(factory,device);
                ID3D11Device_Release(device);
            }
        }
        IDXGIAdapter_Release(adapter);
    }
    IDXGIFactory_Release(factory);
    FreeLibrary(module);

    for(UINT i=0;i<ARRAYSIZE(readback_pitches);++i)RECORD(readback_pitches[i]);
    const HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE)ExitProcess(15);
    DWORD written=0;
    const DWORD bytes=count*sizeof(records[0]);
    if(!WriteFile(file,records,bytes,&written,NULL) || written!=bytes)ExitProcess(16);
    CloseHandle(file);
    ExitProcess(0);
}
