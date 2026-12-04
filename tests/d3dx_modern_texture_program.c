#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d10_1.h>
#include <d3d11.h>

typedef struct LoadInfo {UINT field[12]; const void *source;} LoadInfo;
typedef HRESULT (WINAPI *Create10)(ID3D10Device *,const void *,SIZE_T,LoadInfo *,void *,ID3D10Resource **,HRESULT *);
typedef HRESULT (WINAPI *Create11)(ID3D11Device *,const void *,SIZE_T,LoadInfo *,void *,ID3D11Resource **,HRESULT *);
typedef HRESULT (WINAPI *Save10)(ID3D10Resource *,UINT,ID3D10Blob **,UINT);
typedef HRESULT (WINAPI *Save11)(ID3D11DeviceContext *,ID3D11Resource *,UINT,ID3D10Blob **,UINT);
typedef HRESULT (WINAPI *File10)(ID3D10Resource *,UINT,const char *);

static const GUID texture10_iid = {0x9b7e4c04,0x342c,0x4106,{0xa1,0x9f,0x4f,0x27,0x04,0xf6,0x89,0xf0}};
static const GUID texture11_iid = {0x6f15aaf2,0xd208,0x4e89,{0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c}};
static const D3D_FEATURE_LEVEL levels[1] = {D3D_FEATURE_LEVEL_10_0};

static const BYTE bmp[70] = {
    0x42,0x4d,70,0,0,0,0,0,0,0,54,0,0,0,
    40,0,0,0,2,0,0,0,2,0,0,0,1,0,24,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,255,0,255,0,0,0,255,0,0,255,255,255,0,0
};

static struct Record {
    DWORD hr_device10,hr_device11,feature,device_level,context_type,context_flags;
    DWORD hr_texture10,hr_texture11,type10,type11;
    DWORD q10,q11,identity10,identity11;
    D3D10_TEXTURE2D_DESC desc10;
    D3D11_TEXTURE2D_DESC desc11;
    DWORD device10_identity,device11_identity,context_device_identity,context_identity;
    DWORD hr_save10,hr_save11,size10,size11,hr_file10;
    DWORD blob10_final,blob11_final;
    DWORD fail10,fail11,failed_resource10,failed_resource11;
} record;

static BOOL save(const char *name,const void *bytes,DWORD size) {
    DWORD written = 0;
    HANDLE f=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE)return FALSE;
    const BOOL ok=WriteFile(f,bytes,size,&written,NULL);
    return CloseHandle(f) && ok && written==size;
}

void probe(void) {
    HMODULE lib10=LoadLibraryA("d3dx10_42.dll"),lib11=LoadLibraryA("d3dx11_42.dll");
    Create10 create10=lib10?(Create10)GetProcAddress(lib10,"D3DX10CreateTextureFromMemory"):NULL;
    Create11 create11=lib11?(Create11)GetProcAddress(lib11,"D3DX11CreateTextureFromMemory"):NULL;
    Save10 save10=lib10?(Save10)GetProcAddress(lib10,"D3DX10SaveTextureToMemory"):NULL;
    Save11 save11=lib11?(Save11)GetProcAddress(lib11,"D3DX11SaveTextureToMemory"):NULL;
    File10 file10=lib10?(File10)GetProcAddress(lib10,"D3DX10SaveTextureToFileA"):NULL;
    if(!create10 || !create11 || !save10 || !save11 || !file10) ExitProcess(1);

    ID3D10Device *device10=NULL,*ret_device10=NULL;
    ID3D11Device *device11=NULL,*ret_device11=NULL;
    ID3D11DeviceContext *context=NULL,*returned_context=NULL;
    D3D_FEATURE_LEVEL selected=0;
    record.hr_device10=D3D10CreateDevice(NULL,D3D10_DRIVER_TYPE_WARP,NULL,0,D3D10_SDK_VERSION,&device10);
    record.hr_device11=D3D11CreateDevice(NULL,D3D_DRIVER_TYPE_WARP,NULL,0,levels,1,D3D11_SDK_VERSION,
                                          &device11,&selected,&context);
    if(!device10 || !device11 || !context) ExitProcess(2);
    record.feature=selected;
    record.device_level=ID3D11Device_GetFeatureLevel(device11);
    record.context_type=ID3D11DeviceContext_GetType(context);
    record.context_flags=ID3D11DeviceContext_GetContextFlags(context);
    ID3D11Device_GetImmediateContext(device11,&returned_context);
    record.context_identity=returned_context==context;
    ID3D11DeviceContext_Release(returned_context);
    ID3D11DeviceContext_GetDevice(context,&ret_device11);
    record.context_device_identity=ret_device11==device11;
    ID3D11Device_Release(ret_device11);

    ID3D10Resource *resource10=NULL;
    ID3D11Resource *resource11=NULL;
    record.hr_texture10=create10(device10,bmp,sizeof(bmp),NULL,NULL,&resource10,NULL);
    record.hr_texture11=create11(device11,bmp,sizeof(bmp),NULL,NULL,&resource11,NULL);
    if(!resource10 || !resource11) ExitProcess(3);
    ID3D10Texture2D *texture10=NULL;
    ID3D11Texture2D *texture11=NULL;
    D3D10_RESOURCE_DIMENSION kind10=0;
    D3D11_RESOURCE_DIMENSION kind11=0;
    ID3D10Resource_GetType(resource10,&kind10);
    ID3D11Resource_GetType(resource11,&kind11);
    record.type10=kind10;
    record.type11=kind11;
    record.q10=ID3D10Resource_QueryInterface(resource10,&texture10_iid,(void **)&texture10);
    record.q11=ID3D11Resource_QueryInterface(resource11,&texture11_iid,(void **)&texture11);
    if(!texture10 || !texture11) ExitProcess(4);
    record.identity10=(void *)texture10==(void *)resource10;
    record.identity11=(void *)texture11==(void *)resource11;
    ID3D10Texture2D_GetDesc(texture10,&record.desc10);
    ID3D11Texture2D_GetDesc(texture11,&record.desc11);
    ID3D10Texture2D_GetDevice(texture10,&ret_device10);
    ID3D11Texture2D_GetDevice(texture11,&ret_device11);
    record.device10_identity=ret_device10==device10;
    record.device11_identity=ret_device11==device11;
    ID3D10Device_Release(ret_device10);
    ID3D11Device_Release(ret_device11);
    ID3D10Texture2D_Release(texture10);
    ID3D11Texture2D_Release(texture11);

    ID3D10Blob *blob10=NULL,*blob11=NULL;
    record.hr_save10=save10(resource10,4,&blob10,0);
    record.hr_save11=save11(context,resource11,4,&blob11,0);
    if(!blob10 || !blob11) ExitProcess(5);
    record.size10=ID3D10Blob_GetBufferSize(blob10);
    record.size11=ID3D10Blob_GetBufferSize(blob11);
    if(!save("dx10-memory.dds",ID3D10Blob_GetBufferPointer(blob10),record.size10) ||
       !save("dx11-memory.dds",ID3D10Blob_GetBufferPointer(blob11),record.size11)) ExitProcess(6);
    record.blob10_final=ID3D10Blob_Release(blob10);
    record.blob11_final=ID3D10Blob_Release(blob11);
    record.hr_file10=file10(resource10,4,"dx10-file.dds");
    ID3D10Resource_Release(resource10);
    ID3D11Resource_Release(resource11);
    resource10=NULL;
    resource11=NULL;
    record.fail10=create10(device10,bmp,2,NULL,NULL,&resource10,NULL);
    record.fail11=create11(device11,bmp,2,NULL,NULL,&resource11,NULL);
    record.failed_resource10=resource10!=NULL;
    record.failed_resource11=resource11!=NULL;
    if(resource10)ID3D10Resource_Release(resource10);
    if(resource11)ID3D11Resource_Release(resource11);
    ID3D11DeviceContext_Release(context);
    ID3D10Device_Release(device10);
    ID3D11Device_Release(device11);
    ExitProcess(save("texture-record.bin",&record,sizeof(record))?0:7);
}
