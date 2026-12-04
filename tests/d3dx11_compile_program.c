#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3dcompiler.h>

typedef HRESULT (WINAPI *Compile)(LPCSTR,const D3D_SHADER_MACRO*,ID3DInclude*,LPCSTR,LPCSTR,
                                  UINT,UINT,void*,ID3DBlob**,ID3DBlob**,HRESULT*);
static const GUID blob_iid = {0x8ba5fb08,0x5195,0x40e2,{0xac,0x58,0x0d,0x98,0x9c,0x3a,0x01,0x02}};
static const GUID unknown = {0x1001001,0x55,0x66,{0,1,2,3,4,5,6,7}};
static const D3D_SHADER_MACRO defines[] = {{"GUEST_VALUE","0.375f"},{NULL,NULL}};
static const char outer[] = "#include \"nested.inc\"\n";
static const char nested[] = "float val() { return GUEST_VALUE; }\n";
static DWORD data[29];
static DWORD openings, close_count, nested_parent;

static BOOL same(const char *left, const char *right) {
    while (*left && *right && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

HRESULT WINAPI test_open(ID3DInclude *self,D3D_INCLUDE_TYPE kind,LPCSTR name,LPCVOID parent,
                         LPCVOID *text,UINT *size) {
    (void)self;
    if (kind != D3D_INCLUDE_LOCAL) return E_FAIL;
    ++openings;
    if (same(name,"outer.inc")) {
        *text = outer;
        *size = sizeof(outer) - 1;
        return S_OK;
    }
    if (same(name,"nested.inc")) {
        nested_parent = parent == outer;
        *text = nested;
        *size = sizeof(nested) - 1;
        return S_OK;
    }
    return E_FAIL;
}

HRESULT WINAPI test_close(ID3DInclude *self,LPCVOID text) {
    (void)self;
    if (text == outer || text == nested) ++close_count;
    return S_OK;
}

static ID3DIncludeVtbl include_methods = {test_open,test_close};
static ID3DInclude includes = {&include_methods};

static BOOL save(const char *name, const void *bytes, DWORD size) {
    DWORD written = 0;
    HANDLE file = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    const BOOL ok = WriteFile(file, bytes, size, &written, NULL);
    return CloseHandle(file) && ok && written == size;
}

static BOOL contains(const char *text, SIZE_T size, const char *phrase) {
    SIZE_T i,j;
    for (i=0; i<size && text[i]; ++i) {
        for (j=0; phrase[j] && i+j<size && text[i+j]==phrase[j]; ++j) {}
        if (!phrase[j]) return TRUE;
    }
    return FALSE;
}

void probe(void) {
    HMODULE library = LoadLibraryA("d3dx11_42.dll");
    Compile compile = library ? (Compile)GetProcAddress(library,"D3DX11CompileFromFileA") : NULL;
    if (!compile) ExitProcess(1);
    ID3DBlob *shader = NULL, *errors = NULL, *queried = NULL;
    data[0] = compile("shaders\\plain.hlsl",defines,NULL,"main","ps_4_0",0,0,NULL,&shader,&errors,NULL);
    data[1] = shader != NULL;
    data[2] = errors != NULL;
    if (!shader) ExitProcess(2);
    data[3] = ID3D10Blob_GetBufferSize(shader);
    const void *buffer = ID3D10Blob_GetBufferPointer(shader);
    data[4] = buffer == ID3D10Blob_GetBufferPointer(shader);
    if (!save("plain.dxbc",buffer,data[3])) ExitProcess(3);
    data[5] = ID3D10Blob_QueryInterface(shader,&blob_iid,(void **)&queried);
    data[6] = queried == shader;
    data[7] = ID3D10Blob_Release(queried);
    data[8] = ID3D10Blob_AddRef(shader);
    data[9] = ID3D10Blob_Release(shader);
    data[10] = ID3D10Blob_QueryInterface(shader,&unknown,(void **)&queried);
    data[11] = queried == NULL;
    data[12] = ID3D10Blob_Release(shader);
    shader = NULL;
    if (errors) ID3D10Blob_Release(errors);
    errors = NULL;

    data[13] = compile("shaders\\included.hlsl",defines,&includes,"main","ps_4_0",0,0,NULL,&shader,&errors,NULL);
    data[14] = shader != NULL;
    data[15] = errors != NULL;
    data[16] = openings;
    data[17] = close_count;
    data[18] = nested_parent;
    if (!shader) ExitProcess(4);
    if (!save("included.dxbc",ID3D10Blob_GetBufferPointer(shader),ID3D10Blob_GetBufferSize(shader)))
        ExitProcess(5);
    ID3D10Blob_Release(shader);
    shader = NULL;
    if (errors) ID3D10Blob_Release(errors);
    errors = NULL;

    data[19] = compile("shaders\\invalid.hlsl",NULL,NULL,"main","ps_4_0",0,0,NULL,&shader,&errors,NULL);
    data[20] = shader != NULL;
    data[21] = errors != NULL;
    if (errors) {
        data[22] = contains(ID3D10Blob_GetBufferPointer(errors),ID3D10Blob_GetBufferSize(errors),"unknown_value");
        data[23] = ID3D10Blob_Release(errors);
        errors = NULL;
    }
    HRESULT unused = 0x01234567;
    data[24] = compile("shaders\\plain.hlsl",defines,NULL,"main","ps_4_0",0,0,NULL,&shader,NULL,&unused);
    data[25] = unused;
    if (shader) {
        ID3D10Blob_Release(shader);
        shader = NULL;
    }

    HANDLE policy = CreateFileA("guest-only",GENERIC_READ,0,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if (policy != INVALID_HANDLE_VALUE) {
        CloseHandle(policy);
        data[26]=compile("C:\\Win2Win\\shaders\\included.hlsl",defines,(ID3DInclude *)1,
                         "main","ps_4_0",0,0,NULL,&shader,NULL,NULL);
        if (!shader) ExitProcess(6);
        if (!save("standard.dxbc",ID3D10Blob_GetBufferPointer(shader),ID3D10Blob_GetBufferSize(shader)))
            ExitProcess(7);
        ID3D10Blob_Release(shader);
        shader = NULL;
        data[27]=compile("shaders\\escape.hlsl",defines,(ID3DInclude *)1,"main","ps_4_0",
                         0,0,NULL,&shader,NULL,NULL);
        if (shader) ExitProcess(8);
        data[28]=compile("..\\outside.hlsl",defines,NULL,"main","ps_4_0",0,0,NULL,&shader,NULL,NULL);
    }
    ExitProcess(save("record.bin",data,sizeof(data))?0:9);
}
