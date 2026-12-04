#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef struct Table Table;
typedef const char *Constant;
typedef struct {const char *creator; DWORD version; UINT constants;} TableDesc;
typedef struct {
    const char *name;
    UINT register_set, register_index, register_count, param_class, param_type;
    UINT rows, columns, elements, struct_members, bytes;
    const void *defaults;
} ConstantDesc;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(Table*,const GUID*,void**);
    ULONG (WINAPI *AddRef)(Table*);
    ULONG (WINAPI *Release)(Table*);
    void *(WINAPI *GetBufferPointer)(Table*);
    DWORD (WINAPI *GetBufferSize)(Table*);
    HRESULT (WINAPI *GetDesc)(Table*,TableDesc*);
    HRESULT (WINAPI *GetConstantDesc)(Table*,Constant,ConstantDesc*,UINT*);
    UINT (WINAPI *GetSamplerIndex)(Table*,Constant);
    Constant (WINAPI *GetConstant)(Table*,Constant,UINT);
    Constant (WINAPI *GetConstantByName)(Table*,Constant,const char*);
    Constant (WINAPI *GetConstantElement)(Table*,Constant,UINT);
} Vtable;
struct Table {const Vtable *vtable;};

__declspec(dllimport) HRESULT WINAPI D3DXGetShaderConstantTableEx(const DWORD*,DWORD,Table**);
#pragma comment(linker, "/alternatename:__imp__D3DXGetShaderConstantTableEx@12=__imp__D3DXGetShaderConstantTableEx")

static const BYTE shader[]={
#include "shader.inc"
};
static const DWORD empty_shader[]={0xfffe0300,0x0000ffff};
static const DWORD old_shader[]={0xfffe0101,0x0000ffff};
static const GUID iid_table={0x9dca3190,0x38b9,0x4fc3,{0x92,0xe3,0x39,0xc6,0xdd,0xfb,0x35,0x8b}};
static const GUID iid_table_new={0xab3c758f,0x093e,0x4356,{0xb7,0x62,0x4d,0xb1,0x8f,0x1b,0x3a,0x01}};
static const GUID iid_buffer={0x8ba5fb08,0x5195,0x40e2,{0xac,0x58,0x0d,0x98,0x9c,0x3a,0x01,0x02}};
static const GUID iid_unknown={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID iid_wrong={0x12345678,0,0,{0}};
static DWORD record[128];
static DWORD large_record[128];

static BOOL write_file(const char *path,const void *data,DWORD size) {
    HANDLE file=CreateFileA(path,GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(file==INVALID_HANDLE_VALUE)return FALSE;
    DWORD written=0;
    BOOL result=WriteFile(file,data,size,&written,0);
    return CloseHandle(file) && result && written==size;
}

static DWORD hash_string(const char *value) {
    DWORD checksum=0;
    if(value)while(*value)checksum=(checksum*33)+(BYTE)*value++;
    return checksum;
}

static unsigned describe(DWORD *output, Table *table, Constant handle) {
    ConstantDesc desc;
    UINT count=1;
    const Vtable *vt=table->vtable;
    output[0]=vt->GetConstantDesc(table,handle,&desc,&count);
    output[1]=count;
    if(FAILED(output[0]))return 1;
    output[2]=hash_string(desc.name);
    output[3]=desc.register_set;
    output[4]=desc.register_index;
    output[5]=desc.register_count;
    output[6]=desc.param_class;
    output[7]=desc.param_type;
    output[8]=desc.rows;
    output[9]=desc.columns;
    output[10]=desc.elements;
    output[11]=desc.struct_members;
    output[12]=desc.bytes;
    output[13]=desc.defaults ? *(const DWORD*)desc.defaults : 0;
    output[14]=vt->GetSamplerIndex(table,handle);
    return 0;
}

static unsigned verify_table(DWORD flags,DWORD *output,const char *path) {
    Table *table=0;
    output[0]=D3DXGetShaderConstantTableEx((const DWORD*)shader,flags,&table);
    if(FAILED(output[0]) || !table)return 10;
    const Vtable *vt=table->vtable;
    TableDesc desc;
    output[1]=vt->GetDesc(table,&desc);
    if(FAILED(output[1]))return 11;
    output[2]=hash_string(desc.creator);
    output[3]=desc.version;
    output[4]=desc.constants;
    output[5]=vt->GetBufferSize(table);
    const void *buffer=vt->GetBufferPointer(table);
    if(!buffer || !output[5] || !write_file(path,buffer,output[5]))return 12;
    output[6]=buffer==vt->GetBufferPointer(table);
    const Constant offset=vt->GetConstantByName(table,0,"offset");
    const Constant colors=vt->GetConstantByName(table,0,"colors");
    const Constant sampler=vt->GetConstantByName(table,0,"fixtureSampler");
    if(!offset || !colors || !sampler)return 13;
    output[7]=vt->GetConstant(table,0,0)==colors;
    output[8]=vt->GetConstant(table,0,2)==offset;
    output[9]=vt->GetConstant(table,0,999)==0;
    output[10]=vt->GetConstantByName(table,0,"missing")==0;
    output[11]=vt->GetConstantElement(table,colors,999)==0;
    const Constant element=vt->GetConstantElement(table,colors,1);
    output[12]=element && element==vt->GetConstantByName(table,0,"colors[1]");
    if(!element || describe(output+16,table,offset) || describe(output+31,table,element) ||
       describe(output+46,table,sampler))return 14;
    if(!flags)output[61]=vt->GetSamplerIndex(table,"fixtureSampler");
    Table *alias=0;
    output[62]=vt->QueryInterface(table,&iid_table,(void**)&alias);
    output[63]=alias==table;
    if(SUCCEEDED(output[62]) && alias)output[64]=alias->vtable->Release(alias);
    output[65]=vt->QueryInterface(table,&iid_buffer,(void**)&alias);
    output[66]=alias==table;
    if(SUCCEEDED(output[65]) && alias)output[67]=alias->vtable->Release(alias);
    output[68]=vt->QueryInterface(table,&iid_unknown,(void**)&alias);
    output[69]=alias==table;
    if(SUCCEEDED(output[68]) && alias)output[70]=alias->vtable->Release(alias);
    alias=(Table*)1;
    output[71]=vt->QueryInterface(table,&iid_wrong,(void**)&alias);
    output[72]=(DWORD)(ULONG_PTR)alias;
    output[73]=vt->AddRef(table);
    output[74]=vt->Release(table);
    output[75]=buffer==vt->GetBufferPointer(table);
    alias=0;
    output[76]=vt->QueryInterface(table,&iid_table_new,(void**)&alias);
    output[77]=alias==table;
    if(SUCCEEDED(output[76]) && alias)output[78]=alias->vtable->Release(alias);
    {
        ConstantDesc constant[4];
        UINT count=4;
        output[79]=vt->GetConstantDesc(table,offset,constant,&count);
        output[80]=count;
        output[81]=vt->GetConstantDesc(table,offset,constant,NULL);
        count=0;
        constant[0].register_index=0x13579;
        output[82]=vt->GetConstantDesc(table,offset,constant,&count);
        output[83]=count;
        output[84]=constant[0].register_index;
        count=4;
        output[85]=vt->GetConstantDesc(table,offset,NULL,&count);
        output[86]=count;
        output[87]=vt->GetConstantDesc(table,0,constant,&count);
        output[88]=count;
    }
    output[89]=vt->Release(table);
    return 0;
}

static unsigned check(void) {
    Table *table=(Table*)1;
    record[0]=D3DXGetShaderConstantTableEx(NULL,0,&table);
    record[1]=(DWORD)(ULONG_PTR)table;
    table=(Table*)1;
    record[2]=D3DXGetShaderConstantTableEx(empty_shader,0,&table);
    record[3]=(DWORD)(ULONG_PTR)table;
    table=(Table*)1;
    record[4]=D3DXGetShaderConstantTableEx(old_shader,0,&table);
    record[5]=(DWORD)(ULONG_PTR)table;
    record[6]=D3DXGetShaderConstantTableEx((const DWORD*)shader,0,NULL);
    unsigned result=verify_table(0,record+8,"normal.ctab");
    if(result)return result;
    if(!write_file("normal.bin",record,98*sizeof(DWORD)))return 15;
    result=verify_table(0x20000,large_record,"large.ctab");
    if(result)return result;
    return write_file("large.bin",large_record,90*sizeof(DWORD))?0:16;
}
void probe(void) {ExitProcess(check());}
