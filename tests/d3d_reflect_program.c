#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>

__declspec(dllimport) HRESULT WINAPI D3DReflect(const void*,SIZE_T,const GUID*,void**);
#pragma comment(linker, "/alternatename:__imp__D3DReflect@16=__imp__D3DReflect")

static const unsigned char shader[]={
#include "shader.inc"
};
static const GUID legacy={0x17f27486,0xa342,0x4d10,{0x88,0x42,0xab,0x08,0x74,0xe7,0xf6,0x70}};
static const GUID iunknown={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID modern={0x8d536ca1,0x0cca,0x4956,{0xa8,0x37,0x78,0x69,0x63,0x75,0x55,0x84}};
static const DWORD guard=0x9abcde77;
static DWORD rows[192];
static unsigned pos;
static DWORD desc[40];
typedef HRESULT (WINAPI* Query)(void*,const GUID*,void**);
typedef ULONG (WINAPI* Ref)(void*);
typedef HRESULT (WINAPI* Desc)(void*,DWORD*);
typedef HRESULT (WINAPI* IndexDesc)(void*,UINT,DWORD*);
typedef HRESULT (WINAPI* NameDesc)(void*,const char*,DWORD*);
typedef void* (WINAPI* Index)(void*,UINT);
typedef void* (WINAPI* Name)(void*,const char*);
typedef void* (WINAPI* Get)(void*);
typedef const char* (WINAPI* MemberName)(void*,UINT);

#define VT(object,slot,type) ((type)(*(void***)(object))[slot])

static void check(int ok,DWORD reason) {if(!ok)ExitProcess(reason);}
static DWORD name_hash(const char* text) {
    DWORD hash=2166136261u;
    if(!text)return 0;
    while(*text) {hash^=(unsigned char)*text++; hash*=16777619u;}
    return hash;
}
static void reset_desc(void) {
    unsigned i;
    for(i=0;i<40;++i)desc[i]=guard;
}
static void capture(unsigned count,int pointer_slot,int second_pointer_slot) {
    unsigned i;
    for(i=0;i<count;++i)
        rows[pos++]=i==pointer_slot ? name_hash((const char*)desc[i]) :
                  i==second_pointer_slot ? (desc[i]!=0) : desc[i];
    rows[pos++]=desc[count]==guard;
}
static void result(HRESULT hr,int expected) {
    rows[pos++]=(DWORD)hr;
    check(expected ? SUCCEEDED(hr) : FAILED(hr),19);
}

void __cdecl probe(void) {
    HANDLE file;
    DWORD written;
    unsigned i;
    void* root=0;
    void* queried;
    void* cb;
    void* variable;
    void* type;
    void* member;
    const char* member_name;
    result(D3DReflect(shader,sizeof(shader),&legacy,&root),1);
    check(root!=0,20);
    result(VT(root,0,Query)(root,&legacy,&queried),1);
    rows[pos++]=queried==root;
    rows[pos++]=VT(queried,2,Ref)(queried);
    result(VT(root,0,Query)(root,&iunknown,&queried),1);
    rows[pos++]=queried==root;
    rows[pos++]=VT(queried,2,Ref)(queried);
    queried=(void*)guard;
    result(VT(root,0,Query)(root,&modern,&queried),0);
    rows[pos++]=queried==0;
    rows[pos++]=VT(root,1,Ref)(root);
    rows[pos++]=VT(root,2,Ref)(root);

    reset_desc();
    result(VT(root,3,Desc)(root,desc),1);
    check(desc[3]==1 && desc[4]==3 && desc[5]==1 && desc[6]==1,21);
    capture(38,1,-1);

    for(i=0;i<3;++i) {
        reset_desc();
        result(VT(root,6,IndexDesc)(root,i,desc),1);
        capture(8,0,-1);
    }
    reset_desc();
    result(VT(root,11,NameDesc)(root,"diffuse",desc),1);
    capture(8,0,-1);
    reset_desc();
    result(VT(root,11,NameDesc)(root,"missing",desc),0);
    rows[pos++]=desc[0]==guard;
    for(i=7;i<=8;++i) {
        reset_desc();
        result(VT(root,i,IndexDesc)(root,0,desc),1);
        // The two bytes following the signature masks are padding.
        desc[5] &= 0x0000ffffu;
        capture(7,0,-1);
    }
    reset_desc();
    result(VT(root,9,IndexDesc)(root,0,desc),0);
    rows[pos++]=desc[0]==guard;

    cb=VT(root,4,Index)(root,0);
    rows[pos++]=VT(root,5,Name)(root,"Params")==cb;
    reset_desc();
    result(VT(cb,0,Desc)(cb,desc),1);
    check(desc[2]==1 && desc[3]==32,22);
    capture(5,0,-1);
    variable=VT(cb,1,Index)(cb,0);
    rows[pos++]=VT(cb,2,Name)(cb,"material")==variable;
    rows[pos++]=VT(root,10,Name)(root,"material")==variable;
    rows[pos++]=VT(variable,2,Get)(variable)==cb;
    reset_desc();
    result(VT(variable,0,Desc)(variable,desc),1);
    capture(9,0,4);

    type=VT(variable,1,Get)(variable);
    reset_desc();
    result(VT(type,0,Desc)(type,desc),1);
    check(desc[5]==2,23);
    capture(8,7,-1);
    member=VT(type,1,Index)(type,0);
    rows[pos++]=VT(type,2,Name)(type,"color")==member;
    member_name=VT(type,3,MemberName)(type,0);
    rows[pos++]=name_hash(member_name);
    reset_desc();
    result(VT(member,0,Desc)(member,desc),1);
    capture(8,7,-1);

    rows[pos++]=VT(root,2,Ref)(root);
    queried=(void*)guard;
    result(D3DReflect(shader,sizeof(shader),&modern,&queried),0);
    rows[pos++]=(DWORD)queried;
    queried=(void*)guard;
    result(D3DReflect(shader,sizeof(shader)-1,&legacy,&queried),0);
    rows[pos++]=(DWORD)queried;
    queried=(void*)guard;
    result(D3DReflect(NULL,sizeof(shader),&legacy,&queried),0);
    rows[pos++]=(DWORD)queried;
    queried=0;
    result(D3DReflect(shader,sizeof(shader),&iunknown,&queried),1);
    rows[pos++]=VT(queried,2,Ref)(queried);

    file=CreateFileA("reflection.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    check(file!=INVALID_HANDLE_VALUE,30);
    check(WriteFile(file,rows,pos*4,&written,0) && written==pos*4,31);
    CloseHandle(file);
    ExitProcess(0);
}
