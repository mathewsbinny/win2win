#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
typedef struct { DWORD allocator; union { DWORD heap; unsigned char data[16]; } storage; DWORD length,capacity,guard; } String;
static String a,b,c,wa,wb;
static DWORD bytes_written;
static HMODULE cpp,crt;
static const char small[]="small";
static const char fifteen[]="123456789012345";
static const char forty[]="0123456789012345678901234567890123456789";
static const char many[]="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
static const wchar_t seven[]=L"seven77";
static const wchar_t eight[]=L"eight888";
static const wchar_t big_wide[]=L"0123456789012345678901234567890123456789";
static struct Rec { DWORD outcome; DWORD length,capacity,prefix,guard; unsigned char bytes[128]; } records[51];
static unsigned row;
#define N "basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@"
#define W "basic_string@_WU?$char_traits@_W@std@@V?$allocator@_W@2@@std@@"
#define PTR(value) ((DWORD)(value))

/* Wrappers capture EAX and verify callee cleanup around ECX-based calls. */
static __declspec(naked) DWORD call0(FARPROC f,void *self) {
    __asm push ebx
    __asm mov ebx,esp
    __asm mov eax,[ebx+8]
    __asm mov ecx,[ebx+12]
    __asm call eax
    __asm cmp esp,ebx
    __asm je valid_0
    __asm mov esp,ebx
    __asm mov eax,0DEADBEEFh
    __asm valid_0:
    __asm pop ebx
    __asm ret
}

static __declspec(naked) DWORD call1(FARPROC f,void *self,DWORD a0) {
    __asm push ebx
    __asm mov ebx,esp
    __asm mov eax,[ebx+8]
    __asm mov ecx,[ebx+12]
    __asm push dword ptr [ebx+16]
    __asm call eax
    __asm cmp esp,ebx
    __asm je valid_1
    __asm mov esp,ebx
    __asm mov eax,0DEADBEEFh
    __asm valid_1:
    __asm pop ebx
    __asm ret
}

static __declspec(naked) DWORD call2(FARPROC f,void *self,DWORD a0,DWORD a1) {
    __asm push ebx
    __asm mov ebx,esp
    __asm mov eax,[ebx+8]
    __asm mov ecx,[ebx+12]
    __asm push dword ptr [ebx+20]
    __asm push dword ptr [ebx+16]
    __asm call eax
    __asm cmp esp,ebx
    __asm je valid_2
    __asm mov esp,ebx
    __asm mov eax,0DEADBEEFh
    __asm valid_2:
    __asm pop ebx
    __asm ret
}

static __declspec(naked) DWORD call3(FARPROC f,void *self,DWORD a0,DWORD a1,DWORD a2) {
    __asm push ebx
    __asm mov ebx,esp
    __asm mov eax,[ebx+8]
    __asm mov ecx,[ebx+12]
    __asm push dword ptr [ebx+24]
    __asm push dword ptr [ebx+20]
    __asm push dword ptr [ebx+16]
    __asm call eax
    __asm cmp esp,ebx
    __asm je valid_3
    __asm mov esp,ebx
    __asm mov eax,0DEADBEEFh
    __asm valid_3:
    __asm pop ebx
    __asm ret
}

static __declspec(naked) DWORD call4(FARPROC f,void *self,DWORD a0,DWORD a1,DWORD a2,DWORD a3) {
    __asm push ebx
    __asm mov ebx,esp
    __asm mov eax,[ebx+8]
    __asm mov ecx,[ebx+12]
    __asm push dword ptr [ebx+28]
    __asm push dword ptr [ebx+24]
    __asm push dword ptr [ebx+20]
    __asm push dword ptr [ebx+16]
    __asm call eax
    __asm cmp esp,ebx
    __asm je valid_4
    __asm mov esp,ebx
    __asm mov eax,0DEADBEEFh
    __asm valid_4:
    __asm pop ebx
    __asm ret
}

static __declspec(naked) DWORD call5(FARPROC f,void *self,DWORD a,DWORD b,DWORD c,DWORD d,DWORD e) {
    __asm push ebx
    __asm mov ebx,esp
    __asm mov eax,[ebx+8]
    __asm mov ecx,[ebx+12]
    __asm push dword ptr [ebx+32]
    __asm push dword ptr [ebx+28]
    __asm push dword ptr [ebx+24]
    __asm push dword ptr [ebx+20]
    __asm push dword ptr [ebx+16]
    __asm call eax
    __asm cmp esp,ebx
    __asm je valid_5
    __asm mov esp,ebx
    __asm mov eax,0DEADBEEFh
    __asm valid_5:
    __asm pop ebx
    __asm ret
}

static FARPROC named(HMODULE module,const char *name) {
    FARPROC result=GetProcAddress(module,name);
    if(!result)ExitProcess(33);
    return result;
}
static void check(DWORD ret,DWORD expected) {
    if(ret!=expected)ExitProcess(34);
}
static void fill(String *obj) {
    volatile unsigned char *p=(volatile unsigned char *)obj;
    unsigned i;
    for(i=0;i<sizeof(*obj);++i)p[i]=0xa5;
}
static unsigned char *data(String *obj,unsigned unit) {
    return obj->capacity<16/unit?obj->storage.data:(unsigned char *)obj->storage.heap;
}
static void record(String *obj,unsigned unit,DWORD ret) {
    struct Rec *rec=&records[row++];
    unsigned i;
    unsigned count=(obj->length+1)*unit;
    const unsigned char *p=data(obj,unit);
    if(count>128)ExitProcess(35);
    rec->outcome=ret==PTR(obj)?1:ret;
    rec->length=obj->length;
    rec->capacity=obj->capacity;
    rec->prefix=obj->allocator;
    rec->guard=obj->guard;
    for(i=0;i<count;++i)rec->bytes[i]=p[i];
}
#define F(name) named(cpp,name)
#define C0(obj,name) call0(F(name),(obj))
#define C1(obj,name,a) call1(F(name),(obj),PTR(a))
#define C2(obj,name,a,b) call2(F(name),(obj),PTR(a),PTR(b))
#define C3(obj,name,a,b,c) call3(F(name),(obj),PTR(a),PTR(b),PTR(c))
#define C4(obj,name,a,b,c,d) call4(F(name),(obj),PTR(a),PTR(b),PTR(c),PTR(d))
#define ASGN "??4?$" N "QAEAAV01@PBD@Z"
#define W_ASGN "??4?$" W "QAEAAV01@PB_W@Z"
#define APP "?append@?$" N "QAEAAV12@PBD@Z"
#define FIND "?find@?$" N "QBEIPBDII@Z"
#define IS "basic_istringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@"
#define STREAM_CTOR "??0?$" IS "QAE@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@1@H@Z"
#define STREAM_DTOR "??_D?$" IS "QAEXXZ"
#define U32_OP "??5?$basic_istream@DU?$char_traits@D@std@@@std@@QAEAAV01@AAI@Z"
#define I64_OP "??5?$basic_istream@DU?$char_traits@D@std@@@std@@QAEAAV01@AA_J@Z"
static DWORD stream[35];
static const struct Case {const char *text; DWORD flags; unsigned steps; BOOL sign; unsigned mode;} cases[] = {
    {"  +123 -2  ",0xffffffff,4,FALSE,1},
    {"-0",0xffffffff,2,TRUE,1},
    {"",0xffffffff,2,TRUE,1},
    {"   ",0xffffffff,2,TRUE,1},
    {"abc12",0xffffffff,2,TRUE,1},
    {"+",0xffffffff,2,TRUE,1},
    {"- x",0xffffffff,2,FALSE,1},
    {"1,234 5",0xffffffff,2,TRUE,1},
    {"9223372036854775807 9223372036854775808 -9223372036854775808 -9223372036854775809 184467440737095516160",0xffffffff,5,TRUE,1},
    {"4294967295 4294967296 -4294967295 -4294967296 18446744073709551616",0xffffffff,5,FALSE,1},
    {"0x10 075",0xffffffff,2,TRUE,1},
    {"0x10 ff -7F",0x801,3,TRUE,1},
    {"0x10 FF -0xffffffff",0x801,3,FALSE,1},
    {"10 7 08",0x401,4,FALSE,1},
    {"077 0x10 8",0x001,4,TRUE,1},
    {" 17",0x200,2,TRUE,1},
    {"0x",0x801,2,TRUE,1},
    {"z 2",0x001,2,FALSE,1},
    {"0Xg",0x801,2,TRUE,1},
    {"0xffffffffffffffff",0x801,2,TRUE,1},
    {"42",0xffffffff,2,TRUE,0},
        {"42",0xffffffff,2,TRUE,3},
    {"-4294967295",0xffffffff,2,FALSE,1},
    {"-4294967296",0xffffffff,2,FALSE,1},
    {"-18446744073709551616",0xffffffff,2,FALSE,1},
    {"-ffffffff",0x801,2,FALSE,1},
    {"2147483648 2147483647",0xffffffff,2,FALSE,1},
    {"0xFFFFFFFFFFFFFFFF",0x801,2,TRUE,1},
};
static struct Record {DWORD c,s,ret,low,high,state,remaining,offset,layout,err,en;} results[84];
static unsigned index;
static unsigned __int64 number;
void __cdecl probe(void) {
    HANDLE file;
    unsigned i,j,k;
    int * (__cdecl *errno_pointer)(void);
    cpp=LoadLibraryA("msvcp80.dll");
    crt=LoadLibraryA("msvcr80.dll");
    if(!cpp || !crt)ExitProcess(36);
    errno_pointer=(int * (__cdecl *)(void))named(crt,"_errno");
    for(i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
        const struct Case *c=&cases[i];
        DWORD base;
        for(k=0;k<35;++k)((volatile DWORD*)stream)[k]=0xa5a5a5a5u;
        fill(&a);
        check(C1(&a,"??0?$" N "QAE@PBD@Z",c->text),PTR(&a));
        check(C3(stream,STREAM_CTOR,&a,c->mode,1),PTR(stream));
        if(C0(&a,"??1?$" N "QAE@XZ")==0xdeadbeef)ExitProcess(31);
        base=stream[4];
        if(c->flags!=0xffffffffu) stream[0x60/4]=c->flags;
        for(j=0;j<c->steps;++j) {
            struct Record*r=&results[index++];
            number=0x55667788aabbccddull;
            *errno_pointer()=57;
            SetLastError(79);
            r->ret=C1(stream,c->sign?I64_OP:U32_OP,&number)==PTR(stream);
            r->err=GetLastError();
            r->en=(DWORD)*errno_pointer();
            r->c=i;r->s=j;
            r->low=(DWORD)number;r->high=(DWORD)(number>>32);
            r->state=stream[0x58/4];
            r->remaining=stream[0x30/4];
            r->offset=base ? stream[0x20/4]-base : 0;
            r->layout=(((DWORD*)stream[0])[0]==0) | ((((DWORD*)stream[0])[1]==0x50)<<1) |
                ((stream[0x78/4]==PTR(stream)+8)<<2) | ((stream[0x7c/4]==0)<<3) |
                (((stream[0x80/4]&0xff)==32)<<4) | ((stream[33]==0xa5a5a5a5u)<<5) |
                ((stream[4]!=0)<<6);
        }
        if(C0(stream,STREAM_DTOR)==0xdeadbeef)ExitProcess(32);
    }
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,results,index*sizeof(results[0]),&bytes_written,0) ||
       bytes_written!=index*sizeof(results[0]))ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
