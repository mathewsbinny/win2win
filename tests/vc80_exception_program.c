#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
static HMODULE cpp;
static DWORD bytes_written;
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

static FARPROC named(HMODULE module,const char *name) {
    FARPROC result=GetProcAddress(module,name);
    if(!result)ExitProcess(33);
    return result;
}

static struct Exception { DWORD table, message, owned, guard; } objects[9];
static struct TypeInfo { DWORD table, cache; char name[16]; } info;
static char message[]="guest exception message";
static char *borrowed=message, *no_name;
static DWORD checks[27];
static unsigned n;
#define DEFAULT_CTOR "??0exception@std@@QAE@XZ"
#define MESSAGE_CTOR "??0exception@std@@QAE@ABQBD@Z"
#define BORROW_CTOR "??0exception@std@@QAE@ABQBDH@Z"
#define COPY_CTOR "??0exception@std@@QAE@ABV01@@Z"
#define DTOR "??1exception@std@@UAE@XZ"
#define WHAT "?what@exception@std@@UBEPBDXZ"
#define TYPE_DTOR "?_type_info_dtor_internal_method@type_info@@QAEXXZ"
#define F(symbol) named(cpp,symbol)
#define C0(object,symbol) call0(F(symbol),(object))
#define C1(object,symbol,a0) call1(F(symbol),(object),PTR(a0))
#define C2(object,symbol,a0,a1) call2(F(symbol),(object),PTR(a0),a1)
static void record(BOOL value){checks[n++]=(DWORD)value;}
static BOOL equals(const char *a,const char *b) {
    for(;*a && *a==*b;++a,++b){}
    return *a==*b;
}
void __cdecl probe(void) {
    HANDLE file;
    FARPROC what;
    DWORD table, fallback, initial_owned, initial_borrowed;
    struct Exception *dynamic;
    void * (__cdecl *alloc)(DWORD);
    unsigned i;
    cpp=LoadLibraryA("msvcr80.dll");
    if(!cpp)ExitProcess(36);
    alloc=(void * (__cdecl *)(DWORD))F("malloc");
    for(i=0;i<9;++i)((volatile struct Exception*)objects)[i].guard=0xa5a55a5a;
    record(C0(objects,DEFAULT_CTOR)==PTR(objects));
    table=objects[0].table;
    record(table!=0 && !objects[0].message && !objects[0].owned);
    what=F(WHAT);
    fallback=call0(what,objects);
    record(fallback && equals((const char*)fallback,"Unknown exception"));
    record(call0((FARPROC)((DWORD*)table)[1],objects)==fallback);
    record(C1(objects+1,MESSAGE_CTOR,&borrowed)==PTR(objects+1));
    initial_owned=objects[1].message;
    record(objects[1].table==table && initial_owned!=PTR(message) && objects[1].owned==1);
    record(equals((const char*)call0(what,objects+1),message));
    record(C2(objects+2,BORROW_CTOR,&borrowed,0)==PTR(objects+2));
    record(C2(objects+3,BORROW_CTOR,&borrowed,1)==PTR(objects+3));
    initial_borrowed=objects[2].message;
    record(initial_borrowed==PTR(message) && objects[3].message==PTR(message) &&
           !objects[2].owned && !objects[3].owned);
    record(C1(objects+4,COPY_CTOR,objects+1)==PTR(objects+4));
    record(objects[4].message!=PTR(message) && objects[4].message!=initial_owned && objects[4].owned==1);
    record(C1(objects+5,COPY_CTOR,objects+2)==PTR(objects+5));
    record(objects[5].message==initial_borrowed && !objects[5].owned);
    record(C1(objects+6,MESSAGE_CTOR,&no_name)==PTR(objects+6));
    record(!objects[6].message && objects[6].owned==1 && call0(what,objects+6)==fallback);
    record(C1(objects+7,COPY_CTOR,objects+6)==PTR(objects+7));
    record(!objects[7].message && objects[7].owned==1 && call0(what,objects+7)==fallback);
    message[0]='!';
    record(((const char*)call0(what,objects+1))[0]=='g' &&
           ((const char*)call0(what,objects+4))[0]=='g' &&
           ((const char*)call0(what,objects+2))[0]=='!' &&
           ((const char*)call0(what,objects+5))[0]=='!');
    record(C0(objects+1,DTOR)!=0xdeadbeef && objects[1].message==initial_owned && objects[1].owned==1);
    record(equals((const char*)call0(what,objects+4),"guest exception message"));
    objects[2].table=0xa1a2a3a4;
    record(C0(objects+2,DTOR)!=0xdeadbeef && objects[2].table==table && objects[2].message==initial_borrowed);
    record(call1((FARPROC)((DWORD*)table)[0],objects+4,0)==PTR(objects+4));
    dynamic=(struct Exception*)alloc(sizeof(*dynamic));
    if(!dynamic)ExitProcess(37);
    record(C1(dynamic,MESSAGE_CTOR,&borrowed)==PTR(dynamic));
    record(call1((FARPROC)((DWORD*)table)[0],dynamic,1)==PTR(dynamic));
    for(i=0;i<9;++i)if(i!=1 && i!=2 && i!=4)
        if(i<8 && C0(objects+i,DTOR)==0xdeadbeef)ExitProcess(38);
    for(i=0;i<9;++i)if(objects[i].guard!=0xa5a55a5a)ExitProcess(39);
    info.table=0xaabbccdd;
    info.name[0]='R';
    info.cache=PTR(alloc(120));
    if(!info.cache)ExitProcess(40);
    SetLastError(79);
    record(C0(&info,TYPE_DTOR)!=0xdeadbeef && !info.cache &&
           info.table==0xaabbccdd && info.name[0]=='R' && GetLastError()==79);
    record(C0(&info,TYPE_DTOR)!=0xdeadbeef && !info.cache && GetLastError()==79);
    if(n!=sizeof(checks)/sizeof(checks[0]))ExitProcess(41);
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,checks,sizeof(checks),&bytes_written,0))
        ExitProcess(42);
    CloseHandle(file);
    ExitProcess(0);
}