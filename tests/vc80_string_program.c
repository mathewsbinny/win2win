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
#define ITER "?AV?$_String_iterator@DU?$char_traits@D@std@@V?$allocator@D@2@@2@"

static void check_iterators(String *str) {
    DWORD first[3], last[3], result[3];
    const DWORD guard=0x8badf00du;
    const DWORD start=PTR(data(str,1));
    const DWORD finish=start+str->length;
    first[2]=last[2]=result[2]=guard;
    check(C1(str,"?begin@?$" N "QAE" ITER "XZ",first),PTR(first));
    check(first[0],PTR(str));check(first[1],start);check(first[2],guard);
    record(str,1,1);
    check(C1(str,"?end@?$" N "QAE" ITER "XZ",last),PTR(last));
    check(last[0],PTR(str));check(last[1],finish);check(last[2],guard);
    record(str,1,1);
    check(call5(F("?erase@?$" N "QAE" ITER "V32@0@Z"),str,PTR(result),
        first[0],first[1]+1,last[0],last[1]-1),PTR(result));
    check(result[0],PTR(str));check(result[1],start+1);check(result[2],guard);
    record(str,1,1);
}

void __cdecl probe(void) {
    HANDLE file;
    unsigned char *old_heap;
    DWORD ptr;
    DWORD (__cdecl *crt_malloc)(DWORD);
    void (__cdecl *crt_free)(void*);
    cpp=LoadLibraryA("msvcp80.dll");
    crt=LoadLibraryA("msvcr80.dll");
    if(!cpp || !crt)ExitProcess(36);
    fill(&a);fill(&b);fill(&c);fill(&wa);fill(&wb);
    record(&a,1,C0(&a,"??0?$" N "QAE@XZ"));
    record(&a,1,C1(&a,ASGN,fifteen));
    record(&a,1,C1(&a,APP,"!"));
    old_heap=data(&a,1);
    record(&a,1,C1(&a,APP,fifteen));
    if(data(&a,1)!=old_heap)ExitProcess(37);
    record(&a,1,C1(&a,APP,"Z"));
    record(&a,1,C1(&a,APP,"abcdefghijklmno"));
    record(&b,1,C1(&b,"??0?$" N "QAE@ABV01@@Z",&a));
    if(data(&a,1)==data(&b,1))ExitProcess(38);
    old_heap=data(&b,1);
    record(&b,1,C1(&b,ASGN,data(&b,1)+15));
    if(data(&b,1)!=old_heap)ExitProcess(39);
    record(&b,1,C1(&b,"??4?$" N "QAEAAV01@ABV01@@Z",&b));
    record(&c,1,C1(&c,"??0?$" N "QAE@PBD@Z",small));
    record(&c,1,C1(&c,"??4?$" N "QAEAAV01@ABV01@@Z",&b));
    record(&c,1,C1(&c,"?assign@?$" N "QAEAAV12@PBD@Z","abcdabcd"));
    record(&c,1,C3(&c,FIND,"cda",0,3));
    record(&c,1,C3(&c,FIND,"abc",1,3));
    record(&c,1,C3(&c,FIND,"x",0,1));
    record(&c,1,C3(&c,FIND,"",8,0));
    record(&c,1,C3(&c,FIND,"",9,0));
    record(&c,1,C2(&c,"?erase@?$" N "QAEAAV12@II@Z",2,4));
    record(&c,1,C4(&c,"?replace@?$" N "QAEAAV12@IIID@Z",2,1,4,'*'));
    record(&c,1,C4(&c,"?replace@?$" N "QAEAAV12@IIID@Z",1,3,0,'_'));
    record(&c,1,C4(&c,"?replace@?$" N "QAEAAV12@IIID@Z",3,0,70,'#'));
    record(&a,1,C1(&a,ASGN,"s"));
    if(C0(&c,"?clear@?$" N "QAEXXZ")==0xdeadbeef)ExitProcess(40);
    record(&c,1,0);
    if(C1(&a,"?swap@?$" N "QAEXAAV12@@Z",&b)==0xdeadbeef)ExitProcess(41);
    record(&a,1,0);record(&b,1,0);
    if(C0(&a,"??1?$" N "QAE@XZ")==0xdeadbeef ||
       C0(&b,"??1?$" N "QAE@XZ")==0xdeadbeef ||
       C0(&c,"??1?$" N "QAE@XZ")==0xdeadbeef)ExitProcess(42);
    record(&a,1,0);record(&b,1,0);record(&c,1,0);
    record(&wa,2,C0(&wa,"??0?$" W "QAE@XZ"));
    record(&wa,2,C1(&wa,W_ASGN,seven));
    record(&wa,2,C1(&wa,W_ASGN,eight));
    record(&wa,2,C1(&wa,W_ASGN,big_wide));
    record(&wb,2,C1(&wb,"??0?$" W "QAE@ABV01@@Z",&wa));
    if(data(&wa,2)==data(&wb,2))ExitProcess(43);
    record(&wb,2,C1(&wb,W_ASGN,L"\x263aX"));
    if(C0(&wa,"??1?$" W "QAE@XZ")==0xdeadbeef ||
       C0(&wb,"??1?$" W "QAE@XZ")==0xdeadbeef)ExitProcess(44);
    record(&wa,2,0);record(&wb,2,0);
    fill(&a);fill(&b);
    record(&a,1,C1(&a,"??0?$" N "QAE@PBD@Z",forty));
    record(&b,1,C1(&b,"??0?$" N "QAE@PBD@Z",many));
    record(&a,1,C1(&a,APP,small));
    record(&a,1,C1(&a,APP,small));
    if(C0(&b,"??1?$" N "QAE@XZ")==0xdeadbeef)ExitProcess(45);
    fill(&b);
    record(&b,1,C1(&b,"??0?$" N "QAE@PBD@Z","tiny"));
    b.allocator=0x6c6c6c6cu;
    b.guard=0x37373737u;
    if(C1(&a,"?swap@?$" N "QAEXAAV12@@Z",&b)==0xdeadbeef)ExitProcess(46);
    record(&a,1,0);record(&b,1,0);
    check_iterators(&a);
    check_iterators(&b);
    if(C0(&a,"??1?$" N "QAE@XZ")==0xdeadbeef ||
       C0(&b,"??1?$" N "QAE@XZ")==0xdeadbeef)ExitProcess(47);
    check(*(DWORD *)F("?npos@?$" N "2IB"),0xffffffffu);
    crt_malloc=(DWORD (__cdecl*)(DWORD))named(crt,"malloc");
    crt_free=(void (__cdecl*)(void*))named(crt,"free");
    ptr=C2(&a,"?allocate@?$allocator@D@std@@QAEPADIPBX@Z",31,0);
    if(!ptr || ptr==0xdeadbeef)ExitProcess(48);
    *(unsigned char *)ptr=0x5a;
    crt_free((void*)ptr);
    ptr=crt_malloc(31);
    if(!ptr)ExitProcess(49);
    *(unsigned char *)ptr=0xa5;
    SetLastError(94);
    if(C2(&a,"?deallocate@?$allocator@D@std@@QAEXPADI@Z",ptr,31)==0xdeadbeef || GetLastError()!=94)ExitProcess(50);
    records[row++].outcome=0x80;
    records[row++].outcome=(DWORD)GetLastError();
    check(row,51);
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,sizeof(records),&bytes_written,0) ||
       bytes_written!=sizeof(records))ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
