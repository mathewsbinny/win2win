#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

typedef char *(__cdecl *Convert)(double, int, int *, int *);
typedef union { unsigned __int64 bits; double value; } Number;
static const Number numbers[] = {
    {0x3ff3c083126e978d}, {0x8000000000000000}, {0x3fb999999999999a},
    {0x7ff0000000000000}, {0xfff0000000000000}, {0x7ff8000000000000},
    {0x0000000000000001}, {0x7fefffffffffffff}, {0x4023fae147ae147b}
};
static unsigned callbacks, index;
static struct Record { int dec, sign, error, callbacks, same, is_null; char text[352]; } records[42];
static char *buffer;
static char text[]=",,A:B;;C";
static char high[]={(char)0x80,'x',(char)0x80,'y',0};
static const char high_delimiter[]={(char)0x80,0};
static DWORD token[15];
static char extend[]="abc\0def";
static char main_tokens[]="m:n";
static char worker_tokens[]="left:right";
static uintptr_t worker_buffer;

static void __cdecl invalid(const wchar_t *a, const wchar_t *b,
                            const wchar_t *c, unsigned d, uintptr_t e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    ++callbacks;
}

static __declspec(noinline) void install_handler(void) {
    _set_invalid_parameter_handler(invalid);
}

static void convert(Convert function,double value,int count,int missing) {
    struct Record *row=&records[index++];
    int *error=_errno();
    int dec=87, sign=89;
    unsigned i=0;
    char *result;
    *error=77;
    callbacks=0;
    result=function(value,count,missing==1?NULL:&dec,missing==2?NULL:missing==3?&dec:&sign);
    row->dec=dec;
    row->sign=sign;
    row->error=*error;
    row->callbacks=callbacks;
    row->same=result && result==buffer;
    row->is_null=result==NULL;
    if(result) {
        while(i+1<sizeof(row->text) && result[i]) {
            row->text[i]=result[i];
            ++i;
        }
        buffer=result;
    }
}

static unsigned token_offset(char *value,char *base) {
    return value ? (unsigned)(value-base) : 0xffffffffu;
}

static DWORD WINAPI worker(void *context) {
    int decimal, sign;
    char *result=_fcvt(4.0,2,&decimal,&sign);
    (void)context;
    worker_buffer=(uintptr_t)result;
    token[11]=result && result[0]=='4' && result[1]=='0' && result[2]=='0' &&
        result[3]==0 && decimal==1 && sign==0;
    token[12]=token_offset(strtok(worker_tokens,":"),worker_tokens)==0 &&
        token_offset(strtok(NULL,":"),worker_tokens)==5;
    return 0;
}

static __declspec(noinline) void check_threads(void) {
    HANDLE thread;
    token[10]=token_offset(strtok(main_tokens,":"),main_tokens)==0;
    thread=CreateThread(NULL,0,worker,NULL,0,NULL);
    if(!thread || WaitForSingleObject(thread,INFINITE) != WAIT_OBJECT_0) ExitProcess(2);
    CloseHandle(thread);
    token[13]=worker_buffer && worker_buffer!=(uintptr_t)buffer && buffer &&
        buffer[0]=='1' && buffer[4]=='5' && !buffer[5];
    token[14]=token_offset(strtok(NULL,":"),main_tokens)==2;
}

void __cdecl probe(void) {
    HANDLE file;
    DWORD written;
    unsigned i;
    int *error;
    install_handler();
    for(i=0;i<9;++i) {
        convert(_ecvt,numbers[i].value,6,0);
        convert(_fcvt,numbers[i].value,6,0);
    }
    for(i=0;i<9;++i) {
        static const int counts[]={0,-1,-2,-500,1,17,350,1000,2};
        convert(_ecvt,numbers[0].value,counts[i],0);
        convert(_fcvt,numbers[0].value,counts[i],0);
    }
    convert(_fcvt,numbers[7].value,350,0);
    convert(_ecvt,numbers[0].value,4,1);
    convert(_ecvt,numbers[0].value,4,2);
    convert(_fcvt,numbers[0].value,4,1);
    convert(_fcvt,numbers[0].value,4,2);
    convert(_fcvt,numbers[0].value,4,3);
    token[0]=token_offset(strtok(text,",:"),text);
    token[1]=token_offset(strtok(NULL,";"),text);
    token[2]=token_offset(strtok(NULL,";"),text);
    token[3]=token_offset(strtok(NULL,";"),text);
    token[4]=(unsigned char)text[0]|((DWORD)(unsigned char)text[1]<<8)|((DWORD)(unsigned char)text[3]<<16);
    token[5]=token_offset(strtok(high,high_delimiter),high);
    token[6]=token_offset(strtok(NULL,""),high);
    token[7]=token_offset(strtok(NULL,""),high);
    token[8]=token_offset(strtok(extend,";"),extend);
    extend[3]='x';
    token[9]=token_offset(strtok(NULL,";"),extend);
    check_threads();
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,sizeof(records),&written,0) || written!=sizeof(records) ||
       !WriteFile(file,token,sizeof(token),&written,0) || written!=sizeof(token)) ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
int _fltused;
