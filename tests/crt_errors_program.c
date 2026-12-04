
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <stdio.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

#undef _sys_errlist
#undef _sys_nerr
extern __declspec(dllimport) char *_sys_errlist[];
extern __declspec(dllimport) int _sys_nerr;
void* __cdecl __iob_func(void);
char* __cdecl strerror(int);
void __cdecl perror(const char*);

static struct Record {
    unsigned count, table_matches, pointer_reused, distinct_from_table;
    unsigned worker_buffer_distinct, worker_pointer_reused, main_buffer_preserved, preserved_errno;
    unsigned perror_preserved_buffer, perror_text_length, errno_after_perror;
    unsigned gaps_have_fallback, table_count, closed_stderr_errno;
    char messages[64][80];
    char perror_text[512];
} output;
static char *main_message;

static int equal(const char *a,const char *b) {
    if(!a || !b)return a==b;
    while(*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}

static void record(char *destination,const char *message) {
    if(!message)return;
    unsigned n=0;
    while(message[n] && n<79) { destination[n]=message[n]; ++n; }
}

static DWORD WINAPI worker(void *unused) {
    (void)unused;
    char *message=strerror(13);
    output.worker_buffer_distinct=message!=main_message;
    char *next=strerror(17);
    output.worker_pointer_reused=message==next;
    record(output.messages[62],next);
    return 0;
}

void probe(void) {
    output.count=_sys_nerr;
    if(!output.count || output.count>60)ExitProcess(2);
    char *first=strerror(0);
    *_errno()=73;
    for(unsigned i=0;i<output.count;++i) {
        const char *entry=_sys_errlist[i];
        char *message=strerror((int)i);
        if(equal(entry,message))++output.table_matches;
        if(first==message)++output.pointer_reused;
        if(entry!=message)++output.distinct_from_table;
        record(output.messages[i],entry);
    }
    const char *fallback=_sys_errlist[output.count];
    const unsigned aliases=(_sys_errlist[15]==fallback) | ((_sys_errlist[26]==fallback)<<1) |
                           ((_sys_errlist[35]==fallback)<<2) | ((_sys_errlist[37]==fallback)<<3);
    output.messages[58][0]=(char)('0'+aliases);
    record(output.messages[59],_sys_errlist[output.count]);
    output.preserved_errno=*_errno();
    char *invalid=strerror(-1);
    record(output.messages[60],invalid);
    output.gaps_have_fallback=equal(invalid,strerror(10000));
    record(output.messages[61],strerror((int)output.count));

    main_message=strerror(2);
    HANDLE thread=CreateThread(NULL,0,worker,NULL,0,NULL);
    if(!thread || WaitForSingleObject(thread,INFINITE)!=WAIT_OBJECT_0 || !CloseHandle(thread))
        ExitProcess(3);
    output.main_buffer_preserved=equal(main_message,_sys_errlist[2]);
    record(output.messages[63],main_message);

    FILE *err=(FILE*)((unsigned char *)__iob_func()+64);
    if(!freopen("stderr.bin","wb",err))ExitProcess(4);
    if(fwrite("before;",1,7,err)!=7)ExitProcess(7);
    *_errno()=2;
    perror("probe");
    *_errno()=13;
    perror(NULL);
    *_errno()=17;
    perror("");
    *_errno()=-1;
    perror("unknown");
    *_errno()=10000;
    perror(NULL);
    output.errno_after_perror=*_errno();
    output.perror_preserved_buffer=equal(main_message,_sys_errlist[2]);
    if(fclose(err))ExitProcess(5);
    HANDLE error_file=CreateFileA("stderr.bin",GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    DWORD read;
    if(error_file==INVALID_HANDLE_VALUE ||
       !ReadFile(error_file,output.perror_text,sizeof(output.perror_text),&read,NULL) ||
       !CloseHandle(error_file))
        ExitProcess(6);
    output.perror_text_length=read;
    output.table_count=_sys_nerr;
    *_errno()=2;
    perror("closed");
    output.closed_stderr_errno=*_errno();

    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,&output,sizeof(output),&written,NULL) ||
       written!=sizeof(output) || !CloseHandle(file))ExitProcess(1);
    ExitProcess(0);
}
