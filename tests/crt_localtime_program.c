
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

typedef union { __int64 v; DWORD words[2]; } Result;
typedef struct { DWORD lo,hi,error,invalid; int fields[9]; } Row;
static const int local32[]={0,951782400,1593604800,1609502400,0x7fffffff,-1};
static const __int64 local64[]={0,951782400,1593604800,1609502400,0x80000000LL,32535215999LL,
    32535244799LL,32535244800LL,-1};
static const struct tm calendar[]={
    {0,0,0,1,0,70,99,99,-1},
    {0,0,12,15,0,120,99,99,-1},
    {0,0,12,15,6,120,99,99,-1},
    {0,0,12,15,6,120,99,99,0},
    {0,0,12,15,6,120,99,99,1},
    {60,59,23,29,1,100,99,99,1},
    {0,0,0,1,0,138,99,99,-1},
    {0,0,0,1,1,138,99,99,-1},
    {0,0,0,1,0,1101,99,99,-1},
    {0,0,0,1,0,1102,99,99,-1},
    {0,0,0,0,0,70,99,99,-1},
};
enum { RowCount=ARRAYSIZE(local32)+2*ARRAYSIZE(local64)+2*ARRAYSIZE(calendar)+7 };
static Row report[RowCount];
static unsigned index;
static DWORD invalid;
static void __cdecl on_invalid(const wchar_t *expression,const wchar_t *function,const wchar_t *file,
    unsigned line,uintptr_t reserved) {
    (void)expression; (void)function; (void)file; (void)line; (void)reserved;
    ++invalid;
}
static void reset(void) { *_errno()=123; invalid=0; }
static void row(Result value,const struct tm *tm) {
    Row *next=&report[index++];
    next->lo=value.words[0]; next->hi=value.words[1]; next->error=*_errno(); next->invalid=invalid;
    if(tm) {
        next->fields[0]=tm->tm_sec; next->fields[1]=tm->tm_min; next->fields[2]=tm->tm_hour;
        next->fields[3]=tm->tm_mday; next->fields[4]=tm->tm_mon; next->fields[5]=tm->tm_year;
        next->fields[6]=tm->tm_wday; next->fields[7]=tm->tm_yday; next->fields[8]=tm->tm_isdst;
    }
}
void probe(void) {
    _set_invalid_parameter_handler(on_invalid);
    Result n;
    for(unsigned i=0;i<ARRAYSIZE(local32);++i) {
        reset(); struct tm *p=_localtime32(&local32[i]); n.v=!!p; row(n,p);
    }
    for(unsigned i=0;i<ARRAYSIZE(local64);++i) {
        reset(); struct tm *p=_localtime64(&local64[i]); n.v=!!p; row(n,p);
        struct tm tm={99,99,99,99,99,99,99,99,99};
        reset(); n.v=_localtime64_s(&tm,&local64[i]); row(n,&tm);
    }
    for(unsigned i=0;i<ARRAYSIZE(calendar);++i) {
        struct tm tm=calendar[i];
        reset(); n.v=_mktime32(&tm); row(n,&tm);
        tm=calendar[i];
        reset(); n.v=_mktime64(&tm); row(n,&tm);
    }
    reset();
    struct tm *a=_gmtime32(&local32[0]);
    struct tm *b=_localtime64(&local64[1]);
    n.v=a && a==b; row(n,a);
    reset();
    struct tm x={99,99,99,99,99,99,99,99,99};
    n.v=_localtime64_s(&x,NULL); row(n,&x);
    reset();
    n.v=_localtime64_s(NULL,&local64[1]); row(n,NULL);
    reset();
    n.v=!!_localtime64(NULL); row(n,NULL);
    reset();
    n.v=_mktime64(NULL); row(n,NULL);
    reset();
    const char *time=_ctime64(&local64[1]);
    n.v=!!time; row(n,NULL);
    if(time) {
        char *text=(char*)report[index-1].fields;
        for(unsigned i=0;i<26;++i)text[i]=time[i];
    }
    reset();
    n.v=!!_ctime64(&local64[ARRAYSIZE(local64)-1]);
    row(n,NULL);
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    if(index!=RowCount || file==INVALID_HANDLE_VALUE || !WriteFile(file,report,sizeof(report),&written,NULL) ||
       written!=sizeof(report) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
