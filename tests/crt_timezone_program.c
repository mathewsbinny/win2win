#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <stdlib.h>
#include <time.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")


typedef struct Record {
    int daylight, timezone, rc, errno_value, invalid_calls;
    unsigned int count;
    char output[48];
} Record;
static Record records[128];
static unsigned n;
static int calls;
static int *daylight;
static long *timezone;

static void __cdecl invalid(const wchar_t* a,const wchar_t* b,const wchar_t* c,unsigned d,uintptr_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;
    ++calls;
}

static void name(int index, int mode) {
    Record* row=&records[n++];
    char *out=row->output;
    size_t *len=&row->count;
    size_t capacity=sizeof(row->output);
    row->count=99;
    row->output[0]='~';
    row->output[1]='!';
    if(mode==1){out=0;capacity=0;}
    if(mode==2)capacity=2;
    if(mode==3)capacity=0;
    if(mode==4)len=0;
    if(mode==5)out=0;
    *_errno()=73;
    calls=0;
    row->rc=_get_tzname(len,out,capacity,index);
    row->errno_value=*_errno();
    row->invalid_calls=calls;
    row->daylight=*daylight;
    row->timezone=*timezone;
}

static void apply(const char* tz) {
    if(_putenv_s("TZ",tz)) ExitProcess(3);
    _tzset();
    name(0,0);
    name(1,0);
}

static void local(__time64_t stamp) {
    Record* row=&records[n++];
    struct tm* fields=_localtime64(&stamp);
    if(!fields)ExitProcess(5);
    row->daylight=fields->tm_isdst;
    row->timezone=fields->tm_hour;
    row->rc=fields->tm_min;
    row->errno_value=fields->tm_mon;
    row->invalid_calls=fields->tm_mday;
    *(__time64_t*)row->output=_mktime64(fields);
}

static void make(int year,int month,int day,int hour,int minute,int isdst) {
    Record* row=&records[n++];
    struct tm t={0};
    t.tm_year=year-1900;t.tm_mon=month-1;t.tm_mday=day;t.tm_hour=hour;t.tm_min=minute;t.tm_isdst=isdst;
    *(__time64_t*)row->output=_mktime64(&t);
    row->daylight=t.tm_isdst;row->timezone=t.tm_hour;row->rc=t.tm_min;row->invalid_calls=t.tm_mday;
}
static void ctime_text(__time64_t stamp) {
    Record* row=&records[n++];
    const char* text=_ctime64(&stamp);
    if(!text)ExitProcess(7);
    for(unsigned i=0;i<26;i++)row->output[i]=text[i];
}
static void zonefmt(int isdst) {
    Record* row=&records[n++];
    struct tm t={0};
    t.tm_isdst=isdst;
    row->count=(unsigned)strftime(row->output,sizeof(row->output),"%Z|%z|%#z|%%Z|%#%Z",&t);
}
static void __cdecl probe_host(void) {
    daylight=__daylight();
    timezone=__timezone();
    if(daylight!=__daylight() || timezone!=__timezone()) ExitProcess(4);
    _set_invalid_parameter_handler(invalid);
    name(0,0);
    name(1,0);
    if(_putenv_s("TZ","LAZ+2"))ExitProcess(3);
    name(0,0);
    local(1709251200);
    name(0,0);
    if(!SetEnvironmentVariableA("TZ","BAD8BAD"))ExitProcess(6);
    _tzset();
    name(0,0);
    apply("TST-5:30:15");
    local(1709251200);
    apply("QST3QDT");
    local(1704067200);
    local(1710460800);
    local(1711929600);
    local(1719792000);
    ctime_text(1719792000);
    local(1730419200);
    make(2024,3,10,2,30,-1);
    make(2024,11,3,1,30,-1);
    make(2024,11,3,1,30,1);
    make(2024,1,1,11,30,1);
    make(2006,3,16,11,30,-1);
    make(1979,4,12,11,30,-1);
    make(1974,2,12,11,30,-1);
    zonefmt(-1);
    zonefmt(0);
    zonefmt(1);
    name(0,1);
    name(0,2);
    name(0,3);
    name(0,4);
    name(0,5);
    name(-1,0);
    name(2,0);
    apply("AB");
    apply("ABC");
    apply("LONG8DST");
    apply("UTX+2:03XYZ");
    apply("PST8PDT,foo");
    apply("MST7MD");
    apply("GMT0");
    apply("");
    name(0,1);
}
void __cdecl probe(void) {
    DWORD written=0;
    HANDLE file;
    probe_host();
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,records,n*sizeof(Record),&written,0)
            || written!=n*sizeof(Record) || !CloseHandle(file))ExitProcess(2);
    ExitProcess(0);
}
