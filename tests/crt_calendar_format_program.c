
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

char *__cdecl _ctime64(const __int64 *);
static struct Record { int result, error, callbacks; unsigned char data[128]; } records[38];
static unsigned used;
static int called;
static struct tm base = { 55, 3, 2, 2, 0, 80, 3, 1, 0 };
static const __int64 timestamp = 259200;
static char *prior;

static void __cdecl invalid(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    ++called;
}

static struct Record *prepare(void) {
    struct Record *r = &records[used++];
    for(unsigned i=0;i<sizeof(r->data);++i)r->data[i]='~';
    *_errno()=73;
    called=0;
    return r;
}
static void stamp(struct Record *r) {
    r->error=*_errno();
    r->callbacks=called;
}
static void asc(const struct tm *value) {
    struct Record *r=prepare();
    char *text=asctime(value);
    r->result=text?1:0;
    if(text) {
        for(unsigned i=0;i<26;++i)r->data[i]=(unsigned char)text[i];
    }
    stamp(r);
}
static void fmt(const struct tm *value,const char *format,unsigned count) {
    struct Record *r=prepare();
    r->result=(int)strftime((char*)r->data,count,format,value);
    stamp(r);
}
void probe(void) {
    _set_invalid_parameter_handler(invalid);
    prior=_ctime64(&timestamp);
    asc(&base);
    struct Record *alias=prepare();
    alias->result=asctime(&base)==prior;
    stamp(alias);
    struct tm changed=base;
    changed.tm_year=100;changed.tm_mon=1;changed.tm_mday=29;changed.tm_wday=2;
    asc(&changed);
    changed=base;changed.tm_mday=0;asc(&changed);
    changed=base;changed.tm_mon=12;asc(&changed);
    changed=base;changed.tm_wday=7;asc(&changed);
    changed=base;changed.tm_sec=60;asc(&changed);
    changed=base;changed.tm_hour=24;asc(&changed);
    changed=base;changed.tm_year=-1;asc(&changed);
    changed=base;changed.tm_year=8100;asc(&changed);
    asc(NULL);
    fmt(&base,"%a|%A|%b|%B|%d|%H|%I|%j|%m|%M|%p|%S|%U|%w|%W|%y|%Y|%%",128);
    fmt(&base,"%c|%x|%X|%#c|%#x|%#d|%#H",128);
    fmt(&base,"abc",3);
    fmt(&base,"abc",4);
    fmt(&base,"abc",0);
    fmt(&base,"%Y:%B",7);
    fmt(&base,"%Y:%B",13);
    fmt(&base,"%Q",128);
    fmt(&base,"%F|%T",128);
    fmt(&base,"%",128);
    fmt(&base,"prefix %Q",128);
    fmt(&base,NULL,128);
    fmt(NULL,"literal",128);
    fmt(NULL,"%Y",128);
    changed=base;changed.tm_mon=12;fmt(&changed,"%B",128);
    changed=base;changed.tm_wday=7;fmt(&changed,"%A",128);
    changed=base;changed.tm_sec=60;fmt(&changed,"%S",128);
    changed=base;changed.tm_year=-1;fmt(&changed,"%Y",128);
    changed=base;changed.tm_year=8100;fmt(&changed,"%Y",128);
    fmt(NULL,"%%",128);
    fmt(NULL,"%Q",128);
    fmt(NULL,"%",128);
    fmt(NULL,"literal %Y",128);
    changed=base;changed.tm_sec=60;fmt(&changed,"%S%Q",128);
    changed=base;changed.tm_sec=60;fmt(&changed,"%Q%S",128);
    prior=asctime(&base);
    struct Record *retained=prepare();
    retained->result=asctime(NULL)?1:0;
    for(unsigned i=0;i<26;++i)retained->data[i]=(unsigned char)prior[i];
    stamp(retained);
    prior=asctime(&base);
    retained=prepare();
    changed=base;changed.tm_mon=12;
    retained->result=asctime(&changed)?1:0;
    for(unsigned i=0;i<26;++i)retained->data[i]=(unsigned char)prior[i];
    stamp(retained);
    HANDLE f=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    if(used!=ARRAYSIZE(records) || f==INVALID_HANDLE_VALUE ||
       !WriteFile(f,records,sizeof(records),&written,NULL) || written!=sizeof(records) || !CloseHandle(f))ExitProcess(1);
    ExitProcess(0);
}
