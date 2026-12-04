
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")
int __cdecl __getmainargs(int*,char***,char***,int,int*);
static const char name[]="WIN2WIN_CRT_ENV_COMPARE";
static const char lower_name[]="win2win_crt_env_compare";
static const char other[]="WIN2WIN_CRT_ENV_COMPARE_OTHER";
static struct Record {int result,error,calls,crt,os,context;} records[31];
static unsigned index;
static int calls;

static void __cdecl invalid(const wchar_t *a,const wchar_t *b,const wchar_t *c,unsigned d,uintptr_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;
    ++calls;
}
static int equal(const char *a,const char *b) {
    if(!a || !b)return a==b;
    while(*a && *a==*b){++a;++b;}
    return *a==*b;
}
static int classify(const char *s) {
    if(!s)return 0;
    if(equal(s,"one"))return 1;
    if(equal(s,"two=more"))return 2;
    if(equal(s,"system"))return 3;
    if(equal(s,""))return 4;
    return 5;
}
static int native_value(void) {
    char data[64];
    SetLastError(0);
    DWORD length=GetEnvironmentVariableA(name,data,ARRAYSIZE(data));
    if(!length && GetLastError()==ERROR_ENVVAR_NOT_FOUND)return 0;
    return classify(data);
}
static int capture(int result, int context) {
    struct Record *r=&records[index++];
    r->result=result;r->error=*_errno();r->calls=calls;
    r->crt=classify(getenv(lower_name));r->os=native_value();r->context=context;
    return result;
}
#define START() do { *_errno()=73; calls=0; } while(0)
#define CHECK(expr) do { START(); capture((expr),0); } while(0)
#define WITH(expr,context) do { START(); capture((expr),(context)); } while(0)

static const char *table_value(char **table) {
    for(;*table;++table){
        unsigned at=0;
        while(name[at] && ((*table)[at]==name[at] || (*table)[at]==lower_name[at]))++at;
        if(!name[at] && (*table)[at]=='=')return *table+at+1;
    }
    return NULL;
}

void probe(void) {
    _set_invalid_parameter_handler(invalid);
    START();
    SetEnvironmentVariableA(name,"system");
    int early_argc, early_startup=0;
    char **early_argv, **early_envp;
    __getmainargs(&early_argc,&early_argv,&early_envp,0,&early_startup);
    const char *first=getenv(name);
    capture(first!=NULL,table_value(early_envp)!=NULL);
    CHECK(_putenv("WIN2WIN_CRT_ENV_COMPARE=one"));
    const char *prior=getenv(name);
    WITH(getenv(lower_name)==prior,classify(prior));
    CHECK(SetEnvironmentVariableA(name,"system"));
    CHECK(_putenv_s(lower_name,"two=more"));
    prior=getenv(name);
    CHECK(_putenv_s(other,"unrelated"));
    WITH(getenv(name)==prior,classify(prior));
    CHECK(_putenv_s(name,""));
    CHECK(_putenv_s(name,""));
    CHECK(_putenv("WIN2WIN_CRT_ENV_COMPARE="));
    CHECK(_putenv("WIN2WIN_CRT_ENV_COMPARE"));
    CHECK(_putenv(NULL));
    CHECK(_putenv("=value"));
    CHECK(_putenv_s(NULL,"value"));
    CHECK(_putenv_s(name,NULL));
    CHECK(_putenv_s("","value"));
    CHECK(_putenv_s("BAD=NAME","value"));
    CHECK(getenv(NULL)!=NULL);
    CHECK(getenv("")!=NULL);
    CHECK(getenv("WIN2WIN_CRT_ENV_COMPARE=one")!=NULL);
    int argc,startup=0;char **argv,**envp;
    CHECK(__getmainargs(&argc,&argv,&envp,0,&startup));
    CHECK(_putenv_s(other,""));
    const char *bad=getenv("BAD");
    WITH(equal(bad,"NAME=value"),native_value());
    CHECK(_putenv_s(name,"one"));
    char **current;
    START();
    int code=__getmainargs(&argc,&argv,&current,0,&startup);
    capture(code,table_value(current)==getenv(name));
    char **before=current;
    CHECK(_putenv_s(name,"two=more"));
    START();
    code=__getmainargs(&argc,&argv,&current,0,&startup);
    capture(code,(table_value(current)==getenv(name)?1:0)+(before==current?2:0));
    CHECK(_putenv_s(name,""));
    CHECK(SetEnvironmentVariableA(name,"system"));
    CHECK(_putenv_s(name,""));
    WITH(classify(getenv("WIN2WIN_CRT_ENV_COMPARE=two")),0);
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    if(index!=ARRAYSIZE(records) || file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,sizeof(records),&written,NULL) ||
       written!=sizeof(records) || !CloseHandle(file))ExitProcess(1);
    ExitProcess(0);
}
