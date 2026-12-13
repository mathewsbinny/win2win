#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define _NO_CRT_STDIO_INLINE
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
int _fltused;
static struct Record { int result,n,following,position,end,err,callbacks; unsigned buf[12]; } records[96];
static unsigned row;
static int invalid_calls;
static FILE *file;
static void __cdecl bad(const wchar_t*a,const wchar_t*b,const wchar_t*c,unsigned d,uintptr_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;
    ++invalid_calls;
}
static __declspec(noinline) void install_handler(void) {
    _set_invalid_parameter_handler(bad);
}
static struct Record *next(void) {
    struct Record*r=&records[row++];
    unsigned i;
    r->n=-77;r->following=-77;r->position=-77;r->end=-77;
    for(i=0;i<12;++i)r->buf[i]=0xa5a5a5a5u;
    *_errno()=57;
    invalid_calls=0;
    return r;
}
static void done(struct Record*r,int result) {r->result=result;r->err=*_errno();r->callbacks=invalid_calls;}
#define NS(input,f,...) do { struct Record*r=next(); done(r,sscanf(input,f,__VA_ARGS__)); } while(0)
#define WS(input,f,...) do { struct Record*r=next(); done(r,swscanf(input,f,__VA_ARGS__)); } while(0)
static void scan_file(const char *input,unsigned count,const char *fmt) {
    struct Record*r;
    file=fopen("scan.txt","w+b");
    if(!file || fwrite(input,1,count,file)!=count || fseek(file,0,SEEK_SET))ExitProcess(2);
    r=next();
    done(r,fscanf(file,fmt,&r->buf[0],&r->n));
    r->position=ftell(file);
    r->end=feof(file);
    r->following=fgetc(file);
    if(fclose(file))ExitProcess(3);
}
void __cdecl probe(void) {
    HANDLE output;
    DWORD written;
    DWORD stack_before, stack_after;
    struct Record *first;
    int parsed;
    install_handler();
    first=next();
    __asm mov stack_before, esp
    parsed=sscanf("  -42 0x21 077 1f","%d%i%o%x%n",
                  &first->buf[0],&first->buf[1],&first->buf[2],&first->buf[3],&first->n);
    __asm mov stack_after, esp
    if(stack_before!=stack_after)ExitProcess(4);
    done(first,parsed);
    NS("129 -32769 -32769 12345", "%hhd%hd%ld%I32d%n", &r->buf[0],&r->buf[1],&r->buf[2],&r->buf[3],&r->n);
    NS("-9223372036854775808 ffFFffffFFFFFFFF", "%I64d%I64x%n", &r->buf[0],&r->buf[2],&r->n);
    NS("9999999999999999999999999 -9999999999999999999999999", "%u%d%n", &r->buf[0],&r->buf[1],&r->n);
    NS("2147483648 -4294967296 0xab", "%d%u%p%n",&r->buf[0],&r->buf[1],&r->buf[2],&r->n);
    NS("0xG","%i%n",&r->buf[0],&r->n);
    NS("0x","%x%n",&r->buf[0],&r->n);
    NS("+","%d%n",&r->buf[0],&r->n);
    NS("","%d%n",&r->buf[0],&r->n);
    NS("","%n%d",&r->n,&r->buf[0]);
    NS("7","%*d%d",&r->buf[0]);
    NS("","%*d",&r->buf[0]);
    NS("9","x%d",&r->buf[0]);
    NS("","x%d",&r->buf[0]);
    NS("1","%0d%n",&r->buf[0],&r->n);
    NS("Q33","%Q%d%n",&r->buf[0],&r->n);
    NS("33","%q%d%n",&r->buf[0],&r->n);
    NS("%,8","%%,%d%n",&r->buf[0],&r->n);
    NS("  abc xyz#","%2s %2c%n",&r->buf[0],&r->buf[2],&r->n);
    NS("a","%3c%n",&r->buf[0],&r->n);
    NS("  abcxyz"," %[a-c]%[^z]%n",&r->buf[0],&r->buf[2],&r->n);
    NS("]-a!","%[]-a]%n",&r->buf[0],&r->n);
    NS("Z","%[a-c]%n",&r->buf[0],&r->n);
    NS("","","unused");
    NS("a","%",&r->buf[0]);
    NS("A B c d","%C %lc %S %ls%n",&r->buf[0],&r->buf[2],&r->buf[4],&r->buf[6],&r->n);
    WS(L"7 -4", L"%d%I64d%n",&r->buf[0],&r->buf[2],&r->n);
    WS(L"ab CD \x00e9 f",L"%s %S %c %C%n",&r->buf[0],&r->buf[2],&r->buf[4],&r->buf[6],&r->n);
    WS(L"\x00e9",L"%S%n",&r->buf[0],&r->n);
    WS(L"\x263a",L"%S%n",&r->buf[0],&r->n);
    NS("\xe9", "%S%n",&r->buf[0],&r->n);
    WS(L"abcxyz",L"%[a-c]%[^z]%n",&r->buf[0],&r->buf[2],&r->n);
    NS("1.25 -2.5e2 4.e-1","%f%lf%Lf%n",&r->buf[0],&r->buf[2],&r->buf[4],&r->n);
    NS("1e+X","%f%n",&r->buf[0],&r->n);
    NS("1e+","%f%n",&r->buf[0],&r->n);
    NS(".e1","%f%n",&r->buf[0],&r->n);
    NS("nan","%f%n",&r->buf[0],&r->n);
    NS("1#INF","%f%n",&r->buf[0],&r->n);
    NS("1e1000","%lf%n",&r->buf[0],&r->n);
    NS("0x1p2","%a%n",&r->buf[0],&r->n);
    scan_file("12 z",4,"%d%n");
    scan_file("+X",2,"%d%n");
    scan_file("  +X",4,"%d%n");
    scan_file("0xG",3,"%i%n");
    scan_file("1e+X",4,"%f%n");
    scan_file("a",1,"%3c%n");
    scan_file("",0,"%n%d");
    scan_file("15",2,"%*d%d");
    scan_file("A#Z",3,"%[A-Z]%n");
    scan_file("ab\x00z",4,"%3c%n");
    scan_file("x",1,"y%d");
    NS("4294967296","%lld%n",&r->buf[0],&r->n);
    NS("0","%I64n%I32n%hn%n",&r->buf[0],&r->buf[2],&r->buf[3],&r->n);
    NS("0","%I64u%I64n",&r->buf[0],&r->buf[2]);
    NS("1.5","%F%n",&r->buf[0],&r->n);
    NS("0x1p2","%A%n",&r->buf[0],&r->n);
    NS("  Q33","%Q%d%n",&r->buf[0],&r->n);
    NS("Z-a","%[z-aA-Z]%n",&r->buf[0],&r->n);
    NS("ok","%[a-z",&r->buf[0]);
    NS("0x1","%2i%n",&r->buf[0],&r->n);
    NS("0x1","%1i%n",&r->buf[0],&r->n);
    NS("0x1","%2p%n",&r->buf[0],&r->n);
    NS("x", "%*c%*n%d",&r->buf[0]);
    NS("","%hn",&r->buf[0]);
    NS("","%*n",&r->buf[0]);
    NS("1","%d%hn",&r->buf[0],&r->buf[1]);
    NS("1!","%d%hn",&r->buf[0],&r->buf[1]);
    NS("  %","%%%n",&r->n);
    scan_file("0x1",3,"%1i%n");
    scan_file("0x1",3,"%2x%n");
    scan_file("01",2,"%1i%n");
    scan_file("  0",3,"%0d%n");
    output=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(output==INVALID_HANDLE_VALUE||
        !WriteFile(output,records,row*sizeof(records[0]),&written,0)||written!=row*sizeof(records[0]))ExitProcess(4);
    CloseHandle(output);
    ExitProcess(0);
}
