#define WIN32_LEAN_AND_MEAN
#include <windows.h>

enum { capacity=8192, result_count=39 };
static unsigned index;
static char output[capacity];
static char long_text[1031];

static struct Record {
    int result;
    DWORD error;
    unsigned length;
    unsigned after;
    unsigned last;
    unsigned checksum;
    char text[192];
} records[result_count];

static void reset(void) {
    volatile char *p=output;
    unsigned i;
    for(i=0;i<sizeof(output);++i) p[i]='~';
    SetLastError(0x55aa);
}

static void capture(int result) {
    DWORD error=GetLastError();
    struct Record *record=&records[index++];
    unsigned i=0;
    char current;
    record->result=result;
    record->error=error;
    while(i<sizeof(output) && (current=output[i])!=0) {
        if(i<sizeof(record->text))record->text[i]=current;
        ++i;
    }
    record->length=i;
    record->after=i+1<sizeof(output)?(unsigned char)output[i+1]:0;
    record->last=(unsigned char)output[1024];
    for(i=0;result>=0 && i<=(unsigned)result && i<sizeof(output);++i)
        record->checksum=record->checksum*16777619u+(unsigned char)output[i];
}

#define CASE(...) do { reset(); capture(wsprintfA(output,__VA_ARGS__)); } while(0)

void __cdecl probe(void) {
    DWORD written;
    DWORD stack_before, stack_after;
    int formatted;
    unsigned i;
    HANDLE file;
    volatile char *large=long_text;
    for(i=0;i<1030;++i)large[i]='a';
    CASE("plain %% tail");
    reset();
    __asm mov stack_before, esp
    formatted=wsprintfA(output,"%d|%u|%i|%ld",-2147483647-1,4294967295u,-19,-30L);
    __asm mov stack_after, esp
    if(stack_before!=stack_after)ExitProcess(2);
    capture(formatted);
    CASE("%04d|%04d|%-05d|%#06x|%#06X", -3, 3, 7, 0x3fu, 0x3fu);
    CASE("%#.0x|%#x|%.0u|%.u|%05.2d", 0, 0, 0, 0, 12);
    CASE("%hd|%hu|%hx|%hX", 0xffff, 0xffff, 0xffff, 0xffff);
    CASE("%p|%#p|%12p|%.2p|%p", (void *)0x123u,(void *)0x123u,(void *)0x123u,(void *)0x123u,(void *)0);
    CASE("%x|%Ix|%IX|%I32x|%I64x", 18u,19u,20u,21u,0x1234567890abcdefULL);
    CASE("%I64d|%I64u", -0x1234567890abcdefLL, 0xffffffffffffffffULL);
    CASE("%s|%S|%hs|%hS|%ls|%lS|%ws", "ab", L"cd", "ef", "gh", L"ij", L"kl", L"mn");
    CASE("%c|%C|%hc|%hC|%lc|%lC|%wc", 'a', L'b', 'c', 'd', L'e', L'f', L'g');
    CASE("%s|%S|%4s|%4S", (void *)0, (void *)0, (void *)0, (void *)0);
    CASE("x%cy%hcz%lCq%4cfin", 0,0,0,0);
    CASE("[%5.2s][%-.2S][%5.0s][%05s][%.1S]", "abc", L"cde", "fg", "hi", L"\x20ac");
    CASE("%Q|%f|%o|%n|%d", 81u);
    CASE("%+d|% d|%*s|%. *s|%d",19u);
    CASE("end%");
    CASE("%1023u", 1u);
    CASE("%1024u", 1u);
    CASE("%1500u", 1u);
    CASE("%s", long_text);
    CASE("%.1023s", long_text);
    CASE("%.1024s", long_text);
    CASE("%.1022sxy", long_text);
    CASE("%-1030u", 1u);
    CASE("%.1030u", 1u);
    CASE("[%#o][%b][%llx][%hhx][%d]",51u);
    CASE("[%#/][%0?][%l?][%.?][%d]",52u);
    CASE("[%u][%D][%U][%P][%d]",1u,2u);
    CASE("[%0.3s][%-0.3s][%0.3c][%0.3C]", "abc", "def", 'g', L'h');
    CASE("[%wS][%wC][%whd][%d]", L"utf", L'A', 12);
    CASE("%5c|%05C|%.2c|%#c", 'A', L'B', 'C', 'D');
    CASE("prefix %.2S:%.0S:%.3ls", L"euro", L"z", L"xyz");
    CASE("%012p|%03p|%-12p|%.0p|%#012p|%#p",(void*)0x123,(void*)0x123,(void*)0x123,(void*)0x123,(void*)0x123,(void*)0);
    CASE("%0p|%.p|%#.0p|%#08.3p",(void*)0x123,(void*)0x123,(void*)0x123,(void*)0x123);
    CASE("[%--02u][%00#6x][%##x][%02-d][%d]",1u,2u,3u,4u,5u);
    CASE("%%|%5%|%#%|%.%|%I64%|%d",22u);
    CASE("x%1500uy",1u);
    CASE("%Id|%Iu|%I32d|%I64o|-|%u",-7,8u,-9,10u);
    CASE("x%.0c%.0Cy|%5.0c|%s",'A',L'B','C',"end");
    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,sizeof(records),&written,NULL) || written!=sizeof(records))ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
