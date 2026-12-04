
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#pragma comment(linker, "/alternatename:__imp__D3DXFloat16To32Array@12=__imp__D3DXFloat16To32Array")
#pragma comment(linker, "/alternatename:__imp__D3DXFloat32To16Array@12=__imp__D3DXFloat32To16Array")
__declspec(dllimport) void *WINAPI D3DXFloat16To32Array(void *, const void *, UINT);
__declspec(dllimport) void *WINAPI D3DXFloat32To16Array(void *, const void *, UINT);

static unsigned short halves[65536];
static unsigned int expanded[65536];
static unsigned short recompressed[65536];
static unsigned int test_bits[] = {
    0,0x80000000,1,0x80000001,0x007fffff,0x00800000,0x33000000,0x33000001,
    0x33800000,0x387fc000,0x387fe000,0x38800000,0x3f800fff,0x3f801000,0x3f801001,
    0x3f802fff,0x3f803000,0x3f803001,0xbf801000,0xbf803000,
    0x477fe000,0x477fe001,0x477fefff,0x477ff000,0x477fffff,0x47800000,0x47ffffff,
    0x48000000,0x7f000000,0x7f7fffff,0xff7fffff,0x7f800000,0xff800000,
    0x7f800001,0xff800001,0x7fa80000,0x7fc00000,0xffc00000,0x7fffffff,0xffffffff,
};
static unsigned short reported[ARRAYSIZE(test_bits)];
static unsigned int random_bits[65536];
static unsigned short random_report[65536];
static unsigned short scalar_report[512];
static unsigned int fp_probe[8] = {
    0x33000001,0xb3000001,0x330007ff,0x33000800,
    0x3f803000,0x7f800000,0x7fc00000,0x80000001,
};
static struct FpResult { unsigned short halves[8]; unsigned int status; } fp_report[5];
static unsigned char overlap[2][4][25][17][160];
DWORD written;

static void write(HANDLE file, const void *data, DWORD length) {
    if (!WriteFile(file,data,length,&written,NULL) || written != length) ExitProcess(1);
}
void probe(void) {
    for (UINT i=0;i<65536;++i) halves[i]=(unsigned short)i;
    if (D3DXFloat16To32Array(expanded,halves,65536)!=expanded || D3DXFloat32To16Array(recompressed,expanded,65536)!=recompressed ||
        D3DXFloat32To16Array(reported,test_bits,ARRAYSIZE(test_bits))!=reported || D3DXFloat16To32Array(expanded,NULL,0)!=expanded ||
        D3DXFloat32To16Array(NULL,NULL,0)!=NULL) ExitProcess(4);
    unsigned int n=0x5ead1234;
    for (UINT i=0;i<65536;++i) {
        n^=n<<13; n^=n>>17; n^=n<<5;
        random_bits[i]=n;
    }
    if (D3DXFloat32To16Array(random_report,random_bits,65536)!=random_report) ExitProcess(5);
    for (UINT align=0;align<4;++align) {
      for (UINT count=1;count<=25;++count) {
        for (UINT direction=0;direction<2;++direction) {
          for (int offset=-8;offset<=8;++offset) {
            unsigned char *span=overlap[direction][align][count-1][offset+8];
            for (UINT j=0;j<160;++j) span[j]=(unsigned char)(j*37+9);
            unsigned char *const source=span+32+align;
            for (UINT i=0;i<25;++i) {
              if (direction) ((unsigned int*)source)[i]=0x3e812345+(i*0x211c02);
              else ((unsigned short*)source)[i]=(unsigned short)(0x3221+(i*0x13b));
            }
            void *result=direction?D3DXFloat32To16Array(source+offset,source,count):
                                     D3DXFloat16To32Array(source+offset,source,count);
            if (result!=source+offset) ExitProcess(6);
          }
        }
      }
    }
    for (UINT i=0;i<ARRAYSIZE(scalar_report);++i) {
        const unsigned int *value=i<ARRAYSIZE(test_bits)?test_bits+i:random_bits+i;
        if (D3DXFloat32To16Array(scalar_report+i,value,1)!=scalar_report+i) ExitProcess(8);
    }
    unsigned int saved_mxcsr, mode, status;
    __asm stmxcsr saved_mxcsr
    for (UINT i=0;i<ARRAYSIZE(fp_report);++i) {
        mode=i<4 ? 0x1f80u | (i<<13) : 0x9fc0u;
        __asm ldmxcsr mode
        if (D3DXFloat32To16Array(fp_report[i].halves,fp_probe,8)!=fp_report[i].halves) ExitProcess(9);
        __asm stmxcsr status
        fp_report[i].status=status;
    }
    __asm ldmxcsr saved_mxcsr
    HANDLE file=CreateFileA("native.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if (file==INVALID_HANDLE_VALUE) ExitProcess(7);
    write(file,expanded,sizeof(expanded));
    write(file,recompressed,sizeof(recompressed));
    write(file,reported,sizeof(reported));
    write(file,random_report,sizeof(random_report));
    write(file,overlap,sizeof(overlap));
    write(file,scalar_report,sizeof(scalar_report));
    write(file,fp_report,sizeof(fp_report));
    CloseHandle(file);
    ExitProcess(0);
}
