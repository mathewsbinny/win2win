#define WIN32_LEAN_AND_MEAN
#include <windows.h>

__declspec(align(16)) static unsigned long record[40];
static const unsigned long input[4] = {0x7fff8000, 0xfffe0003, 0x11223344, 0x88776655};
__declspec(align(16)) static const unsigned long packed[4] = {
    0x01234567, 0x89abcdef, 0xaaaabbbb, 0xccccdddd
};
static const unsigned long packed_floats[2] = {0x3fc00000, 0xc0200000}; // 1.5, -2.5
static const unsigned long packed_integers[2] = {0x01000001, 0xfffffffe}; // 16777217, -2
static unsigned short environment_before[14], environment_after[14];
static unsigned long restored_integer;
__declspec(align(8)) static unsigned long stream_buffer[3];
__declspec(align(16)) static unsigned long shuffled[8];

static void probe_vectors(void) {
    __asm {
        fninit
        fld1
        fld1
        mov eax, 078561234h
        stc
        movd mm0, eax
        movq mm1, qword ptr [input]
        movq mm2, mm1
        punpcklwd mm2, mm0
        movq qword ptr [record], mm2
        movq mm3, mm1
        punpckhwd mm3, mm0
        movq qword ptr [record+8], mm3
        paddw mm3, mm2
        psubw mm3, mm1
        movq qword ptr [record+16], mm3
        pmullw mm3, mm2
        pmulhw mm2, mm1
        paddd mm2, mm3
        movq qword ptr [record+24], mm2
        movd mm4, dword ptr [input+8]
        mov eax, 37
        movd mm5, eax
        psrad mm4, mm5
        packssdw mm4, mm2
        movq qword ptr [record+32], mm4
        pxor mm5, mm5
        movd ecx, mm5
        mov dword ptr [record+40], ecx
        movd dword ptr [record+44], mm4
        pushfd
        pop eax
        and eax, 1
        mov dword ptr [record+48], eax
        fnstenv environment_before
        emms
        fnstenv environment_after
        fld1
        fistp dword ptr [restored_integer]
        mov eax, 012345678h
        movd xmm0, eax
        movdqu xmmword ptr [shuffled], xmm0
        pshufd xmm1, xmmword ptr [packed], 01bh
        pshufd xmm1, xmm1, 044h
        movdqu xmmword ptr [shuffled+16], xmm1
        movd eax, xmm1
        mov dword ptr [record+52], eax

        movq mm0, qword ptr [input]
        movq mm1, qword ptr [packed]
        pand mm0, mm1
        pslld mm0, 3
        punpcklbw mm0, dword ptr [input+8]
        movq qword ptr [record+104], mm0

        movdqu xmm0, xmmword ptr [packed]
        movq mm1, qword ptr [packed_integers]
        cvtpi2ps xmm0, mm1
        movdqu xmm1, xmmword ptr [input]
        movlhps xmm0, xmm1
        movdqu xmmword ptr [record+112], xmm0

        cvtpi2ps xmm1, qword ptr [packed_integers]
        unpcklps xmm1, xmm0
        movdqu xmmword ptr [record+128], xmm1
        cvtps2pi mm1, xmm0
        movntq qword ptr [stream_buffer+4], mm1
        lock or dword ptr [record], 0
        movq mm2, qword ptr [stream_buffer+4]
        movq qword ptr [record+144], mm2
        cvtps2pi mm0, qword ptr [packed_floats]
        movq qword ptr [record+152], mm0
        emms
    }
}

void __cdecl probe(void) {
    DWORD written;
    HANDLE result;
    unsigned i;
    probe_vectors();
    record[14] = environment_before[2] & 0x3800;
    record[15] = environment_before[4];
    record[16] = environment_after[2] & 0x3800;
    record[17] = environment_after[4];
    record[18] = restored_integer;
    for(i=0;i<7;++i)record[19+i] = shuffled[i];
    if(record[12]!=1 || record[14]!=0 || record[16]!=0 || record[17]!=0xffff ||
       record[18]!=1 || record[19]!=0x12345678 || record[20]!=0 ||
       record[21]!=0 || record[22]!=0 || record[23]!=0xccccdddd ||
       record[24]!=0xaaaabbbb || record[25]!=0xccccdddd)
        ExitProcess(11);
    result=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(result==INVALID_HANDLE_VALUE)ExitProcess(12);
    if(!WriteFile(result,record,sizeof(record),&written,NULL) || written!=sizeof(record))ExitProcess(13);
    CloseHandle(result);
    ExitProcess(0);
}
