#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")
__declspec(dllimport) extern unsigned char _iob[];
unsigned char *__cdecl __iob_func(void);
int __cdecl _filbuf(FILE *);
int __cdecl _flsbuf(int, FILE *);
static DWORD values[35];
static void verify_output(void) {
    HANDLE h = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD written;
    if (h == INVALID_HANDLE_VALUE || !WriteFile(h, values, sizeof(values), &written, 0) ||
        written != sizeof(values) || !CloseHandle(h)) ExitProcess(1);
}
void probe(void) {
    unsigned char *base = __iob_func();
    FILE *input = (FILE *)base, *output = (FILE *)(base + 32), *err = (FILE *)(base + 64);
    values[0] = base == _iob;
    values[1] = *(DWORD *)(base + 12);
    values[2] = *(DWORD *)(base + 44);
    values[3] = *(DWORD *)(base + 76);
    values[4] = *(DWORD *)(base + 16);
    values[5] = *(DWORD *)(base + 48);
    values[6] = *(DWORD *)(base + 80);
    values[7] = freopen("stdout.bin", "wb", output) == output;
    values[8] = _wfreopen(L"stderr.bin", L"wb", err) == err;
    values[9] = fwrite("first",1,5,output);
    values[10] = fwrite("error",1,5,err);
    values[24] = _flsbuf('!', output);
    values[25] = fputc('2', output);
    values[26] = putc('3', output);
    values[27] = putchar('4');
    values[28] = _fputchar('5');
    values[11] = fflush(NULL);
    values[12] = fclose(err);
    values[13] = freopen("stdout.bin","rb",input) == input;
    values[29] = _filbuf(input);
    values[14] = getchar();
    values[15] = getchar();
    values[30] = _fgetchar();
    values[31] = getc(input);
    values[32] = fseek(input,0,SEEK_END);
    values[33] = getchar();
    values[34] = *(DWORD *)(base + 12) & 0x10;
    FILE *regular = fopen("file.bin","wb");
    if (!regular) ExitProcess(2);
    values[16] = fwrite("q",1,1,regular);
    values[17] = freopen("stdout.bin","rb",regular) == regular;
    values[18] = fgetc(regular);
    *_errno() = 73;
    values[19] = freopen("missing.bin","rb",regular) == NULL;
    values[20] = *_errno();
    values[21] = *(DWORD *)((unsigned char *)regular + 12);
    values[22] = fclose(input);
    values[23] = fclose(output);
    verify_output();
    ExitProcess(0);
}
