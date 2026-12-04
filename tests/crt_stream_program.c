#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

static LONG result[42];
static const unsigned char payload[] = { 'A', 0, 'B', '\n', 0xff, 'C', 'D' };
static unsigned char data[12];
static char line[8];

void probe(void) {
    FILE *file = _wfopen(L"payload.bin", L"w+b");
    if (!file) ExitProcess(1);
    result[0] = (LONG)fwrite(payload, 1, sizeof(payload), file);
    result[1] = fflush(file);
    result[2] = ftell(file);
    result[3] = fseek(file, 0, SEEK_SET);
    result[4] = fgetc(file);
    result[5] = ungetc('Z', file);
    result[6] = fgetc(file);
    result[7] = fgets(line, sizeof(line), file) == line;
    result[8] = (unsigned char)line[0];
    result[9] = (unsigned char)line[1];
    result[10] = (unsigned char)line[2];
    result[11] = (unsigned char)line[3];
    result[12] = (LONG)fread(data, 2, 3, file);
    result[13] = data[0];
    result[14] = data[1];
    result[15] = data[2];
    result[16] = feof(file);
    result[17] = ferror(file);
    clearerr(file);
    result[18] = feof(file);
    result[19] = _fseeki64(file, 0x100000010LL, SEEK_SET);
    const __int64 position = _ftelli64(file);
    result[20] = (LONG)position;
    result[21] = (LONG)(position >> 32);
    *_errno() = 73;
    result[22] = ftell(file);
    result[23] = *_errno();
    result[24] = fclose(file);
    file = fopen("payload.bin", "rb");
    if (!file) ExitProcess(2);
    result[25] = fgets(line, 1, file) == line;
    result[26] = line[0];
    result[27] = fgetc(file);
    *_errno() = 73;
    result[28] = ungetc(EOF, file);
    result[29] = *_errno();
    result[30] = ferror(file);
    clearerr(file);
    result[31] = ferror(file);
    result[32] = fclose(file);
    file = fopen("missing.txt", "rb");
    result[33] = file == 0;
    result[34] = *_errno();
    if (file) fclose(file);
    file = fopen("lines.txt", "wt");
    if (!file) ExitProcess(4);
    result[35] = (LONG)fwrite("Q\n", 1, 2, file);
    result[36] = fflush(NULL);
    result[37] = fclose(file);
    file = fopen("lines.txt", "rb");
    if (!file) ExitProcess(5);
    result[38] = (LONG)fread(data, 1, sizeof(data), file);
    result[39] = data[0];
    result[40] = data[1];
    result[41] = data[2];
    if (fclose(file)) ExitProcess(6);
    HANDLE output = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD sent;
    if (output == INVALID_HANDLE_VALUE || !WriteFile(output, result, sizeof(result), &sent, 0) ||
        sent != sizeof(result) || !CloseHandle(output)) ExitProcess(3);
    ExitProcess(0);
}
