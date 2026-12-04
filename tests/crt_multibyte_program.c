#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <mbctype.h>
#include <mbstring.h>
#include <stdlib.h>
int __cdecl wcsrtombs_s(size_t *, char *, size_t, const wchar_t **, size_t, void *);

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

struct sample {
    int result, error, callbacks, callback_errno;
    DWORD low, high;
    size_t written;
    int source, state;
};
static struct sample records[70];
static unsigned index, callbacks;
static int callback_errno;
static DWORD buffer[2];
static size_t written;
static const wchar_t *source;
static DWORD state;

static void __cdecl invalid(const wchar_t *expression, const wchar_t *function,
                            const wchar_t *file, unsigned line, uintptr_t reserved) {
    ++callbacks;
    callback_errno = *_errno();
}

#define RECORD(expression, original) do { \
    buffer[0] = 0x78787878; buffer[1] = 0x78787878; \
    written = 91; source = (original); state = 0; \
    *error_slot = 19; callbacks = 0; callback_errno = -1; \
    records[index].result = (expression); \
    records[index].error = *error_slot; \
    records[index].callbacks = callbacks; \
    records[index].callback_errno = callback_errno; \
    records[index].low = buffer[0]; records[index].high = buffer[1]; \
    records[index].written = written; \
    records[index].source = source ? source - (original) : -1; \
    records[index++].state = state; \
} while (0)

#define CMP(a,b) RECORD(_mbscmp((const unsigned char*)(a),(const unsigned char*)(b)), letters)
#define COPY(capacity,text,count) RECORD(_mbsnbcpy_s((unsigned char*)buffer,(capacity),(const unsigned char*)(text),(count)), letters)
#define WIDE(result,dest,cap,src,count,ps,text) RECORD(wcsrtombs_s((result),(dest),(cap),(src),(count),(ps)), (text))

void probe(void) {
    int *error_slot = _errno();
    char *out = (char*)buffer;
    const wchar_t *letters = L"ABCD";
    const wchar_t *latin = L"\x00e9";
    const wchar_t *wide = L"A\x0101" L"B";
    const wchar_t *surrogate = L"\xd800";
    HANDLE file;
    DWORD bytes = 0;
    if (_set_invalid_parameter_handler(invalid) != NULL) ExitProcess(1);
    if (GetFileAttributesA("check-bounds") != INVALID_FILE_ATTRIBUTES) {
        out[3] = 'x';
        source = letters;
        if (wcsrtombs_s(&written,out,3,&source,3,&state) != ERANGE ||
            out[0] || out[3] != 'x' || source != letters ||
            written != (size_t)-1 || callbacks != 1 || callback_errno != ERANGE) ExitProcess(3);
        source = letters;
        if (wcsrtombs_s(&written,out,3,&source,(size_t)-1,&state) ||
            out[0] != 'A' || out[1] != 'B' || out[2] || out[3] != 'x' ||
            source != letters + 2 || written != 3 || callbacks != 1) ExitProcess(4);
        ExitProcess(0);
    }

    RECORD(_getmbcp(), letters);
    RECORD(_setmbcp(1252), letters);
    CMP("a","z");
    CMP("\xff","a");
    CMP("\x82\xa0","\x83\x40");
    COPY(8,"ABCDE",2);
    COPY(3,"ABCDE",2);
    COPY(2,"ABCDE",2);
    COPY(3,"ABCDE",(size_t)-1);
    COPY(8,"A",6);
    COPY(8,"",5);
    COPY(8,"ABCDE",0);
    COPY(8,NULL,0);
    COPY(8,NULL,5);
    COPY(0,"ABCDE",0);
    RECORD(_mbsnbcpy_s(NULL,0,NULL,0),letters);
    RECORD(_mbsnbcpy_s(NULL,0,(const unsigned char*)"ABC",1),letters);

    RECORD(_setmbcp(932), letters);
    RECORD(_getmbcp(), letters);
    CMP("a","z");
    CMP("\xff","a");
    CMP("\x82\xa0","\x83\x40");
    CMP("\x82\xa0","\xff");
    CMP("\x82","a");
    CMP("\x82","");
    CMP("\x82\x20","\x82\x21");
    CMP("\x82\x20","\x82\x20");
    CMP(NULL,"x");
    COPY(8,"\x82\xa0" "BB",1);
    COPY(8,"\x82\xa0" "BB",2);
    COPY(2,"\x82\xa0" "BB",(size_t)-1);
    COPY(3,"\x82\xa0" "BB",(size_t)-1);
    COPY(8,"A\x82",5);
    COPY(8,"A\x82\x20",5);
    COPY(2,"\x82\xa0" "B",2);
    COPY(8,NULL,1);
    RECORD(_setmbcp(99999), letters);
    RECORD(_getmbcp(), letters);
    RECORD(_setmbcp(0), letters);
    RECORD(_getmbcp(), letters);

    WIDE(&written,out,8,&source,8,&state,letters);
    WIDE(&written,out,8,&source,2,&state,letters);
    WIDE(&written,out,8,&source,0,&state,letters);
    WIDE(&written,out,3,&source,2,&state,letters);
    WIDE(&written,out,3,&source,8,&state,L"AB");
    WIDE(&written,out,8,&source,(size_t)-1,&state,letters);
    WIDE(&written,NULL,0,&source,2,&state,letters);
    WIDE(&written,NULL,1,&source,2,&state,letters);
    WIDE(&written,out,0,&source,2,&state,letters);
    WIDE(NULL,out,8,&source,2,&state,letters);
    WIDE(&written,out,8,NULL,2,&state,letters);
    WIDE(&written,out,8,&source,2,NULL,letters);
    WIDE(&written,out,8,&source,8,&state,latin);
    WIDE(&written,out,8,&source,8,&state,wide);
    WIDE(&written,out,8,&source,1,&state,wide);
    WIDE(&written,out,8,&source,8,&state,surrogate);
    WIDE(&written,NULL,0,&source,1,&state,wide);
    WIDE(&written,out,8,&source,8,&state,L"");

    file = CreateFileA("record.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE ||
        !WriteFile(file, records, index * sizeof(records[0]), &bytes, NULL) ||
        bytes != index * sizeof(records[0]) || !CloseHandle(file)) ExitProcess(2);
    ExitProcess(0);
}
