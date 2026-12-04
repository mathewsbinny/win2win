
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

int _fltused;
double __cdecl atof(const char *);
double __cdecl strtod(const char *,char **);
double __cdecl wcstod(const wchar_t *,wchar_t **);
static const char * const cases[] = {
    "", "  \t", "  .", " +", "  0.25x", " -0.0!", "-000.0e40",
    ".5", "1e+", "1e-2", "1e99", "1e309", "-1e309", "1e-999", "-1e-999",
    "5e-324", "2.2250738585072014e-308", "2.225073858507201e-308",
    "1.7976931348623157e308", "1.7976931348623159e308",
    "nan", "NaN(payload)", "-inf", "+INFINITY", "0x1.8p+2",
    "12,56", "1d4", "1.#INF", "1.#QNAN", "\xa0" "1.5",
    "000001.00000000000000011102230246251565404236316680908203125",
    "9007199254740993", "9007199254740995", "-.1e+",
};
static struct Record {
    double value;
    unsigned end, error, fp_status, invalid_calls;
} rows[ARRAYSIZE(cases)*3+3];
static unsigned invalid_calls;

static void __cdecl invalid_handler(const wchar_t *expr,const wchar_t *function,
                                   const wchar_t *file,unsigned line,uintptr_t reserved) {
    (void)expr;
    (void)function;
    (void)file;
    (void)line;
    (void)reserved;
    ++invalid_calls;
}

#define SAVE_STATUS(row) do { \
    unsigned short status; \
    __asm { fnstsw status } \
    (row).fp_status = status & 0x3f; \
} while (0)

static wchar_t wide[128];

void probe(void) {
    _set_invalid_parameter_handler(invalid_handler);
    for (unsigned i = 0; i < ARRAYSIZE(cases); ++i) {
        const char *input = cases[i];
        unsigned pos = 0;
        while (input[pos]) {
            wide[pos] = (unsigned char)input[pos];
            ++pos;
        }
        wide[pos] = 0;
        char *end = 0;
        wchar_t *wend = 0;
        struct Record *row = &rows[3*i];
        *_errno() = 73;
        __asm fnclex
        row[0].value = strtod(input, &end);
        SAVE_STATUS(row[0]);
        row[0].end = end - input;
        row[0].error = *_errno();
        *_errno() = 73;
        __asm fnclex
        row[1].value = wcstod(wide, &wend);
        SAVE_STATUS(row[1]);
        row[1].end = wend - wide;
        row[1].error = *_errno();
        *_errno() = 73;
        __asm fnclex
        row[2].value = atof(input);
        SAVE_STATUS(row[2]);
        row[2].error = *_errno();
    }
    char *end = (char *)(uintptr_t)0x12345678;
    wchar_t *wend = (wchar_t *)(uintptr_t)0x12345678;
    struct Record *invalid = rows + ARRAYSIZE(cases)*3;
    *_errno() = 73;
    invalid[0].value = strtod(NULL, &end);
    invalid[0].end = (unsigned)(uintptr_t)end;
    invalid[0].error = *_errno();
    invalid[0].invalid_calls = invalid_calls;
    *_errno() = 73;
    invalid[1].value = wcstod(NULL, &wend);
    invalid[1].end = (unsigned)(uintptr_t)wend;
    invalid[1].error = *_errno();
    invalid[1].invalid_calls = invalid_calls;
    *_errno() = 73;
    invalid[2].value = atof(NULL);
    invalid[2].error = *_errno();
    invalid[2].invalid_calls = invalid_calls;

    HANDLE file = CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    if (file==INVALID_HANDLE_VALUE ||
        !WriteFile(file,rows,sizeof(rows),&written,NULL) || written!=sizeof(rows) ||
        !CloseHandle(file))
        ExitProcess(1);
    ExitProcess(0);
}
