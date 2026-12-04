
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <intrin.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

int _fltused;
typedef union { __int64 signed_value; unsigned __int64 unsigned_value; double floating; DWORD words[2]; } Result;
typedef struct { DWORD lo, hi, error, invalid; int fields[9]; } Row;

static const int diff32[][2] = {{1,0},{0,1},{0,0},{7,20},{-1,1},{1,-1},{0x7fffffff,1}};
static const __int64 diff64[][2] = {
    {1,0},{0,1},{0,0},{7,20},{-1,1},{1,-1},{0x100000000LL,1},
    {32535215999LL,0},{32535216000LL,1},{0x20000000000001LL,0x20000000000000LL},
    {0x7fffffffffffffffLL,3}
};
static const int utc32[] = {0,1,951782400,0x7fffffff,-1,(-2147483647-1)};
static const __int64 utc64[] = {0,1,951782400,0x80000000LL,32535215999LL,32535216000LL,32535244799LL,32535244800LL,32535280799LL,32535280800LL,32535302399LL,32535302400LL,-1,0x7fffffffffffffffLL};
static const struct tm make_utc[] = {
    {0,0,0,1,0,70,99,99,-1},
    {60,59,23,29,1,100,99,99,1},
    {-1,0,0,1,0,70,99,99,0},
    {0,0,0,0,0,70,99,99,0},
    {0,0,0,1,-1,71,99,99,0},
    {59,59,23,31,11,1100,99,99,0},
    {0,0,0,1,0,1101,99,99,0},
    {0,0,0,1,12,69,99,99,0},
    {0,0,0,1,-12,1101,99,99,0},
};
enum { RowCount = ARRAYSIZE(diff32)+ARRAYSIZE(diff64)+ARRAYSIZE(utc32)+ARRAYSIZE(utc64)+ARRAYSIZE(make_utc)+3 };
static Row report[RowCount];
static unsigned int index;
static DWORD invalid;

static void __cdecl on_invalid(const wchar_t *expression,const wchar_t *function,
    const wchar_t *file,unsigned line,uintptr_t reserved) {
    (void)expression; (void)function; (void)file; (void)line; (void)reserved;
    ++invalid;
}

static void reset(void) {
    *_errno() = 123;
    invalid = 0;
}

static void row(Result value,const struct tm *tm) {
    Row *next = &report[index++];
    next->lo = value.words[0]; next->hi = value.words[1];
    next->error = *_errno(); next->invalid = invalid;
    if (tm) {
        next->fields[0]=tm->tm_sec; next->fields[1]=tm->tm_min; next->fields[2]=tm->tm_hour;
        next->fields[3]=tm->tm_mday; next->fields[4]=tm->tm_mon; next->fields[5]=tm->tm_year;
        next->fields[6]=tm->tm_wday; next->fields[7]=tm->tm_yday; next->fields[8]=tm->tm_isdst;
    }
}

// Round enclosing Win32 FILETIME observations to intervals instead of
// comparing the actual clock values of two separate process runs.
static int clock_between(__time64_t value, FILETIME first, FILETIME last) {
    if (value < 0) return 0;
    const unsigned scale = 10000000;
    const unsigned __int64 start =
        __emulu((DWORD)value, scale) +
        ((unsigned __int64)((DWORD)(value >> 32) * scale) << 32) +
        116444736000000000ULL;
    const unsigned __int64 lower = ((unsigned __int64)first.dwHighDateTime << 32) | first.dwLowDateTime;
    const unsigned __int64 upper = ((unsigned __int64)last.dwHighDateTime << 32) | last.dwLowDateTime;
    return start + scale - 1 >= lower && start <= upper;
}

void probe(void) {
    Result n;
    _set_invalid_parameter_handler(on_invalid);
    reset();
    FILETIME before, after;
    __time32_t clock32_out = -1;
    __time64_t clock64_out = -1;
    GetSystemTimeAsFileTime(&before);
    const __time32_t clock32 = _time32(&clock32_out);
    const __time64_t clock64 = _time64(&clock64_out);
    const __time32_t clock32_null = _time32(NULL);
    const __time64_t clock64_null = _time64(NULL);
    GetSystemTimeAsFileTime(&after);
    n.unsigned_value=clock32==clock32_out && clock64==clock64_out &&
        clock_between(clock32,before,after) && clock_between(clock64,before,after) &&
        clock_between(clock32_null,before,after) && clock_between(clock64_null,before,after);
    row(n,NULL);

    for (unsigned i=0;i<ARRAYSIZE(diff32);++i) {
        reset(); n.floating=_difftime32(diff32[i][0],diff32[i][1]); row(n,NULL);
    }
    for (unsigned i=0;i<ARRAYSIZE(diff64);++i) {
        reset(); n.floating=_difftime64(diff64[i][0],diff64[i][1]); row(n,NULL);
    }
    for (unsigned i=0;i<ARRAYSIZE(utc32);++i) {
        reset(); const struct tm *const tm=_gmtime32(&utc32[i]); n.unsigned_value=!!tm; row(n,tm);
    }
    for (unsigned i=0;i<ARRAYSIZE(utc64);++i) {
        reset(); const struct tm *const tm=_gmtime64(&utc64[i]); n.unsigned_value=!!tm; row(n,tm);
    }
    for (unsigned i=0;i<ARRAYSIZE(make_utc);++i) {
        struct tm tm=make_utc[i];
        reset(); n.signed_value=_mkgmtime64(&tm); row(n,&tm);
    }
    reset();
    struct tm *const tm32=_gmtime32(&utc32[0]);
    struct tm *const tm64=_gmtime64(&utc64[2]);
    n.unsigned_value=tm32 && tm32==tm64;
    row(n,tm32);

    reset();
    const struct tm *const missing=_gmtime64(NULL);
    n.unsigned_value=!!missing; row(n,missing);

    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    if (index!=RowCount || file==INVALID_HANDLE_VALUE ||
        !WriteFile(file,&report,sizeof(report),&written,NULL) ||
        written!=sizeof(report) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
