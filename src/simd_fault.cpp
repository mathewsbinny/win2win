#if defined(_MSC_VER) && defined(_WIN32)
#include <cstdint>
#include <immintrin.h>
#define NOMINMAX
#include <windows.h>

namespace wr {
namespace {
LONG capture_simd_status(EXCEPTION_POINTERS* event,volatile std::uint32_t& captured) {
    const auto code=event->ExceptionRecord->ExceptionCode;
    if (code!=STATUS_FLOAT_MULTIPLE_FAULTS && code!=STATUS_FLOAT_MULTIPLE_TRAPS &&
        code!=EXCEPTION_FLT_DENORMAL_OPERAND && code!=EXCEPTION_FLT_DIVIDE_BY_ZERO &&
        code!=EXCEPTION_FLT_INEXACT_RESULT && code!=EXCEPTION_FLT_INVALID_OPERATION &&
        code!=EXCEPTION_FLT_OVERFLOW && code!=EXCEPTION_FLT_UNDERFLOW)
        return EXCEPTION_CONTINUE_SEARCH;
    auto& context=*event->ContextRecord;
    const auto mxcsr=context.MxCsr;
    if (captured!=0xffffffffu || !(mxcsr&~(mxcsr>>7)&0x3fu))
        return EXCEPTION_CONTINUE_SEARCH;
    captured=mxcsr;
    // Finish the private replay with exceptions masked. Native helpers can
    // then restore their host x87 and XMM state through their normal epilogue.
    context.MxCsr=mxcsr|0x1f80u;
    context.FltSave.MxCsr=context.MxCsr;
    return EXCEPTION_CONTINUE_EXECUTION;
}
}

bool capture_simd_fault_status(void (*execute)(void*),void* operation,std::uint32_t& mxcsr) {
    const auto host=_mm_getcsr();
    // The filter writes this value before continuing the faulting instruction.
    volatile std::uint32_t captured=0xffffffffu;
    __try {
        __try {
            execute(operation);
        } __except(capture_simd_status(GetExceptionInformation(),captured)) {}
    } __finally {
        _mm_setcsr(host);
    }
    if (captured==0xffffffffu)return false;
    mxcsr=captured;
    return true;
}
}
#endif
