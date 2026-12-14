#include "matching_seh_outcome.hpp"

extern "C" __declspec(noinline) void __cdecl fixture_observe(bool fail, Win2WinSehOutcome* outcome) {
    constexpr DWORD raised_code = 0xe12345abu;
    __try {
        __try {
            if (fail) RaiseException(raised_code, 0, 0, nullptr);
            outcome->returned = true;
        } __finally {
            ++outcome->finally_calls;
        }
    } __except (GetExceptionCode() == raised_code ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        outcome->code = GetExceptionCode();
    }
}
