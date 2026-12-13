#include <cstring>

extern "C" __declspec(naked) unsigned __cdecl returns_zero() {
    __asm {
        mov eax, 0
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl returns_nonzero() {
    __asm {
        mov eax, 1
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl zero_destination() {
    __asm {
        mov eax, 17
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl nonzero_destination() {
    __asm {
        mov eax, 43
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl branch_zero() {
    __asm {
        call returns_zero
        test eax, eax
        jz choose_zero
        jmp nonzero_destination
    choose_zero:
        jmp zero_destination
    }
}

extern "C" __declspec(naked) unsigned __cdecl branch_nonzero() {
    __asm {
        call returns_nonzero
        test eax, eax
        jz choose_zero
        jmp nonzero_destination
    choose_zero:
        jmp zero_destination
    }
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    if (std::strcmp(argv[1], "zero") == 0) return branch_zero();
    if (std::strcmp(argv[1], "nonzero") == 0) return branch_nonzero();
    return 2;
}
