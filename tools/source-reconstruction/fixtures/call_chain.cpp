extern "C" __declspec(naked) unsigned __cdecl fixture_leaf() {
    __asm {
        mov eax, 37
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl fixture_middle() {
    __asm {
        call fixture_leaf
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl fixture_entry() {
    __asm {
        call fixture_middle
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl fixture_cycle() {
    __asm {
        call fixture_cycle
        ret
    }
}

int main() {
    return fixture_entry();
}
