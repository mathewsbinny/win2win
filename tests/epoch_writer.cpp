#include "win2win/memory.hpp"

// Keep the write in a separately linked DLL, as with generated code shards.
extern "C" __declspec(dllexport) void write_executable_byte(wr::Memory& memory, wr::Memory::U32 va,
                                                         std::uint8_t value) {
    memory.store(va, value, 8);
}
