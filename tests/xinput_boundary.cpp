#include "win2win/process.hpp"
#include "../src/runtime/xinput_host.hpp"

#include <iostream>
#include <stdexcept>

namespace {
using wr::U32;
constexpr U32 entry = 0x401000;
constexpr U32 sentinel = 0x35795842;
#define CHECK(condition) do { if (!(condition)) throw std::runtime_error(#condition); } while (false)

DWORD WINAPI mock_get_state(DWORD player, XINPUT_STATE* state) noexcept {
    if (player != 2) return ERROR_DEVICE_NOT_CONNECTED;
    state->dwPacketNumber = 71;
    state->Gamepad = {0x1020, 0x80, 0x7f, -32768, 32767, -1, 0};
    return ERROR_SUCCESS;
}

DWORD WINAPI mock_set_state(DWORD player, XINPUT_VIBRATION* vibration) noexcept {
    if (player != 2 || vibration->wLeftMotorSpeed != 0x0201 || vibration->wRightMotorSpeed != 0xff03)
        return ERROR_BAD_ARGUMENTS;
    vibration->wRightMotorSpeed = 0xf00d;
    return ERROR_SUCCESS;
}

DWORD WINAPI mock_get_capabilities(DWORD player, DWORD flags, XINPUT_CAPABILITIES* caps) noexcept {
    if (player != 2 || flags != XINPUT_FLAG_GAMEPAD) return ERROR_BAD_ARGUMENTS;
    caps->Type = XINPUT_DEVTYPE_GAMEPAD;
    caps->SubType = XINPUT_DEVSUBTYPE_GAMEPAD;
    caps->Flags = XINPUT_CAPS_FFB_SUPPORTED;
    caps->Gamepad = {0xff0f, 0xaa, 0xbb, -1, -2, -3, -4};
    caps->Vibration = {0xeeff, 0x4567};
    return ERROR_SUCCESS;
}

bool step(wr::Cpu&, wr::Memory&, std::uint64_t&) { return false; }

wr::Image image() {
    wr::Image im;
    im.base = 0x400000; im.entry = entry; im.size = 0x3000; im.headers_size = 512;
    im.bytes.resize(1024);
    im.sections = {{".text", 0x1000, 512, 512, 512, 0x60000020}};
    return im;
}

U32 invoke(wr::Process& process, const char* api, std::initializer_list<U32> arguments, const char* library = "mockxinput.dll") {
    const auto stack = process.cpu.r[wr::ESP];
    for (auto it = arguments.end(); it != arguments.begin(); ) wr::push(process.cpu, process.memory, *--it);
    wr::push(process.cpu, process.memory, entry);
    process.cpu.eip = process.resolve(library, api);
    CHECK(process.cpu.eip && process.dispatch_api());
    CHECK(process.cpu.r[wr::ESP] == stack && process.cpu.eip == entry);
    CHECK(process.last_error == sentinel);
    return process.cpu.r[wr::EAX];
}

void test() {
    wr::Process process(step);
    process.load(image());
    process.set_error(sentinel);
    const auto output = process.allocate_bytes(32);

    // The native Windows driver must reject an out-of-range controller without
    // changing last error or output. This needs no connected controller.
    process.memory.store(output, sentinel, 32);
    const auto native = invoke(process, "#2", {4, output}, "xinput1_3.dll");
    CHECK(native == ERROR_BAD_ARGUMENTS || native == ERROR_MOD_NOT_FOUND);
    CHECK(process.memory.load(output, 32) == sentinel);

    wr::install_xinput_host(process, "mockxinput.dll", {mock_get_state, mock_set_state, mock_get_capabilities});
    process.memory.store(output + 16, sentinel, 32);
    CHECK(invoke(process, "#2", {2, output}) == ERROR_SUCCESS);
    CHECK(process.memory.load(output, 32) == 71);
    CHECK(process.memory.load(output + 4, 32) == 0x7f801020);
    CHECK(process.memory.load(output + 8, 32) == 0x7fff8000);
    CHECK(process.memory.load(output + 12, 32) == 0x0000ffff);
    CHECK(process.memory.load(output + 16, 32) == sentinel);
    CHECK(invoke(process, "XInputGetState", {3, output}) == ERROR_DEVICE_NOT_CONNECTED);
    CHECK(process.memory.load(output, 32) == 71);

    process.memory.store(output + 4, sentinel, 32);
    process.memory.store(output, 0xff030201, 32);
    CHECK(invoke(process, "#3", {2, output}) == ERROR_SUCCESS);
    CHECK(process.memory.load(output, 32) == 0xf00d0201 && process.memory.load(output + 4, 32) == sentinel);

    process.memory.store(output + 20, sentinel, 32);
    CHECK(invoke(process, "#4", {2, XINPUT_FLAG_GAMEPAD, output}) == ERROR_SUCCESS);
    CHECK(process.memory.load(output, 32) == 0x00010101);
    CHECK(process.memory.load(output + 4, 32) == 0xbbaaff0f);
    CHECK(process.memory.load(output + 16, 32) == 0x4567eeff);
    CHECK(process.memory.load(output + 20, 32) == sentinel);
    CHECK(invoke(process, "XInputGetCapabilities", {2, 0, output}) == ERROR_BAD_ARGUMENTS);
    CHECK(process.memory.load(output, 32) == 0x00010101);
}
}

int main() {
    try {
        test();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
