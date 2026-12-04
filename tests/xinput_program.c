
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <xinput.h>

static XINPUT_STATE state = {0x77665544};
static XINPUT_CAPABILITIES caps = {0xaa, 0x55};
static XINPUT_VIBRATION vibration = {0x1234, 0x5678};

void probe(void) {
    (void)XInputGetState(4, &state);
    SetLastError(0x12345678);
    if (XInputGetState(4, &state) != ERROR_BAD_ARGUMENTS || state.dwPacketNumber != 0x77665544) ExitProcess(1);
    if (XInputSetState(4, &vibration) != ERROR_BAD_ARGUMENTS
        || vibration.wLeftMotorSpeed != 0x1234 || vibration.wRightMotorSpeed != 0x5678) ExitProcess(2);
    if (XInputGetCapabilities(4, XINPUT_FLAG_GAMEPAD, &caps) != ERROR_BAD_ARGUMENTS
        || caps.Type != 0xaa || caps.SubType != 0x55) ExitProcess(3);
    if (GetLastError() != 0x12345678) ExitProcess(4);
    ExitProcess(0);
}
