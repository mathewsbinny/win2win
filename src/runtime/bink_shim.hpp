#pragma once

#include <cstddef>
#include <cstdint>

namespace win2win::bink {

// Runtime operating modes (also selectable via WIN2WIN_BINK_MODE=skip|passthrough|ffmpeg).
constexpr uint32_t BINK_SHIM_MODE_SKIP = 0u;
constexpr uint32_t BINK_SHIM_MODE_PASSTHROUGH = 1u;
constexpr uint32_t BINK_SHIM_MODE_FFMPEG = 2u;

// Default synthetic dimensions for clean-room skip / headless CI playback.
constexpr uint32_t BINK_DEFAULT_WIDTH = 320u;
constexpr uint32_t BINK_DEFAULT_HEIGHT = 240u;
constexpr uint32_t BINK_DEFAULT_FRAMES = 2u;
constexpr uint32_t BINK_DEFAULT_FRAMERATE = 30u;
constexpr uint32_t BINK_DEFAULT_FRAMERATE_DIV = 1u;

// Standard public BinkCopyToBuffer pixel format flags.
constexpr uint32_t BINK_COPY_32RGBA = 6u;

// Host-side plane descriptor for GPU/planar YUV frame buffer registration.
struct BinkPlaneBuffer {
    void* Buffer;
    uint32_t BufferPitch;
    uint32_t Allocate;
};

// Host-side set of 4 planes (Y, cR, cB, A) for one decoded frame slot.
struct BinkFrameBufferSet {
    BinkPlaneBuffer YPlane;
    BinkPlaneBuffer cRPlane;
    BinkPlaneBuffer cBPlane;
    BinkPlaneBuffer APlane;
};

// Host-side frame buffer descriptor exchanged via
// BinkGetFrameBuffersInfo / BinkRegisterFrameBuffers.
struct BinkFrameBuffers {
    int32_t TotalFrames;
    uint32_t YABufferWidth;
    uint32_t YABufferHeight;
    uint32_t cRcBBufferWidth;
    uint32_t cRcBBufferHeight;
    uint32_t FrameNum;
    BinkFrameBufferSet Frames[2];
};

// Clean-room dual-arch (Win32 x86 + Native AMD64 x64) Bink playback handle.
// Leading scalar fields preserve the public Bink header layout (Width..FrameRateDiv).
struct BinkHandle {
    uint32_t Width;
    uint32_t Height;
    uint32_t Frames;
    uint32_t FrameNum;
    uint32_t LastFrameNum;
    uint32_t FrameRate;
    uint32_t FrameRateDiv;
    uint32_t ReadError;
    uint32_t OpenFlags;
    uint32_t BinkType;
    uint32_t Size;
    uint32_t FrameSize;
    uint32_t SndSize;
    uint32_t Paused;
    int32_t Volume;
    uint32_t ActiveMode;
    uint32_t FrameCounter;
    uint32_t Reserved0;
    void* PassthroughHandle;
    void* RegisteredFbSet;
    uint8_t* RgbaBuffer;
    uint32_t RgbaBufferBytes;
    uint32_t Reserved1;
};

// Mode configuration & diagnostics.
uint32_t bink_shim_resolve_mode_from_env();
void bink_shim_set_mode(uint32_t mode);
uint32_t bink_shim_get_mode();
uint32_t bink_shim_is_passthrough_loaded();
uint32_t bink_shim_is_ffmpeg_available();
uint32_t bink_shim_reset_state();
uint32_t bink_shim_compute_checksum(const uint8_t* data, uint32_t byte_count);

// Exact 12 Bink API entrypoints imported from binkw32.dll by BFBC2Game.exe:
//   1. _BinkOpen@8
//   2. _BinkPause@8
//   3. _BinkSetVolume@12
//   4. _BinkGoto@12
//   5. _BinkNextFrame@4
//   6. _BinkDoFrame@4
//   7. _BinkWait@4
//   8. _BinkOpenWaveOut@4
//   9. _BinkSetSoundSystem@8
//  10. _BinkGetFrameBuffersInfo@8
//  11. _BinkRegisterFrameBuffers@8
//  12. _BinkClose@4
BinkHandle* BinkOpen(const char* name, uint32_t flags);
int32_t BinkPause(BinkHandle* bnk, int32_t pause);
void BinkSetVolume(BinkHandle* bnk, uint32_t track_id, int32_t volume);
void BinkGoto(BinkHandle* bnk, uint32_t frame, int32_t flags);
void BinkNextFrame(BinkHandle* bnk);
int32_t BinkDoFrame(BinkHandle* bnk);
int32_t BinkWait(BinkHandle* bnk);
void* BinkOpenWaveOut(uintptr_t param);
int32_t BinkSetSoundSystem(void* (*open_fn)(uintptr_t), uintptr_t param);
void BinkGetFrameBuffersInfo(BinkHandle* bnk, BinkFrameBuffers* fbset);
void BinkRegisterFrameBuffers(BinkHandle* bnk, BinkFrameBuffers* fbset);
void BinkClose(BinkHandle* bnk);

// Additional standard Bink CPU RGBA blit helper for software frame-buffer consumers.
int32_t BinkCopyToBuffer(
    BinkHandle* bnk,
    void* dest,
    int32_t dest_pitch,
    uint32_t dest_height,
    uint32_t dest_x,
    uint32_t dest_y,
    uint32_t flags);

} // namespace win2win::bink
