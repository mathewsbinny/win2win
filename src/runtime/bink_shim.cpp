#include "bink_shim.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace win2win::bink {

namespace {

#if defined(_WIN32) && !defined(_M_X64) && !defined(__x86_64__)
#define W2W_BINK_NATIVE_CALL __stdcall
constexpr const char* kNativeBinkDllName = "binkw32.dll";
#else
#define W2W_BINK_NATIVE_CALL
constexpr const char* kNativeBinkDllName = "binkw64.dll";
#endif

using NativeBinkOpenFn = void*(W2W_BINK_NATIVE_CALL*)(const char*, uint32_t);
using NativeBinkPauseFn = int32_t(W2W_BINK_NATIVE_CALL*)(void*, int32_t);
using NativeBinkSetVolumeFn = void(W2W_BINK_NATIVE_CALL*)(void*, uint32_t, int32_t);
using NativeBinkGotoFn = void(W2W_BINK_NATIVE_CALL*)(void*, uint32_t, int32_t);
using NativeBinkNextFrameFn = void(W2W_BINK_NATIVE_CALL*)(void*);
using NativeBinkDoFrameFn = int32_t(W2W_BINK_NATIVE_CALL*)(void*);
using NativeBinkWaitFn = int32_t(W2W_BINK_NATIVE_CALL*)(void*);
using NativeBinkOpenWaveOutFn = void*(W2W_BINK_NATIVE_CALL*)(uintptr_t);
using NativeBinkSetSoundSystemFn = int32_t(W2W_BINK_NATIVE_CALL*)(void* (*)(uintptr_t), uintptr_t);
using NativeBinkGetFrameBuffersInfoFn = void(W2W_BINK_NATIVE_CALL*)(void*, BinkFrameBuffers*);
using NativeBinkRegisterFrameBuffersFn = void(W2W_BINK_NATIVE_CALL*)(void*, BinkFrameBuffers*);
using NativeBinkCloseFn = void(W2W_BINK_NATIVE_CALL*)(void*);
using NativeBinkCopyToBufferFn = int32_t(W2W_BINK_NATIVE_CALL*)(
    void*,
    void*,
    int32_t,
    uint32_t,
    uint32_t,
    uint32_t,
    uint32_t);

struct PassthroughTable {
#ifdef _WIN32
    HMODULE module = nullptr;
#endif
    bool attempted = false;
    bool loaded = false;
    NativeBinkOpenFn open = nullptr;
    NativeBinkPauseFn pause = nullptr;
    NativeBinkSetVolumeFn set_volume = nullptr;
    NativeBinkGotoFn goto_frame = nullptr;
    NativeBinkNextFrameFn next_frame = nullptr;
    NativeBinkDoFrameFn do_frame = nullptr;
    NativeBinkWaitFn wait = nullptr;
    NativeBinkOpenWaveOutFn open_wave_out = nullptr;
    NativeBinkSetSoundSystemFn set_sound_system = nullptr;
    NativeBinkGetFrameBuffersInfoFn get_frame_buffers_info = nullptr;
    NativeBinkRegisterFrameBuffersFn register_frame_buffers = nullptr;
    NativeBinkCloseFn close = nullptr;
    NativeBinkCopyToBufferFn copy_to_buffer = nullptr;
};

struct ShimState {
    std::mutex mutex;
    bool mode_overridden = false;
    uint32_t mode = BINK_SHIM_MODE_SKIP;
    void* (*sound_open_fn)(uintptr_t) = nullptr;
    uintptr_t sound_param = 0;
    PassthroughTable passthrough;
};

ShimState& state() {
    static ShimState instance;
    return instance;
}

std::string read_env_var(const char* name) {
#ifdef _WIN32
    char stack_buf[256] = {};
    DWORD len = GetEnvironmentVariableA(name, stack_buf, static_cast<DWORD>(sizeof(stack_buf)));
    if (len == 0u || len >= sizeof(stack_buf)) {
        return {};
    }
    return std::string(stack_buf, len);
#else
    static_cast<void>(name);
    return {};
#endif
}

std::string to_lower_ascii(std::string text) {
    for (char& ch : text) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return text;
}

bool probe_ffmpeg_on_path() {
#ifdef _WIN32
    char resolved[MAX_PATH] = {};
    DWORD len = SearchPathA(nullptr, "ffmpeg.exe", nullptr, MAX_PATH, resolved, nullptr);
    return len > 0u && len < MAX_PATH;
#else
    return false;
#endif
}

#ifdef _WIN32
template <typename FnPtr>
bool resolve_proc(HMODULE mod, const char* primary_name, const char* fallback_name, FnPtr& out_fn) {
    FARPROC proc = GetProcAddress(mod, primary_name);
    if (proc == nullptr && fallback_name != nullptr) {
        proc = GetProcAddress(mod, fallback_name);
    }
    if (proc == nullptr) {
        out_fn = nullptr;
        return false;
    }
    out_fn = reinterpret_cast<FnPtr>(proc);
    return true;
}
#endif

void unload_passthrough_locked(ShimState& st) {
#ifdef _WIN32
    if (st.passthrough.module != nullptr) {
        FreeLibrary(st.passthrough.module);
        st.passthrough.module = nullptr;
    }
#endif
    st.passthrough.attempted = false;
    st.passthrough.loaded = false;
    st.passthrough.open = nullptr;
    st.passthrough.pause = nullptr;
    st.passthrough.set_volume = nullptr;
    st.passthrough.goto_frame = nullptr;
    st.passthrough.next_frame = nullptr;
    st.passthrough.do_frame = nullptr;
    st.passthrough.wait = nullptr;
    st.passthrough.open_wave_out = nullptr;
    st.passthrough.set_sound_system = nullptr;
    st.passthrough.get_frame_buffers_info = nullptr;
    st.passthrough.register_frame_buffers = nullptr;
    st.passthrough.close = nullptr;
    st.passthrough.copy_to_buffer = nullptr;
}

bool ensure_passthrough_loaded_locked(ShimState& st) {
    if (st.passthrough.attempted) {
        return st.passthrough.loaded;
    }
    st.passthrough.attempted = true;
#ifdef _WIN32
    HMODULE mod = LoadLibraryA(kNativeBinkDllName);
    if (mod == nullptr) {
        st.passthrough.loaded = false;
        return false;
    }
#if defined(_M_X64) || defined(__x86_64__)
    const bool ok =
        resolve_proc(mod, "BinkOpen", nullptr, st.passthrough.open) &&
        resolve_proc(mod, "BinkPause", nullptr, st.passthrough.pause) &&
        resolve_proc(mod, "BinkSetVolume", nullptr, st.passthrough.set_volume) &&
        resolve_proc(mod, "BinkGoto", nullptr, st.passthrough.goto_frame) &&
        resolve_proc(mod, "BinkNextFrame", nullptr, st.passthrough.next_frame) &&
        resolve_proc(mod, "BinkDoFrame", nullptr, st.passthrough.do_frame) &&
        resolve_proc(mod, "BinkWait", nullptr, st.passthrough.wait) &&
        resolve_proc(mod, "BinkOpenWaveOut", nullptr, st.passthrough.open_wave_out) &&
        resolve_proc(mod, "BinkSetSoundSystem", nullptr, st.passthrough.set_sound_system) &&
        resolve_proc(mod, "BinkGetFrameBuffersInfo", nullptr, st.passthrough.get_frame_buffers_info) &&
        resolve_proc(mod, "BinkRegisterFrameBuffers", nullptr, st.passthrough.register_frame_buffers) &&
        resolve_proc(mod, "BinkClose", nullptr, st.passthrough.close);
    static_cast<void>(resolve_proc(mod, "BinkCopyToBuffer", nullptr, st.passthrough.copy_to_buffer));
#else
    const bool ok =
        resolve_proc(mod, "_BinkOpen@8", "BinkOpen", st.passthrough.open) &&
        resolve_proc(mod, "_BinkPause@8", "BinkPause", st.passthrough.pause) &&
        resolve_proc(mod, "_BinkSetVolume@12", "BinkSetVolume", st.passthrough.set_volume) &&
        resolve_proc(mod, "_BinkGoto@12", "BinkGoto", st.passthrough.goto_frame) &&
        resolve_proc(mod, "_BinkNextFrame@4", "BinkNextFrame", st.passthrough.next_frame) &&
        resolve_proc(mod, "_BinkDoFrame@4", "BinkDoFrame", st.passthrough.do_frame) &&
        resolve_proc(mod, "_BinkWait@4", "BinkWait", st.passthrough.wait) &&
        resolve_proc(mod, "_BinkOpenWaveOut@4", "BinkOpenWaveOut", st.passthrough.open_wave_out) &&
        resolve_proc(mod, "_BinkSetSoundSystem@8", "BinkSetSoundSystem", st.passthrough.set_sound_system) &&
        resolve_proc(mod, "_BinkGetFrameBuffersInfo@8", "BinkGetFrameBuffersInfo", st.passthrough.get_frame_buffers_info) &&
        resolve_proc(mod, "_BinkRegisterFrameBuffers@8", "BinkRegisterFrameBuffers", st.passthrough.register_frame_buffers) &&
        resolve_proc(mod, "_BinkClose@4", "BinkClose", st.passthrough.close);
    static_cast<void>(resolve_proc(mod, "_BinkCopyToBuffer@28", "BinkCopyToBuffer", st.passthrough.copy_to_buffer));
#endif
    if (!ok) {
        FreeLibrary(mod);
        unload_passthrough_locked(st);
        st.passthrough.attempted = true;
        st.passthrough.loaded = false;
        return false;
    }
    st.passthrough.module = mod;
    st.passthrough.loaded = true;
    return true;
#else
    st.passthrough.loaded = false;
    return false;
#endif
}

uint32_t resolve_active_mode_locked(ShimState& st) {
    if (st.mode_overridden) {
        return st.mode;
    }
    const std::string raw = to_lower_ascii(read_env_var("WIN2WIN_BINK_MODE"));
    if (raw == "passthrough") {
        return BINK_SHIM_MODE_PASSTHROUGH;
    }
    if (raw == "ffmpeg") {
        return BINK_SHIM_MODE_FFMPEG;
    }
    return BINK_SHIM_MODE_SKIP;
}

bool try_read_bik_header_dimensions(
    const char* name,
    uint32_t& out_width,
    uint32_t& out_height,
    uint32_t& out_frames,
    uint32_t& out_rate,
    uint32_t& out_rate_div) {
    if (name == nullptr || name[0] == '\0') {
        return false;
    }
    std::ifstream in(name, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    uint8_t header[40] = {};
    in.read(reinterpret_cast<char*>(header), sizeof(header));
    if (in.gcount() < 36) {
        return false;
    }
    // Standard Bink container magic: "BIK" or "KB2".
    const bool is_bik = (header[0] == 'B' && header[1] == 'I' && header[2] == 'K') ||
                        (header[0] == 'K' && header[1] == 'B' && header[2] == '2');
    if (!is_bik) {
        return false;
    }
    auto read_le32 = [&header](size_t offset) -> uint32_t {
        return static_cast<uint32_t>(header[offset]) |
               (static_cast<uint32_t>(header[offset + 1]) << 8u) |
               (static_cast<uint32_t>(header[offset + 2]) << 16u) |
               (static_cast<uint32_t>(header[offset + 3]) << 24u);
    };
    const uint32_t frames = read_le32(8);
    const uint32_t width = read_le32(20);
    const uint32_t height = read_le32(24);
    const uint32_t rate = read_le32(28);
    const uint32_t rate_div = read_le32(32);
    if (width == 0u || width > 4096u || height == 0u || height > 4096u) {
        return false;
    }
    out_width = width;
    out_height = height;
    out_frames = (frames > 0u) ? frames : BINK_DEFAULT_FRAMES;
    out_rate = (rate > 0u) ? rate : BINK_DEFAULT_FRAMERATE;
    out_rate_div = (rate_div > 0u) ? rate_div : BINK_DEFAULT_FRAMERATE_DIV;
    return true;
}

void fill_deterministic_rgba(uint8_t* rgba, uint32_t width, uint32_t height, uint32_t frame_num) {
    if (rgba == nullptr || width == 0u || height == 0u) {
        return;
    }
    // Deterministic solid opaque black frame (0x00, 0x00, 0x00, 0xFF) for clean intro skip.
    static_cast<void>(frame_num);
    const size_t pixel_count = static_cast<size_t>(width) * static_cast<size_t>(height);
    for (size_t i = 0; i < pixel_count; ++i) {
        const size_t base = i * 4u;
        rgba[base + 0u] = 0x00u;
        rgba[base + 1u] = 0x00u;
        rgba[base + 2u] = 0x00u;
        rgba[base + 3u] = 0xFFu;
    }
}

void fill_plane_constant(const BinkPlaneBuffer& plane, uint32_t width, uint32_t height, uint8_t value) {
    if (plane.Buffer == nullptr || width == 0u || height == 0u) {
        return;
    }
    const uint32_t pitch = (plane.BufferPitch >= width) ? plane.BufferPitch : width;
    auto* dst = static_cast<uint8_t*>(plane.Buffer);
    for (uint32_t row = 0u; row < height; ++row) {
        std::memset(dst + static_cast<size_t>(row) * static_cast<size_t>(pitch), value, width);
    }
}

void fill_registered_frame_buffers(BinkHandle* bnk) {
    if (bnk == nullptr || bnk->RegisteredFbSet == nullptr) {
        return;
    }
    auto* fbset = static_cast<BinkFrameBuffers*>(bnk->RegisteredFbSet);
    const uint32_t slot_count = (fbset->TotalFrames >= 2) ? 2u : 1u;
    const uint32_t slot = (bnk->FrameNum > 0u) ? ((bnk->FrameNum - 1u) % slot_count) : 0u;
    fbset->FrameNum = slot;
    const BinkFrameBufferSet& target = fbset->Frames[slot];
    // Standard studio-swing black in YCbCr: Y=16 (0x10), cR=128 (0x80), cB=128 (0x80), A=255 (0xFF).
    fill_plane_constant(target.YPlane, fbset->YABufferWidth, fbset->YABufferHeight, 0x10u);
    fill_plane_constant(target.cRPlane, fbset->cRcBBufferWidth, fbset->cRcBBufferHeight, 0x80u);
    fill_plane_constant(target.cBPlane, fbset->cRcBBufferWidth, fbset->cRcBBufferHeight, 0x80u);
    fill_plane_constant(target.APlane, fbset->YABufferWidth, fbset->YABufferHeight, 0xFFu);
}

void sync_passthrough_header_fields(BinkHandle* bnk) {
    if (bnk == nullptr || bnk->PassthroughHandle == nullptr) {
        return;
    }
    // Mirror the leading 7 public uint32_t fields (Width..FrameRateDiv) from the native BINK struct.
    const auto* native_words = static_cast<const uint32_t*>(bnk->PassthroughHandle);
    bnk->Width = native_words[0];
    bnk->Height = native_words[1];
    bnk->Frames = native_words[2];
    bnk->FrameNum = native_words[3];
    bnk->LastFrameNum = native_words[4];
    bnk->FrameRate = native_words[5];
    bnk->FrameRateDiv = native_words[6];
}

} // namespace

uint32_t bink_shim_resolve_mode_from_env() {
    const std::string raw = to_lower_ascii(read_env_var("WIN2WIN_BINK_MODE"));
    if (raw == "passthrough") {
        return BINK_SHIM_MODE_PASSTHROUGH;
    }
    if (raw == "ffmpeg") {
        return BINK_SHIM_MODE_FFMPEG;
    }
    return BINK_SHIM_MODE_SKIP;
}

void bink_shim_set_mode(uint32_t mode) {
    ShimState& st = state();
    std::lock_guard<std::mutex> lock(st.mutex);
    st.mode_overridden = true;
    if (mode <= BINK_SHIM_MODE_FFMPEG) {
        st.mode = mode;
    } else {
        st.mode = BINK_SHIM_MODE_SKIP;
    }
}

uint32_t bink_shim_get_mode() {
    ShimState& st = state();
    std::lock_guard<std::mutex> lock(st.mutex);
    return resolve_active_mode_locked(st);
}

uint32_t bink_shim_is_passthrough_loaded() {
    ShimState& st = state();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.passthrough.loaded ? 1u : 0u;
}

uint32_t bink_shim_is_ffmpeg_available() {
    return probe_ffmpeg_on_path() ? 1u : 0u;
}

uint32_t bink_shim_reset_state() {
    ShimState& st = state();
    std::lock_guard<std::mutex> lock(st.mutex);
    unload_passthrough_locked(st);
    st.mode_overridden = false;
    st.mode = BINK_SHIM_MODE_SKIP;
    st.sound_open_fn = nullptr;
    st.sound_param = 0;
    return 1u;
}

uint32_t bink_shim_compute_checksum(const uint8_t* data, uint32_t byte_count) {
    uint32_t hash = 2166136261u;
    if (data == nullptr || byte_count == 0u) {
        return hash;
    }
    for (uint32_t i = 0u; i < byte_count; ++i) {
        hash ^= static_cast<uint32_t>(data[i]);
        hash *= 16777619u;
    }
    return hash;
}

BinkHandle* BinkOpen(const char* name, uint32_t flags) {
    ShimState& st = state();
    uint32_t requested_mode = BINK_SHIM_MODE_SKIP;
    NativeBinkOpenFn passthrough_open = nullptr;
    {
        std::lock_guard<std::mutex> lock(st.mutex);
        requested_mode = resolve_active_mode_locked(st);
        if (requested_mode == BINK_SHIM_MODE_PASSTHROUGH && ensure_passthrough_loaded_locked(st)) {
            passthrough_open = st.passthrough.open;
        }
    }

    auto* bnk = new BinkHandle{};
    bnk->Width = BINK_DEFAULT_WIDTH;
    bnk->Height = BINK_DEFAULT_HEIGHT;
    bnk->Frames = BINK_DEFAULT_FRAMES;
    bnk->FrameNum = 1u;
    bnk->LastFrameNum = 0u;
    bnk->FrameRate = BINK_DEFAULT_FRAMERATE;
    bnk->FrameRateDiv = BINK_DEFAULT_FRAMERATE_DIV;
    bnk->ReadError = 0u;
    bnk->OpenFlags = flags;
    bnk->BinkType = 0u;
    bnk->Size = 0u;
    bnk->FrameSize = 0u;
    bnk->SndSize = 0u;
    bnk->Paused = 0u;
    bnk->Volume = 32768;
    bnk->ActiveMode = BINK_SHIM_MODE_SKIP;
    bnk->FrameCounter = 0u;
    bnk->Reserved0 = 0u;
    bnk->PassthroughHandle = nullptr;
    bnk->RegisteredFbSet = nullptr;
    bnk->RgbaBuffer = nullptr;
    bnk->RgbaBufferBytes = 0u;
    bnk->Reserved1 = 0u;

    if (passthrough_open != nullptr && name != nullptr) {
        void* native_handle = passthrough_open(name, flags);
        if (native_handle != nullptr) {
            bnk->PassthroughHandle = native_handle;
            bnk->ActiveMode = BINK_SHIM_MODE_PASSTHROUGH;
            sync_passthrough_header_fields(bnk);
            return bnk;
        }
    }

    if (requested_mode == BINK_SHIM_MODE_FFMPEG && probe_ffmpeg_on_path()) {
        // Optional ffmpeg probe: parse real .bik dimensions when present; otherwise
        // cleanly fall back to deterministic skip dimensions.
        uint32_t w = BINK_DEFAULT_WIDTH;
        uint32_t h = BINK_DEFAULT_HEIGHT;
        uint32_t f = BINK_DEFAULT_FRAMES;
        uint32_t r = BINK_DEFAULT_FRAMERATE;
        uint32_t rd = BINK_DEFAULT_FRAMERATE_DIV;
        if (try_read_bik_header_dimensions(name, w, h, f, r, rd)) {
            bnk->Width = w;
            bnk->Height = h;
            bnk->Frames = f;
            bnk->FrameRate = r;
            bnk->FrameRateDiv = rd;
            bnk->ActiveMode = BINK_SHIM_MODE_FFMPEG;
        } else {
            bnk->ActiveMode = BINK_SHIM_MODE_SKIP;
        }
    } else {
        // Skip mode (or graceful fallback when passthrough DLL / ffmpeg is absent).
        bnk->ActiveMode = BINK_SHIM_MODE_SKIP;
    }

    const size_t bytes = static_cast<size_t>(bnk->Width) * static_cast<size_t>(bnk->Height) * 4u;
    bnk->RgbaBuffer = new uint8_t[bytes];
    bnk->RgbaBufferBytes = static_cast<uint32_t>(bytes);
    fill_deterministic_rgba(bnk->RgbaBuffer, bnk->Width, bnk->Height, bnk->FrameNum);
    return bnk;
}

int32_t BinkPause(BinkHandle* bnk, int32_t pause) {
    if (bnk == nullptr) {
        return 0;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkPauseFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.pause;
        }
        if (fn != nullptr) {
            const int32_t res = fn(bnk->PassthroughHandle, pause);
            bnk->Paused = (res != 0) ? 1u : 0u;
            return res;
        }
    }
    bnk->Paused = (pause != 0) ? 1u : 0u;
    return static_cast<int32_t>(bnk->Paused);
}

void BinkSetVolume(BinkHandle* bnk, uint32_t track_id, int32_t volume) {
    if (bnk == nullptr) {
        return;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkSetVolumeFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.set_volume;
        }
        if (fn != nullptr) {
            fn(bnk->PassthroughHandle, track_id, volume);
        }
    }
    static_cast<void>(track_id);
    bnk->Volume = std::clamp(volume, 0, 65536);
}

void BinkGoto(BinkHandle* bnk, uint32_t frame, int32_t flags) {
    if (bnk == nullptr) {
        return;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkGotoFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.goto_frame;
        }
        if (fn != nullptr) {
            fn(bnk->PassthroughHandle, frame, flags);
            sync_passthrough_header_fields(bnk);
            return;
        }
    }
    static_cast<void>(flags);
    const uint32_t max_frame = (bnk->Frames > 0u) ? bnk->Frames : 1u;
    if (frame < 1u) {
        bnk->FrameNum = 1u;
    } else if (frame > max_frame) {
        bnk->FrameNum = max_frame;
    } else {
        bnk->FrameNum = frame;
    }
}

void BinkNextFrame(BinkHandle* bnk) {
    if (bnk == nullptr) {
        return;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkNextFrameFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.next_frame;
        }
        if (fn != nullptr) {
            fn(bnk->PassthroughHandle);
            sync_passthrough_header_fields(bnk);
            return;
        }
    }
    if (bnk->Paused != 0u) {
        return;
    }
    if (bnk->FrameNum < bnk->Frames) {
        bnk->FrameNum += 1u;
    } else {
        bnk->FrameNum = 1u;
    }
}

int32_t BinkDoFrame(BinkHandle* bnk) {
    if (bnk == nullptr) {
        return 0;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkDoFrameFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.do_frame;
        }
        if (fn != nullptr) {
            const int32_t res = fn(bnk->PassthroughHandle);
            sync_passthrough_header_fields(bnk);
            return res;
        }
    }
    bnk->LastFrameNum = bnk->FrameNum;
    bnk->FrameCounter += 1u;
    fill_deterministic_rgba(bnk->RgbaBuffer, bnk->Width, bnk->Height, bnk->FrameNum);
    fill_registered_frame_buffers(bnk);
    return 0;
}

int32_t BinkWait(BinkHandle* bnk) {
    if (bnk == nullptr) {
        return 0;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkWaitFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.wait;
        }
        if (fn != nullptr) {
            return fn(bnk->PassthroughHandle);
        }
    }
    // In skip / ffmpeg-fallback mode, frames are immediately ready so intro movies never stall.
    return 0;
}

void* BinkOpenWaveOut(uintptr_t param) {
    NativeBinkOpenWaveOutFn fn = nullptr;
    {
        ShimState& st = state();
        std::lock_guard<std::mutex> lock(st.mutex);
        if (resolve_active_mode_locked(st) == BINK_SHIM_MODE_PASSTHROUGH &&
            ensure_passthrough_loaded_locked(st)) {
            fn = st.passthrough.open_wave_out;
        }
    }
    if (fn != nullptr) {
        return fn(param);
    }
    static_cast<void>(param);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(0x57415645u));
}

int32_t BinkSetSoundSystem(void* (*open_fn)(uintptr_t), uintptr_t param) {
    NativeBinkSetSoundSystemFn fn = nullptr;
    {
        ShimState& st = state();
        std::lock_guard<std::mutex> lock(st.mutex);
        st.sound_open_fn = open_fn;
        st.sound_param = param;
        if (resolve_active_mode_locked(st) == BINK_SHIM_MODE_PASSTHROUGH &&
            ensure_passthrough_loaded_locked(st)) {
            fn = st.passthrough.set_sound_system;
        }
    }
    if (fn != nullptr) {
        return fn(open_fn, param);
    }
    return 1;
}

void BinkGetFrameBuffersInfo(BinkHandle* bnk, BinkFrameBuffers* fbset) {
    if (bnk == nullptr || fbset == nullptr) {
        return;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkGetFrameBuffersInfoFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.get_frame_buffers_info;
        }
        if (fn != nullptr) {
            fn(bnk->PassthroughHandle, fbset);
            return;
        }
    }
    std::memset(fbset, 0, sizeof(BinkFrameBuffers));
    fbset->TotalFrames = 2;
    fbset->YABufferWidth = bnk->Width;
    fbset->YABufferHeight = bnk->Height;
    fbset->cRcBBufferWidth = (bnk->Width + 1u) / 2u;
    fbset->cRcBBufferHeight = (bnk->Height + 1u) / 2u;
    fbset->FrameNum = 0u;
    for (int32_t i = 0; i < 2; ++i) {
        fbset->Frames[i].YPlane.Allocate = 1u;
        fbset->Frames[i].cRPlane.Allocate = 1u;
        fbset->Frames[i].cBPlane.Allocate = 1u;
        fbset->Frames[i].APlane.Allocate = 0u;
    }
}

void BinkRegisterFrameBuffers(BinkHandle* bnk, BinkFrameBuffers* fbset) {
    if (bnk == nullptr) {
        return;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkRegisterFrameBuffersFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.register_frame_buffers;
        }
        if (fn != nullptr) {
            fn(bnk->PassthroughHandle, fbset);
            return;
        }
    }
    bnk->RegisteredFbSet = fbset;
}

void BinkClose(BinkHandle* bnk) {
    if (bnk == nullptr) {
        return;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkCloseFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.close;
        }
        if (fn != nullptr) {
            fn(bnk->PassthroughHandle);
        }
        bnk->PassthroughHandle = nullptr;
    }
    delete[] bnk->RgbaBuffer;
    bnk->RgbaBuffer = nullptr;
    bnk->RgbaBufferBytes = 0u;
    bnk->RegisteredFbSet = nullptr;
    delete bnk;
}

int32_t BinkCopyToBuffer(
    BinkHandle* bnk,
    void* dest,
    int32_t dest_pitch,
    uint32_t dest_height,
    uint32_t dest_x,
    uint32_t dest_y,
    uint32_t flags) {
    if (bnk == nullptr || dest == nullptr || dest_pitch <= 0 || dest_height == 0u) {
        return 0;
    }
    if (bnk->PassthroughHandle != nullptr) {
        NativeBinkCopyToBufferFn fn = nullptr;
        {
            ShimState& st = state();
            std::lock_guard<std::mutex> lock(st.mutex);
            fn = st.passthrough.copy_to_buffer;
        }
        if (fn != nullptr) {
            return fn(bnk->PassthroughHandle, dest, dest_pitch, dest_height, dest_x, dest_y, flags);
        }
    }
    static_cast<void>(flags);
    if (bnk->RgbaBuffer == nullptr) {
        return 0;
    }
    if (dest_y >= dest_height) {
        return 0;
    }
    const uint32_t pitch_u32 = static_cast<uint32_t>(dest_pitch);
    const uint32_t x_byte_offset = dest_x * 4u;
    if (x_byte_offset >= pitch_u32) {
        return 0;
    }
    const uint32_t max_copy_rows = std::min(bnk->Height, dest_height - dest_y);
    const uint32_t src_row_bytes = bnk->Width * 4u;
    const uint32_t dst_avail_bytes = pitch_u32 - x_byte_offset;
    const uint32_t copy_bytes = std::min(src_row_bytes, dst_avail_bytes);
    auto* dst_base = static_cast<uint8_t*>(dest);
    for (uint32_t row = 0u; row < max_copy_rows; ++row) {
        const uint8_t* src_row = bnk->RgbaBuffer + static_cast<size_t>(row) * static_cast<size_t>(src_row_bytes);
        uint8_t* dst_row = dst_base + static_cast<size_t>(dest_y + row) * static_cast<size_t>(pitch_u32) + x_byte_offset;
        std::memcpy(dst_row, src_row, copy_bytes);
    }
    return 0;
}

} // namespace win2win::bink
