#pragma once
#include <memory>
namespace wr {
class Process;
class WaveAudioBackend {
public:
    virtual ~WaveAudioBackend() = default;
    virtual void poll() = 0;
    virtual bool has_notifications() const = 0;
    virtual bool has_pending_buffers() const = 0;
};
std::unique_ptr<WaveAudioBackend> install_wave_audio(Process& process);
}
