#pragma once
#include <memory>
namespace wr {
class Process;
class WinsockBackend {
public:
    virtual ~WinsockBackend() = default;
    virtual void poll(bool force) = 0;
    virtual bool has_pending_io() const = 0;
};
std::unique_ptr<WinsockBackend> install_winsock(Process& process);
}
