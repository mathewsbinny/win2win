#pragma once
#include <memory>
#include <string>

namespace wr {
class Process;

class Direct3D9Backend {
public:
    virtual ~Direct3D9Backend()=default;
    virtual void shutdown() noexcept=0;
    virtual std::string report() const=0;
};

std::unique_ptr<Direct3D9Backend> install_direct3d9(Process&);
}
