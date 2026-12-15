
#pragma once
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace wr {

enum class FaultKind;

namespace detail {
std::string quote_wide(std::u16string_view text);
const char* fault_name(FaultKind kind);
}

class ProcessDiagnostics {
public:
    explicit ProcessDiagnostics(unsigned interval_ms,std::string image_sha256);
    ~ProcessDiagnostics();
    void stop();
    void progress(std::uint32_t pc,std::uint32_t thread,std::uint64_t instructions,std::uint64_t api_calls,std::size_t workers);
    void phase(std::uint32_t pc,std::uint32_t thread,std::uint64_t instructions,std::uint64_t api_calls,std::size_t workers);
    void api_begin(std::uint64_t sequence,std::uint32_t caller,std::uint32_t thread,
                   const std::string& api,const std::vector<std::uint32_t>& arguments,bool retained);
    void api_park(std::uint64_t sequence);
    void api_end(std::uint64_t sequence,std::uint32_t result);
    void indirect(bool call,std::uint32_t source,std::uint32_t target,std::uint32_t thread);
    std::string snapshot() const;

private:
    using Clock=std::chrono::steady_clock;
    struct Position {
        std::uint32_t pc{},thread{};
        std::uint64_t instructions{},api_calls{};
        std::size_t workers{};
    };
    struct Phase {
        Position at;
        std::uint64_t wall{};
        std::optional<std::uint64_t> cpu;
    };
    struct Transfer {
        std::uint32_t caller,thread;
        std::string api;
        std::vector<std::uint32_t> arguments;
        std::uint64_t start;
        bool retained,parked{};
    };
    const std::string image_sha256_;
    const Clock::time_point start_=Clock::now();
    const std::optional<std::uint64_t> cpu_start_;
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    bool stopping_{};
    Position current_;
    Phase phase_;
    std::uint64_t skipped_phases_{},skipped_open_apis_{};
    std::deque<Phase> phases_;
    std::map<std::uint64_t,Transfer> active_;
    std::deque<std::string> events_;
    std::map<std::uint32_t,std::string> last_indirect_;
    std::thread sampler_;

    std::uint64_t wall_ms() const;
    std::optional<std::uint64_t> cpu_ms() const;
    void append(std::string event);
    void sample(unsigned interval_ms);
    static std::string transfer(const char* kind,std::uint64_t sequence,const Transfer& row,
                                std::uint64_t wall,std::optional<std::uint32_t> result={});
};

}
