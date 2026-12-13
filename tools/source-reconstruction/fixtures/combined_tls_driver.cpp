#include <array>
#include <barrier>
#include <cstddef>
#include <cstdio>
#include <thread>

extern "C" unsigned recovered_entry();
extern "C" unsigned recovered_process_state();
extern "C" unsigned recovered_attach_count();
extern "C" unsigned recovered_detach_count();

int main() {
    constexpr std::size_t worker_count = 4;
    std::array<std::array<unsigned, 2>, worker_count + 1> results{};
    std::barrier arrived(static_cast<std::ptrdiff_t>(worker_count + 1));
    std::barrier resume(static_cast<std::ptrdiff_t>(worker_count + 1));

    const auto state = recovered_process_state();
    const auto startup_attached = recovered_attach_count();
    const auto startup_detached = recovered_detach_count();
    results[0][0] = recovered_entry();

    std::array<std::thread, worker_count> workers;
    for (std::size_t index = 0; index < worker_count; ++index) {
        workers[index] = std::thread([&, index] {
            auto& row = results[index + 1];
            row[0] = recovered_entry();
            arrived.arrive_and_wait();
            resume.arrive_and_wait();
            row[1] = recovered_entry();
        });
    }
    arrived.arrive_and_wait();
    const auto active_attached = recovered_attach_count();
    const auto active_detached = recovered_detach_count();
    resume.arrive_and_wait();
    results[0][1] = recovered_entry();
    for (auto& worker : workers) worker.join();

    const auto final_attached = recovered_attach_count();
    const auto final_detached = recovered_detach_count();
    std::printf("startup %08x %u %u\n", state, startup_attached, startup_detached);
    std::printf("active %u %u\n", active_attached, active_detached);
    std::printf("joined %u %u\n", final_attached, final_detached);
    bool matched = state == 0x1f2e3d4cu && startup_attached == 0 && startup_detached == 0
        && active_attached == worker_count && active_detached == 0
        && final_attached == worker_count && final_detached == worker_count;
    for (std::size_t index = 0; index < results.size(); ++index) {
        const auto [first, second] = results[index];
        std::printf("thread %zu %08x %08x\n", index, first, second);
        matched = matched && first == 0x12340020u && second == 0x12340021u;
    }
    return matched ? 0 : 1;
}
