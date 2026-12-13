#include <array>
#include <barrier>
#include <cstddef>
#include <cstdio>
#include <thread>

extern "C" unsigned recovered_entry();

int main() {
    constexpr std::size_t worker_count = 4;
    std::array<std::array<unsigned, 2>, worker_count + 1> results{};
    std::barrier phase(static_cast<std::ptrdiff_t>(worker_count + 1));
    results[0][0] = recovered_entry();

    std::array<std::thread, worker_count> workers;
    for (std::size_t index = 0; index < worker_count; ++index) {
        workers[index] = std::thread([&, index] {
            auto& row = results[index + 1];
            row[0] = recovered_entry();
            phase.arrive_and_wait();
            row[1] = recovered_entry();
        });
    }
    phase.arrive_and_wait();
    results[0][1] = recovered_entry();
    for (auto& worker : workers) worker.join();

    bool matched = true;
    for (std::size_t index = 0; index < results.size(); ++index) {
        const auto [first, second] = results[index];
        std::printf("%zu %08x %08x\n", index, first, second);
        matched = matched && first == 0x12340020u && second == 0x12340021u;
    }
    return matched ? 0 : 1;
}
