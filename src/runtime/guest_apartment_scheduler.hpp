namespace {
constexpr U32 apartment_disconnected = 0x80010108u;
constexpr U32 apartment_call_pending = 0x80010115u;
constexpr U32 apartment_call_rejected = 0x80010001u;
}

Process::ThreadSettings* Process::guest_thread_settings_by_id(U32 id) {
    if (id == 1) return &main_thread_settings_;
    for (const auto& [handle, worker] : workers_) {
        (void)handle;
        if (worker->id == id && !worker->finished && !worker->exit_code) return &worker->settings;
    }
    return nullptr;
}

bool Process::pump_guest_apartment() {
    auto& thread = *guest_thread_settings(0xfffffffeu);
    if (!thread.com_initialization_count || state().callback_depth || exited_) return false;
    while (!thread.com_calls.empty()) {
        const auto pending = thread.com_calls.front().lock();
        thread.com_calls.pop_front();
        if (!pending || pending->result || pending->epoch != thread.com_epoch) continue;
        if(std::chrono::steady_clock::now()>=pending->deadline) {
            pending->result=apartment_call_pending;
            continue;
        }
        pending->result = pending->run(*this);
        return true;
    }
    return false;
}

U32 Process::invoke_guest_apartment(U32 owner, U32 epoch, std::function<U32(Process&)> operation) {
    const auto owner_live = [this,owner,epoch] {
        const auto* thread = guest_thread_settings_by_id(owner);
        return thread && thread->com_initialization_count && thread->com_epoch == epoch;
    };
    if (!owner_live()) return apartment_disconnected;
    if (owner == current_guest_thread_id()) return operation(*this);
    if (state().callback_depth) return apartment_call_rejected;

    auto& queue = guest_thread_settings_by_id(owner)->com_calls;
    std::erase_if(queue, [](const auto& weak) { return weak.expired(); });
    if (queue.size() >= 1024) return apartment_call_rejected;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(options.wait_budget_ms);
    const auto request = std::make_shared<ApartmentCall>(ApartmentCall{std::move(operation), epoch, deadline, {}});
    queue.emplace_back(request);
    notify_sync();
    const auto result = [this,owner_live,request,deadline]() -> std::optional<U32> {
        if (request->result) return request->result;
        if (exited_ || !owner_live()) return apartment_disconnected;
        if (std::chrono::steady_clock::now() >= deadline) return apartment_call_pending;
        return {};
    };
    if (can_park_guest_worker()) {
        park_guest_worker(result);
        return 0;
    }
    while (!exited()) {
        if (const auto finished = result()) return *finished;
        if (is_multithreaded()) {
            wait_multithreaded(std::min(deadline,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(1)));
            continue;
        }
        if (schedule_guest_worker()) continue;
        std::this_thread::sleep_until(std::min(deadline,
            std::chrono::steady_clock::now() + std::chrono::milliseconds(1)));
    }
    return apartment_disconnected;
}
