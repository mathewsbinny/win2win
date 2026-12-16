#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdio>

namespace {

void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ExitProcess(1);
    }
}

class TlsSlot {
public:
    TlsSlot() : index_(TlsAlloc()) {
        check(index_ != TLS_OUT_OF_INDEXES, "TlsAlloc");
    }
    ~TlsSlot() {
        check(TlsFree(index_) != FALSE, "TlsFree");
    }
    TlsSlot(const TlsSlot&) = delete;
    TlsSlot& operator=(const TlsSlot&) = delete;

    void* get() const {
        SetLastError(ERROR_INVALID_DATA);
        void* value = TlsGetValue(index_);
        check(GetLastError() == ERROR_SUCCESS, "TlsGetValue");
        return value;
    }
    void set(void* value) const {
        check(TlsSetValue(index_, value) != FALSE, "TlsSetValue");
    }

private:
    DWORD index_;
};

class CriticalSection {
public:
    CriticalSection() { InitializeCriticalSection(&section_); }
    ~CriticalSection() { DeleteCriticalSection(&section_); }
    CriticalSection(const CriticalSection&) = delete;
    CriticalSection& operator=(const CriticalSection&) = delete;

    CRITICAL_SECTION* address() { return &section_; }
    bool probe() {
        if (!TryEnterCriticalSection(&section_)) {
            return false;
        }
        LeaveCriticalSection(&section_);
        return true;
    }

private:
    CRITICAL_SECTION section_;
};

// Observe the two-word x86 record using owned native locks and a dynamic TLS slot.
struct Frame {
    CRITICAL_SECTION* section;
    void* previous;
};
static_assert(sizeof(void*) == 4);
static_assert(offsetof(Frame, section) == 0);
static_assert(offsetof(Frame, previous) == 4);
static_assert(sizeof(Frame) == 8);

struct Observation {
    const char* stage;
    const char* owner_tls;
    bool first_available;
    bool second_available;
    bool worker_tls_isolated;
};

struct WorkerProbe {
    const TlsSlot* slot;
    CriticalSection* first;
    CriticalSection* second;
    Observation* observation;
};

DWORD WINAPI inspect_from_worker(void* parameter) {
    const auto& probe = *static_cast<WorkerProbe*>(parameter);
    const bool was_empty = probe.slot->get() == nullptr;
    int marker = 0;
    probe.slot->set(&marker);
    probe.observation->first_available = probe.first->probe();
    probe.observation->second_available = probe.second->probe();
    const bool stable = probe.slot->get() == &marker;
    probe.slot->set(nullptr);
    probe.observation->worker_tls_isolated = was_empty && stable && probe.slot->get() == nullptr;
    return 0;
}

Observation observe(const char* stage, const char* owner_tls, const TlsSlot& slot, void* expected_head,
                    CriticalSection& first, CriticalSection& second,
                    bool first_available, bool second_available) {
    check(slot.get() == expected_head, "owner TLS head before probe");
    Observation result{stage, owner_tls, false, false, false};
    WorkerProbe probe{&slot, &first, &second, &result};
    HANDLE worker = CreateThread(nullptr, 0, inspect_from_worker, &probe, 0, nullptr);
    check(worker != nullptr, "CreateThread");
    check(WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0, "worker join");
    check(CloseHandle(worker) != FALSE, "CloseHandle");
    check(slot.get() == expected_head, "worker preserved owner TLS head");
    check(result.worker_tls_isolated, "worker TLS isolation");
    check(result.first_available == first_available, "first lock availability");
    check(result.second_available == second_available, "second lock availability");
    return result;
}

using Observations = std::array<Observation, 9>;

Observations run_case(bool seeded) {
    TlsSlot slot;
    CriticalSection first;
    CriticalSection second;
    int marker = 0;
    void* initial = seeded ? &marker : nullptr;
    slot.set(initial);
    const char* base = seeded ? "seed" : "null";
    Observations observations;
    observations[0] = observe("initial", base, slot, initial, first, second, true, true);

    Frame outer{first.address(), slot.get()};
    check(outer.previous == initial, "outer saved initial TLS head");
    EnterCriticalSection(outer.section);
    observations[1] = observe("outer_locked", base, slot, initial, first, second, false, true);
    slot.set(&outer);
    observations[2] = observe("outer_published", "outer", slot, &outer, first, second, false, true);

    Frame inner{second.address(), slot.get()};
    check(inner.previous == &outer, "inner saved outer TLS head");
    EnterCriticalSection(inner.section);
    observations[3] = observe("inner_locked", "outer", slot, &outer, first, second, false, false);
    slot.set(&inner);
    observations[4] = observe("inner_published", "inner", slot, &inner, first, second, false, false);

    check(slot.get() == &inner, "inner frame is the TLS head");
    slot.set(inner.previous);
    observations[5] = observe("inner_tls_restored", "outer", slot, &outer, first, second, false, false);
    LeaveCriticalSection(inner.section);
    observations[6] = observe("inner_left", "outer", slot, &outer, first, second, false, true);

    check(slot.get() == &outer, "outer frame is the TLS head");
    slot.set(outer.previous);
    observations[7] = observe("outer_tls_restored", base, slot, initial, first, second, false, true);
    LeaveCriticalSection(outer.section);
    observations[8] = observe("outer_left", base, slot, initial, first, second, true, true);

    slot.set(nullptr);
    return observations;
}

const char* json_bool(bool value) { return value ? "true" : "false"; }

void print_case(bool seeded, const Observations& observations) {
    std::printf("{\"initial_tls\":\"%s\",\"observations\":[", seeded ? "seed" : "null");
    const char* comma = "";
    for (const auto& row : observations) {
        std::printf("%s{\"stage\":\"%s\",\"owner_tls\":\"%s\","
                    "\"first_available_to_worker\":%s,\"second_available_to_worker\":%s,\"worker_tls_isolated\":%s}",
                    comma, row.stage, row.owner_tls, json_bool(row.first_available),
                    json_bool(row.second_available), json_bool(row.worker_tls_isolated));
        comma = ",";
    }
    std::printf("]}");
}

}  // namespace

int main() {
    const auto empty = run_case(false);
    const auto seeded = run_case(true);
    std::printf("{\"schema\":\"win2win.authored.win32-insertion-locks.v1\",\"frame_size\":%zu,\"cases\":[", sizeof(Frame));
    print_case(false, empty);
    std::printf(",");
    print_case(true, seeded);
    std::puts("]}");
}
