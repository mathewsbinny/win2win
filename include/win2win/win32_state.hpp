#pragma once
#include "win2win/runtime.hpp"
#include "win2win/resources.hpp"
#include <chrono>
#include <ctime>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <list>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string_view>
#include <unordered_map>
namespace wr {
inline constexpr U32 guest_handle_protect_flag = 2;
struct GuestOrdinalNameLess {
    bool operator()(std::u16string_view left,std::u16string_view right) const;
};
struct GuestModuleRecord {
    U32 handle{},base{},size{};
    std::string name;
};

struct FileIoRequest;

struct CrtPipeChild;
struct Win32State {
    Win32State();
    ~Win32State();
    struct UserApc { U32 callback{}; std::array<U32,4> arguments{}; unsigned count{}; };
    std::map<U32,std::deque<UserApc>> user_apcs;
    struct Heap {
        static constexpr U32 slab_size = 65536;
        static constexpr U32 slot_size(std::uint8_t bucket) { return 16u << bucket; }
        U32 maximum{};
        std::unordered_map<U32,U32> blocks;
        std::unordered_map<U32,std::uint8_t> block_buckets;
        std::array<std::vector<U32>,11> free_lists;
        std::vector<U32> slabs;
    };
    struct BufferedInputCounters {
        enum class Operation { cooperative, acquire, unacquire, read };
        struct Sample {
            std::int64_t elapsed_ms{};
            Operation operation{};
            U32 device{},window{},result{},flags{},requested{},returned{},copied{},width{};
            bool foreground_present{},foreground_process{},foreground_window{};
            bool focus_known{},focused_window{},has_output{};
            std::uint64_t sequence{};
        };
        struct Transition {
            std::int64_t elapsed_ms{};
            U32 down{},up{};
        };
        std::uint64_t polls{},failed_polls{},overflow_polls{},empty_polls{},count_only_polls{};
        std::uint64_t peek_events{},delivered_events{},button_down{},button_up{};
        std::uint64_t transition_batches{};
        std::array<Transition,64> transitions{};
        std::array<Sample,512> reads{};
        std::array<Sample,64> lifecycle{};
        std::uint64_t read_samples{},lifecycle_samples{};

        void record_sample(Sample sample) noexcept {
            sample.sequence=read_samples+lifecycle_samples;
            if(sample.operation==Operation::read) {
                reads[read_samples%reads.size()]=sample;
                ++read_samples;
            } else {
                lifecycle[lifecycle_samples%lifecycle.size()]=sample;
                ++lifecycle_samples;
            }
        }

        void record_transitions(std::int64_t elapsed_ms,U32 down,U32 up) noexcept {
            if(!down && !up)return;
            button_down+=down;
            button_up+=up;
            transitions[transition_batches%transitions.size()]={elapsed_ms,down,up};
            ++transition_batches;
        }
    };
    struct BufferedInputProfile {
        BufferedInputProfile() noexcept;
        std::chrono::steady_clock::time_point started{std::chrono::steady_clock::now()};
        std::int64_t started_unix_ms{std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count()};
        BufferedInputCounters keyboard,mouse;
    };
    std::optional<BufferedInputProfile> buffered_input_profile;
    struct CrtAlignedBlock { U32 base{}, size{}; };
    struct PipeEnd {
        std::shared_ptr<void> host;
        std::shared_ptr<std::wstring> server_name;
        bool blocking{};
    };
    struct File {
        struct ReadCache {
            std::mutex mu;
            std::uint64_t buf_off{};
            std::size_t buf_len{};
            std::uint64_t logical_pos{};
            bool pos_valid{false};
            std::vector<std::uint8_t> buf;

            // Requires mu and a valid logical cursor.
            std::optional<std::uint64_t> relative_position(std::int64_t distance) const noexcept {
                constexpr auto max_pos=std::uint64_t(std::numeric_limits<std::int64_t>::max());
                const auto delta=std::uint64_t(distance);
                if(distance<0) {
                    const auto magnitude=0u-delta; // Includes INT64_MIN.
                    if(magnitude<=logical_pos)return logical_pos-magnitude;
                } else if(logical_pos<=max_pos && delta<=max_pos-logical_pos) {
                    return logical_pos+delta;
                }
                return {};
            }
        };
        std::shared_ptr<std::FILE> stream;
        bool owned{},read{},write{};
        U32 type{1};
        std::filesystem::path path;
        U32 share{7};
        std::shared_ptr<PipeEnd> pipe{};
        bool overlapped{};
        std::shared_ptr<ReadCache> read_cache{};
    };
    struct Find {
        std::uintptr_t native{};std::function<void()> close;
        std::vector<std::filesystem::path> entries;std::size_t next{};
        ~Find(){if(close)close();}
    };
    std::map<U32,std::shared_ptr<Find>> finds,crt_finds;
    struct ModuleSnapshot {
        std::vector<GuestModuleRecord> modules;
        std::size_t cursor{};
    };
    std::map<U32,std::shared_ptr<ModuleSnapshot>> module_snapshots;
    std::map<U32,Heap> heaps;
    std::map<U32,CrtAlignedBlock> crt_aligned_blocks;
    std::map<U32,File> files;
    mutable std::shared_mutex files_mu;
    bool file_apis_ansi=true;
    std::map<U32,std::shared_ptr<FileIoRequest>> pending_file_io;
    std::map<std::u16string,std::weak_ptr<std::wstring>,GuestOrdinalNameLess> pipe_names;
    struct CrtStream {
        using HostFile = std::unique_ptr<std::FILE, decltype(&std::fclose)>;
        HostFile stream{nullptr, &std::fclose};
        bool write{};
        U32 descriptor{UINT32_MAX};
        bool pinned{},detached{};
    };
    struct CrtDescriptor {
        U32 stream{};
        int host{-1};
        int (*close)(int){};
        CrtDescriptor() = default;
        CrtDescriptor(const CrtDescriptor&) = delete;
        CrtDescriptor& operator=(const CrtDescriptor&) = delete;
        ~CrtDescriptor() { if(host>=0 && close)close(host); }
    };
    std::map<U32,CrtStream> crt_streams;
    std::map<U32,std::shared_ptr<CrtPipeChild>> crt_pipe_children;
    std::map<U32,CrtDescriptor> crt_descriptors;
    U32 crt_iob{};
    struct RegistryKey { std::shared_ptr<void> native; U32 view; };
    std::map<U32,RegistryKey> registry_keys;
    std::map<U32,U32> handle_flags;
    std::map<U32,U32> process_aliases;
    std::map<U32,U32> tls;
    std::set<U32> tls_used;
    std::map<std::u16string,std::u16string,GuestOrdinalNameLess> environment;
    struct CrtEnvironmentEntry {
        std::u16string value;
        U32 address{};
    };
    std::map<std::u16string,CrtEnvironmentEntry,GuestOrdinalNameLess> crt_environment;
    U32 crt_environment_table{},crt_environment_capacity{};
    U32 crt_timezone{},crt_daylight{};
    std::array<std::string,2> crt_timezone_names{"PST","PDT"};
    bool crt_timezone_initialized{},crt_timezone_override{};
    std::map<U32,std::size_t> environment_blocks;
    std::optional<std::vector<Resource>> image_resources;
    std::set<U32> loaded_resource_addresses;
    struct LegacyBlock {
        U32 pointer{},size{};
        std::uint8_t locks{};
        bool movable{},global{},clipboard_owned{};
        U32 attributes{};
    };
    std::map<U32,LegacyBlock> legacy_blocks;
    std::set<U32> virtual_reservations;
    struct CriticalSection { U32 owner{},depth{}; };
    std::map<U32,CriticalSection> critical_sections;
    struct VectoredHandler { U32 handle{},target{}; bool active{true}; };
    struct VectoredHandlers {
        std::list<VectoredHandler> entries;
        unsigned dispatchers{};
    };
    VectoredHandlers vectored_exceptions, vectored_continues;
    // Guest-process state: do not change host-wide timer resolution.
    std::map<U32,U32> timer_periods;
    struct Mutex {
        std::u16string name;
        U32 owner{},depth{};
        bool abandoned{},native_can_wait{};
        std::uintptr_t native{};
        std::function<void(bool)> close;
        ~Mutex(){if(close)close(owner!=0);}
    };
    struct MutexHandle {
        std::shared_ptr<Mutex> object;
        U32 access{};
    };
    std::map<U32,MutexHandle> mutexes;
    // A thread's ownership can outlive every guest handle to the mutex.
    std::map<Mutex*,std::shared_ptr<Mutex>> owned_mutexes;
    std::map<std::u16string,std::weak_ptr<Mutex>> mutex_names;
    void abandon_mutexes(U32 thread);
    struct Event {
        std::u16string name;
        bool manual_reset{}, signaled{};
        std::uintptr_t native{};
        std::function<void()> close;
        ~Event(){if(close)close();}
    };
    struct EventHandle {
        std::shared_ptr<Event> object;
        U32 access{};
    };
    std::map<U32,EventHandle> events;
    std::map<std::u16string,std::weak_ptr<Event>> event_names;
    struct Semaphore {
        std::u16string name;
        U32 count{}, maximum{};
        std::uintptr_t native{};
        std::function<void()> close;
        ~Semaphore(){if(close)close();}
    };
    struct SemaphoreHandle {
        std::shared_ptr<Semaphore> object;
        U32 access{};
    };
    std::map<U32,SemaphoreHandle> semaphores;
    std::map<std::u16string,std::weak_ptr<Semaphore>> semaphore_names;
    U32 process_priority_class{0x20},process_error_mode{},process_affinity_mask{1};
    bool process_background{};
    U32 next_heap{0xd0000000},next_handle{0xc0000000},process_heap{},crt_heap{},command_line{},wide_command_line{};
    U32 crt_fmode{},crt_commode{},crt_matherr{},crt_app_type{},crt_thread_locale{},unhandled_exception_filter{};
    U32 crt_argc_data{},crt_argv_data{},crt_environ_data{},crt_command_line_data{};
    std::string crt_parsed_command_line;
    std::vector<U32> crt_onexit;
    std::array<U32,4> crt_process_signals{};
    U32 crt_lock_base{};
    volatile U32 crt_debugger_hook_dummy{};
    U32 crt_invalid_parameter_handler{};
    U32 crt_purecall_handler{};
    U32 crt_multibyte_cp{};
    bool crt_terminating{};
    U32 stdin_handle{},stdout_handle{},stderr_handle{};
    unsigned callback_depth{};
    std::chrono::steady_clock::time_point clock_start=std::chrono::steady_clock::now();
    std::chrono::system_clock::time_point wall_clock_start=std::chrono::system_clock::now();
    std::uint64_t process_kernel_start{},process_user_start{};
    std::clock_t portable_cpu_start=std::clock();
};
inline Win32State::BufferedInputProfile::BufferedInputProfile() noexcept = default;

}
