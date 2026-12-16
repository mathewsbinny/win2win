#pragma once
#include "win2win/core.hpp"
#include "win2win/import_catalog.hpp"
#include "win2win/dispatch.hpp"
#include "win2win/hot_block.hpp"
#include "win2win/gui.hpp"
#include "win2win/directdraw.hpp"
#include "win2win/direct3d9.hpp"
#include "win2win/waveaudio.hpp"
#include "win2win/winsock.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <deque>
#include <filesystem>
#include <iosfwd>
#include <thread>
#include <tuple>
#include <utility>
#include <set>
namespace wr {
using StepFunction=bool(*)(Cpu&,Memory&,std::uint64_t&);
constexpr U32 guest_application_address_min=0x10000u;
constexpr U32 guest_application_address_max=0x7ffeffffu;
struct GuestModuleRecord;
struct BoundaryPayload;
struct ProcessOptions {
    U32 stack_base{0x07000000},stack_size{0x00100000},teb{0x7ffde000};
    std::uint64_t instruction_budget{10000000},progress_every{};
    std::filesystem::path data_root{"."};
    std::filesystem::path profile_root;
    std::filesystem::path capture_present_dir;
    std::filesystem::path present_timing_path;
    U32 capture_present_every{30};
    std::string command_line{"program.exe"},image_name{"program.exe"};
    bool allow_file_write{false};
    std::string user_name{"Win2Win"};
    U32 wait_budget_ms{1000},diagnostics_ms{},guest_processor_count{1},worker_quantum{1};
    bool allow_registry_write{false};
    bool run_hot_blocks{false};
    bool multithreaded{false};
    bool fallback_interpreter{false};
    bool offline{false};
    bool fast_bink{false};
    bool fast_zlib{false};
    bool play_mode{false};
    bool no_budget{false};
    bool snapshot_only{false};
    bool crash_context{false};
    bool api_lock_stats{false};
    bool profile_boundaries{false};
    std::filesystem::path save_snapshot_path;
    std::filesystem::path load_snapshot_path;
    std::string snapshot_before_api;
    std::map<std::string,U32> hotspot_overrides;
    std::filesystem::path missed_seeds_log, missed_edges_log;
    std::set<std::string> trace_apis;
    std::set<U32> first_hit_addresses;
    std::set<U32> indirect_trace_sites;
    std::map<std::filesystem::path,std::filesystem::path> guest_child_runners;
    std::optional<std::pair<std::filesystem::path,std::filesystem::path>> guest_command_processor;
};
class Process {
public:
    enum class ExportLookup { win32, wgl };
    struct Api {
        std::string dll,name;
        unsigned arguments{};
        bool caller_cleans_stack{};
        std::function<U32(Process&)> function;
        std::uint64_t attempted{}, completed{};
        bool result_in_edx{};
    };
    struct SehSetup { U32 eax,ecx; };
    struct SehResume { U32 pc,esp,ebp,pointer_slot; bool handler3{}; };
    struct ApartmentCall {
        std::function<U32(Process&)> run;
        U32 epoch;
        std::chrono::steady_clock::time_point deadline;
        std::optional<U32> result;
    };
    struct ThreadSettings {
        U32 error_mode{};
        U32 affinity_mask{},ideal_processor{};
        U32 crt_errno{};
        U32 crt_signal_context{};
        std::array<U32,10> crt_fault_signals{};
        U32 common_dialog_error{};
        U32 crt_tm{};
        U32 crt_ctime{};
        U32 crt_strerror{};
        U32 crt_conversion{};
        U32 crt_token_cursor{};
        U32 callback_stack{};
        bool seh_dispatch_active{}, seh_vectored_active{};
        U32 stack_guard{};
        bool stack_guard_consumed{};
        U32 seh_callback_boundary{}, seh_catch_storage{};
        U32 crt_rand_seed{1};
        U32 crt_terminate_handler{};
        U32 com_initialization_count{}, com_epoch{};
        std::deque<std::weak_ptr<ApartmentCall>> com_calls;
        bool com_apartment_threaded{};
        std::int32_t priority{};
        std::optional<std::int32_t> foreground_priority;
    };
    struct CrashGuestContext {
        U32 pc{};
        std::array<U32,16> returns{};
        unsigned count{};
    };
    struct Transfer {
        std::uint64_t sequence{};
        U32 pc{},return_address{},thread_id{};
        unsigned callback_depth{};
        std::string api;
        std::vector<U32> arguments;
        std::string detail;
        bool completed{};
        U32 result{},last_error{};
        std::optional<U32> result_high;
        std::optional<std::u16string> wide_detail;
    };
private:
    enum class LookupResult { resolved, missing_bridge, host_unavailable };
    enum class TlsCallbackState { pending, attaching, attached, detaching, finished };
    std::map<std::tuple<std::string, std::string, ExportLookup, LookupResult>, std::uint64_t> dynamic_lookups_;
    std::uint64_t omitted_dynamic_lookups_{};
    std::unique_ptr<struct Win32State> win32_;
    std::unique_ptr<class ProcessDiagnostics> diagnostics_;
    std::unique_ptr<GuiBackend> gui_;
    std::unique_ptr<DirectDrawBackend> directdraw_;
    std::unique_ptr<Direct3D9Backend> direct3d9_;
    std::unique_ptr<WaveAudioBackend> wave_audio_;
    std::unique_ptr<WinsockBackend> winsock_;
    std::unique_ptr<Image> source_image_;
    std::string snapshot_image_identity_;
    void bind_snapshot_image(const Image& image, std::span<const LiftedImage> lifted);
    std::map<U32,Api> apis_;
    std::map<std::string,U32> api_names_;
    std::map<std::string,U32> data_names_;
    std::map<U32,std::function<bool(Process&)>> guest_hooks_;
    std::atomic<bool> has_guest_hooks_{false};
    struct Module {
        U32 handle{}, references{1};
        bool pinned{};
        U32 image_size{}, entry{};
        bool visible{true};
        std::vector<std::string> dependencies;
        bool thread_notifications{true};
        U32 tls_callbacks{};
        bool static_tls{};
        enum class Transition { idle, attaching, detaching };
        Transition transition{Transition::idle};
        std::vector<std::string> forward_dependencies;
        std::vector<std::uint8_t> initial_mapping;
        std::vector<unsigned> page_permissions;
    };
    std::map<std::string,Module> modules_;
    std::map<std::string,LinkedExport> lifted_exports_;
    struct LiftedIatEvidence {
        std::string importer,dll,symbol;
        U32 target{};
        bool delay{};
        std::uint64_t calls{},jumps{},returns{};
    };
    struct LiftedReturn { U32 slot{},continuation{}; };
    std::map<U32,LiftedIatEvidence> lifted_iat_evidence_;
    std::map<U32,std::uint64_t> unattributed_lifted_entries_;
    std::map<std::pair<U32,unsigned>,std::map<U32,LiftedReturn>> lifted_returns_;
    std::uint64_t omitted_lifted_return_tracking_{};
    void observe_lifted_transfer(Cpu& context,LiftedTransfer kind,U32 location,U32 continuation);
    void discard_lifted_returns();
    std::vector<std::string> initial_lifted_modules_, attached_lifted_modules_;
    bool activate_module(const std::string& name,bool static_load);
    void detach_modules(U32 reserved);
    void detach_module(const std::string& name,U32 reserved);
    void unload_unreferenced_modules();
    bool has_dynamic_lifted_modules() const;
    class LoaderScope {
    public:
        explicit LoaderScope(Process& process);
        ~LoaderScope();
        LoaderScope(const LoaderScope&) = delete;
        LoaderScope& operator=(const LoaderScope&) = delete;
    private:
        Process& process_;
    };
    U32 loader_owner_{};
    unsigned loader_depth_{};
    U32 retain_module(Module& module,bool pin);
    U32 next_thunk_{0xf0000000},next_module_{0xe0000000};
    std::uint64_t next_transfer_sequence_{};
    std::map<std::uint64_t,Transfer> traced_transfers_;
    std::uint64_t omitted_traced_transfers_{};
    StepFunction step_{};
    HotBlockFunction hot_step_{};
    PageSliceFunction slice_step_{};
    std::span<const U32> hot_entries_;
    std::uint64_t hot_block_runs_{},hot_block_instructions_{};
    std::uint64_t next_progress_{};
    struct FirstHit { U32 pc,thread,next_pc; std::uint64_t instruction; };
    std::set<U32> pending_first_hits_;
    std::vector<FirstHit> first_hits_;
    static void write_first_hit(std::ostream& out,const FirstHit& event);
    struct IndirectSiteHit {
        U32 thread,source,target,start,creator;
        LiftedTransfer kind;
        std::uint64_t instruction;
    };
    std::set<std::tuple<U32,U32,U32,LiftedTransfer>> indirect_site_keys_;
    std::vector<IndirectSiteHit> indirect_site_hits_;
    std::uint64_t omitted_indirect_site_observations_{};
    bool loaded_{},exited_{};
    U32 exit_code_{};
    TlsCallbackState tls_callback_state_{TlsCallbackState::pending};
    struct Worker;
    struct ThreadSlot {
        Cpu context;
        U32 last_error{};
        std::map<U32,U32> tls;
        unsigned callback_depth{};
    };
    ThreadSlot main_slot_;
    mutable std::mutex api_mutex_;
    struct ApiLockTiming {
        U32 thunk_va{};
        std::uint64_t acquisitions{},contended{},total_wait_ns{},max_wait_ns{};
        std::uint64_t hold_segments{},total_hold_ns{},max_hold_segment_ns{};
    };
    struct ApiLockWaits {
        std::uint64_t count{},total_wait_ns{};
    };
    std::map<U32,ApiLockTiming> api_lock_timings_;
    std::map<std::pair<U32,U32>,ApiLockWaits> api_lock_wait_pairs_;
    // Bucket zero records zero nanoseconds. The others use the observed bit width.
    using ApiLockHistogram=std::array<std::uint64_t,65>;
    ApiLockHistogram api_lock_contended_waits_{},api_lock_hold_segments_{};
    U32 api_lock_hold_generation_{};
    // Each timed hold segment publishes a new generation and its outer thunk.
    // Zero means no profiled dispatch currently advertises the mutex.
    std::atomic<std::uint64_t> api_lock_sampled_owner_{};
    // Accessed only while api_mutex_ is held. Temporary releases save the
    // timing row on the caller's stack until it owns the mutex again.
    ApiLockTiming* active_api_lock_timing_{};
    std::chrono::steady_clock::time_point api_lock_held_since_;
    class ApiDispatchLock {
        Process& process_;
        std::unique_lock<std::mutex> lock_;
    public:
        ApiDispatchLock(Process& process,U32 eip);
        ~ApiDispatchLock();
    };
    ApiLockTiming* pause_api_lock_hold() noexcept;
    void resume_api_lock_hold(ApiLockTiming* timing) noexcept;
    class BoundaryProfile;
    friend void record_boundary_payload(Process&, BoundaryPayload) noexcept;
    std::unique_ptr<BoundaryProfile> boundary_profile_;
    void write_boundary_profile(std::ostream&) const;
    bool run_fast_mt_api(Cpu& context,U32 eip,U32 thread_id,std::map<U32,U32>& tls,U32& last_error);
    void write_api_lock_timings(std::ostream& out) const;
    mutable std::mutex observer_mutex_;
    std::condition_variable sync_cv_;
    std::atomic<std::uint64_t> mt_budget_{},mt_executed_instructions_{};
    std::atomic<bool> mt_exited_{false};
    std::atomic<std::size_t> mt_live_workers_{0};
    std::exception_ptr mt_exception_;
    std::vector<std::thread> retired_threads_;
    std::map<U32,std::unique_ptr<Worker>> workers_;
    U32 current_worker_{},last_scheduled_worker_{},next_thread_id_{2};
    std::size_t live_workers_{};
    U32 parked_poll_counter_{};
    void swap_active_slot(U32 worker_handle);
    std::uint64_t mt_checkout_budget(U32 max_chunk,U32 pc);
    void mt_return_budget(std::uint64_t unused);
    void mt_record_slice(U32 pc,U32 thread_id,unsigned completed);
    void worker_thread_main(U32 handle,Worker& worker);
    U32 run_multithreaded();
    void stop_and_join_workers();
    struct StaticTls {
        U32 module{},slot{};
        bool startup{};
        std::vector<std::uint8_t> initial;
        struct Block { U32 slot_address{}, address{}; };
        std::map<U32, Block> blocks_by_thread;
    };
    std::vector<StaticTls> static_tls_;
    std::map<U32, TlsDirectory> deferred_static_tls_;
    StaticTls static_tls_template(U32 module, const TlsDirectory& directory, bool startup);
    bool install_deferred_static_tls(U32 module);
    void remove_deferred_static_tls(U32 module);
    void retire_worker_local_storage(U32 thread_id);
    static constexpr U32 fls_limit = 4080;
    struct FlsThread {
        std::uint64_t order{};
        std::map<U32,U32> values;
    };
    std::map<U32,FlsThread> fls_threads_;
    std::map<U32,U32> fls_callbacks_;
    std::set<U32> fls_freeing_;
    U32 next_fls_slot_{1};
    std::uint64_t next_fls_thread_order_{};
    void install_fls_apis();
    void run_fls_callbacks();
    void initialize_thread_context(Cpu& context,ThreadSettings& settings,U32 stack,U32 size,U32 teb,U32 thread_id);
    ThreadSettings main_thread_settings_;
    std::map<U32,U32> worker_aliases_;
    Worker* open_worker(U32 handle);
    std::optional<U32> worker_token(U32 handle) const;
    bool run_worker_slice(U32 handle,Worker& worker);
    U32 guest_thread_storage(U32 ThreadSettings::*field,U32 size);
    struct ApiContinuation {U32 pc,stack;};
    std::optional<ApiContinuation> api_continuation_;
    void finish_api(Api& api,std::uint64_t sequence,U32 stack,U32 return_address,U32 value,
                    std::optional<ApiContinuation> continuation={});
    void record_fault(GuestFault& fault,const Api* api=nullptr,std::uint64_t sequence=0);
    struct CallbackStep { U32 entry; bool suspended_api; };
    unsigned step_guest(std::optional<U32>& previous_pc,const char* failure,
                        std::optional<CallbackStep> callback={},bool allow_hot_block=false,unsigned max_steps=1);
    struct FastApis {
        U32 memcpy_fn{}, memmove_fn{}, memset_fn{};
        U32 get_current_thread_id{}, get_tick_count{}, qpc{};
        U32 tls_get{}, tls_set{};
        U32 cs_enter{}, cs_try_enter{}, cs_leave{};
        U32 rtl_cs_enter{}, rtl_cs_try_enter{}, rtl_cs_leave{};
        U32 interlocked_inc{}, interlocked_dec{}, interlocked_xchg{}, interlocked_xadd{}, interlocked_cmpxchg{};
        U32 read_file{}, set_file_pointer{}, set_file_pointer_ex{};
    } fast_apis_;
    struct FastCS {
        std::atomic<U32> owner{0};
        U32 depth{0};
        std::atomic<U32> waiters{0};
    };
    mutable std::shared_mutex fast_cs_mu_;
    std::unordered_map<U32,std::unique_ptr<FastCS>> fast_cs_map_;
    FastCS* get_fast_cs(U32 addr);
    void init_fast_apis();
    bool try_fast_mt_api(Cpu& context,U32 eip,U32 thread_id,std::map<U32,U32>& tls,U32& last_err);
    std::set<U32> missed_seeds_;
    std::set<std::pair<std::optional<U32>,U32>> missed_edges_;
    std::atomic<std::uint64_t> fallback_interpreted_instructions_{};
    bool snapshot_saved_{false};
    bool large_address_aware_{false};
    bool try_fallback_interpret(Cpu& context,U32 pc,std::uint64_t& rem_budget,bool prepaid=false,
                                std::optional<U32> previous_pc={});
    void record_guest_instruction(U32 pc);
    CrashGuestContext crash_guest_context_{};
    CrashGuestContext capture_guest_context();
    void run_tls_callbacks(U32 reason);
    void run_tls_callbacks(U32 module,U32 callbacks,U32 reason);
    void run_module_tls_callbacks(const Module& module,U32 reason);
    void run_module_callbacks(U32 reason);

public:
    Cpu cpu;
    Memory memory;
    ProcessOptions options;
    U32 image_base{},image_size{},entry{},last_error{};
    std::string input_sha256;
    std::uint64_t budget{},executed_instructions{},api_calls{};
    std::deque<Transfer> recent_transfers;
    explicit Process(StepFunction step,ProcessOptions opts={},HotBlockFunction hot_step=nullptr,
                     std::span<const U32> hot_entries={},PageSliceFunction slice_step=nullptr);
    ~Process();
    Process(const Process&)=delete;Process& operator=(const Process&)=delete;
    void load(const Image& image,std::span<const LiftedImage> lifted={});
    void save_snapshot(const std::filesystem::path& path);
    void load_snapshot(const std::filesystem::path& path);

    void register_api(const std::string& dll,const std::string& name,unsigned arguments,std::function<U32(Process&)> fn,bool caller_cleans_stack=false,bool result_in_edx=false);
    U32 register_data(const std::string& dll,const std::string& name,std::span<const std::uint8_t> initial);
    using ImportSupport = wr::ImportSupport;
    using ImportStackSignature = wr::ImportStackSignature;
    ImportSupport import_support(const std::string& dll, const std::string& name) const;
    std::map<std::string, BridgeImport> registered_bridge_imports() const;
    std::optional<ImportStackSignature> import_stack_signature(const std::string& dll,const std::string& name) const;
    bool has_com_registration(std::string_view interface_or_method) const;
    U32 resolve(const std::string& dll,const std::string& name,bool allow_unimplemented=false);
    U32 lookup_export(ExportLookup lookup, const std::string& dll, const std::string& name,
                      bool host_available = true);
    U32 module(const std::string& dll,bool create=false);
    U32 load_library(const std::string& dll);
    bool free_library(U32 handle);
    bool disable_module_thread_notifications(U32 handle);
    U32 module_handle_ex(const std::string& name,std::optional<U32> address,bool unchanged,bool pin);
    std::string module_name(U32 handle) const;
    std::vector<GuestModuleRecord> snapshot_modules() const;
    using GuestHookFunction=std::function<bool(Process&)>;
    void register_guest_hook(U32 guest_va,GuestHookFunction fn);
    bool unregister_guest_hook(U32 guest_va);
    bool has_guest_hook(U32 guest_va) const;
    bool guest_hook_on_page(U32 pc) const;
    bool dispatch_guest_hook();
    void return_from_guest_hook(U32 eax_value,unsigned stdcall_stack_args=0);
    bool dispatch_api();
    void redirect_api_return(U32 pc,U32 stack);
    U32 argument(unsigned index);
    U32 callback(U32 address,std::span<const U32> args,bool stdcall=true,
                 std::optional<U32> frame_ebp={},std::optional<SehSetup> seh={});
    U32 run();
    void exit(U32 code,bool notify_tls=true);
    bool exited() const{return options.multithreaded?mt_exited_.load(std::memory_order_acquire):exited_;}
    bool is_multithreaded() const noexcept{return options.multithreaded;}
    bool fast_cs_enabled() const noexcept{return options.play_mode && options.multithreaded && !diagnostics_ && options.trace_apis.empty();}
    bool fast_cs_try_enter(U32 addr,U32 thread_id);
    bool fast_cs_enter(U32 addr,U32 thread_id);
    bool fast_cs_leave(U32 addr,U32 thread_id);
    void notify_sync();
    void wait_multithreaded(std::chrono::steady_clock::time_point until);
    bool has_live_guest_workers() const{return options.multithreaded?mt_live_workers_.load(std::memory_order_acquire)!=0:live_workers_!=0;}
    bool has_runnable_guest_worker() const;
    U32 create_guest_thread(U32 entry,U32 argument,U32 stack_size,bool suspended,U32 id_output,
                            bool crt_basic=false);
    U32 suspend_guest_thread(U32 handle,bool suspend);
    U32 get_guest_thread_exit_code(U32 handle,U32 output);
    bool close_guest_thread(U32 handle);
    bool duplicate_guest_thread(U32 source,U32 target);
    std::optional<bool> guest_thread_signaled(U32 handle);
    bool schedule_guest_worker();
    bool can_park_guest_worker() const;
    void park_guest_worker(std::function<std::optional<U32>()> poll);
    bool has_parked_guest_workers() const;
    static constexpr U32 guest_process_id = 1;
    U32 current_guest_thread_id() const;
    U32 guest_system_affinity_mask() const;
    void set_guest_process_affinity_mask(U32 mask);
    ThreadSettings* guest_thread_settings(U32 handle);
    ThreadSettings* guest_thread_settings_by_id(U32 id);
    bool pump_guest_apartment();
    U32 invoke_guest_apartment(U32 owner,U32 epoch,std::function<U32(Process&)> operation);
    U32 guest_errno_address();
    U32 guest_seh_catch_address();
    U32 reset_guest_stack_guard();
    U32 guest_crt_signal_context_address();
    U32 guest_tm_address();
    U32 guest_ctime_address();
    static constexpr U32 guest_strerror_capacity=128;
    U32 guest_strerror_address();
    static constexpr U32 guest_conversion_capacity=349;
    U32 guest_conversion_address();
    void exit_guest_thread(U32 code,bool close_crt_handle=false);
    void clear_guest_tls(U32 slot);
    U32 virtual_alloc(U32 address,U32 size,U32 allocation,U32 protection);
    bool virtual_free(U32 address,U32 size,U32 operation);
    bool virtual_protect(U32 address,U32 size,U32 protection,U32 old_protection);
    U32 virtual_query(U32 address,U32 destination,U32 length);
    U32 map_external_bytes(std::span<std::uint8_t> bytes);
    U32 allocate_bytes(std::size_t size,unsigned permission=Memory::Read|Memory::Write);
    std::string read_string(U32 address,std::size_t maximum=32768);
    std::u16string read_wstring(U32 address,std::size_t maximum=32768);
    U32 put_string(const std::string& string);
    U32 put_wstring(const std::u16string& string);
    void set_error(U32 value);
    Win32State& state();
    const Image& source_image() const;
    void poll_async_io(bool force=false);
    bool has_pending_io() const;
    bool queue_guest_apc(U32 thread,U32 callback,std::span<const U32> arguments);
    bool queue_guest_apc_for_handle(U32 handle,U32 callback,std::span<const U32> arguments);
    GuiBackend* gui() {return gui_.get();}
    const DirectDrawBackend* directdraw() const {return directdraw_.get();}
    const GuiBackend* gui() const {return gui_.get();}
    void finish_diagnostics();
    const CrashGuestContext& last_crash_guest_context() const noexcept {return crash_guest_context_;}
    std::string report(const char* instruction_map_sha256=nullptr) const;
};
void install_win32(Process& process);
void install_nls_extension_apis(Process& process);
int run_program(int argc,char** argv,StepFunction step,const char* expected_sha256,
                const char* instruction_map_sha256=nullptr,std::span<const ModuleExpectation> expected_modules={},
                HotBlockFunction hot_step=nullptr,std::span<const U32> hot_entries={},
                PageSliceFunction slice_step=nullptr);
}
