
#include "diagnostics.hpp"
#include "win2win/core.hpp"
#include "win2win/memory.hpp"
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <syncstream>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace wr {
namespace detail {

std::string quote_wide(std::u16string_view text) {
    std::ostringstream out;
    out<<'"';
    for(const auto ch:text) {
        if(ch==u'\\' || ch==u'"')out<<'\\'<<char(ch);
        else if(ch>=32 && ch<127)out<<char(ch);
        else out<<"\\u"<<std::hex<<std::setw(4)<<std::setfill('0')<<unsigned(ch);
    }
    out<<'"';
    return out.str();
}

const char* fault_name(FaultKind kind) {
    switch(kind) {
    case FaultKind::memory:return "memory";
    case FaultKind::divide:return "divide";
    case FaultKind::unsupported:return "unsupported";
    case FaultKind::untranslated:return "untranslated";
    case FaultKind::budget:return "budget";
    case FaultKind::breakpoint:return "breakpoint";
    case FaultKind::floating:return "floating";
    case FaultKind::fast_fail:return "fast-fail";
    case FaultKind::privileged_instruction:return "privileged-instruction";
    }
    return "unknown";
}

} // namespace detail
namespace {

std::optional<std::uint64_t> host_cpu_ms() {
#ifdef _WIN32
    FILETIME creation{},exit{},kernel{},user{};
    if(!::GetProcessTimes(::GetCurrentProcess(),&creation,&exit,&kernel,&user))return {};
    const auto ticks=[](FILETIME time) {
        return (std::uint64_t(time.dwHighDateTime)<<32)|time.dwLowDateTime;
    };
    return (ticks(kernel)+ticks(user))/10000;
#else
    const auto ticks=std::clock();
    if(ticks==std::clock_t(-1))return {};
    return std::uint64_t(1000.0L*ticks/CLOCKS_PER_SEC);
#endif
}

void optional_number(std::ostream& out,std::optional<std::uint64_t> value) {
    if(value)out<<*value;
    else out<<"null";
}

}

ProcessDiagnostics::ProcessDiagnostics(unsigned interval_ms,std::string image_sha256):
    image_sha256_(std::move(image_sha256)),cpu_start_(host_cpu_ms()),phase_{{},0,cpu_ms()},
    sampler_([this,interval_ms]{sample(interval_ms);}) {}

ProcessDiagnostics::~ProcessDiagnostics(){stop();}

void ProcessDiagnostics::stop() {
    {
        std::lock_guard lock(mutex_);
        stopping_=true;
    }
    wake_.notify_all();
    if(sampler_.joinable())sampler_.join();
}

std::uint64_t ProcessDiagnostics::wall_ms() const {
    return std::uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-start_).count());
}

std::optional<std::uint64_t> ProcessDiagnostics::cpu_ms() const {
    const auto cpu=host_cpu_ms();
    if(!cpu || !cpu_start_ || *cpu<*cpu_start_)return {};
    return *cpu-*cpu_start_;
}

void ProcessDiagnostics::sample(unsigned interval_ms) {
    std::unique_lock lock(mutex_);
    while(!wake_.wait_for(lock,std::chrono::milliseconds(interval_ms),[this]{return stopping_;})) {
        lock.unlock();
        std::osyncstream(std::clog)<<snapshot()<<'\n'<<std::flush_emit;
        lock.lock();
    }
}

void ProcessDiagnostics::progress(std::uint32_t pc,std::uint32_t thread,std::uint64_t instructions,std::uint64_t api_calls,std::size_t workers) {
    std::lock_guard lock(mutex_);
    current_={pc,thread,instructions,api_calls,workers};
}

void ProcessDiagnostics::phase(std::uint32_t pc,std::uint32_t thread,std::uint64_t instructions,std::uint64_t api_calls,std::size_t workers) {
    std::lock_guard lock(mutex_);
    if(phases_.size()==64) {
        phases_.pop_front();
        ++skipped_phases_;
    }
    phases_.push_back(phase_);
    current_={pc,thread,instructions,api_calls,workers};
    phase_={current_,wall_ms(),cpu_ms()};
}

void ProcessDiagnostics::append(std::string event) {
    if(events_.size()==24)events_.pop_front();
    events_.push_back(std::move(event));
}

std::string ProcessDiagnostics::transfer(const char* kind,std::uint64_t sequence,const Transfer& row,
                                          std::uint64_t wall,std::optional<std::uint32_t> result) {
    std::ostringstream out;
    out<<"{\"kind\":\""<<kind<<"\",\"sequence\":"<<sequence<<",\"api\":"<<quote(row.api)
       <<",\"thread_id\":"<<row.thread<<",\"return_pc\":"<<row.caller
       <<",\"started_ms\":"<<row.start<<",\"elapsed_ms\":"<<wall-row.start
       <<",\"parked\":"<<(row.parked?"true":"false")<<",\"arguments\":[";
    for(std::size_t index=0;index<row.arguments.size();++index) {
        if(index)out<<',';
        out<<row.arguments[index];
    }
    out<<']';
    if(result)out<<",\"result\":"<<*result;
    out<<'}';
    return out.str();
}

void ProcessDiagnostics::api_begin(std::uint64_t sequence,std::uint32_t caller,std::uint32_t thread,
                                   const std::string& api,const std::vector<std::uint32_t>& arguments,bool retained) {
    std::lock_guard lock(mutex_);
    if(active_.size()==256) {
        ++skipped_open_apis_;
        return;
    }
    const auto now=wall_ms();
    const auto at=active_.emplace(sequence,Transfer{caller,thread,api,arguments,now,retained}).first;
    if(retained)append(transfer("api-entry",sequence,at->second,now));
}

void ProcessDiagnostics::api_park(std::uint64_t sequence) {
    std::lock_guard lock(mutex_);
    const auto at=active_.find(sequence);
    if(at==active_.end())return;
    at->second.parked=true;
    append(transfer("api-parked",sequence,at->second,wall_ms()));
}

void ProcessDiagnostics::api_end(std::uint64_t sequence,std::uint32_t result) {
    std::lock_guard lock(mutex_);
    const auto at=active_.find(sequence);
    if(at==active_.end())return;
    if(at->second.retained || at->second.parked)append(transfer("api-return",sequence,at->second,wall_ms(),result));
    active_.erase(at);
}

void ProcessDiagnostics::indirect(bool call,std::uint32_t source,std::uint32_t target,std::uint32_t thread) {
    std::lock_guard lock(mutex_);
    std::ostringstream out;
    out<<"{\"kind\":\"indirect-"<<(call?"call":"jump")<<"\",\"thread_id\":"<<thread
       <<",\"guest_pc\":"<<source<<",\"target\":"<<target<<",\"wall_ms\":"<<wall_ms()<<'}';
    if(!last_indirect_.contains(thread) && last_indirect_.size()==64)
        last_indirect_.erase(last_indirect_.begin());
    last_indirect_[thread]=out.str();
}

std::string ProcessDiagnostics::snapshot() const {
    std::lock_guard lock(mutex_);
    const auto wall=wall_ms();
    const auto cpu=cpu_ms();
    std::ostringstream out;
    out<<"{\"schema\":\"win2win.diagnostics.v1\",\"image_sha256\":"<<quote(image_sha256_)
       <<",\"wall_ms\":"<<wall<<",\"host_cpu_ms\":";
    optional_number(out,cpu);
    out<<",\"guest_pc\":"<<current_.pc<<",\"thread_id\":"<<current_.thread
       <<",\"native_instructions\":"<<current_.instructions<<",\"api_calls\":"<<current_.api_calls
       <<",\"active_workers\":"<<current_.workers
       <<",\"omitted_api_entries\":"<<skipped_open_apis_<<",\"omitted_phases\":"<<skipped_phases_
       <<",\"active_apis\":[";
    bool first=true;
    for(const auto& [sequence,row]:active_) {
        if(!first)out<<',';
        first=false;
        out<<transfer("api-active",sequence,row,wall);
    }
    out<<"],\"recent_events\":[";
    first=true;
    for(const auto& event:events_) {
        if(!first)out<<',';
        first=false;
        out<<event;
    }
    out<<"],\"last_indirect_by_thread\":[";
    first=true;
    for(const auto& [thread,event]:last_indirect_) {
        (void)thread;
        if(!first)out<<',';
        first=false;
        out<<event;
    }
    out<<"],\"phases\":[";
    first=true;
    const auto write_phase=[&](const Phase& begin,const Phase& end) {
        if(!first)out<<',';
        first=false;
        out<<"{\"guest_pc\":"<<begin.at.pc<<",\"thread_id\":"<<begin.at.thread
           <<",\"start_instruction\":"<<begin.at.instructions
           <<",\"guest_instructions\":"<<end.at.instructions-begin.at.instructions
           <<",\"api_calls\":"<<end.at.api_calls-begin.at.api_calls
           <<",\"wall_ms\":"<<end.wall-begin.wall<<",\"host_cpu_ms\":";
        optional_number(out,begin.cpu && end.cpu?std::optional(*end.cpu-*begin.cpu):std::nullopt);
        out<<'}';
    };
    for(std::size_t index=0;index<phases_.size();++index)
        write_phase(phases_[index],index+1<phases_.size()?phases_[index+1]:phase_);
    write_phase(phase_,{current_,wall,cpu});
    out<<"]}";
    return out.str();
}

}
