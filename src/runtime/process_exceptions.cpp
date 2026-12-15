#include "process_exceptions.hpp"
#include "process_internal.hpp"
#include "win32_common.hpp"

#include <algorithm>
#include <new>

namespace wr {

void install_vectored_exception_apis(Process& p) {
    const auto add = [](Win32State::VectoredHandlers Win32State::* list) {
        return [list](Process& q) {
            auto& handlers=(q.state().*list).entries;
            auto& next=q.state().next_handle;
            if (next<0xe0000000u) {
                try {
                    handlers.insert(arg(q,0)?handlers.begin():handlers.end(),{next,arg(q,1)});
                    const auto handle=next;
                    next+=16;
                    return handle;
                } catch (const std::bad_alloc&) {}
            }
            q.set_error(8);
            return 0u;
        };
    };
    const auto remove = [](Win32State::VectoredHandlers Win32State::* list) {
        return [list](Process& q) {
            auto& handlers=q.state().*list;
            const auto entry=std::ranges::find(handlers.entries,arg(q,0),&Win32State::VectoredHandler::handle);
            if (entry==handlers.entries.end() || !entry->active) return 0u;
            // An in-flight walker can still be positioned on this node.
            if (handlers.dispatchers) entry->active=false;
            else handlers.entries.erase(entry);
            return 1u;
        };
    };
    kernel(p,"AddVectoredExceptionHandler",2,add(&Win32State::vectored_exceptions));
    kernel(p,"AddVectoredContinueHandler",2,add(&Win32State::vectored_continues));
    kernel(p,"RemoveVectoredExceptionHandler",1,remove(&Win32State::vectored_exceptions));
    kernel(p,"RemoveVectoredContinueHandler",1,remove(&Win32State::vectored_continues));
}

} // namespace wr
