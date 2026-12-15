#pragma once

#include "ole_internal.hpp"
#include "win2win/win32_state.hpp"
#include <functional>
#include <map>

namespace wr::ole_detail {

class GlobalStreams {
    struct Backing {
        U32 handle{},size{};
        bool delete_on_release{};
    };
    struct Stream {
        std::shared_ptr<Backing> backing;
        U32 position{};
        U32 references{1};
        std::function<void(Process&,U32)> final_release;
    };
    std::map<U32,Stream> streams_;
    U32 vtable_{};

    Stream* find(U32 token);

    U32 make_stream(Process& process,const std::shared_ptr<Backing>& backing,U32 position,
                    std::function<void(Process&,U32)> final_release={});

    static Win32State::LegacyBlock* block(Process& process,const Backing& backing);

    static U32 resize(Process& process,Backing& backing,U32 size);

public:
    bool owns(U32 token) const;

    U32 create_packet(Process& process,std::function<void(Process&,U32)> final_release);

    U32 create(Process& process);

    U32 get_hglobal(Process& process);

    U32 query(Process& process);

    U32 add_ref(Process& process);

    U32 retain(U32 token);

    U32 release(Process& process);

    U32 release_token(Process& process,U32 token);

    U32 read(Process& process);

    U32 write(Process& process);

    U32 seek(Process& process);

    U32 set_size(Process& process);

    U32 stat(Process& process);

    U32 clone(Process& process);
};

} // namespace wr::ole_detail
