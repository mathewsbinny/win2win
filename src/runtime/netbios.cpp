#include "win2win/process.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <nb30.h>

namespace wr {
namespace {
constexpr U32 guest_ncb_size=64;
using NetbiosCall=UCHAR (WINAPI*)(PNCB);

NetbiosCall native_netbios() {
    struct Library {
        HMODULE module=::LoadLibraryExW(L"netapi32.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        NetbiosCall call=module?reinterpret_cast<NetbiosCall>(::GetProcAddress(module,"Netbios")):nullptr;
        ~Library(){if(module)::FreeLibrary(module);}
    };
    static const Library library;
    return library.call;
}

U32 netbios(Process& p) {
    const auto address=p.argument(0);
    if(!address)return NRC_INVADDRESS;
    try {
        p.memory.check(address,guest_ncb_size,Memory::Read|Memory::Write);
    } catch(const GuestFault& e) {
        if(e.kind!=FaultKind::memory)throw;
        return NRC_INVADDRESS;
    }

    NCB ncb{};
    const auto load=[&](U32 offset,unsigned width=8){return p.memory.load(address+offset,width);};
    const auto store=[&](U32 offset,U32 value,unsigned width=8){p.memory.store(address+offset,value,width);};
    const auto finish=[&](U32 code) {
        store(1,code);
        store(49,code);
        return code;
    };
    ncb.ncb_command=UCHAR(load(0));
    if(ncb.ncb_command!=NCBENUM && ncb.ncb_command!=NCBRESET)
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"Netbios supports synchronous local NCBENUM and NCBRESET");
    ncb.ncb_retcode=UCHAR(load(1));
    ncb.ncb_lsn=UCHAR(load(2));
    ncb.ncb_num=UCHAR(load(3));
    const auto buffer=load(4,32);
    ncb.ncb_length=WORD(load(8,16));
    p.memory.copy_out(address+10,ncb.ncb_callname);
    p.memory.copy_out(address+26,ncb.ncb_name);
    ncb.ncb_rto=UCHAR(load(42));
    ncb.ncb_sto=UCHAR(load(43));
    ncb.ncb_lana_num=UCHAR(load(48));
    ncb.ncb_cmd_cplt=UCHAR(load(49));

    std::vector<std::uint8_t> data;
    if(ncb.ncb_command==NCBENUM && ncb.ncb_length) {
        if(!buffer)return finish(NRC_BUFLEN);
        try {
            p.memory.check(buffer,ncb.ncb_length,Memory::Read|Memory::Write);
        } catch(const GuestFault& e) {
            if(e.kind!=FaultKind::memory)throw;
            return finish(NRC_BUFLEN);
        }
        data.resize(ncb.ncb_length);
        p.memory.copy_out(buffer,data);
        ncb.ncb_buffer=data.data();
    }

    const auto call=native_netbios();
    if(!call) {
        p.set_error(ERROR_MOD_NOT_FOUND);
        return finish(NRC_OPENERR);
    }
    const auto guest_error=p.cpu.fs_valid?p.memory.load(p.cpu.fs_base+0x34,32):p.last_error;
    const auto host_error=::GetLastError();
    ::SetLastError(guest_error);
    const auto result=call(&ncb);
    const auto result_error=::GetLastError();
    ::SetLastError(host_error);

    if(!data.empty())p.memory.copy_in(buffer,data);
    store(1,ncb.ncb_retcode);
    store(2,ncb.ncb_lsn);
    store(3,ncb.ncb_num);
    store(8,ncb.ncb_length,16);
    p.memory.copy_in(address+10,ncb.ncb_callname);
    p.memory.copy_in(address+26,ncb.ncb_name);
    store(42,ncb.ncb_rto);
    store(43,ncb.ncb_sto);
    store(48,ncb.ncb_lana_num);
    store(49,ncb.ncb_cmd_cplt);
    p.set_error(result_error);
    return result;
}
}
void install_netbios(Process& p) {
    p.register_api("netapi32.dll","Netbios",1,netbios);
}
}
#else
namespace wr {void install_netbios(Process&) {}}
#endif
