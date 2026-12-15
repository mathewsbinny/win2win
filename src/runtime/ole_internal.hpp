#pragma once

#include <array>
#include <cstdint>
#include <memory>

namespace wr {

class Process;

namespace ole_detail {

class GlobalStreams;
class GlobalInterfaceTable;
class ApartmentStreams;

inline constexpr std::uint32_t current_thread=0xfffffffeu;
inline constexpr std::uint32_t invalid_argument=0x80070057u;
inline constexpr std::uint32_t out_of_memory=0x8007000eu;
inline constexpr std::uint32_t com_invalid_pointer=0x80004003u;
inline constexpr std::uint32_t stream_no_interface=0x80004002u;
inline constexpr std::uint32_t stream_not_implemented=0x80004001u;
using ComGuid=std::array<std::uint8_t,16>;
inline constexpr ComGuid iid_unknown{0,0,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46};
inline constexpr ComGuid iid_client_security{0x3d,0x01,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46};

ComGuid read_com_guid(Process& process,std::uint32_t address);
bool stream_supports_interface(const ComGuid& iid);

void install_proxy_security(Process& process);
std::shared_ptr<GlobalStreams> install_global_streams(Process& process);
std::shared_ptr<GlobalInterfaceTable> install_com_activation(Process& process,
                                                            const std::shared_ptr<GlobalStreams>& streams);
std::shared_ptr<ApartmentStreams> install_apartment_streams(Process& process,
                                                            const std::shared_ptr<GlobalStreams>& streams);
void finish_apartment(Process& process,GlobalInterfaceTable& table);
void finish_apartment(Process& process,ApartmentStreams& streams);

} // namespace ole_detail
} // namespace wr
