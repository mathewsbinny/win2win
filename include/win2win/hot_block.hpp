#pragma once
#include "win2win/runtime.hpp"
namespace wr {
struct HotBlockRun {
    U32 stop_before{},last_pc{};
    unsigned limit{},completed{};
};
using HotBlockFunction=void(*)(Cpu&,Memory&,std::uint64_t&,HotBlockRun&);
}
