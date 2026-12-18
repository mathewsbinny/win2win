"""High-address (>4 GB / MEM_TOP_DOWN) native x64 torture verifier.

Widens selected recovered Win2Win C++ profiles (`havok_mopp_assembler`,
`frostbite_math_and_io`, `frostbite_memory_and_streams`, `thread_handle_table`)
with `widen_x64.py`, compiles them together with a native AMD64 PE32+ torture
harness using MSVC x64 (`vcvars64.bat`, `/O2 /W4 /WX`), verifies the PE header
(`Machine == 0x8664`, `Magic == 0x20B`) via `pefile`, and executes every
widened x64 function with ALL heap/object/input/output buffers allocated above
`0x1'0000'0000` (4 GB) via `VirtualAlloc(..., MEM_RESERVE | MEM_COMMIT |
MEM_TOP_DOWN, PAGE_READWRITE)` (with explicit high-address fallback probing).

Every single buffer is hard-asserted to satisfy `(uintptr_t)ptr >= 0x100000000ULL`,
so any silent 32-bit pointer truncation crashes immediately and deterministically.

Includes a built-in `--self-test` negative probe that allocates a >4 GB buffer,
deliberately truncates its pointer via `(uint32_t)(uintptr_t)ptr`, dereferences
the truncated address inside Win32 SEH (`__try`/`__except`), and proves it
triggers `EXCEPTION_ACCESS_VIOLATION` (`0xC0000005`) deterministically.

Emits a `win2win.high-addr-x64.v1` JSON report.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_native_x64_profile  # noqa: E402
import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.high-addr-x64.v1"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B
HIGH_ADDR_THRESHOLD = 0x1_0000_0000
EXCEPTION_ACCESS_VIOLATION = 0xC0000005
SYNTHETIC_PROFILE_NAME = "synthetic_high_addr"

DEFAULT_PROFILES: tuple[str, ...] = (
    "havok_mopp_assembler",
    "frostbite_math_and_io",
    "frostbite_memory_and_streams",
    "thread_handle_table",
    "havok_core_classes",
    "frostbite_core_rtti",
    "frostbite_hot_path_callees",
    "frostbite_hot_path_callees_2",
    "engine_bulk_leaves_0",
    "engine_bulk_leaves_1",
    "engine_bulk_leaves_2",
    "engine_bulk_leaves_3",
    "engine_bulk_cfg_0",
    "engine_bulk_cfg_1",
    "engine_bulk_cfg_2",
    "engine_bulk_cfg_3",
    "engine_bulk_cfg_4",
    "engine_bulk_cfg_5",
    "engine_bulk_callgraph_0",
    "engine_bulk_callgraph_1",
    "engine_bulk_callgraph_2",
    "frostbite_top_blockers",
    "engine_ghidra_giant_0",
    "startup_slots_01405b6c",
    "startup_slots_01405b74",
    "startup_slots_01405b80",
    "startup_slots_01405b8c",
    "startup_slots_01405b9c",
    "startup_slots_01405bb4",
)

PROFILE_REGISTRY: dict[str, dict[str, Any]] = {
    "havok_mopp_assembler": {
        "module": "havok_mopp_assembler",
        "sources": [
            PROFILES_DIR / "havok_mopp_assembler" / "havok_mopp_assembler.hpp",
            PROFILES_DIR / "havok_mopp_assembler" / "havok_mopp_assembler.cpp",
        ],
        "fixed_wire_structs": [
            "MoppCodeInfo32",
            "MoppNodeBounds32",
            "HkpMoppDefaultAssembler32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP",
    },
    "frostbite_math_and_io": {
        "module": "frostbite_math_and_io",
        "sources": [
            PROFILES_DIR / "frostbite_math_and_io" / "frostbite_math_and_io.hpp",
            PROFILES_DIR / "frostbite_math_and_io" / "frostbite_math_and_io.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteMathIoVec3",
            "FrostbiteMathIoVec4",
            "FrostbiteMathIoMat4",
            "FrostbiteMathIoMat3x4",
            "FrostbiteMathIoLinearTransform",
            "FrostbiteMathIoAxisAlignedBox",
            "FrostbiteMathIoCStringSlot32",
            "FrostbiteMathIoHashResult32",
            "FrostbiteMathIoGuid32",
            "FrostbiteMathIoGuidStream32",
            "FrostbiteMathIoBitStream32",
            "FrostbiteMathIoBitStreamHandle32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO",
    },
    "frostbite_memory_and_streams": {
        "module": "frostbite_memory_and_streams",
        "sources": [
            PROFILES_DIR / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.hpp",
            PROFILES_DIR / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteCoreFixedBuffer32",
            "FrostbiteCoreIdOwner32",
            "FrostbiteCoreUniqueIdSet64_32",
            "FrostbiteCoreBitArray32",
            "FrostbiteCorePoolHeader32",
            "FrostbiteCorePoolState32",
            "FrostbiteCoreFieldKey13_32",
            "FrostbiteCoreStringBuilder32",
            "FrostbiteCoreBitStream32",
            "FrostbiteCoreBitStreamHandle32",
            "FrostbiteCoreHashTable32",
            "FrostbiteCoreStringRange32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS",
    },
    "thread_handle_table": {
        "module": "thread_handle_table",
        "sources": [
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.hpp",
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.cpp",
        ],
        "fixed_wire_structs": [
            "CriticalSection32",
            "ThreadHandleTable32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE",
    },
    "havok_core_classes": {
        "module": "havok_core_classes",
        "sources": [
            PROFILES_DIR / "havok_core_classes" / "havok_core_classes.hpp",
            PROFILES_DIR / "havok_core_classes" / "havok_core_classes.cpp",
        ],
        "fixed_wire_structs": [
            "HavokCoreArray32",
            "HavokCoreBaseObject32",
            "HavokCoreReferencedHeader32",
            "HavokCoreBroadPhase32",
            "HavokCoreContactMgr32",
            "HavokCoreMoppCode32",
            "HavokCoreMoppCostFunction32",
            "HavokCoreMoppCodeGenerator32",
            "HavokCoreDefaultToiResourceMgr32",
            "HavokCoreToiResourceInfo32",
            "HavokCoreStackAllocator32",
            "HavokCoreConvexPieceStreamData32",
            "HavokCoreMoppAssembler32",
            "HavokCoreMoppCachedPrimitive32",
            "HavokCoreMoppPrimitiveInfo32",
            "HavokCoreMoppCachedShapeMediator32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_HAVOK_CORE_CLASSES",
    },
    "frostbite_core_rtti": {
        "module": "frostbite_core_rtti",
        "sources": [
            PROFILES_DIR / "frostbite_core_rtti" / "frostbite_core_rtti.hpp",
            PROFILES_DIR / "frostbite_core_rtti" / "frostbite_core_rtti.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteRttiVec3",
            "FrostbiteRttiPosRecord32",
            "FrostbiteRttiGraphVertex32",
            "FrostbiteRttiNavGraph32",
            "FrostbiteRttiEdgeRef32",
            "FrostbiteRttiObject32",
            "FrostbiteRttiSphereConstraint32",
            "FrostbiteRttiBaseService32",
            "FrostbiteRttiVarRestorerU8_32",
            "FrostbiteRttiUdgAlts32",
            "FrostbiteRttiPathObjectEdgeConfig32",
            "FrostbiteRttiAABox32",
            "FrostbiteRttiPathObjectGraphConfig32",
            "FrostbiteRttiMapBuilder32",
            "FrostbiteRttiMpdBFolder32",
            "FrostbiteRttiCacheCell32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_CORE_RTTI",
    },
    "frostbite_hot_path_callees": {
        "module": "frostbite_hot_path_callees",
        "sources": [
            PROFILES_DIR / "frostbite_hot_path_callees" / "frostbite_hot_path_callees.hpp",
            PROFILES_DIR / "frostbite_hot_path_callees" / "frostbite_hot_path_callees.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteStringSpan32",
            "FrostbiteLiteralRule32",
            "FrostbiteLiteralTable32",
            "FrostbiteLiteralEntry32",
            "FrostbiteCursorPair32",
            "FrostbiteBmhMatcher32",
            "FrostbiteFixedPool32",
            "FrostbiteAtomicChunkPool32",
            "FrostbiteChunkAllocator32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH",
    },
    "frostbite_hot_path_callees_2": {
        "module": "frostbite_hot_path_callees_2",
        "sources": [
            PROFILES_DIR / "frostbite_hot_path_callees_2" / "frostbite_hot_path_callees_2.hpp",
            PROFILES_DIR / "frostbite_hot_path_callees_2" / "frostbite_hot_path_callees_2.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteFixedStr16",
            "FrostbiteParallelU32Table32",
            "FrostbiteBeStreamState32",
            "FrostbiteBeStreamReader32",
            "FrostbiteMsbBitReader32",
            "FrostbiteBitPackedArray32",
            "FrostbiteUint128",
            "FrostbiteBigInt16",
            "FrostbiteRc4State",
            "FrostbiteAtomic64",
            "FrostbiteU64DivRemResult",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH_2",
    },
    "engine_bulk_leaves_0": {
        "module": "engine_bulk_leaves_0",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_0" / "engine_bulk_leaves_0.hpp",
            PROFILES_DIR / "engine_bulk_leaves_0" / "engine_bulk_leaves_0.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves0Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_0",
    },
    "engine_bulk_leaves_1": {
        "module": "engine_bulk_leaves_1",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_1" / "engine_bulk_leaves_1.hpp",
            PROFILES_DIR / "engine_bulk_leaves_1" / "engine_bulk_leaves_1.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves1Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_1",
    },
    "engine_bulk_cfg_0": {
        "module": "engine_bulk_cfg_0",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_0" / "engine_bulk_cfg_0.hpp",
            PROFILES_DIR / "engine_bulk_cfg_0" / "engine_bulk_cfg_0.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_0",
    },
    "engine_ghidra_giant_0": {
        "module": "engine_ghidra_giant_0",
        "sources": [
            PROFILES_DIR / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.hpp",
            PROFILES_DIR / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_GHIDRA_GIANT_0",
    },
    "startup_slots_01405b6c": {
        "module": "startup_slots_01405b6c",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b6c" / "single_mgr.hpp",
            PROFILES_DIR / "startup_slots_01405b6c" / "single_mgr.cpp",
        ],
        "fixed_wire_structs": ["CriticalSection32"],
        "define": "W2W_HIGH_ADDR_ENABLE_STARTUP_01405B6C",
    },
    "startup_slots_01405b80": {
        "module": "startup_slots_01405b80",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.hpp",
            PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.cpp",
        ],
        "fixed_wire_structs": ["SinCosEntry32", "SinCosTable91", "TlsCleanupState32"],
        "define": "W2W_HIGH_ADDR_ENABLE_STARTUP_01405B80",
    },
    "engine_bulk_leaves_2": {
        "module": "engine_bulk_leaves_2",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_2" / "engine_bulk_leaves_2.hpp",
            PROFILES_DIR / "engine_bulk_leaves_2" / "engine_bulk_leaves_2.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves2Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_2",
    },
    "engine_bulk_leaves_3": {
        "module": "engine_bulk_leaves_3",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_3" / "engine_bulk_leaves_3.hpp",
            PROFILES_DIR / "engine_bulk_leaves_3" / "engine_bulk_leaves_3.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves3Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_3",
    },
    "engine_bulk_cfg_1": {
        "module": "engine_bulk_cfg_1",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_1" / "engine_bulk_cfg_1.hpp",
            PROFILES_DIR / "engine_bulk_cfg_1" / "engine_bulk_cfg_1.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_1",
    },
    "engine_bulk_cfg_2": {
        "module": "engine_bulk_cfg_2",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_2" / "engine_bulk_cfg_2.hpp",
            PROFILES_DIR / "engine_bulk_cfg_2" / "engine_bulk_cfg_2.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_2",
    },
    "engine_bulk_cfg_3": {
        "module": "engine_bulk_cfg_3",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_3" / "engine_bulk_cfg_3.hpp",
            PROFILES_DIR / "engine_bulk_cfg_3" / "engine_bulk_cfg_3.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_3",
    },
    "engine_bulk_cfg_4": {
        "module": "engine_bulk_cfg_4",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_4" / "engine_bulk_cfg_4.hpp",
            PROFILES_DIR / "engine_bulk_cfg_4" / "engine_bulk_cfg_4.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_4",
    },
    "engine_bulk_cfg_5": {
        "module": "engine_bulk_cfg_5",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_5" / "engine_bulk_cfg_5.hpp",
            PROFILES_DIR / "engine_bulk_cfg_5" / "engine_bulk_cfg_5.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_5",
    },
    "engine_bulk_callgraph_0": {
        "module": "engine_bulk_callgraph_0",
        "sources": [
            PROFILES_DIR / "engine_bulk_callgraph_0" / "engine_bulk_callgraph_0.hpp",
            PROFILES_DIR / "engine_bulk_callgraph_0" / "engine_bulk_callgraph_0.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkCallgraph0Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_0",
    },
    "engine_bulk_callgraph_1": {
        "module": "engine_bulk_callgraph_1",
        "sources": [
            PROFILES_DIR / "engine_bulk_callgraph_1" / "engine_bulk_callgraph_1.hpp",
            PROFILES_DIR / "engine_bulk_callgraph_1" / "engine_bulk_callgraph_1.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkCallgraph1Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_1",
    },
    "engine_bulk_callgraph_2": {
        "module": "engine_bulk_callgraph_2",
        "sources": [
            PROFILES_DIR / "engine_bulk_callgraph_2" / "engine_bulk_callgraph_2.hpp",
            PROFILES_DIR / "engine_bulk_callgraph_2" / "engine_bulk_callgraph_2.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkCallgraph2Object"],
        "define": "W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_2",
    },
    "frostbite_top_blockers": {
        "module": "frostbite_top_blockers",
        "sources": [
            PROFILES_DIR / "frostbite_top_blockers" / "frostbite_top_blockers.hpp",
            PROFILES_DIR / "frostbite_top_blockers" / "frostbite_top_blockers.cpp",
        ],
        "fixed_wire_structs": [],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_TOP_BLOCKERS",
    },
    "startup_slots_01405b74": {
        "module": "startup_slots_01405b74",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b74" / "startup_slots_01405b74.hpp",
            PROFILES_DIR / "startup_slots_01405b74" / "startup_slots_01405b74.cpp",
        ],
        "fixed_wire_structs": ["CriticalSection32", "OsVersionInfoA32", "Vec4f32"],
        "guard_x86_static_assert_structs": [
            "SimpleArray32",
            "AtlBaseModule32",
            "AtlWinModule32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_STARTUP_01405B74",
    },
    "startup_slots_01405b8c": {
        "module": "startup_slots_01405b8c",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b8c" / "startup_slots_01405b8c.hpp",
            PROFILES_DIR / "startup_slots_01405b8c" / "startup_slots_01405b8c.cpp",
        ],
        "fixed_wire_structs": [
            "AllocatorLock32",
            "AllocatorLocksState32",
            "Tls2CleanupState32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_STARTUP_01405B8C",
    },
    "startup_slots_01405b9c": {
        "module": "startup_slots_01405b9c",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b9c" / "startup_slots_01405b9c.hpp",
            PROFILES_DIR / "startup_slots_01405b9c" / "startup_slots_01405b9c.cpp",
        ],
        "fixed_wire_structs": ["CriticalSectionStorage32", "Tls3CleanupState32"],
        "define": "W2W_HIGH_ADDR_ENABLE_STARTUP_01405B9C",
    },
    "startup_slots_01405bb4": {
        "module": "startup_slots_01405bb4",
        "sources": [
            PROFILES_DIR / "startup_slots_01405bb4" / "startup_slots_01405bb4.hpp",
            PROFILES_DIR / "startup_slots_01405bb4" / "startup_slots_01405bb4.cpp",
        ],
        "fixed_wire_structs": [
            "Tls4CleanupState32",
            "Obj0154c5c0State32",
            "Obj0154c5e0State32",
            "PodCopiesState32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_STARTUP_01405BB4",
    },
}


HIGH_ADDR_DRIVER_SOURCE = r"""#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP
#include "havok_mopp_assembler.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO
#include "frostbite_math_and_io.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS
#include "frostbite_memory_and_streams.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE
#include "thread_handle_table.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_CORE_CLASSES
#include "havok_core_classes.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_CORE_RTTI
#include "frostbite_core_rtti.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH
#include "frostbite_hot_path_callees.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH_2
#include "frostbite_hot_path_callees_2.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_0
#include "engine_bulk_leaves_0.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_1
#include "engine_bulk_leaves_1.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_0
#include "engine_bulk_cfg_0.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_GHIDRA_GIANT_0
#include "engine_ghidra_giant_0.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B6C
#include "single_mgr.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B80
#include "startup_slots_01405b80.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_2
#include "engine_bulk_leaves_2.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_3
#include "engine_bulk_leaves_3.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_1
#include "engine_bulk_cfg_1.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_2
#include "engine_bulk_cfg_2.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_3
#include "engine_bulk_cfg_3.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_4
#include "engine_bulk_cfg_4.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_5
#include "engine_bulk_cfg_5.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_0
#include "engine_bulk_callgraph_0.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_1
#include "engine_bulk_callgraph_1.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_2
#include "engine_bulk_callgraph_2.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_TOP_BLOCKERS
#include "frostbite_top_blockers.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B74
#include "startup_slots_01405b74.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B8C
#include "startup_slots_01405b8c.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B9C
#include "startup_slots_01405b9c.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405BB4
#include "startup_slots_01405bb4.hpp"
#endif

#ifndef W2W_HIGH_ADDR_ENABLE_SYNTHETIC
using namespace win2win::recovered;
#endif

namespace {

static_assert(sizeof(void*) == 8, "High-address torture harness must compile as 64-bit AMD64");
static_assert(sizeof(std::uintptr_t) == 8, "uintptr_t must be 64-bit");

constexpr std::uintptr_t kHighAddrThreshold = 0x100000000ULL;
constexpr std::uintptr_t kExplicitProbeBase = 0x0000010000000000ULL;
constexpr std::uintptr_t kExplicitProbeStep = 0x0000000100000000ULL;
constexpr std::size_t kExplicitProbeAttempts = 64u;

struct HighAllocStats {
    std::uint64_t alloc_count = 0;
    std::uint64_t free_count = 0;
    std::uint64_t top_down_hits = 0;
    std::uint64_t fallback_probe_hits = 0;
    std::uint64_t total_bytes_requested = 0;
    std::uintptr_t min_addr = (std::numeric_limits<std::uintptr_t>::max)();
    std::uintptr_t max_addr = 0;
    bool all_above_4gb = true;
};

HighAllocStats g_alloc_stats{};

void* high_alloc_raw(std::size_t size_bytes) {
    const std::size_t alloc_size = size_bytes == 0u ? 16u : size_bytes;
    void* ptr = ::VirtualAlloc(
        nullptr,
        alloc_size,
        MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,
        PAGE_READWRITE);

    bool used_fallback = false;
    if (ptr != nullptr && reinterpret_cast<std::uintptr_t>(ptr) < kHighAddrThreshold) {
        ::VirtualFree(ptr, 0, MEM_RELEASE);
        ptr = nullptr;
    }

    if (ptr == nullptr) {
        used_fallback = true;
        for (std::size_t attempt = 0; attempt < kExplicitProbeAttempts; ++attempt) {
            const std::uintptr_t hint = kExplicitProbeBase + attempt * kExplicitProbeStep;
            ptr = ::VirtualAlloc(
                reinterpret_cast<LPVOID>(hint),
                alloc_size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE);
            if (ptr != nullptr) {
                if (reinterpret_cast<std::uintptr_t>(ptr) >= kHighAddrThreshold) {
                    break;
                }
                ::VirtualFree(ptr, 0, MEM_RELEASE);
                ptr = nullptr;
            }
        }
    }

    if (ptr == nullptr) {
        std::fprintf(stderr, "FATAL: VirtualAlloc failed to allocate >4GB buffer (%zu bytes)\n", alloc_size);
        std::exit(2);
    }

    const std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(ptr);
    if (addr < kHighAddrThreshold) {
        g_alloc_stats.all_above_4gb = false;
        std::fprintf(
            stderr,
            "FATAL: hard-assert failed: ptr=0x%016llX < 0x100000000\n",
            static_cast<unsigned long long>(addr));
        ::VirtualFree(ptr, 0, MEM_RELEASE);
        std::exit(3);
    }

    ++g_alloc_stats.alloc_count;
    if (used_fallback) {
        ++g_alloc_stats.fallback_probe_hits;
    } else {
        ++g_alloc_stats.top_down_hits;
    }
    g_alloc_stats.total_bytes_requested += static_cast<std::uint64_t>(alloc_size);
    if (addr < g_alloc_stats.min_addr) {
        g_alloc_stats.min_addr = addr;
    }
    if (addr > g_alloc_stats.max_addr) {
        g_alloc_stats.max_addr = addr;
    }
    return ptr;
}

void high_free_raw(void* ptr) {
    if (ptr != nullptr) {
        if (::VirtualFree(ptr, 0, MEM_RELEASE) == 0) {
            std::fprintf(stderr, "FATAL: VirtualFree failed for %p\n", ptr);
            std::exit(4);
        }
        ++g_alloc_stats.free_count;
    }
}

template <typename T>
class HighObj {
public:
    HighObj() {
        void* raw = high_alloc_raw(sizeof(T));
        ptr_ = ::new (raw) T();
    }

    explicit HighObj(const T& init_val) {
        void* raw = high_alloc_raw(sizeof(T));
        ptr_ = ::new (raw) T(init_val);
    }

    ~HighObj() {
        if (ptr_ != nullptr) {
            ptr_->~T();
            high_free_raw(ptr_);
            ptr_ = nullptr;
        }
    }

    HighObj(const HighObj&) = delete;
    HighObj& operator=(const HighObj&) = delete;

    T* get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    T& operator*() const noexcept { return *ptr_; }

private:
    T* ptr_ = nullptr;
};

template <typename T>
class HighArray {
public:
    explicit HighArray(std::size_t count) : count_(count) {
        const std::size_t bytes = count * sizeof(T);
        void* raw = high_alloc_raw(bytes);
        ptr_ = static_cast<T*>(raw);
        std::memset(ptr_, 0, bytes);
    }

    ~HighArray() {
        if (ptr_ != nullptr) {
            high_free_raw(ptr_);
            ptr_ = nullptr;
        }
    }

    HighArray(const HighArray&) = delete;
    HighArray& operator=(const HighArray&) = delete;

    T* data() const noexcept { return ptr_; }
    std::size_t size() const noexcept { return count_; }
    T& operator[](std::size_t idx) const noexcept { return ptr_[idx]; }

private:
    T* ptr_ = nullptr;
    std::size_t count_ = 0;
};

class HighCString {
public:
    explicit HighCString(const char* src) {
        const std::size_t len = std::strlen(src);
        buf_ = static_cast<char*>(high_alloc_raw(len + 1u));
        std::memcpy(buf_, src, len + 1u);
    }

    ~HighCString() {
        if (buf_ != nullptr) {
            high_free_raw(buf_);
            buf_ = nullptr;
        }
    }

    HighCString(const HighCString&) = delete;
    HighCString& operator=(const HighCString&) = delete;

    char* data() const noexcept { return buf_; }
    const char* c_str() const noexcept { return buf_; }

private:
    char* buf_ = nullptr;
};

bool approx_eq(float a, float b, float tol = 1e-4f) {
    return std::fabs(a - b) <= tol;
}

// ---------------------------------------------------------------------------
// Built-in negative probe: deliberate 32-bit pointer truncation -> 0xC0000005
// ---------------------------------------------------------------------------

struct SelfTestResult {
    bool executed = false;
    bool passed = false;
    bool caught_access_violation = false;
    std::uint32_t exception_code = 0u;
    std::uintptr_t original_ptr = 0u;
    std::uintptr_t truncated_ptr = 0u;
    std::uint32_t high_bits_lost = 0u;
    std::uint8_t sentinel_verified = 0u;
};

__declspec(noinline) std::uint8_t deref_truncated_probe(
    std::uintptr_t truncated_addr,
    std::uint32_t* out_exception_code,
    int* out_caught) {
    *out_exception_code = 0u;
    *out_caught = 0;
    volatile std::uint8_t observed = 0u;
    __try {
        volatile std::uint8_t* bad_ptr =
            reinterpret_cast<volatile std::uint8_t*>(truncated_addr);
        observed = *bad_ptr;
    } __except (
        GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
            ? EXCEPTION_EXECUTE_HANDLER
            : EXCEPTION_CONTINUE_SEARCH) {
        *out_exception_code = static_cast<std::uint32_t>(GetExceptionCode());
        *out_caught = 1;
    }
    return observed;
}

SelfTestResult run_negative_truncation_probe() {
    SelfTestResult res{};
    res.executed = true;

    // Allocate a >4 GB buffer whose truncated 32-bit address is guaranteed unmapped
    // (MEM_FREE or PAGE_NOACCESS) so dereferencing it deterministically faults.
    void* held[16] = {};
    std::size_t held_count = 0u;
    void* chosen = nullptr;
    std::uintptr_t chosen_addr = 0u;
    std::uintptr_t chosen_trunc = 0u;

    for (std::size_t attempt = 0; attempt < 16u; ++attempt) {
        void* p = high_alloc_raw(4096u);
        const std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(p);
        const std::uint32_t low32 = static_cast<std::uint32_t>(addr);
        const std::uintptr_t trunc = static_cast<std::uintptr_t>(low32);

        MEMORY_BASIC_INFORMATION mbi{};
        const SIZE_T q = ::VirtualQuery(reinterpret_cast<LPCVOID>(trunc), &mbi, sizeof(mbi));
        const bool unmapped = (q == 0u) || (mbi.State == MEM_FREE) ||
                              (mbi.State == MEM_RESERVE) ||
                              ((mbi.Protect & PAGE_NOACCESS) != 0u);
        if (unmapped) {
            chosen = p;
            chosen_addr = addr;
            chosen_trunc = trunc;
            break;
        }
        held[held_count++] = p;
    }

    for (std::size_t i = 0; i < held_count; ++i) {
        high_free_raw(held[i]);
    }

    if (chosen == nullptr) {
        res.passed = false;
        return res;
    }

    volatile std::uint8_t* good_ptr = static_cast<volatile std::uint8_t*>(chosen);
    good_ptr[0] = 0xA5u;
    res.sentinel_verified = good_ptr[0];
    res.original_ptr = chosen_addr;
    res.truncated_ptr = chosen_trunc;
    res.high_bits_lost = static_cast<std::uint32_t>(chosen_addr >> 32);

    std::uint32_t exc_code = 0u;
    int caught = 0;
    (void)deref_truncated_probe(chosen_trunc, &exc_code, &caught);

    high_free_raw(chosen);

    res.caught_access_violation = (caught == 1 && exc_code == EXCEPTION_ACCESS_VIOLATION);
    res.exception_code = exc_code;
    res.passed = (res.original_ptr >= kHighAddrThreshold) &&
                 (res.high_bits_lost != 0u) &&
                 (res.sentinel_verified == 0xA5u) &&
                 res.caught_access_violation;
    return res;
}

// ---------------------------------------------------------------------------
// Profile 1: havok_mopp_assembler
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP
struct MoppMockState {
    std::uint32_t tls_slots[16] = {};
    int tls_get_calls = 0;
    int dealloc_calls = 0;
    std::uint32_t last_mgr_va = 0u;
    HkpMoppDefaultAssembler32* last_obj = nullptr;
    std::uint32_t last_num_bytes = 0u;
    std::uint32_t last_mem_class = 0u;
};

MoppMockState* g_mopp_mock = nullptr;

std::uint32_t mopp_mock_tls_get(std::uint32_t slot) {
    ++g_mopp_mock->tls_get_calls;
    if (slot < 16u) {
        return g_mopp_mock->tls_slots[slot];
    }
    return 0u;
}

void mopp_mock_dealloc(
    std::uint32_t memory_mgr_va,
    HkpMoppDefaultAssembler32* obj,
    std::uint32_t num_bytes,
    std::uint32_t mem_class) {
    ++g_mopp_mock->dealloc_calls;
    g_mopp_mock->last_mgr_va = memory_mgr_va;
    g_mopp_mock->last_obj = obj;
    g_mopp_mock->last_num_bytes = num_bytes;
    g_mopp_mock->last_mem_class = mem_class;
}

bool check_havok_mopp_assembler() {
    HighObj<MoppMockState> mock_state;
    g_mopp_mock = mock_state.get();

    HighObj<HkpMoppDefaultAssembler32> asm_obj;
    std::memset(asm_obj.get(), 0, sizeof(HkpMoppDefaultAssembler32));
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj->mem_size_and_flags = 0x0064u;
    asm_obj->reference_count = 1u;

    if (recovered_mopp_default_assembler_get_num_splits(asm_obj.get()) != 13u ||
        recovered_mopp_default_assembler_get_split_dirs_va(asm_obj.get()) != 0x0187E3B0u) {
        g_mopp_mock = nullptr;
        return false;
    }

    constexpr double kQuantRange = 254.0;
    constexpr double kScaleMult = 65536.0;

    HighObj<MoppNodeBounds32> bounds;
    HighObj<MoppCodeInfo32> out_info;

    // X-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, -10.0f, 90.0f, 2.0f, 12.0f, -5.0f, 15.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_x = static_cast<float>((kQuantRange / 100.0) * kScaleMult);
    if (!approx_eq(out_info->offset[0], -10.0f) ||
        !approx_eq(out_info->offset[1], 2.0f) ||
        !approx_eq(out_info->offset[2], -5.0f) ||
        !approx_eq(out_info->offset[3], exp_x, 1e-1f)) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Y-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, 1.0f, 6.0f, -20.0f, 60.0f, 3.0f, 13.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_y = static_cast<float>((kQuantRange / 80.0) * kScaleMult);
    if (!approx_eq(out_info->offset[1], -20.0f) || !approx_eq(out_info->offset[3], exp_y, 1e-1f)) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Z-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, 0.5f, 2.5f, 1.5f, 4.5f, -50.0f, 200.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_z = static_cast<float>((kQuantRange / 250.0) * kScaleMult);
    if (!approx_eq(out_info->offset[2], -50.0f) || !approx_eq(out_info->offset[3], exp_z, 1e-1f)) {
        g_mopp_mock = nullptr;
        return false;
    }

    HighObj<HavokMoppRuntimeOps> ops;
    ops->tls_get_value = &mopp_mock_tls_get;
    ops->deallocate_chunk = &mopp_mock_dealloc;

    // Non-deleting dtor
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    HkpMoppDefaultAssembler32* r0 =
        recovered_mopp_default_assembler_scalar_dtor(asm_obj.get(), 0u, 3u, ops.get());
    if (r0 != asm_obj.get() ||
        reinterpret_cast<std::uintptr_t>(r0) < kHighAddrThreshold ||
        asm_obj->vtable_va != kHkBaseObjectVtableVa ||
        g_mopp_mock->tls_get_calls != 0 ||
        g_mopp_mock->dealloc_calls != 0) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Deleting dtor (verifies full 64-bit >4GB pointer round-trip through dealloc callback)
    g_mopp_mock->tls_slots[3] = 0x01A2B3C4u;
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj->mem_size_and_flags = 0x0064u;
    HkpMoppDefaultAssembler32* r1 =
        recovered_mopp_default_assembler_scalar_dtor(asm_obj.get(), 1u, 3u, ops.get());
    if (r1 != asm_obj.get() ||
        reinterpret_cast<std::uintptr_t>(r1) < kHighAddrThreshold ||
        asm_obj->vtable_va != kHkBaseObjectVtableVa ||
        g_mopp_mock->tls_get_calls != 1 ||
        g_mopp_mock->dealloc_calls != 1 ||
        g_mopp_mock->last_mgr_va != 0x01A2B3C4u ||
        g_mopp_mock->last_obj != asm_obj.get() ||
        g_mopp_mock->last_num_bytes != 0x0064u ||
        g_mopp_mock->last_mem_class != kHkMemoryClassCdinfo) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Direct dtor
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    recovered_mopp_assembler_dtor(asm_obj.get());
    if (asm_obj->vtable_va != kHkBaseObjectVtableVa) {
        g_mopp_mock = nullptr;
        return false;
    }

    g_mopp_mock = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Shared >4 GB guest memory arena for Frostbite profiles
// ---------------------------------------------------------------------------

#if defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO) || defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS) || defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH) || defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH_2) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_0) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_1) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_2) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_3) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_4) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_5) || defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_TOP_BLOCKERS)
constexpr std::uint32_t kGuestBaseVa = 0x20000000u;
constexpr std::size_t kGuestMemSize = 8192u;

struct HighGuestArena {
    std::uint8_t* mem = nullptr;
    std::size_t size = 0u;
    int fallback_free_calls = 0;
    std::uint32_t last_fallback_free_va = 0u;
};

HighGuestArena* g_guest = nullptr;

std::uint8_t guest_read_u8(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) >= g_guest->size) {
        return 0u;
    }
    return g_guest->mem[va - kGuestBaseVa];
}

void guest_write_u8(std::uint32_t va, std::uint8_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) >= g_guest->size) {
        return;
    }
    g_guest->mem[va - kGuestBaseVa] = value;
}

std::uint16_t guest_read_u16(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 2u > g_guest->size) {
        return 0u;
    }
    std::uint16_t out = 0u;
    std::memcpy(&out, &g_guest->mem[va - kGuestBaseVa], 2u);
    return out;
}

void guest_write_u16(std::uint32_t va, std::uint16_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 2u > g_guest->size) {
        return;
    }
    std::memcpy(&g_guest->mem[va - kGuestBaseVa], &value, 2u);
}

std::uint32_t guest_read_u32(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > g_guest->size) {
        return 0u;
    }
    std::uint32_t out = 0u;
    std::memcpy(&out, &g_guest->mem[va - kGuestBaseVa], 4u);
    return out;
}

void guest_write_u32(std::uint32_t va, std::uint32_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > g_guest->size) {
        return;
    }
    std::memcpy(&g_guest->mem[va - kGuestBaseVa], &value, 4u);
}

void guest_fallback_free(std::uint32_t ptr_va) {
    ++g_guest->fallback_free_calls;
    g_guest->last_fallback_free_va = ptr_va;
}

std::uint8_t ctx_guest_read_u8(void* ctx, std::uint32_t va) {
    auto* arena = static_cast<HighGuestArena*>(ctx);
    if (arena == nullptr || reinterpret_cast<std::uintptr_t>(arena) < kHighAddrThreshold ||
        va < kGuestBaseVa || (va - kGuestBaseVa) >= arena->size) {
        return 0u;
    }
    return arena->mem[va - kGuestBaseVa];
}

std::uint16_t ctx_guest_read_u16(void* ctx, std::uint32_t va) {
    auto* arena = static_cast<HighGuestArena*>(ctx);
    if (arena == nullptr || reinterpret_cast<std::uintptr_t>(arena) < kHighAddrThreshold ||
        va < kGuestBaseVa || (va - kGuestBaseVa) + 2u > arena->size) {
        return 0u;
    }
    std::uint16_t out = 0u;
    std::memcpy(&out, &arena->mem[va - kGuestBaseVa], 2u);
    return out;
}

std::uint32_t ctx_guest_read_u32(void* ctx, std::uint32_t va) {
    auto* arena = static_cast<HighGuestArena*>(ctx);
    if (arena == nullptr || reinterpret_cast<std::uintptr_t>(arena) < kHighAddrThreshold ||
        va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > arena->size) {
        return 0u;
    }
    std::uint32_t out = 0u;
    std::memcpy(&out, &arena->mem[va - kGuestBaseVa], 4u);
    return out;
}

void ctx_guest_write_u8(void* ctx, std::uint32_t va, std::uint8_t value) {
    auto* arena = static_cast<HighGuestArena*>(ctx);
    if (arena == nullptr || reinterpret_cast<std::uintptr_t>(arena) < kHighAddrThreshold ||
        va < kGuestBaseVa || (va - kGuestBaseVa) >= arena->size) {
        return;
    }
    arena->mem[va - kGuestBaseVa] = value;
}

void ctx_guest_write_u16(void* ctx, std::uint32_t va, std::uint16_t value) {
    auto* arena = static_cast<HighGuestArena*>(ctx);
    if (arena == nullptr || reinterpret_cast<std::uintptr_t>(arena) < kHighAddrThreshold ||
        va < kGuestBaseVa || (va - kGuestBaseVa) + 2u > arena->size) {
        return;
    }
    std::memcpy(&arena->mem[va - kGuestBaseVa], &value, 2u);
}

void ctx_guest_write_u32(void* ctx, std::uint32_t va, std::uint32_t value) {
    auto* arena = static_cast<HighGuestArena*>(ctx);
    if (arena == nullptr || reinterpret_cast<std::uintptr_t>(arena) < kHighAddrThreshold ||
        va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > arena->size) {
        return;
    }
    std::memcpy(&arena->mem[va - kGuestBaseVa], &value, 4u);
}
#endif

// ---------------------------------------------------------------------------
// Profile 2: frostbite_math_and_io
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO
bool check_frostbite_math_and_io() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();
    g_guest = arena_meta.get();

    HighObj<FrostbiteMathIoRuntimeOps> ops;
    ops->read_u8 = &guest_read_u8;
    ops->write_u8 = &guest_write_u8;
    ops->read_u32 = &guest_read_u32;
    ops->write_u32 = &guest_write_u32;

    if (!approx_eq(recovered_fb_math_select_f32(1.0f, 10.0f, -5.0f), 10.0f) ||
        !approx_eq(recovered_fb_math_select_f32(-0.5f, 10.0f, -5.0f), -5.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec3> va(FrostbiteMathIoVec3{1.0f, -2.0f, 3.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> vb(FrostbiteMathIoVec3{4.0f, 5.0f, -6.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> vout;
    recovered_fb_vec3_negate(va.get(), vout.get());
    if (!approx_eq(vout->x, -1.0f) || !approx_eq(vout->y, 2.0f) || !approx_eq(vout->z, -3.0f)) {
        g_guest = nullptr;
        return false;
    }
    if (recovered_fb_vec3_equals(va.get(), va.get()) != 1u ||
        recovered_fb_vec3_not_equals(va.get(), vb.get()) != 1u ||
        !approx_eq(recovered_fb_vec3_dot(va.get(), vb.get()), -24.0f)) {
        g_guest = nullptr;
        return false;
    }
    recovered_fb_vec3_cross(vout.get(), va.get(), vb.get());
    if (!approx_eq(vout->x, -3.0f) || !approx_eq(vout->y, 18.0f) || !approx_eq(vout->z, 13.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec4> r0(FrostbiteMathIoVec4{1.0f, 2.0f, 3.0f, 4.0f});
    HighObj<FrostbiteMathIoVec4> r1(FrostbiteMathIoVec4{5.0f, 6.0f, 7.0f, 8.0f});
    HighObj<FrostbiteMathIoVec4> r2(FrostbiteMathIoVec4{9.0f, 10.0f, 11.0f, 12.0f});
    HighObj<FrostbiteMathIoVec4> r3(FrostbiteMathIoVec4{13.0f, 14.0f, 15.0f, 16.0f});
    HighObj<FrostbiteMathIoMat4> mat;
    HighObj<FrostbiteMathIoMat4> mt;
    recovered_fb_mat4_init(mat.get(), r0.get(), r1.get(), r2.get(), r3.get());
    recovered_fb_mat4_transpose_sse(
        &mt->rows[0], &mt->rows[1], &mt->rows[2], &mt->rows[3],
        &mat->rows[0], &mat->rows[1], &mat->rows[2], &mat->rows[3]);
    if (!approx_eq(mt->rows[0].y, 5.0f) || !approx_eq(mt->rows[3].w, 16.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec4> v4add;
    HighObj<FrostbiteMathIoVec4> v4sub;
    HighObj<FrostbiteMathIoVec4> v4sc;
    HighObj<FrostbiteMathIoVec4> v4lerp;
    recovered_fb_vec4_add(r0.get(), v4add.get(), r1.get());
    recovered_fb_vec4_sub(r1.get(), v4sub.get(), r0.get());
    recovered_fb_vec4_scale(r0.get(), v4sc.get(), 2.0f);
    recovered_fb_vec4_scale_in_place(v4sc.get(), 0.5f);
    recovered_fb_vec4_lerp(v4lerp.get(), r0.get(), r1.get(), 0.25f);
    if (!approx_eq(v4add->x, 6.0f) || !approx_eq(v4sub->x, 4.0f) ||
        !approx_eq(v4sc->x, 1.0f) || !approx_eq(recovered_fb_vec4_dot(r0.get(), r1.get()), 70.0f) ||
        !approx_eq(v4lerp->x, 2.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec3> lt_left(FrostbiteMathIoVec3{2.0f, 0.0f, 0.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> lt_up(FrostbiteMathIoVec3{0.0f, 3.0f, 0.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> lt_fwd(FrostbiteMathIoVec3{0.0f, 0.0f, 4.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> lt_trans(FrostbiteMathIoVec3{10.0f, 20.0f, 30.0f, 0.0f});
    HighObj<FrostbiteMathIoLinearTransform> xf;
    recovered_fb_linear_transform_init(xf.get(), lt_left.get(), lt_up.get(), lt_fwd.get(), lt_trans.get());
    HighObj<FrostbiteMathIoVec3> pt(FrostbiteMathIoVec3{1.0f, 2.0f, 3.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> pt_out;
    HighObj<FrostbiteMathIoVec3> dir_out;
    recovered_fb_linear_transform_point(pt_out.get(), pt.get(), xf.get());
    recovered_fb_linear_transform_normal(dir_out.get(), pt.get(), xf.get());
    if (!approx_eq(pt_out->x, 12.0f) || !approx_eq(dir_out->z, 12.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoAxisAlignedBox> box;
    HighObj<FrostbiteMathIoVec3> bmin(FrostbiteMathIoVec3{0.0f, 0.0f, 0.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> bmax(FrostbiteMathIoVec3{2.0f, 4.0f, 6.0f, 0.0f});
    recovered_fb_aabb_init(box.get(), bmin.get(), bmax.get());
    HighObj<FrostbiteMathIoVec3> expand_pt(FrostbiteMathIoVec3{-1.0f, 10.0f, 3.0f, 0.0f});
    recovered_fb_aabb_add_point_sse(box.get(), expand_pt.get());
    HighObj<FrostbiteMathIoVec3> bsize;
    recovered_fb_aabb_size(box.get(), bsize.get());
    if (!approx_eq(bsize->x, 3.0f) || !approx_eq(bsize->y, 10.0f) || !approx_eq(bsize->z, 6.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighCString s_upper("BFBC2");
    HighCString s_lower("bfbc2");
    const std::uint32_t h_djb = recovered_fb_hash_djb2_xor(s_upper.c_str());
    const std::uint32_t h_ci = recovered_fb_hash_djb2_xor_ci(s_upper.c_str());
    const std::uint32_t h_fnv = recovered_fb_hash_fnv1a_cstr(s_upper.c_str());
    if (h_djb == 0u || h_ci != recovered_fb_hash_djb2_xor(s_lower.c_str()) || h_fnv == 0u) {
        g_guest = nullptr;
        return false;
    }
    HighObj<FrostbiteMathIoHashResult32> hres;
    recovered_fb_hash_ci_store(hres.get(), s_upper.c_str());
    if (hres->hash_value != h_ci) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t crc_va = kGuestBaseVa + 0x100u;
    recovered_fb_crc32_init_table(0u, crc_va, ops.get());
    if (guest_read_u32(crc_va) != 0u || guest_read_u32(crc_va + 4u) != 0x77073096u) {
        g_guest = nullptr;
        return false;
    }

    HighCString path_buf("a\\b/c");
    recovered_fb_path_normalize_slashes(path_buf.data(), '/');
    if (std::strcmp(path_buf.c_str(), "a/b/c") != 0) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t bs_va = kGuestBaseVa + 0x600u;
    guest_write_u32(bs_va, 0xA55A1234u);
    guest_write_u32(bs_va + 4u, 0xDEADBEEFu);
    HighObj<FrostbiteMathIoBitStream32> bs;
    std::memset(bs.get(), 0, sizeof(FrostbiteMathIoBitStream32));
    recovered_fb_bitstream_init_read(bs.get(), bs_va, 64u, ops.get());
    const std::uint32_t bits8 = recovered_fb_bitstream_read_bits(bs.get(), 8u, ops.get());
    if (bits8 == 0xFFFFFFFFu) {
        g_guest = nullptr;
        return false;
    }
    recovered_fb_bitstream_advance_bits(bs.get(), 8u, ops.get());

    g_guest = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 3: frostbite_memory_and_streams
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS
bool check_frostbite_memory_and_streams() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();
    g_guest = arena_meta.get();

    HighObj<FrostbiteCoreRuntimeOps> ops;
    ops->read_u8 = &guest_read_u8;
    ops->write_u8 = &guest_write_u8;
    ops->read_u32 = &guest_read_u32;
    ops->write_u32 = &guest_write_u32;
    ops->fallback_free = &guest_fallback_free;

    HighArray<std::uint8_t> sample(4u);
    sample[0] = 0x01u;
    sample[1] = 0x02u;
    sample[2] = 0x03u;
    sample[3] = 0x04u;
    HighCString hex1("7F");
    HighCString hex2("a9");
    if (recovered_fb_compute_fletcher16(4u, sample.data()) != 0xE114u ||
        recovered_fb_compute_fletcher16(0u, sample.data()) != 0xFF00u ||
        recovered_fb_parse_hex_byte(hex1.c_str()) != 0x7Fu ||
        recovered_fb_parse_hex_byte(hex2.c_str()) != 0xA9u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t varints[5] = {0u, 127u, 128u, 300u, 0x12345678u};
    HighObj<std::uint32_t> w_cur(kGuestBaseVa + 0x000u);
    for (std::uint32_t v : varints) {
        recovered_fb_write_var_uint32(w_cur.get(), v, ops.get());
    }
    HighObj<std::uint32_t> r_cur(kGuestBaseVa + 0x000u);
    for (std::uint32_t expected : varints) {
        if (recovered_fb_read_var_uint32(r_cur.get(), ops.get()) != expected) {
            g_guest = nullptr;
            return false;
        }
    }
    if (*r_cur != *w_cur) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteCoreFixedBuffer32> fb1;
    HighObj<FrostbiteCoreFixedBuffer32> fb2;
    std::memset(fb1.get(), 0, sizeof(FrostbiteCoreFixedBuffer32));
    std::memset(fb2.get(), 0, sizeof(FrostbiteCoreFixedBuffer32));
    fb1->length = 4u;
    fb2->length = 4u;
    std::memcpy(fb1->data, "BFBC", 4u);
    std::memcpy(fb2->data, "BFBC", 4u);
    if (recovered_fb_fixed_buffer_equals(fb1.get(), fb2.get()) != 1u) {
        g_guest = nullptr;
        return false;
    }
    fb2->data[3] = '2';
    if (recovered_fb_fixed_buffer_equals(fb1.get(), fb2.get()) != 0u) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteCoreUniqueIdSet64_32> id_set;
    std::memset(id_set.get(), 0, sizeof(FrostbiteCoreUniqueIdSet64_32));
    HighObj<FrostbiteCoreIdOwner32> owner;
    owner->id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(owner.get(), id_set.get());
    owner->id_value = 0x2222u;
    recovered_fb_unique_id_set64_insert(owner.get(), id_set.get());
    owner->id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(owner.get(), id_set.get());
    if (id_set->count != 2u || id_set->entries[0] != 0x1111u || id_set->entries[1] != 0x2222u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t ba_words_va = kGuestBaseVa + 0x100u;
    const std::uint32_t mask_words_va = kGuestBaseVa + 0x110u;
    const std::uint32_t empty_words_va = kGuestBaseVa + 0x120u;
    const std::uint32_t diff_out_va = kGuestBaseVa + 0x140u;
    const std::uint32_t set_out_va = kGuestBaseVa + 0x160u;

    guest_write_u32(ba_words_va + 0u, 0x0000000Du);
    guest_write_u32(ba_words_va + 4u, 0x00000005u);
    guest_write_u32(mask_words_va + 0u, 0x00000005u);
    guest_write_u32(mask_words_va + 4u, 0x00000001u);

    HighObj<FrostbiteCoreBitArray32> ba(FrostbiteCoreBitArray32{0u, ba_words_va, 0u, 64u, 2u});
    HighObj<FrostbiteCoreBitArray32> ba_mask(FrostbiteCoreBitArray32{0u, mask_words_va, 0u, 64u, 2u});
    HighObj<FrostbiteCoreBitArray32> ba_empty(FrostbiteCoreBitArray32{0u, empty_words_va, 0u, 64u, 2u});

    if (recovered_fb_bitarray_popcount(ba.get(), ops.get()) != 5u ||
        recovered_fb_bitarray_is_empty(ba.get(), ops.get()) != 0u ||
        recovered_fb_bitarray_is_empty(ba_empty.get(), ops.get()) != 1u ||
        recovered_fb_bitarray_find_first_zero(ba.get(), ops.get()) != 1u ||
        recovered_fb_bitarray_find_first_one(ba.get(), ops.get()) != 0u) {
        g_guest = nullptr;
        return false;
    }
    if (recovered_fb_bitarray_collect_diff(ba.get(), ba_mask.get(), diff_out_va, ops.get()) != 2u ||
        recovered_fb_bitarray_collect_set(ba.get(), set_out_va, 4u, ops.get()) != 4u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t pool_hdr_va = kGuestBaseVa + 0x200u;
    const std::uint32_t pool_start_va = kGuestBaseVa + 0x300u;
    const std::uint32_t pool_end_va = kGuestBaseVa + 0x400u;
    HighObj<FrostbiteCorePoolState32> pool_state(
        FrostbiteCorePoolState32{pool_hdr_va, pool_start_va, pool_end_va});
    recovered_fb_core_pool_free(pool_start_va + 0x20u, pool_state.get(), ops.get());
    recovered_fb_core_pool_free(kGuestBaseVa + 0x500u, pool_state.get(), ops.get());
    if (guest_read_u32(pool_hdr_va + 0x10u) != pool_start_va + 0x20u ||
        g_guest->fallback_free_calls != 1 ||
        g_guest->last_fallback_free_va != kGuestBaseVa + 0x500u) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteCoreHashTable32> ht;
    ht->buckets_begin_va = 0x1000u;
    ht->buckets_end_va = 0x1040u;
    ht->element_count = 8u;
    if (!approx_eq(recovered_fb_hashtable_load_factor(ht.get()), 0.5f)) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t str_va = kGuestBaseVa + 0x600u;
    HighCString raw_str("AbC\\DeF/G");
    const std::size_t raw_len = std::strlen(raw_str.c_str());
    for (std::size_t i = 0; i <= raw_len; ++i) {
        guest_write_u8(
            str_va + static_cast<std::uint32_t>(i),
            static_cast<std::uint8_t>(raw_str.c_str()[i]));
    }
    HighObj<FrostbiteCoreStringRange32> range(
        FrostbiteCoreStringRange32{str_va, str_va + static_cast<std::uint32_t>(raw_len)});
    recovered_fb_eastl_str_tolower(range.get(), ops.get());
    recovered_fb_eastl_str_norm_slashes(range.get(), static_cast<std::uint8_t>('/'), ops.get());
    if (guest_read_u8(str_va) != 'a' || guest_read_u8(str_va + 3u) != '/') {
        g_guest = nullptr;
        return false;
    }

    g_guest = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 4: thread_handle_table
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE
constexpr std::uint32_t kStillActiveCode = 0x103u;

struct ThreadRuntimeState {
    CRITICAL_SECTION real_cs;
    bool cs_initialized = false;
    bool cs_deleted = false;
    int cs_init_calls = 0;
    int cs_delete_calls = 0;
    int cs_enter_calls = 0;
    int cs_leave_calls = 0;
    int cs_lock_depth = 0;
    int atexit_calls = 0;
    void (*last_atexit_fn)() = nullptr;
    int tls_alloc_calls = 0;
    int close_calls = 0;
    std::uint32_t closed_handles[128] = {};
};

ThreadRuntimeState* g_thread_rt = nullptr;

void th_bridge_init_cs(CriticalSection32* guest_cs) {
    ::InitializeCriticalSection(&g_thread_rt->real_cs);
    g_thread_rt->cs_initialized = true;
    g_thread_rt->cs_deleted = false;
    ++g_thread_rt->cs_init_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = -1;
        guest_cs->recursion_count = 0;
    }
}

void th_bridge_delete_cs(CriticalSection32* guest_cs) {
    ::DeleteCriticalSection(&g_thread_rt->real_cs);
    g_thread_rt->cs_deleted = true;
    ++g_thread_rt->cs_delete_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = 0;
    }
}

void th_bridge_enter_cs(CriticalSection32* guest_cs) {
    ::EnterCriticalSection(&g_thread_rt->real_cs);
    ++g_thread_rt->cs_enter_calls;
    ++g_thread_rt->cs_lock_depth;
    if (guest_cs != nullptr) {
        ++guest_cs->recursion_count;
    }
}

void th_bridge_leave_cs(CriticalSection32* guest_cs) {
    --g_thread_rt->cs_lock_depth;
    ++g_thread_rt->cs_leave_calls;
    if (guest_cs != nullptr) {
        --guest_cs->recursion_count;
    }
    ::LeaveCriticalSection(&g_thread_rt->real_cs);
}

int th_bridge_get_exit_code(std::uint32_t handle, std::uint32_t* out_code) {
    if (out_code == nullptr) {
        return 0;
    }
    switch (handle) {
        case 0x1001u:
        case 0x1004u:
            *out_code = kStillActiveCode;
            return 1;
        case 0x1002u:
            *out_code = 0u;
            return 1;
        case 0x1003u:
            *out_code = 7u;
            return 1;
        case 0x1005u:
            *out_code = kStillActiveCode;
            return 0;
        default:
            *out_code = 0u;
            return 0;
    }
}

int th_bridge_close_handle(std::uint32_t handle) {
    if (g_thread_rt->close_calls < 128) {
        g_thread_rt->closed_handles[g_thread_rt->close_calls] = handle;
    }
    ++g_thread_rt->close_calls;
    return 1;
}

std::uint32_t th_bridge_tls_alloc() {
    ++g_thread_rt->tls_alloc_calls;
    return static_cast<std::uint32_t>(::TlsAlloc());
}

int th_bridge_register_atexit(void (*fn)()) {
    ++g_thread_rt->atexit_calls;
    g_thread_rt->last_atexit_fn = fn;
    return 0;
}

void th_dummy_cleanup() {}

bool check_thread_handle_table() {
    HighObj<ThreadRuntimeState> rt_state;
    g_thread_rt = rt_state.get();

    HighObj<StartupRuntimeOps> ops;
    ops->initialize_cs = &th_bridge_init_cs;
    ops->delete_cs = &th_bridge_delete_cs;
    ops->enter_cs = &th_bridge_enter_cs;
    ops->leave_cs = &th_bridge_leave_cs;
    ops->get_exit_code_thread = &th_bridge_get_exit_code;
    ops->close_handle = &th_bridge_close_handle;
    ops->tls_alloc = &th_bridge_tls_alloc;
    ops->register_atexit = &th_bridge_register_atexit;

    HighObj<ThreadHandleTable32> table;
    std::memset(table.get(), 0, sizeof(ThreadHandleTable32));

    recovered_init_thread_table(table.get(), ops.get(), &th_dummy_cleanup);
    if (!g_thread_rt->cs_initialized || g_thread_rt->cs_init_calls != 1 ||
        g_thread_rt->atexit_calls != 1 || g_thread_rt->last_atexit_fn != &th_dummy_cleanup) {
        g_thread_rt = nullptr;
        return false;
    }

    table->handles[0] = 0x1001u;
    table->handles[1] = 0x1002u;
    table->handles[5] = 0x1003u;
    table->handles[12] = 0x1004u;
    table->handles[127] = 0x1005u;

    recovered_thread_table_close_all(table.get(), 0u, ops.get());
    if (g_thread_rt->close_calls != 3 ||
        g_thread_rt->closed_handles[0] != 0x1002u ||
        g_thread_rt->closed_handles[1] != 0x1003u ||
        g_thread_rt->closed_handles[2] != 0x1005u ||
        table->handles[0] != 0x1001u ||
        table->handles[1] != 0u ||
        table->handles[5] != 0u ||
        table->handles[12] != 0x1004u ||
        table->handles[127] != 0u ||
        g_thread_rt->cs_enter_calls != 1 ||
        g_thread_rt->cs_leave_calls != 1 ||
        g_thread_rt->cs_lock_depth != 0) {
        g_thread_rt = nullptr;
        return false;
    }

    recovered_thread_table_close_all(table.get(), 1u, ops.get());
    if (g_thread_rt->close_calls != 5 ||
        g_thread_rt->closed_handles[3] != 0x1001u ||
        g_thread_rt->closed_handles[4] != 0x1004u) {
        g_thread_rt = nullptr;
        return false;
    }
    for (std::size_t i = 0; i < ThreadHandleTable32::kSlotCount; ++i) {
        if (table->handles[i] != 0u) {
            g_thread_rt = nullptr;
            return false;
        }
    }

    recovered_cleanup_thread_table(table.get(), ops.get());
    if (!g_thread_rt->cs_deleted || g_thread_rt->cs_delete_calls != 1) {
        g_thread_rt = nullptr;
        return false;
    }

    HighObj<std::uint32_t> tls_slot(0xFFFFFFFFu);
    recovered_init_tls_slot(tls_slot.get(), ops.get());
    const DWORD allocated_tls = static_cast<DWORD>(*tls_slot);
    if (g_thread_rt->tls_alloc_calls != 1 || allocated_tls == TLS_OUT_OF_INDEXES) {
        g_thread_rt = nullptr;
        return false;
    }
    const BOOL tls_freed = ::TlsFree(allocated_tls);
    if (tls_freed == 0) {
        g_thread_rt = nullptr;
        return false;
    }

    HighObj<long> atomic_flag(1L);
    const std::uint32_t prev = recovered_init_atomic_reset(atomic_flag.get());
    if (prev != 1u || *atomic_flag != 0L) {
        g_thread_rt = nullptr;
        return false;
    }

    g_thread_rt = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 5: havok_core_classes
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_CORE_CLASSES
struct HavokCoreMockState {
    int free_calls = 0;
    void* last_freed = nullptr;
    int collector_add_calls = 0;
    const void* last_collected = nullptr;
    int collector_end_calls = 0;
};

HavokCoreMockState* g_hk_core_mock = nullptr;

void hk_core_mock_free(void* obj) {
    ++g_hk_core_mock->free_calls;
    g_hk_core_mock->last_freed = obj;
}

void hk_core_mock_collect_obj(std::uint32_t, std::uint32_t, std::uint32_t, const void* obj) {
    ++g_hk_core_mock->collector_add_calls;
    g_hk_core_mock->last_collected = obj;
}

void hk_core_mock_collect_end(std::uint32_t) {
    ++g_hk_core_mock->collector_end_calls;
}

bool check_havok_core_classes() {
    HighObj<HavokCoreMockState> mock;
    g_hk_core_mock = mock.get();

    HighObj<HavokCoreRuntimeOps> ops;
    std::memset(ops.get(), 0, sizeof(HavokCoreRuntimeOps));
    ops->base_object_free = &hk_core_mock_free;
    ops->collector_add_object = &hk_core_mock_collect_obj;
    ops->collector_end_object = &hk_core_mock_collect_end;

    HighObj<HavokCoreBaseObject32> base_obj;
    base_obj->vtable_va = 0x12345678u;
    HavokCoreBaseObject32* ret = recovered_hk_base_object_scalar_dtor(base_obj.get(), 1u, ops.get());
    if (ret != base_obj.get() ||
        reinterpret_cast<std::uintptr_t>(ret) < kHighAddrThreshold ||
        g_hk_core_mock->free_calls != 1 ||
        g_hk_core_mock->last_freed != base_obj.get()) {
        g_hk_core_mock = nullptr;
        return false;
    }

    HighObj<std::uint8_t> avail_flag(0u);
    std::uint8_t* avail_ret = recovered_hkp_default_toi_resource_mgr_can_alloc(avail_flag.get(), 0u);
    if (avail_ret != avail_flag.get() ||
        reinterpret_cast<std::uintptr_t>(avail_ret) < kHighAddrThreshold ||
        *avail_flag != 1u) {
        g_hk_core_mock = nullptr;
        return false;
    }

    HighObj<HavokCoreDefaultToiResourceMgr32> toi_mgr;
    std::memset(toi_mgr.get(), 0, sizeof(HavokCoreDefaultToiResourceMgr32));
    toi_mgr->buffer_size = 4096u;
    recovered_hkp_default_toi_resource_mgr_calc_stats(toi_mgr.get(), 0x20001000u, ops.get());
    recovered_hkp_default_toi_resource_mgr_dtor(toi_mgr.get());
    if (g_hk_core_mock->collector_add_calls != 1 ||
        g_hk_core_mock->last_collected != toi_mgr.get() ||
        g_hk_core_mock->collector_end_calls != 1) {
        g_hk_core_mock = nullptr;
        return false;
    }

    g_hk_core_mock = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 6: frostbite_core_rtti
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_CORE_RTTI
struct FbRttiMockState {
    int free_calls = 0;
    void* last_freed = nullptr;
};

FbRttiMockState* g_fb_rtti_mock = nullptr;

void fb_rtti_mock_free(void* obj) {
    ++g_fb_rtti_mock->free_calls;
    g_fb_rtti_mock->last_freed = obj;
}

bool check_frostbite_core_rtti() {
    HighObj<FbRttiMockState> mock;
    g_fb_rtti_mock = mock.get();

    HighObj<FrostbiteRttiRuntimeOps> ops;
    std::memset(ops.get(), 0, sizeof(FrostbiteRttiRuntimeOps));
    ops->kaim_free = &fb_rtti_mock_free;

    HighObj<FrostbiteRttiVec3> va(FrostbiteRttiVec3{1.0f, 2.0f, 3.0f});
    HighObj<FrostbiteRttiVec3> vb(FrostbiteRttiVec3{4.0f, 6.0f, 3.0f});
    if (!approx_eq(recovered_kaim_vec3_distance(va.get(), vb.get()), 5.0f)) {
        g_fb_rtti_mock = nullptr;
        return false;
    }

    HighObj<FrostbiteRttiBaseService32> svc;
    std::memset(svc.get(), 0, sizeof(FrostbiteRttiBaseService32));
    svc->name_va = 0x014A1234u;
    if (recovered_kaim_base_service_get_name(svc.get()) != 0x014A1234u) {
        g_fb_rtti_mock = nullptr;
        return false;
    }

    HighObj<FrostbiteRttiAABox32> box;
    HighObj<FrostbiteRttiVec3> def_vec(FrostbiteRttiVec3{7.0f, -2.0f, 9.0f});
    recovered_kaim_aabox_reset(box.get(), def_vec.get());
    if (!approx_eq(box->min_pt.x, 7.0f) || !approx_eq(box->max_pt.z, 9.0f)) {
        g_fb_rtti_mock = nullptr;
        return false;
    }

    HighObj<FrostbiteRttiObject32> heur;
    HighObj<FrostbiteRttiPosRecord32> from_p;
    HighObj<FrostbiteRttiPosRecord32> to_p;
    from_p->pos = *va;
    to_p->pos = *vb;
    HighObj<float> out_cost(0.0f);
    if (!recovered_kaim_heuristic_euclidian_cost_forward(
            heur.get(), 0u, from_p.get(), to_p.get(), out_cost.get()) ||
        !approx_eq(*out_cost, 5.0f)) {
        g_fb_rtti_mock = nullptr;
        return false;
    }

    FrostbiteRttiObject32* ret = recovered_kaim_iheuristic_scalar_dtor(heur.get(), 1u, ops.get());
    if (ret != heur.get() ||
        reinterpret_cast<std::uintptr_t>(ret) < kHighAddrThreshold ||
        g_fb_rtti_mock->free_calls != 1 ||
        g_fb_rtti_mock->last_freed != heur.get()) {
        g_fb_rtti_mock = nullptr;
        return false;
    }

    g_fb_rtti_mock = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 7: frostbite_hot_path_callees
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH
bool check_frostbite_hot_path_callees() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();

    HighObj<FrostbiteHotPathRuntimeOps> ops;
    ops->context = arena_meta.get();
    ops->read_u8 = &ctx_guest_read_u8;
    ops->read_u16 = &ctx_guest_read_u16;
    ops->read_u32 = &ctx_guest_read_u32;
    ops->write_u8 = &ctx_guest_write_u8;
    ops->write_u16 = &ctx_guest_write_u16;
    ops->write_u32 = &ctx_guest_write_u32;

    const std::uint32_t wiki_va = kGuestBaseVa + 0x100u;
    const char* wiki = "Wikipedia";
    for (std::size_t i = 0; i < 9u; ++i) {
        ctx_guest_write_u8(arena_meta.get(), wiki_va + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(wiki[i]));
    }
    const std::uint32_t adler = fb_hp_adler32_checksum(9u, wiki_va, *ops);
    if (adler != 0x11E60398u) {
        return false;
    }

    const std::uint32_t fill_va = kGuestBaseVa + 0x200u;
    for (std::uint32_t i = 0; i < 32u; ++i) {
        ctx_guest_write_u8(arena_meta.get(), fill_va + i, 0x5Au);
    }
    if (fb_hp_mem_all_bytes_equal(fill_va, 32u, 0x5Au, *ops) != 1u ||
        fb_hp_mem_all_bytes_equal(fill_va, 32u, 0x5Bu, *ops) != 0u) {
        return false;
    }

    const std::uint32_t needle_va = kGuestBaseVa + 0x300u;
    const char* needle = "pedia";
    for (std::size_t i = 0; i < 5u; ++i) {
        ctx_guest_write_u8(arena_meta.get(), needle_va + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(needle[i]));
    }
    const std::uint32_t found_va = fb_hp_byte_range_search(wiki_va, wiki_va + 9u, needle_va, needle_va + 5u, *ops);
    if (found_va != wiki_va + 4u) {
        return false;
    }

    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 8: frostbite_hot_path_callees_2
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH_2
bool check_frostbite_hot_path_callees_2() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();

    HighObj<FrostbiteHotPath2RuntimeOps> ops;
    ops->context = arena_meta.get();
    ops->read_u8 = &ctx_guest_read_u8;
    ops->read_u16 = &ctx_guest_read_u16;
    ops->read_u32 = &ctx_guest_read_u32;
    ops->write_u8 = &ctx_guest_write_u8;
    ops->write_u16 = &ctx_guest_write_u16;
    ops->write_u32 = &ctx_guest_write_u32;

    if (fb_hp2_crt_alldiv_i64(-1000000000000ll, 7ll) != -142857142857ll ||
        fb_hp2_crt_allrem_i64(-1000000000000ll, 7ll) != -1ll ||
        fb_hp2_crt_aulldiv_u64(0x123456789ABCDEF0ull, 0x100000000ull) != 0x12345678ull) {
        return false;
    }
    const FrostbiteU64DivRemResult dr = fb_hp2_crt_aulldvrm_u64(1000000000003ull, 1000000ull);
    if (dr.quotient != 1000000ull || dr.remainder != 3ull) {
        return false;
    }

    const std::uint32_t rc4_state_va = kGuestBaseVa + 0x100u;
    const std::uint32_t rc4_key_va = kGuestBaseVa + 0x300u;
    const std::uint32_t rc4_data_va = kGuestBaseVa + 0x400u;
    const char* key = "BFBC2Key";
    const char* msg = "HighAddrTorture!";
    for (std::size_t i = 0; i < 8u; ++i) {
        ctx_guest_write_u8(arena_meta.get(), rc4_key_va + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(key[i]));
    }
    for (std::size_t i = 0; i < 16u; ++i) {
        ctx_guest_write_u8(arena_meta.get(), rc4_data_va + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(msg[i]));
    }

    // Encrypt and decrypt round-trip through >4 GB context pointer
    fb_hp2_rc4_ksa_init(ops.get(), rc4_state_va, rc4_key_va, 8, 1);
    fb_hp2_rc4_prga_xor(ops.get(), rc4_state_va, rc4_data_va, 16);
    fb_hp2_rc4_ksa_init(ops.get(), rc4_state_va, rc4_key_va, 8, 1);
    fb_hp2_rc4_prga_xor(ops.get(), rc4_state_va, rc4_data_va, 16);
    for (std::size_t i = 0; i < 16u; ++i) {
        if (ctx_guest_read_u8(arena_meta.get(), rc4_data_va + static_cast<std::uint32_t>(i)) != static_cast<std::uint8_t>(msg[i])) {
            return false;
        }
    }

    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 9: engine_bulk_leaves_0
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_0
bool check_engine_bulk_leaves_0() {
    HighObj<EngineBulkLeaves0Object> obj;
    std::memset(obj.get(), 0, sizeof(EngineBulkLeaves0Object));
    obj->words[44u] = 0x11223344u;
    obj->words[812u] = 0x0000BBAAu;
    obj->words[862u] = 0x000000CCu;
    obj->words[26u] = 0x000000DDu;
    obj->words[50u] = 0x000000EEu;

    if (bulk_leaf_0063d500(obj.get()) != 1u ||
        bulk_leaf_00531420(obj.get()) != 0x44u ||
        bulk_leaf_005320d0(obj.get()) != 0xAAu ||
        bulk_leaf_005320e0(obj.get()) != 0xBBu ||
        bulk_leaf_00532200(obj.get()) != 0xCCu ||
        bulk_leaf_00612280(obj.get()) != 0xDDu ||
        bulk_leaf_00612ed0(obj.get()) != 0xEEu) {
        return false;
    }
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 10: engine_bulk_leaves_1
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_1
bool check_engine_bulk_leaves_1() {
    HighObj<std::uint8_t> global_slot(0x7Au);
    if (bulk_leaf_00409b20(global_slot.get()) != 0x7Au) {
        return false;
    }

    HighObj<EngineBulkLeaves1Object> obj;
    std::memset(obj.get(), 0, sizeof(EngineBulkLeaves1Object));
    obj->words[634u] = 0x00000002u;
    obj->words[1513u] = 0xCAFEBABEu;
    obj->words[1412u] = 0xDEADBEEFu;

    if (bulk_leaf_0078a6f0(obj.get()) != 1u ||
        bulk_leaf_00537b60(obj.get()) != 0xCAFEBABEu ||
        bulk_leaf_0063a760(obj.get()) != 0xDEADBEEFu) {
        return false;
    }

    const std::uint8_t* ptr_off = bulk_leaf_00537a70(obj.get());
    const std::uint8_t* expected_off = reinterpret_cast<const std::uint8_t*>(obj.get()) + 4812u;
    if (ptr_off != expected_off ||
        reinterpret_cast<std::uintptr_t>(ptr_off) < kHighAddrThreshold) {
        return false;
    }
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 11: engine_bulk_cfg_0 (SSA-raised CFG)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_0
std::uint32_t cfg0_dummy_call(
    std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) {
    return 0u;
}

bool check_engine_bulk_cfg_0() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();
    g_guest = arena_meta.get();

    HighObj<EngineBulkCfg0Ops> ops;
    ops->call_fn = &cfg0_dummy_call;
    ops->read_u8 = &guest_read_u8;
    ops->read_u16 = &guest_read_u16;
    ops->read_u32 = &guest_read_u32;
    ops->write_u8 = &guest_write_u8;
    ops->write_u16 = &guest_write_u16;
    ops->write_u32 = &guest_write_u32;

    const std::uint32_t obj_va = kGuestBaseVa + 0x100u;
    if (recovered_engine_bulk_cfg_0_cfg_linear_00401140(obj_va, ops.get()) != 0u ||
        guest_read_u32(obj_va) != 0x154c450u ||
        guest_read_u32(obj_va + 8u) != 0x154c451u) {
        g_guest = nullptr;
        return false;
    }
    if (recovered_engine_bulk_cfg_0_cfg_linear_00401190(obj_va, ops.get()) != 0x154c4edu ||
        recovered_engine_bulk_cfg_0_cfg_linear_004011d0(obj_va, 5u, ops.get()) != 8u ||
        recovered_engine_bulk_cfg_0_cfg_linear_004011d0(obj_va, 12u, ops.get()) != 24u ||
        recovered_engine_bulk_cfg_0_cfg_linear_00401240(obj_va, ops.get()) != obj_va ||
        recovered_engine_bulk_cfg_0_cfg_linear_004022b0(obj_va, static_cast<std::uint32_t>(-42), ops.get()) != 42u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t fp_va = kGuestBaseVa + 0x200u;
    const std::uint32_t f_bits = 0x40490FDBu;  // ~3.1415927f
    (void)recovered_engine_bulk_cfg_0_cfg_fp_00402330(fp_va, f_bits, ops.get());
    if (guest_read_u32(fp_va) != f_bits) {
        g_guest = nullptr;
        return false;
    }

    g_guest = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 12: engine_ghidra_giant_0 (zlib adler32)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_GHIDRA_GIANT_0
bool check_engine_ghidra_giant_0() {
    HighArray<std::uint8_t> wiki(9u);
    std::memcpy(wiki.data(), "Wikipedia", 9u);
    const std::uint32_t a_wiki = ghidra_giant_00bd8550(1u, wiki.data(), 9u);
    if (a_wiki != 0x11E60398u) {
        return false;
    }

    // Also test a multi-block >4 GB buffer (4096 bytes) against reference Adler-32.
    HighArray<std::uint8_t> big(4096u);
    for (std::size_t i = 0; i < big.size(); ++i) {
        big[i] = static_cast<std::uint8_t>((i * 37u + 13u) & 0xFFu);
    }
    const std::uint32_t actual = ghidra_giant_00bd8550(1u, big.data(), static_cast<std::uint32_t>(big.size()));
    std::uint32_t s1 = 1u;
    std::uint32_t s2 = 0u;
    for (std::size_t i = 0; i < big.size(); ++i) {
        s1 = (s1 + big[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    const std::uint32_t expected = (s2 << 16u) | s1;
    return actual == expected;
}
#endif

// ---------------------------------------------------------------------------
// Profile 13: startup_slots_01405b6c (SingleMgr)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B6C
struct SingleMgrMockState {
    int alloc_calls = 0;
    int free_calls = 0;
    int cs_init_calls = 0;
    int cs_delete_calls = 0;
    int atexit_calls = 0;
    char env_val[64] = {};
};

SingleMgrMockState* g_sm_mock = nullptr;

std::uint32_t sm_get_pid() { return 4242u; }
std::uint32_t sm_create_mutex(void*, int, const char*) { return 0x5555u; }
std::uint32_t sm_wait_obj(std::uint32_t, std::uint32_t) { return 0u; }
std::uint32_t sm_get_env(const char*, char* out, std::uint32_t cap) {
    const std::size_t len = std::strlen(g_sm_mock->env_val);
    if (len == 0u || len + 1u > cap) return 0u;
    std::memcpy(out, g_sm_mock->env_val, len + 1u);
    return static_cast<std::uint32_t>(len);
}
std::uint64_t sm_strtoui64(const char* s, char** end, int base) {
    return std::strtoull(s, end, base);
}
int sm_set_env(const char*, const char* val) {
    if (val == nullptr) {
        g_sm_mock->env_val[0] = '\0';
    } else {
        std::strncpy(g_sm_mock->env_val, val, sizeof(g_sm_mock->env_val) - 1u);
        g_sm_mock->env_val[sizeof(g_sm_mock->env_val) - 1u] = '\0';
    }
    return 1;
}
int sm_release_mutex(std::uint32_t) { return 1; }
int sm_close_handle(std::uint32_t) { return 1; }
std::uint32_t sm_get_heap() { return 0xBEEFu; }
void* sm_heap_alloc(std::uint32_t, std::uint32_t, std::size_t sz) {
    ++g_sm_mock->alloc_calls;
    void* p = high_alloc_raw(sz);
    std::memset(p, 0, sz);
    return p;
}
int sm_init_cs(CriticalSection32* cs, std::uint32_t) {
    ++g_sm_mock->cs_init_calls;
    if (cs != nullptr) cs->lock_count = -1;
    return 1;
}
void sm_delete_cs(CriticalSection32*) { ++g_sm_mock->cs_delete_calls; }
int sm_heap_free(std::uint32_t, std::uint32_t, void* p) {
    ++g_sm_mock->free_calls;
    high_free_raw(p);
    return 1;
}
int sm_reg_atexit(void (*)()) {
    ++g_sm_mock->atexit_calls;
    return 0;
}
void sm_dummy_cleanup() {}

bool check_startup_slots_01405b6c() {
    HighObj<SingleMgrMockState> mock;
    g_sm_mock = mock.get();

    HighObj<SingleMgrRuntimeOps> ops;
    ops->get_current_process_id = &sm_get_pid;
    ops->sprintf_fn = &std::sprintf;
    ops->create_mutex_a = &sm_create_mutex;
    ops->wait_for_single_object = &sm_wait_obj;
    ops->get_environment_variable_a = &sm_get_env;
    ops->strtoui64_fn = &sm_strtoui64;
    ops->set_environment_variable_a = &sm_set_env;
    ops->release_mutex = &sm_release_mutex;
    ops->close_handle = &sm_close_handle;
    ops->get_process_heap = &sm_get_heap;
    ops->heap_alloc = &sm_heap_alloc;
    ops->init_cs_and_spin_count = &sm_init_cs;
    ops->delete_cs = &sm_delete_cs;
    ops->heap_free = &sm_heap_free;
    ops->register_atexit = &sm_reg_atexit;

    HighObj<SingleMgrModuleState32> state;
    state->instance = nullptr;
    state->module_ref_count = 0;

    recovered_init_single_mgr_slot(state.get(), ops.get(), &sm_dummy_cleanup);
    if (state->instance == nullptr ||
        reinterpret_cast<std::uintptr_t>(state->instance) < kHighAddrThreshold ||
        state->module_ref_count != 1 ||
        g_sm_mock->alloc_calls != 1 ||
        g_sm_mock->cs_init_calls != 1 ||
        g_sm_mock->atexit_calls != 1) {
        g_sm_mock = nullptr;
        return false;
    }

    recovered_cleanup_single_mgr_slot(state.get(), ops.get());
    if (state->instance != nullptr ||
        g_sm_mock->free_calls != 1 ||
        g_sm_mock->cs_delete_calls != 1) {
        g_sm_mock = nullptr;
        return false;
    }

    g_sm_mock = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 14: startup_slots_01405b80 (SinCosTable91)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B80
bool check_startup_slots_01405b80() {
    HighObj<SinCosTable91> table;
    SinCosTable91* ret = recovered_init_sincos_table(table.get());
    if (ret != table.get() ||
        reinterpret_cast<std::uintptr_t>(ret) < kHighAddrThreshold ||
        !approx_eq(table->entries[0].sin_val, 0.0f) ||
        !approx_eq(table->entries[0].cos_val, 1.0f) ||
        !approx_eq(table->entries[90].sin_val, 1.0f) ||
        !approx_eq(table->entries[90].cos_val, 0.0f)) {
        return false;
    }

    HighObj<std::uint32_t> vtable_slot(0x12345678u);
    recovered_cleanup_vtable_reset(vtable_slot.get());
    if (*vtable_slot != kResetVtablePointer) {
        return false;
    }
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 15: engine_bulk_leaves_2 (>4 GB 64-bit pointer chains)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_2
bool check_engine_bulk_leaves_2() {
    HighObj<EngineBulkLeaves2Object> obj2;
    std::memset(obj2.get(), 0, sizeof(EngineBulkLeaves2Object));
    obj2->words[1u] = 0x0000BEEFu;
    obj2->words[7u] = 0x87654321u;
    obj2->words[270u] = 0x000000C3u;

    EngineBulkLeaves2Object* ret = bulk_leaf_00cd2160(obj2.get(), 0xFEEDFACEu);
    if (ret != obj2.get() ||
        reinterpret_cast<std::uintptr_t>(ret) < kHighAddrThreshold ||
        obj2->words[0u] != 0x0148e6b8u ||
        obj2->words[1u] != 0x0001BEEFu ||
        obj2->words[2u] != 0xFEEDFACEu) {
        return false;
    }

    HighObj<EngineBulkLeaves2ChainHost> host2;
    std::memset(host2.get(), 0, sizeof(EngineBulkLeaves2ChainHost));
    host2->ptrs[268u] = obj2.get();
    host2->ptrs[1u] = obj2.get();
    if (bulk_leaf_00e749b0(host2.get()) != 0x87654321u ||
        bulk_leaf_00e70030(host2.get()) != 0xC3u) {
        return false;
    }

    bulk_leaf_00f7c340(obj2.get(), 0x40490FDBu);
    if (obj2->words[35u] != 0x40490FDBu) {
        return false;
    }

    if (bulk_leaf_00dc6c50(obj2.get()) != 0u) {
        return false;
    }
    obj2->words[8u] = 42u;
    if (bulk_leaf_00dc6c50(obj2.get()) != 1u) {
        return false;
    }

    HighObj<std::uint32_t> g2_u32(0u);
    HighObj<std::uint8_t> g2_u8(0u);
    bulk_leaf_00e312c0(g2_u32.get(), 0x2468ACE0u);
    bulk_leaf_00fc4e30(g2_u8.get(), 0x5Au);
    return (*g2_u32 == 0x2468ACE0u && *g2_u8 == 0x5Au);
}
#endif

// ---------------------------------------------------------------------------
// Profile 16: engine_bulk_leaves_3 (>4 GB 2-level pointer chains & EASTL loops)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_3
bool check_engine_bulk_leaves_3() {
    HighObj<EngineBulkLeaves3Object> obj3;
    HighObj<EngineBulkLeaves3Object> src3;
    std::memset(obj3.get(), 0, sizeof(EngineBulkLeaves3Object));
    std::memset(src3.get(), 0, sizeof(EngineBulkLeaves3Object));

    obj3->words[5u] = 10u;
    obj3->words[6u] = 4u;
    if (bulk_leaf_00505d90(obj3.get()) != 4u) {
        return false;
    }
    obj3->words[6u] = 20u;
    if (bulk_leaf_00505d90(obj3.get()) != 9u) {
        return false;
    }

    src3->words[0u] = 0x11223344u;
    src3->words[1u] = 0x55667788u;
    obj3->words[6u] = 0xAA00BBCCu;
    bulk_leaf_0098d640(obj3.get(), src3.get());
    if (obj3->words[14u] != 0x11223344u ||
        obj3->words[15u] != 0x55667788u ||
        obj3->words[6u] != 0xAA01BBCCu) {
        return false;
    }

    obj3->words[0u] = 0xCAFE1234u;
    HighObj<EngineBulkLeaves3ChainHost> host3;
    HighObj<EngineBulkLeaves3ChainHost2> host3_2;
    std::memset(host3.get(), 0, sizeof(EngineBulkLeaves3ChainHost));
    std::memset(host3_2.get(), 0, sizeof(EngineBulkLeaves3ChainHost2));
    if (bulk_leaf_0061d290(host3.get()) != 0u || bulk_leaf_0054a4c0(host3_2.get()) != nullptr) {
        return false;
    }
    host3->ptrs[0u] = obj3.get();
    host3_2->ptrs[0u] = host3.get();
    const EngineBulkLeaves3Object* chained = bulk_leaf_0054a4c0(host3_2.get());
    if (bulk_leaf_0061d290(host3.get()) != 0xCAFE1234u ||
        chained != obj3.get() ||
        reinterpret_cast<std::uintptr_t>(chained) < kHighAddrThreshold) {
        return false;
    }

    HighArray<std::uint32_t> fill3_val(3u);
    fill3_val[0] = 0xAAu;
    fill3_val[1] = 0xBBu;
    fill3_val[2] = 0xCCu;
    HighArray<std::uint32_t> fill3_buf(6u);
    bulk_leaf_004ee770(fill3_buf.data(), fill3_buf.data() + 6u, fill3_val.data());
    if (fill3_buf[0] != 0xAAu || fill3_buf[2] != 0xCCu ||
        fill3_buf[3] != 0xAAu || fill3_buf[5] != 0xCCu) {
        return false;
    }

    HighArray<std::uint32_t> copy3_src(8u);
    HighArray<std::uint32_t> copy3_dst(8u);
    for (std::size_t i = 0; i < 8u; ++i) {
        copy3_src[i] = static_cast<std::uint32_t>(i + 1u);
    }
    bulk_leaf_005c5130(copy3_src.data(), copy3_src.data() + 8u, copy3_dst.data());
    return std::memcmp(copy3_src.data(), copy3_dst.data(), 8u * sizeof(std::uint32_t)) == 0;
}
#endif

// ---------------------------------------------------------------------------
// Profiles 17-22: SSA-raised CFG shards 1..5 & frostbite_top_blockers
// ---------------------------------------------------------------------------

#if defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_1) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_2) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_3) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_4) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_5) || defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_TOP_BLOCKERS)
std::uint32_t cfg_shard_dummy_call(
    std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) {
    return 0u;
}

template <typename OpsT, typename FnT>
bool check_high_addr_cfg_shard(FnT fn) {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();
    g_guest = arena_meta.get();

    HighObj<OpsT> ops;
    ops->call_fn = &cfg_shard_dummy_call;
    ops->read_u8 = &guest_read_u8;
    ops->read_u16 = &guest_read_u16;
    ops->read_u32 = &guest_read_u32;
    ops->write_u8 = &guest_write_u8;
    ops->write_u16 = &guest_write_u16;
    ops->write_u32 = &guest_write_u32;

    const std::uint32_t obj_va = kGuestBaseVa + 0x100u;
    std::memset(arena_bytes.data(), 0, arena_bytes.size());
    const std::uint32_t r1 = fn(obj_va, ops.get());
    std::memset(arena_bytes.data(), 0, arena_bytes.size());
    const std::uint32_t r2 = fn(obj_va, ops.get());

    g_guest = nullptr;
    return r1 == r2;
}
#endif

// ---------------------------------------------------------------------------
// Profiles 23-25: engine_bulk_callgraph_0..2 (>4 GB callgraph objects & ops)
// ---------------------------------------------------------------------------

#if defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_0) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_1) || defined(W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_2)
std::uint32_t cg_high_invoke_7(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    return callee_va ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3;
}

std::uint32_t cg_high_invoke_11(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3,
    std::uint32_t arg4,
    std::uint32_t arg5,
    std::uint32_t arg6,
    std::uint32_t arg7) {
    return callee_va ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3 ^ arg4 ^ arg5 ^ arg6 ^ arg7;
}
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_0
bool check_engine_bulk_callgraph_0() {
    HighObj<EngineBulkCallgraph0Ops> ops;
    ops->invoke_callee = &cg_high_invoke_7;
    HighObj<EngineBulkCallgraph0Object> obj1;
    HighObj<EngineBulkCallgraph0Object> obj2;
    std::memset(obj1.get(), 0, sizeof(EngineBulkCallgraph0Object));
    std::memset(obj2.get(), 0, sizeof(EngineBulkCallgraph0Object));
    const std::uint32_t r1 =
        recovered_engine_bulk_callgraph_0_tail_jmp_direct_00412510(obj1.get(), 0x00400000u, ops.get());
    const std::uint32_t r2 =
        recovered_engine_bulk_callgraph_0_tail_jmp_direct_00412510(obj2.get(), 0x00400000u, ops.get());
    return r1 == r2;
}
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_1
bool check_engine_bulk_callgraph_1() {
    HighObj<EngineBulkCallgraph1Ops> ops;
    ops->invoke_callee = &cg_high_invoke_11;
    HighObj<EngineBulkCallgraph1Object> obj1;
    HighObj<EngineBulkCallgraph1Object> obj2;
    std::memset(obj1.get(), 0, sizeof(EngineBulkCallgraph1Object));
    std::memset(obj2.get(), 0, sizeof(EngineBulkCallgraph1Object));
    const std::uint32_t r1 =
        recovered_engine_bulk_callgraph_1_guarded_array_dtor_00401470(obj1.get(), 0x00400000u, ops.get());
    const std::uint32_t r2 =
        recovered_engine_bulk_callgraph_1_guarded_array_dtor_00401470(obj2.get(), 0x00400000u, ops.get());
    return r1 == r2;
}
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_2
bool check_engine_bulk_callgraph_2() {
    HighObj<EngineBulkCallgraph2Ops> ops;
    ops->invoke_callee = &cg_high_invoke_11;
    HighObj<EngineBulkCallgraph2Object> obj1;
    HighObj<EngineBulkCallgraph2Object> obj2;
    std::memset(obj1.get(), 0, sizeof(EngineBulkCallgraph2Object));
    std::memset(obj2.get(), 0, sizeof(EngineBulkCallgraph2Object));
    const std::uint32_t r1 =
        recovered_engine_bulk_callgraph_2_call_pair_sequence_00504e60(obj1.get(), 0x00400000u, ops.get());
    const std::uint32_t r2 =
        recovered_engine_bulk_callgraph_2_call_pair_sequence_00504e60(obj2.get(), 0x00400000u, ops.get());
    return r1 == r2;
}
#endif

// ---------------------------------------------------------------------------
// Profile 26: startup_slots_01405b74 (ATL modules + Vec4f32)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B74
struct AtlHighMock {
    int cs_inits = 0;
    int cs_deletes = 0;
    int unregister_calls = 0;
    std::uint32_t last_atom = 0u;
    int free_calls = 0;
    int atexit_calls = 0;
};

AtlHighMock* g_atl_high = nullptr;

void* atl_high_memset(void* dst, int v, std::size_t n) { return std::memset(dst, v, n); }
int atl_high_get_ver(OsVersionInfoA32* info) {
    info->platform_id = 2u;
    info->major_version = 10u;
    info->minor_version = 0u;
    return 1;
}
std::int32_t atl_high_cs_init(CriticalSection32* cs) {
    ++g_atl_high->cs_inits;
    cs->lock_count = -1;
    return 0;
}
void atl_high_cs_del(CriticalSection32* cs) {
    ++g_atl_high->cs_deletes;
    cs->lock_count = 0;
}
int atl_high_unreg(std::uint32_t atom, std::uint32_t) {
    ++g_atl_high->unregister_calls;
    g_atl_high->last_atom = atom;
    return 1;
}
void atl_high_free(void* p) {
    ++g_atl_high->free_calls;
    high_free_raw(p);
}
int atl_high_atexit(void (*)()) {
    ++g_atl_high->atexit_calls;
    return 0;
}
void atl_high_cleanup_noop() {}

bool check_startup_slots_01405b74() {
    HighObj<AtlHighMock> mock;
    g_atl_high = mock.get();

    HighObj<StartupSlots01405b74Ops> ops;
    ops->memset_fn = &atl_high_memset;
    ops->get_version_ex_a = &atl_high_get_ver;
    ops->atl_cs_init = &atl_high_cs_init;
    ops->delete_cs = &atl_high_cs_del;
    ops->unregister_class_a = &atl_high_unreg;
    ops->free_fn = &atl_high_free;
    ops->register_atexit = &atl_high_atexit;
    ops->module_hinst = 0x00400000u;
    ops->guid_ver_ptr = 0x0147EEDCu;

    HighObj<StartupSlots01405b74State> st;
    recovered_init_vec4_1e9_slot(&st->vec4_1e9);
    for (int i = 0; i < 4; ++i) {
        if (st->vec4_1e9.lanes[i] != 1000000000.0f) {
            g_atl_high = nullptr;
            return false;
        }
    }

    recovered_init_atl_base_module_slot(st.get(), ops.get(), &atl_high_cleanup_noop);
    recovered_init_atl_win_module_slot(st.get(), ops.get(), &atl_high_cleanup_noop);
    if (st->atl_init_failed != 0u ||
        st->atl_base_module.cb_size != 0x3Cu ||
        st->atl_base_module.is_nt5_or_win98 != 1u ||
        st->atl_base_module.atl_build_ver != 0x0800u ||
        st->atl_win_module.cb_size != 0x2Cu ||
        g_atl_high->cs_inits != 2) {
        g_atl_high = nullptr;
        return false;
    }

    auto* atoms = static_cast<std::uint16_t*>(high_alloc_raw(2u * sizeof(std::uint16_t)));
    atoms[0] = 0xC001u;
    atoms[1] = 0xC002u;
    st->atl_win_module.window_class_atoms.data = atoms;
    st->atl_win_module.window_class_atoms.size = 2;
    st->atl_win_module.window_class_atoms.alloc_size = 2;

    recovered_cleanup_atl_win_module_slot(st.get(), ops.get());
    recovered_cleanup_atl_base_module_slot(st.get(), ops.get());

    const bool ok = (g_atl_high->unregister_calls == 2 && g_atl_high->last_atom == 0xC002u &&
                     g_atl_high->free_calls == 1 && g_atl_high->cs_deletes == 2 &&
                     st->atl_win_module.cb_size == 0u);
    g_atl_high = nullptr;
    return ok;
}
#endif

// ---------------------------------------------------------------------------
// Profile 27: startup_slots_01405b8c (Allocator locks + HashTable + TLS2)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B8C
struct B8cHighMock {
    int destroy_calls = 0;
    int free_calls = 0;
    int tls_free_calls = 0;
    int atexit_calls = 0;
    std::uint32_t last_tls = 0u;
};

B8cHighMock* g_b8c_high = nullptr;

int b8c_high_tls_free(std::uint32_t idx) {
    ++g_b8c_high->tls_free_calls;
    g_b8c_high->last_tls = idx;
    return 1;
}
void b8c_high_destroy_alloc(void*) { ++g_b8c_high->destroy_calls; }
void b8c_high_free_mem(void* p) {
    ++g_b8c_high->free_calls;
    high_free_raw(p);
}
int b8c_high_atexit(void (*)()) {
    ++g_b8c_high->atexit_calls;
    return 0;
}
void b8c_high_cleanup_noop() {}

bool check_startup_slots_01405b8c() {
    HighObj<B8cHighMock> mock;
    g_b8c_high = mock.get();

    HighObj<StartupSlots01405b8cOps> ops;
    ops->tls_free = &b8c_high_tls_free;
    ops->register_atexit = &b8c_high_atexit;
    ops->destroy_allocator = &b8c_high_destroy_alloc;
    ops->free_memory = &b8c_high_free_mem;

    HighObj<AllocatorLocksState32> locks;
    recovered_init_allocator_locks(locks.get(), ops.get(), &b8c_high_cleanup_noop);
    recovered_cleanup_allocator_thunk(locks.get(), ops.get());
    if (g_b8c_high->destroy_calls != 1) {
        g_b8c_high = nullptr;
        return false;
    }

    HighObj<std::uint32_t> vt2(0x11111111u);
    recovered_init_vtable_reset2_atexit(ops.get(), &b8c_high_cleanup_noop);
    recovered_cleanup_vtable_reset2(vt2.get());
    if (*vt2 != kResetVtable2Pointer || *vt2 != 0x01409E50u) {
        g_b8c_high = nullptr;
        return false;
    }

    HighObj<Tls2CleanupState32> t2(Tls2CleanupState32{42u, 1u, {0, 0, 0}});
    recovered_init_tls_free2_atexit(ops.get(), &b8c_high_cleanup_noop);
    recovered_cleanup_tls_free2(t2.get(), ops.get());
    if (g_b8c_high->tls_free_calls != 0) {
        g_b8c_high = nullptr;
        return false;
    }
    t2->skip_free = 0u;
    recovered_cleanup_tls_free2(t2.get(), ops.get());
    if (g_b8c_high->tls_free_calls != 1 || g_b8c_high->last_tls != 42u) {
        g_b8c_high = nullptr;
        return false;
    }

    auto** buckets = static_cast<HashTableNode32**>(high_alloc_raw(2u * sizeof(HashTableNode32*)));
    std::memset(buckets, 0, 2u * sizeof(HashTableNode32*));
    auto* n0 = static_cast<HashTableNode32*>(high_alloc_raw(sizeof(HashTableNode32)));
    auto* n1 = static_cast<HashTableNode32*>(high_alloc_raw(sizeof(HashTableNode32)));
    auto* n2 = static_cast<HashTableNode32*>(high_alloc_raw(sizeof(HashTableNode32)));
    std::memset(n0, 0, sizeof(HashTableNode32));
    std::memset(n1, 0, sizeof(HashTableNode32));
    std::memset(n2, 0, sizeof(HashTableNode32));
    n0->next = n1;
    buckets[0] = n0;
    buckets[1] = n2;

    HighObj<HashTableState32> ht(HashTableState32{0u, buckets, 2u, 3u});
    recovered_init_hashtable_atexit(ops.get(), &b8c_high_cleanup_noop);
    recovered_cleanup_hashtable(ht.get(), ops.get());

    const bool ok = (ht->element_count == 0u && g_b8c_high->free_calls == 4);
    g_b8c_high = nullptr;
    return ok;
}
#endif

// ---------------------------------------------------------------------------
// Profile 28: startup_slots_01405b9c (TypeReg + Tree + CS + TLS3 + ClassInfo)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B9C
struct B9cHighMock {
    int free_calls = 0;
    int cs_init_calls = 0;
    int cs_del_calls = 0;
    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    int base_ctor_calls = 0;
    int atexit_calls = 0;
};

B9cHighMock* g_b9c_high = nullptr;

std::uint32_t b9c_high_tls_alloc() {
    ++g_b9c_high->tls_alloc_calls;
    return 99u;
}
int b9c_high_tls_free(std::uint32_t) {
    ++g_b9c_high->tls_free_calls;
    return 1;
}
void b9c_high_init_cs(void*) { ++g_b9c_high->cs_init_calls; }
int b9c_high_init_cs_spin(void*, std::uint32_t) {
    ++g_b9c_high->cs_init_calls;
    return 1;
}
void b9c_high_del_cs(void*) { ++g_b9c_high->cs_del_calls; }
void b9c_high_free_mem(void* p) {
    ++g_b9c_high->free_calls;
    high_free_raw(p);
}
void b9c_high_type_info_base_ctor(ClassInfoNode32* node, void* info_ptr) {
    ++g_b9c_high->base_ctor_calls;
    node->info_ptr = info_ptr;
}
int b9c_high_atexit(void (*)()) {
    ++g_b9c_high->atexit_calls;
    return 0;
}
void b9c_high_cleanup_noop() {}

bool check_startup_slots_01405b9c() {
    HighObj<B9cHighMock> mock;
    g_b9c_high = mock.get();

    HighObj<StartupSlots01405b9cOps> ops;
    ops->tls_alloc = &b9c_high_tls_alloc;
    ops->tls_free = &b9c_high_tls_free;
    ops->init_cs = &b9c_high_init_cs;
    ops->init_cs_spin = &b9c_high_init_cs_spin;
    ops->delete_cs = &b9c_high_del_cs;
    ops->register_atexit = &b9c_high_atexit;
    ops->free_memory = &b9c_high_free_mem;
    ops->type_info_base_ctor = &b9c_high_type_info_base_ctor;

    HighObj<std::uint32_t> reg_sum(0xDEADBEEFu);
    recovered_init_type_registration_sum(reg_sum.get());
    if (*reg_sum != 0u) {
        g_b9c_high = nullptr;
        return false;
    }

    auto* root = static_cast<TreeNode32*>(high_alloc_raw(sizeof(TreeNode32)));
    auto* left = static_cast<TreeNode32*>(high_alloc_raw(sizeof(TreeNode32)));
    auto* right = static_cast<TreeNode32*>(high_alloc_raw(sizeof(TreeNode32)));
    std::memset(root, 0, sizeof(TreeNode32));
    std::memset(left, 0, sizeof(TreeNode32));
    std::memset(right, 0, sizeof(TreeNode32));
    root->left = left;
    root->right = right;
    root->payload = high_alloc_raw(16u);
    right->payload = high_alloc_raw(16u);
    HighObj<TreeContainer32> tree(TreeContainer32{0u, 0u, 0u, root});
    recovered_init_tree_atexit(ops.get(), &b9c_high_cleanup_noop);
    recovered_cleanup_tree(tree.get(), ops.get());
    if (g_b9c_high->free_calls != 5) {
        g_b9c_high = nullptr;
        return false;
    }

    HighObj<CriticalSectionStorage32> cs1;
    HighObj<CriticalSectionStorage32> cs2;
    recovered_init_resource_handle_cs(cs1.get(), ops.get(), &b9c_high_cleanup_noop);
    recovered_init_database_cs(cs2.get(), ops.get(), &b9c_high_cleanup_noop);
    recovered_cleanup_resource_handle_cs(cs1.get(), ops.get());
    recovered_cleanup_database_cs(cs2.get(), ops.get());
    if (g_b9c_high->cs_init_calls != 2 || g_b9c_high->cs_del_calls != 2) {
        g_b9c_high = nullptr;
        return false;
    }

    HighObj<Tls3CleanupState32> tls3;
    recovered_init_tls_slot3(tls3.get(), ops.get(), &b9c_high_cleanup_noop);
    recovered_cleanup_tls_slot3(tls3.get(), ops.get());
    if (tls3->tls_index != 99u || g_b9c_high->tls_alloc_calls != 1 || g_b9c_high->tls_free_calls != 1) {
        g_b9c_high = nullptr;
        return false;
    }

    HighObj<ClassInfoNode32> parent_node;
    HighObj<ClassInfoNode32> child_node;
    HighObj<std::uint8_t> init_flag(0u);
    HighObj<ClassInfoNode32*> list_head(nullptr);
    HighObj<int> info_a(1);
    HighObj<int> info_b(2);

    recovered_init_class_info_node(
        parent_node.get(), info_a.get(), init_flag.get(), list_head.get(), ops.get(), &b9c_high_cleanup_noop);
    recovered_class_info_ctor(
        child_node.get(), info_b.get(), parent_node.get(), 11u, 22u, init_flag.get(), list_head.get(), ops.get());
    if (*init_flag != 1u || *list_head != child_node.get() ||
        reinterpret_cast<std::uintptr_t>(*list_head) < kHighAddrThreshold ||
        child_node->next_registered != parent_node.get() ||
        parent_node->first_child != child_node.get() ||
        parent_node->vtable != kClassInfoVtable ||
        child_node->vtable != kClassInfoVtable) {
        g_b9c_high = nullptr;
        return false;
    }

    recovered_cleanup_class_info_node(child_node.get(), list_head.get());
    if (*list_head != parent_node.get() || child_node->vtable != kTypeInfoBaseDtorVtable) {
        g_b9c_high = nullptr;
        return false;
    }
    recovered_cleanup_class_info_node(parent_node.get(), list_head.get());
    const bool ok = (*list_head == nullptr && parent_node->vtable == kTypeInfoBaseDtorVtable &&
                     g_b9c_high->base_ctor_calls == 2);
    g_b9c_high = nullptr;
    return ok;
}
#endif

// ---------------------------------------------------------------------------
// Profile 29: startup_slots_01405bb4 (PodCopies + StreamObject + StringVector)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405BB4
struct Bb4HighMock {
    int free_calls = 0;
    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    int table_init_entries = 0;
    int atexit_calls = 0;
};

Bb4HighMock* g_bb4_high = nullptr;

std::uint32_t bb4_high_tls_alloc() {
    ++g_bb4_high->tls_alloc_calls;
    return 77u;
}
int bb4_high_tls_free(std::uint32_t) {
    ++g_bb4_high->tls_free_calls;
    return 1;
}
void bb4_high_free_mem(void* p) {
    ++g_bb4_high->free_calls;
    high_free_raw(p);
}
void bb4_high_stream_init_entry(StreamSubObj32*, std::uint32_t, std::uint32_t) {
    ++g_bb4_high->table_init_entries;
}
int bb4_high_atexit(void (*)()) {
    ++g_bb4_high->atexit_calls;
    return 0;
}
void bb4_high_cleanup_noop() {}

bool check_startup_slots_01405bb4() {
    HighObj<Bb4HighMock> mock;
    g_bb4_high = mock.get();

    HighObj<StartupSlots01405bb4Ops> ops;
    ops->tls_alloc = &bb4_high_tls_alloc;
    ops->tls_free = &bb4_high_tls_free;
    ops->register_atexit = &bb4_high_atexit;
    ops->free_memory = &bb4_high_free_mem;
    ops->stream_init_table_entry = &bb4_high_stream_init_entry;

    HighObj<PodCopiesState32> pod;
    pod->src_a_lo = 0x11223344u;
    pod->src_a_hi = 0x55667788u;
    pod->src_flag = 1u;
    pod->src_b_lo = 0xAABBCCDDu;
    pod->src_b_hi = 0xEEFF0011u;
    recovered_init_pod_copies_0154c840(pod.get());
    if (pod->dst_a0_lo != pod->src_a_lo || pod->dst_a0_hi != pod->src_a_hi || pod->dst_a0_flag != 1u ||
        pod->dst_a1_lo != pod->src_a_lo || pod->dst_a1_hi != pod->src_a_hi || pod->dst_a1_flag != 1u ||
        pod->dst_b0_lo != pod->src_b_lo || pod->dst_b0_hi != pod->src_b_hi ||
        pod->dst_b1_lo != pod->src_b_lo || pod->dst_b1_hi != pod->src_b_hi ||
        pod->dst_b2_lo != pod->src_b_lo || pod->dst_b2_hi != pod->src_b_hi) {
        g_bb4_high = nullptr;
        return false;
    }

    HighObj<std::uint8_t> flag(0xFFu);
    recovered_init_flag_0154c430(flag.get());
    if (*flag != 0u) {
        g_bb4_high = nullptr;
        return false;
    }

    void* tmp_buf = high_alloc_raw(32u);
    recovered_init_buffer_free_atexit(ops.get(), &bb4_high_cleanup_noop);
    recovered_cleanup_buffer_free(tmp_buf, ops.get());

    auto* slices = static_cast<StringSlice32*>(high_alloc_raw(2u * sizeof(StringSlice32)));
    std::memset(slices, 0, 2u * sizeof(StringSlice32));
    char* s0 = static_cast<char*>(high_alloc_raw(16u));
    slices[0].begin = s0;
    slices[0].end = s0 + 5;
    slices[0].capacity = s0 + 16;
    HighObj<StringVectorState32> svec(StringVectorState32{slices, slices + 2});
    recovered_init_string_vector_atexit(ops.get(), &bb4_high_cleanup_noop);
    recovered_cleanup_string_vector(svec.get(), ops.get());
    if (g_bb4_high->free_calls != 3) {
        g_bb4_high = nullptr;
        return false;
    }

    HighObj<Tls4CleanupState32> tls4;
    recovered_init_tls_slot4(tls4.get(), ops.get(), &bb4_high_cleanup_noop);
    recovered_cleanup_tls_slot4(tls4.get(), ops.get());
    if (tls4->tls_index != 77u || g_bb4_high->tls_alloc_calls != 1 || g_bb4_high->tls_free_calls != 1) {
        g_bb4_high = nullptr;
        return false;
    }

    HighObj<Obj0154c5c0State32> o_c0;
    o_c0->flag_1c = 1u;
    recovered_init_obj_0154c5c0(o_c0.get(), ops.get(), &bb4_high_cleanup_noop);
    if (o_c0->vtable != kObj0154c5c0Vtable || o_c0->flag_1c != 0u) {
        g_bb4_high = nullptr;
        return false;
    }
    recovered_cleanup_obj_0154c5c0(o_c0.get());

    HighObj<Obj0154c5e0State32> o_e0;
    o_e0->flags_1c = 0xFFu;
    recovered_init_obj_0154c5e0(o_e0.get(), ops.get(), &bb4_high_cleanup_noop);
    if (o_e0->vtable != kObj0154c5e0Vtable || o_e0->flags_1c != 0xFCu) {
        g_bb4_high = nullptr;
        return false;
    }
    recovered_cleanup_obj_0154c5e0(o_e0.get());

    HighObj<StreamObject32> sobj;
    HighArray<float> def_vec(3u);
    def_vec[0] = 1.5f;
    def_vec[1] = -2.25f;
    def_vec[2] = 3.75f;
    HighObj<std::uint8_t> tbl_flag(1u);
    recovered_init_stream_obj_0154c4f0(sobj.get(), def_vec.data(), tbl_flag.get(), ops.get(), &bb4_high_cleanup_noop);
    if (*tbl_flag != 0u || g_bb4_high->table_init_entries != 30 ||
        sobj->sub_a.vtable != kStreamObjVtableA ||
        sobj->sub_b.vtable != kStreamObjVtableB ||
        sobj->sub_a.buf_a != sobj->sub_a.inline_a ||
        sobj->sub_b.buf_b != sobj->sub_b.inline_b ||
        reinterpret_cast<std::uintptr_t>(sobj->sub_a.buf_a) < kHighAddrThreshold ||
        reinterpret_cast<std::uintptr_t>(sobj->sub_b.buf_b) < kHighAddrThreshold ||
        sobj->table_ptr != kStreamTablePtr || sobj->table_count != 7u ||
        sobj->pair_ptr != kStreamTablePtr || sobj->pair_count != 7u ||
        sobj->vec_dst[0] != 1.5f || sobj->vec_dst[1] != -2.25f || sobj->vec_dst[2] != 3.75f) {
        g_bb4_high = nullptr;
        return false;
    }
    recovered_cleanup_stream_obj_0154c4f0(sobj.get(), ops.get());
    const bool ok = (g_bb4_high->free_calls == 3);
    g_bb4_high = nullptr;
    return ok;
}
#endif

// ---------------------------------------------------------------------------
// Clean-room synthetic >4 GB torture mode (CI-portable, no BFBC2 profiles)
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_SYNTHETIC
struct SyntheticNode64 {
    SyntheticNode64* next;
    std::uint8_t* payload;
    std::uint32_t length;
    std::uint32_t tag;
};

bool check_synthetic_high_addr() {
    HighArray<std::uint8_t> buf_a(1024u);
    HighArray<std::uint8_t> buf_b(1024u);
    for (std::size_t i = 0; i < 1024u; ++i) {
        buf_a[i] = static_cast<std::uint8_t>((i * 17u + 3u) & 0xFFu);
        buf_b[i] = static_cast<std::uint8_t>((i * 31u + 7u) & 0xFFu);
    }

    HighObj<SyntheticNode64> node_b;
    node_b->next = nullptr;
    node_b->payload = buf_b.data();
    node_b->length = static_cast<std::uint32_t>(buf_b.size());
    node_b->tag = 0xB2B2B2B2u;

    HighObj<SyntheticNode64> node_a;
    node_a->next = node_b.get();
    node_a->payload = buf_a.data();
    node_a->length = static_cast<std::uint32_t>(buf_a.size());
    node_a->tag = 0xA1A1A1A1u;

    std::uint32_t s1 = 1u;
    std::uint32_t s2 = 0u;
    int visited = 0;
    for (SyntheticNode64* cur = node_a.get(); cur != nullptr; cur = cur->next) {
        if (reinterpret_cast<std::uintptr_t>(cur) < kHighAddrThreshold ||
            reinterpret_cast<std::uintptr_t>(cur->payload) < kHighAddrThreshold) {
            return false;
        }
        for (std::uint32_t i = 0; i < cur->length; ++i) {
            s1 = (s1 + cur->payload[i]) % 65521u;
            s2 = (s2 + s1) % 65521u;
        }
        ++visited;
    }
    return visited == 2 && ((s2 << 16u) | s1) != 0u;
}
#endif

}  // namespace

int main(int argc, char** argv) {
    bool run_self_test = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            run_self_test = true;
        }
    }

    bool all_profiles_ok = true;
    std::printf("{\"is_64bit\":true,\"profiles\":{");
    bool first = true;

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP
    {
        const bool ok = check_havok_mopp_assembler();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"havok_mopp_assembler\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO
    {
        const bool ok = check_frostbite_math_and_io();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_math_and_io\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS
    {
        const bool ok = check_frostbite_memory_and_streams();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_memory_and_streams\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE
    {
        const bool ok = check_thread_handle_table();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"thread_handle_table\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_CORE_CLASSES
    {
        const bool ok = check_havok_core_classes();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"havok_core_classes\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_CORE_RTTI
    {
        const bool ok = check_frostbite_core_rtti();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_core_rtti\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH
    {
        const bool ok = check_frostbite_hot_path_callees();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_hot_path_callees\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_HOT_PATH_2
    {
        const bool ok = check_frostbite_hot_path_callees_2();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_hot_path_callees_2\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_0
    {
        const bool ok = check_engine_bulk_leaves_0();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_leaves_0\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_1
    {
        const bool ok = check_engine_bulk_leaves_1();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_leaves_1\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_0
    {
        const bool ok = check_engine_bulk_cfg_0();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_cfg_0\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_GHIDRA_GIANT_0
    {
        const bool ok = check_engine_ghidra_giant_0();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_ghidra_giant_0\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B6C
    {
        const bool ok = check_startup_slots_01405b6c();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"startup_slots_01405b6c\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B80
    {
        const bool ok = check_startup_slots_01405b80();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"startup_slots_01405b80\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_2
    {
        const bool ok = check_engine_bulk_leaves_2();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_leaves_2\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_LEAVES_3
    {
        const bool ok = check_engine_bulk_leaves_3();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_leaves_3\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_1
    {
        const bool ok = check_high_addr_cfg_shard<EngineBulkCfg1Ops>(&recovered_engine_bulk_cfg_1_cfg_linear_0042d040);
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_cfg_1\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_2
    {
        const bool ok = check_high_addr_cfg_shard<EngineBulkCfg2Ops>(&recovered_engine_bulk_cfg_2_cfg_linear_004320e0);
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_cfg_2\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_3
    {
        const bool ok = check_high_addr_cfg_shard<EngineBulkCfg3Ops>(&recovered_engine_bulk_cfg_3_cfg_linear_0043a870);
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_cfg_3\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_4
    {
        const bool ok = check_high_addr_cfg_shard<EngineBulkCfg4Ops>(&recovered_engine_bulk_cfg_4_cfg_linear_0046cce0);
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_cfg_4\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CFG_5
    {
        const bool ok = check_high_addr_cfg_shard<EngineBulkCfg5Ops>(&recovered_engine_bulk_cfg_5_cfg_linear_004c1be0);
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_cfg_5\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_0
    {
        const bool ok = check_engine_bulk_callgraph_0();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_callgraph_0\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_1
    {
        const bool ok = check_engine_bulk_callgraph_1();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_callgraph_1\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_ENGINE_BULK_CALLGRAPH_2
    {
        const bool ok = check_engine_bulk_callgraph_2();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"engine_bulk_callgraph_2\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_TOP_BLOCKERS
    {
        const bool ok = check_high_addr_cfg_shard<FrostbiteTopBlockersOps>(&recovered_frostbite_top_blockers_cfg_linear_007c61d0);
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_top_blockers\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B74
    {
        const bool ok = check_startup_slots_01405b74();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"startup_slots_01405b74\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B8C
    {
        const bool ok = check_startup_slots_01405b8c();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"startup_slots_01405b8c\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405B9C
    {
        const bool ok = check_startup_slots_01405b9c();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"startup_slots_01405b9c\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_STARTUP_01405BB4
    {
        const bool ok = check_startup_slots_01405bb4();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"startup_slots_01405bb4\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_SYNTHETIC
    {
        const bool ok = check_synthetic_high_addr();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"synthetic_high_addr\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

    SelfTestResult st{};
    if (run_self_test) {
        st = run_negative_truncation_probe();
    }

    const bool alloc_balanced = (g_alloc_stats.alloc_count > 0u) &&
                                (g_alloc_stats.alloc_count == g_alloc_stats.free_count) &&
                                g_alloc_stats.all_above_4gb &&
                                (g_alloc_stats.min_addr >= kHighAddrThreshold);
    const bool all_ok = all_profiles_ok && alloc_balanced && (!run_self_test || st.passed);

    std::printf(
        "},\"allocations\":{"
        "\"count\":%llu,"
        "\"freed\":%llu,"
        "\"balanced\":%s,"
        "\"top_down_hits\":%llu,"
        "\"fallback_probe_hits\":%llu,"
        "\"total_bytes_requested\":%llu,"
        "\"min_addr\":\"0x%016llX\","
        "\"max_addr\":\"0x%016llX\","
        "\"all_above_4gb\":%s"
        "},\"self_test\":{"
        "\"executed\":%s,"
        "\"passed\":%s,"
        "\"caught_access_violation\":%s,"
        "\"exception_code\":\"0x%08X\","
        "\"original_ptr\":\"0x%016llX\","
        "\"truncated_ptr\":\"0x%016llX\","
        "\"high_bits_lost\":\"0x%08X\""
        "},\"all_passed\":%s}\n",
        static_cast<unsigned long long>(g_alloc_stats.alloc_count),
        static_cast<unsigned long long>(g_alloc_stats.free_count),
        alloc_balanced ? "true" : "false",
        static_cast<unsigned long long>(g_alloc_stats.top_down_hits),
        static_cast<unsigned long long>(g_alloc_stats.fallback_probe_hits),
        static_cast<unsigned long long>(g_alloc_stats.total_bytes_requested),
        static_cast<unsigned long long>(g_alloc_stats.min_addr),
        static_cast<unsigned long long>(g_alloc_stats.max_addr),
        g_alloc_stats.all_above_4gb ? "true" : "false",
        st.executed ? "true" : "false",
        st.passed ? "true" : "false",
        st.caught_access_violation ? "true" : "false",
        st.exception_code,
        static_cast<unsigned long long>(st.original_ptr),
        static_cast<unsigned long long>(st.truncated_ptr),
        st.high_bits_lost,
        all_ok ? "true" : "false");

    return all_ok ? 0 : 1;
}
"""


# ---------------------------------------------------------------------------
# Toolchain discovery (MSVC x64 via vcvars64.bat)
# ---------------------------------------------------------------------------


def _is_x64_cl(cl_path: Path) -> bool:
    norm = str(cl_path).replace("/", "\\").lower()
    if "\\x64\\cl.exe" in norm:
        return True
    try:
        proc = subprocess.run(
            [str(cl_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        banner = (proc.stdout + "\n" + proc.stderr).lower()
        return "for x64" in banner or "for amd64" in banner
    except Exception:
        return False


def find_vcvars64() -> Path | None:
    """Locate MSVC vcvars64.bat across Visual Studio 18 / 2022 / 2019 installs."""
    for base in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not base.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            year_dir = base / year
            if not year_dir.is_dir():
                continue
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                cand = year_dir / edition / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if cand.is_file():
                    return cand
    return None


def capture_vcvars64_env(vcvars64: Path) -> dict[str, str]:
    """Capture the environment exported by vcvars64.bat."""
    cmd = f'call "{vcvars64}" >nul && set'
    proc = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    env: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env


def detect_msvc_x64() -> tuple[Path, dict[str, str], Path | None]:
    """Return (cl_exe_path, build_env, vcvars64_path) for MSVC x64."""
    vcvars = find_vcvars64()
    if vcvars is not None:
        vc_env = capture_vcvars64_env(vcvars)
        cl_vc = shutil.which("cl", path=vc_env.get("PATH"))
        if cl_vc and _is_x64_cl(Path(cl_vc)):
            return Path(cl_vc).resolve(), vc_env, vcvars

    env = os.environ.copy()
    cl_which = shutil.which("cl", path=env.get("PATH"))
    if cl_which and _is_x64_cl(Path(cl_which)):
        return Path(cl_which).resolve(), env, None

    raise RuntimeError(
        "MSVC x64 cl.exe not found via vcvars64.bat or PATH"
    )


def inspect_pe_x64(exe_path: Path) -> dict[str, Any]:
    """Verify via pefile that the compiled binary is AMD64 PE32+."""
    pe = pefile.PE(str(exe_path), fast_load=True)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
    finally:
        pe.close()

    is_amd64 = machine == IMAGE_FILE_MACHINE_AMD64
    is_pe32_plus = magic == PE32_PLUS_MAGIC
    return {
        "path": exe_path.as_posix(),
        "machine_raw": machine,
        "machine_hex": f"0x{machine:04X}",
        "machine": "AMD64" if is_amd64 else f"UNKNOWN(0x{machine:04X})",
        "magic_raw": magic,
        "magic_hex": f"0x{magic:03X}",
        "is_amd64": is_amd64,
        "is_pe32_plus": is_pe32_plus,
        "verified": is_amd64 and is_pe32_plus,
    }


def parse_profile_selection(raw_profiles: list[str] | None) -> list[str]:
    """Normalize --profiles arguments (supports comma-separated and space-separated)."""
    if not raw_profiles:
        return list(DEFAULT_PROFILES)

    selected: list[str] = []
    seen: set[str] = set()
    for token in raw_profiles:
        for part in token.split(","):
            name = part.strip()
            if not name:
                continue
            if name not in PROFILE_REGISTRY:
                valid = ", ".join(PROFILE_REGISTRY.keys())
                raise ValueError(f"Unknown profile '{name}'. Valid profiles: {valid}")
            if name not in seen:
                seen.add(name)
                selected.append(name)
    if not selected:
        raise ValueError("No profiles selected.")
    return selected


def compile_msvc_x64_harness(
    *,
    cl_path: Path,
    build_env: dict[str, str],
    sources: list[Path],
    include_dirs: list[Path],
    defines: list[str],
    out_exe: Path,
    obj_dir: Path,
) -> list[str]:
    """Compile widened profiles + high-address torture driver with MSVC x64 /O2 /W4 /WX."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    out_exe.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(cl_path),
        "/nologo",
        "/MP",
        "/bigobj",
        "/std:c++17",
        "/EHsc",
        "/O2",
        "/W4",
        "/WX",
        "/wd4324",
        "/D_CRT_SECURE_NO_WARNINGS",
    ]
    for define in defines:
        cmd.append(f"/D{define}")
    for inc in include_dirs:
        cmd.extend(["/I", str(inc)])
    cmd.extend(str(s) for s in sources)
    cmd.append(f"/Fo{obj_dir}\\")
    cmd.append(f"/Fe{out_exe}")
    cmd.extend(["/link", "kernel32.lib"])

    proc = subprocess.run(
        cmd,
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=240,
    )
    if proc.returncode != 0 or not out_exe.is_file():
        raise RuntimeError(
            f"MSVC x64 compilation failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return cmd


def run_high_addr_verification(
    *,
    profiles: list[str] | None = None,
    out_dir: Path | None = None,
    self_test: bool = False,
    synthetic: bool = False,
    json_out: Path | None = None,
) -> dict[str, Any]:
    """Widen profiles (or build synthetic clean-room mode), run AMD64 MEM_TOP_DOWN harness, and report."""
    selected_profiles = (
        [SYNTHETIC_PROFILE_NAME] if synthetic else parse_profile_selection(profiles)
    )

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="w2w_high_addr_x64_")
        work_dir = Path(temp_ctx.name).resolve()
    else:
        work_dir = out_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        widening_reports: dict[str, Any] = {}
        widened_cpp_files: list[Path] = []
        widened_inc_dirs: list[Path] = []
        defines: list[str] = []
        widening_all_passed = True
        widening_elapsed_s = 0.0

        if synthetic:
            defines.append("W2W_HIGH_ADDR_ENABLE_SYNTHETIC")
            widening_reports[SYNTHETIC_PROFILE_NAME] = {"status": "synthetic", "files": []}
        else:
            staged_root = work_dir / "staged"
            widened_root = work_dir / "widened"
            manifests_dir = work_dir / "manifests"
            staged_root.mkdir(parents=True, exist_ok=True)
            widened_root.mkdir(parents=True, exist_ok=True)
            manifests_dir.mkdir(parents=True, exist_ok=True)

            clang_for_widening = widen_x64.find_clang()
            t_widen_start = time.perf_counter()

            def _widen_one(prof_name: str) -> tuple[str, dict[str, Any]]:
                spec = PROFILE_REGISTRY[prof_name]
                guard_structs: list[str] = list(spec.get("guard_x86_static_assert_structs", []))
                input_sources: list[Path] = []
                if guard_structs:
                    mod_staged = staged_root / prof_name
                    mod_staged.mkdir(parents=True, exist_ok=True)
                    for src in spec["sources"]:
                        dst = mod_staged / src.name
                        shutil.copy2(src, dst)
                        if dst.suffix.lower() in (".h", ".hpp"):
                            verify_native_x64_profile.guard_x86_static_asserts_for_staging(
                                dst, guard_structs
                            )
                        input_sources.append(dst.resolve())
                else:
                    input_sources = [p.resolve() for p in spec["sources"]]

                manifest_path = manifests_dir / f"{prof_name}.manifest.json"
                manifest_payload = {
                    "schema": widen_x64.MANIFEST_SCHEMA,
                    "module": spec["module"],
                    "sources": [str(p) for p in input_sources],
                    "fixed_wire_structs": spec["fixed_wire_structs"],
                    "rewrite_win32_apis": True,
                    "strip_x86_calling_conventions": True,
                }
                manifest_path.write_text(
                    json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8"
                )
                mod_out = widened_root / prof_name
                w_report = widen_x64.run_widening(
                    manifest_path, mod_out, clang_path=clang_for_widening
                )
                return prof_name, w_report

            max_workers = max(1, min(6, os.cpu_count() or 2, len(selected_profiles)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = [pool.submit(_widen_one, p) for p in selected_profiles]
                widen_results = [f.result() for f in futures]

            widening_elapsed_s = round(time.perf_counter() - t_widen_start, 3)

            for prof_name, w_report in widen_results:
                widening_reports[prof_name] = w_report
                if w_report.get("status") != "passed":
                    widening_all_passed = False
                    continue
                defines.append(PROFILE_REGISTRY[prof_name]["define"])
                for file_rep in w_report.get("files", []):
                    out_file_str = file_rep.get("output")
                    if not out_file_str:
                        continue
                    out_file = Path(out_file_str)
                    if out_file.suffix.lower() in (".h", ".hpp"):
                        verify_native_x64_profile.deduplicate_shared_structs_in_header(out_file)
                        if out_file.parent not in widened_inc_dirs:
                            widened_inc_dirs.append(out_file.parent)
                    elif out_file.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                        verify_native_x64_profile.lower_x86_inline_asm_for_x64(out_file)
                        widened_cpp_files.append(out_file)

            if not widening_all_passed:
                failed = [p for p, r in widening_reports.items() if r.get("status") != "passed"]
                raise RuntimeError(f"widen_x64 verification failed for profiles: {failed}")

        driver_cpp = work_dir / "high_addr_x64_driver.cpp"
        driver_cpp.write_text(HIGH_ADDR_DRIVER_SOURCE, encoding="utf-8")

        cl_path, build_env, vcvars64 = detect_msvc_x64()
        exe_path = work_dir / "high_addr_x64_torture.exe"
        obj_dir = work_dir / "obj"

        t_build_start = time.perf_counter()
        compile_cmd = compile_msvc_x64_harness(
            cl_path=cl_path,
            build_env=build_env,
            sources=[*widened_cpp_files, driver_cpp],
            include_dirs=widened_inc_dirs,
            defines=defines,
            out_exe=exe_path,
            obj_dir=obj_dir,
        )
        build_elapsed_s = round(time.perf_counter() - t_build_start, 3)

        pe_info = inspect_pe_x64(exe_path)
        if not pe_info["verified"]:
            raise RuntimeError(
                f"Compiled executable is not AMD64 PE32+: "
                f"Machine={pe_info['machine_hex']}, Magic={pe_info['magic_hex']}"
            )

        run_cmd = [str(exe_path)]
        if self_test:
            run_cmd.append("--self-test")

        t_run_start = time.perf_counter()
        proc = subprocess.run(
            run_cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        run_elapsed_ms = round((time.perf_counter() - t_run_start) * 1000.0, 3)

        harness_output: dict[str, Any] | None = None
        parse_error: str | None = None
        stdout_clean = proc.stdout.strip()
        if stdout_clean:
            try:
                harness_output = json.loads(stdout_clean.splitlines()[-1])
            except json.JSONDecodeError as exc:
                parse_error = str(exc)

        profiles_passed = (
            harness_output is not None
            and isinstance(harness_output.get("profiles"), dict)
            and all(harness_output["profiles"].get(p) is True for p in selected_profiles)
        )
        allocs = (harness_output or {}).get("allocations") or {}
        allocations_valid = (
            bool(allocs.get("all_above_4gb"))
            and bool(allocs.get("balanced"))
            and int(allocs.get("count", 0)) > 0
            and int(str(allocs.get("min_addr", "0x0")), 16) >= HIGH_ADDR_THRESHOLD
        )
        st_info = (harness_output or {}).get("self_test") or {}
        self_test_valid = (
            True
            if not self_test
            else (
                bool(st_info.get("executed"))
                and bool(st_info.get("passed"))
                and bool(st_info.get("caught_access_violation"))
                and str(st_info.get("exception_code", "")).upper() == "0XC0000005"
            )
        )

        all_passed = (
            widening_all_passed
            and pe_info["verified"]
            and proc.returncode == 0
            and harness_output is not None
            and harness_output.get("is_64bit") is True
            and harness_output.get("all_passed") is True
            and profiles_passed
            and allocations_valid
            and self_test_valid
        )

        report: dict[str, Any] = {
            "schema": REPORT_SCHEMA,
            "all_passed": all_passed,
            "high_addr_threshold": f"0x{HIGH_ADDR_THRESHOLD:016X}",
            "machine": pe_info["machine"],
            "pe": pe_info,
            "compiler": {
                "kind": "cl",
                "path": cl_path.as_posix(),
                "vcvars64": vcvars64.as_posix() if vcvars64 else None,
                "flags": ["/O2", "/W4", "/WX", "/std:c++17", "/EHsc"],
                "command": compile_cmd,
                "build_elapsed_s": build_elapsed_s,
            },
            "profiles": selected_profiles,
            "widening_elapsed_s": widening_elapsed_s,
            "widening_reports": {
                p: {
                    "status": r.get("status"),
                    "files": len(r.get("files", [])),
                }
                for p, r in widening_reports.items()
            },
            "execution": {
                "returncode": proc.returncode,
                "elapsed_ms": run_elapsed_ms,
                "parse_error": parse_error,
                "stderr": proc.stderr.strip(),
                "profile_results": (harness_output or {}).get("profiles", {}),
                "allocations": allocs,
            },
            "self_test": {
                "requested": self_test,
                "passed": self_test_valid,
                "details": st_info,
            },
        }

        if json_out is not None:
            json_out = json_out.resolve()
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(
                json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )
        elif out_dir is not None:
            default_report = work_dir / "high-addr-x64-report.json"
            default_report.write_text(
                json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )

        return report
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "High-address (>4 GB / MEM_TOP_DOWN) native x64 torture verifier "
            "for widened Win2Win C++ profiles."
        )
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=None,
        help=(
            "Profiles to widen and test (comma- or space-separated). "
            f"Default: {', '.join(DEFAULT_PROFILES)}"
        ),
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional working/output directory for widened sources and torture exe.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the win2win.high-addr-x64.v1 JSON report.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Also run the built-in negative truncation probe proving that "
            "(uint32_t)(uintptr_t)ptr on a >4 GB buffer triggers 0xC0000005."
        ),
    )
    parser.add_argument(
        "--synthetic",
        action="store_true",
        help=(
            "Run clean-room synthetic >4 GB MEM_TOP_DOWN torture mode "
            "(no BFBC2 profiles required; suitable for GitHub Actions CI)."
        ),
    )
    args = parser.parse_args(argv)

    try:
        report = run_high_addr_verification(
            profiles=args.profiles,
            out_dir=args.out,
            self_test=args.self_test,
            synthetic=args.synthetic,
            json_out=args.json_out,
        )
    except Exception as exc:
        print(f"verify_high_addr_x64 error: {exc}", file=sys.stderr)
        return 2

    allocs = report["execution"]["allocations"]
    print(
        f"verify_high_addr_x64: profiles={len(report['profiles'])} "
        f"machine={report['machine']} "
        f"allocs={allocs.get('count', 0)} "
        f"min_addr={allocs.get('min_addr', 'N/A')} "
        f"self_test={report['self_test']['passed'] if args.self_test else 'skipped'} "
        f"all_passed={report['all_passed']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
