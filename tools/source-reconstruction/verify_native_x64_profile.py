"""Stage S5 end-to-end native x64 compilation and 1:1 behavioral parity verifier.

Widens 249 recovered BFBC2 C++ profiles (29 core/startup/Havok/bulk-leaf
modules + 19 curated Frostbite/Havok subsystem modules + 20 bulk leaf shards
`engine_bulk_leaves_7..26` + 32 SSA-raised CFG shards `engine_bulk_cfg_0..31`
+ `frostbite_hot_path_callees_2` + `engine_ghidra_giant_0` +
`frostbite_top_blockers` + 85 callgraph shards `engine_bulk_callgraph_0..84`
+ 60 callgraph shards `engine_bulk_callgraph_85..125, 128..146`
+ `engine_ghidra_giant_1`)
with `widen_x64.py` (parallelized across modules),
guards x86-only layout assertions and shared struct definitions in the staged /
widened output copies (leaving Phase 1 profile sources untouched), lowers
x86-only inline x87 asm fallbacks to `<cmath>`, compiles all 249 widened
modules together with a native Win64 parity driver into a real AMD64 PE32+
executable (`native_x64_parity.exe`) using chunked `/MP /bigobj` MSVC `cl.exe /c`
batches plus final `link.exe @link_args.rsp` with 0 warnings under MSVC x64
`/W4 /WX`, verifies the PE header with `pefile` (`Machine == 0x8664`,
`Magic == 0x20B`), and executes N fresh native x64 runs verifying behavioral
parity across all 249 recovered modules and real Win64
`InitializeCriticalSection`/`DeleteCriticalSection` and `TlsAlloc`/`TlsFree`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import statistics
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

import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.native-x64-parity.v1"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B
CL_COMPILE_BATCH_SIZE = 48
BATCH7_CALLGRAPH_INDICES: tuple[int, ...] = (*range(85, 126), *range(128, 147))

TARGET_MODULES: tuple[dict[str, Any], ...] = (
    {
        "module": "thread_handle_table",
        "sources": [
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.hpp",
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.cpp",
        ],
        "fixed_wire_structs": ["CriticalSection32", "ThreadHandleTable32"],
    },
    {
        "module": "startup_slots_01405b6c",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b6c" / "single_mgr.hpp",
            PROFILES_DIR / "startup_slots_01405b6c" / "single_mgr.cpp",
        ],
        "fixed_wire_structs": ["CriticalSection32"],
    },
    {
        "module": "startup_slot_01405b70",
        "sources": [
            PROFILES_DIR / "startup_slot_01405b70" / "timer_calibration.hpp",
            PROFILES_DIR / "startup_slot_01405b70" / "timer_calibration.cpp",
        ],
        "fixed_wire_structs": ["TimerFrequencies32", "TimerCalibrationFactors32"],
    },
    {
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
    },
    {
        "module": "startup_slots_01405b80",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.hpp",
            PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.cpp",
        ],
        "fixed_wire_structs": ["SinCosEntry32", "SinCosTable91", "TlsCleanupState32"],
    },
    {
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
    },
    {
        "module": "startup_slots_01405b9c",
        "sources": [
            PROFILES_DIR / "startup_slots_01405b9c" / "startup_slots_01405b9c.hpp",
            PROFILES_DIR / "startup_slots_01405b9c" / "startup_slots_01405b9c.cpp",
        ],
        "fixed_wire_structs": ["CriticalSectionStorage32", "Tls3CleanupState32"],
    },
    {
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
    },
    {
        "module": "startup_bulk_auto",
        "sources": [
            PROFILES_DIR / "startup_bulk_auto" / "startup_bulk_auto.hpp",
            PROFILES_DIR / "startup_bulk_auto" / "startup_bulk_auto.cpp",
        ],
        "fixed_wire_structs": [],
    },
    {
        "module": "startup_bulk_cs",
        "sources": [
            PROFILES_DIR / "startup_bulk_cs" / "startup_bulk_cs.hpp",
            PROFILES_DIR / "startup_bulk_cs" / "startup_bulk_cs.cpp",
        ],
        "fixed_wire_structs": ["StartupBulkCsCriticalSectionStorage32"],
    },
    {
        "module": "startup_bulk_typeinfo",
        "sources": [
            PROFILES_DIR / "startup_bulk_typeinfo" / "startup_bulk_typeinfo.hpp",
            PROFILES_DIR / "startup_bulk_typeinfo" / "startup_bulk_typeinfo.cpp",
        ],
        "fixed_wire_structs": ["StartupBulkTypeinfoTypeInfoStatic12Storage32"],
    },
    {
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
    },
    {
        "module": "startup_bulk_typeinfo_4arg_0",
        "sources": [
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_0" / "startup_bulk_typeinfo_4arg_0.hpp",
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_0" / "startup_bulk_typeinfo_4arg_0.cpp",
        ],
        "fixed_wire_structs": [],
    },
    {
        "module": "startup_bulk_typeinfo_4arg_1",
        "sources": [
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_1" / "startup_bulk_typeinfo_4arg_1.hpp",
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_1" / "startup_bulk_typeinfo_4arg_1.cpp",
        ],
        "fixed_wire_structs": [],
    },
    {
        "module": "startup_bulk_typeinfo_4arg_2",
        "sources": [
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_2" / "startup_bulk_typeinfo_4arg_2.hpp",
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_2" / "startup_bulk_typeinfo_4arg_2.cpp",
        ],
        "fixed_wire_structs": [],
    },
    {
        "module": "startup_bulk_typeinfo_4arg_3",
        "sources": [
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_3" / "startup_bulk_typeinfo_4arg_3.hpp",
            PROFILES_DIR / "startup_bulk_typeinfo_4arg_3" / "startup_bulk_typeinfo_4arg_3.cpp",
        ],
        "fixed_wire_structs": [],
    },
    {
        "module": "startup_bulk_ctors",
        "sources": [
            PROFILES_DIR / "startup_bulk_ctors" / "startup_bulk_ctors.hpp",
            PROFILES_DIR / "startup_bulk_ctors" / "startup_bulk_ctors.cpp",
        ],
        "fixed_wire_structs": ["StartupBulkCtorsDescriptorQuad32"],
    },
    {
        "module": "rtti_bulk_methods",
        "sources": [
            PROFILES_DIR / "rtti_bulk_methods" / "rtti_bulk_methods.hpp",
            PROFILES_DIR / "rtti_bulk_methods" / "rtti_bulk_methods.cpp",
        ],
        "fixed_wire_structs": ["RttiBulkMethodsObject"],
    },
    {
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
    },
    {
        "module": "engine_bulk_leaves_0",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_0" / "engine_bulk_leaves_0.hpp",
            PROFILES_DIR / "engine_bulk_leaves_0" / "engine_bulk_leaves_0.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves0Object"],
    },
    {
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
    },
    {
        "module": "engine_bulk_leaves_1",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_1" / "engine_bulk_leaves_1.hpp",
            PROFILES_DIR / "engine_bulk_leaves_1" / "engine_bulk_leaves_1.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves1Object"],
    },
    {
        "module": "engine_bulk_leaves_2",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_2" / "engine_bulk_leaves_2.hpp",
            PROFILES_DIR / "engine_bulk_leaves_2" / "engine_bulk_leaves_2.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves2Object"],
    },
    {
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
    },
    {
        "module": "engine_bulk_leaves_3",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_3" / "engine_bulk_leaves_3.hpp",
            PROFILES_DIR / "engine_bulk_leaves_3" / "engine_bulk_leaves_3.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves3Object"],
    },
    {
        "module": "engine_bulk_leaves_4",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_4" / "engine_bulk_leaves_4.hpp",
            PROFILES_DIR / "engine_bulk_leaves_4" / "engine_bulk_leaves_4.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves4Object"],
    },
    {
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
    },
    {
        "module": "engine_bulk_leaves_5",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_5" / "engine_bulk_leaves_5.hpp",
            PROFILES_DIR / "engine_bulk_leaves_5" / "engine_bulk_leaves_5.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves5Object"],
    },
    {
        "module": "engine_bulk_leaves_6",
        "sources": [
            PROFILES_DIR / "engine_bulk_leaves_6" / "engine_bulk_leaves_6.hpp",
            PROFILES_DIR / "engine_bulk_leaves_6" / "engine_bulk_leaves_6.cpp",
        ],
        "fixed_wire_structs": ["EngineBulkLeaves6Object"],
    },
    # --- Batch 1: 19 Curated Frostbite / Havok Subsystem Profiles ---
    {
        "module": "frostbite_vfs_and_platform",
        "sources": [
            PROFILES_DIR / "frostbite_vfs_and_platform" / "frostbite_vfs_and_platform.hpp",
            PROFILES_DIR / "frostbite_vfs_and_platform" / "frostbite_vfs_and_platform.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteVfsRawFile32",
            "FrostbiteVfsPathBox32",
            "FrostbiteVfsFileStream32",
            "FrostbiteVfsFileInfo32",
        ],
    },
    {
        "module": "frostbite_render_and_input",
        "sources": [
            PROFILES_DIR / "frostbite_render_and_input" / "frostbite_render_and_input.hpp",
            PROFILES_DIR / "frostbite_render_and_input" / "frostbite_render_and_input.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteRenderVec2",
            "FrostbiteRenderVec3",
            "FrostbiteRenderVec4",
            "FrostbiteRenderMat4",
            "FrostbiteRenderMat3x4",
        ],
    },
    {
        "module": "frostbite_audio_and_net",
        "sources": [
            PROFILES_DIR / "frostbite_audio_and_net" / "frostbite_audio_and_net.hpp",
            PROFILES_DIR / "frostbite_audio_and_net" / "frostbite_audio_and_net.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteAudioNetVec4f",
            "FrostbiteAudioNetBlock12f",
            "FrostbiteAudioNetBlock48f",
            "FrostbiteAudioNetSpatialMatrix",
        ],
    },
    {
        "module": "frostbite_entity_and_gameplay",
        "sources": [
            PROFILES_DIR / "frostbite_entity_and_gameplay" / "frostbite_entity_and_gameplay.hpp",
            PROFILES_DIR / "frostbite_entity_and_gameplay" / "frostbite_entity_and_gameplay.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteEntityVec3",
            "FrostbiteEntityVec4",
            "FrostbiteEntityMat4",
            "FrostbiteEntityLinearTransform",
        ],
    },
    {
        "module": "havok_physics_and_anim",
        "sources": [
            PROFILES_DIR / "havok_physics_and_anim" / "havok_physics_and_anim.hpp",
            PROFILES_DIR / "havok_physics_and_anim" / "havok_physics_and_anim.cpp",
        ],
        "fixed_wire_structs": [
            "HavokPhysVec3",
            "HavokPhysVec4",
            "HavokPhysQuat",
            "HavokPhysMat3",
            "HavokPhysAabb",
        ],
    },
    {
        "module": "frostbite_ui_and_hud",
        "sources": [
            PROFILES_DIR / "frostbite_ui_and_hud" / "frostbite_ui_and_hud.hpp",
            PROFILES_DIR / "frostbite_ui_and_hud" / "frostbite_ui_and_hud.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteUiXmlPrologState",
            "FrostbiteUiVec2",
            "FrostbiteUiVec3",
            "FrostbiteUiVec4",
            "FrostbiteUiBitset",
        ],
    },
    {
        "module": "frostbite_world_and_fx",
        "sources": [
            PROFILES_DIR / "frostbite_world_and_fx" / "frostbite_world_and_fx.hpp",
            PROFILES_DIR / "frostbite_world_and_fx" / "frostbite_world_and_fx.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteWorldFxVec3",
            "FrostbiteWorldFxVec4",
            "FrostbiteWorldFxMat4",
            "FrostbiteWorldFxAabb",
            "FrostbiteWorldFxGuid3",
        ],
    },
    {
        "module": "frostbite_ai_and_pathfinding",
        "sources": [
            PROFILES_DIR / "frostbite_ai_and_pathfinding" / "frostbite_ai_and_pathfinding.hpp",
            PROFILES_DIR / "frostbite_ai_and_pathfinding" / "frostbite_ai_and_pathfinding.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteAiVec3f",
            "FrostbiteAiVec3Padded",
            "FrostbiteAiVec2f",
            "FrostbiteAiAabb",
        ],
    },
    {
        "module": "frostbite_weapons_and_vehicles",
        "sources": [
            PROFILES_DIR / "frostbite_weapons_and_vehicles" / "frostbite_weapons_and_vehicles.hpp",
            PROFILES_DIR / "frostbite_weapons_and_vehicles" / "frostbite_weapons_and_vehicles.cpp",
        ],
        "fixed_wire_structs": [
            "FbWvVec3",
            "FbWvVec2",
            "FbWvAabb",
            "FbWvLinearTransform",
            "FbWvGuid",
        ],
    },
    {
        "module": "frostbite_mp_and_replication",
        "sources": [
            PROFILES_DIR / "frostbite_mp_and_replication" / "frostbite_mp_and_replication.hpp",
            PROFILES_DIR / "frostbite_mp_and_replication" / "frostbite_mp_and_replication.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteMpPacketSpanEntry",
            "FrostbiteMpBitStream32",
            "FrostbiteMpPacketSeqState32",
            "FrostbiteMpNibbleStream32",
        ],
    },
    {
        "module": "frostbite_dx11_and_lighting",
        "sources": [
            PROFILES_DIR / "frostbite_dx11_and_lighting" / "frostbite_dx11_and_lighting.hpp",
            PROFILES_DIR / "frostbite_dx11_and_lighting" / "frostbite_dx11_and_lighting.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteDxVec2",
            "FrostbiteDxVec3",
            "FrostbiteDxVec4",
            "FrostbiteDxMat3",
            "FrostbiteDxStateBlob52",
        ],
    },
    {
        "module": "frostbite_bundles_and_streaming",
        "sources": [
            PROFILES_DIR / "frostbite_bundles_and_streaming" / "frostbite_bundles_and_streaming.hpp",
            PROFILES_DIR / "frostbite_bundles_and_streaming" / "frostbite_bundles_and_streaming.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteBsGuid128",
            "FrostbiteBsBitmask256",
            "FrostbiteBsLcgState",
            "FrostbiteBsHashChainNode32",
        ],
    },
    {
        "module": "frostbite_ragdoll_and_collision",
        "sources": [
            PROFILES_DIR / "frostbite_ragdoll_and_collision" / "frostbite_ragdoll_and_collision.hpp",
            PROFILES_DIR / "frostbite_ragdoll_and_collision" / "frostbite_ragdoll_and_collision.cpp",
        ],
        "fixed_wire_structs": [
            "RcVec3",
            "RcVec4",
            "RcMat3",
            "RcMat4",
            "RcRagdollConstraintState",
        ],
    },
    {
        "module": "frostbite_scripting_and_events",
        "sources": [
            PROFILES_DIR / "frostbite_scripting_and_events" / "frostbite_scripting_and_events.hpp",
            PROFILES_DIR / "frostbite_scripting_and_events" / "frostbite_scripting_and_events.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteSeHashChainNode32",
            "FrostbiteSeEventHashTable32",
            "FrostbiteSePropSlot32",
            "FrostbiteSePropSlot60",
        ],
    },
    {
        "module": "frostbite_sound_and_mixer",
        "sources": [
            PROFILES_DIR / "frostbite_sound_and_mixer" / "frostbite_sound_and_mixer.hpp",
            PROFILES_DIR / "frostbite_sound_and_mixer" / "frostbite_sound_and_mixer.cpp",
        ],
        "fixed_wire_structs": [
            "SndVec3Padded",
            "SndLinearTransform",
            "SndAabb",
            "RwAudioBufferDesc",
        ],
    },
    {
        "module": "frostbite_terrain_and_destruction",
        "sources": [
            PROFILES_DIR / "frostbite_terrain_and_destruction" / "frostbite_terrain_and_destruction.hpp",
            PROFILES_DIR / "frostbite_terrain_and_destruction" / "frostbite_terrain_and_destruction.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteTdTerrainEntry32",
            "FrostbiteTdTerrainRingBounds32",
            "FrostbiteTdHeightfieldBlock32",
        ],
    },
    {
        "module": "frostbite_animation_and_ik",
        "sources": [
            PROFILES_DIR / "frostbite_animation_and_ik" / "frostbite_animation_and_ik.hpp",
            PROFILES_DIR / "frostbite_animation_and_ik" / "frostbite_animation_and_ik.cpp",
        ],
        "fixed_wire_structs": [
            "AnimVec3",
            "AnimVec4",
            "AnimMat3",
            "AnimMat4",
            "AnimAffine4x3",
        ],
    },
    {
        "module": "frostbite_rtti_and_reflection",
        "sources": [
            PROFILES_DIR / "frostbite_rtti_and_reflection" / "frostbite_rtti_and_reflection.hpp",
            PROFILES_DIR / "frostbite_rtti_and_reflection" / "frostbite_rtti_and_reflection.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteRttiStringRef32",
            "FrostbiteRttiTypeDesc32",
            "FrostbiteRttiClassChainNode32",
            "FrostbiteRttiFieldInfo32",
        ],
        "symbol_renames": {
            "FrostbiteRttiRuntimeOps": "FrostbiteRttiReflectionRuntimeOps",
            "kFrostbiteGuidSizeBytes": "kFrostbiteRttiGuidSizeBytes",
        },
    },
    {
        "module": "frostbite_hot_path_callees",
        "sources": [
            PROFILES_DIR / "frostbite_hot_path_callees" / "frostbite_hot_path_callees.hpp",
            PROFILES_DIR / "frostbite_hot_path_callees" / "frostbite_hot_path_callees.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteStringSpan32",
            "FrostbiteLiteralRule32",
            "FrostbiteLiteralTable32",
            "FrostbiteCursorPair32",
        ],
    },
    # --- Batch 2: Bulk Leaf Shards engine_bulk_leaves_7..16 (+5,000 functions) ---
    *(
        {
            "module": f"engine_bulk_leaves_{shard_idx}",
            "sources": [
                PROFILES_DIR / f"engine_bulk_leaves_{shard_idx}" / f"engine_bulk_leaves_{shard_idx}.hpp",
                PROFILES_DIR / f"engine_bulk_leaves_{shard_idx}" / f"engine_bulk_leaves_{shard_idx}.cpp",
            ],
            "fixed_wire_structs": [f"EngineBulkLeaves{shard_idx}Object"],
        }
        for shard_idx in range(7, 17)
    ),
    # --- Batch 3: Bulk Leaf Shards engine_bulk_leaves_17..26 (+3,736 functions) ---
    *(
        {
            "module": f"engine_bulk_leaves_{shard_idx}",
            "sources": [
                PROFILES_DIR / f"engine_bulk_leaves_{shard_idx}" / f"engine_bulk_leaves_{shard_idx}.hpp",
                PROFILES_DIR / f"engine_bulk_leaves_{shard_idx}" / f"engine_bulk_leaves_{shard_idx}.cpp",
            ],
            "fixed_wire_structs": [f"EngineBulkLeaves{shard_idx}Object"],
        }
        for shard_idx in range(17, 27)
    ),
    # --- Batch 4: SSA-Raised CFG Shards engine_bulk_cfg_0..31 (+15,975 functions) ---
    *(
        {
            "module": f"engine_bulk_cfg_{cfg_idx}",
            "sources": [
                PROFILES_DIR / f"engine_bulk_cfg_{cfg_idx}" / f"engine_bulk_cfg_{cfg_idx}.hpp",
                PROFILES_DIR / f"engine_bulk_cfg_{cfg_idx}" / f"engine_bulk_cfg_{cfg_idx}.cpp",
            ],
            "fixed_wire_structs": [],
        }
        for cfg_idx in range(0, 32)
    ),
    # --- Batch 5: Hot-Path Callees 2, Ghidra Giant 0, and Top Blockers (+944 functions) ---
    {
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
            "FrostbitePtrBucket32",
            "FrostbiteBucketIter32",
            "FrostbiteSlotList32",
            "FrostbiteSlotListNode32",
            "FrostbiteMeshGroupTable32",
            "FrostbiteDirectedGraph32",
            "FrostbiteGraphNodeHandle32",
            "FrostbiteRbTreeNode32",
            "FrostbiteRbTreeI64Node32",
            "FrostbitePair12Entry",
            "FrostbiteSortedPtrTable32",
            "FrostbiteDualTripletOut",
            "FrostbiteAvlPoolNode32",
            "FrostbiteStatsWindow32",
            "FrostbiteNetState32",
        ],
    },
    {
        "module": "engine_ghidra_giant_0",
        "sources": [
            PROFILES_DIR / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.hpp",
            PROFILES_DIR / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.cpp",
        ],
        "fixed_wire_structs": [],
    },
    {
        "module": "frostbite_top_blockers",
        "sources": [
            PROFILES_DIR / "frostbite_top_blockers" / "frostbite_top_blockers.hpp",
            PROFILES_DIR / "frostbite_top_blockers" / "frostbite_top_blockers.cpp",
        ],
        "fixed_wire_structs": [],
    },
    # --- Batch 6: Callgraph Shards engine_bulk_callgraph_0..84 (+41,600 functions) ---
    *(
        {
            "module": f"engine_bulk_callgraph_{cg_idx}",
            "sources": [
                PROFILES_DIR
                / f"engine_bulk_callgraph_{cg_idx}"
                / f"engine_bulk_callgraph_{cg_idx}.hpp",
                PROFILES_DIR
                / f"engine_bulk_callgraph_{cg_idx}"
                / f"engine_bulk_callgraph_{cg_idx}.cpp",
            ],
            "fixed_wire_structs": [f"EngineBulkCallgraph{cg_idx}Object"],
        }
        for cg_idx in range(0, 85)
    ),
    # --- Batch 7: Remaining Callgraph Shards engine_bulk_callgraph_85..125, 128..146 (+23,258 functions) ---
    *(
        {
            "module": f"engine_bulk_callgraph_{cg_idx}",
            "sources": [
                PROFILES_DIR
                / f"engine_bulk_callgraph_{cg_idx}"
                / f"engine_bulk_callgraph_{cg_idx}.hpp",
                PROFILES_DIR
                / f"engine_bulk_callgraph_{cg_idx}"
                / f"engine_bulk_callgraph_{cg_idx}.cpp",
            ],
            "fixed_wire_structs": [f"EngineBulkCallgraph{cg_idx}Object"],
        }
        for cg_idx in BATCH7_CALLGRAPH_INDICES
    ),
    # --- Batch 8: Ghidra Giant 1 (+17 giant functions -> 249/249 = 100.0% of all local BFBC2 profiles) ---
    {
        "module": "engine_ghidra_giant_1",
        "sources": [
            PROFILES_DIR / "engine_ghidra_giant_1" / "engine_ghidra_giant_1.hpp",
            PROFILES_DIR / "engine_ghidra_giant_1" / "engine_ghidra_giant_1.cpp",
        ],
        "fixed_wire_structs": [],
    },
)

PARITY_DRIVER_SOURCE = r"""#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "thread_handle_table.hpp"
#include "single_mgr.hpp"
#include "timer_calibration.hpp"
#include "startup_slots_01405b74.hpp"
#include "startup_slots_01405b80.hpp"
#include "startup_slots_01405b8c.hpp"
#include "startup_slots_01405b9c.hpp"
#include "startup_slots_01405bb4.hpp"
#include "startup_bulk_auto.hpp"
#include "startup_bulk_cs.hpp"
#include "startup_bulk_typeinfo.hpp"
#include "havok_mopp_assembler.hpp"
#include "startup_bulk_typeinfo_4arg_0.hpp"
#include "startup_bulk_typeinfo_4arg_1.hpp"
#include "startup_bulk_typeinfo_4arg_2.hpp"
#include "startup_bulk_typeinfo_4arg_3.hpp"
#include "startup_bulk_ctors.hpp"
#include "rtti_bulk_methods.hpp"
#include "havok_core_classes.hpp"
#include "engine_bulk_leaves_0.hpp"
#include "frostbite_core_rtti.hpp"
#include "engine_bulk_leaves_1.hpp"
#include "engine_bulk_leaves_2.hpp"
#include "frostbite_memory_and_streams.hpp"
#include "engine_bulk_leaves_3.hpp"
#include "engine_bulk_leaves_4.hpp"
#include "frostbite_math_and_io.hpp"
#include "engine_bulk_leaves_5.hpp"
#include "engine_bulk_leaves_6.hpp"
#include "frostbite_vfs_and_platform.hpp"
#include "frostbite_render_and_input.hpp"
#include "frostbite_audio_and_net.hpp"
#include "frostbite_entity_and_gameplay.hpp"
#include "havok_physics_and_anim.hpp"
#include "frostbite_ui_and_hud.hpp"
#include "frostbite_world_and_fx.hpp"
#include "frostbite_ai_and_pathfinding.hpp"
#include "frostbite_weapons_and_vehicles.hpp"
#include "frostbite_mp_and_replication.hpp"
#include "frostbite_dx11_and_lighting.hpp"
#include "frostbite_bundles_and_streaming.hpp"
#include "frostbite_ragdoll_and_collision.hpp"
#include "frostbite_scripting_and_events.hpp"
#include "frostbite_sound_and_mixer.hpp"
#include "frostbite_terrain_and_destruction.hpp"
#include "frostbite_animation_and_ik.hpp"
#include "frostbite_rtti_and_reflection.hpp"
#include "frostbite_hot_path_callees.hpp"
#include "engine_bulk_leaves_7.hpp"
#include "engine_bulk_leaves_8.hpp"
#include "engine_bulk_leaves_9.hpp"
#include "engine_bulk_leaves_10.hpp"
#include "engine_bulk_leaves_11.hpp"
#include "engine_bulk_leaves_12.hpp"
#include "engine_bulk_leaves_13.hpp"
#include "engine_bulk_leaves_14.hpp"
#include "engine_bulk_leaves_15.hpp"
#include "engine_bulk_leaves_16.hpp"
#include "engine_bulk_leaves_17.hpp"
#include "engine_bulk_leaves_18.hpp"
#include "engine_bulk_leaves_19.hpp"
#include "engine_bulk_leaves_20.hpp"
#include "engine_bulk_leaves_21.hpp"
#include "engine_bulk_leaves_22.hpp"
#include "engine_bulk_leaves_23.hpp"
#include "engine_bulk_leaves_24.hpp"
#include "engine_bulk_leaves_25.hpp"
#include "engine_bulk_leaves_26.hpp"
#include "engine_bulk_cfg_0.hpp"
#include "engine_bulk_cfg_1.hpp"
#include "engine_bulk_cfg_2.hpp"
#include "engine_bulk_cfg_3.hpp"
#include "engine_bulk_cfg_4.hpp"
#include "engine_bulk_cfg_5.hpp"
#include "engine_bulk_cfg_6.hpp"
#include "engine_bulk_cfg_7.hpp"
#include "engine_bulk_cfg_8.hpp"
#include "engine_bulk_cfg_9.hpp"
#include "engine_bulk_cfg_10.hpp"
#include "engine_bulk_cfg_11.hpp"
#include "engine_bulk_cfg_12.hpp"
#include "engine_bulk_cfg_13.hpp"
#include "engine_bulk_cfg_14.hpp"
#include "engine_bulk_cfg_15.hpp"
#include "engine_bulk_cfg_16.hpp"
#include "engine_bulk_cfg_17.hpp"
#include "engine_bulk_cfg_18.hpp"
#include "engine_bulk_cfg_19.hpp"
#include "engine_bulk_cfg_20.hpp"
#include "engine_bulk_cfg_21.hpp"
#include "engine_bulk_cfg_22.hpp"
#include "engine_bulk_cfg_23.hpp"
#include "engine_bulk_cfg_24.hpp"
#include "engine_bulk_cfg_25.hpp"
#include "engine_bulk_cfg_26.hpp"
#include "engine_bulk_cfg_27.hpp"
#include "engine_bulk_cfg_28.hpp"
#include "engine_bulk_cfg_29.hpp"
#include "engine_bulk_cfg_30.hpp"
#include "engine_bulk_cfg_31.hpp"
#include "frostbite_hot_path_callees_2.hpp"
#include "engine_ghidra_giant_0.hpp"
#include "frostbite_top_blockers.hpp"
#include "engine_bulk_callgraph_0.hpp"
#include "engine_bulk_callgraph_1.hpp"
#include "engine_bulk_callgraph_2.hpp"
#include "engine_bulk_callgraph_3.hpp"
#include "engine_bulk_callgraph_4.hpp"
#include "engine_bulk_callgraph_5.hpp"
#include "engine_bulk_callgraph_6.hpp"
#include "engine_bulk_callgraph_7.hpp"
#include "engine_bulk_callgraph_8.hpp"
#include "engine_bulk_callgraph_9.hpp"
#include "engine_bulk_callgraph_10.hpp"
#include "engine_bulk_callgraph_11.hpp"
#include "engine_bulk_callgraph_12.hpp"
#include "engine_bulk_callgraph_13.hpp"
#include "engine_bulk_callgraph_14.hpp"
#include "engine_bulk_callgraph_15.hpp"
#include "engine_bulk_callgraph_16.hpp"
#include "engine_bulk_callgraph_17.hpp"
#include "engine_bulk_callgraph_18.hpp"
#include "engine_bulk_callgraph_19.hpp"
#include "engine_bulk_callgraph_20.hpp"
#include "engine_bulk_callgraph_21.hpp"
#include "engine_bulk_callgraph_22.hpp"
#include "engine_bulk_callgraph_23.hpp"
#include "engine_bulk_callgraph_24.hpp"
#include "engine_bulk_callgraph_25.hpp"
#include "engine_bulk_callgraph_26.hpp"
#include "engine_bulk_callgraph_27.hpp"
#include "engine_bulk_callgraph_28.hpp"
#include "engine_bulk_callgraph_29.hpp"
#include "engine_bulk_callgraph_30.hpp"
#include "engine_bulk_callgraph_31.hpp"
#include "engine_bulk_callgraph_32.hpp"
#include "engine_bulk_callgraph_33.hpp"
#include "engine_bulk_callgraph_34.hpp"
#include "engine_bulk_callgraph_35.hpp"
#include "engine_bulk_callgraph_36.hpp"
#include "engine_bulk_callgraph_37.hpp"
#include "engine_bulk_callgraph_38.hpp"
#include "engine_bulk_callgraph_39.hpp"
#include "engine_bulk_callgraph_40.hpp"
#include "engine_bulk_callgraph_41.hpp"
#include "engine_bulk_callgraph_42.hpp"
#include "engine_bulk_callgraph_43.hpp"
#include "engine_bulk_callgraph_44.hpp"
#include "engine_bulk_callgraph_45.hpp"
#include "engine_bulk_callgraph_46.hpp"
#include "engine_bulk_callgraph_47.hpp"
#include "engine_bulk_callgraph_48.hpp"
#include "engine_bulk_callgraph_49.hpp"
#include "engine_bulk_callgraph_50.hpp"
#include "engine_bulk_callgraph_51.hpp"
#include "engine_bulk_callgraph_52.hpp"
#include "engine_bulk_callgraph_53.hpp"
#include "engine_bulk_callgraph_54.hpp"
#include "engine_bulk_callgraph_55.hpp"
#include "engine_bulk_callgraph_56.hpp"
#include "engine_bulk_callgraph_57.hpp"
#include "engine_bulk_callgraph_58.hpp"
#include "engine_bulk_callgraph_59.hpp"
#include "engine_bulk_callgraph_60.hpp"
#include "engine_bulk_callgraph_61.hpp"
#include "engine_bulk_callgraph_62.hpp"
#include "engine_bulk_callgraph_63.hpp"
#include "engine_bulk_callgraph_64.hpp"
#include "engine_bulk_callgraph_65.hpp"
#include "engine_bulk_callgraph_66.hpp"
#include "engine_bulk_callgraph_67.hpp"
#include "engine_bulk_callgraph_68.hpp"
#include "engine_bulk_callgraph_69.hpp"
#include "engine_bulk_callgraph_70.hpp"
#include "engine_bulk_callgraph_71.hpp"
#include "engine_bulk_callgraph_72.hpp"
#include "engine_bulk_callgraph_73.hpp"
#include "engine_bulk_callgraph_74.hpp"
#include "engine_bulk_callgraph_75.hpp"
#include "engine_bulk_callgraph_76.hpp"
#include "engine_bulk_callgraph_77.hpp"
#include "engine_bulk_callgraph_78.hpp"
#include "engine_bulk_callgraph_79.hpp"
#include "engine_bulk_callgraph_80.hpp"
#include "engine_bulk_callgraph_81.hpp"
#include "engine_bulk_callgraph_82.hpp"
#include "engine_bulk_callgraph_83.hpp"
#include "engine_bulk_callgraph_84.hpp"
#include "engine_bulk_callgraph_85.hpp"
#include "engine_bulk_callgraph_86.hpp"
#include "engine_bulk_callgraph_87.hpp"
#include "engine_bulk_callgraph_88.hpp"
#include "engine_bulk_callgraph_89.hpp"
#include "engine_bulk_callgraph_90.hpp"
#include "engine_bulk_callgraph_91.hpp"
#include "engine_bulk_callgraph_92.hpp"
#include "engine_bulk_callgraph_93.hpp"
#include "engine_bulk_callgraph_94.hpp"
#include "engine_bulk_callgraph_95.hpp"
#include "engine_bulk_callgraph_96.hpp"
#include "engine_bulk_callgraph_97.hpp"
#include "engine_bulk_callgraph_98.hpp"
#include "engine_bulk_callgraph_99.hpp"
#include "engine_bulk_callgraph_100.hpp"
#include "engine_bulk_callgraph_101.hpp"
#include "engine_bulk_callgraph_102.hpp"
#include "engine_bulk_callgraph_103.hpp"
#include "engine_bulk_callgraph_104.hpp"
#include "engine_bulk_callgraph_105.hpp"
#include "engine_bulk_callgraph_106.hpp"
#include "engine_bulk_callgraph_107.hpp"
#include "engine_bulk_callgraph_108.hpp"
#include "engine_bulk_callgraph_109.hpp"
#include "engine_bulk_callgraph_110.hpp"
#include "engine_bulk_callgraph_111.hpp"
#include "engine_bulk_callgraph_112.hpp"
#include "engine_bulk_callgraph_113.hpp"
#include "engine_bulk_callgraph_114.hpp"
#include "engine_bulk_callgraph_115.hpp"
#include "engine_bulk_callgraph_116.hpp"
#include "engine_bulk_callgraph_117.hpp"
#include "engine_bulk_callgraph_118.hpp"
#include "engine_bulk_callgraph_119.hpp"
#include "engine_bulk_callgraph_120.hpp"
#include "engine_bulk_callgraph_121.hpp"
#include "engine_bulk_callgraph_122.hpp"
#include "engine_bulk_callgraph_123.hpp"
#include "engine_bulk_callgraph_124.hpp"
#include "engine_bulk_callgraph_125.hpp"
#include "engine_bulk_callgraph_128.hpp"
#include "engine_bulk_callgraph_129.hpp"
#include "engine_bulk_callgraph_130.hpp"
#include "engine_bulk_callgraph_131.hpp"
#include "engine_bulk_callgraph_132.hpp"
#include "engine_bulk_callgraph_133.hpp"
#include "engine_bulk_callgraph_134.hpp"
#include "engine_bulk_callgraph_135.hpp"
#include "engine_bulk_callgraph_136.hpp"
#include "engine_bulk_callgraph_137.hpp"
#include "engine_bulk_callgraph_138.hpp"
#include "engine_bulk_callgraph_139.hpp"
#include "engine_bulk_callgraph_140.hpp"
#include "engine_bulk_callgraph_141.hpp"
#include "engine_bulk_callgraph_142.hpp"
#include "engine_bulk_callgraph_143.hpp"
#include "engine_bulk_callgraph_144.hpp"
#include "engine_bulk_callgraph_145.hpp"
#include "engine_bulk_callgraph_146.hpp"
#include "engine_ghidra_giant_1.hpp"

using namespace win2win::recovered;

namespace {

constexpr std::uint32_t kStillActiveCode = 0x103u;
constexpr std::uint32_t kTlsOutOfIndexesVal = 0xFFFFFFFFu;

struct Win64RuntimeState {
    CRITICAL_SECTION real_cs;
    bool cs_initialized = false;
    bool cs_deleted = false;
    int cs_init_calls = 0;
    int cs_delete_calls = 0;
    int cs_enter_calls = 0;
    int cs_leave_calls = 0;
    int cs_lock_depth = 0;
    bool cs_lock_balanced = true;

    int atexit_calls = 0;
    void (*last_atexit_fn)() = nullptr;

    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    int tls_free_successes = 0;
    std::uint32_t last_tls_freed = kTlsOutOfIndexesVal;

    int close_calls = 0;
    std::uint32_t closed_handles[128] = {};
};

Win64RuntimeState g_rt;

void bridge_initialize_cs(CriticalSection32* guest_cs) {
    ::InitializeCriticalSection(&g_rt.real_cs);
    g_rt.cs_initialized = true;
    g_rt.cs_deleted = false;
    ++g_rt.cs_init_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = -1;
        guest_cs->recursion_count = 0;
    }
}

void bridge_delete_cs(CriticalSection32* guest_cs) {
    ::DeleteCriticalSection(&g_rt.real_cs);
    g_rt.cs_deleted = true;
    ++g_rt.cs_delete_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = 0;
    }
}

void bridge_enter_cs(CriticalSection32* guest_cs) {
    ::EnterCriticalSection(&g_rt.real_cs);
    ++g_rt.cs_enter_calls;
    ++g_rt.cs_lock_depth;
    if (guest_cs != nullptr) {
        ++guest_cs->recursion_count;
    }
}

void bridge_leave_cs(CriticalSection32* guest_cs) {
    if (g_rt.cs_lock_depth <= 0) {
        g_rt.cs_lock_balanced = false;
    }
    --g_rt.cs_lock_depth;
    ++g_rt.cs_leave_calls;
    if (guest_cs != nullptr) {
        --guest_cs->recursion_count;
    }
    ::LeaveCriticalSection(&g_rt.real_cs);
}

int bridge_get_exit_code_thread(std::uint32_t handle, std::uint32_t* out_code) {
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

int bridge_close_handle(std::uint32_t handle) {
    if (g_rt.close_calls < 128) {
        g_rt.closed_handles[g_rt.close_calls] = handle;
    }
    ++g_rt.close_calls;
    return 1;
}

std::uint32_t bridge_tls_alloc() {
    ++g_rt.tls_alloc_calls;
    return static_cast<std::uint32_t>(::TlsAlloc());
}

int bridge_tls_free(std::uint32_t index) {
    ++g_rt.tls_free_calls;
    g_rt.last_tls_freed = index;
    const BOOL ok = ::TlsFree(static_cast<DWORD>(index));
    if (ok != 0) {
        ++g_rt.tls_free_successes;
    }
    return ok != 0 ? 1 : 0;
}

int bridge_register_atexit(void (*fn)()) {
    ++g_rt.atexit_calls;
    g_rt.last_atexit_fn = fn;
    return 0;
}

void dummy_cleanup_a() {}
void dummy_cleanup_b() {}
void dummy_cleanup_c() {}

bool approx_eq(float a, float b, float tol = 1e-5f) {
    return std::fabs(a - b) <= tol;
}

// ---------------------------------------------------------------------------
// Module 1: thread_handle_table
// ---------------------------------------------------------------------------

bool check_thread_handle_table() {
    StartupRuntimeOps ops{};
    ops.initialize_cs = &bridge_initialize_cs;
    ops.delete_cs = &bridge_delete_cs;
    ops.enter_cs = &bridge_enter_cs;
    ops.leave_cs = &bridge_leave_cs;
    ops.get_exit_code_thread = &bridge_get_exit_code_thread;
    ops.close_handle = &bridge_close_handle;
    ops.tls_alloc = &bridge_tls_alloc;
    ops.register_atexit = &bridge_register_atexit;

    ThreadHandleTable32 table{};
    std::memset(&table, 0, sizeof(table));

    recovered_init_thread_table(&table, &ops, &dummy_cleanup_a);
    if (!g_rt.cs_initialized || g_rt.cs_init_calls != 1 ||
        g_rt.atexit_calls != 1 || g_rt.last_atexit_fn != &dummy_cleanup_a) {
        return false;
    }

    table.handles[0] = 0x1001u;
    table.handles[1] = 0x1002u;
    table.handles[5] = 0x1003u;
    table.handles[12] = 0x1004u;
    table.handles[127] = 0x1005u;

    recovered_thread_table_close_all(&table, 0u, &ops);
    if (g_rt.close_calls != 3) {
        return false;
    }
    if (g_rt.closed_handles[0] != 0x1002u ||
        g_rt.closed_handles[1] != 0x1003u ||
        g_rt.closed_handles[2] != 0x1005u) {
        return false;
    }
    if (table.handles[0] != 0x1001u ||
        table.handles[1] != 0u ||
        table.handles[5] != 0u ||
        table.handles[12] != 0x1004u ||
        table.handles[127] != 0u) {
        return false;
    }
    if (g_rt.cs_enter_calls != 1 || g_rt.cs_leave_calls != 1 || g_rt.cs_lock_depth != 0) {
        return false;
    }

    recovered_thread_table_close_all(&table, 1u, &ops);
    if (g_rt.close_calls != 5) {
        return false;
    }
    if (g_rt.closed_handles[3] != 0x1001u ||
        g_rt.closed_handles[4] != 0x1004u) {
        return false;
    }
    for (std::size_t i = 0; i < ThreadHandleTable32::kSlotCount; ++i) {
        if (table.handles[i] != 0u) {
            return false;
        }
    }

    table.handles[42] = 0x1001u;
    recovered_cleanup_thread_table(&table, &ops);
    if (g_rt.close_calls != 6 || g_rt.closed_handles[5] != 0x1001u || table.handles[42] != 0u) {
        return false;
    }
    if (!g_rt.cs_deleted || g_rt.cs_delete_calls != 1 ||
        !g_rt.cs_lock_balanced || g_rt.cs_lock_depth != 0 ||
        g_rt.cs_enter_calls != 3 || g_rt.cs_leave_calls != 3) {
        return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// Module 1 + Module 5: TLS + atomic reset + sincos table + vtable reset
// ---------------------------------------------------------------------------

bool check_tls_and_atomic() {
    StartupRuntimeOps ops{};
    ops.tls_alloc = &bridge_tls_alloc;

    StartupSlots01405b80Ops slot_ops{};
    slot_ops.tls_free = &bridge_tls_free;
    slot_ops.register_atexit = &bridge_register_atexit;

    std::uint32_t tls_slot = kTlsOutOfIndexesVal;
    recovered_init_tls_slot(&tls_slot, &ops);
    if (tls_slot == kTlsOutOfIndexesVal || g_rt.tls_alloc_calls != 1) {
        return false;
    }

    const std::uint32_t first_slot = tls_slot;
    recovered_init_tls_slot(&tls_slot, &ops);
    if (tls_slot != first_slot || g_rt.tls_alloc_calls != 1) {
        return false;
    }

    void* sentinel = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x00007FF123456780ull));
    if (::TlsSetValue(static_cast<DWORD>(tls_slot), sentinel) == 0) {
        ::TlsFree(static_cast<DWORD>(tls_slot));
        return false;
    }
    if (::TlsGetValue(static_cast<DWORD>(tls_slot)) != sentinel) {
        ::TlsFree(static_cast<DWORD>(tls_slot));
        return false;
    }

    const int atexit_before = g_rt.atexit_calls;
    recovered_init_tls_free_atexit(&slot_ops, &dummy_cleanup_c);
    if (g_rt.atexit_calls != atexit_before + 1 || g_rt.last_atexit_fn != &dummy_cleanup_c) {
        ::TlsFree(static_cast<DWORD>(tls_slot));
        return false;
    }

    TlsCleanupState32 skip_state{};
    skip_state.tls_index = tls_slot;
    skip_state.skip_free = 1u;
    recovered_cleanup_tls_free(&skip_state, &slot_ops);
    if (g_rt.tls_free_calls != 0) {
        return false;
    }

    TlsCleanupState32 free_state{};
    free_state.tls_index = tls_slot;
    free_state.skip_free = 0u;
    recovered_cleanup_tls_free(&free_state, &slot_ops);
    if (g_rt.tls_free_calls != 1 || g_rt.tls_free_successes != 1 || g_rt.last_tls_freed != tls_slot) {
        return false;
    }

    volatile long atomic_flag = 0x12345678L;
    const std::uint32_t prev1 = recovered_init_atomic_reset(&atomic_flag);
    if (prev1 != 0x12345678u || atomic_flag != 0L) {
        return false;
    }
    const std::uint32_t prev2 = recovered_init_atomic_reset(&atomic_flag);
    if (prev2 != 0u || atomic_flag != 0L) {
        return false;
    }

    return true;
}

bool check_sincos_table() {
    SinCosTable91 table{};
    std::memset(&table, 0xCC, sizeof(table));

    SinCosTable91* ret = recovered_sincos_table_ctor(&table);
    if (ret != &table) {
        return false;
    }

    for (std::size_t deg = 0; deg < SinCosTable91::kEntryCount; ++deg) {
        const float s = table.entries[deg].sin_val;
        const float c = table.entries[deg].cos_val;
        if (!std::isfinite(s) || !std::isfinite(c)) {
            return false;
        }
        if (s < 0.0f || s > 1.0f || c < 0.0f || c > 1.0f) {
            return false;
        }
        const float norm2 = s * s + c * c;
        if (std::fabs(norm2 - 1.0f) > 1e-4f) {
            return false;
        }
        if (deg > 0) {
            if (s < table.entries[deg - 1].sin_val || c > table.entries[deg - 1].cos_val) {
                return false;
            }
        }
    }

    const float half = 0.5f;
    const float sqrt2_over_2 = 0.70710678f;
    const float sqrt3_over_2 = 0.86602540f;

    if (!approx_eq(table.entries[0].sin_val, 0.0f) ||
        !approx_eq(table.entries[0].cos_val, 1.0f) ||
        !approx_eq(table.entries[30].sin_val, half) ||
        !approx_eq(table.entries[30].cos_val, sqrt3_over_2) ||
        !approx_eq(table.entries[45].sin_val, sqrt2_over_2) ||
        !approx_eq(table.entries[45].cos_val, sqrt2_over_2) ||
        !approx_eq(table.entries[60].sin_val, sqrt3_over_2) ||
        !approx_eq(table.entries[60].cos_val, half) ||
        !approx_eq(table.entries[90].sin_val, 1.0f) ||
        !approx_eq(table.entries[90].cos_val, 0.0f)) {
        return false;
    }

    SinCosTable91 table2{};
    if (recovered_init_sincos_table(&table2) != &table2) {
        return false;
    }
    return std::memcmp(&table, &table2, sizeof(table)) == 0;
}

bool check_vtable_reset() {
    StartupSlots01405b80Ops ops{};
    ops.register_atexit = &bridge_register_atexit;

    const int before = g_rt.atexit_calls;
    recovered_init_vtable_reset_atexit(&ops, &dummy_cleanup_b);
    if (g_rt.atexit_calls != before + 1 || g_rt.last_atexit_fn != &dummy_cleanup_b) {
        return false;
    }

    std::uint32_t vtable_slot = 0xDEADBEEFu;
    recovered_cleanup_vtable_reset(&vtable_slot);
    return (vtable_slot == kResetVtablePointer && vtable_slot == 0x01409E74u);
}

// ---------------------------------------------------------------------------
// Module 2: startup_slots_01405b6c (SingleMgr32)
// ---------------------------------------------------------------------------

struct SingleMgrMock {
    char env_key[64] = {};
    char env_val[64] = {};
    bool env_set = false;
    int allocs = 0;
    int frees = 0;
    int cs_inits = 0;
    int cs_deletes = 0;
    int mutex_creates = 0;
    int mutex_releases = 0;
    int handle_closes = 0;
};

SingleMgrMock g_sm;

std::uint32_t sm_get_pid() { return 0x00004242u; }
std::uint32_t sm_create_mutex(void*, int, const char*) {
    ++g_sm.mutex_creates;
    return 0x7777u;
}
std::uint32_t sm_wait_single(std::uint32_t, std::uint32_t) { return 0u; }
std::uint32_t sm_get_env(const char* name, char* buf, std::uint32_t cap) {
    if (!g_sm.env_set || std::strcmp(name, g_sm.env_key) != 0) {
        return 0u;
    }
    const std::size_t len = std::strlen(g_sm.env_val);
    if (len + 1u > cap) {
        return 0u;
    }
    std::memcpy(buf, g_sm.env_val, len + 1u);
    return static_cast<std::uint32_t>(len);
}
int sm_set_env(const char* name, const char* val) {
    std::strncpy(g_sm.env_key, name, sizeof(g_sm.env_key) - 1u);
    std::strncpy(g_sm.env_val, val, sizeof(g_sm.env_val) - 1u);
    g_sm.env_set = true;
    return 1;
}
int sm_release_mutex(std::uint32_t) {
    ++g_sm.mutex_releases;
    return 1;
}
int sm_close_handle(std::uint32_t) {
    ++g_sm.handle_closes;
    return 1;
}
std::uint32_t sm_get_heap() { return 1u; }
void* sm_heap_alloc(std::uint32_t, std::uint32_t, std::size_t sz) {
    ++g_sm.allocs;
    return ::HeapAlloc(::GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
}
int sm_heap_free(std::uint32_t, std::uint32_t, void* ptr) {
    ++g_sm.frees;
    return ::HeapFree(::GetProcessHeap(), 0, ptr) != 0 ? 1 : 0;
}
int sm_init_cs_spin(CriticalSection32* cs, std::uint32_t spin) {
    ++g_sm.cs_inits;
    cs->spin_count = spin;
    return 1;
}
void sm_delete_cs(CriticalSection32* cs) {
    ++g_sm.cs_deletes;
    cs->spin_count = 0u;
}

bool check_single_mgr_01405b6c() {
    g_sm = SingleMgrMock{};
    SingleMgrRuntimeOps ops{};
    ops.get_current_process_id = &sm_get_pid;
    ops.sprintf_fn = &std::sprintf;
    ops.create_mutex_a = &sm_create_mutex;
    ops.wait_for_single_object = &sm_wait_single;
    ops.get_environment_variable_a = &sm_get_env;
    ops.strtoui64_fn = &::_strtoui64;
    ops.set_environment_variable_a = &sm_set_env;
    ops.release_mutex = &sm_release_mutex;
    ops.close_handle = &sm_close_handle;
    ops.get_process_heap = &sm_get_heap;
    ops.heap_alloc = &sm_heap_alloc;
    ops.init_cs_and_spin_count = &sm_init_cs_spin;
    ops.delete_cs = &sm_delete_cs;
    ops.heap_free = &sm_heap_free;
    ops.register_atexit = &bridge_register_atexit;

    SingleMgrModuleState32 state_a{};
    recovered_init_single_mgr_slot(&state_a, &ops, &dummy_cleanup_a);
    if (state_a.instance == nullptr || state_a.module_ref_count != 1L ||
        state_a.instance->ref_count != 1L || state_a.instance->lock.spin_count != 10u ||
        state_a.instance->list_next != state_a.instance ||
        state_a.instance->list_prev != state_a.instance ||
        g_sm.allocs != 1 || !g_sm.env_set) {
        return false;
    }

    // Second module acquires the same 64-bit pointer through the env hex string!
    SingleMgrModuleState32 state_b{};
    if (!recovered_single_mgr_acquire(&state_b, &ops)) {
        return false;
    }
    if (state_b.instance != state_a.instance || state_b.module_ref_count != 1L ||
        state_a.instance->ref_count != 2L || g_sm.allocs != 1) {
        return false;
    }

    recovered_cleanup_single_mgr_slot(&state_b, &ops);
    if (state_b.instance != nullptr || g_sm.frees != 0 || state_a.instance->ref_count != 1L) {
        return false;
    }

    recovered_cleanup_single_mgr_slot(&state_a, &ops);
    if (state_a.instance != nullptr || g_sm.frees != 1 ||
        g_sm.cs_inits != 1 || g_sm.cs_deletes != 1 ||
        g_sm.mutex_creates != 2 || g_sm.mutex_releases != 2 || g_sm.handle_closes != 2) {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Module 3: startup_slot_01405b70 (TimerCalibration)
// ---------------------------------------------------------------------------

struct TimerMock {
    std::uint64_t qpc = 1000000ULL;
    std::uint64_t tsc = 3000000000ULL;
    std::uint32_t priority_class = 0x20u;
    std::int32_t thread_priority = 0;
    int sleep_calls = 0;
};

TimerMock g_tm;

std::uint32_t tm_get_proc() { return 0xFFFFFFFFu; }
std::uint32_t tm_get_pclass(std::uint32_t) { return g_tm.priority_class; }
std::uint32_t tm_get_thread() { return 0xFFFFFFFEu; }
std::int32_t tm_get_tprio(std::uint32_t) { return g_tm.thread_priority; }
std::int32_t tm_set_pclass(std::uint32_t, std::uint32_t p) {
    g_tm.priority_class = p;
    return 1;
}
std::int32_t tm_set_tprio(std::uint32_t, std::int32_t p) {
    g_tm.thread_priority = p;
    return 1;
}
std::int32_t tm_qpc(std::uint64_t* out) {
    g_tm.qpc += 10ULL;
    *out = g_tm.qpc;
    return 1;
}
std::int32_t tm_qpf(std::uint64_t* out) {
    *out = 10000000ULL; // 10 MHz
    return 1;
}
std::uint32_t tm_sleep_ex(std::uint32_t ms, std::int32_t) {
    ++g_tm.sleep_calls;
    g_tm.qpc += static_cast<std::uint64_t>(ms) * 10000ULL;      // 10 MHz * ms
    g_tm.tsc += static_cast<std::uint64_t>(ms) * 3000000ULL;    // 3 GHz * ms
    return 0u;
}
std::uint64_t tm_rdtsc() {
    g_tm.tsc += 25ULL;
    return g_tm.tsc;
}

bool check_timer_calibration_01405b70() {
    g_tm = TimerMock{};
    TimerCalibrationOps ops{};
    ops.get_current_process = &tm_get_proc;
    ops.get_priority_class = &tm_get_pclass;
    ops.get_current_thread = &tm_get_thread;
    ops.get_thread_priority = &tm_get_tprio;
    ops.set_priority_class = &tm_set_pclass;
    ops.set_thread_priority = &tm_set_tprio;
    ops.query_performance_counter = &tm_qpc;
    ops.query_performance_frequency = &tm_qpf;
    ops.sleep_ex = &tm_sleep_ex;
    ops.read_tsc = &tm_rdtsc;

    TimerFrequencies32 freqs{1ULL, 1ULL};
    TimerCalibrationFactors32 factors{};
    recovered_init_timer_calibration(&freqs, &factors, &ops);

    if (freqs.qpc_frequency != 10000000ULL) {
        return false;
    }
    // ~3 GHz calibrated over >= 0.25s (5 x 50ms slices)
    if (freqs.cpu_frequency < 2900000000ULL || freqs.cpu_frequency > 3100000000ULL) {
        return false;
    }
    if (g_tm.sleep_calls != 5 || g_tm.priority_class != 0x20u || g_tm.thread_priority != 0) {
        return false;
    }
    if (factors.qpc_overhead != 10ULL || factors.cpu_overhead != 25ULL) {
        return false;
    }
    if (!approx_eq(factors.qpc_to_seconds, 1e-7f, 1e-9f) ||
        !approx_eq(factors.qpc_to_milliseconds, 1e-4f, 1e-6f) ||
        !approx_eq(factors.qpc_to_microseconds, 0.1f, 1e-4f) ||
        !approx_eq(factors.qpc_to_nanoseconds, 100.0f, 1e-2f)) {
        return false;
    }
    return std::isfinite(factors.cpu_to_seconds) && factors.cpu_to_seconds > 0.0f;
}

// ---------------------------------------------------------------------------
// Module 4: startup_slots_01405b74 (ATL modules + Vec4f32)
// ---------------------------------------------------------------------------

struct AtlMock {
    int cs_inits = 0;
    int cs_deletes = 0;
    int unregister_calls = 0;
    std::uint32_t last_atom = 0u;
    int free_calls = 0;
};

AtlMock g_atl;

void* atl_memset(void* dst, int v, std::size_t n) { return std::memset(dst, v, n); }
int atl_get_ver(OsVersionInfoA32* info) {
    info->platform_id = 2u; // VER_PLATFORM_WIN32_NT
    info->major_version = 10u;
    info->minor_version = 0u;
    return 1;
}
std::int32_t atl_cs_init(CriticalSection32* cs) {
    ++g_atl.cs_inits;
    cs->lock_count = -1;
    return 0;
}
void atl_cs_del(CriticalSection32* cs) {
    ++g_atl.cs_deletes;
    cs->lock_count = 0;
}
int atl_unreg(std::uint32_t atom, std::uint32_t) {
    ++g_atl.unregister_calls;
    g_atl.last_atom = atom;
    return 1;
}
void atl_free(void* p) {
    ++g_atl.free_calls;
    std::free(p);
}

bool check_atl_and_vec4_01405b74() {
    g_atl = AtlMock{};
    StartupSlots01405b74Ops ops{};
    ops.memset_fn = &atl_memset;
    ops.get_version_ex_a = &atl_get_ver;
    ops.atl_cs_init = &atl_cs_init;
    ops.delete_cs = &atl_cs_del;
    ops.unregister_class_a = &atl_unreg;
    ops.free_fn = &atl_free;
    ops.register_atexit = &bridge_register_atexit;
    ops.module_hinst = 0x00400000u;
    ops.guid_ver_ptr = 0x0147EEDCu;

    StartupSlots01405b74State st{};
    recovered_init_vec4_1e9_slot(&st.vec4_1e9);
    for (int i = 0; i < 4; ++i) {
        if (st.vec4_1e9.lanes[i] != 1000000000.0f) {
            return false;
        }
    }

    recovered_init_atl_base_module_slot(&st, &ops, &dummy_cleanup_a);
    recovered_init_atl_win_module_slot(&st, &ops, &dummy_cleanup_b);
    if (st.atl_init_failed != 0u ||
        st.atl_base_module.cb_size != 0x3Cu ||
        st.atl_base_module.is_nt5_or_win98 != 1u ||
        st.atl_base_module.atl_build_ver != 0x0800u ||
        st.atl_win_module.cb_size != 0x2Cu ||
        g_atl.cs_inits != 2) {
        return false;
    }

    // Attach 2 atoms to verify UnregisterClassA + free_fn during cleanup
    auto* atoms = static_cast<std::uint16_t*>(std::malloc(2u * sizeof(std::uint16_t)));
    atoms[0] = 0xC001u;
    atoms[1] = 0xC002u;
    st.atl_win_module.window_class_atoms.data = atoms;
    st.atl_win_module.window_class_atoms.size = 2;
    st.atl_win_module.window_class_atoms.alloc_size = 2;

    recovered_cleanup_atl_win_module_slot(&st, &ops);
    recovered_cleanup_atl_base_module_slot(&st, &ops);

    return (g_atl.unregister_calls == 2 && g_atl.last_atom == 0xC002u &&
            g_atl.free_calls == 1 && g_atl.cs_deletes == 2 &&
            st.atl_win_module.cb_size == 0u);
}

// ---------------------------------------------------------------------------
// Module 6: startup_slots_01405b8c (Allocator locks + HashTable + TLS2)
// ---------------------------------------------------------------------------

struct B8cMock {
    int destroy_calls = 0;
    int free_calls = 0;
    int tls_free_calls = 0;
    std::uint32_t last_tls = 0u;
};

B8cMock g_b8c;

int b8c_tls_free(std::uint32_t idx) {
    ++g_b8c.tls_free_calls;
    g_b8c.last_tls = idx;
    return 1;
}
void b8c_destroy_alloc(void*) { ++g_b8c.destroy_calls; }
void b8c_free_mem(void* p) {
    ++g_b8c.free_calls;
    std::free(p);
}

bool check_locks_and_hashtable_01405b8c() {
    g_b8c = B8cMock{};
    StartupSlots01405b8cOps ops{};
    ops.tls_free = &b8c_tls_free;
    ops.register_atexit = &bridge_register_atexit;
    ops.destroy_allocator = &b8c_destroy_alloc;
    ops.free_memory = &b8c_free_mem;

    AllocatorLocksState32 locks{};
    recovered_init_allocator_locks(&locks, &ops, &dummy_cleanup_a);
    recovered_cleanup_allocator_thunk(&locks, &ops);
    if (g_b8c.destroy_calls != 1) {
        return false;
    }

    std::uint32_t vt2 = 0x11111111u;
    recovered_init_vtable_reset2_atexit(&ops, &dummy_cleanup_b);
    recovered_cleanup_vtable_reset2(&vt2);
    if (vt2 != kResetVtable2Pointer || vt2 != 0x01409E50u) {
        return false;
    }

    Tls2CleanupState32 t2{42u, 1u, {0, 0, 0}};
    recovered_init_tls_free2_atexit(&ops, &dummy_cleanup_c);
    recovered_cleanup_tls_free2(&t2, &ops);
    if (g_b8c.tls_free_calls != 0) {
        return false;
    }
    t2.skip_free = 0u;
    recovered_cleanup_tls_free2(&t2, &ops);
    if (g_b8c.tls_free_calls != 1 || g_b8c.last_tls != 42u) {
        return false;
    }

    // Build a 2-bucket hashtable with 3 chained nodes
    auto** buckets = static_cast<HashTableNode32**>(std::calloc(2u, sizeof(HashTableNode32*)));
    auto* n0 = static_cast<HashTableNode32*>(std::calloc(1u, sizeof(HashTableNode32)));
    auto* n1 = static_cast<HashTableNode32*>(std::calloc(1u, sizeof(HashTableNode32)));
    auto* n2 = static_cast<HashTableNode32*>(std::calloc(1u, sizeof(HashTableNode32)));
    n0->next = n1;
    buckets[0] = n0;
    buckets[1] = n2;

    HashTableState32 ht{0u, buckets, 2u, 3u};
    recovered_init_hashtable_atexit(&ops, &dummy_cleanup_a);
    recovered_cleanup_hashtable(&ht, &ops);

    return (ht.element_count == 0u && g_b8c.free_calls == 4);
}

// ---------------------------------------------------------------------------
// Module 7: startup_slots_01405b9c (TypeReg + Tree + CS + TLS3 + ClassInfo)
// ---------------------------------------------------------------------------

struct B9cMock {
    int free_calls = 0;
    int cs_init_calls = 0;
    int cs_del_calls = 0;
    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    int base_ctor_calls = 0;
};

B9cMock g_b9c;

std::uint32_t b9c_tls_alloc() {
    ++g_b9c.tls_alloc_calls;
    return 99u;
}
int b9c_tls_free(std::uint32_t) {
    ++g_b9c.tls_free_calls;
    return 1;
}
void b9c_init_cs(void*) { ++g_b9c.cs_init_calls; }
int b9c_init_cs_spin(void*, std::uint32_t) {
    ++g_b9c.cs_init_calls;
    return 1;
}
void b9c_del_cs(void*) { ++g_b9c.cs_del_calls; }
void b9c_free_mem(void* p) {
    ++g_b9c.free_calls;
    std::free(p);
}
void b9c_type_info_base_ctor(ClassInfoNode32* node, void* info_ptr) {
    ++g_b9c.base_ctor_calls;
    node->info_ptr = info_ptr;
}

bool check_type_reg_and_classinfo_01405b9c() {
    g_b9c = B9cMock{};
    StartupSlots01405b9cOps ops{};
    ops.tls_alloc = &b9c_tls_alloc;
    ops.tls_free = &b9c_tls_free;
    ops.init_cs = &b9c_init_cs;
    ops.init_cs_spin = &b9c_init_cs_spin;
    ops.delete_cs = &b9c_del_cs;
    ops.register_atexit = &bridge_register_atexit;
    ops.free_memory = &b9c_free_mem;
    ops.type_info_base_ctor = &b9c_type_info_base_ctor;

    std::uint32_t reg_sum = 0xDEADBEEFu;
    recovered_init_type_registration_sum(&reg_sum);
    if (reg_sum != 0u) {
        return false;
    }

    // 3-node tree with 2 payloads -> 5 frees
    auto* root = static_cast<TreeNode32*>(std::calloc(1u, sizeof(TreeNode32)));
    auto* left = static_cast<TreeNode32*>(std::calloc(1u, sizeof(TreeNode32)));
    auto* right = static_cast<TreeNode32*>(std::calloc(1u, sizeof(TreeNode32)));
    root->left = left;
    root->right = right;
    root->payload = std::malloc(16u);
    right->payload = std::malloc(16u);
    TreeContainer32 tree{0u, 0u, 0u, root};
    recovered_init_tree_atexit(&ops, &dummy_cleanup_a);
    recovered_cleanup_tree(&tree, &ops);
    if (g_b9c.free_calls != 5) {
        return false;
    }

    CriticalSectionStorage32 cs1{};
    CriticalSectionStorage32 cs2{};
    recovered_init_resource_handle_cs(&cs1, &ops, &dummy_cleanup_a);
    recovered_init_database_cs(&cs2, &ops, &dummy_cleanup_b);
    recovered_cleanup_resource_handle_cs(&cs1, &ops);
    recovered_cleanup_database_cs(&cs2, &ops);
    if (g_b9c.cs_init_calls != 2 || g_b9c.cs_del_calls != 2) {
        return false;
    }

    Tls3CleanupState32 tls3{};
    recovered_init_tls_slot3(&tls3, &ops, &dummy_cleanup_c);
    recovered_cleanup_tls_slot3(&tls3, &ops);
    if (tls3.tls_index != 99u || g_b9c.tls_alloc_calls != 1 || g_b9c.tls_free_calls != 1) {
        return false;
    }

    // ClassInfo parent + child registration and unlink
    ClassInfoNode32 parent_node{};
    ClassInfoNode32 child_node{};
    std::uint8_t init_flag = 0u;
    ClassInfoNode32* list_head = nullptr;
    int info_a = 1;
    int info_b = 2;

    recovered_init_class_info_node(&parent_node, &info_a, &init_flag, &list_head, &ops, &dummy_cleanup_a);
    recovered_class_info_ctor(&child_node, &info_b, &parent_node, 11u, 22u, &init_flag, &list_head, &ops);
    if (init_flag != 1u || list_head != &child_node ||
        child_node.next_registered != &parent_node ||
        parent_node.first_child != &child_node ||
        parent_node.vtable != kClassInfoVtable ||
        child_node.vtable != kClassInfoVtable) {
        return false;
    }

    recovered_cleanup_class_info_node(&child_node, &list_head);
    if (list_head != &parent_node || child_node.vtable != kTypeInfoBaseDtorVtable) {
        return false;
    }
    recovered_cleanup_class_info_node(&parent_node, &list_head);
    return (list_head == nullptr && parent_node.vtable == kTypeInfoBaseDtorVtable &&
            g_b9c.base_ctor_calls == 2);
}

// ---------------------------------------------------------------------------
// Module 8: startup_slots_01405bb4 (PodCopies + StreamObject + StringVector)
// ---------------------------------------------------------------------------

struct Bb4Mock {
    int free_calls = 0;
    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    int table_init_entries = 0;
};

Bb4Mock g_bb4;

std::uint32_t bb4_tls_alloc() {
    ++g_bb4.tls_alloc_calls;
    return 77u;
}
int bb4_tls_free(std::uint32_t) {
    ++g_bb4.tls_free_calls;
    return 1;
}
void bb4_free_mem(void* p) {
    ++g_bb4.free_calls;
    std::free(p);
}
void bb4_stream_init_entry(StreamSubObj32*, std::uint32_t, std::uint32_t) {
    ++g_bb4.table_init_entries;
}

bool check_pod_copies_and_stream_01405bb4() {
    g_bb4 = Bb4Mock{};
    StartupSlots01405bb4Ops ops{};
    ops.tls_alloc = &bb4_tls_alloc;
    ops.tls_free = &bb4_tls_free;
    ops.register_atexit = &bridge_register_atexit;
    ops.free_memory = &bb4_free_mem;
    ops.stream_init_table_entry = &bb4_stream_init_entry;

    // 1. POD copies
    PodCopiesState32 pod{};
    pod.src_a_lo = 0x11223344u;
    pod.src_a_hi = 0x55667788u;
    pod.src_flag = 1u;
    pod.src_b_lo = 0xAABBCCDDu;
    pod.src_b_hi = 0xEEFF0011u;
    recovered_init_pod_copies_0154c840(&pod);
    if (pod.dst_a0_lo != pod.src_a_lo || pod.dst_a0_hi != pod.src_a_hi || pod.dst_a0_flag != 1u ||
        pod.dst_a1_lo != pod.src_a_lo || pod.dst_a1_hi != pod.src_a_hi || pod.dst_a1_flag != 1u ||
        pod.dst_b0_lo != pod.src_b_lo || pod.dst_b0_hi != pod.src_b_hi ||
        pod.dst_b1_lo != pod.src_b_lo || pod.dst_b1_hi != pod.src_b_hi ||
        pod.dst_b2_lo != pod.src_b_lo || pod.dst_b2_hi != pod.src_b_hi) {
        return false;
    }

    // 2. Flag + buffer free + string vector + TLS4
    std::uint8_t flag = 0xFFu;
    recovered_init_flag_0154c430(&flag);
    if (flag != 0u) {
        return false;
    }

    void* tmp_buf = std::malloc(32u);
    recovered_init_buffer_free_atexit(&ops, &dummy_cleanup_a);
    recovered_cleanup_buffer_free(tmp_buf, &ops);

    auto* slices = static_cast<StringSlice32*>(std::calloc(2u, sizeof(StringSlice32)));
    char* s0 = static_cast<char*>(std::malloc(16u));
    slices[0].begin = s0;
    slices[0].end = s0 + 5;
    slices[0].capacity = s0 + 16;
    slices[1].begin = nullptr;
    slices[1].end = nullptr;
    slices[1].capacity = nullptr;
    StringVectorState32 svec{slices, slices + 2};
    recovered_init_string_vector_atexit(&ops, &dummy_cleanup_b);
    recovered_cleanup_string_vector(&svec, &ops);
    if (g_bb4.free_calls != 3) {
        return false;
    }

    Tls4CleanupState32 tls4{};
    recovered_init_tls_slot4(&tls4, &ops, &dummy_cleanup_c);
    recovered_cleanup_tls_slot4(&tls4, &ops);
    if (tls4.tls_index != 77u || g_bb4.tls_alloc_calls != 1 || g_bb4.tls_free_calls != 1) {
        return false;
    }

    // 3. Obj0154c5c0 + Obj0154c5e0
    Obj0154c5c0State32 o_c0{};
    o_c0.flag_1c = 1u;
    recovered_init_obj_0154c5c0(&o_c0, &ops, &dummy_cleanup_a);
    if (o_c0.vtable != kObj0154c5c0Vtable || o_c0.flag_1c != 0u) {
        return false;
    }
    recovered_cleanup_obj_0154c5c0(&o_c0);

    Obj0154c5e0State32 o_e0{};
    o_e0.flags_1c = 0xFFu;
    recovered_init_obj_0154c5e0(&o_e0, &ops, &dummy_cleanup_b);
    if (o_e0.vtable != kObj0154c5e0Vtable || o_e0.flags_1c != 0xFCu) {
        return false;
    }
    recovered_cleanup_obj_0154c5e0(&o_e0);

    // 4. StreamObject32 ctor + dtor
    StreamObject32 sobj{};
    const float def_vec[3] = {1.5f, -2.25f, 3.75f};
    std::uint8_t tbl_flag = 1u;
    recovered_init_stream_obj_0154c4f0(&sobj, def_vec, &tbl_flag, &ops, &dummy_cleanup_c);
    if (tbl_flag != 0u || g_bb4.table_init_entries != 30 ||
        sobj.sub_a.vtable != kStreamObjVtableA ||
        sobj.sub_b.vtable != kStreamObjVtableB ||
        sobj.sub_a.buf_a != sobj.sub_a.inline_a ||
        sobj.sub_b.buf_b != sobj.sub_b.inline_b ||
        sobj.table_ptr != kStreamTablePtr || sobj.table_count != 7u ||
        sobj.pair_ptr != kStreamTablePtr || sobj.pair_count != 7u ||
        sobj.vec_dst[0] != 1.5f || sobj.vec_dst[1] != -2.25f || sobj.vec_dst[2] != 3.75f) {
        return false;
    }
    recovered_cleanup_stream_obj_0154c4f0(&sobj, &ops);
    return (g_bb4.free_calls == 3);
}

// ---------------------------------------------------------------------------
// Module 9: startup_bulk_auto (52-slot bulk-recovered BFBC2 startup profile)
// ---------------------------------------------------------------------------

struct BulkAutoMock {
    int tls_alloc_calls = 0;
    int tls_free_calls = 0;
    std::uint32_t next_tls = 123u;
    std::uint32_t last_tls_freed = 0xFFFFFFFFu;
};

BulkAutoMock g_bulk;

std::uint32_t bulk_tls_alloc() {
    ++g_bulk.tls_alloc_calls;
    return g_bulk.next_tls++;
}

int bulk_tls_free(std::uint32_t idx) {
    ++g_bulk.tls_free_calls;
    g_bulk.last_tls_freed = idx;
    return 1;
}

bool check_startup_bulk_auto() {
    g_bulk = BulkAutoMock{};
    BulkAutoOps ops{};
    ops.tls_alloc = &bulk_tls_alloc;
    ops.tls_free = &bulk_tls_free;
    ops.register_atexit = &bridge_register_atexit;

    // 1. atexit_only + noop cleanup
    const int atexit_before = g_rt.atexit_calls;
    recovered_init_atexit_only_0136ef70(&ops, &recovered_cleanup_noop_01381030);
    recovered_cleanup_noop_01381030();
    if (g_rt.atexit_calls != atexit_before + 1 ||
        g_rt.last_atexit_fn != &recovered_cleanup_noop_01381030) {
        return false;
    }
    recovered_init_atexit_only_0137e830(&ops, &recovered_cleanup_noop_01384cf0);
    recovered_cleanup_noop_01384cf0();
    if (g_rt.atexit_calls != atexit_before + 2 ||
        g_rt.last_atexit_fn != &recovered_cleanup_noop_01384cf0) {
        return false;
    }

    // 2. flag_zero
    std::uint8_t flag_a = 0xAAu;
    std::uint8_t flag_b = 0x55u;
    recovered_init_flag_zero_013700d0(&flag_a);
    recovered_init_flag_zero_01373de0(&flag_b);
    if (flag_a != 0u || flag_b != 0u) {
        return false;
    }

    // 3. pod_copy_dword
    const std::uint32_t src_a = 0xCAFEBABEu;
    const std::uint32_t src_b = 0x13579BDFu;
    std::uint32_t dst_a = 0u;
    std::uint32_t dst_b = 0u;
    recovered_init_pod_copy_dword_01376b40(&src_a, &dst_a);
    recovered_init_pod_copy_dword_0137c090(&src_b, &dst_b);
    if (dst_a != src_a || dst_b != src_b) {
        return false;
    }

    // 4. tls_alloc_atexit (guarded skip_free variant + unguarded variant)
    std::uint32_t slot_a = 0xFFFFFFFFu;
    std::uint8_t skip_a = 0xFFu;
    recovered_init_tls_alloc_atexit_013700e0(&slot_a, &skip_a, &ops, &dummy_cleanup_a);
    if (slot_a != 123u || skip_a != 0u || g_bulk.tls_alloc_calls != 1 ||
        g_rt.last_atexit_fn != &dummy_cleanup_a) {
        return false;
    }
    skip_a = 1u;
    recovered_cleanup_tls_01381b30(&slot_a, &skip_a, &ops);
    if (g_bulk.tls_free_calls != 0) {
        return false;
    }
    skip_a = 0u;
    recovered_cleanup_tls_01381b30(&slot_a, &skip_a, &ops);
    if (g_bulk.tls_free_calls != 1 || g_bulk.last_tls_freed != 123u) {
        return false;
    }

    std::uint32_t slot_b = 0xFFFFFFFFu;
    recovered_init_tls_alloc_atexit_01376970(&slot_b, &ops, &dummy_cleanup_b);
    recovered_cleanup_tls_01383e90(&slot_b, &ops);
    return (slot_b == 124u && g_bulk.tls_alloc_calls == 2 &&
            g_bulk.tls_free_calls == 2 && g_bulk.last_tls_freed == 124u);
}

// ---------------------------------------------------------------------------
// Module 10: startup_bulk_cs (29-slot bulk CS initializers, real Win64 CS)
// ---------------------------------------------------------------------------

struct BulkCsSlot {
    void* guest_ptr = nullptr;
    CRITICAL_SECTION real_cs{};
    bool active = false;
    std::uint32_t spin_count = 0u;
};

struct BulkCsMock {
    static constexpr int kMaxSlots = 8;
    BulkCsSlot slots[kMaxSlots] = {};
    int init_calls = 0;
    int init_spin_calls = 0;
    std::uint32_t last_spin = 0u;
    int delete_calls = 0;
    int free_calls = 0;
    std::uint32_t last_freed = 0u;
    bool lock_verified = true;
};

BulkCsMock g_bulk_cs;

BulkCsSlot* bulk_cs_alloc_slot(void* cs) {
    for (int i = 0; i < BulkCsMock::kMaxSlots; ++i) {
        if (!g_bulk_cs.slots[i].active) {
            g_bulk_cs.slots[i].guest_ptr = cs;
            return &g_bulk_cs.slots[i];
        }
    }
    return nullptr;
}

BulkCsSlot* bulk_cs_find_slot(void* cs) {
    for (int i = 0; i < BulkCsMock::kMaxSlots; ++i) {
        if (g_bulk_cs.slots[i].active && g_bulk_cs.slots[i].guest_ptr == cs) {
            return &g_bulk_cs.slots[i];
        }
    }
    return nullptr;
}

void bulk_cs_init(void* cs) {
    BulkCsSlot* slot = bulk_cs_alloc_slot(cs);
    if (slot == nullptr) {
        g_bulk_cs.lock_verified = false;
        return;
    }
    ::InitializeCriticalSection(&slot->real_cs);
    ::EnterCriticalSection(&slot->real_cs);
    ::LeaveCriticalSection(&slot->real_cs);
    slot->active = true;
    slot->spin_count = 0u;
    ++g_bulk_cs.init_calls;
}

int bulk_cs_init_spin(void* cs, std::uint32_t spin_count) {
    BulkCsSlot* slot = bulk_cs_alloc_slot(cs);
    if (slot == nullptr) {
        g_bulk_cs.lock_verified = false;
        return 0;
    }
    const BOOL ok = ::InitializeCriticalSectionAndSpinCount(
        &slot->real_cs, static_cast<DWORD>(spin_count));
    if (ok == 0) {
        g_bulk_cs.lock_verified = false;
        return 0;
    }
    ::EnterCriticalSection(&slot->real_cs);
    ::LeaveCriticalSection(&slot->real_cs);
    slot->active = true;
    slot->spin_count = spin_count;
    g_bulk_cs.last_spin = spin_count;
    ++g_bulk_cs.init_spin_calls;
    return 1;
}

void bulk_cs_delete(void* cs) {
    BulkCsSlot* slot = bulk_cs_find_slot(cs);
    if (slot == nullptr) {
        g_bulk_cs.lock_verified = false;
        return;
    }
    ::DeleteCriticalSection(&slot->real_cs);
    slot->active = false;
    slot->guest_ptr = nullptr;
    ++g_bulk_cs.delete_calls;
}

void bulk_cs_free(std::uint32_t ptr_val) {
    ++g_bulk_cs.free_calls;
    g_bulk_cs.last_freed = ptr_val;
}

bool check_startup_bulk_cs() {
    g_bulk_cs = BulkCsMock{};
    StartupBulkCsOps ops{};
    ops.init_cs = &bulk_cs_init;
    ops.init_cs_spin = &bulk_cs_init_spin;
    ops.delete_cs = &bulk_cs_delete;
    ops.register_atexit = &bridge_register_atexit;
    ops.free_memory = &bulk_cs_free;

    // 1. Zero-spin cs_init_atexit + simple_delete
    StartupBulkCsCriticalSectionStorage32 cs_zero{};
    const int atexit_before = g_rt.atexit_calls;
    recovered_init_cs_init_atexit_0136f0d0(&cs_zero, &ops, &dummy_cleanup_a);
    if (g_bulk_cs.init_calls != 1 || g_bulk_cs.init_spin_calls != 0 ||
        g_rt.atexit_calls != atexit_before + 1 || g_rt.last_atexit_fn != &dummy_cleanup_a) {
        return false;
    }
    recovered_cleanup_cs_013811a0(&cs_zero, &ops);
    if (g_bulk_cs.delete_calls != 1) {
        return false;
    }

    // 2. Non-zero spin (4000u) cs_init_atexit + simple_delete
    StartupBulkCsCriticalSectionStorage32 cs_spin{};
    recovered_init_cs_init_atexit_01376530(&cs_spin, &ops, &dummy_cleanup_b);
    if (g_bulk_cs.init_spin_calls != 1 || g_bulk_cs.last_spin != 4000u ||
        g_rt.atexit_calls != atexit_before + 2 || g_rt.last_atexit_fn != &dummy_cleanup_b) {
        return false;
    }
    recovered_cleanup_cs_01383ce0(&cs_spin, &ops);
    if (g_bulk_cs.delete_calls != 2) {
        return false;
    }

    // 3. delete_and_free_if_ne cleanup path (equal -> skip, zero -> skip, unequal -> free)
    StartupBulkCsCriticalSectionStorage32 cs_free_eq{};
    const std::uint32_t cmp_val = 0x01550000u;
    std::uint32_t ptr_eq = cmp_val;
    recovered_init_cs_init_atexit_01372890(&cs_free_eq, &ops, &dummy_cleanup_c);
    recovered_cleanup_cs_01382a50(&cs_free_eq, &ptr_eq, &cmp_val, &ops);
    if (g_bulk_cs.delete_calls != 3 || g_bulk_cs.free_calls != 0) {
        return false;
    }

    StartupBulkCsCriticalSectionStorage32 cs_free_zero{};
    std::uint32_t ptr_zero = 0u;
    recovered_init_cs_init_atexit_01372890(&cs_free_zero, &ops, &dummy_cleanup_c);
    recovered_cleanup_cs_01382a50(&cs_free_zero, &ptr_zero, &cmp_val, &ops);
    if (g_bulk_cs.delete_calls != 4 || g_bulk_cs.free_calls != 0) {
        return false;
    }

    StartupBulkCsCriticalSectionStorage32 cs_free_ne{};
    std::uint32_t ptr_ne = 0x12345678u;
    recovered_init_cs_init_atexit_01372890(&cs_free_ne, &ops, &dummy_cleanup_c);
    recovered_cleanup_cs_01382a50(&cs_free_ne, &ptr_ne, &cmp_val, &ops);
    if (g_bulk_cs.delete_calls != 5 || g_bulk_cs.free_calls != 1 ||
        g_bulk_cs.last_freed != 0x12345678u) {
        return false;
    }

    for (int i = 0; i < BulkCsMock::kMaxSlots; ++i) {
        if (g_bulk_cs.slots[i].active) {
            return false;
        }
    }
    return g_bulk_cs.lock_verified && g_bulk_cs.init_calls == 4 && g_bulk_cs.init_spin_calls == 1;
}

// ---------------------------------------------------------------------------
// Module 11: startup_bulk_typeinfo (300-slot bulk TypeInfo 12arg_static)
// ---------------------------------------------------------------------------

bool check_typeinfo_words(
    const StartupBulkTypeinfoTypeInfoStatic12Storage32& obj,
    const std::uint32_t expected[12]) {
    for (int i = 0; i < 12; ++i) {
        if (obj.words[i] != expected[i]) {
            return false;
        }
    }
    return true;
}

bool check_startup_bulk_typeinfo() {
    StartupBulkTypeinfoTypeInfoStatic12Storage32 obj{};

    // 1. First recovered initializer (01375b50)
    std::memset(&obj, 0xCC, sizeof(obj));
    recovered_init_typeinfo_register_01375b50(&obj);
    const std::uint32_t exp_01375b50[12] = {
        0x01454e2cu, 0x00000000u, 0x00000008u, 0x00000000u,
        0x00000000u, 0x00000000u, 0x014542d4u, 0x00000002u,
        0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    };
    if (!check_typeinfo_words(obj, exp_01375b50)) {
        return false;
    }

    // 2. Non-zero a5/a6 initializer (01376a80)
    std::memset(&obj, 0xCC, sizeof(obj));
    recovered_init_typeinfo_register_01376a80(&obj);
    const std::uint32_t exp_01376a80[12] = {
        0x01480290u, 0x00000000u, 0x00000008u, 0x00000000u,
        0x01480220u, 0x00000002u, 0x01480248u, 0x00000003u,
        0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    };
    if (!check_typeinfo_words(obj, exp_01376a80)) {
        return false;
    }

    // 3. Multi-field initializer (01376b50)
    std::memset(&obj, 0xCC, sizeof(obj));
    recovered_init_typeinfo_register_01376b50(&obj);
    const std::uint32_t exp_01376b50[12] = {
        0x01480570u, 0x00000000u, 0x00000024u, 0x00000000u,
        0x0148051cu, 0x00000001u, 0x01516c20u, 0x00000009u,
        0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    };
    if (!check_typeinfo_words(obj, exp_01376b50)) {
        return false;
    }

    // 4. Last (300th) recovered initializer (0137b7a0)
    std::memset(&obj, 0xCC, sizeof(obj));
    recovered_init_typeinfo_register_0137b7a0(&obj);
    const std::uint32_t exp_0137b7a0[12] = {
        0x01492c8cu, 0x00000000u, 0x0000000cu, 0x00000000u,
        0x00000000u, 0x00000000u, 0x015199bcu, 0x00000002u,
        0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    };
    return check_typeinfo_words(obj, exp_0137b7a0);
}

// ---------------------------------------------------------------------------
// Module 12: havok_mopp_assembler (Havok hkpMoppDefaultAssembler RTTI class)
// ---------------------------------------------------------------------------

struct HavokMoppMock {
    int tls_get_calls = 0;
    int dealloc_calls = 0;
    std::uint32_t last_mgr_va = 0u;
    HkpMoppDefaultAssembler32* last_obj = nullptr;
    std::uint32_t last_num_bytes = 0u;
    std::uint32_t last_mem_class = 0u;
};

HavokMoppMock g_mopp;

std::uint32_t mopp_tls_get_value(std::uint32_t idx) {
    ++g_mopp.tls_get_calls;
    void* val = ::TlsGetValue(static_cast<DWORD>(idx));
    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(val));
}

void mopp_deallocate_chunk(
    std::uint32_t memory_mgr_va,
    HkpMoppDefaultAssembler32* obj,
    std::uint32_t num_bytes,
    std::uint32_t mem_class) {
    ++g_mopp.dealloc_calls;
    g_mopp.last_mgr_va = memory_mgr_va;
    g_mopp.last_obj = obj;
    g_mopp.last_num_bytes = num_bytes;
    g_mopp.last_mem_class = mem_class;
}

bool check_havok_mopp_assembler() {
    g_mopp = HavokMoppMock{};

    HkpMoppDefaultAssembler32 asm_obj{};
    std::memset(&asm_obj, 0, sizeof(asm_obj));
    asm_obj.vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj.mem_size_and_flags = 0x0064u;
    asm_obj.reference_count = 1u;

    // 1. getNumSplitDirections + getSplitDirections
    if (recovered_mopp_default_assembler_get_num_splits(&asm_obj) != 13u ||
        recovered_mopp_default_assembler_get_split_dirs_va(&asm_obj) != 0x0187E3B0u) {
        return false;
    }

    // 2. calcCodeInfo: X-dominant, Y-dominant, and Z-dominant MOPP quantization
    constexpr double kQuantRange = 254.0;
    constexpr double kScaleMult = 65536.0;

    // X-dominant (dx=100, dy=10, dz=20)
    MoppNodeBounds32 bx{0u, 0u, 0u, -10.0f, 90.0f, 2.0f, 12.0f, -5.0f, 15.0f};
    MoppCodeInfo32 out_x{};
    recovered_mopp_default_assembler_calc_code_info(&asm_obj, &bx, &out_x);
    const float exp_scale_x = static_cast<float>((kQuantRange / 100.0) * kScaleMult);
    if (out_x.offset[0] != -10.0f || out_x.offset[1] != 2.0f ||
        out_x.offset[2] != -5.0f || !approx_eq(out_x.offset[3], exp_scale_x, 1e-2f)) {
        return false;
    }

    // Y-dominant (dx=5, dy=80, dz=10)
    MoppNodeBounds32 by{0u, 0u, 0u, 1.0f, 6.0f, -20.0f, 60.0f, 3.0f, 13.0f};
    MoppCodeInfo32 out_y{};
    recovered_mopp_default_assembler_calc_code_info(&asm_obj, &by, &out_y);
    const float exp_scale_y = static_cast<float>((kQuantRange / 80.0) * kScaleMult);
    if (out_y.offset[0] != 1.0f || out_y.offset[1] != -20.0f ||
        out_y.offset[2] != 3.0f || !approx_eq(out_y.offset[3], exp_scale_y, 1e-2f)) {
        return false;
    }

    // Z-dominant (dx=2, dy=3, dz=250)
    MoppNodeBounds32 bz{0u, 0u, 0u, 0.5f, 2.5f, 1.5f, 4.5f, -50.0f, 200.0f};
    MoppCodeInfo32 out_z{};
    recovered_mopp_default_assembler_calc_code_info(&asm_obj, &bz, &out_z);
    const float exp_scale_z = static_cast<float>((kQuantRange / 250.0) * kScaleMult);
    if (out_z.offset[0] != 0.5f || out_z.offset[1] != 1.5f ||
        out_z.offset[2] != -50.0f || !approx_eq(out_z.offset[3], exp_scale_z, 1e-2f)) {
        return false;
    }

    // 3. Non-deleting dtor (flags=0)
    HavokMoppRuntimeOps ops{};
    ops.tls_get_value = &mopp_tls_get_value;
    ops.deallocate_chunk = &mopp_deallocate_chunk;

    asm_obj.vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    HkpMoppDefaultAssembler32* ret0 =
        recovered_mopp_default_assembler_scalar_dtor(&asm_obj, 0u, 0u, &ops);
    if (ret0 != &asm_obj || asm_obj.vtable_va != kHkBaseObjectVtableVa ||
        g_mopp.tls_get_calls != 0 || g_mopp.dealloc_calls != 0) {
        return false;
    }

    // 4. Deleting dtor (flags=1) with real Win64 TlsAlloc/TlsSetValue/TlsGetValue/TlsFree
    const DWORD tls_slot = ::TlsAlloc();
    if (tls_slot == TLS_OUT_OF_INDEXES) {
        return false;
    }
    constexpr std::uint32_t kSentinelMgrVa = 0x01A2B3C4u;
    if (::TlsSetValue(tls_slot, reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(kSentinelMgrVa))) == 0) {
        ::TlsFree(tls_slot);
        return false;
    }

    asm_obj.vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj.mem_size_and_flags = 0x0064u;
    HkpMoppDefaultAssembler32* ret1 = recovered_mopp_default_assembler_scalar_dtor(
        &asm_obj, 1u, static_cast<std::uint32_t>(tls_slot), &ops);
    const BOOL tls_freed = ::TlsFree(tls_slot);

    return (tls_freed != 0 &&
            ret1 == &asm_obj &&
            asm_obj.vtable_va == kHkBaseObjectVtableVa &&
            g_mopp.tls_get_calls == 1 &&
            g_mopp.dealloc_calls == 1 &&
            g_mopp.last_mgr_va == kSentinelMgrVa &&
            g_mopp.last_obj == &asm_obj &&
            g_mopp.last_num_bytes == 0x0064u &&
            g_mopp.last_mem_class == kHkMemoryClassCdinfo);
}

// ---------------------------------------------------------------------------
// Modules 13-16: startup_bulk_typeinfo_4arg_{0,1,2,3} (4arg_atexit ClassInfo)
// ---------------------------------------------------------------------------

template <typename NodeT>
struct Ti4ShardCounters {
    int base_ctor_calls = 0;
};

Ti4ShardCounters<StartupBulkTypeinfo4arg0ClassInfoNode32> g_ti4_0;
Ti4ShardCounters<StartupBulkTypeinfo4arg1ClassInfoNode32> g_ti4_1;
Ti4ShardCounters<StartupBulkTypeinfo4arg2ClassInfoNode32> g_ti4_2;
Ti4ShardCounters<StartupBulkTypeinfo4arg3ClassInfoNode32> g_ti4_3;

void ti4_0_base_ctor(StartupBulkTypeinfo4arg0ClassInfoNode32* node, std::uint32_t info_ptr) {
    ++g_ti4_0.base_ctor_calls;
    node->info_ptr = info_ptr;
}
void ti4_1_base_ctor(StartupBulkTypeinfo4arg1ClassInfoNode32* node, std::uint32_t info_ptr) {
    ++g_ti4_1.base_ctor_calls;
    node->info_ptr = info_ptr;
}
void ti4_2_base_ctor(StartupBulkTypeinfo4arg2ClassInfoNode32* node, std::uint32_t info_ptr) {
    ++g_ti4_2.base_ctor_calls;
    node->info_ptr = info_ptr;
}
void ti4_3_base_ctor(StartupBulkTypeinfo4arg3ClassInfoNode32* node, std::uint32_t info_ptr) {
    ++g_ti4_3.base_ctor_calls;
    node->info_ptr = info_ptr;
}

template <typename NodeT, typename OpsT, typename InitFnA, typename CleanupFnA,
          typename InitFnB, typename CleanupFnB>
bool exercise_ti4_shard(
    const OpsT& ops,
    int& base_ctor_calls,
    InitFnA init_a,
    CleanupFnA cleanup_a,
    InitFnB init_b,
    CleanupFnB cleanup_b) {
    constexpr std::uint32_t kDtorVtable = 0x0140c5f4u;
    base_ctor_calls = 0;

    NodeT node_a{};
    NodeT node_b{};
    std::uint8_t init_flag = 0u;
    NodeT* list_head = nullptr;

    const int atexit_before = g_rt.atexit_calls;
    init_a(&node_a, &node_a, &init_flag, &list_head, &ops, &dummy_cleanup_a);
    if (init_flag != 1u || list_head != &node_a || node_a.next_registered != nullptr ||
        node_a.info_ptr == 0u || g_rt.atexit_calls != atexit_before + 1 ||
        g_rt.last_atexit_fn != &dummy_cleanup_a) {
        return false;
    }

    init_b(&node_b, &node_a, &init_flag, &list_head, &ops, &dummy_cleanup_b);
    if (list_head != &node_b || node_b.next_registered != &node_a ||
        node_b.parent != &node_a || node_a.first_child != &node_b ||
        node_b.info_ptr == 0u || g_rt.atexit_calls != atexit_before + 2 ||
        g_rt.last_atexit_fn != &dummy_cleanup_b) {
        return false;
    }

    // LIFO unlink: cleanup_b first, then cleanup_a
    cleanup_b(&node_b, &list_head);
    if (list_head != &node_a || node_b.vtable != kDtorVtable) {
        return false;
    }

    cleanup_a(&node_a, &list_head);
    return (list_head == nullptr && node_a.vtable == kDtorVtable && base_ctor_calls == 2);
}

bool check_startup_bulk_typeinfo_4arg() {
    StartupBulkTypeinfo4arg0Ops ops0{&bridge_register_atexit, &ti4_0_base_ctor};
    if (!exercise_ti4_shard<StartupBulkTypeinfo4arg0ClassInfoNode32>(
            ops0,
            g_ti4_0.base_ctor_calls,
            &recovered_init_typeinfo_register_0136eeb0,
            &recovered_cleanup_ti4_01380ff0,
            &recovered_init_typeinfo_register_0136eee0,
            &recovered_cleanup_ti4_01381000)) {
        return false;
    }

    StartupBulkTypeinfo4arg1Ops ops1{&bridge_register_atexit, &ti4_1_base_ctor};
    if (!exercise_ti4_shard<StartupBulkTypeinfo4arg1ClassInfoNode32>(
            ops1,
            g_ti4_1.base_ctor_calls,
            &recovered_init_typeinfo_register_0138d6b0,
            &recovered_cleanup_ti4_0138d740,
            &recovered_init_typeinfo_register_0138dc10,
            &recovered_cleanup_ti4_0138dc60)) {
        return false;
    }

    StartupBulkTypeinfo4arg2Ops ops2{&bridge_register_atexit, &ti4_2_base_ctor};
    if (!exercise_ti4_shard<StartupBulkTypeinfo4arg2ClassInfoNode32>(
            ops2,
            g_ti4_2.base_ctor_calls,
            &recovered_init_typeinfo_register_013ba920,
            &recovered_cleanup_ti4_013baa30,
            &recovered_init_typeinfo_register_013ba950,
            &recovered_cleanup_ti4_013baa40)) {
        return false;
    }

    StartupBulkTypeinfo4arg3Ops ops3{&bridge_register_atexit, &ti4_3_base_ctor};
    return exercise_ti4_shard<StartupBulkTypeinfo4arg3ClassInfoNode32>(
        ops3,
        g_ti4_3.base_ctor_calls,
        &recovered_init_typeinfo_register_0137d340,
        &recovered_cleanup_ti4_01384680,
        &recovered_init_typeinfo_register_0137d370,
        &recovered_cleanup_ti4_01384690);
}

// ---------------------------------------------------------------------------
// Module 17: startup_bulk_ctors (typeinfo_1arg_atexit + descriptor_quad_init)
// ---------------------------------------------------------------------------

struct BulkCtorsMock {
    int base_ctor_calls = 0;
};

BulkCtorsMock g_bulk_ctors;

void bulk_ctors_base_ctor(StartupBulkCtorsTypeInfo1ArgNode32* node, std::uint32_t info_ptr) {
    ++g_bulk_ctors.base_ctor_calls;
    node->info_ptr = info_ptr;
}

bool check_startup_bulk_ctors() {
    constexpr std::uint32_t kInlineVtable = 0x0140b700u;
    constexpr std::uint32_t kHelperVtable = 0x01411878u;
    constexpr std::uint32_t kBaseDtorVtable = 0x0140c5f4u;

    g_bulk_ctors.base_ctor_calls = 0;
    StartupBulkCtorsOps ops{&bridge_register_atexit, &bulk_ctors_base_ctor};
    StartupBulkCtorsTypeInfo1ArgNode32* list_head = nullptr;

    StartupBulkCtorsTypeInfo1ArgNode32 inline_node{};
    inline_node.field_10 = 0xDEADBEEFu;
    StartupBulkCtorsTypeInfo1ArgNode24_32 helper_node{};
    helper_node.field_10 = 0x11111111u;
    helper_node.field_14 = 0x22222222u;

    const int atexit_before = g_rt.atexit_calls;

    // 1arg_inline init
    recovered_init_typeinfo_1arg_atexit_013865d0(&inline_node, &list_head, &ops, &dummy_cleanup_a);
    if (list_head != &inline_node ||
        inline_node.next_registered != nullptr ||
        inline_node.vtable != kInlineVtable ||
        inline_node.info_ptr != 0x01bf0638u ||
        inline_node.field_10 != 0u ||
        g_rt.atexit_calls != atexit_before + 1 ||
        g_rt.last_atexit_fn != &dummy_cleanup_a) {
        return false;
    }

    // 1arg_helper init
    recovered_init_typeinfo_1arg_atexit_01386550(&helper_node, &list_head, &ops, &dummy_cleanup_b);
    if (list_head != reinterpret_cast<StartupBulkCtorsTypeInfo1ArgNode32*>(&helper_node) ||
        helper_node.next_registered != &inline_node ||
        helper_node.vtable != kHelperVtable ||
        helper_node.info_ptr != 0x01bf05ecu ||
        helper_node.field_10 != 0u ||
        helper_node.field_14 != 0u ||
        g_rt.atexit_calls != atexit_before + 2 ||
        g_rt.last_atexit_fn != &dummy_cleanup_b) {
        return false;
    }

    // LIFO unlinking cleanup: helper first, then inline
    recovered_cleanup_ti1_01386610(&helper_node, &list_head);
    if (list_head != &inline_node || helper_node.vtable != kBaseDtorVtable) {
        return false;
    }

    recovered_cleanup_ti1_01386640(&inline_node, &list_head);
    if (list_head != nullptr ||
        inline_node.vtable != kBaseDtorVtable ||
        g_bulk_ctors.base_ctor_calls != 2) {
        return false;
    }

    // descriptor_quad_init: pure-leaf getter + 4-dword write
    if (recovered_startup_bulk_ctors_getter_00c5b790() != 0x0148eba4u) {
        return false;
    }
    StartupBulkCtorsDescriptorQuad32 quad{};
    std::memset(&quad, 0xAA, sizeof(quad));
    recovered_init_descriptor_quad_init_01376dd0(&quad);
    return (quad.words[0] == 0x01480fc0u &&
            quad.words[1] == 0x00c5b760u &&
            quad.words[2] == 0x00c5b780u &&
            quad.words[3] == 0x0148eba4u);
}

// ---------------------------------------------------------------------------
// Module 18: rtti_bulk_methods (all 7 populated RTTI virtual method families)
// ---------------------------------------------------------------------------

bool check_rtti_bulk_methods() {
    RttiBulkMethodsObject obj{};
    std::memset(&obj, 0, sizeof(obj));
    obj.words[1] = 0x11223344u;
    obj.words[2] = 0x55667788u;
    obj.words[3] = 0x99AABBCCu;
    obj.words[6] = 0xDDEEFF01u;

    // 1. return_bool_const
    if (rtti_Kaim_CMeshAndUDGArray_v3_011b5140(&obj, 0x1234u) != 0u ||
        rtti_Kaim_CMeshAndUDGArray_v2_011b5150(&obj, 0x5678u) != 0u) {
        return false;
    }

    // 2. return_zero
    if (rtti_hkp3AxisSweep_v3_00d1dd50(&obj) != 0u ||
        rtti_hkpToiResourceMgr_v4_00d3eee0(&obj, 0x99u) != 0u) {
        return false;
    }

    // 3. return_const_i32
    if (rtti_hkpMoppDefaultAssembler_v3_00d375c0(&obj) != 0x0000000du ||
        rtti_hkpMoppDefaultAssembler_v4_00d375d0(&obj) != 0x0187e3b0u ||
        rtti_Kaim_CConstraint_v1_00efdf70(&obj) != 0x01b58c5cu ||
        rtti_Kaim_CMpdBWorkspace_CMpdBOutputGraph_v1_011bc2a0(&obj) != 0x00000002u) {
        return false;
    }

    // 4. return_this_field_u32
    if (rtti_hkpMoppShapeMediator_v4_00cfb050(&obj) != 0x99AABBCCu ||
        rtti_hkpMoppCachedShapeMediator_v4_00cfb540(&obj) != 0xDDEEFF01u ||
        rtti_Kaim_CUdgAlts_PaddedFileAccessor_v3_011b9f80(&obj) != 0x11223344u ||
        rtti_Kaim_CUdgAlts_v4_011ba980(&obj) != 0x55667788u) {
        return false;
    }

    // 5. return_this_offset (exact 64-bit pointer identity)
    const auto* expected_ptr = reinterpret_cast<const std::uint8_t*>(&obj);
    if (rtti_Kaim_CStdArrayComp_UNeighbourCmp_A0xe38e_v0_01154380(&obj, 7u) != expected_ptr ||
        rtti_Kaim_CArrayComp_UCMpdBOBJLNNodeSortByID_v0_011bfc00(&obj, 8u) != expected_ptr) {
        return false;
    }

    // 6. nop_ret (must leave object state untouched)
    const RttiBulkMethodsObject snapshot = obj;
    rtti_Define_the_symbol_ATL_MIXED_Thank_you_v0_00535a60(&obj);
    rtti_hkpMoppShapeMediator_v3_00cfafa0(&obj, 1u, 2u);
    rtti_hkpContinuousSimulation_v9_00d18c30(&obj, 1u, 2u, 3u);
    rtti_Kaim_A0xe38ef244_CMySphereConstraint_v2_00efdc80(&obj, 1u, 2u, 3u, 4u);
    if (std::memcmp(&obj, &snapshot, sizeof(obj)) != 0) {
        return false;
    }

    // 7. set_this_field_u32
    rtti_Kaim_A0xe38ef244_CMySphereConstraint_v5_00efdf80(&obj, 0xCAFEBABEu);
    if (obj.words[1] != 0xCAFEBABEu) {
        return false;
    }
    rtti_Kaim_CHeuristic_v4_010591c0(&obj, 0xFACEFEEDu);
    return (obj.words[1] == 0xFACEFEEDu &&
            obj.words[2] == 0x55667788u &&
            obj.words[3] == 0x99AABBCCu &&
            obj.words[6] == 0xDDEEFF01u);
}

// ---------------------------------------------------------------------------
// Module 19: havok_core_classes (10 Havok RTTI classes / 25 methods)
// ---------------------------------------------------------------------------

struct HavokCoreMockState {
    HavokCoreStackAllocator32* active_alloc = nullptr;
    int overflow_calls = 0;
    std::uint32_t last_overflow_bytes = 0u;
    int release_base_calls = 0;
    std::uint32_t last_release_base_va = 0u;

    int dealloc_chunk_calls = 0;
    std::uint32_t dealloc_ptrs[8] = {};
    std::uint32_t dealloc_sizes[8] = {};
    std::uint32_t dealloc_classes[8] = {};

    int add_object_calls = 0;
    std::uint32_t last_obj_type_va = 0u;
    std::uint32_t last_obj_count = 0u;
    const void* last_obj_ptr = nullptr;

    int add_array_calls = 0;
    std::uint32_t last_arr_type_va = 0u;
    std::uint32_t last_arr_elem_size = 0u;
    std::uint32_t last_arr_data_va = 0u;
    std::int32_t last_arr_size = 0;
    std::uint32_t last_arr_capacity = 0u;

    int end_object_calls = 0;
};

HavokCoreMockState g_hk_core;

HavokCoreStackAllocator32* hk_core_tls_get_value(std::uint32_t) {
    return g_hk_core.active_alloc;
}

void hk_core_deallocate_chunk(
    HavokCoreStackAllocator32*,
    std::uint32_t ptr_va,
    std::uint32_t num_bytes,
    std::uint32_t mem_class) {
    if (g_hk_core.dealloc_chunk_calls < 8) {
        const int idx = g_hk_core.dealloc_chunk_calls;
        g_hk_core.dealloc_ptrs[idx] = ptr_va;
        g_hk_core.dealloc_sizes[idx] = num_bytes;
        g_hk_core.dealloc_classes[idx] = mem_class;
    }
    ++g_hk_core.dealloc_chunk_calls;
}

std::uint32_t hk_core_stack_alloc_overflow(
    HavokCoreStackAllocator32*,
    std::uint32_t aligned_bytes) {
    ++g_hk_core.overflow_calls;
    g_hk_core.last_overflow_bytes = aligned_bytes;
    return 0x30000000u;
}

void hk_core_stack_alloc_release_base(
    HavokCoreStackAllocator32*,
    std::uint32_t buffer_va) {
    ++g_hk_core.release_base_calls;
    g_hk_core.last_release_base_va = buffer_va;
}

void hk_core_collector_add_object(
    std::uint32_t,
    std::uint32_t type_va,
    std::uint32_t count,
    const void* obj) {
    ++g_hk_core.add_object_calls;
    g_hk_core.last_obj_type_va = type_va;
    g_hk_core.last_obj_count = count;
    g_hk_core.last_obj_ptr = obj;
}

void hk_core_collector_add_array(
    std::uint32_t,
    std::uint32_t type_va,
    std::uint32_t elem_size,
    std::uint32_t data_va,
    std::int32_t size,
    std::uint32_t capacity) {
    ++g_hk_core.add_array_calls;
    g_hk_core.last_arr_type_va = type_va;
    g_hk_core.last_arr_elem_size = elem_size;
    g_hk_core.last_arr_data_va = data_va;
    g_hk_core.last_arr_size = size;
    g_hk_core.last_arr_capacity = capacity;
}

void hk_core_collector_end_object(std::uint32_t) {
    ++g_hk_core.end_object_calls;
}

bool check_havok_core_classes() {
    g_hk_core = HavokCoreMockState{};

    HavokCoreStackAllocator32 alloc{};
    alloc.stack_base_va = 0x20000000u;
    alloc.stack_cur_va = 0x20000000u;
    alloc.stack_end_va = 0x20000100u;
    g_hk_core.active_alloc = &alloc;

    HavokCoreRuntimeOps ops{};
    ops.tls_get_value = &hk_core_tls_get_value;
    ops.deallocate_chunk = &hk_core_deallocate_chunk;
    ops.collector_add_object = &hk_core_collector_add_object;
    ops.collector_add_array = &hk_core_collector_add_array;
    ops.collector_end_object = &hk_core_collector_end_object;
    ops.stack_alloc_overflow = &hk_core_stack_alloc_overflow;
    ops.stack_alloc_release_base = &hk_core_stack_alloc_release_base;

    // 1. hkpMoppCachedShapeMediator: projectPrimitives + findExtents + splitPrimitive
    HavokCoreMoppCachedShapeMediator32 mediator{};
    mediator.vtable_va = kHavokCoreMoppCachedShapeMediatorVtableVa;
    mediator.num_primitives = 3;

    HavokCoreMoppCachedPrimitive32 cached[3]{};
    cached[0].shape_key = 10u;
    cached[0].min_max[2][0] = -3.5f;
    cached[0].min_max[2][1] = 2.0f;
    cached[1].shape_key = 20u;
    cached[1].min_max[2][0] = -1.0f;
    cached[1].min_max[2][1] = 7.25f;
    cached[2].shape_key = 30u;
    cached[2].min_max[2][0] = -8.0f;
    cached[2].min_max[2][1] = 4.5f;

    HavokCoreMoppPrimitiveInfo32 prims[3]{};
    prims[0].id = 10u;
    prims[0].cache_index = 0u;
    prims[0].user_data = 0x111u;
    prims[1].id = 20u;
    prims[1].cache_index = 1u;
    prims[1].user_data = 0x222u;
    prims[2].id = 30u;
    prims[2].cache_index = 2u;
    prims[2].user_data = 0x333u;

    float proj_min = 0.0f;
    float proj_max = 0.0f;
    recovered_hkp_mopp_cached_shape_mediator_project_primitives(
        &mediator, cached, 0u, 2, prims, 3, &proj_min, &proj_max);
    if (!approx_eq(proj_min, -8.0f) || !approx_eq(proj_max, 7.25f) ||
        !approx_eq(prims[0].min_extent, -3.5f) || !approx_eq(prims[0].max_extent, 2.0f) ||
        !approx_eq(prims[1].min_extent, -1.0f) || !approx_eq(prims[1].max_extent, 7.25f) ||
        !approx_eq(prims[2].min_extent, -8.0f) || !approx_eq(prims[2].max_extent, 4.5f)) {
        return false;
    }

    float ext_min = 0.0f;
    float ext_max = 0.0f;
    recovered_hkp_mopp_cached_shape_mediator_find_extents(
        &mediator, cached, 0u, 2, prims, 3, &ext_min, &ext_max);
    if (!approx_eq(ext_min, -8.0f) || !approx_eq(ext_max, 7.25f)) {
        return false;
    }

    HavokCoreMoppPrimitiveInfo32 split_dst{};
    const std::uint32_t split_ret = recovered_hkp_mopp_cached_shape_mediator_split_primitive(
        &mediator, &prims[1], 0u, 0u, 0u, &split_dst);
    if (split_ret != 0x222u ||
        split_dst.id != 20u ||
        split_dst.cache_index != 1u ||
        !approx_eq(split_dst.min_extent, -1.0f) ||
        !approx_eq(split_dst.max_extent, 7.25f) ||
        split_dst.user_data != 0x222u) {
        return false;
    }

    // 2. hkpDefaultToiResourceMgr: TLS bump allocation + overflow fallback + releaseResources
    HavokCoreDefaultToiResourceMgr32 mgr{};
    mgr.vtable_va = kHavokCoreDefaultToiResourceMgrVtableVa;
    mgr.buffer_size = 0x48u; // aligned_bytes = (0x48 + 0x10) & ~0xF = 0x50

    HavokCoreToiResourceInfo32 info1{};
    const std::uint32_t req1 = recovered_hkp_default_toi_resource_mgr_request_resources(
        &mgr, 0u, 0u, &info1, 5u, &ops);
    if (req1 != 0u ||
        info1.buffer_va != 0x20000000u ||
        info1.buffer_size != 0x48u ||
        info1.max_num_atoms != 1000u ||
        info1.max_num_contacts != 1000u ||
        info1.max_num_constraints != 1000u ||
        info1.max_num_jacobians != 3u ||
        info1.max_num_schemas != 4u ||
        info1.max_num_bodies_factor != 2u ||
        alloc.stack_cur_va != 0x20000050u ||
        g_hk_core.overflow_calls != 0) {
        return false;
    }

    // Overflow fallback: 0x100 -> aligned_bytes = 0x110; 0x50 + 0x110 > 0x100
    mgr.buffer_size = 0x100u;
    HavokCoreToiResourceInfo32 info2{};
    const std::uint32_t req2 = recovered_hkp_default_toi_resource_mgr_request_resources(
        &mgr, 0u, 0u, &info2, 5u, &ops);
    if (req2 != 0u ||
        info2.buffer_va != 0x30000000u ||
        g_hk_core.overflow_calls != 1 ||
        g_hk_core.last_overflow_bytes != 0x110u) {
        return false;
    }

    // Release base allocation -> resets stack_cur_va and invokes release_base callback
    recovered_hkp_default_toi_resource_mgr_release_resources(
        &mgr, 0u, 0u, &info1, 5u, &ops);
    if (alloc.stack_cur_va != 0x20000000u ||
        g_hk_core.release_base_calls != 1 ||
        g_hk_core.last_release_base_va != 0x20000000u) {
        return false;
    }

    // 3. hkpConvexPieceStreamData: triple hkArray destructor (owned vs DONT_DEALLOCATE)
    HavokCoreConvexPieceStreamData32 cpsd{};
    cpsd.vtable_va = kHavokCoreConvexPieceStreamDataVtableVa;
    cpsd.convex_piece_stream = {0x40001000u, 4, 8u};
    cpsd.convex_piece_offsets = {0x40002000u, 2, 4u | kHavokCoreArrayDontDeallocateFlag};
    cpsd.convex_piece_single_triangles = {0x40003000u, 3, 6u};

    recovered_hkp_convex_piece_stream_data_dtor(&cpsd, 5u, &ops);
    if (g_hk_core.dealloc_chunk_calls != 2 ||
        g_hk_core.dealloc_ptrs[0] != 0x40003000u ||
        g_hk_core.dealloc_sizes[0] != 24u ||
        g_hk_core.dealloc_classes[0] != kHavokCoreMemClassArray ||
        g_hk_core.dealloc_ptrs[1] != 0x40001000u ||
        g_hk_core.dealloc_sizes[1] != 32u ||
        g_hk_core.dealloc_classes[1] != kHavokCoreMemClassArray ||
        cpsd.vtable_va != kHavokCoreBaseObjectVtableVa) {
        return false;
    }

    // 4. hkpMoppCode::calcContentStatistics
    HavokCoreMoppCode32 mopp{};
    mopp.vtable_va = kHavokCoreMoppCodeVtableVa;
    mopp.data = {0x50001000u, 128, 256u};
    recovered_hkp_mopp_code_calc_stats(&mopp, 0x60000000u, &ops);
    return (g_hk_core.add_object_calls == 1 &&
            g_hk_core.last_obj_type_va == kHavokCoreMoppCodeStatsTypeVa &&
            g_hk_core.last_obj_count == 1u &&
            g_hk_core.last_obj_ptr == &mopp &&
            g_hk_core.add_array_calls == 1 &&
            g_hk_core.last_arr_type_va == kHavokCoreMoppCodeArrayStatsTypeVa &&
            g_hk_core.last_arr_elem_size == 1u &&
            g_hk_core.last_arr_data_va == 0x50001000u &&
            g_hk_core.last_arr_size == 128 &&
            g_hk_core.last_arr_capacity == 256u &&
            g_hk_core.end_object_calls == 1);
}

// ---------------------------------------------------------------------------
// Module 20: engine_bulk_leaves_0 (500 non-initializer BFBC2 engine functions)
// ---------------------------------------------------------------------------

bool check_engine_bulk_leaves_0() {
    EngineBulkLeaves0Object obj{};
    std::memset(&obj, 0, sizeof(obj));
    obj.words[2u] = 0xCAFEBABEu;
    obj.words[5u] = 41u;
    obj.words[14u] = 0xDEADBEEFu;
    obj.words[27u] = 0xABCDEF00u;
    obj.words[44u] = 0x123456ABu;

    // return_bool_const, return_zero, return_const_i32
    if (bulk_leaf_0063d500(&obj) != 1u ||
        bulk_leaf_00429300(&obj) != 0u ||
        bulk_leaf_0052c940(&obj) != 0x00000774u) {
        return false;
    }

    // return_this_field_u32
    if (bulk_leaf_0040edb0(&obj) != 0xDEADBEEFu) {
        return false;
    }

    // return_this_field_u8
    if (bulk_leaf_00531420(&obj) != 0xABu) {
        return false;
    }

    // return_this_offset (exact 64-bit pointer arithmetic)
    const auto* expected_off = reinterpret_cast<const std::uint8_t*>(&obj) + 48u;
    if (bulk_leaf_00409fd0(&obj) != expected_off) {
        return false;
    }

    // return_arg0_field_u32
    if (bulk_leaf_004294a0(&obj) != 0xCAFEBABEu) {
        return false;
    }

    // return_global_u32
    const std::uint32_t global_slot = 0x55AA33CCu;
    if (bulk_leaf_0040a4a0(&global_slot) != 0x55AA33CCu) {
        return false;
    }

    // nop_ret leaves state untouched
    const EngineBulkLeaves0Object snapshot = obj;
    bulk_leaf_0042ad30(&obj);
    if (std::memcmp(&obj, &snapshot, sizeof(obj)) != 0) {
        return false;
    }

    // set_this_field_u32
    bulk_leaf_00531c20(&obj, 0x87654321u);
    if (obj.words[782u] != 0x87654321u) {
        return false;
    }

    // set_this_field_const_u32
    bulk_leaf_0040d150(&obj);
    if (obj.words[0u] != 0x0140a030u) {
        return false;
    }

    // set_this_field_const_u8
    bulk_leaf_00531440(&obj);
    if (obj.words[27u] != 0xABCDEF01u) {
        return false;
    }

    // inc_dec_this_field_u32
    bulk_leaf_00c571b0(&obj);
    return (obj.words[5u] == 42u &&
            obj.words[0u] == 0x0140a030u &&
            obj.words[14u] == 0xDEADBEEFu &&
            obj.words[782u] == 0x87654321u);
}

// ---------------------------------------------------------------------------
// Module 21: frostbite_core_rtti (16 Kaim AI & NavMesh RTTI classes / 29 methods)
// ---------------------------------------------------------------------------

struct FrostbiteRttiMock {
    FrostbiteRttiNavGraph32 graph_with_costs{};
    FrostbiteRttiNavGraph32 graph_no_costs{};
    FrostbiteRttiGraphVertex32 vertices[3] = {};
    std::uint32_t edge_starts[2] = {0u, 1u};
    std::uint32_t edge_ends[2] = {1u, 2u};
    float edge_costs[2] = {12.5f, 99.0f};

    std::uint32_t udg_lvl0[2] = {0x6100u, 0x6104u};
    std::uint32_t udg_lvl1[2] = {0x6200u, 0x6204u};
    std::uint32_t udg_lvl2[2] = {0x6300u, 0x6304u};
    std::uint32_t udg_lvl3[3] = {11u, 22u, 33u};

    std::uint32_t folder_children[2] = {0x7001u, 0x7002u};
    std::uint8_t restored_target = 0xAAu;

    int free_calls = 0;
    void* last_freed = nullptr;
    int folder_dispatch_calls = 0;
    std::uint32_t folder_dispatch_sum = 0u;
    int cell_dtor_calls = 0;
    std::uint32_t last_cell_payload = 0u;
};

FrostbiteRttiMock g_fb_rtti;

void fb_kaim_free(void* obj) {
    ++g_fb_rtti.free_calls;
    g_fb_rtti.last_freed = obj;
}

const FrostbiteRttiNavGraph32* fb_resolve_graph(std::uint32_t va) {
    if (va == 0x5001u) {
        return &g_fb_rtti.graph_with_costs;
    }
    if (va == 0x5002u) {
        return &g_fb_rtti.graph_no_costs;
    }
    return nullptr;
}

const FrostbiteRttiGraphVertex32* fb_resolve_vertices(std::uint32_t va) {
    return (va == 0x5100u) ? g_fb_rtti.vertices : nullptr;
}

const std::uint32_t* fb_resolve_u32_table(std::uint32_t va) {
    switch (va) {
        case 0x5200u: return g_fb_rtti.edge_starts;
        case 0x5204u: return g_fb_rtti.edge_ends;
        case 0x6000u: return g_fb_rtti.udg_lvl0;
        case 0x6104u: return g_fb_rtti.udg_lvl1;
        case 0x6200u: return g_fb_rtti.udg_lvl2;
        case 0x6304u: return g_fb_rtti.udg_lvl3;
        case 0x7000u: return g_fb_rtti.folder_children;
        default: return nullptr;
    }
}

const float* fb_resolve_f32_table(std::uint32_t va) {
    return (va == 0x5300u) ? g_fb_rtti.edge_costs : nullptr;
}

const char* fb_resolve_cstr(std::uint32_t va) {
    if (va == 0x8001u) {
        return "_InternalNavService";
    }
    if (va == 0x8002u) {
        return "PublicPathService";
    }
    return "";
}

std::uint8_t* fb_resolve_u8_mut(std::uint32_t va) {
    return (va == 0x9001u) ? &g_fb_rtti.restored_target : nullptr;
}

void fb_dispatch_folder_child(std::uint32_t child_va, std::uint32_t arg0, std::uint32_t arg1) {
    ++g_fb_rtti.folder_dispatch_calls;
    g_fb_rtti.folder_dispatch_sum += child_va + arg0 + arg1;
}

void fb_dispatch_cell_payload_dtor(std::uint32_t payload_va, std::uint32_t delete_flags) {
    if (delete_flags == 1u) {
        ++g_fb_rtti.cell_dtor_calls;
        g_fb_rtti.last_cell_payload = payload_va;
    }
}

bool check_frostbite_core_rtti() {
    g_fb_rtti = FrostbiteRttiMock{};
    g_fb_rtti.vertices[0].pos = {0.0f, 0.0f, 0.0f};
    g_fb_rtti.vertices[1].pos = {3.0f, 4.0f, 0.0f};
    g_fb_rtti.vertices[2].pos = {3.0f, 4.0f, 12.0f};

    g_fb_rtti.graph_with_costs.vertices_va = 0x5100u;
    g_fb_rtti.graph_with_costs.edge_start_va = 0x5200u;
    g_fb_rtti.graph_with_costs.edge_end_va = 0x5204u;
    g_fb_rtti.graph_with_costs.edge_costs_va = 0x5300u;

    g_fb_rtti.graph_no_costs = g_fb_rtti.graph_with_costs;
    g_fb_rtti.graph_no_costs.edge_costs_va = 0u;

    FrostbiteRttiRuntimeOps ops{};
    ops.kaim_free = &fb_kaim_free;
    ops.resolve_graph = &fb_resolve_graph;
    ops.resolve_vertices = &fb_resolve_vertices;
    ops.resolve_u32_table = &fb_resolve_u32_table;
    ops.resolve_f32_table = &fb_resolve_f32_table;
    ops.resolve_cstr = &fb_resolve_cstr;
    ops.resolve_u8_mut = &fb_resolve_u8_mut;
    ops.dispatch_folder_child = &fb_dispatch_folder_child;
    ops.dispatch_cell_payload_dtor = &fb_dispatch_cell_payload_dtor;

    // 1. Kaim::CHeuristicEuclidianDistance (forward / reverse SSE _mm_sqrt_ss)
    FrostbiteRttiObject32 heur{kFrostbiteRttiHeuristicEuclidianVtableVa};
    FrostbiteRttiPosRecord32 p0{0u, {1.0f, 2.0f, 3.0f}};
    FrostbiteRttiPosRecord32 p1{0u, {4.0f, 6.0f, 15.0f}}; // dx=3, dy=4, dz=12 => dist=13.0
    float fwd_cost = 0.0f;
    float rev_cost = 0.0f;
    if (!recovered_kaim_heuristic_euclidian_cost_forward(&heur, 0u, &p0, &p1, &fwd_cost) ||
        !recovered_kaim_heuristic_euclidian_cost_reverse(&heur, 0u, &p0, &p1, &rev_cost) ||
        !approx_eq(fwd_cost, 13.0f) || !approx_eq(rev_cost, 13.0f)) {
        return false;
    }

    // 2. Kaim::CConstraintShortestPath (direct + graph edge cost with/without table)
    FrostbiteRttiObject32 sp{kFrostbiteRttiConstraintShortestPathVtableVa};
    float direct_cost = 0.0f;
    if (!recovered_kaim_constraint_shortest_path_cost_direct(&sp, 0u, &p0, &p1, &direct_cost) ||
        !approx_eq(direct_cost, 13.0f)) {
        return false;
    }
    FrostbiteRttiEdgeRef32 edge_with_table{0u, 0x5001u};
    FrostbiteRttiEdgeRef32 edge_no_table{0u, 0x5002u};
    float edge_cost_a = 0.0f;
    float edge_cost_b = 0.0f;
    if (!recovered_kaim_constraint_shortest_path_edge_cost(&sp, 0u, &edge_with_table, &edge_cost_a, &ops) ||
        !approx_eq(edge_cost_a, 12.5f) ||
        !recovered_kaim_constraint_shortest_path_edge_cost(&sp, 0u, &edge_no_table, &edge_cost_b, &ops) ||
        !approx_eq(edge_cost_b, 5.0f)) {
        return false;
    }

    // 3. Kaim::CSphereConstraint & CMySphereConstraint
    FrostbiteRttiSphereConstraint32 sphere{};
    sphere.vtable_va = kFrostbiteRttiMySphereConstraintVtableVa;
    sphere.center = {0.0f, 0.0f, 0.0f};
    sphere.radius = 6.0f;
    sphere.excluded_edge_va = 0x4444u;
    float sph_cost = 0.0f;
    // vertex[1] is at dist 5 <= 6 (accepted), vertex[2] is at dist 13 > 6 (rejected)
    if (!recovered_kaim_sphere_constraint_edge_cost(&sphere, 0u, &edge_no_table, &sph_cost, &ops) ||
        !approx_eq(sph_cost, 5.0f)) {
        return false;
    }
    FrostbiteRttiEdgeRef32 edge_far{1u, 0x5002u};
    if (recovered_kaim_sphere_constraint_edge_cost(&sphere, 0u, &edge_far, &sph_cost, &ops)) {
        return false;
    }
    if (recovered_kaim_my_sphere_constraint_edge_cost(&sphere, 0u, 0x4444u, &edge_no_table, &sph_cost, &ops)) {
        return false;
    }
    FrostbiteRttiPosRecord32 p_near{0u, {3.0f, 4.0f, 0.0f}};
    if (!recovered_kaim_my_sphere_constraint_cost_direct(&sphere, 0u, &p0, &p_near, &sph_cost) ||
        recovered_kaim_my_sphere_constraint_cost_direct(&sphere, 0u, &p0, &p1, &sph_cost)) {
        return false;
    }

    // 4. Kaim::CUdgAlts 4D jagged table lookup
    FrostbiteRttiUdgAlts32 udg{};
    udg.vtable_va = kFrostbiteRttiUdgAltsVtableVa;
    udg.alt_counts_va = 0x6000u;
    if (recovered_kaim_udg_alts_get_count(&udg, 1u, 0u, 1u, 2u, &ops) != 33u) {
        return false;
    }

    // 5. Kaim::CPathObjectEdgeConfig & CPathObjectGraphConfig resets
    FrostbiteRttiPathObjectEdgeConfig32 edge_cfg{};
    edge_cfg.vtable_va = kFrostbiteRttiPathObjectEdgeConfigVtableVa;
    edge_cfg.bounds[0] = 1.0f;
    edge_cfg.flag_1c = 1u;
    edge_cfg.flag_1d = 1u;
    edge_cfg.flag_1e = 1u;
    recovered_kaim_path_object_edge_config_scalar_dtor(&edge_cfg, 1u, &ops);
    if (edge_cfg.vtable_va != kFrostbiteRttiCObjectVtableVa ||
        edge_cfg.bounds[0] != kFrostbiteRttiFltMax ||
        edge_cfg.bounds[5] != kFrostbiteRttiFltMax ||
        edge_cfg.flag_1c != 0u || edge_cfg.flag_1d != 0u || edge_cfg.flag_1e != 0u ||
        g_fb_rtti.free_calls != 1 || g_fb_rtti.last_freed != &edge_cfg) {
        return false;
    }

    FrostbiteRttiPathObjectGraphConfig32 graph_cfg{};
    graph_cfg.enabled_flag = 1u;
    graph_cfg.counter_104 = 99u;
    graph_cfg.counter_114 = 77u;
    const FrostbiteRttiVec3 def_vec{-1.0f, -2.0f, -3.0f};
    recovered_kaim_path_object_graph_config_reset(&graph_cfg, &def_vec);
    if (graph_cfg.enabled_flag != 0u || graph_cfg.counter_104 != 0u || graph_cfg.counter_114 != 0u ||
        graph_cfg.bounds_box.min_pt.x != -1.0f || graph_cfg.bounds_box.max_pt.z != -3.0f ||
        graph_cfg.flag_130 != 1u || graph_cfg.flag_131 != 1u || graph_cfg.flag_132 != 1u) {
        return false;
    }

    // 6. Kaim::CMapBuilder mode flag dispatch
    FrostbiteRttiMapBuilder32 builder{};
    builder.mode0_flag = 0x11u;
    builder.mode1_flag = 0x22u;
    builder.mode_default_flag = 0x33u;
    builder.build_mode = 0u;
    if (recovered_kaim_map_builder_get_mode_flag(&builder) != 0x11u) {
        return false;
    }
    builder.build_mode = 1u;
    if (recovered_kaim_map_builder_get_mode_flag(&builder) != 0x22u) {
        return false;
    }
    builder.build_mode = 5u;
    if (recovered_kaim_map_builder_get_mode_flag(&builder) != 0x33u) {
        return false;
    }

    // 7. Kaim::CVarRestorer<uint8_t>
    FrostbiteRttiVarRestorerU8_32 restorer{};
    restorer.vtable_va = kFrostbiteRttiVarRestorerU8VtableVa;
    restorer.target_va = 0x9001u;
    restorer.saved_value = 0x5Cu;
    recovered_kaim_var_restorer_u8_scalar_dtor(&restorer, 1u, &ops);
    if (g_fb_rtti.restored_target != 0x5Cu ||
        restorer.vtable_va != kFrostbiteRttiCObjectVtableVa ||
        g_fb_rtti.free_calls != 2) {
        return false;
    }

    // 8. Kaim::CBaseService
    FrostbiteRttiBaseService32 svc_self{};
    FrostbiteRttiBaseService32 svc_int{};
    FrostbiteRttiBaseService32 svc_pub{};
    svc_int.name_va = 0x8001u;
    svc_pub.name_va = 0x8002u;
    if (!recovered_kaim_base_service_is_internal(&svc_self, &svc_int, &ops) ||
        recovered_kaim_base_service_is_internal(&svc_self, &svc_pub, &ops) ||
        recovered_kaim_base_service_is_internal(&svc_self, nullptr, &ops)) {
        return false;
    }

    // 9. Kaim::CMpdBFolder foreach dispatch & ICacheCell release
    FrostbiteRttiMpdBFolder32 folder{};
    folder.children_va = 0x7000u;
    folder.child_count = 2u;
    recovered_kaim_mpdb_folder_foreach_dispatch(&folder, 10u, 20u, &ops);
    FrostbiteRttiCacheCell32 cell{kFrostbiteRttiCacheCellL0VtableVa, 0u, 0x8888u, 1u, {}};
    recovered_kaim_cache_cell_l0_release(&cell, &ops);
    return (g_fb_rtti.folder_dispatch_calls == 2 &&
            g_fb_rtti.folder_dispatch_sum == (0x7001u + 0x7002u + 60u) &&
            g_fb_rtti.cell_dtor_calls == 1 &&
            g_fb_rtti.last_cell_payload == 0x8888u);
}

// ---------------------------------------------------------------------------
// Modules 22 & 23: engine_bulk_leaves_1 & engine_bulk_leaves_2 (1000 functions)
// ---------------------------------------------------------------------------

bool check_engine_bulk_leaves_1_and_2() {
    // --- engine_bulk_leaves_1 ---
    EngineBulkLeaves1Object obj1{};
    std::memset(&obj1, 0, sizeof(obj1));
    obj1.words[0u] = 0x11223344u;
    obj1.words[3u] = 0xAABBCC00u;
    obj1.words[17u] = 0x00005E00u;
    obj1.words[22u] = 0u;
    obj1.words[136u] = 0x1000u;
    obj1.words[137u] = 0x1140u; // diff = 0x140 = 320, 320 >> 5 = 10

    // init_this_fields_ret_this
    if (bulk_leaf_0040bc10(&obj1, 0xCAFEBABEu, 0x77u) != &obj1 ||
        obj1.words[0u] != 0u || obj1.words[1u] != 0u ||
        obj1.words[2u] != 0xCAFEBABEu || obj1.words[3u] != 0xAABBCC77u) {
        return false;
    }

    // chain_this_ptr_field_u32 & chain_this_ptr_field_u8 (64-bit pointer chain!)
    obj1.words[0u] = 0xDEADBEEFu;
    EngineBulkLeaves1ChainHost host1{};
    std::memset(&host1, 0, sizeof(host1));
    host1.ptrs[0u] = &obj1;
    host1.ptrs[4u] = &obj1;
    if (bulk_leaf_0043cf90(&host1) != 0xDEADBEEFu ||
        bulk_leaf_00534440(&host1) != 0x5Eu) {
        return false;
    }

    // set_this_field_f32
    bulk_leaf_005343b0(&obj1, 0x3F800000u);
    if (obj1.words[72u] != 0x3F800000u) {
        return false;
    }

    // cmp_this_field_bool
    if (bulk_leaf_0042d570(&obj1) != 0u) {
        return false;
    }
    obj1.words[22u] = 1u;
    if (bulk_leaf_0042d570(&obj1) != 1u) {
        return false;
    }

    // return_this_field_diff_shr
    if (bulk_leaf_004c4410(&obj1) != 10u) {
        return false;
    }

    // set_global_u32 & set_global_u8
    std::uint32_t g1_u32 = 0u;
    std::uint8_t g1_u8 = 0u;
    bulk_leaf_004bcfd0(&g1_u32, 0x13579BDFu);
    bulk_leaf_0042c7a0(&g1_u8, 0xABu);
    if (g1_u32 != 0x13579BDFu || g1_u8 != 0xABu) {
        return false;
    }

    // --- engine_bulk_leaves_2 ---
    EngineBulkLeaves2Object obj2{};
    std::memset(&obj2, 0, sizeof(obj2));
    obj2.words[1u] = 0x0000BEEFu;
    obj2.words[7u] = 0x87654321u;
    obj2.words[270u] = 0x000000C3u;

    // init_this_fields_ret_this
    if (bulk_leaf_00cd2160(&obj2, 0xFEEDFACEu) != &obj2 ||
        obj2.words[0u] != 0x0148e6b8u ||
        obj2.words[1u] != 0x0001BEEFu ||
        obj2.words[2u] != 0xFEEDFACEu) {
        return false;
    }

    // chain_this_ptr_field_u32 & chain_this_ptr_field_u8 (64-bit pointer chain!)
    EngineBulkLeaves2ChainHost host2{};
    std::memset(&host2, 0, sizeof(host2));
    host2.ptrs[268u] = &obj2;
    host2.ptrs[1u] = &obj2;
    if (bulk_leaf_00e749b0(&host2) != 0x87654321u ||
        bulk_leaf_00e70030(&host2) != 0xC3u) {
        return false;
    }

    // set_this_field_f32
    bulk_leaf_00f7c340(&obj2, 0x40490FDBu);
    if (obj2.words[35u] != 0x40490FDBu) {
        return false;
    }

    // cmp_this_field_bool
    if (bulk_leaf_00dc6c50(&obj2) != 0u) {
        return false;
    }
    obj2.words[8u] = 42u;
    if (bulk_leaf_00dc6c50(&obj2) != 1u) {
        return false;
    }

    // set_global_u32 & set_global_u8
    std::uint32_t g2_u32 = 0u;
    std::uint8_t g2_u8 = 0u;
    bulk_leaf_00e312c0(&g2_u32, 0x2468ACE0u);
    bulk_leaf_00fc4e30(&g2_u8, 0x5Au);
    return (g2_u32 == 0x2468ACE0u && g2_u8 == 0x5Au);
}

// ---------------------------------------------------------------------------
// Module 24: frostbite_memory_and_streams (28 core Frostbite functions)
// ---------------------------------------------------------------------------

constexpr std::uint32_t kFbGuestBaseVa = 0x10000u;
constexpr std::uint32_t kFbGuestSize = 0x1000u;

struct FrostbiteCoreMockState {
    std::uint8_t ram[kFbGuestSize];
    int fallback_free_calls;
    std::uint32_t last_fallback_va;
};

FrostbiteCoreMockState g_fb_core{};

std::uint8_t fb_mock_read_u8(std::uint32_t va) {
    if (va < kFbGuestBaseVa || (va - kFbGuestBaseVa) >= kFbGuestSize) {
        return 0u;
    }
    return g_fb_core.ram[va - kFbGuestBaseVa];
}

void fb_mock_write_u8(std::uint32_t va, std::uint8_t value) {
    if (va >= kFbGuestBaseVa && (va - kFbGuestBaseVa) < kFbGuestSize) {
        g_fb_core.ram[va - kFbGuestBaseVa] = value;
    }
}

std::uint32_t fb_mock_read_u32(std::uint32_t va) {
    if (va < kFbGuestBaseVa || (va - kFbGuestBaseVa + 4u) > kFbGuestSize) {
        return 0u;
    }
    std::uint32_t out = 0u;
    std::memcpy(&out, &g_fb_core.ram[va - kFbGuestBaseVa], sizeof(out));
    return out;
}

void fb_mock_write_u32(std::uint32_t va, std::uint32_t value) {
    if (va >= kFbGuestBaseVa && (va - kFbGuestBaseVa + 4u) <= kFbGuestSize) {
        std::memcpy(&g_fb_core.ram[va - kFbGuestBaseVa], &value, sizeof(value));
    }
}

void fb_mock_fallback_free(std::uint32_t ptr_va) {
    ++g_fb_core.fallback_free_calls;
    g_fb_core.last_fallback_va = ptr_va;
}

void fb_mock_write_cstr(std::uint32_t va, const char* s) {
    for (std::size_t i = 0;; ++i) {
        fb_mock_write_u8(va + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(s[i]));
        if (s[i] == '\0') {
            break;
        }
    }
}

bool check_frostbite_memory_and_streams() {
    std::memset(&g_fb_core, 0, sizeof(g_fb_core));
    FrostbiteCoreRuntimeOps ops{};
    ops.read_u8 = &fb_mock_read_u8;
    ops.write_u8 = &fb_mock_write_u8;
    ops.read_u32 = &fb_mock_read_u32;
    ops.write_u32 = &fb_mock_write_u32;
    ops.fallback_free = &fb_mock_fallback_free;

    // 1. Fletcher-16 & hex byte parse
    const std::uint8_t sample_bytes[4] = {0x01u, 0x02u, 0x03u, 0x04u};
    if (recovered_fb_compute_fletcher16(4u, sample_bytes) != 0xE114u ||
        recovered_fb_compute_fletcher16(0u, sample_bytes) != 0xFF00u) {
        return false;
    }
    if (recovered_fb_parse_hex_byte("7F") != 0x7Fu ||
        recovered_fb_parse_hex_byte("a9") != 0xA9u ||
        recovered_fb_parse_hex_byte("00") != 0x00u) {
        return false;
    }

    // 2. LEB128 VarInt round-trip
    const std::uint32_t varints[5] = {0u, 127u, 128u, 300u, 0x12345678u};
    std::uint32_t w_cur = kFbGuestBaseVa + 0x000u;
    for (std::uint32_t v : varints) {
        recovered_fb_write_var_uint32(&w_cur, v, &ops);
    }
    std::uint32_t r_cur = kFbGuestBaseVa + 0x000u;
    for (std::uint32_t expected : varints) {
        if (recovered_fb_read_var_uint32(&r_cur, &ops) != expected) {
            return false;
        }
    }
    if (r_cur != w_cur) {
        return false;
    }

    // 3. FixedBuffer equality & UniqueIdSet64 deduplicating insert
    FrostbiteCoreFixedBuffer32 fb1{};
    FrostbiteCoreFixedBuffer32 fb2{};
    fb1.length = 4u;
    fb2.length = 4u;
    std::memcpy(fb1.data, "BFBC", 4u);
    std::memcpy(fb2.data, "BFBC", 4u);
    if (recovered_fb_fixed_buffer_equals(&fb1, &fb2) != 1u) {
        return false;
    }
    fb2.data[3] = '2';
    if (recovered_fb_fixed_buffer_equals(&fb1, &fb2) != 0u) {
        return false;
    }

    FrostbiteCoreUniqueIdSet64_32 id_set{};
    FrostbiteCoreIdOwner32 owner{};
    owner.id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(&owner, &id_set);
    owner.id_value = 0x2222u;
    recovered_fb_unique_id_set64_insert(&owner, &id_set);
    owner.id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(&owner, &id_set);
    if (id_set.count != 2u || id_set.entries[0] != 0x1111u || id_set.entries[1] != 0x2222u) {
        return false;
    }

    // 4. dice::BitArray (popcount, is_empty, find_first_zero/one, collect_diff/set/set_from, or)
    const std::uint32_t ba_words_va = kFbGuestBaseVa + 0x100u;
    const std::uint32_t mask_words_va = kFbGuestBaseVa + 0x110u;
    const std::uint32_t empty_words_va = kFbGuestBaseVa + 0x120u;
    const std::uint32_t diff_out_va = kFbGuestBaseVa + 0x140u;
    const std::uint32_t set_out_va = kFbGuestBaseVa + 0x160u;
    const std::uint32_t from_out_va = kFbGuestBaseVa + 0x180u;

    fb_mock_write_u32(ba_words_va + 0u, 0x0000000Du); // bits 0, 2, 3
    fb_mock_write_u32(ba_words_va + 4u, 0x00000005u); // bits 32, 34
    fb_mock_write_u32(mask_words_va + 0u, 0x00000005u); // bits 0, 2
    fb_mock_write_u32(mask_words_va + 4u, 0x00000001u); // bit 32

    FrostbiteCoreBitArray32 ba{0u, ba_words_va, 0u, 64u, 2u};
    FrostbiteCoreBitArray32 ba_mask{0u, mask_words_va, 0u, 64u, 2u};
    FrostbiteCoreBitArray32 ba_empty{0u, empty_words_va, 0u, 64u, 2u};

    if (recovered_fb_bitarray_popcount(&ba, &ops) != 5u ||
        recovered_fb_bitarray_is_empty(&ba, &ops) != 0u ||
        recovered_fb_bitarray_is_empty(&ba_empty, &ops) != 1u ||
        recovered_fb_bitarray_find_first_zero(&ba, &ops) != 1u ||
        recovered_fb_bitarray_find_first_one(&ba, &ops) != 0u) {
        return false;
    }

    if (recovered_fb_bitarray_collect_diff(&ba, &ba_mask, diff_out_va, &ops) != 2u ||
        fb_mock_read_u32(diff_out_va + 0u) != 3u ||
        fb_mock_read_u32(diff_out_va + 4u) != 34u) {
        return false;
    }

    if (recovered_fb_bitarray_collect_set(&ba, set_out_va, 3u, &ops) != 3u ||
        fb_mock_read_u32(set_out_va + 0u) != 0u ||
        fb_mock_read_u32(set_out_va + 4u) != 2u ||
        fb_mock_read_u32(set_out_va + 8u) != 3u) {
        return false;
    }

    if (recovered_fb_bitarray_collect_set_from(&ba, 3u, from_out_va, 4u, &ops) != 3u ||
        fb_mock_read_u32(from_out_va + 0u) != 3u ||
        fb_mock_read_u32(from_out_va + 4u) != 32u ||
        fb_mock_read_u32(from_out_va + 8u) != 34u) {
        return false;
    }

    fb_mock_write_u32(mask_words_va + 0u, 0x00000002u);
    fb_mock_write_u32(mask_words_va + 4u, 0x00000000u);
    recovered_fb_bitarray_or(&ba, &ba_mask, &ops);
    if (recovered_fb_bitarray_find_first_zero(&ba, &ops) != 4u) {
        return false;
    }

    // 5. TypeInfo string / f32 / f64 comparators & FieldKey13
    const std::uint32_t s1_va = kFbGuestBaseVa + 0x200u;
    const std::uint32_t s2_va = kFbGuestBaseVa + 0x220u;
    const std::uint32_t s3_va = kFbGuestBaseVa + 0x240u;
    const std::uint32_t p1_va = kFbGuestBaseVa + 0x280u;
    const std::uint32_t p2_va = kFbGuestBaseVa + 0x284u;
    const std::uint32_t p3_va = kFbGuestBaseVa + 0x288u;
    fb_mock_write_cstr(s1_va, "Frostbite");
    fb_mock_write_cstr(s2_va, "Frostbite");
    fb_mock_write_cstr(s3_va, "Havok");
    fb_mock_write_u32(p1_va, s1_va);
    fb_mock_write_u32(p2_va, s2_va);
    fb_mock_write_u32(p3_va, s3_va);

    if (recovered_fb_typeinfo_str_equals(s1_va, p2_va, 0u, &ops) != 1u ||
        recovered_fb_typeinfo_str_equals(s1_va, p3_va, 0u, &ops) != 0u ||
        recovered_fb_typeinfo_cstr_compare(p1_va, p2_va, &ops) != 0 ||
        recovered_fb_typeinfo_cstr_compare(p1_va, p3_va, &ops) != -1 ||
        recovered_fb_typeinfo_cstr_compare(p3_va, p1_va, &ops) != 1) {
        return false;
    }

    const float f_lo = 1.5f;
    const float f_hi = 2.5f;
    const double d_lo = -1.25;
    const double d_hi = 4.5;
    if (recovered_fb_typeinfo_f32_compare_ctx(&f_lo, &f_hi, 0u, 0u) != -1 ||
        recovered_fb_typeinfo_f32_compare_ctx(&f_hi, &f_hi, 0u, 0u) != 0 ||
        recovered_fb_typeinfo_f32_compare_ctx(&f_hi, &f_lo, 0u, 0u) != 1 ||
        recovered_fb_typeinfo_f64_compare(&d_lo, &d_hi) != -1 ||
        recovered_fb_typeinfo_f64_compare(&d_hi, &d_hi) != 0 ||
        recovered_fb_typeinfo_f64_compare_ctx(&d_hi, &d_lo, 0u, 0u) != 1) {
        return false;
    }

    const FrostbiteCoreFieldKey13_32 fk1{0x11u, 0x22u, 0x33u, 0x44u, {}};
    const FrostbiteCoreFieldKey13_32 fk2{0x11u, 0x22u, 0x33u, 0x44u, {}};
    const FrostbiteCoreFieldKey13_32 fk3{0x11u, 0x22u, 0x33u, 0x55u, {}};
    if (recovered_fb_field_key13_equals(&fk1, &fk2) != 1u ||
        recovered_fb_field_key13_equals(&fk1, &fk3) != 0u) {
        return false;
    }

    // 6. CorePoolFree freelist push + fallback
    const std::uint32_t pool_hdr_va = kFbGuestBaseVa + 0x300u;
    const std::uint32_t pool_start_va = kFbGuestBaseVa + 0x400u;
    const std::uint32_t pool_end_va = kFbGuestBaseVa + 0x500u;
    const std::uint32_t prev_head_va = kFbGuestBaseVa + 0x480u;
    const std::uint32_t in_pool_ptr = kFbGuestBaseVa + 0x420u;
    const std::uint32_t ext_ptr = kFbGuestBaseVa + 0x900u;
    fb_mock_write_u32(pool_hdr_va + 0x10u, prev_head_va);
    const FrostbiteCorePoolState32 pool_state{pool_hdr_va, pool_start_va, pool_end_va};

    recovered_fb_core_pool_free(in_pool_ptr, &pool_state, &ops);
    if (fb_mock_read_u32(pool_hdr_va + 0x10u) != in_pool_ptr ||
        fb_mock_read_u32(in_pool_ptr) != prev_head_va ||
        g_fb_core.fallback_free_calls != 0) {
        return false;
    }
    recovered_fb_core_pool_free(ext_ptr, &pool_state, &ops);
    if (g_fb_core.fallback_free_calls != 1 || g_fb_core.last_fallback_va != ext_ptr) {
        return false;
    }

    // 7. BitStream init & seek
    const std::uint32_t bs_buf_va = kFbGuestBaseVa + 0x600u;
    const std::uint32_t bs_obj_va = kFbGuestBaseVa + 0x620u;
    fb_mock_write_u32(bs_buf_va + 0u, 0x78563412u);
    fb_mock_write_u32(bs_buf_va + 4u, 0xEFCDAB89u);
    FrostbiteCoreBitStream32 bs{};
    recovered_fb_bitstream_init_write(&bs, bs_buf_va, 8u, 0u, &ops);
    if (bs.bit_capacity != 64u || bs.current_word != 0x12345678u || bs.bit_pos != 0u) {
        return false;
    }
    bs.current_word = 0xCAFEBABEu;
    std::memcpy(&g_fb_core.ram[bs_obj_va - kFbGuestBaseVa], &bs, sizeof(bs));
    const FrostbiteCoreBitStreamHandle32 bs_handle{0u, bs_obj_va};
    recovered_fb_bitstream_seek_bit(&bs_handle, 32u, &ops);
    if (fb_mock_read_u32(bs_buf_va + 0u) != 0xBEBAFECAu ||
        fb_mock_read_u32(bs_obj_va + 0x14u) != bs_buf_va + 4u ||
        fb_mock_read_u32(bs_obj_va + 0x18u) != 32u ||
        fb_mock_read_u32(bs_obj_va + 0x10u) != 0x89ABCDEFu) {
        return false;
    }

    // 8. StringBuilder append (cstr + range)
    const std::uint32_t sb_buf_va = kFbGuestBaseVa + 0x700u;
    const std::uint32_t sb_src1_va = kFbGuestBaseVa + 0x780u;
    const std::uint32_t sb_src2_va = kFbGuestBaseVa + 0x790u;
    fb_mock_write_cstr(sb_src1_va, "BFBC2");
    fb_mock_write_cstr(sb_src2_va, ":x64!");
    FrostbiteCoreStringBuilder32 sb{sb_buf_va, sb_buf_va};
    recovered_fb_strbuilder_append_cstr(&sb, sb_src1_va, &ops);
    recovered_fb_strbuilder_append_range(&sb, sb_src2_va, sb_src2_va + 4u, &ops);
    if (sb.cursor_va != sb_buf_va + 9u ||
        std::strcmp(reinterpret_cast<const char*>(&g_fb_core.ram[sb_buf_va - kFbGuestBaseVa]),
                    "BFBC2:x64") != 0) {
        return false;
    }

    // 9. HashTable::load_factor
    FrostbiteCoreHashTable32 ht{};
    ht.buckets_begin_va = 0x20000u;
    ht.buckets_end_va = 0x20040u; // 16 buckets
    ht.element_count = 12u;
    const float lf = recovered_fb_hashtable_load_factor(&ht);
    if (std::fabs(lf - 0.75f) > 1e-6f) {
        return false;
    }

    // 10. EASTL tolower & norm_slashes
    const std::uint32_t path_va = kFbGuestBaseVa + 0x800u;
    const char* raw_path = "Data/Levels\\MP_001/Level.FBRB";
    const std::uint32_t path_len = static_cast<std::uint32_t>(std::strlen(raw_path));
    fb_mock_write_cstr(path_va, raw_path);
    const FrostbiteCoreStringRange32 path_range{path_va, path_va + path_len};
    recovered_fb_eastl_str_tolower(&path_range, &ops);
    recovered_fb_eastl_str_norm_slashes(&path_range, static_cast<std::uint8_t>('/'), &ops);
    return std::strcmp(
               reinterpret_cast<const char*>(&g_fb_core.ram[path_va - kFbGuestBaseVa]),
               "data/levels/mp_001/level.fbrb") == 0;
}

// ---------------------------------------------------------------------------
// Modules 25 & 26: engine_bulk_leaves_3 & engine_bulk_leaves_4 (1000 functions)
// ---------------------------------------------------------------------------

bool check_engine_bulk_leaves_3_and_4() {
    // --- engine_bulk_leaves_3 ---
    EngineBulkLeaves3Object obj3{};
    EngineBulkLeaves3Object src3{};
    std::memset(&obj3, 0, sizeof(obj3));
    std::memset(&src3, 0, sizeof(src3));

    // SSA expression (return_pure_expr_u32: branchless min(words[6], words[5] - 1))
    obj3.words[5u] = 10u;
    obj3.words[6u] = 4u;
    if (bulk_leaf_00505d90(&obj3) != 4u) {
        return false;
    }
    obj3.words[6u] = 20u;
    if (bulk_leaf_00505d90(&obj3) != 9u) {
        return false;
    }

    // Field initializer (init_this_fields_void)
    src3.words[0u] = 0x11223344u;
    src3.words[1u] = 0x55667788u;
    obj3.words[6u] = 0xAA00BBCCu;
    bulk_leaf_0098d640(&obj3, &src3);
    if (obj3.words[14u] != 0x11223344u ||
        obj3.words[15u] != 0x55667788u ||
        obj3.words[6u] != 0xAA01BBCCu) {
        return false;
    }

    // Guarded null-check branches (1-level and 2-level 64-bit pointer chains)
    obj3.words[0u] = 0xCAFE1234u;
    EngineBulkLeaves3ChainHost host3{};
    EngineBulkLeaves3ChainHost2 host3_2{};
    std::memset(&host3, 0, sizeof(host3));
    std::memset(&host3_2, 0, sizeof(host3_2));
    if (bulk_leaf_0061d290(&host3) != 0u || bulk_leaf_0054a4c0(&host3_2) != nullptr) {
        return false;
    }
    host3.ptrs[0u] = &obj3;
    host3_2.ptrs[0u] = &host3;
    if (bulk_leaf_0061d290(&host3) != 0xCAFE1234u ||
        bulk_leaf_0054a4c0(&host3_2) != &obj3) {
        return false;
    }

    // EASTL fill & copy loops (3-word fill, 4-word copy)
    const std::uint32_t fill3_val[3] = {0xAAu, 0xBBu, 0xCCu};
    std::uint32_t fill3_buf[6] = {};
    bulk_leaf_004ee770(fill3_buf, fill3_buf + 6, fill3_val);
    if (fill3_buf[0] != 0xAAu || fill3_buf[2] != 0xCCu ||
        fill3_buf[3] != 0xAAu || fill3_buf[5] != 0xCCu) {
        return false;
    }
    const std::uint32_t copy3_src[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    std::uint32_t copy3_dst[8] = {};
    bulk_leaf_005c5130(copy3_src, copy3_src + 8, copy3_dst);
    if (std::memcmp(copy3_src, copy3_dst, sizeof(copy3_src)) != 0) {
        return false;
    }

    // --- engine_bulk_leaves_4 ---
    EngineBulkLeaves4Object obj4{};
    std::memset(&obj4, 0, sizeof(obj4));

    // SSA expression (return_pure_expr_u32: ((arg0 + 5) & ~3) * 4 + 0x38)
    if (bulk_leaf_00a8f8c0(&obj4, 10u) != 104u) {
        return false;
    }

    // Guarded branch_cmp_return_u8
    obj4.words[5u] = 0x00000100u; // byte0 == 0 -> false
    if (bulk_leaf_010c8a80(&obj4) != 0u) {
        return false;
    }
    obj4.words[5u] = 0x00000101u; // byte0 != 0 && byte1 != 0 -> true
    if (bulk_leaf_010c8a80(&obj4) != 1u) {
        return false;
    }

    // Field initializer (init_this_fields_ret_this)
    obj4.words[6u] = 0xFFFFFFFFu;
    obj4.words[12u] = 0xFF000000u;
    if (bulk_leaf_00ad0360(&obj4) != &obj4 ||
        obj4.words[0u] != 0x01456114u ||
        obj4.words[6u] != 0xFFFFFFFEu ||
        obj4.words[12u] != 0xFF000001u) {
        return false;
    }

    // Guarded 2-level null-check pointer chain
    obj4.words[2u] = 0x98765432u;
    EngineBulkLeaves4ChainHost host4{};
    EngineBulkLeaves4ChainHost2 host4_2{};
    std::memset(&host4, 0, sizeof(host4));
    std::memset(&host4_2, 0, sizeof(host4_2));
    if (bulk_leaf_01077a00(&host4_2) != 0u) {
        return false;
    }
    host4_2.ptrs[70u] = &host4;
    if (bulk_leaf_01077a00(&host4_2) != 0u) {
        return false;
    }
    host4.ptrs[2u] = &obj4;
    if (bulk_leaf_01077a00(&host4_2) != 0x98765432u) {
        return false;
    }

    // EASTL fill, copy, and copy-backward loops
    const std::uint32_t fill4_val[2] = {0x1357u, 0x2468u};
    std::uint32_t fill4_buf[6] = {};
    bulk_leaf_0106f290(fill4_buf, fill4_buf + 6, fill4_val);
    if (fill4_buf[0] != 0x1357u || fill4_buf[1] != 0x2468u ||
        fill4_buf[4] != 0x1357u || fill4_buf[5] != 0x2468u) {
        return false;
    }
    const std::uint32_t copy4_src[8] = {10u, 20u, 30u, 40u, 50u, 60u, 70u, 80u};
    std::uint32_t copy4_dst[8] = {};
    bulk_leaf_00b3b060(copy4_src, copy4_src + 8, copy4_dst);
    if (std::memcmp(copy4_src, copy4_dst, sizeof(copy4_src)) != 0) {
        return false;
    }
    std::uint32_t bwd_buf[6] = {100u, 200u, 300u, 400u, 0u, 0u};
    bulk_leaf_00c45190(bwd_buf, bwd_buf + 4, bwd_buf + 6);
    return (bwd_buf[2] == 100u && bwd_buf[3] == 200u &&
            bwd_buf[4] == 300u && bwd_buf[5] == 400u);
}

// ---------------------------------------------------------------------------
// Module 27: frostbite_math_and_io (38 core math, hashing & archive/bitstream functions)
// ---------------------------------------------------------------------------

constexpr std::uint32_t kFbMathIoBaseVa = 0x00200000u;
constexpr std::size_t kFbMathIoRamSize = 8192u;

struct FbMathIoMockState {
    std::uint8_t ram[kFbMathIoRamSize] = {};
};

FbMathIoMockState g_fb_math_io;

std::uint8_t fb_mio_read_u8(std::uint32_t va) {
    if (va < kFbMathIoBaseVa || (va - kFbMathIoBaseVa) >= kFbMathIoRamSize) {
        return 0u;
    }
    return g_fb_math_io.ram[va - kFbMathIoBaseVa];
}

void fb_mio_write_u8(std::uint32_t va, std::uint8_t value) {
    if (va >= kFbMathIoBaseVa && (va - kFbMathIoBaseVa) < kFbMathIoRamSize) {
        g_fb_math_io.ram[va - kFbMathIoBaseVa] = value;
    }
}

std::uint32_t fb_mio_read_u32(std::uint32_t va) {
    if (va < kFbMathIoBaseVa || (va - kFbMathIoBaseVa + 4u) > kFbMathIoRamSize) {
        return 0u;
    }
    std::uint32_t v = 0u;
    std::memcpy(&v, &g_fb_math_io.ram[va - kFbMathIoBaseVa], sizeof(v));
    return v;
}

void fb_mio_write_u32(std::uint32_t va, std::uint32_t value) {
    if (va >= kFbMathIoBaseVa && (va - kFbMathIoBaseVa + 4u) <= kFbMathIoRamSize) {
        std::memcpy(&g_fb_math_io.ram[va - kFbMathIoBaseVa], &value, sizeof(value));
    }
}

void fb_mio_write_cstr(std::uint32_t va, const char* s) {
    const std::size_t n = std::strlen(s) + 1u;
    if (va >= kFbMathIoBaseVa && (va - kFbMathIoBaseVa + n) <= kFbMathIoRamSize) {
        std::memcpy(&g_fb_math_io.ram[va - kFbMathIoBaseVa], s, n);
    }
}

bool check_frostbite_math_and_io() {
    std::memset(&g_fb_math_io, 0, sizeof(g_fb_math_io));

    FrostbiteMathIoRuntimeOps ops{};
    ops.read_u8 = &fb_mio_read_u8;
    ops.write_u8 = &fb_mio_write_u8;
    ops.read_u32 = &fb_mio_read_u32;
    ops.write_u32 = &fb_mio_write_u32;

    // 1. Float select & Vec3 operations
    if (!approx_eq(recovered_fb_math_select_f32(1.0f, 10.0f, -5.0f), 10.0f) ||
        !approx_eq(recovered_fb_math_select_f32(-0.5f, 10.0f, -5.0f), -5.0f)) {
        return false;
    }
    const FrostbiteMathIoVec3 va{1.0f, -2.0f, 3.0f, 0.0f};
    const FrostbiteMathIoVec3 vb{4.0f, 5.0f, -6.0f, 0.0f};
    FrostbiteMathIoVec3 vneg{};
    recovered_fb_vec3_negate(&va, &vneg);
    if (!approx_eq(vneg.x, -1.0f) || !approx_eq(vneg.y, 2.0f) || !approx_eq(vneg.z, -3.0f)) {
        return false;
    }
    if (recovered_fb_vec3_equals(&va, &va) != 1u ||
        recovered_fb_vec3_equals(&va, &vb) != 0u ||
        recovered_fb_vec3_not_equals(&va, &vb) != 1u ||
        recovered_fb_vec3_not_equals(&va, &va) != 0u) {
        return false;
    }
    if (!approx_eq(recovered_fb_vec3_dot(&va, &vb), -24.0f)) {
        return false;
    }
    FrostbiteMathIoVec3 vcross{};
    recovered_fb_vec3_cross(&vcross, &va, &vb);
    if (!approx_eq(vcross.x, -3.0f) || !approx_eq(vcross.y, 18.0f) || !approx_eq(vcross.z, 13.0f)) {
        return false;
    }

    // 2. Vec4 & Mat4 transpose
    const FrostbiteMathIoVec4 r0{1.0f, 2.0f, 3.0f, 4.0f};
    const FrostbiteMathIoVec4 r1{5.0f, 6.0f, 7.0f, 8.0f};
    const FrostbiteMathIoVec4 r2{9.0f, 10.0f, 11.0f, 12.0f};
    const FrostbiteMathIoVec4 r3{13.0f, 14.0f, 15.0f, 16.0f};
    FrostbiteMathIoMat4 mat{};
    recovered_fb_mat4_init(&mat, &r0, &r1, &r2, &r3);
    FrostbiteMathIoMat4 mt{};
    recovered_fb_mat4_transpose_sse(
        &mt.rows[0], &mt.rows[1], &mt.rows[2], &mt.rows[3],
        &mat.rows[0], &mat.rows[1], &mat.rows[2], &mat.rows[3]);
    if (!approx_eq(mt.rows[0].x, 1.0f) || !approx_eq(mt.rows[0].y, 5.0f) ||
        !approx_eq(mt.rows[0].z, 9.0f) || !approx_eq(mt.rows[0].w, 13.0f) ||
        !approx_eq(mt.rows[3].x, 4.0f) || !approx_eq(mt.rows[3].w, 16.0f)) {
        return false;
    }

    FrostbiteMathIoVec4 v4add{}, v4sub{}, v4sc{}, v4lerp{};
    recovered_fb_vec4_add(&r0, &v4add, &r1);
    recovered_fb_vec4_sub(&r1, &v4sub, &r0);
    recovered_fb_vec4_scale(&r0, &v4sc, 2.0f);
    recovered_fb_vec4_scale_in_place(&v4sc, 0.5f);
    recovered_fb_vec4_lerp(&v4lerp, &r0, &r1, 0.25f);
    if (!approx_eq(v4add.x, 6.0f) || !approx_eq(v4add.w, 12.0f) ||
        !approx_eq(v4sub.x, 4.0f) || !approx_eq(v4sub.w, 4.0f) ||
        !approx_eq(v4sc.x, 1.0f) || !approx_eq(v4sc.w, 4.0f) ||
        !approx_eq(recovered_fb_vec4_dot(&r0, &r1), 70.0f) ||
        !approx_eq(v4lerp.x, 2.0f) || !approx_eq(v4lerp.w, 5.0f)) {
        return false;
    }

    // 3. LinearTransform & AxisAlignedBox
    const FrostbiteMathIoVec3 lt_left{2.0f, 0.0f, 0.0f, 0.0f};
    const FrostbiteMathIoVec3 lt_up{0.0f, 3.0f, 0.0f, 0.0f};
    const FrostbiteMathIoVec3 lt_fwd{0.0f, 0.0f, 4.0f, 0.0f};
    const FrostbiteMathIoVec3 lt_trans{10.0f, 20.0f, 30.0f, 0.0f};
    FrostbiteMathIoLinearTransform xf{};
    recovered_fb_linear_transform_init(&xf, &lt_left, &lt_up, &lt_fwd, &lt_trans);

    const FrostbiteMathIoVec3 pt{1.0f, 2.0f, 3.0f, 0.0f};
    FrostbiteMathIoVec3 pt_out{}, dir_out{};
    recovered_fb_linear_transform_point(&pt_out, &pt, &xf);
    recovered_fb_linear_transform_normal(&dir_out, &pt, &xf);
    if (!approx_eq(pt_out.x, 12.0f) || !approx_eq(pt_out.y, 26.0f) || !approx_eq(pt_out.z, 42.0f) ||
        !approx_eq(dir_out.x, 2.0f) || !approx_eq(dir_out.y, 6.0f) || !approx_eq(dir_out.z, 12.0f)) {
        return false;
    }

    FrostbiteMathIoMat3x4 m34{};
    recovered_fb_linear_transform_transpose_3x4(&xf, &m34);
    if (!approx_eq(m34.rows[0].x, 2.0f) || !approx_eq(m34.rows[0].w, 10.0f) ||
        !approx_eq(m34.rows[1].y, 3.0f) || !approx_eq(m34.rows[1].w, 20.0f) ||
        !approx_eq(m34.rows[2].z, 4.0f) || !approx_eq(m34.rows[2].w, 30.0f)) {
        return false;
    }

    const FrostbiteMathIoVec3 box_min{-1.0f, -2.0f, -3.0f, 0.0f};
    const FrostbiteMathIoVec3 box_max{1.0f, 2.0f, 3.0f, 0.0f};
    const FrostbiteMathIoVec3 box_pt{5.0f, -4.0f, 2.0f, 0.0f};
    FrostbiteMathIoAxisAlignedBox box{};
    recovered_fb_aabb_init(&box, &box_min, &box_max);
    recovered_fb_aabb_add_point_sse(&box, &box_pt);
    FrostbiteMathIoVec3 box_sz{};
    recovered_fb_aabb_size(&box, &box_sz);
    if (!approx_eq(box.min_pt.y, -4.0f) || !approx_eq(box.max_pt.x, 5.0f) ||
        !approx_eq(box_sz.x, 6.0f) || !approx_eq(box_sz.y, 6.0f) || !approx_eq(box_sz.z, 6.0f)) {
        return false;
    }

    // 4. Hashing (DJB2-XOR, CI, slot, FNV-1a) & IEEE 802.3 CRC32 table
    const std::uint32_t h_lo = recovered_fb_hash_djb2_xor("frostbite");
    const std::uint32_t h_ci = recovered_fb_hash_djb2_xor_ci("FROSTBITE");
    if (h_lo == 0u || h_lo != h_ci) {
        return false;
    }
    FrostbiteMathIoHashResult32 hres{};
    recovered_fb_hash_ci_store(&hres, "FrostBite");
    if (hres.hash_value != h_lo) {
        return false;
    }

    const std::uint32_t str_va = kFbMathIoBaseVa + 0x100u;
    fb_mio_write_cstr(str_va, "frostbite");
    const FrostbiteMathIoCStringSlot32 cslot{str_va};
    if (recovered_fb_hash_cstr_slot_djb2(&cslot, &ops) != h_lo ||
        recovered_fb_hash_cstr_slot_bucket(&cslot, 64u, &ops) != (h_lo % 64u)) {
        return false;
    }

    const std::uint32_t fnv_a = recovered_fb_hash_fnv1a_cstr("BFBC2");
    const std::uint32_t fnv_b = recovered_fb_hash_fnv1a_cstr("BFBC2");
    const std::uint32_t fnv_c = recovered_fb_hash_fnv1a_cstr("BFBC3");
    if (fnv_a == 0u || fnv_a != fnv_b || fnv_a == fnv_c) {
        return false;
    }

    const std::uint32_t crc_table_va = kFbMathIoBaseVa + 0x400u;
    if (recovered_fb_crc32_init_table(0xCAFE0001u, crc_table_va, &ops) != 0xCAFE0001u ||
        fb_mio_read_u32(crc_table_va + 0u * 4u) != 0x00000000u ||
        fb_mio_read_u32(crc_table_va + 1u * 4u) != 0x77073096u ||
        fb_mio_read_u32(crc_table_va + 255u * 4u) != 0x2D02EF8Du) {
        return false;
    }

    // 5. u64 endian swap
    const std::uint32_t swap_va = kFbMathIoBaseVa + 0x900u;
    fb_mio_write_u32(swap_va + 0u, 0x11223344u);
    fb_mio_write_u32(swap_va + 4u, 0x55667788u);
    fb_mio_write_u32(swap_va + 8u, 0xAABBCCDDu);
    fb_mio_write_u32(swap_va + 12u, 0x01020304u);
    recovered_fb_endian_swap_u64_array(swap_va, 2u, &ops);
    if (fb_mio_read_u32(swap_va + 0u) != 0x88776655u ||
        fb_mio_read_u32(swap_va + 4u) != 0x44332211u ||
        fb_mio_read_u32(swap_va + 8u) != 0x04030201u ||
        fb_mio_read_u32(swap_va + 12u) != 0xDDCCBBAAu) {
        return false;
    }

    // 6. RefPack big-endian header size parser (3-byte & 4-byte variants)
    const std::uint32_t rp3_va = kFbMathIoBaseVa + 0x940u;
    const std::uint8_t rp3_bytes[5] = {0x10u, 0xFBu, 0x01u, 0x23u, 0x45u};
    for (std::uint32_t i = 0u; i < 5u; ++i) {
        fb_mio_write_u8(rp3_va + i, rp3_bytes[i]);
    }
    if (recovered_fb_archive_read_be_header_size(rp3_va, &ops) != 0x012345u) {
        return false;
    }
    const std::uint32_t rp4_va = kFbMathIoBaseVa + 0x960u;
    const std::uint8_t rp4_bytes[10] = {
        0x91u, 0xFBu, 0x00u, 0x00u, 0x00u, 0x00u, 0x12u, 0x34u, 0x56u, 0x78u};
    for (std::uint32_t i = 0u; i < 10u; ++i) {
        fb_mio_write_u8(rp4_va + i, rp4_bytes[i]);
    }
    if (recovered_fb_archive_read_be_header_size(rp4_va, &ops) != 0x12345678u) {
        return false;
    }

    // 7. Big-endian GUID reader
    const std::uint32_t guid_va = kFbMathIoBaseVa + 0x980u;
    const std::uint8_t guid_be[16] = {
        0x12u, 0x34u, 0x56u, 0x78u,
        0x9Au, 0xBCu, 0xDEu, 0xF0u,
        0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u};
    for (std::uint32_t i = 0u; i < 16u; ++i) {
        fb_mio_write_u8(guid_va + i, guid_be[i]);
    }
    FrostbiteMathIoGuidStream32 gstream{};
    gstream.cursor_va = guid_va;
    FrostbiteMathIoGuid32 guid{};
    recovered_fb_guid_read_be(&gstream, &guid, &ops);
    if (guid.data1 != 0x12345678u || guid.data2 != 0x9ABCu || guid.data3 != 0xDEF0u ||
        guid.data4[0] != 0x01u || guid.data4[7] != 0x08u) {
        return false;
    }

    // 8. Big-endian BitStream init, read across word boundary, advance, handle skip/seek, write seek
    const std::uint32_t bs_buf_va = kFbMathIoBaseVa + 0xA00u;
    const std::uint32_t bs_obj_va = kFbMathIoBaseVa + 0xA40u;
    // Big-endian words: 0xABCDEF12, 0x3456789A (stored little-endian in guest RAM)
    fb_mio_write_u32(bs_buf_va + 0u, 0x12EFCDABu);
    fb_mio_write_u32(bs_buf_va + 4u, 0x9A785634u);
    FrostbiteMathIoBitStream32 bs{};
    recovered_fb_bitstream_init_read(&bs, bs_buf_va, 64u, &ops);
    if (bs.current_word != 0xABCDEF12u || bs.bit_pos != 0u || bs.flags != 0u) {
        return false;
    }
    const std::uint32_t b1 = recovered_fb_bitstream_read_bits(&bs, 12u, &ops);
    const std::uint32_t b2 = recovered_fb_bitstream_read_bits(&bs, 24u, &ops); // crosses 32-bit boundary!
    if (b1 != 0xABCu || b2 != 0xDEF123u || bs.bit_pos != 36u) {
        return false;
    }
    recovered_fb_bitstream_advance_bits(&bs, 4u, &ops); // now at bit 40 -> byte 0x56
    if (bs.bit_pos != 40u || (bs.current_word >> 24u) != 0x56u) {
        return false;
    }

    std::memcpy(&g_fb_math_io.ram[bs_obj_va - kFbMathIoBaseVa], &bs, sizeof(bs));
    const FrostbiteMathIoBitStreamHandle32 bsh{0u, bs_obj_va};
    if (recovered_fb_bitstream_handle_skip_bits(&bsh, 8u, &ops) != 1u ||
        fb_mio_read_u32(bs_obj_va + 0x18u) != 48u) {
        return false;
    }
    recovered_fb_bitstream_handle_seek_read(&bsh, 16u, &ops);
    if (fb_mio_read_u32(bs_obj_va + 0x18u) != 16u ||
        (fb_mio_read_u32(bs_obj_va + 0x10u) >> 16u) != 0xEF12u) {
        return false;
    }

    bs.word_cursor_va = bs_buf_va;
    bs.current_word = 0xDEADBEEFu;
    recovered_fb_bitstream_write_seek(&bs, 32u, &ops);
    if (fb_mio_read_u32(bs_buf_va) != 0xEFBEADDEu ||
        bs.word_cursor_va != bs_buf_va + 4u ||
        bs.current_word != 0x3456789Au) {
        return false;
    }

    // 9. Path slash normalization
    char norm_path[64] = "Data/Levels\\MP_001/Level.FBRB";
    recovered_fb_path_normalize_slashes(norm_path, '/');
    return std::strcmp(norm_path, "Data/Levels/MP_001/Level.FBRB") == 0;
}

// ---------------------------------------------------------------------------
// Modules 28 & 29: engine_bulk_leaves_5 & engine_bulk_leaves_6 (980 functions)
// ---------------------------------------------------------------------------

struct Low4GArena {
    std::uint8_t* base = nullptr;
    std::size_t size = 0;

    explicit Low4GArena(std::size_t sz) : size(sz) {
        for (std::uintptr_t addr = 0x10000000ull; addr < 0x70000000ull; addr += 0x00100000ull) {
            void* p = ::VirtualAlloc(
                reinterpret_cast<LPVOID>(addr),
                sz,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE);
            if (p != nullptr && reinterpret_cast<std::uintptr_t>(p) + sz <= 0xFFFFFFFFull) {
                base = static_cast<std::uint8_t*>(p);
                std::memset(base, 0, sz);
                break;
            }
            if (p != nullptr) {
                ::VirtualFree(p, 0, MEM_RELEASE);
            }
        }
    }

    ~Low4GArena() {
        if (base != nullptr) {
            ::VirtualFree(base, 0, MEM_RELEASE);
        }
    }
};

inline std::uint32_t ptr_to_u32(const void* p) {
    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));
}

bool check_engine_bulk_leaves_5_and_6() {
    Low4GArena arena(65536u);
    if (arena.base == nullptr) {
        return false;
    }

    // --- engine_bulk_leaves_5 ---
    EngineBulkLeaves5Object obj5{};
    std::memset(&obj5, 0, sizeof(obj5));
    obj5.words[3u] = 0xCAFEBABEu;
    obj5.words[41u] = 0x3F800000u; // 1.0f
    obj5.words[131u] = 0x40400000u; // 3.0f
    obj5.words[21u] = 0x40A00000u; // 5.0f

    // Indexed getter, branch SSA u32, x87 f32 getter, pointer chain f32 getters
    if (bulk_leaf_006ca310(&obj5, 3u) != 0xCAFEBABEu ||
        bulk_leaf_00409d60(&obj5, 0u) != 0x10u ||
        bulk_leaf_00409d60(&obj5, 0x20u) != 0x30u ||
        bulk_leaf_00531410(&obj5) != 0x3F800000u) {
        return false;
    }

    EngineBulkLeaves5ChainHost host5{};
    EngineBulkLeaves5ChainHost2 host5_2{};
    std::memset(&host5, 0, sizeof(host5));
    std::memset(&host5_2, 0, sizeof(host5_2));
    host5.ptrs[25u] = &obj5;
    host5.ptrs[16u] = &obj5;
    host5_2.ptrs[2u] = &host5;
    if (bulk_leaf_0053ee10(&host5) != 0x40400000u ||
        bulk_leaf_006cd680(&host5_2) != 0x40A00000u) {
        return false;
    }

    // SSA mutator (mutate_this_ssa)
    obj5.words[6u] = 0x11223344u;
    bulk_leaf_0042bfd0(&obj5, 0x11112222u, 0xABu, 0x00123456u);
    if (obj5.words[5u] != 0x11112222u || obj5.words[6u] != 0xAB123456u) {
        return false;
    }

    // EASTL binary search (upper_bound u32)
    const std::uint32_t bs5_arr[5] = {10u, 20u, 30u, 40u, 50u};
    const std::uint32_t bs5_key = 30u;
    if (bulk_leaf_0044c2d0(bs5_arr, bs5_arr + 5, &bs5_key) != bs5_arr + 3) {
        return false;
    }

    // EASTL RB-tree find (in low-4GB arena: tree[3]=root, node[0]=right, node[1]=left, node[4]=key)
    auto* rb5_tree = reinterpret_cast<std::uint32_t*>(arena.base + 0x0100u);
    auto* rb5_root = reinterpret_cast<std::uint32_t*>(arena.base + 0x0140u);
    auto* rb5_left = reinterpret_cast<std::uint32_t*>(arena.base + 0x0180u);
    auto* rb5_right = reinterpret_cast<std::uint32_t*>(arena.base + 0x01C0u);
    rb5_root[0u] = ptr_to_u32(rb5_right);
    rb5_root[1u] = ptr_to_u32(rb5_left);
    rb5_root[4u] = 20u;
    rb5_left[4u] = 10u;
    rb5_right[4u] = 30u;
    rb5_tree[3u] = ptr_to_u32(rb5_root);

    std::uint32_t rb5_out = 0u;
    const std::uint32_t rb5_k_hit = 30u;
    const std::uint32_t rb5_k_miss = 25u;
    if (bulk_leaf_004149c0(rb5_tree, &rb5_out, &rb5_k_hit) != &rb5_out ||
        rb5_out != ptr_to_u32(rb5_right)) {
        return false;
    }
    bulk_leaf_004149c0(rb5_tree, &rb5_out, &rb5_k_miss);
    if (rb5_out != ptr_to_u32(rb5_tree + 1u)) {
        return false;
    }

    // EASTL hash-table find (in low-4GB arena: htable[1]=buckets, htable[2]=bcount, node[0]=key, node[2]=next)
    auto* ht5 = reinterpret_cast<std::uint32_t*>(arena.base + 0x0200u);
    auto* ht5_buckets = reinterpret_cast<std::uint32_t*>(arena.base + 0x0240u);
    auto* ht5_n1 = reinterpret_cast<std::uint32_t*>(arena.base + 0x0280u);
    auto* ht5_n2 = reinterpret_cast<std::uint32_t*>(arena.base + 0x02C0u);
    ht5_n1[0u] = 5u;
    ht5_n1[2u] = ptr_to_u32(ht5_n2);
    ht5_n2[0u] = 9u;
    ht5_n2[2u] = 0u;
    ht5_buckets[1u] = ptr_to_u32(ht5_n1); // 5 % 4 == 1, 9 % 4 == 1
    ht5_buckets[4u] = 0x11111111u;        // end bucket sentinel
    ht5[1u] = ptr_to_u32(ht5_buckets);
    ht5[2u] = 4u;

    std::uint32_t ht5_out[2] = {};
    const std::uint32_t ht5_k_hit = 9u;
    const std::uint32_t ht5_k_miss = 13u;
    if (bulk_leaf_0041b340(ht5, ht5_out, &ht5_k_hit) != ht5_out ||
        ht5_out[0u] != ptr_to_u32(ht5_n2) ||
        ht5_out[1u] != ptr_to_u32(ht5_buckets + 1u)) {
        return false;
    }
    bulk_leaf_0041b340(ht5, ht5_out, &ht5_k_miss);
    if (ht5_out[0u] != 0x11111111u || ht5_out[1u] != ptr_to_u32(ht5_buckets + 4u)) {
        return false;
    }

    // EASTL uninit copy, uninit copy out, uninit fill_n, remove_copy
    const std::uint32_t u5_src[4] = {1u, 2u, 3u, 4u};
    std::uint32_t u5_dst[4] = {};
    bulk_leaf_0041a9b0(u5_src, u5_src + 4, u5_dst);
    if (std::memcmp(u5_src, u5_dst, sizeof(u5_src)) != 0) {
        return false;
    }
    std::uint32_t* u5_out_end = nullptr;
    std::uint32_t u5_dst2[4] = {};
    bulk_leaf_00414b40(&u5_out_end, u5_src, u5_src + 4, u5_dst2);
    if (u5_out_end != u5_dst2 + 4 || std::memcmp(u5_src, u5_dst2, sizeof(u5_src)) != 0) {
        return false;
    }
    const std::uint32_t fill5_val[2] = {0xAAu, 0xBBu};
    std::uint32_t fill5_buf[6] = {};
    bulk_leaf_0041a9e0(fill5_buf, 3u, fill5_val);
    if (fill5_buf[0] != 0xAAu || fill5_buf[1] != 0xBBu ||
        fill5_buf[4] != 0xAAu || fill5_buf[5] != 0xBBu) {
        return false;
    }
    const std::uint32_t rm5_src[5] = {1u, 7u, 2u, 7u, 3u};
    const std::uint32_t rm5_val = 7u;
    std::uint32_t rm5_dst[5] = {};
    std::uint32_t* rm5_end = bulk_leaf_00583740(rm5_src, rm5_src + 5, rm5_dst, &rm5_val);
    if (rm5_end != rm5_dst + 3 || rm5_dst[0] != 1u || rm5_dst[1] != 2u || rm5_dst[2] != 3u) {
        return false;
    }

    // EASTL vector erase (in low-4GB arena: 4 elements of 2 u32s, erase index [1..2))
    auto* vec5_buf = reinterpret_cast<std::uint32_t*>(arena.base + 0x0400u);
    for (std::uint32_t i = 0u; i < 8u; ++i) {
        vec5_buf[i] = 100u + i;
    }
    obj5.words[1u] = ptr_to_u32(vec5_buf + 8u);
    if (bulk_leaf_0041bd00(&obj5, vec5_buf + 2u, vec5_buf + 4u) != vec5_buf + 2u ||
        obj5.words[1u] != ptr_to_u32(vec5_buf + 6u) ||
        vec5_buf[2u] != 104u || vec5_buf[3u] != 105u ||
        vec5_buf[4u] != 106u || vec5_buf[5u] != 107u) {
        return false;
    }

    // --- engine_bulk_leaves_6 ---
    EngineBulkLeaves6Object obj6{};
    std::memset(&obj6, 0, sizeof(obj6));
    obj6.words[4u] = 0xDEADC0DEu;
    obj6.words[5u] = 0x41200000u; // 10.0f
    obj6.words[138u] = 0x40000000u; // 2.0f

    if (bulk_leaf_00d4de20(&obj6, 2u) != 0xDEADC0DEu ||
        bulk_leaf_00c799b0(&obj6, 10u, 20u) != 10u ||
        bulk_leaf_00c799b0(&obj6, 30u, 20u) != 20u ||
        bulk_leaf_00c101d0(&obj6) != 0x40000000u) {
        return false;
    }

    EngineBulkLeaves6ChainHost host6{};
    std::memset(&host6, 0, sizeof(host6));
    host6.ptrs[2u] = &obj6;
    if (bulk_leaf_00cb1bd0(&host6) != 0x41200000u) {
        return false;
    }

    // Field initializer / mutator
    obj6.words[5u] = 0x12340001u;
    obj6.words[6u] = 0x12340002u;
    obj6.words[14u] = 0xAABBCCFFu;
    bulk_leaf_013355b0(&obj6, 0x55667788u);
    if (obj6.words[8u] != 0x12340001u ||
        obj6.words[13u] != 0x12340002u ||
        obj6.words[9u] != 0u ||
        obj6.words[10u] != 0x55667788u ||
        obj6.words[14u] != 0xAABBCC00u) {
        return false;
    }

    // EASTL binary search (lower_bound on 2-word stride)
    const std::uint32_t bs6_arr[8] = {10u, 1u, 20u, 2u, 30u, 3u, 40u, 4u};
    const std::uint32_t bs6_key = 30u;
    if (bulk_leaf_00b26100(bs6_arr, bs6_arr + 8, &bs6_key) != bs6_arr + 4) {
        return false;
    }

    // EASTL RB-tree find in shard 6
    std::uint32_t rb6_out = 0u;
    const std::uint32_t rb6_k_hit = 10u;
    if (bulk_leaf_00b24240(rb5_tree, &rb6_out, &rb6_k_hit) != &rb6_out ||
        rb6_out != ptr_to_u32(rb5_left)) {
        return false;
    }

    // EASTL hash-table find in shard 6 (node[5u] = next)
    auto* ht6 = reinterpret_cast<std::uint32_t*>(arena.base + 0x0600u);
    auto* ht6_buckets = reinterpret_cast<std::uint32_t*>(arena.base + 0x0640u);
    auto* ht6_n1 = reinterpret_cast<std::uint32_t*>(arena.base + 0x0680u);
    auto* ht6_n2 = reinterpret_cast<std::uint32_t*>(arena.base + 0x06C0u);
    ht6_n1[0u] = 2u;
    ht6_n1[5u] = ptr_to_u32(ht6_n2);
    ht6_n2[0u] = 6u;
    ht6_n2[5u] = 0u;
    ht6_buckets[2u] = ptr_to_u32(ht6_n1);
    ht6_buckets[4u] = 0x22222222u;
    ht6[1u] = ptr_to_u32(ht6_buckets);
    ht6[2u] = 4u;

    std::uint32_t ht6_out[2] = {};
    const std::uint32_t ht6_k_hit = 6u;
    if (bulk_leaf_00b28030(ht6, ht6_out, &ht6_k_hit) != ht6_out ||
        ht6_out[0u] != ptr_to_u32(ht6_n2) ||
        ht6_out[1u] != ptr_to_u32(ht6_buckets + 2u)) {
        return false;
    }

    // EASTL uninit copy, uninit copy out, remove_copy, vector erase in shard 6
    const std::uint32_t u6_src[4] = {11u, 22u, 33u, 44u};
    std::uint32_t u6_dst[4] = {};
    bulk_leaf_00b263f0(u6_src, u6_src + 4, u6_dst);
    if (std::memcmp(u6_src, u6_dst, sizeof(u6_src)) != 0) {
        return false;
    }
    std::uint32_t* u6_out_end = nullptr;
    std::uint32_t u6_dst2[4] = {};
    bulk_leaf_00b36fc0(&u6_out_end, u6_src, u6_src + 4, u6_dst2);
    if (u6_out_end != u6_dst2 + 4 || std::memcmp(u6_src, u6_dst2, sizeof(u6_src)) != 0) {
        return false;
    }
    const std::uint32_t rm6_src[4] = {5u, 9u, 6u, 9u};
    const std::uint32_t rm6_val = 9u;
    std::uint32_t rm6_dst[4] = {};
    std::uint32_t* rm6_end = bulk_leaf_00e231d0(rm6_src, rm6_src + 4, rm6_dst, &rm6_val);
    if (rm6_end != rm6_dst + 2 || rm6_dst[0] != 5u || rm6_dst[1] != 6u) {
        return false;
    }

    auto* vec6_buf = reinterpret_cast<std::uint32_t*>(arena.base + 0x0800u);
    for (std::uint32_t i = 0u; i < 6u; ++i) {
        vec6_buf[i] = 200u + i;
    }
    obj6.words[1u] = ptr_to_u32(vec6_buf + 6u);
    return (bulk_leaf_00b182f0(&obj6, vec6_buf, vec6_buf + 2u) == vec6_buf &&
            obj6.words[1u] == ptr_to_u32(vec6_buf + 4u) &&
            vec6_buf[0u] == 202u && vec6_buf[1u] == 203u &&
            vec6_buf[2u] == 204u && vec6_buf[3u] == 205u);
}

// ---------------------------------------------------------------------------
// Modules 30..48: 19 Curated Frostbite / Havok Subsystem Profiles
// ---------------------------------------------------------------------------

bool check_frostbite_vfs_and_platform() {
    const char* msg = "123456789";
    const std::uint32_t crc = recovered_vfs_archive_crc32_compute(
        reinterpret_cast<const std::uint8_t*>(msg), 9u);
    return crc == 0xCBF43926u;
}

bool check_frostbite_render_and_input() {
    FrostbiteRenderMat4 m{};
    fb_render_mat4_uniform_scale(&m, 2.5f);
    if (!approx_eq(m.rows[0].x, 2.5f) || !approx_eq(m.rows[1].y, 2.5f) ||
        !approx_eq(m.rows[2].z, 2.5f) || !approx_eq(m.rows[3].w, 1.0f)) {
        return false;
    }
    const FrostbiteRenderVec3 s{2.0f, 3.0f, 4.0f};
    fb_render_mat4_scale_vec3(&m, &s);
    return approx_eq(m.rows[0].x, 2.0f) && approx_eq(m.rows[1].y, 3.0f) &&
           approx_eq(m.rows[2].z, 4.0f) && approx_eq(m.rows[3].w, 1.0f);
}

bool check_frostbite_audio_and_net() {
    FrostbiteAudioNetBlock48f dst{};
    FrostbiteAudioNetBlock48f src{};
    for (std::uint32_t i = 0u; i < 48u; ++i) {
        dst.samples[i] = static_cast<float>(i);
        src.samples[i] = 1.5f;
    }
    fb_dsp_mix_add_48f(&dst, &src);
    if (!approx_eq(dst.samples[0], 1.5f) || !approx_eq(dst.samples[47], 48.5f)) {
        return false;
    }
    fb_dsp_mix_sub_48f(&dst, &src);
    return approx_eq(dst.samples[0], 0.0f) && approx_eq(dst.samples[47], 47.0f);
}

bool check_frostbite_entity_and_gameplay() {
    const FrostbiteEntityVec3 a{1.0f, 5.0f, -2.0f, 0.0f};
    const FrostbiteEntityVec3 b{3.0f, 2.0f, 4.0f, 0.0f};
    FrostbiteEntityVec3 out{};
    FrostbiteEntityVec3* ret = fb_spatial_vec3_component_min(&out, &a, &b);
    return ret == &out && approx_eq(out.x, 1.0f) &&
           approx_eq(out.y, 2.0f) && approx_eq(out.z, -2.0f);
}

bool check_havok_physics_and_anim() {
    HavokPhysVec4 v{};
    HavokPhysVec4 s{3.0f, 0.0f, 0.0f, 0.0f};
    if (havok_vec4_construct(&v, 1.0f, 2.0f, 3.0f, 4.0f) != &v) {
        return false;
    }
    havok_vec4_mul_scalar(&v, &s);
    return approx_eq(v.x, 3.0f) && approx_eq(v.y, 6.0f) &&
           approx_eq(v.z, 9.0f) && approx_eq(v.w, 12.0f);
}

bool check_frostbite_ui_and_hud() {
    if (fb_ui_clamp_i32(15, 0, 10) != 10 || fb_ui_clamp_i32(-5, 0, 10) != 0 ||
        fb_ui_align_up_i32(17, 16) != 32 || fb_ui_ceil_log2_u32(16u) != 4u ||
        fb_ui_ceil_log2_u32(17u) != 5u) {
        return false;
    }
    std::uint8_t utf8_buf[4] = {};
    const std::int32_t n = fb_ui_utf8_encode_codepoint(0x20AC, utf8_buf);
    return n == 3 && utf8_buf[0] == 0xE2u && utf8_buf[1] == 0x82u && utf8_buf[2] == 0xACu;
}

bool check_frostbite_world_and_fx() {
    const FrostbiteWorldFxVec4 v{2.0f, 4.0f, 6.0f, 8.0f};
    FrostbiteWorldFxVec4 out{};
    if (fb_world_vec4_div_scalar(&v, &out, 2.0f) != &out ||
        !approx_eq(out.x, 1.0f) || !approx_eq(out.w, 4.0f)) {
        return false;
    }
    const FrostbiteWorldFxGuid3 g1{{1u, 2u, 3u}};
    const FrostbiteWorldFxGuid3 g2{{1u, 2u, 4u}};
    if (fb_world_guid3_not_equal(&g1, &g1) != 0u ||
        fb_world_guid3_not_equal(&g1, &g2) != 1u) {
        return false;
    }
    FrostbiteWorldFxMat4 mat{};
    fb_world_mat4_uniform_scale(&mat, 3.0f);
    return approx_eq(mat.rows[0].x, 3.0f) && approx_eq(mat.rows[3].w, 1.0f);
}

float ai_mock_read_f32(void* ctx, std::uint32_t va) {
    const auto* arr = static_cast<const float*>(ctx);
    return arr[va / 4u];
}

bool check_frostbite_ai_and_pathfinding() {
    float vecs[9] = {
        1.0f, 0.0f, 0.0f, // va=0x00
        1.0f, 0.0f, 0.0f, // va=0x0C
        0.0f, 1.0f, 0.0f, // va=0x18
    };
    FrostbiteAiRuntimeOps ops{};
    ops.context = vecs;
    ops.read_f32 = &ai_mock_read_f32;
    return fb_ai_vec3_dot_exceeds_alignment_threshold(0x00u, 0x0Cu, ops) == 1u &&
           fb_ai_vec3_dot_exceeds_alignment_threshold(0x00u, 0x18u, ops) == 0u;
}

bool check_frostbite_weapons_and_vehicles() {
    const float mid = fb_aim_lerp_angle_shortest(0.0f, 1.0f, 0.5f);
    const float wrap = fb_aim_lerp_angle_shortest(3.0f, -3.0f, 0.5f);
    return approx_eq(mid, 0.5f) && approx_eq(wrap, 3.1415927f, 1e-3f);
}

bool check_frostbite_mp_and_replication() {
    return fb_mp_bitpack_clz64(0u) == 64u &&
           fb_mp_bitpack_clz64(1u) == 63u &&
           fb_mp_bitpack_needed_bits64(0xFFu) == 8u &&
           fb_mp_bitpack_select_u32(1u, 42u, 99u) == 42u &&
           fb_mp_bitpack_select_u32(0u, 42u, 99u) == 99u;
}

bool check_frostbite_dx11_and_lighting() {
    FrostbiteDxStateBlob52 a{};
    FrostbiteDxStateBlob52 b{};
    for (std::size_t i = 0; i < sizeof(a.bytes); ++i) {
        a.bytes[i] = static_cast<std::uint8_t>(i);
        b.bytes[i] = static_cast<std::uint8_t>(i);
    }
    if (fb_dx_state_desc_52_equal(&a, &b) != 1u) {
        return false;
    }
    b.bytes[17] ^= 0xFFu;
    return fb_dx_state_desc_52_equal(&a, &b) == 0u;
}

bool check_frostbite_bundles_and_streaming() {
    return fb_bs_bitwidth_u32(0u) == 0u &&
           fb_bs_bitwidth_u32(0x100u) == 9u &&
           fb_bs_resource_calc_aligned_size(1u, 1u, 1u, 1u) == 0x130u;
}

bool check_frostbite_ragdoll_and_collision() {
    RcRagdollConstraintState st{};
    std::memset(&st, 0xCC, sizeof(st));
    RcRagdollConstraintState* ret = ragdoll_constraint_state_init(&st);
    return ret == &st && st.ref_count == 1u && st.motor_mask == 0x103u && st.active_flag == 1u;
}

bool check_frostbite_scripting_and_events() {
    return fb_se_timer_is_leap_year(2000) == 1u &&
           fb_se_timer_is_leap_year(1900) == 0u &&
           fb_se_timer_is_leap_year(2024) == 1u &&
           fb_se_timer_is_leap_year(2023) == 0u &&
           fb_se_container_size_bucket(0u) == 0x38u;
}

bool check_frostbite_sound_and_mixer() {
    const float src[4] = {2.0f, -4.0f, 6.0f, 8.0f};
    float dst[4] = {};
    snd_bus_gain_scale_scalar4(dst, src, 0.5f, 4u);
    return approx_eq(dst[0], 1.0f) && approx_eq(dst[1], -2.0f) &&
           approx_eq(dst[2], 3.0f) && approx_eq(dst[3], 4.0f);
}

bool check_frostbite_terrain_and_destruction() {
    return fb_td_decal_crc32_byte(1u) == 0x77073096u &&
           fb_td_heightfield_buf_size(64u, 64u, 1u, 0u) == 0x4000u;
}

bool check_frostbite_animation_and_ik() {
    AnimVec4 q{1.0f, -2.0f, 3.0f, -4.0f};
    granny_quat_negate_in_place(&q);
    if (!approx_eq(q.x, -1.0f) || !approx_eq(q.y, 2.0f) ||
        !approx_eq(q.z, -3.0f) || !approx_eq(q.w, 4.0f)) {
        return false;
    }
    AnimVec3 a{1.0f, 2.0f, 3.0f};
    const AnimVec3 b{4.0f, 5.0f, 6.0f};
    granny_vec3_add_in_place(&a, &b);
    AnimVec3 scaled{};
    granny_vec3_scale_copy(&scaled, 2.0f, &a);
    return approx_eq(scaled.x, 10.0f) && approx_eq(scaled.y, 14.0f) && approx_eq(scaled.z, 18.0f);
}

bool check_frostbite_rtti_and_reflection() {
    return fb_rtti_type_category_map(0u) == 0u &&
           fb_rtti_type_category_map(2u) == 2u &&
           fb_rtti_type_category_map(9u) == 3u &&
           fb_rtti_hex_nibble_decode(static_cast<std::uint32_t>('a')) == 10 &&
           fb_rtti_hex_nibble_decode(static_cast<std::uint32_t>('F')) == 15 &&
           fb_rtti_hex_nibble_decode(static_cast<std::uint32_t>('7')) == 7 &&
           fb_rtti_type_kind_compat(0x11u, 0x0Au) == 1u &&
           fb_rtti_type_kind_compat(0x03u, 0x04u) == 0u;
}

std::uint8_t hp_mock_read_u8(void* ctx, std::uint32_t addr) {
    const auto* mem = static_cast<const std::uint8_t*>(ctx);
    return mem[addr];
}

std::uint32_t hp_mock_read_u32(void* ctx, std::uint32_t addr) {
    const auto* mem = static_cast<const std::uint8_t*>(ctx);
    std::uint32_t v = 0u;
    std::memcpy(&v, mem + addr, sizeof(v));
    return v;
}

bool check_frostbite_hot_path_callees() {
    std::uint8_t mem[64] = {};
    // Span at va=0x00: begin=0x10, end=0x15 ("hello")
    const std::uint32_t begin_va = 0x10u;
    const std::uint32_t end_va = 0x15u;
    std::memcpy(mem + 0x00u, &begin_va, 4u);
    std::memcpy(mem + 0x04u, &end_va, 4u);
    std::memcpy(mem + 0x10u, "hello", 5u);
    std::memcpy(mem + 0x20u, "hello", 6u);
    std::memcpy(mem + 0x30u, "world", 6u);

    FrostbiteHotPathRuntimeOps ops{};
    ops.context = mem;
    ops.read_u8 = &hp_mock_read_u8;
    ops.read_u32 = &hp_mock_read_u32;
    return fb_hp_str_span_equals_cstr(0x00u, 0x20u, ops) == 1u &&
           fb_hp_str_span_equals_cstr(0x00u, 0x30u, ops) == 0u;
}

// ---------------------------------------------------------------------------
// Modules 49..58: Bulk Leaf Shards engine_bulk_leaves_7..16 (+5,000 functions)
// ---------------------------------------------------------------------------

bool check_engine_bulk_leaves_7_to_16() {
    EngineBulkLeaves7Object obj7{};
    obj7.words[10u] = 0x0000005Au;
    const std::uint8_t g7 = 0xA5u;
    if (bulk_leaf_0040d1a0(&obj7) != 1u ||
        bulk_leaf_00414290(&obj7) != 0x5Au ||
        bulk_leaf_004e2ab0(&g7) != 0xA5u) {
        return false;
    }

    EngineBulkLeaves8Object obj8{};
    obj8.words[3u] = 0x00007B00u;
    if (bulk_leaf_00536520(&obj8) != 3u ||
        bulk_leaf_005358b0(&obj8) != 0x7Bu ||
        bulk_leaf_00534200(&obj8) != 0u) {
        return false;
    }

    EngineBulkLeaves9Object obj9{};
    obj9.words[36u] = 0x42000000u;
    obj9.words[10u] = 0x00000300u;
    if (bulk_leaf_00655190(&obj9) != 36u ||
        bulk_leaf_006a2080(&obj9) != 0x42u ||
        bulk_leaf_0068b060(&obj9) != 1u) {
        return false;
    }

    EngineBulkLeaves10Object obj10{};
    obj10.words[43u] = 0x00000099u;
    const std::uint8_t g10 = 0x3Cu;
    if (bulk_leaf_006f5ce0(&obj10) != 11u ||
        bulk_leaf_007b9630(&obj10) != 0x99u ||
        bulk_leaf_0078d9a0(&g10) != 0x3Cu) {
        return false;
    }

    EngineBulkLeaves11Object obj11{};
    obj11.words[39u] = 0x0000AB00u;
    obj11.words[24u] = 0x00000008u;
    if (bulk_leaf_007ba490(&obj11, 0u) != 1u ||
        bulk_leaf_007bc360(&obj11) != 0xABu ||
        bulk_leaf_007be460(&obj11) != 1u) {
        return false;
    }

    EngineBulkLeaves12Object obj12{};
    obj12.words[15u] = 0x000000CDu;
    obj12.words[52u] = 0x00000400u;
    if (bulk_leaf_00877ec0(&obj12) != 21u ||
        bulk_leaf_00877e70(&obj12) != 0xCDu ||
        bulk_leaf_008c5c40(&obj12) != 1u) {
        return false;
    }

    EngineBulkLeaves13Object obj13{};
    obj13.words[4u] = 0x000000EFu;
    if (bulk_leaf_008c78f0(&obj13) != 1u ||
        bulk_leaf_00965520(&obj13) != 0xEFu ||
        bulk_leaf_008c78e0(&obj13) != 0u) {
        return false;
    }

    EngineBulkLeaves14Object obj14{};
    obj14.words[399u] = 0x00005500u;
    obj14.words[63u] = 0x00000002u;
    if (bulk_leaf_00a9f660(&obj14, 0u) != 1u ||
        bulk_leaf_00a34bc0(&obj14) != 0x55u ||
        bulk_leaf_00ad4970(&obj14) != 1u) {
        return false;
    }

    EngineBulkLeaves15Object obj15{};
    obj15.words[788u] = 0x66000000u;
    if (bulk_leaf_00b8bc80(&obj15) != 1u ||
        bulk_leaf_00b86340(&obj15) != 0x66u ||
        bulk_leaf_00b858d0(&obj15, 1u, 2u) != 0u) {
        return false;
    }

    EngineBulkLeaves16Object obj16{};
    return bulk_leaf_00c16670(&obj16) == 1u &&
           bulk_leaf_00c0ffd0(&obj16) == 0u &&
           bulk_leaf_00c0ff90(&obj16) == 0x014d68c8u;
}

bool check_engine_bulk_leaves_17_to_26() {
    EngineBulkLeaves17Object obj17{};
    EngineBulkLeaves18Object obj18{};
    EngineBulkLeaves19Object obj19{};
    EngineBulkLeaves20Object obj20{};
    if (bulk_leaf_00dc1540(&obj17) != 1u ||
        bulk_leaf_00e43ca0(&obj18) != 1u ||
        bulk_leaf_00ed8d60(&obj19) != 1u ||
        bulk_leaf_010166a0(&obj20) != 1u) {
        return false;
    }

    EngineBulkLeaves21Object obj21{};
    EngineBulkLeaves22Object obj22{};
    EngineBulkLeaves23Object obj23{};
    EngineBulkLeaves24Object obj24{};
    EngineBulkLeaves25Object obj25{};
    EngineBulkLeaves26Object obj26{};
    std::uint32_t g24 = 0u;
    const std::uint8_t r21a = bulk_leaf_0061b570(&obj21);
    const std::uint8_t r21b = bulk_leaf_0061b570(&obj21);
    const std::uint8_t r22a = bulk_leaf_00dcdd80(&obj22);
    const std::uint8_t r22b = bulk_leaf_00dcdd80(&obj22);
    const std::uint32_t r23a = bulk_leaf_0042a7f0(&obj23);
    const std::uint32_t r23b = bulk_leaf_0042a7f0(&obj23);
    const std::uint32_t r24a = bulk_leaf_01376700(&obj24, &g24);
    const std::uint32_t r24b = bulk_leaf_01376700(&obj24, &g24);
    const std::uint32_t r25a = bulk_leaf_00530c50(&obj25);
    const std::uint32_t r25b = bulk_leaf_00530c50(&obj25);
    const std::uint8_t r26a = bulk_leaf_01093ac0(&obj26);
    const std::uint8_t r26b = bulk_leaf_01093ac0(&obj26);
    return r21a == r21b && r22a == r22b && r23a == r23b &&
           r24a == r24b && r25a == r25b && r26a == r26b;
}

alignas(16) std::uint8_t g_cfg_mock_mem[4096] = {};

std::uint32_t cfg_mock_call_fn(
    std::uint32_t callee_va,
    std::uint32_t ecx_va,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)callee_va;
    (void)ecx_va;
    (void)arg0;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    return 0u;
}

std::uint8_t cfg_mock_read_u8(std::uint32_t addr) {
    return g_cfg_mock_mem[addr & 0xFFFu];
}

std::uint16_t cfg_mock_read_u16(std::uint32_t addr) {
    const std::uint32_t off = addr & 0xFFEu;
    std::uint16_t val = 0u;
    std::memcpy(&val, &g_cfg_mock_mem[off], sizeof(val));
    return val;
}

std::uint32_t cfg_mock_read_u32(std::uint32_t addr) {
    const std::uint32_t off = addr & 0xFFCu;
    std::uint32_t val = 0u;
    std::memcpy(&val, &g_cfg_mock_mem[off], sizeof(val));
    return val;
}

void cfg_mock_write_u8(std::uint32_t addr, std::uint8_t val) {
    g_cfg_mock_mem[addr & 0xFFFu] = val;
}

void cfg_mock_write_u16(std::uint32_t addr, std::uint16_t val) {
    const std::uint32_t off = addr & 0xFFEu;
    std::memcpy(&g_cfg_mock_mem[off], &val, sizeof(val));
}

void cfg_mock_write_u32(std::uint32_t addr, std::uint32_t val) {
    const std::uint32_t off = addr & 0xFFCu;
    std::memcpy(&g_cfg_mock_mem[off], &val, sizeof(val));
}

template <typename OpsT>
OpsT make_cfg_ops() {
    OpsT ops{};
    ops.call_fn = &cfg_mock_call_fn;
    ops.read_u8 = &cfg_mock_read_u8;
    ops.read_u16 = &cfg_mock_read_u16;
    ops.read_u32 = &cfg_mock_read_u32;
    ops.write_u8 = &cfg_mock_write_u8;
    ops.write_u16 = &cfg_mock_write_u16;
    ops.write_u32 = &cfg_mock_write_u32;
    return ops;
}

template <typename OpsT, typename FnT>
bool check_cfg_shard_deterministic(FnT fn) {
    const OpsT ops = make_cfg_ops<OpsT>();
    std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
    const std::uint32_t r1 = fn(0x100u, &ops);
    std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
    const std::uint32_t r2 = fn(0x100u, &ops);
    return r1 == r2;
}

bool check_engine_bulk_cfg_0_to_31() {
    return check_cfg_shard_deterministic<EngineBulkCfg0Ops>(&recovered_engine_bulk_cfg_0_cfg_linear_004010c0) &&
           check_cfg_shard_deterministic<EngineBulkCfg1Ops>(&recovered_engine_bulk_cfg_1_cfg_linear_0042d040) &&
           check_cfg_shard_deterministic<EngineBulkCfg2Ops>(&recovered_engine_bulk_cfg_2_cfg_linear_004320e0) &&
           check_cfg_shard_deterministic<EngineBulkCfg3Ops>(&recovered_engine_bulk_cfg_3_cfg_linear_0043a870) &&
           check_cfg_shard_deterministic<EngineBulkCfg4Ops>(&recovered_engine_bulk_cfg_4_cfg_linear_0046cce0) &&
           check_cfg_shard_deterministic<EngineBulkCfg5Ops>(&recovered_engine_bulk_cfg_5_cfg_linear_004c1be0) &&
           check_cfg_shard_deterministic<EngineBulkCfg6Ops>(&recovered_engine_bulk_cfg_6_cfg_linear_004fa1a0) &&
           check_cfg_shard_deterministic<EngineBulkCfg7Ops>(&recovered_engine_bulk_cfg_7_cfg_linear_00530e50) &&
           check_cfg_shard_deterministic<EngineBulkCfg8Ops>(&recovered_engine_bulk_cfg_8_cfg_linear_0053a670) &&
           check_cfg_shard_deterministic<EngineBulkCfg9Ops>(&recovered_engine_bulk_cfg_9_cfg_linear_0057beb0) &&
           check_cfg_shard_deterministic<EngineBulkCfg10Ops>(&recovered_engine_bulk_cfg_10_cfg_linear_00582460) &&
           check_cfg_shard_deterministic<EngineBulkCfg11Ops>(&recovered_engine_bulk_cfg_11_cfg_linear_005b5a00) &&
           check_cfg_shard_deterministic<EngineBulkCfg12Ops>(&recovered_engine_bulk_cfg_12_cfg_linear_005bffc0) &&
           check_cfg_shard_deterministic<EngineBulkCfg13Ops>(&recovered_engine_bulk_cfg_13_cfg_linear_005c5e40) &&
           check_cfg_shard_deterministic<EngineBulkCfg14Ops>(&recovered_engine_bulk_cfg_14_cfg_linear_00613dd0) &&
           check_cfg_shard_deterministic<EngineBulkCfg15Ops>(&recovered_engine_bulk_cfg_15_cfg_linear_00639600) &&
           check_cfg_shard_deterministic<EngineBulkCfg16Ops>(&recovered_engine_bulk_cfg_16_cfg_linear_00428300) &&
           check_cfg_shard_deterministic<EngineBulkCfg17Ops>(&recovered_engine_bulk_cfg_17_cfg_linear_0066c1c0) &&
           check_cfg_shard_deterministic<EngineBulkCfg18Ops>(&recovered_engine_bulk_cfg_18_cfg_linear_00690c10) &&
           check_cfg_shard_deterministic<EngineBulkCfg19Ops>(&recovered_engine_bulk_cfg_19_cfg_linear_006c88e0) &&
           check_cfg_shard_deterministic<EngineBulkCfg20Ops>(&recovered_engine_bulk_cfg_20_cfg_linear_006d1ac0) &&
           check_cfg_shard_deterministic<EngineBulkCfg21Ops>(&recovered_engine_bulk_cfg_21_cfg_linear_006f86d0) &&
           check_cfg_shard_deterministic<EngineBulkCfg22Ops>(&recovered_engine_bulk_cfg_22_cfg_linear_006fd9b0) &&
           check_cfg_shard_deterministic<EngineBulkCfg23Ops>(&recovered_engine_bulk_cfg_23_cfg_linear_007332c0) &&
           check_cfg_shard_deterministic<EngineBulkCfg24Ops>(&recovered_engine_bulk_cfg_24_cfg_linear_00b00700) &&
           check_cfg_shard_deterministic<EngineBulkCfg25Ops>(&recovered_engine_bulk_cfg_25_cfg_linear_00b67990) &&
           check_cfg_shard_deterministic<EngineBulkCfg26Ops>(&recovered_engine_bulk_cfg_26_cfg_linear_00f3c710) &&
           check_cfg_shard_deterministic<EngineBulkCfg27Ops>(&recovered_engine_bulk_cfg_27_cfg_linear_00c642c0) &&
           check_cfg_shard_deterministic<EngineBulkCfg28Ops>(&recovered_engine_bulk_cfg_28_cfg_linear_00cf5160) &&
           check_cfg_shard_deterministic<EngineBulkCfg29Ops>(&recovered_engine_bulk_cfg_29_cfg_linear_00dc49c0) &&
           check_cfg_shard_deterministic<EngineBulkCfg30Ops>(&recovered_engine_bulk_cfg_30_cfg_linear_00e481e0) &&
           check_cfg_shard_deterministic<EngineBulkCfg31Ops>(&recovered_engine_bulk_cfg_31_cfg_linear_00ebf6f0);
}

bool check_frostbite_hot_path_callees_2() {
    const std::int64_t q_signed = fb_hp2_crt_alldiv_i64(-1000000000000ll, 7ll);
    const std::int64_t r_signed = fb_hp2_crt_allrem_i64(-1000000000000ll, 7ll);
    const std::uint64_t q_unsigned = fb_hp2_crt_aulldiv_u64(1000000000000ull, 7ull);
    const FrostbiteU64DivRemResult dvrm = fb_hp2_crt_aulldvrm_u64(1000000000000ull, 7ull);
    return q_signed == -142857142857ll &&
           r_signed == -1ll &&
           q_unsigned == 142857142857ull &&
           dvrm.quotient == 142857142857ull &&
           dvrm.remainder == 1ull;
}

bool check_engine_ghidra_giant_0() {
    std::uint8_t msg[9] = {'W', 'i', 'k', 'i', 'p', 'e', 'd', 'i', 'a'};
    return ghidra_giant_00bd8550(1u, msg, 9u) == 0x11E60398u;
}

bool check_frostbite_top_blockers() {
    return check_cfg_shard_deterministic<FrostbiteTopBlockersOps>(
        &recovered_frostbite_top_blockers_cfg_linear_007c61d0);
}

std::uint32_t cg_mock_invoke_callee_7(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    return callee_va ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3;
}

std::uint32_t cg_mock_invoke_callee_11(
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

std::uint32_t cg_mock_invoke_vcall(
    std::uint32_t vtable_va,
    std::uint32_t slot_offset,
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
    return vtable_va ^ slot_offset ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3 ^ arg4 ^ arg5 ^ arg6 ^ arg7;
}

std::uint32_t cg_mock_invoke_callee_15(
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
    std::uint32_t arg7,
    std::uint32_t arg8,
    std::uint32_t arg9,
    std::uint32_t arg10,
    std::uint32_t arg11) {
    return callee_va ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3 ^ arg4 ^ arg5 ^ arg6 ^ arg7 ^ arg8 ^ arg9 ^ arg10 ^ arg11;
}

std::uint32_t cg_mock_invoke_vcall_16(
    std::uint32_t vtable_va,
    std::uint32_t slot_offset,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3,
    std::uint32_t arg4,
    std::uint32_t arg5,
    std::uint32_t arg6,
    std::uint32_t arg7,
    std::uint32_t arg8,
    std::uint32_t arg9,
    std::uint32_t arg10,
    std::uint32_t arg11) {
    return vtable_va ^ slot_offset ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3 ^ arg4 ^ arg5 ^ arg6 ^ arg7 ^ arg8 ^ arg9 ^ arg10 ^ arg11;
}

std::uint32_t cg_mock_read_vptr(std::uint32_t obj_va) {
    return obj_va ^ 0x01400000u;
}

std::uint32_t cg_mock_stack_base_va() {
    return 0x0019F000u;
}

template <typename OpsT>
OpsT make_cg_ops_v0() {
    OpsT ops{};
    ops.invoke_callee = &cg_mock_invoke_callee_7;
    return ops;
}

template <typename OpsT>
OpsT make_cg_ops_v1() {
    OpsT ops{};
    ops.invoke_callee = &cg_mock_invoke_callee_11;
    return ops;
}

template <typename OpsT>
OpsT make_cg_ops_v3() {
    OpsT ops{};
    ops.invoke_callee = &cg_mock_invoke_callee_11;
    ops.invoke_vcall = &cg_mock_invoke_vcall;
    ops.read_vptr = &cg_mock_read_vptr;
    return ops;
}

template <typename OpsT>
OpsT make_cg_ops_v5() {
    OpsT ops{};
    ops.invoke_callee = &cg_mock_invoke_callee_11;
    ops.invoke_vcall = &cg_mock_invoke_vcall;
    ops.read_vptr = &cg_mock_read_vptr;
    ops.read_u32 = &cfg_mock_read_u32;
    ops.write_u32 = &cfg_mock_write_u32;
    return ops;
}

template <typename OpsT>
OpsT make_cg_ops_v10() {
    OpsT ops{};
    ops.invoke_callee = &cg_mock_invoke_callee_11;
    ops.invoke_vcall = &cg_mock_invoke_vcall;
    ops.read_vptr = &cg_mock_read_vptr;
    ops.read_u32 = &cfg_mock_read_u32;
    ops.write_u32 = &cfg_mock_write_u32;
    ops.stack_base_va = &cg_mock_stack_base_va;
    return ops;
}

template <typename OpsT>
OpsT make_cg_ops_v14() {
    OpsT ops{};
    ops.invoke_callee = &cg_mock_invoke_callee_15;
    ops.invoke_vcall = &cg_mock_invoke_vcall_16;
    ops.read_vptr = &cg_mock_read_vptr;
    ops.read_u32 = &cfg_mock_read_u32;
    ops.write_u32 = &cfg_mock_write_u32;
    ops.stack_base_va = &cg_mock_stack_base_va;
    return ops;
}

template <typename ObjT, typename OpsT, typename FnT>
bool check_cg_shard_deterministic(const OpsT& ops, FnT fn) {
    ObjT obj1{};
    std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
    const std::uint32_t r1 = fn(&obj1, 0x00400000u, &ops);
    ObjT obj2{};
    std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
    const std::uint32_t r2 = fn(&obj2, 0x00400000u, &ops);
    return r1 == r2;
}

bool check_engine_bulk_callgraph_0_to_84() {
    return check_cg_shard_deterministic<EngineBulkCallgraph0Object>(make_cg_ops_v0<EngineBulkCallgraph0Ops>(), &recovered_engine_bulk_callgraph_0_tail_jmp_direct_00412510) &&
           check_cg_shard_deterministic<EngineBulkCallgraph1Object>(make_cg_ops_v1<EngineBulkCallgraph1Ops>(), &recovered_engine_bulk_callgraph_1_guarded_array_dtor_00401470) &&
           check_cg_shard_deterministic<EngineBulkCallgraph2Object>(make_cg_ops_v1<EngineBulkCallgraph2Ops>(), &recovered_engine_bulk_callgraph_2_call_pair_sequence_00504e60) &&
           check_cg_shard_deterministic<EngineBulkCallgraph3Object>(make_cg_ops_v3<EngineBulkCallgraph3Ops>(), &recovered_engine_bulk_callgraph_3_iat_tail_jmp_00402076) &&
           check_cg_shard_deterministic<EngineBulkCallgraph4Object>(make_cg_ops_v3<EngineBulkCallgraph4Ops>(), &recovered_engine_bulk_callgraph_4_call_vcall_sequence_004497b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph5Object>(make_cg_ops_v5<EngineBulkCallgraph5Ops>(), &recovered_engine_bulk_callgraph_5_guarded_multi_call_0041f3f0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph6Object>(make_cg_ops_v5<EngineBulkCallgraph6Ops>(), &recovered_engine_bulk_callgraph_6_call_vcall_sequence_0058dde0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph7Object>(make_cg_ops_v5<EngineBulkCallgraph7Ops>(), &recovered_engine_bulk_callgraph_7_call_vcall_sequence_00732420) &&
           check_cg_shard_deterministic<EngineBulkCallgraph8Object>(make_cg_ops_v5<EngineBulkCallgraph8Ops>(), &recovered_engine_bulk_callgraph_8_call_vcall_sequence_00732af0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph9Object>(make_cg_ops_v5<EngineBulkCallgraph9Ops>(), &recovered_engine_bulk_callgraph_9_iat_call_wrapper_004d6b20) &&
           check_cg_shard_deterministic<EngineBulkCallgraph10Object>(make_cg_ops_v10<EngineBulkCallgraph10Ops>(), &recovered_engine_bulk_callgraph_10_call_multi_sequence_0041bc00) &&
           check_cg_shard_deterministic<EngineBulkCallgraph11Object>(make_cg_ops_v10<EngineBulkCallgraph11Ops>(), &recovered_engine_bulk_callgraph_11_iat_call_wrapper_007337b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph12Object>(make_cg_ops_v10<EngineBulkCallgraph12Ops>(), &recovered_engine_bulk_callgraph_12_ptr_deref_call_00537520) &&
           check_cg_shard_deterministic<EngineBulkCallgraph13Object>(make_cg_ops_v10<EngineBulkCallgraph13Ops>(), &recovered_engine_bulk_callgraph_13_loop_call_unrolled_00418aa0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph14Object>(make_cg_ops_v10<EngineBulkCallgraph14Ops>(), &recovered_engine_bulk_callgraph_14_iat_call_wrapper_0041d940) &&
           check_cg_shard_deterministic<EngineBulkCallgraph15Object>(make_cg_ops_v10<EngineBulkCallgraph15Ops>(), &recovered_engine_bulk_callgraph_15_iat_call_wrapper_0040b7c0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph16Object>(make_cg_ops_v10<EngineBulkCallgraph16Ops>(), &recovered_engine_bulk_callgraph_16_call_vcall_sequence_00698fa0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph17Object>(make_cg_ops_v10<EngineBulkCallgraph17Ops>(), &recovered_engine_bulk_callgraph_17_call_vcall_sequence_0075a4e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph18Object>(make_cg_ops_v10<EngineBulkCallgraph18Ops>(), &recovered_engine_bulk_callgraph_18_call_vcall_sequence_0043f6b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph19Object>(make_cg_ops_v10<EngineBulkCallgraph19Ops>(), &recovered_engine_bulk_callgraph_19_call_vcall_sequence_00491120) &&
           check_cg_shard_deterministic<EngineBulkCallgraph20Object>(make_cg_ops_v10<EngineBulkCallgraph20Ops>(), &recovered_engine_bulk_callgraph_20_guarded_multi_call_00488e10) &&
           check_cg_shard_deterministic<EngineBulkCallgraph21Object>(make_cg_ops_v10<EngineBulkCallgraph21Ops>(), &recovered_engine_bulk_callgraph_21_switch_call_dispatch_0063ddb0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph22Object>(make_cg_ops_v10<EngineBulkCallgraph22Ops>(), &recovered_engine_bulk_callgraph_22_switch_call_dispatch_0081b4e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph23Object>(make_cg_ops_v10<EngineBulkCallgraph23Ops>(), &recovered_engine_bulk_callgraph_23_call_vcall_sequence_00505010) &&
           check_cg_shard_deterministic<EngineBulkCallgraph24Object>(make_cg_ops_v10<EngineBulkCallgraph24Ops>(), &recovered_engine_bulk_callgraph_24_call_vcall_sequence_006a0010) &&
           check_cg_shard_deterministic<EngineBulkCallgraph25Object>(make_cg_ops_v10<EngineBulkCallgraph25Ops>(), &recovered_engine_bulk_callgraph_25_loop_call_structured_00eade00) &&
           check_cg_shard_deterministic<EngineBulkCallgraph26Object>(make_cg_ops_v10<EngineBulkCallgraph26Ops>(), &recovered_engine_bulk_callgraph_26_guarded_array_dtor_004012e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph27Object>(make_cg_ops_v10<EngineBulkCallgraph27Ops>(), &recovered_engine_bulk_callgraph_27_tail_jmp_direct_0040f0a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph28Object>(make_cg_ops_v10<EngineBulkCallgraph28Ops>(), &recovered_engine_bulk_callgraph_28_tail_jmp_direct_004473b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph29Object>(make_cg_ops_v10<EngineBulkCallgraph29Ops>(), &recovered_engine_bulk_callgraph_29_tail_jmp_direct_00458ba0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph30Object>(make_cg_ops_v10<EngineBulkCallgraph30Ops>(), &recovered_engine_bulk_callgraph_30_tail_jmp_this_adjust_004798b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph31Object>(make_cg_ops_v10<EngineBulkCallgraph31Ops>(), &recovered_engine_bulk_callgraph_31_tail_jmp_direct_004822d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph32Object>(make_cg_ops_v10<EngineBulkCallgraph32Ops>(), &recovered_engine_bulk_callgraph_32_tail_jmp_this_adjust_0049a7b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph33Object>(make_cg_ops_v10<EngineBulkCallgraph33Ops>(), &recovered_engine_bulk_callgraph_33_tail_jmp_direct_004c9400) &&
           check_cg_shard_deterministic<EngineBulkCallgraph34Object>(make_cg_ops_v10<EngineBulkCallgraph34Ops>(), &recovered_engine_bulk_callgraph_34_tail_jmp_direct_004f60a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph35Object>(make_cg_ops_v10<EngineBulkCallgraph35Ops>(), &recovered_engine_bulk_callgraph_35_call_pair_sequence_004fdb20) &&
           check_cg_shard_deterministic<EngineBulkCallgraph36Object>(make_cg_ops_v10<EngineBulkCallgraph36Ops>(), &recovered_engine_bulk_callgraph_36_call_vcall_sequence_00541450) &&
           check_cg_shard_deterministic<EngineBulkCallgraph37Object>(make_cg_ops_v10<EngineBulkCallgraph37Ops>(), &recovered_engine_bulk_callgraph_37_tail_jmp_direct_00543660) &&
           check_cg_shard_deterministic<EngineBulkCallgraph38Object>(make_cg_ops_v10<EngineBulkCallgraph38Ops>(), &recovered_engine_bulk_callgraph_38_call_vcall_sequence_00556670) &&
           check_cg_shard_deterministic<EngineBulkCallgraph39Object>(make_cg_ops_v10<EngineBulkCallgraph39Ops>(), &recovered_engine_bulk_callgraph_39_call_vcall_sequence_00589b70) &&
           check_cg_shard_deterministic<EngineBulkCallgraph40Object>(make_cg_ops_v10<EngineBulkCallgraph40Ops>(), &recovered_engine_bulk_callgraph_40_tail_jmp_direct_005b2750) &&
           check_cg_shard_deterministic<EngineBulkCallgraph41Object>(make_cg_ops_v10<EngineBulkCallgraph41Ops>(), &recovered_engine_bulk_callgraph_41_call_ctor_init_fields_005d7090) &&
           check_cg_shard_deterministic<EngineBulkCallgraph42Object>(make_cg_ops_v10<EngineBulkCallgraph42Ops>(), &recovered_engine_bulk_callgraph_42_tail_jmp_direct_005e8050) &&
           check_cg_shard_deterministic<EngineBulkCallgraph43Object>(make_cg_ops_v10<EngineBulkCallgraph43Ops>(), &recovered_engine_bulk_callgraph_43_call_vcall_sequence_0061dfd0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph44Object>(make_cg_ops_v10<EngineBulkCallgraph44Ops>(), &recovered_engine_bulk_callgraph_44_tail_jmp_direct_0063dd40) &&
           check_cg_shard_deterministic<EngineBulkCallgraph45Object>(make_cg_ops_v10<EngineBulkCallgraph45Ops>(), &recovered_engine_bulk_callgraph_45_tail_jmp_direct_00669bf0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph46Object>(make_cg_ops_v10<EngineBulkCallgraph46Ops>(), &recovered_engine_bulk_callgraph_46_call_vcall_sequence_0066ba30) &&
           check_cg_shard_deterministic<EngineBulkCallgraph47Object>(make_cg_ops_v10<EngineBulkCallgraph47Ops>(), &recovered_engine_bulk_callgraph_47_tail_jmp_direct_0068f9d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph48Object>(make_cg_ops_v10<EngineBulkCallgraph48Ops>(), &recovered_engine_bulk_callgraph_48_tail_jmp_direct_00692360) &&
           check_cg_shard_deterministic<EngineBulkCallgraph49Object>(make_cg_ops_v10<EngineBulkCallgraph49Ops>(), &recovered_engine_bulk_callgraph_49_call_vcall_sequence_006d9cf0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph50Object>(make_cg_ops_v10<EngineBulkCallgraph50Ops>(), &recovered_engine_bulk_callgraph_50_call_vcall_sequence_007083b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph51Object>(make_cg_ops_v10<EngineBulkCallgraph51Ops>(), &recovered_engine_bulk_callgraph_51_tail_jmp_this_adjust_00719150) &&
           check_cg_shard_deterministic<EngineBulkCallgraph52Object>(make_cg_ops_v10<EngineBulkCallgraph52Ops>(), &recovered_engine_bulk_callgraph_52_call_pair_sequence_00b00550) &&
           check_cg_shard_deterministic<EngineBulkCallgraph53Object>(make_cg_ops_v10<EngineBulkCallgraph53Ops>(), &recovered_engine_bulk_callgraph_53_call_vcall_sequence_00b047e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph54Object>(make_cg_ops_v10<EngineBulkCallgraph54Ops>(), &recovered_engine_bulk_callgraph_54_tail_jmp_this_adjust_00b3db30) &&
           check_cg_shard_deterministic<EngineBulkCallgraph55Object>(make_cg_ops_v10<EngineBulkCallgraph55Ops>(), &recovered_engine_bulk_callgraph_55_tail_jmp_direct_00b45490) &&
           check_cg_shard_deterministic<EngineBulkCallgraph56Object>(make_cg_ops_v10<EngineBulkCallgraph56Ops>(), &recovered_engine_bulk_callgraph_56_tail_jmp_this_adjust_00b577e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph57Object>(make_cg_ops_v10<EngineBulkCallgraph57Ops>(), &recovered_engine_bulk_callgraph_57_guarded_array_dtor_00b7cc30) &&
           check_cg_shard_deterministic<EngineBulkCallgraph58Object>(make_cg_ops_v10<EngineBulkCallgraph58Ops>(), &recovered_engine_bulk_callgraph_58_tail_jmp_direct_00b81c90) &&
           check_cg_shard_deterministic<EngineBulkCallgraph59Object>(make_cg_ops_v10<EngineBulkCallgraph59Ops>(), &recovered_engine_bulk_callgraph_59_tail_jmp_direct_00bc1e20) &&
           check_cg_shard_deterministic<EngineBulkCallgraph60Object>(make_cg_ops_v10<EngineBulkCallgraph60Ops>(), &recovered_engine_bulk_callgraph_60_tail_jmp_direct_00756010) &&
           check_cg_shard_deterministic<EngineBulkCallgraph61Object>(make_cg_ops_v10<EngineBulkCallgraph61Ops>(), &recovered_engine_bulk_callgraph_61_vcall_member_forward_007a0980) &&
           check_cg_shard_deterministic<EngineBulkCallgraph62Object>(make_cg_ops_v10<EngineBulkCallgraph62Ops>(), &recovered_engine_bulk_callgraph_62_call_vcall_sequence_007bf6e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph63Object>(make_cg_ops_v10<EngineBulkCallgraph63Ops>(), &recovered_engine_bulk_callgraph_63_tail_jmp_with_const_arg_007c7c50) &&
           check_cg_shard_deterministic<EngineBulkCallgraph64Object>(make_cg_ops_v10<EngineBulkCallgraph64Ops>(), &recovered_engine_bulk_callgraph_64_tail_jmp_this_adjust_007f7ff0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph65Object>(make_cg_ops_v10<EngineBulkCallgraph65Ops>(), &recovered_engine_bulk_callgraph_65_guarded_multi_call_0082afe0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph66Object>(make_cg_ops_v10<EngineBulkCallgraph66Ops>(), &recovered_engine_bulk_callgraph_66_call_vcall_sequence_00847740) &&
           check_cg_shard_deterministic<EngineBulkCallgraph67Object>(make_cg_ops_v10<EngineBulkCallgraph67Ops>(), &recovered_engine_bulk_callgraph_67_vcall_member_forward_00872860) &&
           check_cg_shard_deterministic<EngineBulkCallgraph68Object>(make_cg_ops_v10<EngineBulkCallgraph68Ops>(), &recovered_engine_bulk_callgraph_68_tail_jmp_this_adjust_00a00730) &&
           check_cg_shard_deterministic<EngineBulkCallgraph69Object>(make_cg_ops_v10<EngineBulkCallgraph69Ops>(), &recovered_engine_bulk_callgraph_69_tail_jmp_direct_00a1aba0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph70Object>(make_cg_ops_v10<EngineBulkCallgraph70Ops>(), &recovered_engine_bulk_callgraph_70_tail_jmp_direct_00a38bc0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph71Object>(make_cg_ops_v10<EngineBulkCallgraph71Ops>(), &recovered_engine_bulk_callgraph_71_iat_call_wrapper_00a69990) &&
           check_cg_shard_deterministic<EngineBulkCallgraph72Object>(make_cg_ops_v10<EngineBulkCallgraph72Ops>(), &recovered_engine_bulk_callgraph_72_call_vcall_sequence_00aadd60) &&
           check_cg_shard_deterministic<EngineBulkCallgraph73Object>(make_cg_ops_v10<EngineBulkCallgraph73Ops>(), &recovered_engine_bulk_callgraph_73_iat_tail_jmp_00adfb10) &&
           check_cg_shard_deterministic<EngineBulkCallgraph74Object>(make_cg_ops_v10<EngineBulkCallgraph74Ops>(), &recovered_engine_bulk_callgraph_74_tail_jmp_this_adjust_00c04cf0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph75Object>(make_cg_ops_v10<EngineBulkCallgraph75Ops>(), &recovered_engine_bulk_callgraph_75_tail_jmp_direct_00c249d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph76Object>(make_cg_ops_v10<EngineBulkCallgraph76Ops>(), &recovered_engine_bulk_callgraph_76_tail_jmp_direct_00e005d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph77Object>(make_cg_ops_v10<EngineBulkCallgraph77Ops>(), &recovered_engine_bulk_callgraph_77_call_with_const_arg_00e1ba40) &&
           check_cg_shard_deterministic<EngineBulkCallgraph78Object>(make_cg_ops_v10<EngineBulkCallgraph78Ops>(), &recovered_engine_bulk_callgraph_78_call_single_forward_00e284a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph79Object>(make_cg_ops_v10<EngineBulkCallgraph79Ops>(), &recovered_engine_bulk_callgraph_79_call_vcall_sequence_00e29890) &&
           check_cg_shard_deterministic<EngineBulkCallgraph80Object>(make_cg_ops_v10<EngineBulkCallgraph80Ops>(), &recovered_engine_bulk_callgraph_80_tail_jmp_this_adjust_00e77750) &&
           check_cg_shard_deterministic<EngineBulkCallgraph81Object>(make_cg_ops_v10<EngineBulkCallgraph81Ops>(), &recovered_engine_bulk_callgraph_81_tail_jmp_direct_00e865d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph82Object>(make_cg_ops_v10<EngineBulkCallgraph82Ops>(), &recovered_engine_bulk_callgraph_82_guarded_null_call_00e9e6e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph83Object>(make_cg_ops_v10<EngineBulkCallgraph83Ops>(), &recovered_engine_bulk_callgraph_83_call_pair_sequence_00ed3170) &&
           check_cg_shard_deterministic<EngineBulkCallgraph84Object>(make_cg_ops_v10<EngineBulkCallgraph84Ops>(), &recovered_engine_bulk_callgraph_84_call_vcall_sequence_0087ceb0);
}

template <typename ObjT, typename OpsT, typename FnT>
bool check_cg_shard_deterministic_arg1(const OpsT& ops, FnT fn) {
    ObjT obj1{};
    std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
    const std::uint32_t r1 = fn(&obj1, 0x00400000u, 1u, &ops);
    ObjT obj2{};
    std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
    const std::uint32_t r2 = fn(&obj2, 0x00400000u, 1u, &ops);
    return r1 == r2;
}

bool check_engine_bulk_callgraph_85_to_146() {
    bool ok =
           check_cg_shard_deterministic<EngineBulkCallgraph85Object>(make_cg_ops_v10<EngineBulkCallgraph85Ops>(), &recovered_engine_bulk_callgraph_85_call_vcall_sequence_00881760) &&
           check_cg_shard_deterministic<EngineBulkCallgraph86Object>(make_cg_ops_v10<EngineBulkCallgraph86Ops>(), &recovered_engine_bulk_callgraph_86_tail_jmp_direct_008c49c0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph87Object>(make_cg_ops_v10<EngineBulkCallgraph87Ops>(), &recovered_engine_bulk_callgraph_87_ptr_deref_call_008b2740) &&
           check_cg_shard_deterministic<EngineBulkCallgraph88Object>(make_cg_ops_v10<EngineBulkCallgraph88Ops>(), &recovered_engine_bulk_callgraph_88_call_vcall_sequence_0090bf50) &&
           check_cg_shard_deterministic<EngineBulkCallgraph89Object>(make_cg_ops_v10<EngineBulkCallgraph89Ops>(), &recovered_engine_bulk_callgraph_89_iat_call_wrapper_0092ae40) &&
           check_cg_shard_deterministic<EngineBulkCallgraph90Object>(make_cg_ops_v10<EngineBulkCallgraph90Ops>(), &recovered_engine_bulk_callgraph_90_atomic_refcount_release_009854f0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph91Object>(make_cg_ops_v10<EngineBulkCallgraph91Ops>(), &recovered_engine_bulk_callgraph_91_guarded_null_call_009a2780) &&
           check_cg_shard_deterministic<EngineBulkCallgraph92Object>(make_cg_ops_v10<EngineBulkCallgraph92Ops>(), &recovered_engine_bulk_callgraph_92_tail_jmp_this_adjust_009b5be0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph93Object>(make_cg_ops_v10<EngineBulkCallgraph93Ops>(), &recovered_engine_bulk_callgraph_93_tail_jmp_direct_009e56d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph94Object>(make_cg_ops_v10<EngineBulkCallgraph94Ops>(), &recovered_engine_bulk_callgraph_94_iat_tail_jmp_00c608a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph95Object>(make_cg_ops_v10<EngineBulkCallgraph95Ops>(), &recovered_engine_bulk_callgraph_95_tail_jmp_direct_00c76d00) &&
           check_cg_shard_deterministic<EngineBulkCallgraph96Object>(make_cg_ops_v10<EngineBulkCallgraph96Ops>(), &recovered_engine_bulk_callgraph_96_guarded_null_call_00ccbb70) &&
           check_cg_shard_deterministic<EngineBulkCallgraph97Object>(make_cg_ops_v10<EngineBulkCallgraph97Ops>(), &recovered_engine_bulk_callgraph_97_tail_jmp_direct_00d4b830) &&
           check_cg_shard_deterministic<EngineBulkCallgraph98Object>(make_cg_ops_v10<EngineBulkCallgraph98Ops>(), &recovered_engine_bulk_callgraph_98_guarded_null_call_00d98b90) &&
           check_cg_shard_deterministic<EngineBulkCallgraph99Object>(make_cg_ops_v10<EngineBulkCallgraph99Ops>(), &recovered_engine_bulk_callgraph_99_tail_jmp_direct_00d9a6a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph100Object>(make_cg_ops_v10<EngineBulkCallgraph100Ops>(), &recovered_engine_bulk_callgraph_100_call_and_return_const_00dc49a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph101Object>(make_cg_ops_v10<EngineBulkCallgraph101Ops>(), &recovered_engine_bulk_callgraph_101_tail_jmp_this_adjust_00ddacc0) &&
           check_cg_shard_deterministic_arg1<EngineBulkCallgraph102Object>(make_cg_ops_v10<EngineBulkCallgraph102Ops>(), &recovered_engine_bulk_callgraph_102_scalar_deleting_dtor_00dff680) &&
           check_cg_shard_deterministic_arg1<EngineBulkCallgraph103Object>(make_cg_ops_v10<EngineBulkCallgraph103Ops>(), &recovered_engine_bulk_callgraph_103_ptr_deref_call_00ddb2a0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph104Object>(make_cg_ops_v10<EngineBulkCallgraph104Ops>(), &recovered_engine_bulk_callgraph_104_tail_jmp_direct_00ef98d0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph105Object>(make_cg_ops_v10<EngineBulkCallgraph105Ops>(), &recovered_engine_bulk_callgraph_105_iat_tail_jmp_00efddf0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph106Object>(make_cg_ops_v10<EngineBulkCallgraph106Ops>(), &recovered_engine_bulk_callgraph_106_iat_call_wrapper_00f14950) &&
           check_cg_shard_deterministic<EngineBulkCallgraph107Object>(make_cg_ops_v10<EngineBulkCallgraph107Ops>(), &recovered_engine_bulk_callgraph_107_call_ctor_init_fields_00f3a640) &&
           check_cg_shard_deterministic<EngineBulkCallgraph108Object>(make_cg_ops_v10<EngineBulkCallgraph108Ops>(), &recovered_engine_bulk_callgraph_108_tail_jmp_this_adjust_00f767c0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph109Object>(make_cg_ops_v10<EngineBulkCallgraph109Ops>(), &recovered_engine_bulk_callgraph_109_tail_jmp_direct_00f79320) &&
           check_cg_shard_deterministic<EngineBulkCallgraph110Object>(make_cg_ops_v10<EngineBulkCallgraph110Ops>(), &recovered_engine_bulk_callgraph_110_iat_call_wrapper_00faf550) &&
           check_cg_shard_deterministic<EngineBulkCallgraph111Object>(make_cg_ops_v10<EngineBulkCallgraph111Ops>(), &recovered_engine_bulk_callgraph_111_call_ctor_init_fields_00fc4f20) &&
           check_cg_shard_deterministic<EngineBulkCallgraph112Object>(make_cg_ops_v10<EngineBulkCallgraph112Ops>(), &recovered_engine_bulk_callgraph_112_call_pair_sequence_00ff00e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph113Object>(make_cg_ops_v10<EngineBulkCallgraph113Ops>(), &recovered_engine_bulk_callgraph_113_call_ctor_init_fields_0100e5b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph114Object>(make_cg_ops_v10<EngineBulkCallgraph114Ops>(), &recovered_engine_bulk_callgraph_114_tail_jmp_this_adjust_0100ea70) &&
           check_cg_shard_deterministic<EngineBulkCallgraph115Object>(make_cg_ops_v10<EngineBulkCallgraph115Ops>(), &recovered_engine_bulk_callgraph_115_iat_tail_jmp_0104b710) &&
           check_cg_shard_deterministic<EngineBulkCallgraph116Object>(make_cg_ops_v10<EngineBulkCallgraph116Ops>(), &recovered_engine_bulk_callgraph_116_iat_call_wrapper_010a5690) &&
           check_cg_shard_deterministic<EngineBulkCallgraph117Object>(make_cg_ops_v10<EngineBulkCallgraph117Ops>(), &recovered_engine_bulk_callgraph_117_ptr_deref_call_010b8480) &&
           check_cg_shard_deterministic<EngineBulkCallgraph118Object>(make_cg_ops_v10<EngineBulkCallgraph118Ops>(), &recovered_engine_bulk_callgraph_118_iat_call_wrapper_01127b60) &&
           check_cg_shard_deterministic<EngineBulkCallgraph119Object>(make_cg_ops_v10<EngineBulkCallgraph119Ops>(), &recovered_engine_bulk_callgraph_119_tail_jmp_direct_012f8ed0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph120Object>(make_cg_ops_v10<EngineBulkCallgraph120Ops>(), &recovered_engine_bulk_callgraph_120_tail_jmp_direct_01309df0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph122Object>(make_cg_ops_v10<EngineBulkCallgraph122Ops>(), &recovered_engine_bulk_callgraph_122_guarded_multi_call_0042a8e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph123Object>(make_cg_ops_v10<EngineBulkCallgraph123Ops>(), &recovered_engine_bulk_callgraph_123_guarded_multi_call_005b26e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph124Object>(make_cg_ops_v10<EngineBulkCallgraph124Ops>(), &recovered_engine_bulk_callgraph_124_ptr_deref_call_008a3b20) &&
           check_cg_shard_deterministic_arg1<EngineBulkCallgraph125Object>(make_cg_ops_v10<EngineBulkCallgraph125Ops>(), &recovered_engine_bulk_callgraph_125_loop_call_structured_00883380) &&
           check_cg_shard_deterministic<EngineBulkCallgraph128Object>(make_cg_ops_v10<EngineBulkCallgraph128Ops>(), &recovered_engine_bulk_callgraph_128_guarded_multi_call_00a000b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph129Object>(make_cg_ops_v10<EngineBulkCallgraph129Ops>(), &recovered_engine_bulk_callgraph_129_guarded_multi_call_00bb9b30) &&
           check_cg_shard_deterministic<EngineBulkCallgraph130Object>(make_cg_ops_v10<EngineBulkCallgraph130Ops>(), &recovered_engine_bulk_callgraph_130_fnptr_call_00da4180) &&
           check_cg_shard_deterministic<EngineBulkCallgraph131Object>(make_cg_ops_v10<EngineBulkCallgraph131Ops>(), &recovered_engine_bulk_callgraph_131_ptr2_deref_call_00e5ae90) &&
           check_cg_shard_deterministic<EngineBulkCallgraph132Object>(make_cg_ops_v10<EngineBulkCallgraph132Ops>(), &recovered_engine_bulk_callgraph_132_ptr2_deref_call_0105ddd0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph133Object>(make_cg_ops_v10<EngineBulkCallgraph133Ops>(), &recovered_engine_bulk_callgraph_133_call_vcall_sequence_01391f20) &&
           check_cg_shard_deterministic<EngineBulkCallgraph134Object>(make_cg_ops_v10<EngineBulkCallgraph134Ops>(), &recovered_engine_bulk_callgraph_134_guarded_multi_call_013c1770) &&
           check_cg_shard_deterministic<EngineBulkCallgraph135Object>(make_cg_ops_v10<EngineBulkCallgraph135Ops>(), &recovered_engine_bulk_callgraph_135_call_vcall_sequence_013e4230) &&
           check_cg_shard_deterministic<EngineBulkCallgraph136Object>(make_cg_ops_v10<EngineBulkCallgraph136Ops>(), &recovered_engine_bulk_callgraph_136_call_vcall_sequence_013e8210) &&
           check_cg_shard_deterministic_arg1<EngineBulkCallgraph137Object>(make_cg_ops_v10<EngineBulkCallgraph137Ops>(), &recovered_engine_bulk_callgraph_137_call_ctor_init_fields_01403220) &&
           check_cg_shard_deterministic<EngineBulkCallgraph138Object>(make_cg_ops_v14<EngineBulkCallgraph138Ops>(), &recovered_engine_bulk_callgraph_138_call_with_const_arg_004ba6b0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph139Object>(make_cg_ops_v14<EngineBulkCallgraph139Ops>(), &recovered_engine_bulk_callgraph_139_ptr_deref_call_0051a3e0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph140Object>(make_cg_ops_v14<EngineBulkCallgraph140Ops>(), &recovered_engine_bulk_callgraph_140_call_vcall_sequence_007e98b0) &&
           check_cg_shard_deterministic_arg1<EngineBulkCallgraph141Object>(make_cg_ops_v14<EngineBulkCallgraph141Ops>(), &recovered_engine_bulk_callgraph_141_call_vcall_sequence_0064ecd0) &&
           check_cg_shard_deterministic<EngineBulkCallgraph143Object>(make_cg_ops_v14<EngineBulkCallgraph143Ops>(), &recovered_engine_bulk_callgraph_143_vcall_forward_00533190) &&
           check_cg_shard_deterministic<EngineBulkCallgraph144Object>(make_cg_ops_v14<EngineBulkCallgraph144Ops>(), &recovered_engine_bulk_callgraph_144_ptr_deref_call_00e63690) &&
           check_cg_shard_deterministic_arg1<EngineBulkCallgraph145Object>(make_cg_ops_v14<EngineBulkCallgraph145Ops>(), &recovered_engine_bulk_callgraph_145_loop_call_structured_00913f90);

    {
        const auto ops121 = make_cg_ops_v10<EngineBulkCallgraph121Ops>();
        EngineBulkCallgraph121Object o1{}, o2{};
        std::uint32_t g1 = 0u, g2 = 0u;
        std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
        const std::uint32_t r1 = recovered_engine_bulk_callgraph_121_call_vcall_sequence_01319e10(&o1, 0x00400000u, 1u, 2u, &g1, &ops121);
        std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
        const std::uint32_t r2 = recovered_engine_bulk_callgraph_121_call_vcall_sequence_01319e10(&o2, 0x00400000u, 1u, 2u, &g2, &ops121);
        ok = ok && (r1 == r2) && (g1 == g2);
    }
    {
        const auto ops142 = make_cg_ops_v14<EngineBulkCallgraph142Ops>();
        EngineBulkCallgraph142Object o1{}, o2{};
        std::uint32_t ga1 = 0u, gb1 = 0u, ga2 = 0u, gb2 = 0u;
        std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
        const std::uint32_t r1 = recovered_engine_bulk_callgraph_142_loop_call_unrolled_00bc1190(&o1, 0x00400000u, 1u, &ga1, &gb1, &ops142);
        std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
        const std::uint32_t r2 = recovered_engine_bulk_callgraph_142_loop_call_unrolled_00bc1190(&o2, 0x00400000u, 1u, &ga2, &gb2, &ops142);
        ok = ok && (r1 == r2) && (ga1 == ga2) && (gb1 == gb2);
    }
    {
        const auto ops146 = make_cg_ops_v14<EngineBulkCallgraph146Ops>();
        EngineBulkCallgraph146Object o1{}, o2{};
        std::uint32_t g1 = 0x00000100u, g2 = 0x00000100u;
        std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
        cfg_mock_write_u32(0x00000100u, 0x0151690Cu);
        recovered_engine_bulk_callgraph_146_loop_call_structured_01383da0(&o1, 0x00400000u, &g1, &ops146);
        std::memset(g_cfg_mock_mem, 0, sizeof(g_cfg_mock_mem));
        cfg_mock_write_u32(0x00000100u, 0x0151690Cu);
        recovered_engine_bulk_callgraph_146_loop_call_structured_01383da0(&o2, 0x00400000u, &g2, &ops146);
        ok = ok && (g1 == g2) && (std::memcmp(&o1, &o2, sizeof(o1)) == 0);
    }
    return ok;
}

bool check_engine_ghidra_giant_1() {
    // 1. SHA-1 block transform (ghidra_giant_0124e430) on padded empty message "".
    std::uint8_t sha1_block[64] = {};
    sha1_block[0] = 0x80u;
    std::uint32_t sha1_state[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
    };
    ghidra_giant_0124e430(sha1_block, sha1_state);
    const bool sha1_ok =
        sha1_state[0] == 0xDA39A3EEu &&
        sha1_state[1] == 0x5E6B4B0Du &&
        sha1_state[2] == 0x3255BFEFu &&
        sha1_state[3] == 0x95601890u &&
        sha1_state[4] == 0xAFD80709u;

    // 2. MD5 block transform (ghidra_giant_004e17c0) on padded empty message "".
    std::uint32_t md5_block_u32[16] = {};
    md5_block_u32[0] = 0x00000080u;
    std::uint32_t md5_state_u32[4] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u
    };
    ghidra_giant_004e17c0(
        reinterpret_cast<std::int32_t*>(md5_state_u32),
        reinterpret_cast<std::int32_t*>(md5_block_u32));
    const bool md5_ok =
        md5_state_u32[0] == 0xD98C1DD4u &&
        md5_state_u32[1] == 0x04B2008Fu &&
        md5_state_u32[2] == 0x980980E9u &&
        md5_state_u32[3] == 0x7E42F8ECu;

    // 3. Stride-0x3c span element count (ghidra_giant_00901890).
    std::int32_t span[2] = {100, 100 + 7 * 0x3c};
    const bool span_ok = (ghidra_giant_00901890(span) == 7);

    // 4. 32-bit bitmask table lookup (ghidra_giant_00d519d0).
    alignas(8) std::uint8_t obj_buf[256] = {};
    obj_buf[0x30] = 0x01u;
    std::uint32_t bit0_val = 0x00000005u;
    std::uint32_t bit1_val = 0x0000000Au;
    std::memcpy(obj_buf + 0x34, &bit0_val, sizeof(bit0_val));
    std::memcpy(obj_buf + 0x38, &bit1_val, sizeof(bit1_val));
    std::uint8_t out_zero = 0u, out_hit = 0u, out_miss = 1u;
    const auto obj_addr = reinterpret_cast<std::intptr_t>(obj_buf);
    ghidra_giant_00d519d0(&out_zero, 0u, 1u, obj_addr);
    ghidra_giant_00d519d0(&out_hit, 3u, 0x08u, obj_addr);
    ghidra_giant_00d519d0(&out_miss, 1u, 0x08u, obj_addr);
    const bool mask_ok = (out_zero == 1u) && (out_hit == 1u) && (out_miss == 0u);

    return sha1_ok && md5_ok && span_ok && mask_ok;
}

} // namespace

int main() {
    const bool is_64bit = (sizeof(void*) == 8);
    const bool ok_tht = check_thread_handle_table();
    const bool ok_tls_atomic = check_tls_and_atomic();
    const bool ok_sincos = check_sincos_table();
    const bool ok_vtable = check_vtable_reset();
    const bool ok_single_mgr = check_single_mgr_01405b6c();
    const bool ok_timer = check_timer_calibration_01405b70();
    const bool ok_atl_vec4 = check_atl_and_vec4_01405b74();
    const bool ok_locks_ht = check_locks_and_hashtable_01405b8c();
    const bool ok_type_cls = check_type_reg_and_classinfo_01405b9c();
    const bool ok_pod_stream = check_pod_copies_and_stream_01405bb4();
    const bool ok_bulk_auto = check_startup_bulk_auto();
    const bool ok_bulk_cs = check_startup_bulk_cs();
    const bool ok_bulk_typeinfo = check_startup_bulk_typeinfo();
    const bool ok_havok_mopp = check_havok_mopp_assembler();
    const bool ok_bulk_ti4 = check_startup_bulk_typeinfo_4arg();
    const bool ok_bulk_ctors = check_startup_bulk_ctors();
    const bool ok_rtti_bulk = check_rtti_bulk_methods();
    const bool ok_havok_core = check_havok_core_classes();
    const bool ok_engine_leaves = check_engine_bulk_leaves_0();
    const bool ok_frostbite_rtti = check_frostbite_core_rtti();
    const bool ok_engine_leaves_1_2 = check_engine_bulk_leaves_1_and_2();
    const bool ok_fb_mem_streams = check_frostbite_memory_and_streams();
    const bool ok_engine_leaves_3_4 = check_engine_bulk_leaves_3_and_4();
    const bool ok_fb_math_io = check_frostbite_math_and_io();
    const bool ok_engine_leaves_5_6 = check_engine_bulk_leaves_5_and_6();
    const bool ok_fb_vfs = check_frostbite_vfs_and_platform();
    const bool ok_fb_render = check_frostbite_render_and_input();
    const bool ok_fb_audio_net = check_frostbite_audio_and_net();
    const bool ok_fb_entity = check_frostbite_entity_and_gameplay();
    const bool ok_havok_phys = check_havok_physics_and_anim();
    const bool ok_fb_ui = check_frostbite_ui_and_hud();
    const bool ok_fb_world = check_frostbite_world_and_fx();
    const bool ok_fb_ai = check_frostbite_ai_and_pathfinding();
    const bool ok_fb_weapons = check_frostbite_weapons_and_vehicles();
    const bool ok_fb_mp = check_frostbite_mp_and_replication();
    const bool ok_fb_dx11 = check_frostbite_dx11_and_lighting();
    const bool ok_fb_bundles = check_frostbite_bundles_and_streaming();
    const bool ok_fb_ragdoll = check_frostbite_ragdoll_and_collision();
    const bool ok_fb_script = check_frostbite_scripting_and_events();
    const bool ok_fb_sound = check_frostbite_sound_and_mixer();
    const bool ok_fb_terrain = check_frostbite_terrain_and_destruction();
    const bool ok_fb_anim_ik = check_frostbite_animation_and_ik();
    const bool ok_fb_rtti_refl = check_frostbite_rtti_and_reflection();
    const bool ok_fb_hot_path = check_frostbite_hot_path_callees();
    const bool ok_engine_leaves_7_16 = check_engine_bulk_leaves_7_to_16();
    const bool ok_engine_leaves_17_26 = check_engine_bulk_leaves_17_to_26();
    const bool ok_engine_cfg_0_31 = check_engine_bulk_cfg_0_to_31();
    const bool ok_fb_hot_path_2 = check_frostbite_hot_path_callees_2();
    const bool ok_ghidra_giant_0 = check_engine_ghidra_giant_0();
    const bool ok_fb_top_blockers = check_frostbite_top_blockers();
    const bool ok_engine_callgraph_0_84 = check_engine_bulk_callgraph_0_to_84();
    const bool ok_engine_callgraph_85_146 = check_engine_bulk_callgraph_85_to_146();
    const bool ok_ghidra_giant_1 = check_engine_ghidra_giant_1();
    const bool all_ok = is_64bit && ok_tht && ok_tls_atomic && ok_sincos && ok_vtable &&
                        ok_single_mgr && ok_timer && ok_atl_vec4 && ok_locks_ht &&
                        ok_type_cls && ok_pod_stream && ok_bulk_auto &&
                        ok_bulk_cs && ok_bulk_typeinfo && ok_havok_mopp && ok_bulk_ti4 &&
                        ok_bulk_ctors && ok_rtti_bulk && ok_havok_core && ok_engine_leaves &&
                        ok_frostbite_rtti && ok_engine_leaves_1_2 && ok_fb_mem_streams &&
                        ok_engine_leaves_3_4 && ok_fb_math_io && ok_engine_leaves_5_6 &&
                        ok_fb_vfs && ok_fb_render && ok_fb_audio_net && ok_fb_entity &&
                        ok_havok_phys && ok_fb_ui && ok_fb_world && ok_fb_ai &&
                        ok_fb_weapons && ok_fb_mp && ok_fb_dx11 && ok_fb_bundles &&
                        ok_fb_ragdoll && ok_fb_script && ok_fb_sound && ok_fb_terrain &&
                        ok_fb_anim_ik && ok_fb_rtti_refl && ok_fb_hot_path &&
                        ok_engine_leaves_7_16 && ok_engine_leaves_17_26 &&
                        ok_engine_cfg_0_31 && ok_fb_hot_path_2 &&
                        ok_ghidra_giant_0 && ok_fb_top_blockers &&
                        ok_engine_callgraph_0_84 && ok_engine_callgraph_85_146 &&
                        ok_ghidra_giant_1;

    std::printf(
        "{\"is_64bit\":%s,\"thread_handle_table\":%s,\"tls_and_atomic\":%s,"
        "\"sincos_table\":%s,\"vtable_reset\":%s,"
        "\"single_mgr_01405b6c\":%s,\"timer_calibration_01405b70\":%s,"
        "\"atl_and_vec4_01405b74\":%s,\"locks_and_hashtable_01405b8c\":%s,"
        "\"type_reg_and_classinfo_01405b9c\":%s,\"pod_copies_and_stream_01405bb4\":%s,"
        "\"startup_bulk_auto\":%s,\"startup_bulk_cs\":%s,\"startup_bulk_typeinfo\":%s,"
        "\"havok_mopp_assembler\":%s,\"startup_bulk_typeinfo_4arg\":%s,"
        "\"startup_bulk_ctors\":%s,\"rtti_bulk_methods\":%s,"
        "\"havok_core_classes\":%s,\"engine_bulk_leaves_0\":%s,"
        "\"frostbite_core_rtti\":%s,\"engine_bulk_leaves_1_and_2\":%s,"
        "\"frostbite_memory_and_streams\":%s,\"engine_bulk_leaves_3_and_4\":%s,"
        "\"frostbite_math_and_io\":%s,\"engine_bulk_leaves_5_and_6\":%s,"
        "\"frostbite_vfs_and_platform\":%s,\"frostbite_render_and_input\":%s,"
        "\"frostbite_audio_and_net\":%s,\"frostbite_entity_and_gameplay\":%s,"
        "\"havok_physics_and_anim\":%s,\"frostbite_ui_and_hud\":%s,"
        "\"frostbite_world_and_fx\":%s,\"frostbite_ai_and_pathfinding\":%s,"
        "\"frostbite_weapons_and_vehicles\":%s,\"frostbite_mp_and_replication\":%s,"
        "\"frostbite_dx11_and_lighting\":%s,\"frostbite_bundles_and_streaming\":%s,"
        "\"frostbite_ragdoll_and_collision\":%s,\"frostbite_scripting_and_events\":%s,"
        "\"frostbite_sound_and_mixer\":%s,\"frostbite_terrain_and_destruction\":%s,"
        "\"frostbite_animation_and_ik\":%s,\"frostbite_rtti_and_reflection\":%s,"
        "\"frostbite_hot_path_callees\":%s,\"engine_bulk_leaves_7_to_16\":%s,"
        "\"engine_bulk_leaves_17_to_26\":%s,\"engine_bulk_cfg_0_to_31\":%s,"
        "\"frostbite_hot_path_callees_2\":%s,\"engine_ghidra_giant_0\":%s,"
        "\"frostbite_top_blockers\":%s,\"engine_bulk_callgraph_0_to_84\":%s,"
        "\"engine_bulk_callgraph_85_to_146\":%s,\"engine_ghidra_giant_1\":%s,"
        "\"all_passed\":%s,"
        "\"win64_cs_init\":%d,\"win64_cs_delete\":%d,"
        "\"win64_tls_alloc\":%d,\"win64_tls_free\":%d}\n",
        is_64bit ? "true" : "false",
        ok_tht ? "true" : "false",
        ok_tls_atomic ? "true" : "false",
        ok_sincos ? "true" : "false",
        ok_vtable ? "true" : "false",
        ok_single_mgr ? "true" : "false",
        ok_timer ? "true" : "false",
        ok_atl_vec4 ? "true" : "false",
        ok_locks_ht ? "true" : "false",
        ok_type_cls ? "true" : "false",
        ok_pod_stream ? "true" : "false",
        ok_bulk_auto ? "true" : "false",
        ok_bulk_cs ? "true" : "false",
        ok_bulk_typeinfo ? "true" : "false",
        ok_havok_mopp ? "true" : "false",
        ok_bulk_ti4 ? "true" : "false",
        ok_bulk_ctors ? "true" : "false",
        ok_rtti_bulk ? "true" : "false",
        ok_havok_core ? "true" : "false",
        ok_engine_leaves ? "true" : "false",
        ok_frostbite_rtti ? "true" : "false",
        ok_engine_leaves_1_2 ? "true" : "false",
        ok_fb_mem_streams ? "true" : "false",
        ok_engine_leaves_3_4 ? "true" : "false",
        ok_fb_math_io ? "true" : "false",
        ok_engine_leaves_5_6 ? "true" : "false",
        ok_fb_vfs ? "true" : "false",
        ok_fb_render ? "true" : "false",
        ok_fb_audio_net ? "true" : "false",
        ok_fb_entity ? "true" : "false",
        ok_havok_phys ? "true" : "false",
        ok_fb_ui ? "true" : "false",
        ok_fb_world ? "true" : "false",
        ok_fb_ai ? "true" : "false",
        ok_fb_weapons ? "true" : "false",
        ok_fb_mp ? "true" : "false",
        ok_fb_dx11 ? "true" : "false",
        ok_fb_bundles ? "true" : "false",
        ok_fb_ragdoll ? "true" : "false",
        ok_fb_script ? "true" : "false",
        ok_fb_sound ? "true" : "false",
        ok_fb_terrain ? "true" : "false",
        ok_fb_anim_ik ? "true" : "false",
        ok_fb_rtti_refl ? "true" : "false",
        ok_fb_hot_path ? "true" : "false",
        ok_engine_leaves_7_16 ? "true" : "false",
        ok_engine_leaves_17_26 ? "true" : "false",
        ok_engine_cfg_0_31 ? "true" : "false",
        ok_fb_hot_path_2 ? "true" : "false",
        ok_ghidra_giant_0 ? "true" : "false",
        ok_fb_top_blockers ? "true" : "false",
        ok_engine_callgraph_0_84 ? "true" : "false",
        ok_engine_callgraph_85_146 ? "true" : "false",
        ok_ghidra_giant_1 ? "true" : "false",
        all_ok ? "true" : "false",
        g_rt.cs_init_calls,
        g_rt.cs_delete_calls,
        g_rt.tls_alloc_calls,
        g_rt.tls_free_successes);

    return all_ok ? 0 : 1;
}
"""


def guard_x86_static_asserts_for_staging(
    hpp_path: Path,
    struct_names: list[str],
) -> list[dict[str, str]]:
    """Wrap unguarded x86-only static_asserts in a staged header copy."""
    if not struct_names:
        return []
    text = hpp_path.read_text(encoding="utf-8")
    names_alt = "|".join(re.escape(n) for n in struct_names)
    pat = re.compile(
        rf"^[ \t]*(static_assert\s*\([^;\n]*\b(?:{names_alt})\b[^;\n]*\)\s*;)[ \t]*$",
        re.M,
    )
    changes: list[dict[str, str]] = []

    def _wrap(m: re.Match[str]) -> str:
        stmt = m.group(1)
        changes.append(
            {
                "file": hpp_path.as_posix(),
                "adjustment": f"Guarded x86-only static_assert: {stmt}",
            }
        )
        return f"#if defined(_M_IX86) || defined(__i386__)\n{stmt}\n#endif"

    updated = pat.sub(_wrap, text)
    if changes:
        hpp_path.write_text(updated, encoding="utf-8")
    return changes


def _struct_guard_macro(struct_name: str) -> str:
    if struct_name == "CriticalSection32":
        return "WIN2WIN_RECOVERED_CRITICAL_SECTION32_DEFINED"
    sanitized = re.sub(r"[^A-Za-z0-9]+", "_", struct_name).strip("_").upper()
    return f"WIN2WIN_RECOVERED_STRUCT_{sanitized}_DEFINED"


def _wrap_struct_definition_with_guard(
    text: str,
    struct_name: str,
    macro_name: str,
) -> tuple[str, bool]:
    """Wrap a brace-balanced `struct [alignas(...)] <struct_name> { ... };` in #ifndef."""
    if macro_name in text:
        return text, False
    header_pat = re.compile(
        rf"\bstruct\s+(?:alignas\s*\([^)]*\)\s+)?{re.escape(struct_name)}\s*\{{",
    )
    m = header_pat.search(text)
    if m is None:
        return text, False

    start = m.start()
    brace_pos = text.find("{", m.start())
    if brace_pos == -1:
        return text, False

    depth = 0
    end_brace = -1
    for idx in range(brace_pos, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end_brace = idx
                break
    if end_brace == -1:
        return text, False

    semi_match = re.match(r"\s*;", text[end_brace + 1 :])
    if semi_match is None:
        return text, False
    end = end_brace + 1 + semi_match.end()

    wrapped = (
        f"#ifndef {macro_name}\n"
        f"#define {macro_name}\n"
        f"{text[start:end]}\n"
        f"#endif"
    )
    return text[:start] + wrapped + text[end:], True


def apply_symbol_renames_for_staging(
    src_path: Path,
    symbol_renames: dict[str, str],
) -> list[dict[str, str]]:
    """Rename colliding module-local type/symbol names in a staged copy."""
    if not symbol_renames:
        return []
    text = src_path.read_text(encoding="utf-8")
    updated = text
    changes: list[dict[str, str]] = []
    for old_sym, new_sym in symbol_renames.items():
        pat = re.compile(rf"\b{re.escape(old_sym)}\b")
        updated, count = pat.subn(new_sym, updated)
        if count > 0:
            changes.append(
                {
                    "file": src_path.as_posix(),
                    "adjustment": f"Renamed symbol {old_sym} -> {new_sym} ({count} occurrence(s))",
                }
            )
    if changes:
        src_path.write_text(updated, encoding="utf-8")
    return changes


def deduplicate_shared_structs_in_header(
    hpp_path: Path,
    struct_names: list[str] | tuple[str, ...] = ("CriticalSection32", "FrostbiteGuid128"),
) -> list[dict[str, str]]:
    """Guard duplicated struct definitions in widened / staged header copies."""
    text = hpp_path.read_text(encoding="utf-8")
    changes: list[dict[str, str]] = []
    updated = text
    for name in struct_names:
        macro_name = _struct_guard_macro(name)
        updated, changed = _wrap_struct_definition_with_guard(updated, name, macro_name)
        if changed:
            changes.append(
                {
                    "file": hpp_path.as_posix(),
                    "symbol": name,
                    "lowering": f"Guarded shared struct {name} for multi-header x64 linkage",
                }
            )
    if changes:
        hpp_path.write_text(updated, encoding="utf-8")
    return changes


def lower_x86_inline_asm_for_x64(cpp_path: Path) -> list[dict[str, str]]:
    """Lower x86-only MSVC __asm x87 trig fallbacks in widened x64 copies to <cmath>."""
    text = cpp_path.read_text(encoding="utf-8")
    changes: list[dict[str, str]] = []

    sin_pat = re.compile(
        r"(inline\s+float\s+x87_sinf\s*\(\s*float\s+angle\s*\)\s*\{.*?#else\s*\r?\n)"
        r"([ \t]*\(void\)angle;[ \t]*\r?\n)"
        r"(#endif)",
        re.DOTALL,
    )
    cos_pat = re.compile(
        r"(inline\s+float\s+x87_cosf\s*\(\s*float\s+angle\s*\)\s*\{.*?#else\s*\r?\n)"
        r"([ \t]*\(void\)angle;[ \t]*\r?\n)"
        r"(#endif)",
        re.DOTALL,
    )

    updated = text
    if sin_pat.search(updated):
        updated = sin_pat.sub(r"\1    result = std::sinf(angle);\n\3", updated, count=1)
        changes.append(
            {
                "file": cpp_path.as_posix(),
                "symbol": "x87_sinf",
                "lowering": "x86 __asm fsin fallback -> std::sinf(angle)",
            }
        )
    if cos_pat.search(updated):
        updated = cos_pat.sub(r"\1    result = std::cosf(angle);\n\3", updated, count=1)
        changes.append(
            {
                "file": cpp_path.as_posix(),
                "symbol": "x87_cosf",
                "lowering": "x86 __asm fcos fallback -> std::cosf(angle)",
            }
        )

    if changes:
        if not re.search(r"#\s*include\s*<cmath>", updated):
            updated = "#include <cmath>\n" + updated
        cpp_path.write_text(updated, encoding="utf-8")

    return changes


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


def _find_vcvars64() -> Path | None:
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


_VCVARS64_ENV_CACHE: dict[Path, dict[str, str]] = {}


def _capture_vcvars64_env(vcvars64: Path) -> dict[str, str]:
    resolved = vcvars64.resolve()
    cached = _VCVARS64_ENV_CACHE.get(resolved)
    if cached is not None:
        return dict(cached)
    cmd = f'call "{resolved}" >nul && set'
    proc = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    env: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    _VCVARS64_ENV_CACHE[resolved] = dict(env)
    return env


def detect_x64_compiler(
    preferred: str = "auto",
) -> tuple[str, Path, dict[str, str]]:
    """Auto-detect an available native x64 C++ compiler and build environment.

    Returns (kind, executable_path, env_dict) where kind is one of:
    'cl', 'clang++', 'clang-cl'.
    """
    env = os.environ.copy()

    def _ensure_msvc_lib_env(cur_env: dict[str, str]) -> dict[str, str]:
        if cur_env.get("LIB") and cur_env.get("INCLUDE"):
            return cur_env
        vcvars = _find_vcvars64()
        if vcvars is not None:
            return _capture_vcvars64_env(vcvars)
        return cur_env

    if preferred in ("auto", "cl"):
        cl_which = shutil.which("cl", path=env.get("PATH"))
        if cl_which and _is_x64_cl(Path(cl_which)):
            return "cl", Path(cl_which).resolve(), env
        if preferred == "cl":
            vcvars = _find_vcvars64()
            if vcvars is not None:
                vc_env = _capture_vcvars64_env(vcvars)
                cl_vc = shutil.which("cl", path=vc_env.get("PATH"))
                if cl_vc and _is_x64_cl(Path(cl_vc)):
                    return "cl", Path(cl_vc).resolve(), vc_env
            raise RuntimeError("MSVC x64 cl.exe not found on PATH or via vcvars64.bat")

    if preferred in ("auto", "clang++"):
        clangxx = shutil.which("clang++", path=env.get("PATH"))
        cand = Path(clangxx).resolve() if clangxx else widen_x64.find_clang()
        if cand is not None and cand.stem.lower() == "clang++":
            return "clang++", cand, _ensure_msvc_lib_env(env)
        if preferred == "clang++":
            raise RuntimeError("clang++ not found")

    if preferred in ("auto", "clang-cl"):
        clangcl = shutil.which("clang-cl", path=env.get("PATH"))
        if clangcl:
            return "clang-cl", Path(clangcl).resolve(), _ensure_msvc_lib_env(env)
        cand = widen_x64.find_clang()
        if cand is not None and cand.stem.lower() == "clang-cl":
            return "clang-cl", cand, _ensure_msvc_lib_env(env)
        if preferred == "clang-cl":
            raise RuntimeError("clang-cl not found")

    # Last-resort auto fallback: load vcvars64.bat and use cl.exe
    vcvars = _find_vcvars64()
    if vcvars is not None:
        vc_env = _capture_vcvars64_env(vcvars)
        cl_vc = shutil.which("cl", path=vc_env.get("PATH"))
        if cl_vc and _is_x64_cl(Path(cl_vc)):
            return "cl", Path(cl_vc).resolve(), vc_env

    raise RuntimeError(
        "No x64 C++ compiler found (checked cl.exe x64, clang++, clang-cl, and vcvars64.bat)"
    )


def compile_native_x64_exe(
    *,
    compiler_kind: str,
    compiler_path: Path,
    build_env: dict[str, str],
    sources: list[Path],
    include_dirs: list[Path],
    out_exe: Path,
    obj_dir: Path,
) -> list[str]:
    """Compile widened sources and parity driver into a native AMD64 PE32+ exe."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    out_exe.parent.mkdir(parents=True, exist_ok=True)

    if compiler_kind == "cl":
        obj_files: list[Path] = []
        batch_size = max(1, CL_COMPILE_BATCH_SIZE)
        for batch_idx in range(0, len(sources), batch_size):
            batch_sources = sources[batch_idx : batch_idx + batch_size]
            batch_num = batch_idx // batch_size
            batch_obj_dir = obj_dir / f"batch_{batch_num:02d}"
            batch_obj_dir.mkdir(parents=True, exist_ok=True)
            rsp_path = obj_dir / f"cl_batch_{batch_num:02d}.rsp"
            rsp_lines = [
                "/nologo",
                "/c",
                "/MP",
                "/bigobj",
                "/std:c++20",
                "/EHsc",
                "/O2",
                "/W4",
                "/WX",
                "/wd4324",
                "/D_CRT_SECURE_NO_WARNINGS",
                f'/Fo"{batch_obj_dir}\\\\"',
            ]
            for inc in include_dirs:
                rsp_lines.append(f'/I"{inc}"')
            for src in batch_sources:
                rsp_lines.append(f'"{src}"')
            rsp_path.write_text("\n".join(rsp_lines) + "\n", encoding="utf-8")
            batch_cmd = [str(compiler_path), f"@{rsp_path}"]
            batch_proc = subprocess.run(
                batch_cmd,
                env=build_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=480,
            )
            combined_out = batch_proc.stdout + "\n" + batch_proc.stderr
            if batch_proc.returncode != 0:
                raise RuntimeError(
                    f"Native x64 MSVC batch {batch_num} compilation failed (rc={batch_proc.returncode}):\n"
                    f"CMD: {' '.join(batch_cmd)}\nSTDOUT:\n{batch_proc.stdout}\nSTDERR:\n{batch_proc.stderr}"
                )
            warn_lines = [
                ln.strip()
                for ln in combined_out.splitlines()
                if re.search(r":\s*warning\s+C\d+:", ln)
            ]
            if warn_lines:
                raise RuntimeError(
                    f"Native x64 MSVC /W4 batch {batch_num} emitted {len(warn_lines)} warning(s):\n"
                    + "\n".join(warn_lines[:20])
                )
            for src in batch_sources:
                obj_path = batch_obj_dir / f"{src.stem}.obj"
                if not obj_path.is_file():
                    raise RuntimeError(
                        f"Native x64 MSVC batch {batch_num} did not emit expected object: {obj_path}"
                    )
                obj_files.append(obj_path)

        link_exe = compiler_path.parent / "link.exe"
        if not link_exe.is_file():
            link_which = shutil.which("link", path=build_env.get("PATH"))
            if not link_which:
                raise RuntimeError("MSVC x64 link.exe not found next to cl.exe or on PATH")
            link_exe = Path(link_which).resolve()

        link_rsp = obj_dir / "link_args.rsp"
        link_lines = [
            "/NOLOGO",
            "/MACHINE:X64",
            f'/OUT:"{out_exe}"',
            *(f'"{obj}"' for obj in obj_files),
            "kernel32.lib",
        ]
        link_rsp.write_text("\n".join(link_lines) + "\n", encoding="utf-8")
        cmd = [str(link_exe), f"@{link_rsp}"]
    elif compiler_kind == "clang-cl":
        rsp_path = obj_dir / "clang_cl_args.rsp"
        rsp_lines = [
            "/m64",
            "/nologo",
            "/std:c++20",
            "/EHsc",
            "/O2",
            "/D_CRT_SECURE_NO_WARNINGS",
            "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            f'/Fo"{obj_dir}\\\\"',
            f'/Fe"{out_exe}"',
        ]
        for inc in include_dirs:
            rsp_lines.append(f'/I"{inc}"')
        for src in sources:
            rsp_lines.append(f'"{src}"')
        rsp_lines.extend(["/link", "kernel32.lib"])
        rsp_path.write_text("\n".join(rsp_lines) + "\n", encoding="utf-8")
        cmd = [str(compiler_path), f"@{rsp_path}"]
    elif compiler_kind == "clang++":
        base_flags = [
            str(compiler_path),
            "--target=x86_64-pc-windows-msvc",
            "-std=c++20",
            "-O2",
            "-D_CRT_SECURE_NO_WARNINGS",
            "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
        ]
        for inc in include_dirs:
            base_flags.extend(["-I", str(inc)])

        compile_jobs: list[tuple[Path, Path, list[str]]] = []
        obj_files: list[Path] = []
        for idx, src in enumerate(sources):
            obj_path = obj_dir / f"{idx:02d}_{src.stem}.obj"
            obj_files.append(obj_path)
            compile_jobs.append(
                (src, obj_path, [*base_flags, "-c", str(src), "-o", str(obj_path)])
            )

        def _compile_one(job: tuple[Path, Path, list[str]]) -> None:
            src, obj_path, c_cmd = job
            c_proc = subprocess.run(
                c_cmd,
                env=build_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            if c_proc.returncode != 0 or not obj_path.is_file():
                raise RuntimeError(
                    f"Native x64 object compilation failed for {src.name} (rc={c_proc.returncode}) with clang++:\n"
                    f"CMD: {' '.join(c_cmd)}\nSTDOUT:\n{c_proc.stdout}\nSTDERR:\n{c_proc.stderr}"
                )

        max_workers = max(1, min(8, os.cpu_count() or 4, len(compile_jobs)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(_compile_one, job) for job in compile_jobs]
            for fut in futures:
                fut.result()

        cmd = [
            str(compiler_path),
            "--target=x86_64-pc-windows-msvc",
            *(str(o) for o in obj_files),
            "-o",
            str(out_exe),
            "-lkernel32",
        ]
    else:
        raise ValueError(f"Unsupported compiler kind: {compiler_kind}")

    proc = subprocess.run(
        cmd,
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=480,
    )
    if proc.returncode != 0 or not out_exe.is_file():
        raise RuntimeError(
            f"Native x64 compilation failed (rc={proc.returncode}) with {compiler_kind}:\n"
            f"CMD: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    if compiler_kind == "cl":
        combined_out = proc.stdout + "\n" + proc.stderr
        warn_lines = [
            ln.strip()
            for ln in combined_out.splitlines()
            if re.search(r":\s*warning\s+C\d+:", ln)
        ]
        if warn_lines:
            raise RuntimeError(
                f"Native x64 MSVC /W4 compilation emitted {len(warn_lines)} warning(s):\n"
                + "\n".join(warn_lines[:20])
            )
    return cmd


def count_registered_widened_functions(
    modules: tuple[dict[str, Any], ...] = TARGET_MODULES,
) -> tuple[int, dict[str, int]]:
    """Count verified recovered functions across registered profile.json manifests."""
    per_module: dict[str, int] = {}
    total = 0
    for mod in modules:
        mod_name = mod["module"]
        profile_json = PROFILES_DIR / mod_name / "profile.json"
        count = 0
        if profile_json.is_file():
            try:
                data = json.loads(profile_json.read_text(encoding="utf-8"))
                regions = data.get("regions")
                if isinstance(regions, dict):
                    count = len(regions)
            except (OSError, json.JSONDecodeError):
                count = 0
        per_module[mod_name] = count
        total += count
    return total, per_module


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


def _widen_one_module_worker(
    args: tuple[dict[str, Any], Path, Path, Path, Path | None],
) -> tuple[str, dict[str, Any], list[dict[str, str]]]:
    mod, staged_root, widened_root, manifests_dir, clang_for_widening = args
    mod_name = mod["module"]
    guard_structs: list[str] = list(mod.get("guard_x86_static_assert_structs", []))
    symbol_renames: dict[str, str] = dict(mod.get("symbol_renames", {}))
    mod_staging_adjustments: list[dict[str, str]] = []

    input_sources: list[Path] = []
    if guard_structs or symbol_renames:
        mod_staged = staged_root / mod_name
        mod_staged.mkdir(parents=True, exist_ok=True)
        for src in mod["sources"]:
            dst = mod_staged / src.name
            shutil.copy2(src, dst)
            if guard_structs and dst.suffix.lower() in (".h", ".hpp"):
                mod_staging_adjustments.extend(
                    guard_x86_static_asserts_for_staging(dst, guard_structs)
                )
            if symbol_renames:
                mod_staging_adjustments.extend(
                    apply_symbol_renames_for_staging(dst, symbol_renames)
                )
            input_sources.append(dst.resolve())
    else:
        input_sources = [p.resolve() for p in mod["sources"]]

    manifest_path = manifests_dir / f"{mod_name}.manifest.json"
    manifest_payload = {
        "schema": widen_x64.MANIFEST_SCHEMA,
        "module": mod_name,
        "sources": [str(p) for p in input_sources],
        "fixed_wire_structs": mod["fixed_wire_structs"],
        "rewrite_win32_apis": True,
        "strip_x86_calling_conventions": True,
    }
    manifest_path.write_text(
        json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8"
    )

    mod_out = widened_root / mod_name
    w_report = widen_x64.run_widening(
        manifest_path, mod_out, clang_path=clang_for_widening
    )
    return mod_name, w_report, mod_staging_adjustments


def run_verification(
    out_dir: Path,
    *,
    launches: int = 10,
    compiler: str = "auto",
) -> dict[str, Any]:
    if launches < 1:
        raise ValueError("--launches must be >= 1")

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    staged_root = out_dir / "staged"
    widened_root = out_dir / "widened"
    manifests_dir = out_dir / "manifests"
    staged_root.mkdir(parents=True, exist_ok=True)
    widened_root.mkdir(parents=True, exist_ok=True)
    manifests_dir.mkdir(parents=True, exist_ok=True)

    widening_reports: dict[str, Any] = {}
    widened_cpp_files: list[Path] = []
    widened_inc_dirs: list[Path] = []
    lowering_records: list[dict[str, str]] = []
    staging_adjustments: list[dict[str, str]] = []
    widening_all_passed = True

    t_widen_start = time.perf_counter()
    clang_for_widening = widen_x64.find_clang()

    max_widen_workers = max(1, min(16, os.cpu_count() or 8, len(TARGET_MODULES)))
    widen_jobs = [
        (mod, staged_root, widened_root, manifests_dir, clang_for_widening)
        for mod in TARGET_MODULES
    ]
    with concurrent.futures.ProcessPoolExecutor(max_workers=max_widen_workers) as pool:
        widen_results = list(pool.map(_widen_one_module_worker, widen_jobs))

    for mod_name, w_report, mod_staging_adjustments in widen_results:
        staging_adjustments.extend(mod_staging_adjustments)
        widening_reports[mod_name] = w_report

        if w_report.get("status") != "passed":
            widening_all_passed = False
            continue

        for file_rep in w_report.get("files", []):
            out_file_str = file_rep.get("output")
            if not out_file_str:
                continue
            out_file = Path(out_file_str)
            if out_file.suffix.lower() in (".h", ".hpp"):
                lowering_records.extend(deduplicate_shared_structs_in_header(out_file))
                if out_file.parent not in widened_inc_dirs:
                    widened_inc_dirs.append(out_file.parent)
            elif out_file.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                lowering_records.extend(lower_x86_inline_asm_for_x64(out_file))
                widened_cpp_files.append(out_file)

    widening_elapsed_s = round(time.perf_counter() - t_widen_start, 3)

    if not widening_all_passed:
        failed = [m for m, r in widening_reports.items() if r.get("status") != "passed"]
        raise RuntimeError(
            f"One or more modules failed widen_x64 verification ({failed}); aborting x64 build."
        )

    driver_cpp = out_dir / "native_x64_parity_driver.cpp"
    driver_cpp.write_text(PARITY_DRIVER_SOURCE, encoding="utf-8")

    compiler_kind, compiler_path, build_env = detect_x64_compiler(compiler)
    exe_path = out_dir / "native_x64_parity.exe"
    obj_dir = out_dir / "obj"

    compile_cmd = compile_native_x64_exe(
        compiler_kind=compiler_kind,
        compiler_path=compiler_path,
        build_env=build_env,
        sources=[*widened_cpp_files, driver_cpp],
        include_dirs=widened_inc_dirs,
        out_exe=exe_path,
        obj_dir=obj_dir,
    )

    pe_info = inspect_pe_x64(exe_path)
    if not pe_info["verified"]:
        raise RuntimeError(
            f"Compiled executable is not AMD64 PE32+: "
            f"Machine={pe_info['machine_hex']}, Magic={pe_info['magic_hex']}"
        )

    launch_results: list[dict[str, Any]] = []
    durations_ms: list[float] = []

    for idx in range(launches):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(exe_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        durations_ms.append(elapsed_ms)

        parsed_checks: dict[str, Any] | None = None
        parse_error: str | None = None
        stdout_clean = proc.stdout.strip()
        if stdout_clean:
            try:
                parsed_checks = json.loads(stdout_clean.splitlines()[-1])
            except json.JSONDecodeError as exc:
                parse_error = str(exc)

        launch_passed = (
            proc.returncode == 0
            and parsed_checks is not None
            and parsed_checks.get("all_passed") is True
            and parsed_checks.get("is_64bit") is True
            and parsed_checks.get("win64_cs_init") == 1
            and parsed_checks.get("win64_cs_delete") == 1
            and parsed_checks.get("win64_tls_alloc") == 1
            and parsed_checks.get("win64_tls_free") == 1
        )
        launch_results.append(
            {
                "launch_index": idx + 1,
                "returncode": proc.returncode,
                "duration_ms": round(elapsed_ms, 3),
                "passed": launch_passed,
                "checks": parsed_checks,
                "parse_error": parse_error,
                "stderr": proc.stderr.strip(),
            }
        )

    all_passed = (
        widening_all_passed
        and pe_info["verified"]
        and len(launch_results) == launches
        and all(lr["passed"] for lr in launch_results)
    )

    total_widened_functions, per_module_functions = count_registered_widened_functions(
        TARGET_MODULES
    )

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "machine": pe_info["machine"],
        "pe": pe_info,
        "compiler": {
            "kind": compiler_kind,
            "path": compiler_path.as_posix(),
            "command": compile_cmd,
        },
        "modules": [m["module"] for m in TARGET_MODULES],
        "total_widened_functions": total_widened_functions,
        "per_module_functions": per_module_functions,
        "widening_elapsed_s": widening_elapsed_s,
        "widening_workers": max_widen_workers,
        "widening_reports": widening_reports,
        "x64_staging_adjustments": staging_adjustments,
        "x64_inline_asm_lowering": lowering_records,
        "launches": len(launch_results),
        "median_ms": round(statistics.median(durations_ms), 3) if durations_ms else 0.0,
        "launch_results": launch_results,
        "all_passed": all_passed,
    }

    report_path = out_dir / "native-x64-parity-report.json"
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Stage S5 native x64 widening, compilation, PE32+ verification, "
            f"and multi-launch behavioral parity verifier across all {len(TARGET_MODULES)} BFBC2 profiles."
        )
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory for widened sources, native_x64_parity.exe, and report.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Verify all registered BFBC2 native x64 modules (default behavior).",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native x64 executions to run (default: 10).",
    )
    parser.add_argument(
        "--compiler",
        choices=("auto", "cl", "clang++", "clang-cl"),
        default="auto",
        help="Native x64 compiler to use (default: auto).",
    )
    args = parser.parse_args(argv)

    t_total = time.perf_counter()
    out_dir = args.out
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="w2w_native_x64_all_")
        out_dir = Path(tmp_ctx.name) / "out"

    try:
        report = run_verification(
            out_dir,
            launches=args.launches,
            compiler=args.compiler,
        )
    except Exception as exc:
        print(f"verify_native_x64_profile error: {exc}", file=sys.stderr)
        return 2
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    elapsed_s = round(time.perf_counter() - t_total, 2)
    print(
        f"verify_native_x64_profile: modules={len(report['modules'])} "
        f"functions={report.get('total_widened_functions', 0)} "
        f"machine={report['machine']} "
        f"compiler={report['compiler']['kind']} "
        f"launches={report['launches']} "
        f"median_ms={report['median_ms']} "
        f"widening_s={report['widening_elapsed_s']} "
        f"total_s={elapsed_s} "
        f"all_passed={report['all_passed']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
