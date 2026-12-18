# Target Applications

This document tracks candidate 32-bit Windows (`PE32 / i386`) applications and games targeted for Win2Win Phase 1 (verified 1:1 x86 C++ source reconstruction) and Phase 2 (automated native 64-bit widening and porting).

All target work follows Win2Win's clean-room policy: no copyrighted binaries, raw assets, or game-derived machine code are distributed in the public repository. Users supply their own legally owned executables locally.

---

## Games

| Target | Era / Engine | Compiler & Middleware Notes | Primary Motivation | Status |
|---|---|---|---|---|
| **Battlefield: Bad Company 2 (BFBC2)** | 2010 · Frostbite 1.5 | MSVC 8.0 (`MSVCR80.dll`), EASTL, Havok, Scaleform, Granny3D, Bink, D3D9/10/11 | Primary full-scale validation target for Phase 1 & Phase 2 | **Active** *(Primary Target)* |
| **Fallout 3** | 2008 · Gamebryo | MSVC, Havok, Bink, D3D9 | Classic 32-bit 4 GB virtual address space (VAS) ceiling under heavy modding; shared Gamebryo/Havok lineage with Fallout: New Vegas | Planned |
| **Fallout: New Vegas** | 2010 · Gamebryo | MSVC, Havok, Bink, D3D9 | Infamous 32-bit 4 GB out-of-memory ceiling with massive active modding ecosystem; high Havok/Bink/MSVC reuse | Planned |
| **The Sims 3** | 2009 · EA Engine | MSVC, D3D9 | Severe 32-bit 4 GB memory exhaustion and Error 12 save crashes across expansion packs and custom content; no native 64-bit Windows release | Planned |
| **Total War: Medieval II** | 2006 · TW Engine 2 | MSVC, D3D9 | Active overhaul modding scene capped by 32-bit memory limits on large campaigns and battles | Planned |
| **Grand Theft Auto IV** | 2008 · RAGE | MSVC, D3D9 | Notorious 32-bit memory/VRAM constraints, texture streaming limits, and legacy Win32 runtime bottlenecks | Planned |

---

## Utilities, Creative & Media Tools

Non-game 32-bit Win32 applications and DLL plugins are both high-value preservation targets and ideal smaller-scale proof targets for Win2Win's end-to-end Phase 1 + Phase 2 pipeline.

### Audio Production & Legacy 32-bit VST2 Plugins
| Target | Era / Type | Primary Motivation | Status |
|---|---|---|---|
| **Legacy 32-bit VST2 Synths & Effects** *(e.g., classic CamelCrusher, Synth1 32-bit, abandoned 2000s freeware VSTs)* | 2000s · Win32 DLL plugins | Modern 64-bit DAWs dropped native 32-bit VST2 support; widening abandoned 32-bit DSP DLLs to native 64-bit eliminates fragile bit-bridges | Planned |
| **Winamp 2.x & Classic DSP/Input Plugins** | 2000–2003 · Win32 / GDI | Iconic lightweight media player with a vast abandoned 32-bit plugin ecosystem | Planned |
| **Cool Edit Pro 2.1** | 2003 · Win32 Audio Editor | Classic lightweight audio workstation locked to 32-bit RAM limits on large multi-track projects | Planned |

### Video & Media Processing
| Target | Era / Type | Primary Motivation | Status |
|---|---|---|---|
| **VirtualDub (Core & 32-bit Filter Plugins)** | 2000s · Win32 / VFW | Clean Win32 C++ proof target; archival/restoration communities still rely on abandoned 32-bit video filters capped at 4 GB RAM on HD/4K footage | Planned |
| **AviSynth 32-bit Filter Plugins** | 2000s · Win32 DLL plugins | Widely used video-restoration plugins stuck on 32-bit DLLs with lost upstream source | Planned |

### Legacy Creative, 3D & Modding Tools
| Target | Era / Type | Primary Motivation | Status |
|---|---|---|---|
| **Paint Shop Pro 7 / 8 / 9** | 2000–2004 · Win32 Image Editor | Beloved lightweight classic image editor capped by 32-bit memory limits on modern high-resolution canvases | Planned |
| **MilkShape 3D / GMAX / Bryce** | 2000s · Win32 3D / Modeling | Classic modeling and game-modding tools without modern 64-bit releases | Planned |
| **Legacy 32-bit Game-Modding Utilities** *(e.g., Wally, classic NIF/BSP tools)* | 2000s · Win32 Utilities | Small, clean Win32/GDI tools useful for validating multi-target conversion and asset workflows | Planned |

### Classic System & Productivity Utilities
| Target | Era / Type | Primary Motivation | Status |
|---|---|---|---|
| **SpaceMonger 1.4** | 2000 · Win32 / GDI | Compact, self-contained classic disk-usage visualizer; ideal small-scale proof target for 100% Phase 1 + Phase 2 conversion | Planned |
| **Classic WinDirStat (32-bit)** | 2003 · Win32 / MFC | Clean Win32 utility for validating MSVC/MFC/GDI recovery and native x64 widening | Planned |

### Scientific, Engineering & Industrial Legacy Software
| Target | Era / Type | Primary Motivation | Status |
|---|---|---|---|
| **Abandoned Lab, CNC, EEPROM & CAD/GIS Utilities** | 1998–2015 · Win32 | Irreplaceable vendor-abandoned 32-bit executables currently kept alive only inside legacy Windows XP/7 VMs | Planned |

