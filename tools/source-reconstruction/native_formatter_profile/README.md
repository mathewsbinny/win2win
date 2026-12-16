# Pinned standalone formatter profile

Run from the Win2Win checkout with Python, the reconstruction Python dependencies, CMake, and the Visual Studio Windows x86 and x64 C++ toolchains. The default generator is Visual Studio 18 2026.

```powershell
python -B tools/source-reconstruction/verify_formatter_profile.py --original $game --graph $pinnedGraph --out $newOutput
```

The checked-in profile records the original PE SHA-256, six graph hashes, two original body hashes, and five controlled inputs. Each run checks those pins and the original clock import slot, then replays the original clock and formatter bodies offline. The timestamp model supplies each declared FILETIME output and preserves stdcall stack cleanup. Replay checks the original formatter's cdecl return, callee-saved registers, caller-owned arguments, declared memory accesses, and pinned static edges. The original PE is read for offline analysis.

The same command builds the recovered C++ sources into fresh Win32 and AMD64 executables and checks the PE architectures and imports. It then compares the output and clock state of both native executables with fresh original replay observations, repeats the AMD64 runs, and checks six authored failure inputs. The output directory contains both executables, build logs, and a report linking the input, source, clock, graph, and artifact evidence. A failed comparison returns a nonzero exit code.

Run the wrong-image, wrong-graph, and wrong-body controls separately:

```powershell
python -B tools/source-reconstruction/native_formatter_profile/verify_rejections.py --original $game --graph $pinnedGraph --out $rejectionOutput
```

This gate covers the standalone registration formatter module. It starts from a local original PE and checked-in recovered C++ and uses neither saved replay outputs nor a prebuilt Win32 executable. Full-application autonomous native recovery remains a separate roadmap item.
