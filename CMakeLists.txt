cmake_minimum_required(VERSION 3.20)
project(Win2Win VERSION 0.2.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Probe the compiler's target because the system processor can describe
# the build machine when the selected compiler emits a different architecture.
include(CheckCXXSourceCompiles)
check_cxx_source_compiles([=[
#if defined(_M_ARM64EC) || (!defined(_M_X64) && !defined(__x86_64__))
#error Win2Win requires an x64 compiler target
#endif
static_assert(sizeof(void*) == 8);
int main() { return 0; }
]=] WIN2WIN_TARGET_X64)
if(NOT WIN2WIN_TARGET_X64)
  message(FATAL_ERROR "The current native runtime requires an x64 compiler target")
endif()
option(WIN2WIN_SANITIZERS "Enable AddressSanitizer (and UBSan on GCC/Clang outside MSVC mode)" OFF)
include(cmake/MSVCAddressSanitizer.cmake)
option(WIN2WIN_TRACK_DEFINED_FLAGS "Track defined guest status flags for differential testing" ON)
option(WIN2WIN_HW_FAULT_MEM "Use OS VirtualProtect + SEH hardware-faulted FlatMem" OFF)
option(WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS "Index aligned function heads in dense dispatch pages" OFF)
option(WIN2WIN_RUNTIME_ONLY_CORE "Omit compiler analysis and emission from the runtime core archive" OFF)
option(WIN2WIN_CLANG_TIDY "Run clang-tidy on Win2Win compiler and runtime sources" OFF)
if(WIN2WIN_CLANG_TIDY)
  find_program(WIN2WIN_CLANG_TIDY_EXECUTABLE NAMES clang-tidy REQUIRED)
  set(WR_CLANG_TIDY "${WIN2WIN_CLANG_TIDY_EXECUTABLE}")
  if(MSVC)
    # clang-tidy needs the exception mode explicitly for the MSVC frontend.
    if(WIN2WIN_HW_FAULT_MEM)
      list(APPEND WR_CLANG_TIDY --extra-arg=/EHa)
    else()
      list(APPEND WR_CLANG_TIDY --extra-arg=/EHsc)
    endif()
  endif()
endif()
option(WIN2WIN_RUNTIME_WINHTTP "Include the Windows WinHTTP guest runtime module" ON)
option(WIN2WIN_RUNTIME_IPHELPER "Include the Windows IP Helper guest runtime module" ON)
option(WIN2WIN_RUNTIME_NETBIOS "Include the Windows NetBIOS guest runtime module" ON)
option(WIN2WIN_RUNTIME_WAVEAUDIO "Include the Windows WaveAudio guest runtime module" ON)
option(WIN2WIN_RUNTIME_DIRECTINPUT8 "Include the Windows DirectInput 8 guest runtime module" ON)
option(WIN2WIN_RUNTIME_DIRECTSOUND "Include the Windows DirectSound guest runtime module" ON)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE)
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zydis/CMakeLists.txt")
  message(FATAL_ERROR "Initialize the pinned decoder: git submodule update --init --recursive third_party/zydis")
endif()
add_subdirectory(third_party/zydis EXCLUDE_FROM_ALL)
set(WR_GAS_ABI sysv)
if(WIN32)
  set(WR_GAS_ABI win64)
endif()
set(WR_FP_OUT "${CMAKE_CURRENT_BINARY_DIR}/native")
# During a cross-build the floating-point generator must run on the build host.
if(CMAKE_CROSSCOMPILING AND NOT CMAKE_CROSSCOMPILING_EMULATOR)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  set(WR_FP_GENERATOR "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_fp_asm.py")
  set(WR_FP_GENERATOR_DEPS
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_fp_asm.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/fp_recipes.def"
    "${CMAKE_CURRENT_SOURCE_DIR}/tools/fp_helper_wrapper.def")
else()
  add_executable(win2win_fp_generator EXCLUDE_FROM_ALL tools/generate_fp_asm.cpp)
  set(WR_FP_GENERATOR win2win_fp_generator)
  set(WR_FP_GENERATOR_DEPS win2win_fp_generator)
endif()
add_custom_command(
  OUTPUT "${WR_FP_OUT}/x87_helpers.asm" "${WR_FP_OUT}/x87_helpers.S" "${WR_FP_OUT}/x87_dispatch.hpp"
  COMMAND ${WR_FP_GENERATOR} --out "${WR_FP_OUT}" --gas-abi ${WR_GAS_ABI}
  DEPENDS ${WR_FP_GENERATOR_DEPS}
  VERBATIM)
if(MSVC)
  enable_language(ASM_MASM)
  add_library(win2win_native STATIC "${WR_FP_OUT}/x87_helpers.asm")
else()
  enable_language(ASM)
  add_library(win2win_native STATIC "${WR_FP_OUT}/x87_helpers.S")
endif()
set_target_properties(win2win_native PROPERTIES POSITION_INDEPENDENT_CODE ON)
add_library(win2win_core_options INTERFACE)
target_include_directories(win2win_core_options INTERFACE include)
target_link_libraries(win2win_core_options INTERFACE Zydis)
target_compile_definitions(win2win_core_options INTERFACE WIN2WIN_TRACK_DEFINED_FLAGS=$<BOOL:${WIN2WIN_TRACK_DEFINED_FLAGS}>)
if(WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS)
  target_compile_definitions(win2win_core_options INTERFACE WIN2WIN_EXPERIMENTAL_DISPATCH_PAGE_HEADS=1)
endif()

add_library(win2win_image_objects OBJECT
  src/pe.cpp
  src/pe_modules.cpp
  src/resources.cpp
  src/x86.cpp)
target_link_libraries(win2win_image_objects PRIVATE win2win_core_options)

add_library(win2win_compiler_objects OBJECT
  src/call_summary.cpp
  src/cfg.cpp
  src/cfg_callbacks.cpp
  src/cfg_seed_analysis.cpp
  src/cfg_switch.cpp
  src/cfg_json.cpp
  src/indirect.cpp
  src/indirect_batch.cpp
  src/lift.cpp
  src/lift_llvm_registers.cpp
  src/lift_llvm_register_memory.cpp
  src/lift_llvm_register_module.cpp
  src/lift_llvm_register_simd.cpp
  src/lift_fp.cpp
  src/lift_x87.cpp
  src/lift_sse_move.cpp
  src/lift_sse_arithmetic.cpp
  src/lift_sse_direct.cpp
  src/lift_simd_native.cpp
  src/lift_scalar_integer.cpp
  src/lift_instruction.cpp
  src/lift_operands.cpp
  src/lift_scalar_alu.cpp
  src/lift_scalar_transfer.cpp
  src/lift_scalar_misc.cpp
  src/lift_control_transfer.cpp
  src/lift_bit_operations.cpp
  src/project_output.cpp)
target_link_libraries(win2win_compiler_objects PRIVATE win2win_core_options)
if(BUILD_SHARED_LIBS)
  set_target_properties(win2win_image_objects win2win_compiler_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()
add_library(win2win_compiler STATIC
  $<TARGET_OBJECTS:win2win_image_objects>
  $<TARGET_OBJECTS:win2win_compiler_objects>)
target_link_libraries(win2win_compiler PUBLIC win2win_core_options)

# Existing consumers retain the combined archive unless they select runtime-only core.
add_library(win2win_core
  $<TARGET_OBJECTS:win2win_image_objects>
  src/compiled.cpp
  src/memory_arena.cpp
  src/memory_bytes.cpp
  src/memory_regions.cpp
  src/memory_snapshot.cpp
  src/simd_fault.cpp)
if(NOT WIN2WIN_RUNTIME_ONLY_CORE)
  target_sources(win2win_core PRIVATE $<TARGET_OBJECTS:win2win_compiler_objects>)
endif()
target_link_libraries(win2win_core PUBLIC win2win_core_options)
if(WIN2WIN_CLANG_TIDY)
  set_property(TARGET win2win_core win2win_image_objects win2win_compiler_objects
    PROPERTY CXX_CLANG_TIDY "${WR_CLANG_TIDY}")
endif()
if(MSVC)
  # Correct guest faults depend on C++ stack unwinding (locks, scratch pages,
  # and callback scopes). Keep this a transitive requirement, not a default
  # CMAKE_CXX_FLAGS value that an ASan or parent-project configuration can erase.
  if(WIN2WIN_HW_FAULT_MEM)
    target_compile_definitions(win2win_core_options INTERFACE WIN2WIN_HW_FAULT_MEM=1)
    target_compile_options(win2win_core_options INTERFACE
      "$<$<COMPILE_LANGUAGE:CXX>:/EHa>"
      "$<$<COMPILE_LANGUAGE:CXX>:/we4530>")
  else()
    target_compile_options(win2win_core_options INTERFACE
      "$<$<COMPILE_LANGUAGE:CXX>:/EHsc>"
      "$<$<COMPILE_LANGUAGE:CXX>:/we4530>")
  endif()
  # Keep diagnostics private to owned code. Reject implicit value changes and
  # shadowing in the runtime and compiler without treating SDK deprecations as errors.
  set(WR_PROJECT_WARNINGS /W4 /permissive- /we4244 /we4245 /we4267 /we4456 /we4457 /we4458 /we4459)
else()
  set(WR_PROJECT_WARNINGS -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif()
target_compile_options(win2win_core PRIVATE ${WR_PROJECT_WARNINGS})
target_compile_options(win2win_image_objects PRIVATE ${WR_PROJECT_WARNINGS})
target_compile_options(win2win_compiler_objects PRIVATE ${WR_PROJECT_WARNINGS})
if(WIN2WIN_SANITIZERS)
  if(MSVC)
    set(WR_ASAN_COMPILE "$<$<COMPILE_LANGUAGE:C,CXX>:/fsanitize=address;/Zi>")
    set(WR_ASAN_LINK /INCREMENTAL:NO /DEBUG)
    target_compile_options(win2win_core_options INTERFACE "${WR_ASAN_COMPILE}")
    target_link_options(win2win_core_options INTERFACE ${WR_ASAN_LINK})
    foreach(decoder Zydis Zycore)
      if(TARGET ${decoder})
        get_target_property(decoder_imported ${decoder} IMPORTED)
        if(NOT decoder_imported)
          target_compile_options(${decoder} PRIVATE "${WR_ASAN_COMPILE}")
          target_link_options(${decoder} PRIVATE ${WR_ASAN_LINK})
        endif()
      endif()
    endforeach()
  else()
    target_compile_options(win2win_core_options INTERFACE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(win2win_core_options INTERFACE -fsanitize=address,undefined)
  endif()
endif()
add_library(win2win_guest src/runtime/process.cpp src/runtime/process_callbacks.cpp src/runtime/process_exceptions.cpp src/runtime/guest_seh.cpp src/runtime/process_fls.cpp src/runtime/process_snapshot.cpp src/runtime/process_loader.cpp src/runtime/process_threads.cpp src/runtime/win32.cpp src/runtime/win32_nls.cpp src/runtime/nls_reference.cpp src/runtime/win32_profiles.cpp src/runtime/win32_files.cpp src/runtime/win32_sync.cpp src/runtime/win32_threads.cpp src/runtime/win32_crt.cpp src/runtime/win32_crt_format.cpp src/runtime/win32_crt_time.cpp src/runtime/gui.cpp src/runtime/directdraw.cpp src/runtime/direct3d9.cpp src/runtime/direct3d11.cpp src/runtime/d3d11_transfer.cpp src/runtime/dxgi.cpp src/runtime/registry.cpp src/runtime/winsock.cpp src/runtime/xinput.cpp src/runtime/ole.cpp src/runtime/ole_activation.cpp src/runtime/ole_apartment_streams.cpp src/runtime/ole_proxy_security.cpp src/runtime/ole_stream.cpp src/runtime/d3dx9_math.cpp src/runtime/common_controls.cpp src/runtime/d3d_reflect.cpp src/runtime/d3dx_textures.cpp src/runtime/d3dx11_compile.cpp)
find_package(Threads REQUIRED)
target_sources(win2win_guest PRIVATE src/runtime/win32_heap.cpp src/runtime/process_runner.cpp src/runtime/process_differential.cpp src/runtime/file_overlap.cpp src/runtime/diagnostics.cpp src/runtime/dbghelp.cpp src/runtime/interpreter.cpp src/runtime/hotspots.cpp)
if(WIN2WIN_CLANG_TIDY)
  set_property(TARGET win2win_guest PROPERTY CXX_CLANG_TIDY "${WR_CLANG_TIDY}")
endif()
target_include_directories(win2win_guest PRIVATE "${WR_FP_OUT}")
target_compile_options(win2win_guest PRIVATE ${WR_PROJECT_WARNINGS})
target_link_libraries(win2win_guest PUBLIC win2win_core win2win_native PRIVATE Threads::Threads)
if(WIN32)
  target_sources(win2win_guest PRIVATE
    src/runtime/gui_window.cpp
    src/runtime/win32_crt_scanf.cpp
    src/runtime/gui_user32.cpp
    src/runtime/gui_opengl.cpp
    src/runtime/gui_gdi.cpp
    src/runtime/gui_gdiplus.cpp
    src/runtime/gui_clipboard.cpp
  )
  target_link_libraries(win2win_guest PUBLIC user32 comdlg32 gdi32 gdiplus ole32 opengl32 ddraw d3d9 dxgi dxguid uuid advapi32 ws2_32 msimg32)
endif()
function(win2win_add_windows_runtime target option source)
  if(NOT WIN32 OR NOT ${option})
    return()
  endif()
  add_library(${target} OBJECT ${source})
  if(WIN2WIN_CLANG_TIDY)
    set_property(TARGET ${target} PROPERTY CXX_CLANG_TIDY "${WR_CLANG_TIDY}")
  endif()
  target_link_libraries(${target} PRIVATE win2win_core)
  target_compile_options(${target} PRIVATE ${WR_PROJECT_WARNINGS})
  target_sources(win2win_guest PRIVATE $<TARGET_OBJECTS:${target}>)
  if(ARGN)
    target_link_libraries(win2win_guest PRIVATE ${ARGN})
  endif()
  # Keep module toggles out of unrelated runtime compile commands.
  set_property(SOURCE src/runtime/process_loader.cpp src/runtime/process_snapshot.cpp
    APPEND PROPERTY COMPILE_DEFINITIONS ${option}=1)
endfunction()
win2win_add_windows_runtime(win2win_rt_winhttp WIN2WIN_RUNTIME_WINHTTP src/runtime/winhttp.cpp winhttp)
win2win_add_windows_runtime(win2win_rt_iphelper WIN2WIN_RUNTIME_IPHELPER src/runtime/iphelper.cpp iphlpapi)
win2win_add_windows_runtime(win2win_rt_netbios WIN2WIN_RUNTIME_NETBIOS src/runtime/netbios.cpp)
win2win_add_windows_runtime(win2win_rt_waveaudio WIN2WIN_RUNTIME_WAVEAUDIO src/runtime/waveaudio.cpp winmm)
win2win_add_windows_runtime(win2win_rt_directinput8 WIN2WIN_RUNTIME_DIRECTINPUT8 src/runtime/directinput8.cpp dinput8)
win2win_add_windows_runtime(win2win_rt_directsound WIN2WIN_RUNTIME_DIRECTSOUND src/runtime/directsound.cpp)
# The stock Windows CLI can build without compiling the guest runtime.
option(WIN2WIN_USE_BUNDLED_IMPORT_CATALOG "Use the bundled catalog for the default Windows runtime" ON)
set(WIN2WIN_PREBUILT_IMPORT_CATALOG "" CACHE FILEPATH "Previously generated import_catalog_entries.inc")
set(WR_PREBUILT_IMPORT_CATALOG "${WIN2WIN_PREBUILT_IMPORT_CATALOG}")
if(NOT WR_PREBUILT_IMPORT_CATALOG AND WIN2WIN_USE_BUNDLED_IMPORT_CATALOG AND WIN32
    AND WIN2WIN_RUNTIME_WINHTTP AND WIN2WIN_RUNTIME_IPHELPER AND WIN2WIN_RUNTIME_NETBIOS
    AND WIN2WIN_RUNTIME_WAVEAUDIO AND WIN2WIN_RUNTIME_DIRECTINPUT8 AND WIN2WIN_RUNTIME_DIRECTSOUND)
  set(WR_PREBUILT_IMPORT_CATALOG "${CMAKE_CURRENT_SOURCE_DIR}/src/import_catalog/windows-x64.inc")
endif()
set(WR_CAN_RUN_IMPORT_CATALOG_GENERATOR ON)
if(CMAKE_CROSSCOMPILING AND NOT CMAKE_CROSSCOMPILING_EMULATOR)
  set(WR_CAN_RUN_IMPORT_CATALOG_GENERATOR OFF)
endif()
if(WR_CAN_RUN_IMPORT_CATALOG_GENERATOR)
  add_executable(win2win_import_catalog_generator EXCLUDE_FROM_ALL tools/generate_import_catalog.cpp)
  target_link_libraries(win2win_import_catalog_generator PRIVATE win2win_guest)
endif()
if(WR_PREBUILT_IMPORT_CATALOG)
  if(NOT EXISTS "${WR_PREBUILT_IMPORT_CATALOG}" OR IS_DIRECTORY "${WR_PREBUILT_IMPORT_CATALOG}")
    message(FATAL_ERROR "WIN2WIN_PREBUILT_IMPORT_CATALOG must name an existing catalog file")
  endif()
  set(WR_IMPORT_CATALOG_DIR "${CMAKE_CURRENT_BINARY_DIR}/prebuilt-import-catalog")
  set(WR_IMPORT_CATALOG "${WR_IMPORT_CATALOG_DIR}/import_catalog_entries.inc")
  configure_file("${WR_PREBUILT_IMPORT_CATALOG}" "${WR_IMPORT_CATALOG}" COPYONLY)
  if(WR_CAN_RUN_IMPORT_CATALOG_GENERATOR)
    set(WR_RUNTIME_IMPORT_CATALOG "${CMAKE_CURRENT_BINARY_DIR}/import-catalog/$<CONFIG>/runtime-check.inc")
    add_custom_target(win2win_verify_import_catalog
      COMMAND win2win_import_catalog_generator "${WR_RUNTIME_IMPORT_CATALOG}"
      COMMAND "${CMAKE_COMMAND}" -E compare_files "${WR_IMPORT_CATALOG}" "${WR_RUNTIME_IMPORT_CATALOG}"
      DEPENDS win2win_import_catalog_generator
      VERBATIM)
  endif()
elseif(WR_CAN_RUN_IMPORT_CATALOG_GENERATOR)
  set(WR_IMPORT_CATALOG_DIR "${CMAKE_CURRENT_BINARY_DIR}/import-catalog/$<CONFIG>")
  set(WR_IMPORT_CATALOG "${WR_IMPORT_CATALOG_DIR}/import_catalog_entries.inc")
  add_custom_command(
    OUTPUT "${WR_IMPORT_CATALOG}"
    COMMAND win2win_import_catalog_generator "${WR_IMPORT_CATALOG}"
    DEPENDS win2win_import_catalog_generator
    VERBATIM)
endif()

# A cross-build without a supplied catalog or emulator queries the target registry.
if(NOT WR_PREBUILT_IMPORT_CATALOG AND NOT WR_CAN_RUN_IMPORT_CATALOG_GENERATOR)
  add_library(win2win_import_catalog STATIC src/import_catalog_runtime.cpp)
  target_link_libraries(win2win_import_catalog PRIVATE win2win_guest)
else()
  add_library(win2win_import_catalog STATIC src/import_catalog.cpp "${WR_IMPORT_CATALOG}")
  target_include_directories(win2win_import_catalog PRIVATE "${WR_IMPORT_CATALOG_DIR}")
  if(MSVC AND WIN2WIN_SANITIZERS)
    target_compile_options(win2win_import_catalog PRIVATE "${WR_ASAN_COMPILE}")
  endif()
endif()
target_include_directories(win2win_import_catalog PUBLIC include)
add_executable(win2win src/main.cpp src/graph_export.cpp)
target_link_libraries(win2win PRIVATE win2win_compiler win2win_import_catalog)
include(CTest)
if(BUILD_TESTING)
  if(NOT WIN2WIN_TRACK_DEFINED_FLAGS)
    message(FATAL_ERROR "Win2Win tests require WIN2WIN_TRACK_DEFINED_FLAGS=ON")
  endif()
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  if(WIN32)
    add_executable(win2win_directdraw_boundary tests/directdraw_boundary.cpp)
    target_link_libraries(win2win_directdraw_boundary PRIVATE win2win_guest)
    add_test(NAME directdraw_boundary COMMAND win2win_directdraw_boundary)
    set_tests_properties(directdraw_boundary PROPERTIES TIMEOUT 60)
    add_executable(win2win_gui_boundary tests/gui_boundary.cpp)
    target_link_libraries(win2win_gui_boundary PRIVATE win2win_guest)
    add_test(NAME gui_boundary COMMAND win2win_gui_boundary)
    set_tests_properties(gui_boundary PROPERTIES TIMEOUT 60)
    add_executable(win2win_xinput_boundary tests/xinput_boundary.cpp)
    target_link_libraries(win2win_xinput_boundary PRIVATE win2win_guest)
    add_test(NAME xinput_boundary COMMAND win2win_xinput_boundary)
    set_tests_properties(xinput_boundary PROPERTIES TIMEOUT 60)
  endif()
  add_executable(win2win_resource_tests tests/resources.cpp)
  target_link_libraries(win2win_resource_tests PRIVATE win2win_core)
  add_test(NAME resources COMMAND win2win_resource_tests)
  add_executable(win2win_tests tests/core.cpp)
  target_link_libraries(win2win_tests PRIVATE win2win_core)
  if(WIN2WIN_RUNTIME_ONLY_CORE)
    target_link_libraries(win2win_tests PRIVATE win2win_compiler)
  endif()
  add_test(NAME core COMMAND win2win_tests)
  add_executable(win2win_fp_faults tests/fp_faults.cpp)
  target_link_libraries(win2win_fp_faults PRIVATE win2win_core win2win_native)
  add_test(NAME fp_faults COMMAND win2win_fp_faults)
  add_test(NAME target_fp_selector COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/target_fp_selector.py)
  add_test(NAME dev_loop COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dev_loop.py)
  add_test(NAME trace_profile COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/trace_profile.py)
  add_test(NAME index_gaps COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/index_gaps.py)
  add_test(NAME function_index COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/function_index.py)
  add_test(NAME diff_unicorn COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/diff_unicorn.py)
  add_test(NAME frida_trace COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/frida_trace.py)
  add_test(NAME seed_batch COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/seed_batch.py)
  add_test(NAME scenario_ledger COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/scenario_ledger.py)
  add_test(NAME nls_data COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_nls.py --check)
  add_executable(win2win_exception_unwind tests/exception_unwind.cpp)
  target_link_libraries(win2win_exception_unwind PRIVATE win2win_core Threads::Threads)
  add_test(NAME exception_unwind COMMAND win2win_exception_unwind)
  set_tests_properties(exception_unwind PROPERTIES TIMEOUT 30)
  add_executable(win2win_nls_tests tests/nls.cpp)
  target_link_libraries(win2win_nls_tests PRIVATE win2win_guest)
  add_test(NAME nls COMMAND win2win_nls_tests)
  add_executable(win2win_process_tests tests/process.cpp)
  target_link_libraries(win2win_process_tests PRIVATE win2win_guest win2win_import_catalog)
  add_test(NAME process COMMAND win2win_process_tests)
  add_executable(win2win_helper_tls_tests tests/helper_tls.cpp)
  target_link_libraries(win2win_helper_tls_tests PRIVATE win2win_guest)
  add_test(NAME helper_tls COMMAND win2win_helper_tls_tests)
  add_executable(win2win_runtime_tests tests/runtime.cpp)
  target_link_libraries(win2win_runtime_tests PRIVATE win2win_core Threads::Threads)
  if(WIN32)
    add_library(win2win_epoch_writer SHARED tests/epoch_writer.cpp)
    target_link_libraries(win2win_epoch_writer PRIVATE win2win_core)
    target_link_libraries(win2win_runtime_tests PRIVATE win2win_epoch_writer)
  endif()
  add_test(NAME runtime COMMAND win2win_runtime_tests)
  add_test(NAME frontend COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/frontend.py $<TARGET_FILE:win2win>)
  set(disabled_runtime_modules "")
  foreach(module WINHTTP IPHELPER NETBIOS WAVEAUDIO DIRECTINPUT8 DIRECTSOUND)
    if(NOT WIN2WIN_RUNTIME_${module})
      list(APPEND disabled_runtime_modules "${module}")
    endif()
  endforeach()
  list(JOIN disabled_runtime_modules "," disabled_runtime_modules)
  set_property(TEST frontend PROPERTY ENVIRONMENT
    "WIN2WIN_TEST_DISABLED_RUNTIME_MODULES=${disabled_runtime_modules}")
  # Keep the default acceptance gate separate from opt-in conformance tests.
  get_property(WIN2WIN_VERIFICATION_TESTS DIRECTORY PROPERTY TESTS)
  set_property(TEST ${WIN2WIN_VERIFICATION_TESTS} PROPERTY LABELS verification)
endif()
option(WIN2WIN_CONFORMANCE "Compile translated fixtures and compare with external Unicorn" OFF)
if(BUILD_TESTING AND WIN2WIN_CONFORMANCE)
  if(WIN32)
    add_test(NAME directdraw_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/directdraw_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/directdraw_program)
    set_tests_properties(directdraw_program PROPERTIES TIMEOUT 300)
    add_test(NAME window_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/window_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/window_program)
    set_tests_properties(window_program PROPERTIES TIMEOUT 300)
  endif()
  add_test(NAME callback_abi COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/abi_callbacks.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/abi_callbacks)
  add_test(NAME program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/program.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/program)
  set(WIN2WIN_TEST_NINJA ninja)
  if(CMAKE_GENERATOR MATCHES "^Ninja")
    set(WIN2WIN_TEST_NINJA "${CMAKE_MAKE_PROGRAM}")
  endif()
  add_test(NAME crt_initializer_startup
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_initializer_startup.py
      --tool $<TARGET_FILE:win2win> --source ${CMAKE_CURRENT_SOURCE_DIR}
      --cmake ${CMAKE_COMMAND} --ninja ${WIN2WIN_TEST_NINJA} --cxx ${CMAKE_CXX_COMPILER}
      --out ${CMAKE_CURRENT_BINARY_DIR}/crt_initializer_startup)
  set_tests_properties(crt_initializer_startup PROPERTIES TIMEOUT 300)
  if(WIN32 AND MSVC)
    add_test(NAME user32_graphics_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_graphics_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_graphics_program)
    set_tests_properties(user32_graphics_program PROPERTIES TIMEOUT 360)
    add_test(NAME user32_messagebox_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_messagebox_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_messagebox_program)
    set_tests_properties(user32_messagebox_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME legacy_window_dib_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/legacy_window_dib_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/legacy_window_dib_program)
    set_tests_properties(legacy_window_dib_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME virtual_display_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/virtual_display_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/virtual_display_program)
    set_tests_properties(virtual_display_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME common_dialog_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/common_dialog_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/common_dialog_program)
    set_tests_properties(common_dialog_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME user32_system_parameters_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_system_parameters_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_system_parameters_program)
    set_tests_properties(user32_system_parameters_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME user32_wsprintf_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_wsprintf_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_wsprintf_program)
    set_tests_properties(user32_wsprintf_program PROPERTIES TIMEOUT 360)
    add_test(NAME user32_dialog_items_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_dialog_items_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_dialog_items_program)
    set_tests_properties(user32_dialog_items_program PROPERTIES TIMEOUT 360)
    add_test(NAME user32_clipboard_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_clipboard_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_clipboard_program)
    set_tests_properties(user32_clipboard_program PROPERTIES TIMEOUT 360)
    add_test(NAME user32_image_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/user32_graphics_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/user32_image_program --images)
    set_tests_properties(user32_image_program PROPERTIES TIMEOUT 360)

    add_test(NAME direct3d9_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/direct3d9_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/direct3d9_program)
    set_tests_properties(direct3d9_program PROPERTIES TIMEOUT 360)
    add_test(NAME d3dx9_texture_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3dx9_texture_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3dx9_texture_program)
    set_tests_properties(d3dx9_texture_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME d3dx9_export_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3dx9_export_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3dx9_export_program)
    set_tests_properties(d3dx9_export_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    if(WIN2WIN_RUNTIME_DIRECTSOUND)
      add_test(NAME directsound_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/directsound_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/directsound_program)
      set_tests_properties(directsound_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    endif()
    add_test(NAME d3d_reflect_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3d_reflect_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3d_reflect_program)
    set_tests_properties(d3d_reflect_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME d3dx9_ctab_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3dx9_ctab_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3dx9_ctab_program)
    set_tests_properties(d3dx9_ctab_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME pe_modules_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_modules_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/pe_modules_program)
    set_tests_properties(pe_modules_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME disable_thread_library_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/disable_thread_library_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/disable_thread_library_program)
    set_tests_properties(disable_thread_library_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME pe_delay_forward_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/pe_delay_forward_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/pe_delay_forward_program)
    set_tests_properties(pe_delay_forward_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME bundle_diagnostics_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/bundle_diagnostics_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/bundle_diagnostics_program)
    set_tests_properties(bundle_diagnostics_program PROPERTIES TIMEOUT 120)
    if(WIN2WIN_RUNTIME_NETBIOS)
      add_test(NAME netbios_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/netbios_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/netbios_program)
      set_tests_properties(netbios_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    endif()
    add_test(NAME d3dx_modern_texture_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3dx_modern_texture_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3dx_modern_texture_program)
    set_tests_properties(d3dx_modern_texture_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME d3dx11_compile_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3dx11_compile_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3dx11_compile_program)
    set_tests_properties(d3dx11_compile_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME dialog_lifecycle_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dialog_lifecycle_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/dialog_lifecycle_program)
    set_tests_properties(dialog_lifecycle_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME dxgi_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dxgi_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/dxgi_program)
    set_tests_properties(dxgi_program PROPERTIES TIMEOUT 480)
    if(WIN2WIN_RUNTIME_DIRECTINPUT8)
      add_test(NAME directinput8_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/directinput8_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/directinput8_program)
      set_tests_properties(directinput8_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    endif()
    add_test(NAME gdiplus_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/gdiplus_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/gdiplus_program)
    set_tests_properties(gdiplus_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME mmx_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/mmx_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/mmx_program)
    set_tests_properties(mmx_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME alpha_blend_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/alpha_blend_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/alpha_blend_program)
    set_tests_properties(alpha_blend_program PROPERTIES TIMEOUT 360)
    add_test(NAME d3dx9_half_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/d3dx9_half_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/d3dx9_half_program)
    set_tests_properties(d3dx9_half_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    if(WIN2WIN_RUNTIME_WAVEAUDIO)
      add_test(NAME waveout_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/waveaudio_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/waveout_program)
      add_test(NAME wavein_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/waveaudio_program.py
        --mode capture --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/wavein_program)
      add_test(NAME waveaudio_loopback COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/waveaudio_program.py
        --mode loopback --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/waveaudio_loopback)
      add_test(NAME waveaudio_callbacks COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/waveaudio_program.py
        --mode callbacks --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/waveaudio_callbacks)
      set_tests_properties(waveout_program wavein_program waveaudio_loopback waveaudio_callbacks
        PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    endif()
    add_test(NAME winsock_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/winsock_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/winsock_program)
    add_test(NAME winsock_lookup COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/winsock_program.py
      --mode lookup --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/winsock_lookup)
    add_test(NAME winsock_overlapped COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/winsock_program.py
      --mode overlapped --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/winsock_overlapped)
    add_test(NAME winsock_async_select COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/winsock_program.py
      --mode async-select --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/winsock_async_select)
    set_tests_properties(winsock_program winsock_lookup winsock_overlapped winsock_async_select PROPERTIES TIMEOUT 360)
    add_test(NAME crt_case_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_case_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_case_program)
    set_tests_properties(crt_case_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_environment_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_environment_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_environment_program)
    set_tests_properties(crt_environment_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_process_globals_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_process_globals_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_process_globals_program)
    set_tests_properties(crt_process_globals_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_ctype_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_ctype_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_ctype_program)
    set_tests_properties(crt_ctype_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_integer_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_integer_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_integer_program)
    set_tests_properties(crt_integer_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_secure_copy_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_secure_copy_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_secure_copy_program)
    set_tests_properties(crt_secure_copy_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_multibyte_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_multibyte_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_multibyte_program)
    set_tests_properties(crt_multibyte_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_thread_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_thread_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_thread_program)
    set_tests_properties(crt_thread_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_aligned_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_aligned_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_aligned_program)
    set_tests_properties(crt_aligned_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_stream_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_stream_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_stream_program)
    set_tests_properties(crt_stream_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_sin_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_sin_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_sin_program)
    set_tests_properties(crt_sin_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_x87_math_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_x87_math_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_x87_math_program)
    set_tests_properties(crt_x87_math_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_fp_control_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_fp_control_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_fp_control_program)
    set_tests_properties(crt_fp_control_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_string_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_string_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_string_program)
    set_tests_properties(vc80_string_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_signal_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_signal_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_signal_program)
    set_tests_properties(vc80_signal_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_onexit_locks_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_onexit_locks_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_onexit_locks_program)
    set_tests_properties(vc80_onexit_locks_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_exception_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_exception_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_exception_program)
    set_tests_properties(vc80_exception_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_stream_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_stream_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_stream_program)
    set_tests_properties(vc80_stream_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_text_decimal_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_text_decimal_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_text_decimal_program)
    set_tests_properties(crt_text_decimal_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_qsort_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_qsort_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_qsort_program)
    set_tests_properties(crt_qsort_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME guest_seh_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/guest_seh_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/guest_seh_program)
    set_tests_properties(guest_seh_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME nested_callback_fault COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nested_callback_fault.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/nested_callback_fault)
    set_tests_properties(nested_callback_fault PROPERTIES TIMEOUT 600)
    add_test(NAME x87_precision_controls COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/x87_precision_controls.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/x87_precision_controls)
    set_tests_properties(x87_precision_controls PROPERTIES TIMEOUT 360)
    add_test(NAME forwarded_callback_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/forwarded_callback_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/forwarded_callback_program)
    set_tests_properties(forwarded_callback_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_cxx_eh_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_cxx_eh_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_cxx_eh_program)
    set_tests_properties(vc80_cxx_eh_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_cxx_class_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_cxx_class_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_cxx_class_program)
    set_tests_properties(vc80_cxx_class_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_seh4_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_seh4_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_seh4_program)
    set_tests_properties(vc80_seh4_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME guest_spawn_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/guest_spawn_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/guest_spawn_program)
    set_tests_properties(guest_spawn_program PROPERTIES TIMEOUT 600 SKIP_RETURN_CODE 77)
    add_test(NAME guest_popen_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/guest_popen_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/guest_popen_program)
    set_tests_properties(guest_popen_program PROPERTIES TIMEOUT 600 SKIP_RETURN_CODE 77)
    add_test(NAME guest_stack_recovery_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/guest_stack_recovery_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/guest_stack_recovery_program)
    set_tests_properties(guest_stack_recovery_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME guest_callback_fault_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/guest_callback_fault_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/guest_callback_fault_program)
    set_tests_properties(guest_callback_fault_program PROPERTIES TIMEOUT 360)
    add_test(NAME crt_nonlocal_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_nonlocal_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_nonlocal_program)
    set_tests_properties(crt_nonlocal_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_purecall_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_purecall_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_purecall_program)
    set_tests_properties(crt_purecall_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME msvcp_values_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/msvcp_values_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/msvcp_values_program)
    set_tests_properties(msvcp_values_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME cooperative_sleep_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/cooperative_sleep_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/cooperative_sleep_program)
    set_tests_properties(cooperative_sleep_program PROPERTIES TIMEOUT 300)
    add_test(NAME file_overlap_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/file_overlap_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/file_overlap_program)
    set_tests_properties(file_overlap_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME device_metadata_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/device_metadata_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/device_metadata_program)
    set_tests_properties(device_metadata_program PROPERTIES TIMEOUT 360)
    add_test(NAME named_pipe_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/named_pipe_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/named_pipe_program)
    set_tests_properties(named_pipe_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_numeric_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_numeric_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_numeric_program)
    set_tests_properties(crt_numeric_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_time_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_time_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_time_program)
    set_tests_properties(crt_time_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_localtime_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_localtime_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_localtime_program)
    set_tests_properties(crt_localtime_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_timezone_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_timezone_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_timezone_program)
    set_tests_properties(crt_timezone_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_calendar_format_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_calendar_format_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_calendar_format_program)
    set_tests_properties(crt_calendar_format_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_errors_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_errors_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_errors_program)
    set_tests_properties(crt_errors_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_path_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_path_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_path_program)
    set_tests_properties(crt_path_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_stat_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_stat_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_stat_program)
    set_tests_properties(crt_stat_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_descriptor_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_descriptor_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_descriptor_program)
    set_tests_properties(crt_descriptor_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_find_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_find_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_find_program)
    set_tests_properties(crt_find_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_decimal_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_decimal_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_decimal_program)
    set_tests_properties(crt_decimal_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME vc80_scanf_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/vc80_scanf_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/vc80_scanf_program)
    set_tests_properties(vc80_scanf_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_format_int_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_format_int_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_format_int_program)
    set_tests_properties(crt_format_int_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_stdio_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_stdio_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_stdio_program)
    set_tests_properties(crt_stdio_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_print_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_print_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_print_program)
    set_tests_properties(crt_print_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME crt_wide_print_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_wide_print_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/crt_wide_print_program)
    set_tests_properties(crt_wide_print_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME wait_fault_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wait_fault_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/wait_fault_program)
    set_tests_properties(wait_fault_program PROPERTIES TIMEOUT 360)
    add_test(NAME wait_alias_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wait_alias_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/wait_alias_program)
    set_tests_properties(wait_alias_program PROPERTIES TIMEOUT 360)
    if(WIN2WIN_RUNTIME_WINHTTP)
      add_test(NAME winhttp_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/winhttp_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/winhttp_program)
      set_tests_properties(winhttp_program PROPERTIES TIMEOUT 360)
      add_test(NAME winhttp_callback_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/winhttp_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/winhttp_callback_program --callbacks)
      set_tests_properties(winhttp_callback_program PROPERTIES TIMEOUT 360)
    endif()
    add_test(NAME shell_compat_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/shell_compat_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/shell_compat_program)
    set_tests_properties(shell_compat_program PROPERTIES TIMEOUT 360)
    if(WIN2WIN_RUNTIME_IPHELPER)
      add_test(NAME iphelper_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/iphelper_program.py
        --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
        --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/iphelper_program)
      set_tests_properties(iphelper_program PROPERTIES TIMEOUT 360)
    endif()
    add_test(NAME xinput_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/xinput_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/xinput_program)
    set_tests_properties(xinput_program PROPERTIES TIMEOUT 360 SKIP_RETURN_CODE 77)
    add_test(NAME ole_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ole_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/ole_program)
    set_tests_properties(ole_program PROPERTIES TIMEOUT 360)
    add_test(NAME ole_stream_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ole_stream_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/ole_stream_program)
    set_tests_properties(ole_stream_program PROPERTIES TIMEOUT 360)
    add_test(NAME ole_apartment_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ole_apartment_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/ole_apartment_program)
    set_tests_properties(ole_apartment_program PROPERTIES TIMEOUT 360)
    add_test(NAME cosetproxyblanket_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/cosetproxyblanket_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/cosetproxyblanket_program)
    set_tests_properties(cosetproxyblanket_program PROPERTIES TIMEOUT 360)
    add_test(NAME dbghelp_modules_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dbghelp_modules_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/dbghelp_modules_program)
    set_tests_properties(dbghelp_modules_program PROPERTIES TIMEOUT 360)
    add_test(NAME guest_minidump_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/guest_minidump_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/guest_minidump_program)
    set_tests_properties(guest_minidump_program PROPERTIES TIMEOUT 360)
    add_test(NAME dbghelp_stackwalk_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dbghelp_stackwalk_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/dbghelp_stackwalk_program)
    set_tests_properties(dbghelp_stackwalk_program PROPERTIES TIMEOUT 360)
    add_test(NAME com_activation_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/com_activation_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/com_activation_program)
    set_tests_properties(com_activation_program PROPERTIES TIMEOUT 360)
    add_test(NAME common_controls_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/common_controls_program.py
      --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
      --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/common_controls_program)
    set_tests_properties(common_controls_program PROPERTIES TIMEOUT 360)
    add_test(NAME crt_program COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/crt_program.py
      --out ${CMAKE_CURRENT_BINARY_DIR}/crt_program)
    set_tests_properties(crt_program PROPERTIES TIMEOUT 180)
  endif()
  add_test(NAME controlflow COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/controlflow.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/controlflow
    --core-lib $<TARGET_FILE:win2win_core> --native-lib $<TARGET_FILE:win2win_native> --config "$<CONFIG>")
  set_target_properties(win2win_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
  add_test(NAME simd COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/floating.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/simd
    --native-lib $<TARGET_FILE:win2win_native> --core-lib $<TARGET_FILE:win2win_core> --config "$<CONFIG>" --vectors 192 --simd)
  add_test(NAME floating COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/floating.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --out ${CMAKE_CURRENT_BINARY_DIR}/floating
    --native-lib $<TARGET_FILE:win2win_native> --core-lib $<TARGET_FILE:win2win_core> --config "$<CONFIG>" --vectors 192)
  add_test(NAME conformance COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/conformance.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER}
    --out ${CMAKE_CURRENT_BINARY_DIR}/conformance --vectors 256
    --core-lib $<TARGET_FILE:win2win_core> --native-lib $<TARGET_FILE:win2win_native> --config "$<CONFIG>")
  add_test(NAME hot_blocks COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/hot_blocks.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER} --cmake ${CMAKE_COMMAND}
    --ninja ${WIN2WIN_TEST_NINJA} --out ${CMAKE_CURRENT_BINARY_DIR}/hot_blocks_fixture)
  set_tests_properties(hot_blocks PROPERTIES TIMEOUT 360)
  add_test(NAME function_differential COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/conformance.py
    --tool $<TARGET_FILE:win2win> --cxx ${CMAKE_CXX_COMPILER}
    --out ${CMAKE_CURRENT_BINARY_DIR}/function_differential --self-test-functions
    --core-lib $<TARGET_FILE:win2win_core> --native-lib $<TARGET_FILE:win2win_native> --config "$<CONFIG>")
endif()
