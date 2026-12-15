"""Render the build configuration for a verified Win32 startup checkpoint."""


def render_checkpoint_cmake(files, modules, *, embedded_manifest=False, link_winmm=False,
                            link_shell32=False, link_xmllite=False, build_overlay_deflate=False):
    """Preserve the verified source order and add the selected stage dependencies."""
    cpp = "\n".join(f"    {name}" for name in files if name.endswith(".cpp"))
    includes = "\n".join(f"    src/{module}" for module in modules)
    rc_language = " RC" if embedded_manifest else ""
    rc_source = "    fixtures/checkpoint_activation.rc\n" if embedded_manifest else ""
    manifest_flag = " /MANIFEST:NO" if embedded_manifest else ""
    winmm_link = "target_link_libraries(startup_checkpoint PRIVATE winmm)\n" if link_winmm else ""
    shell_link = "target_link_libraries(startup_checkpoint PRIVATE shell32)\n" if link_shell32 else ""
    manifest_xml_link = "target_link_libraries(startup_checkpoint PRIVATE xmllite)\n" if link_xmllite else ""
    overlay_link = """
find_program(CARGO_EXECUTABLE cargo REQUIRED)
set(overlay_deflate_src "${CMAKE_CURRENT_SOURCE_DIR}/src/installed_overlay_provider/deflate")
set(overlay_deflate_target "${CMAKE_CURRENT_BINARY_DIR}/overlay-deflate")
set(overlay_deflate_lib "${overlay_deflate_target}/i686-pc-windows-msvc/release/overlay_deflate.lib")
add_custom_command(
    OUTPUT "${overlay_deflate_lib}"
    COMMAND "${CARGO_EXECUTABLE}" build --locked --release
            --manifest-path "${overlay_deflate_src}/Cargo.toml"
            --target i686-pc-windows-msvc --target-dir "${overlay_deflate_target}"
    DEPENDS "${overlay_deflate_src}/Cargo.toml" "${overlay_deflate_src}/Cargo.lock" "${overlay_deflate_src}/src/lib.rs"
    VERBATIM
)
add_custom_target(overlay_deflate DEPENDS "${overlay_deflate_lib}")
add_dependencies(startup_checkpoint overlay_deflate)
target_link_libraries(startup_checkpoint PRIVATE "${overlay_deflate_lib}" ucrt vcruntime)
""" if build_overlay_deflate else ""
    return f"""cmake_minimum_required(VERSION 3.20)
if(CMAKE_BUILD_TYPE AND NOT CMAKE_TRY_COMPILE_CONFIGURATION)
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${{CMAKE_BUILD_TYPE}}")
endif()
project(Win2WinRecoveredStartup LANGUAGES CXX{rc_language})
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "Configure this checkpoint with an MSVC x86 toolchain")
endif()
add_executable(startup_checkpoint
    fixtures/entry.cpp
{rc_source}{cpp}
)
target_include_directories(startup_checkpoint PRIVATE
{includes}
)
{winmm_link}{shell_link}{overlay_link}{manifest_xml_link}target_compile_features(startup_checkpoint PRIVATE cxx_std_20)
target_compile_options(startup_checkpoint PRIVATE /EHsc)
set_property(TARGET startup_checkpoint PROPERTY MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
target_link_options(startup_checkpoint PRIVATE /ENTRY:fixture_start /SUBSYSTEM:CONSOLE /Brepro /INCREMENTAL:NO{manifest_flag})
"""
