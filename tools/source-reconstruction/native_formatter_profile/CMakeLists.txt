cmake_minimum_required(VERSION 3.21)
project(win2win_registration_formatter_win32 LANGUAGES CXX)

if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "Build the Win32 registration formatter with a Win32 MSVC generator")
endif()

set(FORMATTER_FIXTURE "${CMAKE_CURRENT_SOURCE_DIR}/../fixtures/registration_format")
add_executable(registration-formatter-win32 "${FORMATTER_FIXTURE}/native_probe.cpp")
target_compile_features(registration-formatter-win32 PRIVATE cxx_std_17)
target_compile_options(registration-formatter-win32 PRIVATE /W4 /WX)
target_link_options(registration-formatter-win32 PRIVATE /Brepro)
set_property(TARGET registration-formatter-win32 PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
