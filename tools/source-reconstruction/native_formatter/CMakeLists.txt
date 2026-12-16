cmake_minimum_required(VERSION 3.21)
project(win2win_registration_formatter_native LANGUAGES CXX)

set(REGISTRATION_FORMAT_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../fixtures/registration_format")
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Build the registration formatter with an x64 MSVC generator")
endif()

add_executable(registration-formatter-native
    native_layout.cpp
    "${REGISTRATION_FORMAT_SOURCE_DIR}/native_probe.cpp"
)
target_include_directories(registration-formatter-native PRIVATE "${REGISTRATION_FORMAT_SOURCE_DIR}")
target_compile_features(registration-formatter-native PRIVATE cxx_std_17)
target_compile_options(registration-formatter-native PRIVATE /W4 /WX)
target_link_options(registration-formatter-native PRIVATE /Brepro)
set_property(TARGET registration-formatter-native PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
