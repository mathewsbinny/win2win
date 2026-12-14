if(MSVC AND WIN2WIN_SANITIZERS)
  # CMake 4 can express this as a target property. Older policy defaults
  # instead place the incompatible /RTC option in the Debug flags.
  set(CMAKE_MSVC_RUNTIME_CHECKS "")
  foreach(language C CXX)
    string(REGEX REPLACE "(^|[ \t])[-/]RTC[1csu]+([ \t]|$)" "\\1\\2"
      CMAKE_${language}_FLAGS_DEBUG "${CMAKE_${language}_FLAGS_DEBUG}")
  endforeach()
endif()
