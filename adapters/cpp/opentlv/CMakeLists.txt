# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

include(FetchContent)
set(pins_file "${PROJECT_SOURCE_DIR}/pins.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${pins_file}")
file(READ "${pins_file}" pins)
set(OPENTLV_ARCHIVE "" CACHE FILEPATH "Local copy of the pinned OpenTLV release archive")
set(FIXED_CANDIDATE_ARCHIVE "" CACHE FILEPATH "Pinned candidate source archive for the Fixed cursor comparison")
if(FIXED_CANDIDATE_ARCHIVE)
  if(OPENTLV_ARCHIVE)
    message(FATAL_ERROR "Select a single OpenTLV source archive for this build")
  endif()
  set(library_pin fixed_candidate)
  file(REAL_PATH "${FIXED_CANDIDATE_ARCHIVE}" archive BASE_DIRECTORY "${PROJECT_SOURCE_DIR}")
  string(JSON digest GET "${pins}" fixed_candidate archive_sha256)
else()
  set(library_pin opentlv)
  string(JSON archive GET "${pins}" opentlv archive url)
  string(JSON digest GET "${pins}" opentlv archive sha256)
  if(OPENTLV_ARCHIVE)
    file(REAL_PATH "${OPENTLV_ARCHIVE}" archive BASE_DIRECTORY "${PROJECT_SOURCE_DIR}")
  endif()
endif()

set(BUILD_SHARED_LIBS OFF)
FetchContent_Declare(opentlv URL "${archive}" URL_HASH "SHA256=${digest}")
FetchContent_MakeAvailable(opentlv)

# Refresh the identity before compilation, including incremental builds.
set(build_info "${PROJECT_BINARY_DIR}/generated/build-info.hpp")
add_custom_target(testlab-build-info ALL
  COMMAND "${CMAKE_COMMAND}" "-DOUTPUT=${build_info}" "-DLIBRARY_PIN=${library_pin}"
          -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/write-build-info.cmake"
  BYPRODUCTS "${build_info}"
  VERBATIM)

# Executables stay at the top of the build tree, where the commands and CI expect them.
function(add_adapter target)
  add_executable(${target} src/main.cpp src/json.cpp)
  set_target_properties(${target} PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
  if(MSVC)
    target_compile_options(${target} PRIVATE /EHsc)
  endif()
  add_dependencies(${target} testlab-build-info)
  target_include_directories(${target} PRIVATE "${PROJECT_BINARY_DIR}/generated")
  target_link_libraries(${target} PRIVATE OpenTLV::io OpenTLV::core)
endfunction()

add_adapter(opentlv-adapter)
if(FIXED_CANDIDATE_ARCHIVE)
  add_adapter(opentlv-format-cursor)
  target_compile_definitions(opentlv-format-cursor PRIVATE TESTLAB_FORMAT_CURSOR)
endif()
