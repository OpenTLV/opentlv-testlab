# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.24)
project(OpenTLVTestLab LANGUAGES C CXX)

include(FetchContent)
set(pins_file "${CMAKE_CURRENT_SOURCE_DIR}/pins.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${pins_file}")
file(READ "${pins_file}" pins)
string(JSON archive GET "${pins}" opentlv archive url)
string(JSON digest GET "${pins}" opentlv archive sha256)
set(OPENTLV_ARCHIVE "" CACHE FILEPATH "Local copy of the pinned OpenTLV source archive")
if(OPENTLV_ARCHIVE)
  file(REAL_PATH "${OPENTLV_ARCHIVE}" archive)
endif()

set(BUILD_SHARED_LIBS OFF)
FetchContent_Declare(opentlv URL "${archive}" URL_HASH "SHA256=${digest}")
FetchContent_MakeAvailable(opentlv)

# Refresh the identity before compilation, including incremental builds.
set(build_info "${CMAKE_CURRENT_BINARY_DIR}/generated/build-info.hpp")
add_custom_target(testlab-build-info ALL
  COMMAND "${CMAKE_COMMAND}" "-DOUTPUT=${build_info}"
          -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/write-build-info.cmake"
  BYPRODUCTS "${build_info}"
  VERBATIM)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")
  add_executable(opentlv-adapter src/main.cpp)
  set_target_properties(opentlv-adapter PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
  add_dependencies(opentlv-adapter testlab-build-info)
  target_include_directories(opentlv-adapter PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
  target_link_libraries(opentlv-adapter PRIVATE OpenTLV::io OpenTLV::core)
else()
  message(STATUS "Building OpenTLV only. Adapter source src/main.cpp is absent.")
endif()
