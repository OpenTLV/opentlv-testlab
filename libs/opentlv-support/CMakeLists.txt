# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

include(cmake/opentlv.cmake)

# Refresh the identity before compilation, including incremental builds.
set(build_info "${PROJECT_BINARY_DIR}/generated/build-info.hpp")
add_custom_target(testlab-build-info ALL
  COMMAND "${CMAKE_COMMAND}" "-DOUTPUT=${build_info}" "-DLIBRARY_PIN=${library_pin}"
          -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/write-build-info.cmake"
  BYPRODUCTS "${build_info}"
  VERBATIM)

add_library(testlab-support STATIC src/fixed.cpp src/session.cpp)
testlab_configure(testlab-support)
add_dependencies(testlab-support testlab-build-info)
target_include_directories(testlab-support PUBLIC include PRIVATE "${PROJECT_BINARY_DIR}/generated")
target_link_libraries(testlab-support PRIVATE testlab-json)

# testlab_add_adapter(<target> SOURCES <file>... LIBRARIES <OpenTLV target>...)
# Executables stay at the top of the build tree, where the commands and CI expect them.
function(testlab_add_adapter target)
  cmake_parse_arguments(PARSE_ARGV 1 arg "" "" "SOURCES;LIBRARIES")
  add_executable(${target} ${arg_SOURCES})
  testlab_configure(${target})
  set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
  target_link_libraries(${target} PRIVATE testlab-support ${arg_LIBRARIES})
endfunction()
