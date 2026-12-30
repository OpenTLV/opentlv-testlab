# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.24)
project(OpenTLVTestLab LANGUAGES C CXX)

option(TESTLAB_SUPPORT_TEST "Build the C99 test program of the native adapter support" OFF)

# Language settings of every TestLab target.
function(testlab_configure target)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 99 C_STANDARD_REQUIRED YES C_EXTENSIONS NO
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
  if(MSVC)
    target_compile_options(${target} PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:/EHsc>")
  endif()
endfunction()

add_subdirectory(libs/json)
add_subdirectory(libs/opentlv-support)
add_subdirectory(adapters/cpp/opentlv)
if(TESTLAB_SUPPORT_TEST)
  add_subdirectory(tests/native-support)
endif()
