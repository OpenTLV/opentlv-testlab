# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.24)
set(root "${CMAKE_CURRENT_LIST_DIR}/../../../..")
file(READ "${root}/pins.json" pins)
string(JSON library_version GET "${pins}" "${LIBRARY_PIN}" version)
string(JSON library_revision GET "${pins}" "${LIBRARY_PIN}" commit)

set(adapter_revision "")
if(EXISTS "${root}/.git")
  find_package(Git REQUIRED)
  execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${root}" status --porcelain --untracked-files=all
    OUTPUT_VARIABLE changes OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
  if(changes STREQUAL "")
    execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${root}" rev-parse --verify "HEAD^{commit}"
      OUTPUT_VARIABLE adapter_revision OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
  endif()
endif()

configure_file("${CMAKE_CURRENT_LIST_DIR}/build-info.hpp.in" "${OUTPUT}" @ONLY)
