# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

# Fetch the selected OpenTLV archive once for all adapters of this build, and
# verify it against pins.json. Sets library_pin to the selected entry.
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
