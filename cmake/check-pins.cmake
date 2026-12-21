# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

# Checks the integration dependencies against pins.json and reports every
# unexpected revision, file digest, or identity. Run it in script mode from
# the repository root; each input is optional, and only the inputs given are
# checked:
#
#   cmake -D PROBE_DIR=<dir> -D PROBE_PACKAGE_DIR=<dir> -D CORPUS_DIR=<dir>
#         -D OPENTLV_ARCHIVE=<file> -P cmake/check-pins.cmake
#
# PROBE_DIR and CORPUS_DIR are the roots of Git checkouts of Probe and the
# Corpus. PROBE_PACKAGE_DIR is the directory of the installed opentlv_probe
# package. OPENTLV_ARCHIVE is a downloaded OpenTLV source archive. See
# docs/dependencies.md#compatibility-check.

cmake_minimum_required(VERSION 3.24)

set(pins_file "${CMAKE_CURRENT_LIST_DIR}/../pins.json")
file(REAL_PATH "${pins_file}" pins_file)
set_property(GLOBAL PROPERTY pin_failures "")
set_property(GLOBAL PROPERTY pin_checked "")

function(pin_fail text)
  set_property(GLOBAL APPEND PROPERTY pin_failures "${text}")
endfunction()

function(pin_expect what expected found)
  if(NOT found STREQUAL expected)
    pin_fail("unexpected ${what}: expected '${expected}', found '${found}'")
  endif()
endfunction()

# Reads a member of a JSON document and fails with the member path when it
# is missing.
function(pin_json_get out json what)
  string(JSON value ERROR_VARIABLE error GET "${json}" ${ARGN})
  if(error)
    pin_fail("missing ${what}: ${error}")
    set(value "")
  endif()
  set(${out} "${value}" PARENT_SCOPE)
endfunction()

function(pin_check_hex what value length)
  string(LENGTH "${value}" actual)
  if(NOT actual EQUAL length OR NOT value MATCHES "^[0-9a-f]+$")
    pin_fail("malformed ${what} in pins.json: '${value}' is not ${length} lowercase hexadecimal digits")
  endif()
endfunction()

# Checks that a directory is the root of a Git working tree, that its HEAD
# is the pinned commit, and that it has no tracked or untracked changes.
# Sets <out> to TRUE when the directory is such a root, so that its files
# can be checked.
function(pin_check_checkout out name dir commit)
  set(${out} FALSE PARENT_SCOPE)
  if(NOT IS_DIRECTORY "${dir}")
    pin_fail("${name} checkout not found: ${dir}")
    return()
  endif()
  execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${dir}" rev-parse --show-prefix
    RESULT_VARIABLE result
    OUTPUT_VARIABLE prefix
    ERROR_VARIABLE error
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if(NOT result EQUAL 0 OR NOT prefix STREQUAL "")
    pin_fail("${name} directory is not the root of a Git checkout: ${dir}")
    return()
  endif()
  set(${out} TRUE PARENT_SCOPE)
  execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${dir}" rev-parse --verify "HEAD^{commit}"
    OUTPUT_VARIABLE head
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  pin_expect("${name} revision" "${commit}" "${head}")
  execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${dir}" status --porcelain --untracked-files=all
    RESULT_VARIABLE result
    OUTPUT_VARIABLE changes
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if(NOT result STREQUAL "0")
    pin_fail("could not check working tree status of ${name}: ${dir}")
  elseif(NOT changes STREQUAL "")
    string(REPLACE "\n" ", " changes "${changes}")
    pin_fail("${name} checkout has local changes: ${changes}")
  endif()
endfunction()

# Checks one pinned Probe contract file: its SHA-256 digest, its schema
# identity, and the protocol version, or the report or known-defect document
# identity, that it declares.
function(pin_check_contract file label index)
  if(NOT EXISTS "${file}" OR IS_DIRECTORY "${file}")
    pin_fail("missing Probe contract file: ${file}")
    return()
  endif()
  pin_json_get(sha256 "${pins}" "Probe contract ${index} sha256" probe contracts ${index} sha256)
  file(SHA256 "${file}" actual)
  pin_expect("SHA-256 of ${label}" "${sha256}" "${actual}")
  string(JSON id ERROR_VARIABLE no_id GET "${pins}" probe contracts ${index} id)
  if(no_id)
    return()
  endif()
  file(READ "${file}" schema)
  string(JSON found ERROR_VARIABLE error GET "${schema}" "\$id")
  pin_expect("schema identity of ${label}" "${id}" "${found}")
  if(id MATCHES "^urn:opentlv:probe:schema:adapter-handshake:")
    string(JSON found ERROR_VARIABLE error GET "${schema}" properties version const)
    pin_expect("protocol version of ${label}" "${protocol_version}" "${found}")
  elseif(id MATCHES "^urn:opentlv:probe:schema:(report|known-defects):")
    string(JSON found ERROR_VARIABLE error GET "${schema}" properties schema const)
    pin_expect("${CMAKE_MATCH_1} identity required by ${label}" "${id}" "${found}")
  endif()
endfunction()

# pins.json

file(READ "${pins_file}" pins)
string(JSON kind ERROR_VARIABLE error TYPE "${pins}")
if(error OR NOT kind STREQUAL "OBJECT")
  message(FATAL_ERROR "pins.json is not a JSON object: ${error}")
endif()

pin_json_get(opentlv_version "${pins}" "OpenTLV version" opentlv version)
pin_json_get(opentlv_tag "${pins}" "OpenTLV tag" opentlv tag)
pin_json_get(opentlv_commit "${pins}" "OpenTLV commit" opentlv commit)
pin_json_get(opentlv_url "${pins}" "OpenTLV archive URL" opentlv archive url)
pin_json_get(opentlv_sha256 "${pins}" "OpenTLV archive sha256" opentlv archive sha256)
pin_json_get(probe_commit "${pins}" "Probe commit" probe commit)
pin_json_get(probe_package_version "${pins}" "Probe package version" probe package_version)
pin_json_get(protocol_version "${pins}" "Probe protocol version" probe protocol_version)
string(JSON contract_count ERROR_VARIABLE error LENGTH "${pins}" probe contracts)
if(error)
  pin_fail("missing Probe contracts: ${error}")
endif()
pin_json_get(corpus_commit "${pins}" "Corpus commit" corpus commit)
pin_json_get(registry_schema "${pins}" "Corpus registry schema" corpus registry_schema)
pin_json_get(standard "${pins}" "Corpus standard" corpus standard)

pin_json_get(candidate_commit "${pins}" "Fixed candidate commit" fixed_candidate commit)
pin_json_get(candidate_digest "${pins}" "Fixed candidate archive sha256" fixed_candidate archive_sha256)
pin_check_hex("Fixed candidate commit" "${candidate_commit}" 40)
pin_check_hex("Fixed candidate archive sha256" "${candidate_digest}" 64)
pin_check_hex("OpenTLV commit" "${opentlv_commit}" 40)
pin_check_hex("OpenTLV archive sha256" "${opentlv_sha256}" 64)
pin_check_hex("Probe commit" "${probe_commit}" 40)
pin_check_hex("Corpus commit" "${corpus_commit}" 40)
pin_expect("OpenTLV tag for version ${opentlv_version}" "v${opentlv_version}" "${opentlv_tag}")
set(expected_url
  "https://github.com/OpenTLV/opentlv/releases/download/${opentlv_tag}/opentlv-${opentlv_version}-source.tar.gz")
pin_expect("OpenTLV archive URL" "${expected_url}" "${opentlv_url}")
set(contract_indices "")
if(contract_count GREATER 0)
  math(EXPR last_contract "${contract_count} - 1")
  foreach(index RANGE ${last_contract})
    list(APPEND contract_indices ${index})
  endforeach()
else()
  pin_fail("pins.json lists no Probe contract files")
endif()
foreach(index IN LISTS contract_indices)
  pin_json_get(path "${pins}" "Probe contract ${index} path" probe contracts ${index} path)
  pin_json_get(sha256 "${pins}" "Probe contract ${index} sha256" probe contracts ${index} sha256)
  pin_check_hex("SHA-256 of Probe contract ${path}" "${sha256}" 64)
  if(path IN_LIST contract_paths)
    pin_fail("duplicate Probe contract path: ${path}")
  endif()
  list(APPEND contract_paths "${path}")
  if(path MATCHES "/([^/]+)-([0-9]+)\\.schema\\.json$")
    set(expected_id "urn:opentlv:probe:schema:${CMAKE_MATCH_1}:${CMAKE_MATCH_2}")
    pin_json_get(id "${pins}" "schema identity of ${path}" probe contracts ${index} id)
    pin_expect("schema identity pinned for ${path}" "${expected_id}" "${id}")
  endif()
endforeach()

# The specifications and the complete protocol, report, and known-defect
# contracts must be present even when validating the manifest without
# dependency checkouts.
set(required_paths docs/adapter-protocol.md docs/report.md docs/known-defects.md)
foreach(record IN ITEMS hello handshake request response)
  list(APPEND required_paths
    "src/opentlv_probe/protocol/schemas/adapter-${record}-${protocol_version}.schema.json")
endforeach()
foreach(session IN ITEMS decode limits)
  foreach(stream IN ITEMS stdin stdout)
    list(APPEND required_paths
      "src/opentlv_probe/protocol/transcripts/${protocol_version}/${session}.${stream}.jsonl")
  endforeach()
endforeach()
pin_json_get(report_version "${pins}" "Probe report schema version" probe report_schema_version)
list(APPEND required_paths "src/opentlv_probe/report/schemas/report-${report_version}.schema.json")
pin_json_get(known_defects_version "${pins}" "Probe known-defect schema version" probe known_defects_schema_version)
list(APPEND required_paths
  "src/opentlv_probe/declarations/schemas/known-defects-${known_defects_version}.schema.json")
foreach(path IN LISTS required_paths)
  if(NOT path IN_LIST contract_paths)
    pin_fail("missing Probe contract in pins.json: ${path}")
  endif()
endforeach()

if(DEFINED PROBE_DIR OR DEFINED CORPUS_DIR)
  find_package(Git REQUIRED)
endif()

# Probe checkout

if(DEFINED PROBE_DIR)
  set(probe_dir "${PROBE_DIR}")
  cmake_path(ABSOLUTE_PATH probe_dir NORMALIZE)
  pin_check_checkout(probe_root "Probe" "${probe_dir}" "${probe_commit}")
  if(NOT probe_root)
    # Reported above. The pinned paths are relative to the checkout root.
  elseif(EXISTS "${probe_dir}/pyproject.toml")
    file(READ "${probe_dir}/pyproject.toml" pyproject)
    string(REGEX MATCH "\nversion = \"([^\"\n]*)\"" match "\n${pyproject}")
    pin_expect("Probe package version" "${probe_package_version}" "${CMAKE_MATCH_1}")
  else()
    pin_fail("missing Probe pyproject.toml in ${probe_dir}")
  endif()
  if(probe_root)
    foreach(index IN LISTS contract_indices)
      string(JSON path GET "${pins}" probe contracts ${index} path)
      pin_check_contract("${probe_dir}/${path}" "Probe ${path}" ${index})
    endforeach()
  endif()
  set_property(GLOBAL APPEND PROPERTY pin_checked "Probe checkout ${probe_dir}")
endif()

# Installed Probe package

if(DEFINED PROBE_PACKAGE_DIR)
  set(package_dir "${PROBE_PACKAGE_DIR}")
  cmake_path(ABSOLUTE_PATH package_dir NORMALIZE)
  set(package_files 0)
  foreach(index IN LISTS contract_indices)
    string(JSON path GET "${pins}" probe contracts ${index} path)
    if(path MATCHES "^src/opentlv_probe/(.+)$")
      pin_check_contract("${package_dir}/${CMAKE_MATCH_1}" "installed opentlv_probe/${CMAKE_MATCH_1}" ${index})
      math(EXPR package_files "${package_files} + 1")
    endif()
  endforeach()
  if(package_files EQUAL 0)
    pin_fail("pins.json lists no Probe contract file under src/opentlv_probe/")
  endif()
  set_property(GLOBAL APPEND PROPERTY pin_checked "installed Probe package ${package_dir}")
endif()

# Corpus checkout

if(DEFINED CORPUS_DIR)
  set(corpus_dir "${CORPUS_DIR}")
  cmake_path(ABSOLUTE_PATH corpus_dir NORMALIZE)
  pin_check_checkout(corpus_root "Corpus" "${corpus_dir}" "${corpus_commit}")
  if(NOT corpus_root)
    # Reported above.
  elseif(EXISTS "${corpus_dir}/registry.json")
    file(READ "${corpus_dir}/registry.json" registry)
    string(JSON found ERROR_VARIABLE error GET "${registry}" schema)
    pin_expect("Corpus registry schema" "${registry_schema}" "${found}")
    string(JSON count ERROR_VARIABLE error LENGTH "${registry}" standards)
    set(standard_found FALSE)
    if(NOT error AND count GREATER 0)
      math(EXPR last "${count} - 1")
      foreach(index RANGE ${last})
        string(JSON ref ERROR_VARIABLE error GET "${registry}" standards ${index} ref)
        if(ref STREQUAL standard)
          set(standard_found TRUE)
        endif()
      endforeach()
    endif()
    if(NOT standard_found)
      pin_fail("Corpus registry does not register ${standard}")
    endif()
  else()
    pin_fail("missing Corpus registry.json in ${corpus_dir}")
  endif()
  set_property(GLOBAL APPEND PROPERTY pin_checked "Corpus checkout ${corpus_dir}")
endif()

# OpenTLV source archive

if(DEFINED OPENTLV_ARCHIVE)
  set(archive "${OPENTLV_ARCHIVE}")
  cmake_path(ABSOLUTE_PATH archive NORMALIZE)
  if(EXISTS "${archive}" AND NOT IS_DIRECTORY "${archive}")
    file(SHA256 "${archive}" actual)
    pin_expect("SHA-256 of OpenTLV archive ${archive}" "${opentlv_sha256}" "${actual}")
  else()
    pin_fail("OpenTLV archive not found: ${archive}")
  endif()
  set_property(GLOBAL APPEND PROPERTY pin_checked "OpenTLV archive ${archive}")
endif()

# Summary

get_property(failures GLOBAL PROPERTY pin_failures)
get_property(checked GLOBAL PROPERTY pin_checked)
list(PREPEND checked "pins.json")
list(JOIN checked "\n  " checked)
message(STATUS "Checked:\n  ${checked}")
if(failures)
  list(LENGTH failures failure_count)
  list(JOIN failures "\n  " failures)
  message(FATAL_ERROR "${failure_count} pin check(s) failed:\n  ${failures}")
endif()
message(STATUS "All pin checks passed")
