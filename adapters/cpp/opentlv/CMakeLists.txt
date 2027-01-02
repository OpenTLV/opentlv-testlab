# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

testlab_add_adapter(opentlv-adapter SOURCES src/reader.cpp LIBRARIES OpenTLV::io OpenTLV::core)
if(FIXED_CANDIDATE_ARCHIVE)
  testlab_add_adapter(opentlv-format-cursor SOURCES src/format_cursor.cpp LIBRARIES OpenTLV::io OpenTLV::core)
endif()
