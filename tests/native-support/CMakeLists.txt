# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

testlab_add_adapter(testlab-support-test SOURCES support_test.c LIBRARIES OpenTLV::core)
if(NOT MSVC)
  target_compile_options(testlab-support-test PRIVATE -Wall -Wextra -Werror -pedantic-errors)
endif()
