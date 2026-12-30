# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

add_library(testlab-json STATIC src/json.cpp)
testlab_configure(testlab-json)
target_include_directories(testlab-json PUBLIC include)
