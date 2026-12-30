// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#pragma once

#include <testlab/adapter.h>
#include <testlab/json.hpp>

// Representation of Fixed TLV configurations and octets in protocol records.
namespace fixed {

testlab_field read_field(const json::value &v);
std::vector<std::uint8_t> read_octets(const json::value &v);
std::string hex(testlab_bytes bytes, bool reverse = false);

} // namespace fixed
