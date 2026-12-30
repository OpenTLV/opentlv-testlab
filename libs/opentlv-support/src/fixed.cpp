// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#include "fixed.hpp"

namespace fixed {

testlab_field read_field(const json::value &v) {
  v.require_keys({"width", "byte_order"});
  auto width = v.at("width").as<std::int64_t>();
  const auto &order = v.at("byte_order").as<std::string>();
  if (width < 1 || width > 8 || (order != "big-endian" && order != "little-endian"))
    throw json::invalid_record("invalid Fixed field configuration");
  return {static_cast<std::size_t>(width), order == "little-endian"};
}

namespace {

unsigned nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  throw json::invalid_record("input.octets must be lowercase hexadecimal");
}

} // namespace

std::vector<std::uint8_t> read_octets(const json::value &v) {
  const auto &s = v.as<std::string>();
  if (s.size() % 2) throw json::invalid_record("input.octets has an incomplete octet");
  std::vector<std::uint8_t> bytes(s.size() / 2);
  for (std::size_t i = 0; i < bytes.size(); ++i)
    bytes[i] = static_cast<std::uint8_t>(16 * nibble(s[2 * i]) + nibble(s[2 * i + 1]));
  return bytes;
}

std::string hex(testlab_bytes bytes, bool reverse) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(2 * bytes.size);
  for (std::size_t i = 0; i < bytes.size; ++i) {
    auto byte = bytes.data[reverse ? bytes.size - 1 - i : i];
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 15]);
  }
  return result;
}

} // namespace fixed
