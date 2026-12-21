// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#include "build-info.hpp"
#include "json.hpp"

#ifdef TESTLAB_FORMAT_CURSOR
#include <opentlv/core/diagnostic.hpp>
#include <opentlv/io/format_io.hpp>
#else
#include <opentlv/io/reader/reader.hpp>
#endif

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <regex>
#include <set>

namespace {

using object = json::value::object;
using array = json::value::array;
using opentlv::byte_order;
constexpr char fixed_edition[] = "urn:opentlv:corpus:standard:fixed:1";

#ifdef TESTLAB_FORMAT_CURSOR
constexpr char adapter_name[] = "opentlv-format-cursor";
#else
constexpr char adapter_name[] = "opentlv-adapter";
#endif

object handshake(const json::value &hello) {
  hello.require_keys({"type", "versions"});
  if (hello.at("type").as<std::string>() != "hello")
    throw json::invalid_record("expected hello");
  std::set<std::int64_t> versions;
  for (const auto &v : hello.at("versions").as<array>()) {
    auto number = v.as<std::int64_t>();
    if (number < 1 || !versions.insert(number).second)
      throw json::invalid_record("invalid protocol version list");
  }
  if (!versions.count(1)) throw json::invalid_record("no common protocol version");

  object adapter{{"name", adapter_name}, {"version", "0.1.0-dev"}};
  if (testlab::adapter_revision[0]) adapter.emplace("revision", testlab::adapter_revision);
  object library{{"name", "OpenTLV"}, {"version", testlab::library_version},
                 {"revision", testlab::library_revision}};
  object decode{{"operation", "decode"}, {"strictness", "strict"}, {"view", "sequence"}};
  object standard{{"ref", fixed_edition}, {"rules", array{"flat"}}, {"requests", array{decode}},
                  {"configurations", true}, {"capabilities", array{}}};
  auto max_input = std::to_string(std::numeric_limits<std::size_t>::max());
  object buffer_limit{{"id", "native-input-size"},
                      {"description", "The OpenTLV reader accepts an input buffer of at most " +
                                      max_input + " octets on this build."}};
  return {{"type", "handshake"}, {"version", std::int64_t{1}}, {"adapter", adapter},
          {"implementation", library}, {"standards", array{standard}},
          {"limits", object{{"complete", true}, {"known", array{buffer_limit}}}}};
}

struct field {
  std::size_t width;
  byte_order order;
};

field read_field(const json::value &v) {
  v.require_keys({"width", "byte_order"});
  auto width = v.at("width").as<std::int64_t>();
  const auto &order = v.at("byte_order").as<std::string>();
  if (width < 1 || width > 8 || (order != "big-endian" && order != "little-endian"))
    throw json::invalid_record("invalid Fixed field configuration");
  return {static_cast<std::size_t>(width),
          order == "big-endian" ? byte_order::big_endian : byte_order::little_endian};
}

unsigned nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  throw json::invalid_record("input.octets must be lowercase hexadecimal");
}

std::vector<std::uint8_t> octets(const json::value &input) {
  input.require_keys({"octets"});
  const auto &s = input.at("octets").as<std::string>();
  if (s.size() % 2) throw json::invalid_record("input.octets has an incomplete octet");
  std::vector<std::uint8_t> bytes(s.size() / 2);
  for (std::size_t i = 0; i < bytes.size(); ++i)
    bytes[i] = static_cast<std::uint8_t>(16 * nibble(s[2 * i]) + nibble(s[2 * i + 1]));
  return bytes;
}

std::string hex(const std::uint8_t *bytes, std::size_t size, bool reverse = false) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(2 * size); // Each view fits within the original hex input.
  for (std::size_t i = 0; i < size; ++i) {
    auto byte = bytes[reverse ? size - 1 - i : i];
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 15]);
  }
  return result;
}

object completed(object observation) {
  return {{"status", "completed"}, {"observation", std::move(observation)}};
}

object unsupported(const char *cause) {
  return {{"status", "unsupported"}, {"cause", cause}};
}

object decode(field tag, field length, const std::vector<std::uint8_t> &wire) {
  opentlv::fixed_format settings{{tag.width}, {length.width, length.order}};
#ifdef TESTLAB_FORMAT_CURSOR
  opentlv::format format;
  auto init = format.init(settings);
  if (init != opentlv::result::ok) throw std::runtime_error(opentlv::result_string(init));
  opentlv::format_reader reader;
  opentlv::decoded item;
  const auto &element = item.element;
  opentlv::format_diagnostic diagnostic{};
#else
  const auto &format = settings;
  opentlv::reader reader;
  opentlv::element_view item;
  const auto &element = item;
  opentlv::diagnostic diagnostic;
#endif
  auto code = reader.init(format, {wire.data(), wire.size()});
  if (code != opentlv::result::ok) throw std::runtime_error(opentlv::result_string(code));

  array elements;
  while ((code = reader.next(item, &diagnostic)) == opentlv::result::ok) {
    elements.emplace_back(object{
        {"tag", hex(element.tag.data, element.tag.size, tag.order == byte_order::little_endian)},
        {"value", hex(element.value.data, static_cast<std::size_t>(element.value.size))}});
  }
  if (code == opentlv::result::end && reader.position() == wire.size())
    return completed({{"outcome", "accept"}, {"elements", std::move(elements)}});
  if (code == opentlv::result::truncated) {
    object observation{{"outcome", "reject"}};
    switch (static_cast<opentlv::diagnostic_field>(diagnostic.field)) {
    case opentlv::diagnostic_field::tag: observation.emplace("reason", "truncated.header.tag"); break;
    case opentlv::diagnostic_field::length: observation.emplace("reason", "truncated.header.length"); break;
    case opentlv::diagnostic_field::value: observation.emplace("reason", "truncated.value"); break;
    default: observation.emplace("reason", "truncated"); break;
    }
    return completed(std::move(observation));
  }
  if (code == opentlv::result::native_size)
    return {{"status", "unsupported"}, {"cause", "limit"}, {"limit", "native-input-size"}};
  if (code == opentlv::result::limit) return unsupported("limit");
  throw std::runtime_error(opentlv::result_string(code));
}

bool standard_ref(std::string_view ref) {
  constexpr std::string_view prefix = "urn:opentlv:corpus:standard:";
  if (ref.substr(0, prefix.size()) != prefix) return false;
  ref.remove_prefix(prefix.size());
  auto separator = ref.find(':');
  if (separator == 0 || separator == ref.npos) return false;
  auto name = ref.substr(0, separator);
  auto edition = ref.substr(separator + 1);
  return std::all_of(name.begin(), name.end(), [](char c) { return c >= 'a' && c <= 'z'; }) &&
         !edition.empty() && edition.front() != '0' &&
         std::all_of(edition.begin(), edition.end(), [](char c) { return c >= '0' && c <= '9'; });
}

object observe(const json::value &record) {
  record.require_keys({"type", "id", "standard", "configuration", "input", "request"});
  if (record.at("type").as<std::string>() != "request")
    throw json::invalid_record("expected request");
  const auto &standard = record.at("standard");
  standard.require_keys({"ref", "rules"});
  const auto &ref = standard.at("ref").as<std::string>();
  const auto &rules = standard.at("rules").as<std::string>();
  static const std::regex rule_set("[a-z][a-z0-9]{0,15}");
  if (!standard_ref(ref) || rules.size() > 16 || !std::regex_match(rules, rule_set))
    throw json::invalid_record("invalid standard selector");
  const auto &request = record.at("request");
  request.require_keys({"operation", "strictness", "view"});
  static const std::regex key("[a-z][a-z0-9]*(-[a-z0-9]+)*");
  for (auto member : {"operation", "strictness", "view"}) {
    const auto &s = request.at(member).as<std::string>();
    if (s.size() > 32 || !std::regex_match(s, key))
      throw json::invalid_record("invalid request selector");
  }
  record.at("configuration").as<object>();
  record.at("input").as<object>();
  if (ref != fixed_edition || rules != "flat") return unsupported("standard");
  if (request.at("operation").as<std::string>() != "decode" ||
      request.at("strictness").as<std::string>() != "strict" ||
      request.at("view").as<std::string>() != "sequence") return unsupported("request");

  const auto &config = record.at("configuration");
  config.require_keys({"tag", "length"});
  auto tag = read_field(config.at("tag"));
  auto length = read_field(config.at("length"));
  return decode(tag, length, octets(record.at("input")));
}

object response(const json::value &record) {
  const auto &id = record.at("id").as<std::string>();
  static const std::regex correlation_id("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
  if (id.size() > 64 || !std::regex_match(id, correlation_id))
    throw json::invalid_record("invalid request id");

  object result;
  try {
    result = observe(record);
  } catch (const json::invalid_record &e) {
    result = {{"status", "bad-request"}, {"detail", e.what()}};
  }
  result.emplace("id", id);
  result.emplace("type", "response");
  return result;
}

} // namespace

int main() {
  try {
    std::ios::sync_with_stdio(false);
    std::cin.exceptions(std::ios::badbit);
    std::cout.exceptions(std::ios::badbit | std::ios::failbit);
    bool negotiated = false;
    std::string line;
    while (std::getline(std::cin, line)) {
      if (std::cin.eof()) throw json::invalid_record("unterminated JSON line");
      if (!line.empty() && line.back() == '\r') line.pop_back();
      auto record = json::parse(line);
      json::value reply = negotiated ? response(record) : handshake(record);
      std::cout << reply << std::endl;
      negotiated = true;
    }
    if (!std::cin.eof() || !negotiated) throw json::invalid_record("incomplete session");
  } catch (const std::exception &e) {
    std::cerr << adapter_name << ": " << e.what() << '\n';
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
