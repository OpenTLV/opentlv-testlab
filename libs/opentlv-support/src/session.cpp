// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#include "build-info.hpp"
#include "fixed.hpp"

#include <testlab/adapter.h>
#include <testlab/json.hpp>

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <regex>
#include <set>

using object = json::value::object;
using array = json::value::array;

struct testlab_result {
  array elements;
  object response;
  std::string failure;

  void fail(const char *message) noexcept {
    try {
      if (failure.empty()) failure = *message ? message : "unspecified adapter failure";
    } catch (...) {
      std::abort(); // Without memory for the message, no result can be trusted.
    }
  }

  // Keep exceptions inside the session. The caller can be a C99 function.
  template <class F> void update(F action) noexcept {
    try {
      if (!response.empty()) throw std::logic_error("the adapter continued after its result");
      action();
    } catch (const std::exception &e) {
      fail(e.what());
    }
  }

  void complete(object observation) {
    response = {{"status", "completed"}, {"observation", std::move(observation)}};
  }
};

void testlab_add_element(testlab_result *result, testlab_bytes wire_tag, testlab_field tag, testlab_bytes value) {
  result->update([&] {
    result->elements.emplace_back(object{{"tag", fixed::hex(wire_tag, tag.little_endian)},
                                         {"value", fixed::hex(value)}});
  });
}

void testlab_accept(testlab_result *result) {
  result->update([&] { result->complete({{"outcome", "accept"}, {"elements", std::move(result->elements)}}); });
}

void testlab_reject(testlab_result *result, const char *reason) {
  result->update([&] { result->complete({{"outcome", "reject"}, {"reason", reason}}); });
}

void testlab_unsupported(testlab_result *result, const char *cause, const char *limit) {
  result->update([&] {
    object response{{"status", "unsupported"}, {"cause", cause}};
    if (limit) response.emplace("limit", limit);
    result->response = std::move(response);
  });
}

void testlab_fail(testlab_result *result, const char *message) { result->fail(message); }

namespace {

constexpr std::int64_t protocol_version = 2;
constexpr char fixed_ref[] = "urn:opentlv:corpus:standard:fixed";

object handshake(const testlab_adapter &self, const json::value &hello) {
  hello.require_keys({"type", "versions"});
  if (hello.at("type").as<std::string>() != "hello")
    throw json::invalid_record("expected hello");
  std::set<std::int64_t> versions;
  for (const auto &v : hello.at("versions").as<array>()) {
    auto number = v.as<std::int64_t>();
    if (number < 1 || !versions.insert(number).second)
      throw json::invalid_record("invalid protocol version list");
  }
  if (!versions.count(protocol_version)) throw json::invalid_record("no common protocol version");

  object adapter{{"name", self.name}, {"version", self.version}};
  if (testlab::adapter_revision[0]) adapter.emplace("revision", testlab::adapter_revision);
  object library{{"name", "OpenTLV"}, {"version", testlab::library_version},
                 {"revision", testlab::library_revision}};
  array standards;
  for (std::size_t i = 0; i < self.support_count; ++i) {
    const auto &support = self.supports[i];
    object request{{"operation", support.operation}, {"strictness", support.strictness}, {"view", support.view}};
    standards.emplace_back(object{{"ref", fixed_ref}, {"rules", "flat"}, {"request", request},
                                  {"configurations", true}, {"capabilities", array{}}});
  }
  array limits;
  for (std::size_t i = 0; i < self.limit_count; ++i)
    limits.emplace_back(object{{"id", self.limits[i].id}, {"description", self.limits[i].description}});
  return {{"type", "handshake"}, {"version", protocol_version}, {"adapter", adapter},
          {"implementation", library}, {"standards", standards},
          {"limits", object{{"complete", true}, {"known", limits}}}};
}

object unsupported(const char *cause) {
  return {{"status", "unsupported"}, {"cause", cause}};
}

bool standard_ref(std::string_view ref) {
  constexpr std::string_view prefix = "urn:opentlv:corpus:standard:";
  if (ref.substr(0, prefix.size()) != prefix) return false;
  ref.remove_prefix(prefix.size());
  return !ref.empty() &&
         std::all_of(ref.begin(), ref.end(), [](char c) { return c >= 'a' && c <= 'z'; });
}

const testlab_support *find_support(const testlab_adapter &self, const json::value &request) {
  for (std::size_t i = 0; i < self.support_count; ++i) {
    const auto &support = self.supports[i];
    if (request.at("operation").as<std::string>() == support.operation &&
        request.at("strictness").as<std::string>() == support.strictness &&
        request.at("view").as<std::string>() == support.view) return &support;
  }
  return nullptr;
}

object observe(const testlab_adapter &self, const json::value &record) {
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
  if (ref != fixed_ref || rules != "flat") return unsupported("standard");
  const auto *support = find_support(self, request);
  if (!support) return unsupported("request");

  const auto &config = record.at("configuration");
  config.require_keys({"tag", "length"});
  auto tag = fixed::read_field(config.at("tag"));
  auto length = fixed::read_field(config.at("length"));
  const auto &input = record.at("input");
  input.require_keys({"octets"});
  const auto octets = fixed::read_octets(input.at("octets"));

  const testlab_request decode{tag, length, {octets.data(), octets.size()}};
  testlab_result result;
  support->observe(&decode, &result);
  if (!result.failure.empty()) throw std::runtime_error(result.failure);
  if (result.response.empty()) throw std::logic_error("the adapter returned no result");
  return std::move(result.response);
}

object response(const testlab_adapter &self, const json::value &record) {
  const auto &id = record.at("id").as<std::string>();
  static const std::regex correlation_id("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
  if (id.size() > 64 || !std::regex_match(id, correlation_id))
    throw json::invalid_record("invalid request id");

  object result;
  try {
    result = observe(self, record);
  } catch (const json::invalid_record &e) {
    result = {{"status", "bad-request"}, {"detail", e.what()}};
  }
  result.emplace("id", id);
  result.emplace("type", "response");
  return result;
}

void require_readable_inputs(const testlab_adapter &self) {
  for (std::size_t i = 0; i < self.support_count; ++i)
    if (std::string_view(self.supports[i].operation) != "decode" ||
        std::string_view(self.supports[i].view) != "sequence")
      throw std::logic_error("the session cannot read the input of a declared request");
}

} // namespace

int testlab_run(const testlab_adapter *adapter) {
  try {
    require_readable_inputs(*adapter);
    std::ios::sync_with_stdio(false);
    std::cin.exceptions(std::ios::badbit);
    std::cout.exceptions(std::ios::badbit | std::ios::failbit);
    bool negotiated = false;
    std::string line;
    while (std::getline(std::cin, line)) {
      if (std::cin.eof()) throw json::invalid_record("unterminated JSON line");
      if (!line.empty() && line.back() == '\r') line.pop_back();
      auto record = json::parse(line);
      json::value reply = negotiated ? response(*adapter, record) : handshake(*adapter, record);
      std::cout << reply << std::endl;
      negotiated = true;
    }
    if (!std::cin.eof() || !negotiated) throw json::invalid_record("incomplete session");
  } catch (const std::exception &e) {
    std::cerr << adapter->name << ": " << e.what() << '\n';
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
