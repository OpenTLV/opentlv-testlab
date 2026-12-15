// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iosfwd>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace json {

struct invalid_record : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct value {
  using object = std::map<std::string, value>;
  using array = std::vector<value>;
  using storage = std::variant<std::nullptr_t, bool, std::int64_t, std::string, array, object>;
  storage data;

  value(std::nullptr_t v) : data(v) {}
  value(bool v) : data(v) {}
  value(std::int64_t v) : data(v) {}
  value(const char *v) : data(std::string(v)) {}
  value(std::string v) : data(std::move(v)) {}
  value(array v) : data(std::move(v)) {}
  value(object v) : data(std::move(v)) {}

  template <class T> const T &as() const {
    if (const auto *v = std::get_if<T>(&data)) return *v;
    throw invalid_record("unexpected JSON type");
  }

  const value &at(const char *key) const;
  void require_keys(std::initializer_list<const char *> keys) const;
};

value parse(std::string_view line);
std::ostream &operator<<(std::ostream &out, const value &v);

} // namespace json
