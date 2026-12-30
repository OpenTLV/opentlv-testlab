// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#include <testlab/json.hpp>

#include <charconv>
#include <ostream>

namespace json {

const value &value::at(const char *key) const {
  const auto &members = as<object>();
  const auto it = members.find(key);
  if (it == members.end()) throw invalid_record("missing object member");
  return it->second;
}

void value::require_keys(std::initializer_list<const char *> keys) const {
  if (as<object>().size() != keys.size()) throw invalid_record("unexpected object members");
  for (auto key : keys) at(key);
}

namespace {

class reader {
  std::string_view input;

  char peek() const { return input.empty() ? '\0' : input.front(); }

  unsigned char take() {
    if (input.empty()) throw invalid_record("incomplete JSON record");
    auto c = static_cast<unsigned char>(input.front());
    input.remove_prefix(1);
    return c;
  }

  bool consume(char c) {
    if (input.empty() || peek() != c) return false;
    input.remove_prefix(1);
    return true;
  }

  void expect(char c) {
    if (!consume(c)) throw invalid_record("unexpected JSON token");
  }

  void whitespace() {
    while (consume(' ') || consume('\t')) {}
  }

  unsigned hex_quad() {
    unsigned code = 0;
    for (int i = 0; i < 4; ++i) {
      auto c = take();
      unsigned digit;
      if (c >= '0' && c <= '9') digit = c - '0';
      else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
      else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
      else throw invalid_record("invalid Unicode escape");
      code = code * 16 + digit;
    }
    return code;
  }

  void unicode_escape(std::string &out) {
    unsigned code = hex_quad();
    if (code >= 0xd800 && code <= 0xdbff) {
      expect('\\');
      expect('u');
      unsigned low = hex_quad();
      if (low < 0xdc00 || low > 0xdfff) throw invalid_record("invalid surrogate pair");
      code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw invalid_record("unpaired low surrogate");
    }

    if (code <= 0x7f) {
      out.push_back(static_cast<char>(code));
      return;
    }
    int shift = code <= 0x7ff ? 6 : (code <= 0xffff ? 12 : 18);
    unsigned prefix = shift == 6 ? 0xc0 : (shift == 12 ? 0xe0 : 0xf0);
    out.push_back(static_cast<char>(prefix | (code >> shift)));
    while (shift > 0) {
      shift -= 6;
      out.push_back(static_cast<char>(0x80 | ((code >> shift) & 0x3f)));
    }
  }

  void raw_utf8(std::string &out, unsigned lead) {
    if (lead < 0xc2 || lead > 0xf4) throw invalid_record("invalid UTF-8 lead byte");
    int count = lead < 0xe0 ? 1 : (lead < 0xf0 ? 2 : 3);
    out.push_back(static_cast<char>(lead));
    for (int i = 0; i < count; ++i) {
      unsigned c = take();
      if (c < 0x80 || c > 0xbf ||
          (i == 0 && ((lead == 0xe0 && c < 0xa0) || (lead == 0xed && c >= 0xa0) ||
                      (lead == 0xf0 && c < 0x90) || (lead == 0xf4 && c >= 0x90)))) {
        throw invalid_record("invalid UTF-8 sequence");
      }
      out.push_back(static_cast<char>(c));
    }
  }

  std::string string() {
    expect('"');
    std::string out;
    while (!consume('"')) {
      auto c = take();
      if (c < 0x20) throw invalid_record("unescaped control character");
      if (c >= 0x80) raw_utf8(out, c);
      else if (c != '\\') out.push_back(static_cast<char>(c));
      else {
        switch (auto escaped = take()) {
        case '"': case '/': case '\\': out.push_back(static_cast<char>(escaped)); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': unicode_escape(out); break;
        default: throw invalid_record("invalid string escape");
        }
      }
    }
    return out;
  }

  value number() {
    const char *start = input.data();
    bool negative = consume('-');
    if (consume('0')) {
      if (negative) throw invalid_record("negative zero");
      return std::int64_t{0};
    }
    if (peek() < '1' || peek() > '9') throw invalid_record("expected integer");
    while (peek() >= '0' && peek() <= '9') take();
    std::int64_t n;
    constexpr std::int64_t max_integer = 9007199254740991LL;
    if (std::from_chars(start, input.data(), n).ec != std::errc{} ||
        n < -max_integer || n > max_integer) throw invalid_record("integer out of range");
    return n;
  }

  value item(unsigned depth) {
    // All Fixed messages are shallow. Bound recursion on invalid records.
    if (depth > 64) throw invalid_record("excessive JSON nesting");
    whitespace();
    if (consume('{')) {
      value::object obj;
      whitespace();
      if (!consume('}')) {
        do {
          whitespace();
          auto key = string();
          whitespace();
          expect(':');
          if (!obj.emplace(std::move(key), item(depth + 1)).second)
            throw invalid_record("duplicate JSON member");
          whitespace();
        } while (consume(','));
        expect('}');
      }
      return obj;
    }
    if (consume('[')) {
      value::array arr;
      whitespace();
      if (!consume(']')) {
        do {
          arr.push_back(item(depth + 1));
          whitespace();
        } while (consume(','));
        expect(']');
      }
      return arr;
    }
    if (peek() == '"') return string();
    for (std::string_view word : {"true", "false", "null"}) {
      if (input.substr(0, word.size()) == word) {
        input.remove_prefix(word.size());
        if (word == "null") return nullptr;
        return word == "true";
      }
    }
    return number();
  }

public:
  explicit reader(std::string_view line) : input(line) {}
  value record() {
    value result = item(0);
    whitespace();
    if (!input.empty()) throw invalid_record("trailing bytes in JSON record");
    result.as<value::object>();
    return result;
  }
};

void write_string(std::ostream &out, const std::string &s) {
  constexpr char digits[] = "0123456789abcdef";
  out.put('"');
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') out.put('\\');
    if (c < 0x20) out << "\\u00" << digits[c >> 4] << digits[c & 15];
    else out.put(static_cast<char>(c));
  }
  out.put('"');
}

} // namespace

value parse(std::string_view line) { return reader(line).record(); }

std::ostream &operator<<(std::ostream &out, const value &v) {
  if (auto obj = std::get_if<value::object>(&v.data)) {
    out.put('{');
    for (auto it = obj->begin(); it != obj->end(); ++it) {
      if (it != obj->begin()) out.put(',');
      write_string(out, it->first);
      out << ':' << it->second;
    }
    return out.put('}');
  }
  if (auto arr = std::get_if<value::array>(&v.data)) {
    out.put('[');
    for (auto it = arr->begin(); it != arr->end(); ++it) {
      if (it != arr->begin()) out.put(',');
      out << *it;
    }
    return out.put(']');
  }
  if (auto s = std::get_if<std::string>(&v.data)) write_string(out, *s);
  else if (auto i = std::get_if<std::int64_t>(&v.data)) out << *i;
  else if (auto b = std::get_if<bool>(&v.data)) out << (*b ? "true" : "false");
  else out << "null";
  return out;
}

} // namespace json
