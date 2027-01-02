// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

#include <opentlv/core/diagnostic.hpp>
#include <opentlv/io/format_io.hpp>
#include <testlab/adapter.h>

#include <limits>
#include <string>

extern "C" {

static void decode(const testlab_request *request, testlab_result *result) {
  const opentlv::fixed_format settings{
      {request->tag.width},
      {request->length.width, request->length.little_endian ? opentlv::byte_order::little_endian
                                                            : opentlv::byte_order::big_endian}};
  opentlv::format format;
  auto code = format.init(settings);
  if (code != opentlv::result::ok) return testlab_fail(result, opentlv::result_string(code));
  opentlv::format_reader reader;
  code = reader.init(format, {request->octets.data, request->octets.size});
  if (code != opentlv::result::ok) return testlab_fail(result, opentlv::result_string(code));

  opentlv::decoded item;
  const auto &element = item.element;
  opentlv::format_diagnostic diagnostic{};
  while ((code = reader.next(item, &diagnostic)) == opentlv::result::ok)
    testlab_add_element(result, {element.tag.data, element.tag.size}, request->tag,
                        {element.value.data, static_cast<std::size_t>(element.value.size)});

  if (code == opentlv::result::end && reader.position() == request->octets.size) return testlab_accept(result);
  if (code == opentlv::result::truncated) {
    switch (static_cast<opentlv::diagnostic_field>(diagnostic.field)) {
    case opentlv::diagnostic_field::tag: return testlab_reject(result, "truncated.header.tag");
    case opentlv::diagnostic_field::length: return testlab_reject(result, "truncated.header.length");
    case opentlv::diagnostic_field::value: return testlab_reject(result, "truncated.value");
    default: return testlab_reject(result, "truncated");
    }
  }
  if (code == opentlv::result::native_size) return testlab_unsupported(result, "limit", "native-input-size");
  if (code == opentlv::result::limit) return testlab_unsupported(result, "limit", nullptr);
  testlab_fail(result, opentlv::result_string(code));
}

}

int main() {
  const std::string input_size = "The OpenTLV reader accepts an input buffer of at most " +
                                 std::to_string(std::numeric_limits<std::size_t>::max()) + " octets on this build.";
  const testlab_support supports[] = {{"decode", "strict", "sequence", decode}};
  const testlab_limit limits[] = {{"native-input-size", input_size.c_str()}};
  const testlab_adapter adapter{"opentlv-format-cursor", "0.1.0-dev", supports, 1, limits, 1};
  return testlab_run(&adapter);
}
