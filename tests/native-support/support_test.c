/* SPDX-FileCopyrightText: 2026 Marek Cingel */
/* SPDX-License-Identifier: MIT */

/* A C99 client of the shared adapter support. The first input octet selects a
 * scripted result, so this program is not a TLV decoder. See
 * tests/native_support.py for the expected records. */

#include <opentlv/tlv.h>
#include <testlab/adapter.h>

#include <string.h>

static void scripted(const testlab_request *request, testlab_result *result) {
  testlab_bytes tag = request->octets, value = request->octets;
  if (request->octets.size < request->tag.width) {
    testlab_accept(result);
    return;
  }
  tag.size = request->tag.width;
  value.data += tag.size;
  value.size -= tag.size;
  testlab_add_element(result, tag, request->tag, value);
  switch (request->octets.data[0]) {
  case 0: testlab_accept(result); break;
  case 1: testlab_reject(result, "truncated.value"); break;
  case 2: testlab_unsupported(result, "limit", "scripted"); break;
  case 3: testlab_unsupported(result, "limit", NULL); break;
  case 4: testlab_fail(result, opentlv_result_string(OPENTLV_ERR_TRUNCATED)); break;
  case 5: testlab_accept(result); testlab_reject(result, "truncated"); break;
  default: break; /* No result. */
  }
}

int main(int argc, char **argv) {
  testlab_support supports[] = {{"decode", "strict", "sequence", scripted}};
  const testlab_limit limits[] = {{"scripted", "A \"scripted\" limit."}};
  testlab_adapter adapter = {"testlab-support-test", "0.0.0", supports, 1, limits, 1};
  if (argc > 1 && strcmp(argv[1], "lookup") == 0) supports[0].operation = "lookup";
  return testlab_run(&adapter);
}
